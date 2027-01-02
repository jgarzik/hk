//! Loadable Journaling Block Device v2 (`jbd2.ko`, Linux `fs/jbd2/`).
//!
//! Separate loadable module exporting its `#[repr(C)] extern "C"` API via
//! `__ksymtab` so `ext4.ko` depends on `jbd2.ko` (resolved by standard
//! `depmod(8)` into `modules.dep` and pinned by the in-kernel loader).
//!
//! Locking: `Jbd2Journal.tx_lock` is a kernel-tracked sleeping mutex (class 5)
//! ordered below VFS `i_rwsem` and above block-device buffer locks (`doc/LOCKING.md`).

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(dead_code, reason = "module entrypoints are cfg(not(test))")
)]

#[cfg(not(test))]
extern crate alloc;

mod ondisk;
#[cfg(not(test))]
mod recovery;

#[cfg(not(test))]
mod runtime {
    use alloc::boxed::Box;
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;
    use core::ffi::c_void;

    use hk_jbd2_abi::{HkJbd2Handle, HkJbd2Journal};
    use hk_mod::abi::HkBdev;
    use hk_mod::blk::Bdev;
    use hk_mod::err::{EFSCORRUPTED, EINVAL, ENOMEM, EROFS, ModResult};
    use hk_mod::sync::SleepMutex;

    use crate::ondisk::{
        BlockTag, JBD2_MAGIC_NUMBER, JournalSuperblock, be32, data_block_csum, put_be32, tag_flags,
        write_commit_block, write_descriptor_block,
    };
    use crate::recovery;

    /// Opaque journal handle returned to `ext4.ko`.
    #[repr(C)]
    pub struct Jbd2Journal {
        pub(crate) bdev: Bdev,
        pub(crate) blocksize: u32,
        pub(crate) jblocks: Vec<u64>,
        state: SleepMutex<TxState>,
    }

    pub(crate) struct TxState {
        pub(crate) jsb: JournalSuperblock,
        active_handles: u32,
        log_head: u32,
        /// Pending dirty metadata blocks for the current transaction (`fs_block -> block bytes`).
        dirty: BTreeMap<u64, Vec<u8>>,
        /// Sequence number of the next transaction to commit.
        next_seq: u32,
    }

    /// Opaque transaction handle returned by `jbd2_journal_start`.
    #[repr(C)]
    pub struct Jbd2Handle {
        journal: *mut Jbd2Journal,
    }

    impl Jbd2Journal {
        pub(crate) fn phys_block(&self, jblk: u32) -> ModResult<u64> {
            let p = *self.jblocks.get(jblk as usize).ok_or(EFSCORRUPTED)?;
            if p == 0 {
                return Err(EFSCORRUPTED);
            }
            Ok(p)
        }

        pub(crate) fn read_journal_block(&self, jblk: u32, dst: &mut [u8]) -> ModResult<()> {
            let p = self.phys_block(jblk)?;
            let bh = self.bdev.bread(p, self.blocksize)?;
            bh.read_data(0, dst);
            Ok(())
        }

        pub(crate) fn write_journal_block_async(&self, jblk: u32, src: &[u8]) -> ModResult<()> {
            let p = self.phys_block(jblk)?;
            let bh = self.bdev.getblk(p, self.blocksize)?;
            bh.write_data(0, src);
            bh.set_uptodate();
            bh.mark_dirty();
            Ok(())
        }

        pub(crate) fn write_journal_block(&self, jblk: u32, src: &[u8]) -> ModResult<()> {
            let p = self.phys_block(jblk)?;
            let bh = self.bdev.getblk(p, self.blocksize)?;
            bh.write_data(0, src);
            bh.set_uptodate();
            bh.mark_dirty();
            bh.sync_dirty()
        }

        pub(crate) fn write_journal_sb(&self, st: &mut TxState) -> ModResult<()> {
            let bs = self.blocksize as usize;
            let mut blk = hk_mod::try_vec(bs, 0u8)?;
            self.read_journal_block(0, &mut blk)?;
            let enc = st.jsb.encode();
            blk[..1024].copy_from_slice(enc);
            self.write_journal_block(0, &blk)?;
            let _ = self.bdev.issue_flush();
            Ok(())
        }

        /// Commit and checkpoint all pending dirty blocks in `st` onto the journal
        /// and then to their home locations (ordered-mode commit).
        fn commit_locked(&self, st: &mut TxState) -> ModResult<()> {
            if st.dirty.is_empty() {
                return Ok(());
            }
            let bs = self.blocksize as usize;
            let first = st.jsb.first;
            let maxlen = st.jsb.maxlen;
            let seq = st.next_seq;
            let tx_start = st.log_head;
            let mut head = tx_start;

            let advance = |h: u32| {
                let n = h + 1;
                if n >= maxlen { first } else { n }
            };

            let tag_sz = st.jsb.tag_bytes();
            let avail = bs.saturating_sub(12 + 16 + 4);
            let max_per_desc = (avail / tag_sz).max(1);

            let n_entries = st.dirty.len();
            let n_desc = n_entries.div_ceil(max_per_desc);
            let ring_cap = maxlen.saturating_sub(first) as usize;
            if n_entries + n_desc + 1 >= ring_cap {
                return Err(EFSCORRUPTED);
            }

            let mut desc_blk = hk_mod::try_vec(bs, 0u8)?;
            let mut data_blk = hk_mod::try_vec(bs, 0u8)?;
            let mut entries: Vec<(u64, Vec<u8>)> = Vec::new();
            entries.try_reserve(n_entries).map_err(|_| ENOMEM)?;
            // Only drain `st.dirty` after all pre-flight checks & allocations succeed;
            // restore on any I/O failure so dirty metadata is never silently lost.
            while let Some(kv) = st.dirty.pop_first() {
                entries.push(kv);
            }

            let res = (|| -> ModResult<()> {
                for chunk in entries.chunks(max_per_desc) {
                    let desc_jblk = head;
                    head = advance(head);

                    let mut tags = Vec::new();
                    tags.try_reserve_exact(chunk.len()).map_err(|_| ENOMEM)?;

                    for (fs_blk, bytes) in chunk {
                        let mut fl = 0u32;
                        data_blk.copy_from_slice(bytes);
                        if be32(&data_blk, 0) == JBD2_MAGIC_NUMBER {
                            fl |= tag_flags::ESCAPE;
                            put_be32(&mut data_blk, 0, 0);
                        }
                        // Linux `jbd2_block_tag_csum_set` hashes the on-journal
                        // (post-escape) block bytes.
                        let csum = if st.jsb.has_csum_v2_or_v3() {
                            data_block_csum(st.jsb.csum_seed, seq, &data_blk)
                        } else {
                            0
                        };
                        tags.push(BlockTag {
                            fs_block: *fs_blk,
                            flags: fl,
                            csum,
                        });
                        let data_jblk = head;
                        head = advance(head);
                        self.write_journal_block_async(data_jblk, &data_blk)?;
                    }

                    write_descriptor_block(&st.jsb, seq, &tags, &mut desc_blk)?;
                    self.write_journal_block_async(desc_jblk, &desc_blk)?;
                }

                // Flush descriptor + data blocks to the journal before writing the commit block.
                self.bdev.sync()?;
                let _ = self.bdev.issue_flush();

                let commit_jblk = head;
                head = advance(head);
                write_commit_block(&st.jsb, seq, &mut desc_blk);
                self.write_journal_block(commit_jblk, &desc_blk)?;
                let _ = self.bdev.issue_flush();

                // Publish `s_start = tx_start` before checkpointing home blocks so a
                // crash mid-checkpoint replays this committed transaction on remount.
                st.jsb.sequence = seq;
                st.jsb.start = tx_start;
                self.write_journal_sb(st)?;

                // Checkpoint every metadata block to its home location, flush, and clear `s_start`.
                for (fs_blk, bytes) in &entries {
                    let bh = self.bdev.getblk(*fs_blk, self.blocksize)?;
                    bh.write_data(0, bytes);
                    bh.set_uptodate();
                    bh.mark_dirty();
                }
                self.bdev.sync()?;
                let _ = self.bdev.issue_flush();

                st.next_seq = seq.wrapping_add(1);
                st.log_head = head;
                st.jsb.sequence = st.next_seq;
                st.jsb.start = 0;
                self.write_journal_sb(st)
            })();

            if let Err(e) = res {
                for (k, v) in entries {
                    st.dirty.entry(k).or_insert(v);
                }
                return Err(e);
            }
            Ok(())
        }
    }

    // ============================================================================
    // Exported C ABI (`__ksymtab` symbols consumed by `ext4.ko`)
    // ============================================================================

    /// Initialize a `Jbd2Journal` backed by an inode on `bdev` (`num_blocks` blocks
    /// of `blocksize` bytes mapped via `map_cb(map_ctx, jblk) -> phys_blk`).
    ///
    /// # Safety
    /// `bdev` must stay live until `jbd2_journal_destroy`; `map_cb` must be callable
    /// with `map_ctx` for `0..num_blocks`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn jbd2_journal_init_inode(
        bdev: *const HkBdev,
        blocksize: u32,
        num_blocks: u64,
        map_cb: extern "C" fn(*mut c_void, u64) -> u64,
        map_ctx: *mut c_void,
    ) -> *mut HkJbd2Journal {
        if bdev.is_null() || blocksize < 1024 || num_blocks < 2 {
            return core::ptr::null_mut();
        }
        let Ok(n) = usize::try_from(num_blocks) else {
            return core::ptr::null_mut();
        };
        let mut jblocks = Vec::new();
        if jblocks.try_reserve_exact(n).is_err() {
            return core::ptr::null_mut();
        }
        for i in 0..num_blocks {
            jblocks.push(map_cb(map_ctx, i));
        }
        // SAFETY: caller guarantees `bdev` outlives the journal.
        let bd = unsafe { Bdev::from_raw(bdev) };
        let Ok(mut sb_blk) = hk_mod::try_vec(blocksize as usize, 0u8) else {
            return core::ptr::null_mut();
        };
        if jblocks[0] == 0 {
            return core::ptr::null_mut();
        }
        let Ok(bh) = bd.bread(jblocks[0], blocksize) else {
            return core::ptr::null_mut();
        };
        bh.read_data(0, &mut sb_blk);
        drop(bh);

        let Ok(jsb) = JournalSuperblock::parse(&sb_blk, blocksize) else {
            return core::ptr::null_mut();
        };
        if u64::from(jsb.maxlen) > num_blocks {
            return core::ptr::null_mut();
        }
        let next_seq = jsb.sequence;
        let log_head = jsb.first;
        let Ok(state) = SleepMutex::try_new(
            TxState {
                jsb,
                active_handles: 0,
                log_head,
                dirty: BTreeMap::new(),
                next_seq,
            },
            5,
        ) else {
            return core::ptr::null_mut();
        };
        let Ok(j) = hk_mod::try_box(Jbd2Journal {
            bdev: bd,
            blocksize,
            jblocks,
            state,
        }) else {
            return core::ptr::null_mut();
        };
        Box::into_raw(j).cast::<HkJbd2Journal>()
    }
    hk_mod::export_symbol!(jbd2_journal_init_inode);

    /// Load the journal: if dirty (`s_start != 0`), run 3-pass recovery unless `ro` is true
    /// (returning `-EROFS` when dirty on a read-only load without `noload`).
    ///
    /// # Safety
    /// `j` must be a valid pointer returned by `jbd2_journal_init_inode`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn jbd2_journal_load(j: *mut HkJbd2Journal, ro: bool) -> i32 {
        if j.is_null() {
            return EINVAL;
        }
        // SAFETY: caller guarantees `j` is a live `Jbd2Journal` from `jbd2_journal_init_inode`.
        let jr = unsafe { &*j.cast::<Jbd2Journal>() };
        let mut st = jr.state.lock();
        if st.jsb.start != 0 {
            if ro {
                return EROFS;
            }
            if let Err(e) = recovery::recover(jr, &mut st) {
                return e;
            }
            st.next_seq = st.jsb.sequence;
            st.log_head = st.jsb.first;
        }
        0
    }
    hk_mod::export_symbol!(jbd2_journal_load);

    /// Return `true` if the on-disk journal superblock currently indicates pending recovery.
    ///
    /// # Safety
    /// `j` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn jbd2_journal_is_dirty(j: *const HkJbd2Journal) -> bool {
        if j.is_null() {
            return false;
        }
        // SAFETY: caller guarantees `j` is a live `Jbd2Journal`.
        let jr = unsafe { &*j.cast::<Jbd2Journal>() };
        jr.state.lock().jsb.start != 0
    }
    hk_mod::export_symbol!(jbd2_journal_is_dirty);

    /// Start a journal transaction handle (`jbd2_journal_start`).
    ///
    /// # Safety
    /// `j` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn jbd2_journal_start(j: *mut HkJbd2Journal) -> *mut HkJbd2Handle {
        if j.is_null() {
            return core::ptr::null_mut();
        }
        let j_ptr = j.cast::<Jbd2Journal>();
        // SAFETY: caller guarantees `j` is a live `Jbd2Journal`.
        let jr = unsafe { &*j_ptr };
        jr.state.lock().active_handles += 1;
        match hk_mod::try_box(Jbd2Handle { journal: j_ptr }) {
            Ok(h) => Box::into_raw(h).cast::<HkJbd2Handle>(),
            Err(_) => {
                jr.state.lock().active_handles -= 1;
                core::ptr::null_mut()
            }
        }
    }
    hk_mod::export_symbol!(jbd2_journal_start);

    /// Record a modified metadata block `(fs_block, data[..len])` into the running transaction.
    ///
    /// # Safety
    /// `h` must be a valid handle from `jbd2_journal_start`; `data[..len]` must be readable.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn jbd2_journal_dirty_metadata(
        h: *mut HkJbd2Handle,
        fs_block: u64,
        data: *const u8,
        len: usize,
    ) -> i32 {
        if h.is_null() || data.is_null() {
            return EINVAL;
        }
        // SAFETY: `h` is a live `Jbd2Handle` and `h.journal` is valid.
        let jr = unsafe { &*(*h.cast::<Jbd2Handle>()).journal };
        if len != jr.blocksize as usize {
            return EINVAL;
        }
        // SAFETY: caller guarantees `data..data+len` is readable.
        let slice = unsafe { core::slice::from_raw_parts(data, len) };
        let Ok(copy) = hk_mod::try_to_vec(slice) else {
            return ENOMEM;
        };
        jr.state.lock().dirty.insert(fs_block, copy);
        0
    }
    hk_mod::export_symbol!(jbd2_journal_dirty_metadata);

    /// Finish a journal transaction handle (`jbd2_journal_stop`). Commits when the
    /// last active handle closes.
    ///
    /// # Safety
    /// `h` must be an owned handle from `jbd2_journal_start` and must not be used after.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn jbd2_journal_stop(h: *mut HkJbd2Handle) -> i32 {
        if h.is_null() {
            return 0;
        }
        // SAFETY: caller transfers ownership of `h` (allocated in `jbd2_journal_start`).
        let handle = unsafe { Box::from_raw(h.cast::<Jbd2Handle>()) };
        // SAFETY: `handle.journal` is valid while handle is active.
        let jr = unsafe { &*handle.journal };
        let mut st = jr.state.lock();
        st.active_handles = st.active_handles.saturating_sub(1);
        // Batch metadata updates into the running transaction (like Linux jbd2);
        // auto-commit once dirty blocks reach 1/4 of journal capacity, or on
        // explicit force_commit (fsync, sync_fs, remount,ro, umount).
        let max_batch = ((st.jsb.maxlen.saturating_sub(st.jsb.first)) / 4).clamp(16, 128) as usize;
        if st.active_handles == 0 && st.dirty.len() >= max_batch {
            match jr.commit_locked(&mut st) {
                Ok(()) => 0,
                Err(e) => e,
            }
        } else {
            0
        }
    }
    hk_mod::export_symbol!(jbd2_journal_stop);

    /// Force-commit all pending metadata blocks in the running transaction.
    ///
    /// # Safety
    /// `j` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn jbd2_journal_force_commit(j: *mut HkJbd2Journal) -> i32 {
        if j.is_null() {
            return EINVAL;
        }
        // SAFETY: caller guarantees `j` is a live `Jbd2Journal`.
        let jr = unsafe { &*j.cast::<Jbd2Journal>() };
        loop {
            let mut st = jr.state.lock();
            if st.active_handles == 0 {
                return match jr.commit_locked(&mut st) {
                    Ok(()) => 0,
                    Err(e) => e,
                };
            }
            drop(st);
            hk_mod::sync::cond_resched();
        }
    }
    hk_mod::export_symbol!(jbd2_journal_force_commit);

    /// Flush and destroy `j`, writing a clean journal superblock before freeing.
    ///
    /// # Safety
    /// `j` must be an owned pointer from `jbd2_journal_init_inode` with no active handles.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn jbd2_journal_destroy(j: *mut HkJbd2Journal) -> i32 {
        if j.is_null() {
            return 0;
        }
        // SAFETY: caller transfers ownership of `j` (allocated in `jbd2_journal_init_inode`).
        let jr = unsafe { Box::from_raw(j.cast::<Jbd2Journal>()) };
        let rc = {
            let mut st = jr.state.lock();
            match jr.commit_locked(&mut st) {
                Ok(()) => 0,
                Err(e) => e,
            }
        };
        let _ = jr.bdev.sync();
        let _ = jr.bdev.issue_flush();
        rc
    }
    hk_mod::export_symbol!(jbd2_journal_destroy);

    hk_jbd2_abi::jbd2_syms!(@verify_exports(self));

    struct Jbd2Mod;

    fn jbd2_init() -> ModResult<Jbd2Mod> {
        Ok(Jbd2Mod)
    }

    hk_mod::define_module! {
        name: "jbd2",
        license: "MIT",
        description: "Journaling Block Device v2",
        state: Jbd2Mod,
        init: jbd2_init,
    }
}

#[cfg(not(test))]
pub use runtime::*;
