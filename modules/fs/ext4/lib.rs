//! Loadable ext4 filesystem module (`ext4.ko`, Linux `fs/ext4/`).
//!
//! Supports full read-only and read-write ext4 over `jbd2.ko`: extents
//! (arbitrary depth + unwritten + dynamic allocation/merging/splitting),
//! legacy indirect blocks, `64bit`, `metadata_csum` (CRC32C), `flex_bg`,
//! `meta_bg`, `dir_index` (HTree), `inline_data` (files, symlinks, dirs,
//! with transparent inline-to-extent/linear promotion on mutation), fast and
//! slow symlinks, device nodes, extended attributes (`ibody` + external block),
//! ordered-mode JBD2 journaling + crash recovery, `s_last_orphan` +
//! `orphan_file` recovery, `ro <-> rw` remount, and `exportfs` file handles.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(dead_code, reason = "module entrypoints are cfg(not(test))")
)]

extern crate alloc;

mod crc32c;
mod ondisk;

#[cfg(not(test))]
mod balloc;
#[cfg(not(test))]
mod dir;
#[cfg(not(test))]
mod extents;
#[cfg(not(test))]
mod jbd2_ffi;
#[cfg(not(test))]
mod orphan;
#[cfg(not(test))]
mod xattr;

#[cfg(not(test))]
pub use runtime::{Ext4Inode, Ext4Sb, InodeMeta, SbState};

#[cfg(not(test))]
mod runtime {
    use alloc::vec::Vec;
    use core::ffi::CStr;
    use core::sync::atomic::{AtomicBool, Ordering};

    use hk_mod::abi::{
        FS_REQUIRES_DEV, HK_ATTR_ATIME, HK_ATTR_BLKSIZE, HK_ATTR_BLOCKS, HK_ATTR_CTIME,
        HK_ATTR_GID, HK_ATTR_MODE, HK_ATTR_MTIME, HK_ATTR_SIZE, HK_ATTR_UID, HK_TIME_ATIME,
        HkIattr, HkInodeAttr, HkStatFs, HkTimespec, S_IFBLK, S_IFCHR, S_IFDIR, S_IFLNK, S_IFMT,
        S_IFREG,
    };
    use hk_mod::blk::{Bdev, Bh, MapBh};
    use hk_mod::err::{
        EEXIST, EFSCORRUPTED, EINVAL, EIO, EISDIR, EMLINK, ENAMETOOLONG, ENOENT, ENOMEM, ENOTDIR,
        ENOTEMPTY, EOPNOTSUPP, EPERM, EROFS, ESTALE, ModResult,
    };
    use hk_mod::fs::{
        Dentry, DirCtx, EncodeFhResult, File, FileSystem, Found, FsHandle, Inode, OptionsEmitter,
        OwnedInode, Sb, sb_flag_word,
    };
    use hk_mod::sync::{SleepMutex, current_fsgid, current_fsuid, current_time};

    use crate::balloc::{self, write_meta_block, write_superblock_locked};
    use crate::dir;
    use crate::extents;
    use crate::jbd2_ffi::{Journal, TxHandle};
    use crate::ondisk::{
        EXT4_ROOT_INO, EXT4_SUPER_MAGIC, GroupDesc, InodeDisk, SuperBlockDisk, ft, iflags,
        ro_compat,
    };
    use crate::orphan;
    use crate::xattr;

    const S_ISGID: u16 = 0o2000;
    const RENAME_NOREPLACE: u32 = 1 << 0;
    const RENAME_EXCHANGE: u32 = 1 << 1;
    const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
    const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;

    /// Lockdep class for `Ext4Sb.state` (`doc/LOCKING.md`: below inode class 7, above jbd2 class 5).
    const SB_LOCK_CLASS: u32 = 6;
    /// Lockdep class for `Ext4Inode.meta` (`doc/LOCKING.md`: below VFS `i_rwsem`, above sb class 6).
    const INODE_LOCK_CLASS: u32 = 7;

    /// Mutable superblock state protected by `Ext4Sb.state` (lockdep class 6).
    pub struct SbState {
        pub disk: SuperBlockDisk,
        pub groups: Vec<GroupDesc>,
        /// Live in-memory mirror of the `s_last_orphan` chain (head at index 0).
        pub orphans: Vec<u32>,
    }

    /// Per-superblock state stored in `sb.s_fs_info`.
    pub struct Ext4Sb {
        pub bdev: Bdev,
        pub block_size: u32,
        pub blocks_count: u64,
        pub inodes_count: u32,
        pub inodes_per_group: u32,
        pub inode_size: u16,
        pub csum_seed: u32,
        pub hash_seed: [u32; 4],
        pub has_metadata_csum: bool,
        pub has_filetype: bool,
        pub rdonly: AtomicBool,
        pub noload: bool,
        pub journal: Option<Journal>,
        pub state: SleepMutex<SbState>,
    }

    impl Ext4Sb {
        /// Read one filesystem block (`self.block_size` bytes) from the block device.
        pub fn bread(&self, blk: u64) -> ModResult<Bh> {
            if blk >= self.blocks_count {
                return Err(EFSCORRUPTED);
            }
            self.bdev.bread(blk, self.block_size)
        }

        #[inline]
        pub fn inode_group(&self, ino: u32) -> u32 {
            ino.saturating_sub(1) / self.inodes_per_group
        }

        #[inline]
        pub fn is_rdonly(&self) -> bool {
            self.rdonly.load(Ordering::Acquire)
        }

        /// Start a JBD2 transaction handle if mounted read-write with a journal.
        pub fn start_tx(&self) -> ModResult<Option<TxHandle>> {
            if self.is_rdonly() {
                return Ok(None);
            }
            match &self.journal {
                Some(j) => Ok(Some(j.start()?)),
                None => Ok(None),
            }
        }

        /// Compute `(inode_table_block, byte_offset_in_block)` for 1-based `ino`.
        pub(crate) fn inode_location(&self, st: &SbState, ino: u32) -> ModResult<(u64, usize)> {
            if ino == 0 || ino > self.inodes_count {
                return Err(ENOENT);
            }
            let group = (ino - 1) / self.inodes_per_group;
            let idx = u64::from((ino - 1) % self.inodes_per_group);
            let gd = st.groups.get(group as usize).ok_or(EFSCORRUPTED)?;
            let isz = u64::from(self.inode_size);
            let bs = u64::from(self.block_size);
            let byte_off = idx.checked_mul(isz).ok_or(EFSCORRUPTED)?;
            let blk = gd
                .inode_table
                .checked_add(byte_off / bs)
                .ok_or(EFSCORRUPTED)?;
            let off_in_blk = (byte_off % bs) as usize;
            if off_in_blk + isz as usize > bs as usize {
                return Err(EFSCORRUPTED);
            }
            Ok((blk, off_in_blk))
        }

        /// Read raw on-disk inode bytes for `ino` (1-based) into a freshly allocated buffer.
        pub fn read_raw_inode(&self, ino: u32) -> ModResult<Vec<u8>> {
            let (blk, off_in_blk) = {
                let st = self.state.lock();
                self.inode_location(&st, ino)?
            };
            let bh = self.bread(blk)?;
            let mut raw = hk_mod::try_vec(usize::from(self.inode_size), 0u8)?;
            bh.read_data(off_in_blk, &mut raw);
            Ok(raw)
        }

        /// Encode and write `disk` + `ibody_xattr` to `ino`'s slot in the inode table
        /// (serialized under `self.state` so sibling inodes in the same block cannot race).
        pub fn write_raw_inode_disk(
            &self,
            ino: u32,
            disk: &InodeDisk,
            ibody_xattr: &[u8],
            tx: Option<&TxHandle>,
        ) -> ModResult<()> {
            let isz = usize::from(self.inode_size);
            let bs = self.block_size as usize;
            let mut raw_ino = hk_mod::try_vec(isz, 0u8)?;
            let mut blk = hk_mod::try_vec(bs, 0u8)?;

            let st = self.state.lock();
            let (blk_nr, off) = self.inode_location(&st, ino)?;
            // If `ino` is currently on the live orphan list, always encode its
            // authoritative next-orphan pointer from `st.orphans` so out-of-order
            // evictions can never resurrect a deleted orphan link on writeback.
            let mut disk_copy;
            let disk_ref = if let Some(pos) = st.orphans.iter().position(|&x| x == ino) {
                disk_copy = disk.clone();
                disk_copy.dtime = st.orphans.get(pos + 1).copied().unwrap_or(0);
                &disk_copy
            } else {
                disk
            };
            disk_ref.encode(&st.disk, ino, ibody_xattr, &mut raw_ino);
            self.bread(blk_nr)?.read_data(0, &mut blk);
            blk[off..off + isz].copy_from_slice(&raw_ino);
            write_meta_block(self, blk_nr, &blk, tx)
        }

        /// Reload superblock + group descriptors from disk after JBD2 crash recovery.
        fn reload_sb_and_groups(&self) -> ModResult<()> {
            let mut raw_sb = hk_mod::try_vec(1024, 0u8)?;
            if self.block_size == 1024 {
                self.bread(1)?.read_data(0, &mut raw_sb);
            } else {
                self.bread(0)?.read_data(1024, &mut raw_sb);
            }
            let disk = SuperBlockDisk::parse(&raw_sb)?;
            let groups = load_group_descs(self.bdev, &disk)?;
            let mut st = self.state.lock();
            st.disk = disk;
            st.groups = groups;
            Ok(())
        }
    }

    /// Mutable per-inode metadata protected by `Ext4Inode.meta` (lockdep class 7).
    pub struct InodeMeta {
        pub mode: u16,
        pub size: u64,
        pub blocks_512: u64,
        pub flags: u32,
        pub file_acl: u64,
        pub i_block: [u8; 60],
        /// Raw in-inode xattr area (`raw[128 + extra_isize .. inode_size]`).
        pub ibody_xattr: Vec<u8>,
        /// On-disk `i_dtime` (doubles as next orphan ino while `in_orphan == true`).
        pub dtime: u32,
        pub in_orphan: bool,
    }

    impl InodeMeta {
        pub fn from_disk(disk: &InodeDisk, ibody_xattr: Vec<u8>) -> Self {
            Self {
                mode: disk.mode,
                size: disk.size,
                blocks_512: disk.blocks_512,
                flags: disk.flags,
                file_acl: disk.file_acl,
                i_block: disk.i_block,
                ibody_xattr,
                dtime: disk.dtime,
                in_orphan: false,
            }
        }

        #[inline]
        pub fn uses_extents(&self) -> bool {
            self.flags & iflags::EXTENTS != 0
        }

        #[inline]
        pub fn has_inline_data(&self) -> bool {
            self.flags & iflags::INLINE_DATA != 0
        }

        #[inline]
        pub fn is_indexed_dir(&self) -> bool {
            self.flags & iflags::INDEX != 0
        }
    }

    /// Per-inode private state attached to kernel `Inode`s.
    pub struct Ext4Inode {
        pub ino: u32,
        pub generation: u32,
        pub extra_isize: u16,
        pub meta: SleepMutex<InodeMeta>,
    }

    impl Ext4Inode {
        /// Construct a transient `Ext4Inode` from an on-disk inode (for journal/orphan_file).
        pub fn from_disk_ro(ino: u32, disk: &InodeDisk) -> ModResult<Self> {
            Ok(Self {
                ino,
                generation: disk.generation,
                extra_isize: disk.extra_isize,
                meta: SleepMutex::try_new(
                    InodeMeta::from_disk(disk, Vec::new()),
                    INODE_LOCK_CLASS,
                )?,
            })
        }
    }

    /// Borrow `&Ext4Sb` from a kernel `Sb`.
    fn sb_data(sb: Sb) -> ModResult<&'static Ext4Sb> {
        // SAFETY: `sb`'s private data is always `Ext4Sb`, attached in `ext4_fill_super`.
        unsafe { sb.data_ref::<Ext4Sb>() }.ok_or(EIO)
    }

    /// Borrow `&Ext4Inode` from a kernel `Inode`.
    fn inode_data(inode: Inode) -> ModResult<&'static Ext4Inode> {
        // SAFETY: `inode`'s private data is always `Ext4Inode`, attached in `ext4_iget`/`create`.
        unsafe { inode.data_ref::<Ext4Inode>() }.ok_or(EIO)
    }

    /// Load and checksum-verify all block group descriptors from `bdev`.
    fn load_group_descs(bdev: Bdev, disk: &SuperBlockDisk) -> ModResult<Vec<GroupDesc>> {
        let ngroups = usize::try_from(disk.groups_count).map_err(|_| EFSCORRUPTED)?;
        let mut groups = Vec::new();
        groups.try_reserve_exact(ngroups).map_err(|_| ENOMEM)?;
        let dsz = usize::from(disk.desc_size);
        let mut cached_blk: Option<(u64, Bh)> = None;
        let mut desc_buf = [0u8; 64];
        for g in 0..ngroups {
            let (blk, off) = disk.group_desc_block(g as u64);
            let bh = match &cached_blk {
                Some((b, bh)) if *b == blk => bh,
                _ => {
                    let bh = bdev.bread(blk, disk.block_size)?;
                    cached_blk = Some((blk, bh));
                    &cached_blk.as_ref().expect("just set").1
                }
            };
            bh.read_data(off, &mut desc_buf[..dsz]);
            groups.push(GroupDesc::parse(disk, g as u32, &desc_buf[..dsz])?);
        }
        Ok(groups)
    }

    /// Parse ext4 mount options (`opts`), returning `noload` flag.
    fn parse_mount_opts(opts: &[u8]) -> ModResult<bool> {
        let mut noload = false;
        if opts.is_empty() {
            return Ok(false);
        }
        for part in opts.split(|&b| b == b',') {
            if part.is_empty() || sb_flag_word(part) {
                continue;
            }
            match part {
                b"noload" | b"norecovery" => noload = true,
                b"errors=continue" | b"errors=remount-ro" | b"errors=panic" => {}
                b"data=ordered" | b"data=writeback" | b"data=journal" => {}
                b"acl" | b"noacl" | b"user_xattr" | b"nouser_xattr" => {}
                b"barrier" | b"nobarrier" | b"barrier=0" | b"barrier=1" => {}
                b"discard" | b"nodiscard" | b"init_itable" | b"noinit_itable" => {}
                b"delalloc" | b"nodelalloc" | b"auto_da_alloc" | b"noauto_da_alloc" => {}
                b"journal_checksum" | b"nojournal_checksum" | b"i_version" => {}
                _ if part.starts_with(b"commit=")
                    || part.starts_with(b"init_itable=")
                    || part.starts_with(b"stripe=")
                    || part.starts_with(b"inode_readahead_blks=")
                    || part.starts_with(b"max_batch_time=")
                    || part.starts_with(b"min_batch_time=") => {}
                _ => return Err(EINVAL),
            }
        }
        Ok(noload)
    }

    /// Verify that a superblock's RO-compat feature flags permit read-write mounting.
    fn check_rw_compat(disk: &SuperBlockDisk, bdev: Bdev) -> ModResult<()> {
        if bdev.is_ro() {
            return Err(EROFS);
        }
        if disk.feature_ro_compat & ro_compat::READONLY != 0 {
            return Err(EROFS);
        }
        if disk.feature_ro_compat & !ro_compat::SUPP_RW != 0 {
            return Err(EROFS);
        }
        Ok(())
    }

    /// Persist a live kernel inode's current VFS + `InodeMeta` state to the inode table.
    fn persist_inode(
        esb: &Ext4Sb,
        inode: Inode,
        ei: &Ext4Inode,
        meta: &InodeMeta,
        tx: Option<&TxHandle>,
    ) -> ModResult<()> {
        let (atime, mtime, ctime) = inode.times();
        let disk = InodeDisk {
            mode: inode.mode(),
            uid: inode.uid(),
            gid: inode.gid(),
            size: meta.size,
            nlink: inode.nlink(),
            blocks_512: meta.blocks_512,
            flags: meta.flags,
            generation: ei.generation,
            file_acl: meta.file_acl,
            atime,
            mtime,
            ctime,
            dtime: meta.dtime,
            rdev: inode.rdev(),
            extra_isize: ei.extra_isize,
            i_block: meta.i_block,
        };
        esb.write_raw_inode_disk(ei.ino, &disk, &meta.ibody_xattr, tx)
    }

    /// Load or look up inode `ino` in `sb`'s icache (Linux `ext4_iget`).
    fn ext4_iget(sb: Sb, esb: &Ext4Sb, ino: u32) -> ModResult<OwnedInode> {
        if ino == 0 || ino > esb.inodes_count {
            return Err(ENOENT);
        }
        if let Some(existing) = sb.icache_lookup_ino(u64::from(ino)) {
            return Ok(existing);
        }

        let raw = esb.read_raw_inode(ino)?;
        let disk = {
            let st = esb.state.lock();
            InodeDisk::parse(&st.disk, ino, &raw)?
        };
        if disk.mode == 0 || disk.nlink == 0 {
            return Err(ESTALE);
        }

        let xattr_start = 128 + usize::from(disk.extra_isize);
        let ibody_xattr = if xattr_start < raw.len() {
            hk_mod::try_to_vec(&raw[xattr_start..])?
        } else {
            Vec::new()
        };

        let ftype = disk.mode & S_IFMT;
        let is_reg = ftype == S_IFREG;
        let meta = InodeMeta::from_disk(&disk, ibody_xattr);
        let priv_data = hk_mod::try_box(Ext4Inode {
            ino,
            generation: disk.generation,
            extra_isize: disk.extra_isize,
            meta: SleepMutex::try_new(meta, INODE_LOCK_CLASS)?,
        })?;
        let cand = sb.new_inode(
            u64::from(ino),
            disk.mode,
            disk.uid,
            disk.gid,
            disk.size,
            disk.rdev,
            disk.generation,
            disk.mtime,
            Some(priv_data),
            is_reg,
            false,
        )?;

        let i = cand.as_inode();
        i.set_nlink(disk.nlink);
        i.set_times_raw(Some(disk.atime), Some(disk.mtime), Some(disk.ctime));

        let want = u64::from(ino);
        sb.icache_iget5(want, |existing| existing.ino() == want, cand)
    }

    /// Initialize the `Journal` attached to `esb` if `HAS_JOURNAL` is set.
    fn init_journal(esb: &Ext4Sb, journal_inum: u32) -> ModResult<Journal> {
        let raw = esb.read_raw_inode(journal_inum)?;
        let j_disk = {
            let st = esb.state.lock();
            InodeDisk::parse(&st.disk, journal_inum, &raw)?
        };
        let j_blocks = j_disk.size / u64::from(esb.block_size);
        if j_blocks < 2 || j_blocks > esb.blocks_count {
            return Err(EFSCORRUPTED);
        }
        let j_ei = Ext4Inode::from_disk_ro(journal_inum, &j_disk)?;
        Journal::init_inode(esb.bdev, esb.block_size, j_blocks, |jblk| {
            extents::map_block_ro_meta(esb, &j_ei, jblk)
                .ok()
                .flatten()
                .unwrap_or(0)
        })
    }

    // ============================================================================
    // Superblock operations
    // ============================================================================

    fn ext4_fill_super(sb: Sb, opts: &[u8]) -> ModResult<()> {
        let noload = parse_mount_opts(opts)?;
        let want_ro = sb.rdonly();
        let bdev = sb.bdev().ok_or(EINVAL)?;
        if sb.set_blocksize(1024) == 0 {
            return Err(EINVAL);
        }
        let sb_bh = bdev.bread(1, 1024)?;
        let mut raw_sb = hk_mod::try_vec(1024, 0u8)?;
        sb_bh.read_data(0, &mut raw_sb);
        drop(sb_bh);

        let disk = SuperBlockDisk::parse(&raw_sb)?;
        let dev_blocks = bdev.size() / u64::from(disk.block_size);
        if disk.blocks_count > dev_blocks {
            return Err(EFSCORRUPTED);
        }
        if !want_ro {
            check_rw_compat(&disk, bdev)?;
            if noload && disk.has_journal() {
                return Err(EINVAL);
            }
        }
        if disk.block_size != 1024 && sb.set_blocksize(disk.block_size) == 0 {
            return Err(EINVAL);
        }
        sb.set_maxbytes((1u64 << 44) - 1);

        let groups = load_group_descs(bdev, &disk)?;
        let block_size = disk.block_size;
        let blocks_count = disk.blocks_count;
        let inodes_count = disk.inodes_count;
        let inodes_per_group = disk.inodes_per_group;
        let inode_size = disk.inode_size;
        let csum_seed = disk.csum_seed;
        let hash_seed = disk.hash_seed;
        let has_metadata_csum = disk.has_metadata_csum();
        let has_filetype = disk.has_filetype();
        let journal_inum = disk.has_journal().then_some(disk.journal_inum);

        let state = SleepMutex::try_new(
            SbState {
                disk,
                groups,
                orphans: Vec::new(),
            },
            SB_LOCK_CLASS,
        )?;
        let mut esb = hk_mod::try_box(Ext4Sb {
            bdev,
            block_size,
            blocks_count,
            inodes_count,
            inodes_per_group,
            inode_size,
            csum_seed,
            hash_seed,
            has_metadata_csum,
            has_filetype,
            rdonly: AtomicBool::new(want_ro),
            noload,
            journal: None,
            state,
        })?;

        if let Some(j_ino) = journal_inum {
            let j = init_journal(&esb, j_ino)?;
            if !want_ro {
                let was_dirty = j.is_dirty();
                j.load(false)?;
                if was_dirty {
                    esb.reload_sb_and_groups()?;
                }
            } else if !noload && j.is_dirty() {
                if bdev.is_ro() {
                    return Err(EROFS);
                }
                j.load(false)?;
                esb.reload_sb_and_groups()?;
            }
            esb.journal = Some(j);
        }

        sb.set_data(esb)?;

        let esb_ref = sb_data(sb)?;
        let root = ext4_iget(sb, esb_ref, EXT4_ROOT_INO)?;
        if root.as_inode().mode() & S_IFMT != S_IFDIR {
            return Err(EFSCORRUPTED);
        }
        sb.set_root(root)?;

        if !want_ro {
            orphan::cleanup_orphans(esb_ref, sb)?;
            let tx = esb_ref.start_tx()?;
            let mut st = esb_ref.state.lock();
            write_superblock_locked(esb_ref, &mut st, false, tx.as_ref())?;
            drop(st);
            if let Some(h) = tx {
                h.stop()?;
            }
        }
        Ok(())
    }

    fn ext4_put_super(sb: Sb) {
        let Ok(esb) = sb_data(sb) else {
            return;
        };
        if !esb.is_rdonly() {
            if let Some(j) = &esb.journal {
                let _ = j.force_commit();
            }
            {
                let mut st = esb.state.lock();
                let _ = write_superblock_locked(esb, &mut st, true, None);
            }
            let _ = esb.bdev.sync();
            let _ = esb.bdev.issue_flush();
        }
        // Explicitly destroy the journal while `s_bdev_file` is guaranteed open
        // (before `kill_block_super` drops `s_bdev_file`).
        if let Some(j) = &esb.journal {
            j.destroy_now();
        }
    }

    fn ext4_sync_fs(sb: Sb, wait: bool) -> ModResult<()> {
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Ok(());
        }
        if let Some(j) = &esb.journal {
            j.force_commit()?;
        }
        if wait {
            esb.bdev.sync()?;
            esb.bdev.issue_flush()?;
        }
        Ok(())
    }

    fn ext4_statfs(sb: Sb) -> ModResult<HkStatFs> {
        let esb = sb_data(sb)?;
        let st = esb.state.lock();
        let bs = u64::from(esb.block_size);
        let bavail = st
            .disk
            .free_blocks_count
            .saturating_sub(st.disk.r_blocks_count);
        Ok(HkStatFs {
            f_type: EXT4_SUPER_MAGIC,
            f_bsize: bs,
            f_blocks: st.disk.blocks_count,
            f_bfree: st.disk.free_blocks_count,
            f_bavail: bavail,
            f_files: u64::from(st.disk.inodes_count),
            f_ffree: u64::from(st.disk.free_inodes_count),
            f_namelen: 255,
            f_frsize: bs,
        })
    }

    fn ext4_remount(sb: Sb, ro: bool, opts: &[u8]) -> ModResult<()> {
        let noload = parse_mount_opts(opts)?;
        let esb = sb_data(sb)?;
        let was_ro = esb.is_rdonly();
        if was_ro && !ro {
            // Transition `ro -> rw`.
            {
                let st = esb.state.lock();
                check_rw_compat(&st.disk, esb.bdev)?;
                if (noload || esb.noload) && st.disk.has_journal() {
                    return Err(EINVAL);
                }
            }
            if let Some(j) = &esb.journal {
                let was_dirty = j.is_dirty();
                j.load(false)?;
                if was_dirty {
                    esb.reload_sb_and_groups()?;
                }
            }
            esb.rdonly.store(false, Ordering::Release);
            let rw_res = (|| -> ModResult<()> {
                orphan::cleanup_orphans(esb, sb)?;
                let tx = esb.start_tx()?;
                let mut st = esb.state.lock();
                write_superblock_locked(esb, &mut st, false, tx.as_ref())?;
                drop(st);
                if let Some(h) = tx {
                    h.stop()?;
                }
                Ok(())
            })();
            if let Err(e) = rw_res {
                esb.rdonly.store(true, Ordering::Release);
                return Err(e);
            }
        } else if !was_ro && ro {
            // Transition `rw -> ro`.
            sb.sync_filesystem()?;
            if let Some(j) = &esb.journal {
                j.force_commit()?;
            }
            {
                let mut st = esb.state.lock();
                write_superblock_locked(esb, &mut st, true, None)?;
            }
            esb.bdev.sync()?;
            esb.bdev.issue_flush()?;
            esb.rdonly.store(true, Ordering::Release);
        }
        Ok(())
    }

    fn ext4_show_options(sb: Sb, out: &mut OptionsEmitter) {
        if let Ok(esb) = sb_data(sb)
            && esb.noload
        {
            out.emit(",noload");
        }
    }

    // ============================================================================
    // Inode writeback & eviction
    // ============================================================================

    fn ext4_write_inode(inode: Inode, _sync: bool) -> ModResult<()> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Ok(());
        }
        let ei = inode_data(inode)?;
        let tx = esb.start_tx()?;
        let mut meta = ei.meta.lock();
        if inode.is_file() {
            meta.size = inode.size();
        }
        let r = persist_inode(esb, inode, ei, &meta, tx.as_ref());
        drop(meta);
        if let Some(h) = tx {
            h.stop()?;
        }
        r
    }

    fn ext4_evict_inode(inode: Inode) {
        inode.truncate_pagecache(0);
        if inode.nlink() != 0 {
            return;
        }
        let sb = inode.sb();
        let (Ok(esb), Ok(ei)) = (sb_data(sb), inode_data(inode)) else {
            return;
        };
        if esb.is_rdonly() {
            return;
        }
        let Ok(tx) = esb.start_tx() else {
            return;
        };
        {
            let mut meta = ei.meta.lock();
            let _ = orphan::orphan_del(esb, ei.ino, &mut meta, tx.as_ref());
            let _ =
                extents::truncate_blocks(esb, sb, ei.ino, ei.generation, &mut meta, 0, tx.as_ref());
            if meta.file_acl != 0 {
                let old = meta.file_acl;
                meta.file_acl = 0;
                let _ = xattr::release_file_acl(esb, sb, old, tx.as_ref());
            }
            meta.size = 0;
            meta.blocks_512 = 0;
            meta.dtime = current_time().sec.max(0) as u32;
            let _ = persist_inode(esb, inode, ei, &meta, tx.as_ref());
        }
        let _ = balloc::free_inode(esb, ei.ino, inode.is_dir(), tx.as_ref());
        if let Some(h) = tx {
            let _ = h.stop();
        }
    }

    // ============================================================================
    // Directory lookup & readdir
    // ============================================================================

    fn ext4_lookup(dir_i: Inode, name: &[u8], _flags: u32) -> ModResult<Found> {
        let sb = dir_i.sb();
        let esb = sb_data(sb)?;
        let ed = inode_data(dir_i)?;
        let child_ino = {
            let meta = ed.meta.lock();
            dir::lookup(esb, ed.ino, ed.generation, &meta, name)?
        };
        match child_ino {
            Some(ino) => Ok(Found::some(ext4_iget(sb, esb, ino)?)),
            None => Ok(Found::none()),
        }
    }

    fn ext4_readdir(file: File, ctx: &mut DirCtx) -> ModResult<()> {
        let dir_i = file.inode().ok_or(EIO)?;
        let sb = dir_i.sb();
        let esb = sb_data(sb)?;
        let ed = inode_data(dir_i)?;
        let meta = ed.meta.lock();
        dir::readdir(esb, ed.ino, ed.generation, &meta, ctx)
    }

    // ============================================================================
    // Namespace mutations: create, mkdir, mknod, symlink, link, unlink, rmdir, rename
    // ============================================================================

    /// Validate a new directory entry name.
    fn check_name(name: &[u8]) -> ModResult<()> {
        if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
            return Err(EINVAL);
        }
        if name.len() > 255 {
            return Err(ENAMETOOLONG);
        }
        Ok(())
    }

    /// Allocate and attach a new inode + directory entry inside `dir_i`.
    fn create_child(
        dir_i: Inode,
        name: &[u8],
        mode: u16,
        rdev: u64,
        symlink_target: Option<&[u8]>,
    ) -> ModResult<OwnedInode> {
        check_name(name)?;
        let sb = dir_i.sb();
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        let ed = inode_data(dir_i)?;
        let ftype = mode & S_IFMT;
        let is_dir = ftype == S_IFDIR;
        let is_reg = ftype == S_IFREG;

        let tx = esb.start_tx()?;
        let res = (|| -> ModResult<OwnedInode> {
            {
                let dmeta = ed.meta.lock();
                if dir::lookup(esb, ed.ino, ed.generation, &dmeta, name)?.is_some() {
                    return Err(EEXIST);
                }
            }

            let new_ino = balloc::alloc_inode(esb, esb.inode_group(ed.ino), is_dir, tx.as_ref())?;
            let now = current_time();
            let generation = ((now.sec as u32) ^ (now.nsec as u32) ^ new_ino).max(1);
            let extra_isize = if esb.inode_size > 128 {
                32u16.min(esb.inode_size - 128)
            } else {
                0
            };
            let ibody_len =
                usize::from(esb.inode_size).saturating_sub(128 + usize::from(extra_isize));
            let ibody_xattr = match hk_mod::try_vec(ibody_len, 0u8) {
                Ok(v) => v,
                Err(e) => {
                    let _ = balloc::free_inode(esb, new_ino, is_dir, tx.as_ref());
                    return Err(e);
                }
            };

            let mut meta = InodeMeta {
                mode,
                size: 0,
                blocks_512: 0,
                flags: 0,
                file_acl: 0,
                i_block: [0u8; 60],
                ibody_xattr,
                dtime: 0,
                in_orphan: false,
            };

            let init_res = (|| -> ModResult<()> {
                if is_reg || is_dir {
                    meta.flags = iflags::EXTENTS;
                    extents::init_root_extent_header(&mut meta.i_block);
                    if is_dir {
                        dir::init_new_dir_block(
                            esb,
                            sb,
                            new_ino,
                            generation,
                            ed.ino,
                            &mut meta,
                            tx.as_ref(),
                        )?;
                    }
                } else if let Some(target) = symlink_target {
                    meta.size = target.len() as u64;
                    if target.len() <= 60 {
                        meta.i_block[..target.len()].copy_from_slice(target);
                    } else {
                        meta.flags = iflags::EXTENTS;
                        extents::init_root_extent_header(&mut meta.i_block);
                        let bs = esb.block_size as usize;
                        let mut blk = hk_mod::try_vec(bs, 0u8)?;
                        let mut off = 0usize;
                        let mut lblk = 0u64;
                        while off < target.len() {
                            let (Some(pblk), _) = extents::map_block_rw(
                                esb,
                                sb,
                                new_ino,
                                generation,
                                &mut meta,
                                lblk,
                                true,
                                tx.as_ref(),
                            )?
                            else {
                                return Err(EFSCORRUPTED);
                            };
                            blk.fill(0);
                            let n = (target.len() - off).min(bs);
                            blk[..n].copy_from_slice(&target[off..off + n]);
                            write_meta_block(esb, pblk, &blk, tx.as_ref())?;
                            off += n;
                            lblk += 1;
                        }
                    }
                } else if ftype == S_IFCHR || ftype == S_IFBLK {
                    crate::ondisk::encode_rdev(rdev, &mut meta.i_block);
                }
                Ok(())
            })();

            if let Err(e) = init_res {
                let _ = extents::truncate_blocks(
                    esb,
                    sb,
                    new_ino,
                    generation,
                    &mut meta,
                    0,
                    tx.as_ref(),
                );
                let _ = balloc::free_inode(esb, new_ino, is_dir, tx.as_ref());
                return Err(e);
            }

            let uid = current_fsuid();
            let (gid, final_mode) = if dir_i.mode() & S_ISGID != 0 {
                let m = if is_dir { mode | S_ISGID } else { mode };
                (dir_i.gid(), m)
            } else {
                (current_fsgid(), mode)
            };
            meta.mode = final_mode;
            let init_size = meta.size;
            let init_nlink = if is_dir { 2 } else { 1 };

            let mutex = match SleepMutex::try_new(meta, INODE_LOCK_CLASS) {
                Ok(m) => m,
                Err(e) => {
                    let _ = balloc::free_inode(esb, new_ino, is_dir, tx.as_ref());
                    return Err(e);
                }
            };
            let priv_data = match hk_mod::try_box(Ext4Inode {
                ino: new_ino,
                generation,
                extra_isize,
                meta: mutex,
            }) {
                Ok(b) => b,
                Err(e) => {
                    let _ = balloc::free_inode(esb, new_ino, is_dir, tx.as_ref());
                    return Err(e);
                }
            };
            let child = match sb.new_inode(
                u64::from(new_ino),
                final_mode,
                uid,
                gid,
                init_size,
                rdev,
                generation,
                now,
                Some(priv_data),
                is_reg,
                false,
            ) {
                Ok(c) => c,
                Err(e) => {
                    let _ = balloc::free_inode(esb, new_ino, is_dir, tx.as_ref());
                    return Err(e);
                }
            };
            let ci = child.as_inode();
            ci.set_nlink(init_nlink);
            ci.set_times_raw(Some(now), Some(now), Some(now));

            {
                let cei = inode_data(ci)?;
                let cmeta = cei.meta.lock();
                if let Err(e) = persist_inode(esb, ci, cei, &cmeta, tx.as_ref()) {
                    drop(cmeta);
                    ci.set_nlink(0);
                    return Err(e);
                }
            }

            {
                let mut dmeta = ed.meta.lock();
                if let Err(e) = dir::add_entry(
                    esb,
                    sb,
                    ed.ino,
                    ed.generation,
                    &mut dmeta,
                    name,
                    new_ino,
                    ft::from_mode(final_mode),
                    tx.as_ref(),
                ) {
                    drop(dmeta);
                    ci.set_nlink(0);
                    return Err(e);
                }
                if is_dir {
                    dir_i.inc_nlink();
                }
                dir_i.set_size(dmeta.size);
                dir_i.set_times_raw(None, Some(now), Some(now));
                persist_inode(esb, dir_i, ed, &dmeta, tx.as_ref())?;
            }

            ci.icache_insert(u64::from(new_ino));
            Ok(child)
        })();

        if let Some(h) = tx {
            h.stop()?;
        }
        res
    }

    fn ext4_create(dir_i: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
        create_child(dir_i, name, S_IFREG | (mode & 0o7777), 0, None)
    }

    fn ext4_mkdir(dir_i: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
        create_child(dir_i, name, S_IFDIR | (mode & 0o7777), 0, None)
    }

    fn ext4_mknod(dir_i: Inode, name: &[u8], mode: u16, rdev: u64) -> ModResult<OwnedInode> {
        create_child(dir_i, name, mode, rdev, None)
    }

    fn ext4_symlink(dir_i: Inode, name: &[u8], target: &[u8]) -> ModResult<OwnedInode> {
        if target.is_empty() {
            Err(ENOENT)
        } else if target.len() > 4095 {
            Err(ENAMETOOLONG)
        } else {
            create_child(dir_i, name, S_IFLNK | 0o777, 0, Some(target))
        }
    }

    fn ext4_link(dir_i: Inode, name: &[u8], target: Inode) -> ModResult<()> {
        check_name(name)?;
        if target.is_dir() {
            return Err(EPERM);
        }
        if target.nlink() >= 65000 {
            return Err(EMLINK);
        }
        let sb = dir_i.sb();
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        let ed = inode_data(dir_i)?;
        let et = inode_data(target)?;
        let now = current_time();
        let tx = esb.start_tx()?;
        let r = (|| -> ModResult<()> {
            {
                let mut dmeta = ed.meta.lock();
                if dir::lookup(esb, ed.ino, ed.generation, &dmeta, name)?.is_some() {
                    return Err(EEXIST);
                }
                dir::add_entry(
                    esb,
                    sb,
                    ed.ino,
                    ed.generation,
                    &mut dmeta,
                    name,
                    et.ino,
                    ft::from_mode(target.mode()),
                    tx.as_ref(),
                )?;
                dir_i.set_size(dmeta.size);
                dir_i.set_times_raw(None, Some(now), Some(now));
                persist_inode(esb, dir_i, ed, &dmeta, tx.as_ref())?;
            }
            {
                let tmeta = et.meta.lock();
                target.inc_nlink();
                target.set_times_raw(None, None, Some(now));
                persist_inode(esb, target, et, &tmeta, tx.as_ref())?;
            }
            Ok(())
        })();
        if let Some(h) = tx {
            h.stop()?;
        }
        r
    }

    fn ext4_unlink(dir_i: Inode, name: &[u8], dentry: Dentry) -> ModResult<()> {
        let sb = dir_i.sb();
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        let ed = inode_data(dir_i)?;
        let now = current_time();
        let tx = esb.start_tx()?;
        let r = (|| -> ModResult<()> {
            let child_ino = {
                let mut dmeta = ed.meta.lock();
                let ino = dir::remove_entry(
                    esb,
                    sb,
                    ed.ino,
                    ed.generation,
                    &mut dmeta,
                    name,
                    tx.as_ref(),
                )?;
                dir_i.set_size(dmeta.size);
                dir_i.set_times_raw(None, Some(now), Some(now));
                persist_inode(esb, dir_i, ed, &dmeta, tx.as_ref())?;
                ino
            };
            let child_owned = match dentry.inode() {
                Some(i) => i,
                None => ext4_iget(sb, esb, child_ino)?,
            };
            let ci = child_owned.as_inode();
            let cei = inode_data(ci)?;
            let mut cmeta = cei.meta.lock();
            ci.dec_nlink();
            ci.set_times_raw(None, None, Some(now));
            if ci.nlink() == 0 {
                orphan::orphan_add(esb, cei.ino, &mut cmeta, tx.as_ref())?;
            }
            persist_inode(esb, ci, cei, &cmeta, tx.as_ref())
        })();
        if let Some(h) = tx {
            h.stop()?;
        }
        r
    }

    fn ext4_rmdir(dir_i: Inode, name: &[u8], dentry: Dentry) -> ModResult<()> {
        let sb = dir_i.sb();
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        let ed = inode_data(dir_i)?;
        let target_owned = match dentry.inode() {
            Some(i) => i,
            None => {
                let ino = {
                    let dmeta = ed.meta.lock();
                    dir::lookup(esb, ed.ino, ed.generation, &dmeta, name)?.ok_or(ENOENT)?
                };
                ext4_iget(sb, esb, ino)?
            }
        };
        let ti = target_owned.as_inode();
        if !ti.is_dir() {
            return Err(ENOTDIR);
        }
        let tei = inode_data(ti)?;
        {
            let tmeta = tei.meta.lock();
            if !dir::is_empty(esb, tei.ino, tei.generation, &tmeta)? {
                return Err(ENOTEMPTY);
            }
        }

        let now = current_time();
        let tx = esb.start_tx()?;
        let r = (|| -> ModResult<()> {
            {
                let mut dmeta = ed.meta.lock();
                let _ = dir::remove_entry(
                    esb,
                    sb,
                    ed.ino,
                    ed.generation,
                    &mut dmeta,
                    name,
                    tx.as_ref(),
                )?;
                dir_i.dec_nlink();
                dir_i.set_size(dmeta.size);
                dir_i.set_times_raw(None, Some(now), Some(now));
                persist_inode(esb, dir_i, ed, &dmeta, tx.as_ref())?;
            }
            {
                let mut tmeta = tei.meta.lock();
                ti.set_nlink(0);
                ti.set_times_raw(None, None, Some(now));
                orphan::orphan_add(esb, tei.ino, &mut tmeta, tx.as_ref())?;
                persist_inode(esb, ti, tei, &tmeta, tx.as_ref())?;
            }
            Ok(())
        })();
        if let Some(h) = tx {
            h.stop()?;
        }
        r
    }

    fn ext4_rename(
        old_dir: Inode,
        old_name: &[u8],
        new_dir: Inode,
        new_name: &[u8],
        flags: u32,
    ) -> ModResult<()> {
        let noreplace = flags & RENAME_NOREPLACE != 0;
        let exchange = flags & RENAME_EXCHANGE != 0;
        if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE) != 0 || (noreplace && exchange) {
            return Err(EINVAL);
        }
        check_name(old_name)?;
        check_name(new_name)?;

        let sb = old_dir.sb();
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        let od = inode_data(old_dir)?;
        let nd = inode_data(new_dir)?;
        let same_dir = od.ino == nd.ino;

        let src_ino = {
            let m = od.meta.lock();
            dir::lookup(esb, od.ino, od.generation, &m, old_name)?.ok_or(ENOENT)?
        };
        if same_dir && old_name == new_name {
            return if noreplace { Err(EEXIST) } else { Ok(()) };
        }
        let dst_ino = {
            let m = nd.meta.lock();
            dir::lookup(esb, nd.ino, nd.generation, &m, new_name)?
        };

        let src_owned = ext4_iget(sb, esb, src_ino)?;
        let src_i = src_owned.as_inode();
        let src_e = inode_data(src_i)?;
        let now = current_time();

        if exchange {
            let d_ino = dst_ino.ok_or(ENOENT)?;
            let dst_owned = ext4_iget(sb, esb, d_ino)?;
            let dst_i = dst_owned.as_inode();
            let dst_e = inode_data(dst_i)?;
            let src_ft = ft::from_mode(src_i.mode());
            let dst_ft = ft::from_mode(dst_i.mode());

            let tx = esb.start_tx()?;
            let r = (|| -> ModResult<()> {
                {
                    let mut om = od.meta.lock();
                    let _ = dir::replace_entry(
                        esb,
                        sb,
                        od.ino,
                        od.generation,
                        &mut om,
                        old_name,
                        d_ino,
                        dst_ft,
                        tx.as_ref(),
                    )?;
                    if !same_dir {
                        if src_i.is_dir() && !dst_i.is_dir() {
                            old_dir.dec_nlink();
                        } else if !src_i.is_dir() && dst_i.is_dir() {
                            old_dir.inc_nlink();
                        }
                    }
                    old_dir.set_size(om.size);
                    old_dir.set_times_raw(None, Some(now), Some(now));
                    persist_inode(esb, old_dir, od, &om, tx.as_ref())?;
                }
                {
                    let mut nm = nd.meta.lock();
                    let _ = dir::replace_entry(
                        esb,
                        sb,
                        nd.ino,
                        nd.generation,
                        &mut nm,
                        new_name,
                        src_ino,
                        src_ft,
                        tx.as_ref(),
                    )?;
                    if !same_dir {
                        if src_i.is_dir() && !dst_i.is_dir() {
                            new_dir.inc_nlink();
                        } else if !src_i.is_dir() && dst_i.is_dir() {
                            new_dir.dec_nlink();
                        }
                    }
                    new_dir.set_size(nm.size);
                    new_dir.set_times_raw(None, Some(now), Some(now));
                    persist_inode(esb, new_dir, nd, &nm, tx.as_ref())?;
                }
                if !same_dir && src_i.is_dir() {
                    let mut sm = src_e.meta.lock();
                    dir::update_dotdot(
                        esb,
                        sb,
                        src_e.ino,
                        src_e.generation,
                        &mut sm,
                        nd.ino,
                        tx.as_ref(),
                    )?;
                    src_i.set_times_raw(None, None, Some(now));
                    persist_inode(esb, src_i, src_e, &sm, tx.as_ref())?;
                }
                if !same_dir && dst_i.is_dir() {
                    let mut dm = dst_e.meta.lock();
                    dir::update_dotdot(
                        esb,
                        sb,
                        dst_e.ino,
                        dst_e.generation,
                        &mut dm,
                        od.ino,
                        tx.as_ref(),
                    )?;
                    dst_i.set_times_raw(None, None, Some(now));
                    persist_inode(esb, dst_i, dst_e, &dm, tx.as_ref())?;
                }
                Ok(())
            })();
            if let Some(h) = tx {
                h.stop()?;
            }
            return r;
        }

        // Standard rename (possibly overwriting `dst_ino`).
        if noreplace && dst_ino.is_some() {
            return Err(EEXIST);
        }
        if dst_ino == Some(src_ino) {
            return Ok(());
        }

        let dst_owned = if let Some(d_ino) = dst_ino {
            let d = ext4_iget(sb, esb, d_ino)?;
            let di = d.as_inode();
            if src_i.is_dir() && !di.is_dir() {
                return Err(ENOTDIR);
            }
            if !src_i.is_dir() && di.is_dir() {
                return Err(EISDIR);
            }
            if di.is_dir() {
                let de = inode_data(di)?;
                let dm = de.meta.lock();
                if !dir::is_empty(esb, de.ino, de.generation, &dm)? {
                    return Err(ENOTEMPTY);
                }
            }
            Some(d)
        } else {
            None
        };

        let src_ft = ft::from_mode(src_i.mode());
        let tx = esb.start_tx()?;
        let r = (|| -> ModResult<()> {
            // 1. Place `src_ino` at `(new_dir, new_name)`.
            {
                let mut nm = nd.meta.lock();
                if dst_owned.is_some() {
                    let _ = dir::replace_entry(
                        esb,
                        sb,
                        nd.ino,
                        nd.generation,
                        &mut nm,
                        new_name,
                        src_ino,
                        src_ft,
                        tx.as_ref(),
                    )?;
                } else {
                    dir::add_entry(
                        esb,
                        sb,
                        nd.ino,
                        nd.generation,
                        &mut nm,
                        new_name,
                        src_ino,
                        src_ft,
                        tx.as_ref(),
                    )?;
                }
                if src_i.is_dir() && !same_dir && dst_owned.is_none() {
                    new_dir.inc_nlink();
                }
                new_dir.set_size(nm.size);
                new_dir.set_times_raw(None, Some(now), Some(now));
                persist_inode(esb, new_dir, nd, &nm, tx.as_ref())?;
            }
            // 2. Remove `old_name` from `old_dir`.
            {
                let mut om = od.meta.lock();
                let _ = dir::remove_entry(
                    esb,
                    sb,
                    od.ino,
                    od.generation,
                    &mut om,
                    old_name,
                    tx.as_ref(),
                )?;
                if src_i.is_dir() && !same_dir {
                    old_dir.dec_nlink();
                }
                old_dir.set_size(om.size);
                old_dir.set_times_raw(None, Some(now), Some(now));
                persist_inode(esb, old_dir, od, &om, tx.as_ref())?;
            }
            // 3. Update `..` if moving a directory across parents.
            if src_i.is_dir() && !same_dir {
                let mut sm = src_e.meta.lock();
                dir::update_dotdot(
                    esb,
                    sb,
                    src_e.ino,
                    src_e.generation,
                    &mut sm,
                    nd.ino,
                    tx.as_ref(),
                )?;
                src_i.set_times_raw(None, None, Some(now));
                persist_inode(esb, src_i, src_e, &sm, tx.as_ref())?;
            } else {
                let sm = src_e.meta.lock();
                src_i.set_times_raw(None, None, Some(now));
                persist_inode(esb, src_i, src_e, &sm, tx.as_ref())?;
            }
            // 4. Drop link count (and add to orphan list if 0) on overwritten target.
            if let Some(d_owned) = dst_owned {
                let di = d_owned.as_inode();
                let de = inode_data(di)?;
                let mut dm = de.meta.lock();
                if di.is_dir() {
                    di.set_nlink(0);
                } else {
                    di.dec_nlink();
                }
                di.set_times_raw(None, None, Some(now));
                if di.nlink() == 0 {
                    orphan::orphan_add(esb, de.ino, &mut dm, tx.as_ref())?;
                }
                persist_inode(esb, di, de, &dm, tx.as_ref())?;
            }
            Ok(())
        })();
        if let Some(h) = tx {
            h.stop()?;
        }
        r
    }

    // ============================================================================
    // File I/O: readlink, get_block, pre_write, post_write, read_inline_page,
    // truncate, fallocate, fsync
    // ============================================================================

    fn ext4_readlink(inode: Inode, out: &mut [u8]) -> ModResult<usize> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        let meta = ei.meta.lock();
        if meta.mode & S_IFMT != S_IFLNK {
            return Err(EINVAL);
        }
        let target_len = usize::try_from(meta.size).map_err(|_| ENAMETOOLONG)?;
        if target_len == 0 {
            return Ok(0);
        }
        let copy_len = target_len.min(out.len());
        if meta.has_inline_data() {
            let data = xattr::read_inline_bytes_locked(esb, &meta)?;
            let n = copy_len.min(data.len());
            out[..n].copy_from_slice(&data[..n]);
            return Ok(n);
        }
        if !meta.uses_extents() && meta.blocks_512 == 0 && target_len <= 60 {
            out[..copy_len].copy_from_slice(&meta.i_block[..copy_len]);
            return Ok(copy_len);
        }
        let bs = esb.block_size as usize;
        let mut copied = 0usize;
        let mut lblk = 0u64;
        while copied < copy_len {
            let chunk = (copy_len - copied).min(bs);
            if let Some(pblk) =
                extents::map_block_ro_locked(esb, ei.ino, ei.generation, &meta, lblk)?
            {
                let bh = esb.bread(pblk)?;
                bh.read_data(0, &mut out[copied..copied + chunk]);
            } else {
                out[copied..copied + chunk].fill(0);
            }
            copied += chunk;
            lblk += 1;
        }
        Ok(copied)
    }

    fn ext4_pre_write(inode: Inode, _pos: u64, _len: usize) -> ModResult<()> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        let needs_convert = ei.meta.lock().has_inline_data();
        if !needs_convert {
            return Ok(());
        }
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        let tx = esb.start_tx()?;
        let r = {
            let mut meta = ei.meta.lock();
            if meta.has_inline_data() {
                extents::convert_inline_file(esb, sb, ei.ino, &mut meta, tx.as_ref())?;
                persist_inode(esb, inode, ei, &meta, tx.as_ref())?;
            }
            Ok(())
        };
        if let Some(h) = tx {
            h.stop()?;
        }
        r
    }

    fn ext4_get_block(inode: Inode, iblock: u64, bh: MapBh, create: bool) -> ModResult<()> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        if !create {
            let meta = ei.meta.lock();
            // Inline files are served by `read_inline_page`; return EOPNOTSUPP so
            // `direct_io::direct_read` falls back to buffered `filemap::read_iter`.
            if meta.has_inline_data() {
                return Err(EOPNOTSUPP);
            }
            if let Some(pblk) =
                extents::map_block_ro_locked(esb, ei.ino, ei.generation, &meta, iblock)?
            {
                bh.map(sb, pblk, false)?;
            }
            return Ok(());
        }
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        let tx = esb.start_tx()?;
        let r = (|| -> ModResult<()> {
            let mut meta = ei.meta.lock();
            let (mapped, is_new) = extents::map_block_rw(
                esb,
                sb,
                ei.ino,
                ei.generation,
                &mut meta,
                iblock,
                true,
                tx.as_ref(),
            )?;
            if let Some(pblk) = mapped {
                if is_new {
                    persist_inode(esb, inode, ei, &meta, tx.as_ref())?;
                }
                bh.map(sb, pblk, is_new)?;
            }
            Ok(())
        })();
        if let Some(h) = tx {
            h.stop()?;
        }
        r
    }

    fn ext4_post_write(inode: Inode, _start: u64, end: u64, is_dio: bool) -> ModResult<()> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        if is_dio && end > inode.size() {
            inode.set_size(end);
        }
        let cur_size = inode.size();
        let now = current_time();
        inode.set_times_raw(None, Some(now), Some(now));
        {
            let mut meta = ei.meta.lock();
            if cur_size > meta.size {
                meta.size = cur_size;
            }
        }
        inode.mark_dirty();
        if inode.is_sync() {
            let tx = esb.start_tx()?;
            {
                let meta = ei.meta.lock();
                persist_inode(esb, inode, ei, &meta, tx.as_ref())?;
            }
            if let Some(h) = tx {
                h.stop()?;
            }
        }
        Ok(())
    }

    fn ext4_read_inline_page(inode: Inode, index: u64, page: &mut [u8]) -> ModResult<bool> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        let meta = ei.meta.lock();
        if !meta.has_inline_data() {
            return Ok(false);
        }
        if index > 0 {
            return Ok(true);
        }
        let data = xattr::read_inline_bytes_locked(esb, &meta)?;
        let n = (meta.size as usize).min(data.len()).min(page.len());
        page[..n].copy_from_slice(&data[..n]);
        Ok(true)
    }

    /// Apply non-size attribute fields from `attr` to `inode` and `meta`.
    fn ext4_apply_attr_fields(inode: Inode, meta: &mut InodeMeta, attr: &HkIattr) {
        if attr.valid & HK_ATTR_MODE != 0 {
            inode.set_mode_perm(attr.mode);
            meta.mode = inode.mode();
        }
        if attr.valid & (HK_ATTR_UID | HK_ATTR_GID) != 0 {
            let uid = if attr.valid & HK_ATTR_UID != 0 {
                attr.uid
            } else {
                inode.uid()
            };
            let gid = if attr.valid & HK_ATTR_GID != 0 {
                attr.gid
            } else {
                inode.gid()
            };
            inode.set_uid_gid(uid, gid);
        }
        let a = (attr.valid & HK_ATTR_ATIME != 0).then_some(attr.atime);
        let m = (attr.valid & HK_ATTR_MTIME != 0).then_some(attr.mtime);
        let c = (attr.valid & HK_ATTR_CTIME != 0).then_some(attr.ctime);
        if a.is_some() || m.is_some() || c.is_some() {
            inode.set_times_raw(a, m, c);
        }
    }

    fn ext4_do_truncate(
        esb: &Ext4Sb,
        sb: Sb,
        inode: Inode,
        ei: &Ext4Inode,
        attr: &HkIattr,
    ) -> ModResult<()> {
        let new_size = attr.size;
        inode.dio_wait();

        let old_size = inode.size();
        let bs = u64::from(esb.block_size);

        // Promote inline file to extent file before non-zero truncate.
        if new_size > 0 && ei.meta.lock().has_inline_data() {
            let tx = esb.start_tx()?;
            {
                let mut meta = ei.meta.lock();
                if meta.has_inline_data() {
                    extents::convert_inline_file(esb, sb, ei.ino, &mut meta, tx.as_ref())?;
                    persist_inode(esb, inode, ei, &meta, tx.as_ref())?;
                }
            }
            if let Some(h) = tx {
                h.stop()?;
            }
        }

        if new_size < old_size {
            if new_size > 0 && !new_size.is_multiple_of(bs) {
                inode.block_truncate_page(new_size)?;
            }
            inode.truncate_setsize(new_size);
            let keep_blocks = new_size.div_ceil(bs);
            let tx = esb.start_tx()?;
            let r = {
                let mut meta = ei.meta.lock();
                extents::truncate_blocks(
                    esb,
                    sb,
                    ei.ino,
                    ei.generation,
                    &mut meta,
                    keep_blocks,
                    tx.as_ref(),
                )?;
                meta.size = new_size;
                ext4_apply_attr_fields(inode, &mut meta, attr);
                persist_inode(esb, inode, ei, &meta, tx.as_ref())
            };
            if let Some(h) = tx {
                h.stop()?;
            }
            r
        } else {
            inode.set_size(new_size);
            let tx = esb.start_tx()?;
            let r = {
                let mut meta = ei.meta.lock();
                meta.size = new_size;
                ext4_apply_attr_fields(inode, &mut meta, attr);
                persist_inode(esb, inode, ei, &meta, tx.as_ref())
            };
            if let Some(h) = tx {
                h.stop()?;
            }
            r
        }
    }

    fn ext4_fallocate(inode: Inode, mode: i32, offset: u64, len: u64) -> ModResult<()> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        if len == 0 {
            return Ok(());
        }
        let keep_size = mode & FALLOC_FL_KEEP_SIZE != 0;
        let punch_hole = mode & FALLOC_FL_PUNCH_HOLE != 0;
        if mode & !(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE) != 0 {
            return Err(EOPNOTSUPP);
        }
        if punch_hole && !keep_size {
            return Err(EOPNOTSUPP);
        }
        let end = offset.checked_add(len).ok_or(EINVAL)?;
        let ei = inode_data(inode)?;
        let bs = u64::from(esb.block_size);
        let first_blk = offset / bs;
        let last_blk = (end - 1) / bs;
        let now = current_time();

        if punch_hole {
            // Flush ALL dirty pages of the file before `truncate_pagecache(0)` so
            // dirty writes outside `[offset, end)` are never discarded.
            inode.filemap_write_and_wait_range(0, u64::MAX)?;
            let mut blk = hk_mod::try_vec(esb.block_size as usize, 0u8)?;
            let tx = esb.start_tx()?;
            let r = (|| -> ModResult<()> {
                let mut meta = ei.meta.lock();
                if meta.has_inline_data() {
                    extents::convert_inline_file(esb, sb, ei.ino, &mut meta, tx.as_ref())?;
                }
                for lblk in first_blk..=last_blk {
                    let Some(pblk) =
                        extents::map_block_ro_locked(esb, ei.ino, ei.generation, &meta, lblk)?
                    else {
                        continue;
                    };
                    let blk_start = lblk * bs;
                    let z0 = offset.saturating_sub(blk_start) as usize;
                    let z1 = (end - blk_start).min(bs) as usize;
                    esb.bread(pblk)?.read_data(0, &mut blk);
                    blk[z0..z1].fill(0);
                    let bh = esb.bdev.getblk(pblk, esb.block_size)?;
                    bh.write_data(0, &blk);
                    bh.set_uptodate();
                    bh.mark_dirty();
                    bh.sync_dirty()?;
                }
                inode.set_times_raw(None, Some(now), Some(now));
                persist_inode(esb, inode, ei, &meta, tx.as_ref())
            })();
            if let Some(h) = tx {
                h.stop()?;
            }
            r?;
            inode.truncate_pagecache(0);
            return Ok(());
        }

        // Standard preallocation (`0` or `FALLOC_FL_KEEP_SIZE`): allocate & zero new blocks.
        let zeros = hk_mod::try_vec(esb.block_size as usize, 0u8)?;
        let tx = esb.start_tx()?;
        let r = (|| -> ModResult<()> {
            let mut meta = ei.meta.lock();
            for lblk in first_blk..=last_blk {
                let (Some(pblk), is_new) = extents::map_block_rw(
                    esb,
                    sb,
                    ei.ino,
                    ei.generation,
                    &mut meta,
                    lblk,
                    true,
                    tx.as_ref(),
                )?
                else {
                    return Err(EFSCORRUPTED);
                };
                if is_new {
                    let bh = esb.bdev.getblk(pblk, esb.block_size)?;
                    bh.write_data(0, &zeros);
                    bh.set_uptodate();
                    bh.mark_dirty();
                }
            }
            if !keep_size && end > inode.size() {
                inode.set_size(end);
                meta.size = end;
            }
            inode.set_times_raw(None, Some(now), Some(now));
            persist_inode(esb, inode, ei, &meta, tx.as_ref())
        })();
        if let Some(h) = tx {
            h.stop()?;
        }
        r
    }

    fn ext4_fsync(file: File, start: u64, end: u64, datasync: bool) -> ModResult<()> {
        file.simple_fsync_noflush(start, end, datasync)?;
        let inode = file.inode().ok_or(EIO)?;
        let esb = sb_data(inode.sb())?;
        if let Some(j) = &esb.journal {
            j.force_commit()?;
        }
        esb.bdev.sync()?;
        esb.bdev.issue_flush()
    }

    // ============================================================================
    // Attributes & extended attributes
    // ============================================================================

    fn ext4_getattr(inode: Inode) -> HkInodeAttr {
        let mut out = HkInodeAttr::default();
        if let (Ok(esb), Ok(ei)) = (sb_data(inode.sb()), inode_data(inode)) {
            out.valid_mask = HK_ATTR_BLOCKS | HK_ATTR_BLKSIZE;
            out.blocks = ei.meta.lock().blocks_512;
            out.blksize = esb.block_size;
        }
        out
    }

    fn ext4_update_time(inode: Inode, what: u32, now: HkTimespec) {
        if what == HK_TIME_ATIME {
            inode.set_times_raw(Some(now), None, None);
        } else {
            inode.set_times_raw(None, Some(now), Some(now));
        }
        inode.mark_dirty();
    }

    fn ext4_setattr(inode: Inode, attr: &HkIattr) -> ModResult<()> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        let ei = inode_data(inode)?;
        if attr.valid & HK_ATTR_SIZE != 0 {
            return ext4_do_truncate(esb, sb, inode, ei, attr);
        }
        {
            let mut meta = ei.meta.lock();
            ext4_apply_attr_fields(inode, &mut meta, attr);
        }
        inode.mark_dirty();
        Ok(())
    }

    fn ext4_getxattr(inode: Inode, name: &[u8], dst: &mut [u8]) -> ModResult<usize> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        let meta = ei.meta.lock();
        xattr::getxattr(esb, &meta, name, dst)
    }

    fn ext4_setxattr(inode: Inode, name: &[u8], val: &[u8], flags: u32) -> ModResult<()> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        let ei = inode_data(inode)?;
        let now = current_time();
        let tx = esb.start_tx()?;
        let r = {
            let mut meta = ei.meta.lock();
            xattr::set_or_remove_xattr(
                esb,
                sb,
                ei.ino,
                &mut meta,
                name,
                Some(val),
                flags,
                tx.as_ref(),
            )?;
            inode.set_times_raw(None, None, Some(now));
            persist_inode(esb, inode, ei, &meta, tx.as_ref())
        };
        if let Some(h) = tx {
            h.stop()?;
        }
        r
    }

    fn ext4_listxattr(inode: Inode, dst: &mut [u8]) -> ModResult<usize> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        let ei = inode_data(inode)?;
        let meta = ei.meta.lock();
        xattr::listxattr(esb, &meta, dst)
    }

    fn ext4_removexattr(inode: Inode, name: &[u8]) -> ModResult<()> {
        let sb = inode.sb();
        let esb = sb_data(sb)?;
        if esb.is_rdonly() {
            return Err(EROFS);
        }
        let ei = inode_data(inode)?;
        let now = current_time();
        let tx = esb.start_tx()?;
        let r = {
            let mut meta = ei.meta.lock();
            xattr::set_or_remove_xattr(esb, sb, ei.ino, &mut meta, name, None, 0, tx.as_ref())?;
            inode.set_times_raw(None, None, Some(now));
            persist_inode(esb, inode, ei, &meta, tx.as_ref())
        };
        if let Some(h) = tx {
            h.stop()?;
        }
        r
    }

    // ============================================================================
    // Exportfs file handles
    // ============================================================================

    fn ext4_encode_fh(inode: Inode, fh: &mut [u32]) -> EncodeFhResult {
        const FILEID_INO32_GEN: u16 = 1;
        if fh.len() < 2 {
            return EncodeFhResult::TooSmall(2);
        }
        fh[0] = inode.ino() as u32;
        fh[1] = inode.generation();
        EncodeFhResult::Encoded {
            handle_type: FILEID_INO32_GEN,
            words: 2,
        }
    }

    fn ext4_fh_to_inode(sb: Sb, fh: &[u32], fh_type: i32) -> ModResult<Option<OwnedInode>> {
        if fh_type != 1 || fh.len() < 2 {
            return Ok(None);
        }
        let (ino, generation) = (fh[0], fh[1]);
        let res = (|| -> ModResult<OwnedInode> {
            let esb = sb_data(sb)?;
            let i = ext4_iget(sb, esb, ino)?;
            if i.as_inode().generation() != generation {
                return Err(ESTALE);
            }
            Ok(i)
        })();
        match res {
            Ok(i) => Ok(Some(i)),
            Err(ESTALE) | Err(ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    // ============================================================================
    // Module registration
    // ============================================================================

    struct Ext4Fs;

    impl FileSystem for Ext4Fs {
        const NAME: &'static CStr = c"ext4";
        const FS_FLAGS: u32 = FS_REQUIRES_DEV;
        const MAPS_CACHE: bool = true;
        const CAN_ODIRECT: bool = true;

        const HAS_PUT_SUPER: bool = true;
        const HAS_SYNC_FS: bool = true;
        const HAS_STATFS: bool = true;
        const HAS_REMOUNT: bool = true;
        const HAS_SHOW_OPTIONS: bool = true;
        const HAS_WRITE_INODE: bool = true;
        const HAS_SYNC_INODE_METADATA: bool = true;
        const HAS_EVICT_INODE: bool = true;
        const HAS_GET_BLOCK: bool = true;
        const HAS_PRE_WRITE: bool = true;
        const HAS_POST_WRITE: bool = true;
        const HAS_FSYNC: bool = true;
        const HAS_READ_INLINE_PAGE: bool = true;
        const HAS_LOOKUP: bool = true;
        const HAS_READDIR: bool = true;
        const HAS_CREATE: bool = true;
        const HAS_MKDIR: bool = true;
        const HAS_MKNOD: bool = true;
        const HAS_SYMLINK: bool = true;
        const HAS_READLINK: bool = true;
        const HAS_LINK: bool = true;
        const HAS_UNLINK: bool = true;
        const HAS_RMDIR: bool = true;
        const HAS_RENAME: bool = true;
        const HAS_FALLOCATE: bool = true;
        const HAS_UPDATE_TIME: bool = true;
        const HAS_SETATTR: bool = true;
        const HAS_GETATTR: bool = true;
        const HAS_XATTRS: bool = true;
        const HAS_EXPORT_OPS: bool = true;

        fn fill_super(sb: Sb, opts: &[u8]) -> ModResult<()> {
            ext4_fill_super(sb, opts)
        }
        fn put_super(sb: Sb) {
            ext4_put_super(sb);
        }
        fn sync_fs(sb: Sb, wait: bool) -> ModResult<()> {
            ext4_sync_fs(sb, wait)
        }
        fn statfs(sb: Sb) -> ModResult<HkStatFs> {
            ext4_statfs(sb)
        }
        fn remount(sb: Sb, ro: bool, opts: &[u8]) -> ModResult<()> {
            ext4_remount(sb, ro, opts)
        }
        fn show_options(sb: Sb, out: &mut OptionsEmitter) {
            ext4_show_options(sb, out);
        }
        fn write_inode(inode: Inode, sync: bool) -> ModResult<()> {
            ext4_write_inode(inode, sync)
        }
        fn sync_inode_metadata(inode: Inode, sync: bool) -> ModResult<()> {
            ext4_write_inode(inode, sync)
        }
        fn evict_inode(inode: Inode) {
            ext4_evict_inode(inode);
        }
        fn get_block(inode: Inode, iblock: u64, bh: MapBh, create: bool) -> ModResult<()> {
            ext4_get_block(inode, iblock, bh, create)
        }
        fn pre_write(inode: Inode, pos: u64, len: usize) -> ModResult<()> {
            ext4_pre_write(inode, pos, len)
        }
        fn post_write(inode: Inode, start: u64, end: u64, is_dio: bool) -> ModResult<()> {
            ext4_post_write(inode, start, end, is_dio)
        }
        fn fsync(file: File, start: u64, end: u64, datasync: bool) -> ModResult<()> {
            ext4_fsync(file, start, end, datasync)
        }
        fn read_inline_page(inode: Inode, index: u64, dst: &mut [u8]) -> ModResult<bool> {
            ext4_read_inline_page(inode, index, dst)
        }
        fn lookup(dir: Inode, name: &[u8], flags: u32) -> ModResult<Found> {
            ext4_lookup(dir, name, flags)
        }
        fn readdir(file: File, ctx: &mut DirCtx) -> ModResult<()> {
            ext4_readdir(file, ctx)
        }
        fn create(dir: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
            ext4_create(dir, name, mode)
        }
        fn mkdir(dir: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
            ext4_mkdir(dir, name, mode)
        }
        fn mknod(dir: Inode, name: &[u8], mode: u16, rdev: u64) -> ModResult<OwnedInode> {
            ext4_mknod(dir, name, mode, rdev)
        }
        fn symlink(dir: Inode, name: &[u8], target: &[u8]) -> ModResult<OwnedInode> {
            ext4_symlink(dir, name, target)
        }
        fn readlink(inode: Inode, buf: &mut [u8]) -> ModResult<usize> {
            ext4_readlink(inode, buf)
        }
        fn link(dir: Inode, name: &[u8], inode: Inode) -> ModResult<()> {
            ext4_link(dir, name, inode)
        }
        fn unlink(dir: Inode, name: &[u8], dentry: Dentry) -> ModResult<()> {
            ext4_unlink(dir, name, dentry)
        }
        fn rmdir(dir: Inode, name: &[u8], dentry: Dentry) -> ModResult<()> {
            ext4_rmdir(dir, name, dentry)
        }
        fn rename(
            old_dir: Inode,
            old_name: &[u8],
            new_dir: Inode,
            new_name: &[u8],
            flags: u32,
        ) -> ModResult<()> {
            ext4_rename(old_dir, old_name, new_dir, new_name, flags)
        }
        fn fallocate(inode: Inode, mode: i32, offset: u64, len: u64) -> ModResult<()> {
            ext4_fallocate(inode, mode, offset, len)
        }
        fn update_time(inode: Inode, what: u32, now: HkTimespec) {
            ext4_update_time(inode, what, now);
        }
        fn setattr(inode: Inode, attr: &HkIattr) -> ModResult<()> {
            ext4_setattr(inode, attr)
        }
        fn getattr(inode: Inode) -> HkInodeAttr {
            ext4_getattr(inode)
        }
        fn getxattr(inode: Inode, name: &[u8], val: &mut [u8]) -> ModResult<usize> {
            ext4_getxattr(inode, name, val)
        }
        fn setxattr(inode: Inode, name: &[u8], val: &[u8], flags: u32) -> ModResult<()> {
            ext4_setxattr(inode, name, val, flags)
        }
        fn listxattr(inode: Inode, buf: &mut [u8]) -> ModResult<usize> {
            ext4_listxattr(inode, buf)
        }
        fn removexattr(inode: Inode, name: &[u8]) -> ModResult<()> {
            ext4_removexattr(inode, name)
        }
        fn encode_fh(inode: Inode, fh: &mut [u32]) -> EncodeFhResult {
            ext4_encode_fh(inode, fh)
        }
        fn fh_to_inode(sb: Sb, fh: &[u32], fh_type: i32) -> ModResult<Option<OwnedInode>> {
            ext4_fh_to_inode(sb, fh, fh_type)
        }
    }

    hk_mod::define_module! {
        name: "ext4",
        license: "MIT",
        description: "ext4 filesystem",
        alias: "fs-ext4",
        state: FsHandle,
        init: FsHandle::register::<Ext4Fs>,
    }
}
