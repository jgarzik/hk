//! Safe wrapper around `jbd2.ko`'s exported `__ksymtab` symbols.
//!
//! Importing these symbols causes `tools/genmodcrc.py modpost` to record
//! `depends=jbd2` + DWARF CRCs in `ext4.ko`, and `depmod(8)` to write
//! `kernel/fs/ext4/ext4.ko: kernel/fs/jbd2/jbd2.ko` into `modules.dep`.

use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, Ordering};

use hk_mod::abi::HkBdev;
use hk_mod::blk::Bdev;
use hk_mod::err::{EIO, ENOMEM, ModResult, check};

#[repr(C)]
pub struct Jbd2Journal {
    _opaque: [u8; 0],
}

#[repr(C)]
pub struct Jbd2Handle {
    _opaque: [u8; 0],
}

#[cfg(not(test))]
unsafe extern "C" {
    fn jbd2_journal_init_inode(
        bdev: *const HkBdev,
        blocksize: u32,
        num_blocks: u64,
        map_cb: extern "C" fn(*mut c_void, u64) -> u64,
        map_ctx: *mut c_void,
    ) -> *mut Jbd2Journal;
    fn jbd2_journal_load(j: *mut Jbd2Journal, ro: bool) -> i32;
    fn jbd2_journal_is_dirty(j: *const Jbd2Journal) -> bool;
    fn jbd2_journal_start(j: *mut Jbd2Journal) -> *mut Jbd2Handle;
    fn jbd2_journal_dirty_metadata(
        h: *mut Jbd2Handle,
        fs_block: u64,
        data: *const u8,
        len: usize,
    ) -> i32;
    fn jbd2_journal_stop(h: *mut Jbd2Handle) -> i32;
    fn jbd2_journal_force_commit(j: *mut Jbd2Journal) -> i32;
    fn jbd2_journal_destroy(j: *mut Jbd2Journal) -> i32;
}

/// Owned JBD2 journal instance attached to an `Ext4Sb`.
pub struct Journal {
    raw: AtomicPtr<Jbd2Journal>,
}

// SAFETY: `Jbd2Journal` serializes all access internally with its kernel `SleepMutex`.
unsafe impl Send for Journal {}
// SAFETY: same internal serialization.
unsafe impl Sync for Journal {}

impl Journal {
    /// Initialize a journal backed by `num_blocks` blocks mapped by `map`.
    #[cfg(not(test))]
    pub fn init_inode<F: FnMut(u64) -> u64>(
        bdev: Bdev,
        blocksize: u32,
        num_blocks: u64,
        mut map: F,
    ) -> ModResult<Self> {
        extern "C" fn tramp<F: FnMut(u64) -> u64>(ctx: *mut c_void, jblk: u64) -> u64 {
            // SAFETY: `ctx` points to `map` on our stack for the duration of `jbd2_journal_init_inode`.
            let f = unsafe { &mut *ctx.cast::<F>() };
            f(jblk)
        }
        // SAFETY: `bdev` stays live until `destroy_now()` in `ext4_put_super` (or `Drop`).
        let raw = unsafe {
            jbd2_journal_init_inode(
                bdev.as_raw(),
                blocksize,
                num_blocks,
                tramp::<F>,
                core::ptr::from_mut(&mut map).cast::<c_void>(),
            )
        };
        if raw.is_null() {
            Err(EIO)
        } else {
            Ok(Self {
                raw: AtomicPtr::new(raw),
            })
        }
    }

    #[cfg(test)]
    pub fn init_inode<F: FnMut(u64) -> u64>(
        _bdev: Bdev,
        _blocksize: u32,
        _num_blocks: u64,
        _map: F,
    ) -> ModResult<Self> {
        Err(EIO)
    }

    #[cfg(not(test))]
    pub fn load(&self, ro: bool) -> ModResult<()> {
        let p = self.raw.load(Ordering::Acquire);
        if p.is_null() {
            return Err(EIO);
        }
        // SAFETY: `p` is valid while not destroyed.
        check(unsafe { jbd2_journal_load(p, ro) })
    }

    #[cfg(test)]
    pub fn load(&self, _ro: bool) -> ModResult<()> {
        Ok(())
    }

    #[cfg(not(test))]
    pub fn is_dirty(&self) -> bool {
        let p = self.raw.load(Ordering::Acquire);
        if p.is_null() {
            return false;
        }
        // SAFETY: `p` is valid while not destroyed.
        unsafe { jbd2_journal_is_dirty(p) }
    }

    #[cfg(test)]
    pub fn is_dirty(&self) -> bool {
        false
    }

    #[cfg(not(test))]
    pub fn start(&self) -> ModResult<TxHandle> {
        let p = self.raw.load(Ordering::Acquire);
        if p.is_null() {
            return Err(EIO);
        }
        // SAFETY: `p` is valid while not destroyed.
        let h = unsafe { jbd2_journal_start(p) };
        if h.is_null() {
            Err(ENOMEM)
        } else {
            Ok(TxHandle { raw: h })
        }
    }

    #[cfg(test)]
    pub fn start(&self) -> ModResult<TxHandle> {
        Err(ENOMEM)
    }

    #[cfg(not(test))]
    pub fn force_commit(&self) -> ModResult<()> {
        let p = self.raw.load(Ordering::Acquire);
        if p.is_null() {
            return Ok(());
        }
        // SAFETY: `p` is valid while not destroyed.
        check(unsafe { jbd2_journal_force_commit(p) })
    }

    #[cfg(test)]
    pub fn force_commit(&self) -> ModResult<()> {
        Ok(())
    }

    /// Explicitly destroy the journal while `s_bdev_file` is guaranteed open (`put_super`).
    pub fn destroy_now(&self) {
        #[cfg(not(test))]
        {
            let p = self.raw.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !p.is_null() {
                // SAFETY: `p` was owned by `self` and swapped out atomically.
                let _ = unsafe { jbd2_journal_destroy(p) };
            }
        }
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        self.destroy_now();
    }
}

/// Active JBD2 transaction handle (`Drop` calls `jbd2_journal_stop`).
pub struct TxHandle {
    raw: *mut Jbd2Handle,
}

impl TxHandle {
    /// Log modified metadata block `(fs_block, data)` into the active transaction.
    #[cfg(not(test))]
    pub fn dirty_metadata(&self, fs_block: u64, data: &[u8]) -> ModResult<()> {
        // SAFETY: `self.raw` and `data` are valid.
        check(unsafe { jbd2_journal_dirty_metadata(self.raw, fs_block, data.as_ptr(), data.len()) })
    }

    #[cfg(test)]
    pub fn dirty_metadata(&self, _fs_block: u64, _data: &[u8]) -> ModResult<()> {
        Ok(())
    }

    /// Explicitly stop and commit the handle, returning any commit error.
    pub fn stop(mut self) -> ModResult<()> {
        #[cfg(not(test))]
        if !self.raw.is_null() {
            let h = core::mem::replace(&mut self.raw, core::ptr::null_mut());
            // SAFETY: transfers ownership of `h`.
            return check(unsafe { jbd2_journal_stop(h) });
        }
        Ok(())
    }
}

impl Drop for TxHandle {
    fn drop(&mut self) {
        #[cfg(not(test))]
        if !self.raw.is_null() {
            let h = core::mem::replace(&mut self.raw, core::ptr::null_mut());
            // SAFETY: owned by `self`.
            let _ = unsafe { jbd2_journal_stop(h) };
        }
    }
}
