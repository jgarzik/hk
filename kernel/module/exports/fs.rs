//! Granular `extern "C"` VFS, superblock, inode, icache, dentry, and page-cache
//! exports for loadable `.ko` filesystems (`__ksymtab`).

use alloc::sync::Arc;
use core::ffi::c_void;
use core::mem::ManuallyDrop;
use core::sync::atomic::Ordering;

use crate::export_symbol;
use crate::fs::dentry::Dentry;
use crate::fs::file::{DirContext, DirEntry, File};
use crate::fs::icache;
use crate::fs::inode::{DevId, FileType, Inode, InodeMode, InodeRef, RcuInode};
use crate::fs::pageio::buffer::{self, MappingMetadataBhs};
use crate::fs::pageio::fs_writeback;
use crate::fs::superblock::{SB_DIRSYNC, SB_SYNCHRONOUS, sb_flag_word};
use crate::mm::cache::filemap;

use super::super::err_to_i32;
use super::super::fs_abi::{
    HkBdev, HkDentry, HkDirCtx, HkFile, HkFsHandle, HkFsOps, HkInode, HkRcuInode, HkSb, HkTimespec,
};
use super::bdev::{inode_ref, sb_ref};
use super::fs_bridge::{
    ModFsReg, ModuleInodeData, hk_ts_from, inode_from_raw, inode_into_raw,
    mod_get_block_trampoline, mod_sb_data, register_mod_fs, unregister_mod_fs,
};

// Filesystem registration

/// Register a loadable filesystem module (Linux `register_filesystem`).
///
/// # Safety
/// `owner` must be null or a valid `*const HkModWeak`; `ops` must point to a
/// valid `HkFsOps` whose function pointers live in the calling module's static
/// code/rodata sections.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_register_fs(
    owner: *const super::super::drv_abi::HkModWeak,
    ops: *const HkFsOps,
) -> *mut HkFsHandle {
    if ops.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let ops_val = unsafe { *ops };
    // SAFETY: caller contract (`owner` is null or a live `HkModWeak`).
    let owner = unsafe { super::owner_upgrade(owner) };
    match register_mod_fs(ops_val, owner) {
        Ok(h) => h.cast::<HkFsHandle>(),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_register_fs);

/// Unregister a loadable filesystem module (Linux `unregister_filesystem`).
///
/// # Safety
/// `handle` must have been returned by `hk_register_fs`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_unregister_fs(handle: *mut HkFsHandle) -> i32 {
    // SAFETY: caller contract.
    err_to_i32(unsafe { unregister_mod_fs(handle.cast::<ModFsReg>()) })
}
export_symbol!(hk_unregister_fs);

// Superblock accessors

/// Attach private filesystem data (and its destructor) to `sb`.
///
/// # Safety
/// `sb` must be a valid `*const HkSb` from `fill_super`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_set_fs_info(
    sb: *const HkSb,
    data: *mut c_void,
    drop_fn: Option<extern "C" fn(*mut c_void)>,
) -> i32 {
    // SAFETY: caller contract.
    let Some(msd) = mod_sb_data(unsafe { sb_ref(sb) }) else {
        return crate::util::error::KernelError::InvalidArgument.to_errno_neg();
    };
    msd.set_data(data, drop_fn);
    0
}
export_symbol!(hk_sb_set_fs_info);

/// Retrieve private filesystem data pointer from `sb`.
///
/// # Safety
/// `sb` must be a valid `*const HkSb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_fs_info(sb: *const HkSb) -> *mut c_void {
    // SAFETY: caller contract.
    mod_sb_data(unsafe { sb_ref(sb) }).map_or(core::ptr::null_mut(), |d| d.get_data())
}
export_symbol!(hk_sb_fs_info);

/// Copy the mount source string (e.g. `10.0.2.100:/`) into `buf[..cap]`.
/// Returns total source length in bytes.
///
/// # Safety
/// `sb` must be valid; `buf[..cap]` writable if `cap > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_source(sb: *const HkSb, buf: *mut u8, cap: usize) -> usize {
    // SAFETY: caller contract.
    let Some(msd) = mod_sb_data(unsafe { sb_ref(sb) }) else {
        return 0;
    };
    let src = msd.source();
    let n = src.len().min(cap);
    if n > 0 && !buf.is_null() {
        // SAFETY: `buf[..n]` is writable per caller contract.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), buf, n) };
    }
    src.len()
}
export_symbol!(hk_sb_source);

/// Borrow `sb`'s backing block device as `*const HkBdev` (null if none).
///
/// # Safety
/// `sb` must be a valid `*const HkSb`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_bdev(sb: *const HkSb) -> *const HkBdev {
    // SAFETY: caller contract.
    unsafe { sb_ref(sb) }.bdev().map_or(core::ptr::null(), |b| {
        core::ptr::from_ref(&**b).cast::<HkBdev>()
    })
}
export_symbol!(hk_sb_bdev);

/// Set `sb`'s root directory from an owned root `HkInode` (consumes the inode ref).
///
/// # Safety
/// `sb` must be valid; `root_inode` must be an owned `*mut HkInode`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_set_root(sb: *const HkSb, root_inode: *mut HkInode) -> i32 {
    if root_inode.is_null() {
        return crate::util::error::KernelError::InvalidArgument.to_errno_neg();
    }
    // SAFETY: caller transfers ownership of `root_inode`.
    let root = unsafe { inode_from_raw(root_inode) };
    let Some(sb_arc) = root.superblock().cloned() else {
        return crate::util::error::KernelError::InvalidArgument.to_errno_neg();
    };
    let _ = sb;
    match crate::fs::DentryRef::new(Dentry::new_root(root, Arc::downgrade(&sb_arc))) {
        Ok(d) => {
            sb_arc.set_root(d);
            0
        }
        Err(e) => e.to_errno_neg(),
    }
}
export_symbol!(hk_sb_set_root);

/// Allocate a unique superblock inode number.
///
/// # Safety
/// `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_alloc_ino(sb: *const HkSb) -> u64 {
    // SAFETY: caller contract.
    unsafe { sb_ref(sb) }.alloc_ino()
}
export_symbol!(hk_sb_alloc_ino);

/// Current block size of `sb` in bytes.
///
/// # Safety
/// `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_blocksize(sb: *const HkSb) -> u32 {
    // SAFETY: caller contract.
    unsafe { sb_ref(sb) }.s_blocksize()
}
export_symbol!(hk_sb_blocksize);

/// log2 of `sb`'s block size (`s_blocksize_bits`).
///
/// # Safety
/// `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_blocksize_bits(sb: *const HkSb) -> u8 {
    // SAFETY: caller contract.
    unsafe { sb_ref(sb) }.s_blocksize_bits()
}
export_symbol!(hk_sb_blocksize_bits);

/// Set `sb`'s maximum file size (`s_maxbytes`).
///
/// # Safety
/// `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_set_maxbytes(sb: *const HkSb, maxbytes: u64) {
    // SAFETY: caller contract.
    unsafe { sb_ref(sb) }.set_maxbytes(maxbytes);
}
export_symbol!(hk_sb_set_maxbytes);

/// Set `sb`'s synchronous / dirsync mount flags (`SB_SYNCHRONOUS`, `SB_DIRSYNC`).
///
/// # Safety
/// `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_set_sync_flags(sb: *const HkSb, sync: bool, dirsync: bool) {
    let mut f = 0u32;
    if sync {
        f |= SB_SYNCHRONOUS;
    }
    if dirsync {
        f |= SB_DIRSYNC;
    }
    // SAFETY: caller contract.
    unsafe { sb_ref(sb) }.set_sync_flags(f);
}
export_symbol!(hk_sb_set_sync_flags);

/// Whether `sb` is mounted read-only (or currently remounting read-only).
///
/// # Safety
/// `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_is_rdonly(sb: *const HkSb) -> bool {
    // SAFETY: caller contract.
    unsafe { sb_ref(sb) }.readonly_or_remounting()
}
export_symbol!(hk_sb_is_rdonly);

/// Whether `sb` has `SB_SYNCHRONOUS` or `SB_DIRSYNC`.
///
/// # Safety
/// `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_flags(sb: *const HkSb) -> u32 {
    // SAFETY: caller contract.
    unsafe { sb_ref(sb) }.flags()
}
export_symbol!(hk_sb_flags);

/// Sync all dirty inodes and buffers on `sb` (`sync_filesystem`).
///
/// # Safety
/// `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_sync_filesystem(sb: *const HkSb) -> i32 {
    // SAFETY: caller contract.
    err_to_i32(crate::fs::pageio::sync::sync_filesystem(unsafe {
        sb_ref(sb)
    }))
}
export_symbol!(hk_sb_sync_filesystem);

/// Check whether `word` is a generic VFS mount flag (`ro`, `rw`, `sync`, ...).
///
/// # Safety
/// `word` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_sb_flag_word(word: *const u8, len: usize) -> bool {
    if word.is_null() {
        return false;
    }
    // SAFETY: caller contract.
    sb_flag_word(unsafe { core::slice::from_raw_parts(word, len) })
}
export_symbol!(hk_sb_flag_word);

// Inode creation, lifecycle, metadata, and page cache

/// Allocate a new VFS inode on `sb`, returning an owned `*mut HkInode` (null
/// on ENOMEM, or for an `rdev` that is no user dev_t).
///
/// # Safety
/// `sb` must be a valid `*const HkSb` of a registered module filesystem.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_new(
    sb: *const HkSb,
    ino: u64,
    mode: u16,
    uid: u32,
    gid: u32,
    size: u64,
    rdev: u64,
    generation: u32,
    mtime: HkTimespec,
    data: *mut c_void,
    drop_fn: Option<extern "C" fn(*mut c_void)>,
    has_aops: bool,
    has_mmb: bool,
) -> *mut HkInode {
    // SAFETY: caller contract.
    let sb_r = unsafe { sb_ref(sb) };
    let Some(msd) = mod_sb_data(sb_r) else {
        return core::ptr::null_mut();
    };
    let Some(sb_arc) = msd.sb.upgrade() else {
        return core::ptr::null_mut();
    };
    // A user dev_t has 32 bits (Linux new_decode_dev)
    let Ok(rdev) = u32::try_from(rdev) else {
        return core::ptr::null_mut();
    };
    let Some(fs) = sb_r.fs_type.mod_fs.as_deref() else {
        return core::ptr::null_mut();
    };
    let inode_mode = InodeMode(mode);
    let mut init = Inode::new(
        ino,
        inode_mode,
        uid,
        gid,
        size,
        hk_ts_from(mtime),
        Some(&sb_arc),
        fs.i_ops(),
    );
    if inode_mode.is_file() || inode_mode.is_dir() {
        init.i_fop = fs.f_ops();
    }
    init.rdev = DevId::from_user(rdev);
    init.i_generation = generation;
    let Ok(inode) = Inode::alloc(init) else {
        return core::ptr::null_mut();
    };
    if !data.is_null() || has_mmb {
        let mmb = has_mmb.then(|| {
            // SAFETY: `ModuleInodeData` is stored in `inode`'s single private
            // slot and dropped from `i_callback` a grace period after eviction
            // invalidates the metadata list (or immediately below on OOM
            // before any buffer is ever attached).
            unsafe { MappingMetadataBhs::new(inode.i_mapping()) }
        });
        // Install with a null pointer first so `set_data` OOM never invokes
        // `drop_fn(data)`: the caller retains ownership whenever `hk_inode_new`
        // returns null.
        if inode
            .set_data(ModuleInodeData::new(core::ptr::null_mut(), drop_fn, mmb))
            .is_err()
        {
            return core::ptr::null_mut();
        }
        // Infallible from here on: transfer ownership of `data` into the slot.
        if !data.is_null() {
            inode
                .data::<ModuleInodeData>()
                .expect("freshly attached ModuleInodeData")
                .set_ptr(data);
        }
    }
    if has_aops {
        inode.i_mapping().set_aops(fs.aops(), Some(&inode));
    }
    inode_into_raw(inode)
}
export_symbol!(hk_inode_new);

/// Clone an extra reference on `inode`, returning an owned `*mut HkInode`.
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_ref(inode: *const HkInode) -> *mut HkInode {
    // SAFETY: caller guarantees `inode` is a live `Inode` with `i_count >= 1`;
    // `ManuallyDrop` borrows it without consuming the caller's reference so `clone`
    // performs `ihold` and returns a new owned `InodeRef`.
    let borrowed = ManuallyDrop::new(unsafe { InodeRef::from_raw(inode.cast::<Inode>()) });
    inode_into_raw((*borrowed).clone())
}
export_symbol!(hk_inode_ref);

/// Release an owned `*mut HkInode` reference (Linux `iput`).
///
/// # Safety
/// `inode` must be an owned `*mut HkInode` (or null).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_put(inode: *mut HkInode) {
    if !inode.is_null() {
        // SAFETY: caller transfers ownership.
        let _ = unsafe { inode_from_raw(inode) };
    }
}
export_symbol!(hk_inode_put);

/// Retrieve module's private data pointer attached to `inode`.
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_data(inode: *const HkInode) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }
        .data::<ModuleInodeData>()
        .map_or(core::ptr::null_mut(), ModuleInodeData::ptr)
}
export_symbol!(hk_inode_data);

/// Borrow `inode`'s superblock as `*const HkSb`.
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_sb(inode: *const HkInode) -> *const HkSb {
    // SAFETY: caller contract; the superblock outlives every inode on it.
    unsafe { inode_ref(inode) }
        .superblock()
        .map_or(core::ptr::null(), |sb| {
            core::ptr::from_ref::<crate::fs::superblock::SuperBlock>(&**sb).cast::<HkSb>()
        })
}
export_symbol!(hk_inode_sb);

/// Return `inode`'s inode number.
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_ino(inode: *const HkInode) -> u64 {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.ino
}
export_symbol!(hk_inode_ino);

/// Wrap a borrowed `*const HkRcuInode` as a drop-glue-free [`RcuInode`].
///
/// # Safety
/// `inode` must be a non-null pointer to an `Inode` whose memory stays
/// allocated for `'a` (e.g. passed into `d_revalidate_rcu` under an RCU guard).
unsafe fn rcu_inode_view<'a>(inode: *const HkRcuInode) -> RcuInode<'a> {
    // SAFETY: caller guarantees non-null valid `Inode` allocation for `'a`.
    unsafe {
        RcuInode::from_raw(core::ptr::NonNull::new_unchecked(
            inode.cast::<Inode>().cast_mut(),
        ))
    }
}

/// Return an RCU-borrowed inode's inode number.
///
/// # Safety
/// `inode` must be a valid `*const HkRcuInode` borrowed during `d_revalidate_rcu`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rcu_inode_ino(inode: *const HkRcuInode) -> u64 {
    // SAFETY: caller contract.
    unsafe { rcu_inode_view(inode) }.ino()
}
export_symbol!(hk_rcu_inode_ino);

/// Return an RCU-borrowed inode's raw mode bits.
///
/// # Safety
/// `inode` must be a valid `*const HkRcuInode` borrowed during `d_revalidate_rcu`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rcu_inode_mode(inode: *const HkRcuInode) -> u16 {
    // SAFETY: caller contract.
    unsafe { rcu_inode_view(inode) }.mode().raw()
}
export_symbol!(hk_rcu_inode_mode);

/// Return an RCU-borrowed inode's owner UID.
///
/// # Safety
/// `inode` must be a valid `*const HkRcuInode` borrowed during `d_revalidate_rcu`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rcu_inode_uid(inode: *const HkRcuInode) -> u32 {
    // SAFETY: caller contract.
    unsafe { rcu_inode_view(inode) }.uid()
}
export_symbol!(hk_rcu_inode_uid);

/// Return an RCU-borrowed inode's owner GID.
///
/// # Safety
/// `inode` must be a valid `*const HkRcuInode` borrowed during `d_revalidate_rcu`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rcu_inode_gid(inode: *const HkRcuInode) -> u32 {
    // SAFETY: caller contract.
    unsafe { rcu_inode_view(inode) }.gid()
}
export_symbol!(hk_rcu_inode_gid);

/// Return an RCU-borrowed inode's change counter (`i_version`).
///
/// # Safety
/// `inode` must be a valid `*const HkRcuInode` borrowed during `d_revalidate_rcu`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rcu_inode_iversion(inode: *const HkRcuInode) -> u64 {
    // SAFETY: caller contract.
    unsafe { rcu_inode_view(inode) }.iversion()
}
export_symbol!(hk_rcu_inode_iversion);

/// Return an RCU-borrowed inode's encoded device number (`i_rdev`).
///
/// # Safety
/// `inode` must be a valid `*const HkRcuInode` borrowed during `d_revalidate_rcu`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_rcu_inode_rdev(inode: *const HkRcuInode) -> u64 {
    // SAFETY: caller contract.
    u64::from(unsafe { rcu_inode_view(inode) }.rdev().to_user())
}
export_symbol!(hk_rcu_inode_rdev);

/// Return `inode`'s raw mode bits.
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_mode(inode: *const HkInode) -> u16 {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.mode().raw()
}
export_symbol!(hk_inode_mode);

/// Update `inode`'s permission bits (keeping file type).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_set_mode_perm(inode: *const HkInode, perm: u16) {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.set_mode_perm(perm);
}
export_symbol!(hk_inode_set_mode_perm);

/// Return `inode`'s owner UID.
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_uid(inode: *const HkInode) -> u32 {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.uid()
}
export_symbol!(hk_inode_uid);

/// Return `inode`'s owner GID.
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_gid(inode: *const HkInode) -> u32 {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.gid()
}
export_symbol!(hk_inode_gid);

/// Set `inode`'s owner UID and GID.
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_set_uid_gid(inode: *const HkInode, uid: u32, gid: u32) {
    // SAFETY: caller contract.
    let i = unsafe { inode_ref(inode) };
    i.set_uid(uid);
    i.set_gid(gid);
}
export_symbol!(hk_inode_set_uid_gid);

/// Return `inode`'s byte size (`i_size`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_size(inode: *const HkInode) -> u64 {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.get_size()
}
export_symbol!(hk_inode_size);

/// Set `inode`'s byte size (`i_size`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_set_size(inode: *const HkInode, size: u64) {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.set_size(size);
}
export_symbol!(hk_inode_set_size);

/// Return `inode`'s hard link count (`i_nlink`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_nlink(inode: *const HkInode) -> u32 {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.get_nlink()
}
export_symbol!(hk_inode_nlink);

/// Set `inode`'s hard link count (`set_nlink`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_set_nlink(inode: *const HkInode, n: u32) {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }
        .nlink
        .store(n, Ordering::Relaxed);
}
export_symbol!(hk_inode_set_nlink);

/// Increment `inode`'s hard link count (`inc_nlink`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_inc_nlink(inode: *const HkInode) {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.inc_nlink();
}
export_symbol!(hk_inode_inc_nlink);

/// Decrement `inode`'s hard link count (`drop_nlink`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_dec_nlink(inode: *const HkInode) {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.dec_nlink();
}
export_symbol!(hk_inode_dec_nlink);

/// Return `inode`'s block-size shift (`i_blkbits`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_blkbits(inode: *const HkInode) -> u32 {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.blkbits()
}
export_symbol!(hk_inode_blkbits);

/// Return `inode`'s encoded device number (`i_rdev`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_rdev(inode: *const HkInode) -> u64 {
    // SAFETY: caller contract.
    u64::from(unsafe { inode_ref(inode) }.rdev.to_user())
}
export_symbol!(hk_inode_rdev);

/// Return `inode`'s generation number (`i_generation`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_gen(inode: *const HkInode) -> u32 {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.i_generation
}
export_symbol!(hk_inode_gen);

/// Return `inode`'s version counter (`i_version`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_iversion(inode: *const HkInode) -> u64 {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.iversion()
}
export_symbol!(hk_inode_iversion);

/// Increment `inode`'s version counter (`inode_inc_iversion`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_inc_iversion(inode: *const HkInode) {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.inc_iversion();
}
export_symbol!(hk_inode_inc_iversion);

/// Read `inode`'s timestamps into any non-null output pointers.
///
/// # Safety
/// `inode` must be valid; each non-null output pointer must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_times(
    inode: *const HkInode,
    atime: *mut HkTimespec,
    mtime: *mut HkTimespec,
    ctime: *mut HkTimespec,
) {
    // SAFETY: caller contract.
    let i = unsafe { inode_ref(inode) };
    if !atime.is_null() {
        let t = i.atime();
        // SAFETY: caller provided valid pointer.
        unsafe {
            *atime = HkTimespec {
                sec: t.sec,
                nsec: i64::from(t.nsec),
            };
        }
    }
    if !mtime.is_null() {
        let t = i.mtime();
        // SAFETY: caller provided valid pointer.
        unsafe {
            *mtime = HkTimespec {
                sec: t.sec,
                nsec: i64::from(t.nsec),
            };
        }
    }
    if !ctime.is_null() {
        let t = i.ctime();
        // SAFETY: caller provided valid pointer.
        unsafe {
            *ctime = HkTimespec {
                sec: t.sec,
                nsec: i64::from(t.nsec),
            };
        }
    }
}
export_symbol!(hk_inode_times);

/// Directly set `inode`'s timestamps without invoking `setattr` (Linux `setattr_copy` / `inode_set_*time`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_set_times_raw(
    inode: *const HkInode,
    has_a: bool,
    a: HkTimespec,
    has_m: bool,
    m: HkTimespec,
    has_c: bool,
    c: HkTimespec,
) {
    // SAFETY: caller contract.
    let i = unsafe { inode_ref(inode) };
    if has_a {
        i.set_atime(hk_ts_from(a));
    }
    if has_m {
        i.set_mtime(hk_ts_from(m));
    }
    if has_c {
        i.set_ctime(hk_ts_from(c));
    }
}
export_symbol!(hk_inode_set_times_raw);

/// Return whether `inode` requires synchronous writes (`IS_SYNC`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_is_sync(inode: *const HkInode) -> bool {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.is_sync()
}
export_symbol!(hk_inode_is_sync);

/// Return whether `inode` requires synchronous directory updates (`IS_DIRSYNC`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_is_dirsync(inode: *const HkInode) -> bool {
    // SAFETY: caller contract.
    let i = unsafe { inode_ref(inode) };
    i.is_sync()
        || i.superblock()
            .is_some_and(|sb| sb.flags() & (SB_SYNCHRONOUS | SB_DIRSYNC) != 0)
}
export_symbol!(hk_inode_is_dirsync);

/// Strip SUID/SGID privileges on `inode` after a write (`file_remove_privs`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_remove_privs(inode: *const HkInode) {
    // SAFETY: caller contract.
    crate::fs::dac::remove_privs(unsafe { inode_ref(inode) });
}
export_symbol!(hk_inode_remove_privs);

/// Wait for all in-flight direct I/O on `inode` (`inode_dio_wait`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_dio_wait(inode: *const HkInode) {
    // SAFETY: caller contract.
    unsafe { inode_ref(inode) }.inode_dio_wait();
}
export_symbol!(hk_inode_dio_wait);

/// Mark `inode` dirty for writeback (`mark_inode_dirty`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_mark_dirty(inode: *const HkInode) {
    // SAFETY: caller contract.
    fs_writeback::mark_inode_dirty(unsafe { inode_ref(inode) });
}
export_symbol!(hk_inode_mark_dirty);

/// Mark `inode` dirty for metadata sync (`mark_inode_dirty_sync`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_mark_dirty_sync(inode: *const HkInode) {
    // SAFETY: caller contract.
    fs_writeback::mark_inode_dirty_sync(unsafe { inode_ref(inode) });
}
export_symbol!(hk_inode_mark_dirty_sync);

/// Flag `inode` as having dirty metadata awaiting writeback (`I_METADATA_WRITEBACK`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_set_metadata_writeback(inode: *const HkInode) {
    // SAFETY: caller contract.
    fs_writeback::set_inode_metadata_writeback(unsafe { inode_ref(inode) });
}
export_symbol!(hk_inode_set_metadata_writeback);

/// Synchronize `inode`'s dirty metadata (`sync_inode_metadata`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_sync_metadata(inode: *const HkInode, wait: bool) -> i32 {
    // SAFETY: caller contract.
    err_to_i32(fs_writeback::sync_inode_metadata(
        unsafe { inode_ref(inode) },
        wait,
    ))
}
export_symbol!(hk_inode_sync_metadata);

/// Write `inode` back immediately (`write_inode_now`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_write_now(inode: *const HkInode, wait: bool) -> i32 {
    // SAFETY: caller contract.
    err_to_i32(fs_writeback::write_inode_now(
        unsafe { inode_ref(inode) },
        wait,
    ))
}
export_symbol!(hk_inode_write_now);

/// Truncate `inode`'s page cache past `new_size` (`truncate_pagecache`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_truncate_pagecache(inode: *const HkInode, new_size: u64) {
    // SAFETY: caller contract.
    crate::mm::cache::truncate::truncate_pagecache(unsafe { inode_ref(inode) }, new_size);
}
export_symbol!(hk_inode_truncate_pagecache);

/// Update `inode` size and truncate its page cache (`truncate_setsize`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_truncate_setsize(inode: *const HkInode, new_size: u64) {
    // SAFETY: caller contract.
    crate::mm::cache::truncate::truncate_setsize(unsafe { inode_ref(inode) }, new_size);
}
export_symbol!(hk_inode_truncate_setsize);

/// Throttle dirty pages for `inode` (`balance_dirty_pages`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_balance_dirty_pages(inode: *const HkInode) {
    // SAFETY: caller contract.
    crate::mm::cache::writeback::balance_dirty_pages(unsafe { inode_ref(inode) });
}
export_symbol!(hk_inode_balance_dirty_pages);

/// Write back and wait for dirty pages of `inode` in `[start, end]` (`filemap_write_and_wait_range`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_filemap_write_and_wait_range(
    inode: *const HkInode,
    start: u64,
    end: u64,
) -> i32 {
    // SAFETY: caller contract.
    err_to_i32(filemap::write_and_wait_range(
        unsafe { inode_ref(inode) },
        start,
        end,
    ))
}
export_symbol!(hk_inode_filemap_write_and_wait_range);

/// Zero-fill contiguous expansion up to `size` (`generic_cont_expand_simple`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_cont_expand(inode: *const HkInode, size: u64) -> i32 {
    // SAFETY: caller contract.
    err_to_i32(buffer::generic_cont_expand_simple(
        unsafe { inode_ref(inode) },
        size,
    ))
}
export_symbol!(hk_inode_cont_expand);

/// Zero the partial tail block of `inode` starting at `from` (`block_truncate_page`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_inode_block_truncate_page(inode: *const HkInode, from: u64) -> i32 {
    // SAFETY: caller contract.
    err_to_i32(buffer::block_truncate_page(
        unsafe { inode_ref(inode) },
        from,
        mod_get_block_trampoline,
    ))
}
export_symbol!(hk_inode_block_truncate_page);

// Inode cache (icache)

/// Lookup an inode in `sb`'s icache by `(hashval, test_cb)`, returning an owned `*mut HkInode` or null.
///
/// # Safety
/// `sb` and `test_cb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_icache_lookup(
    sb: *const HkSb,
    hashval: u64,
    test_cb: extern "C" fn(*const HkInode, *mut c_void) -> bool,
    ctx: *mut c_void,
) -> *mut HkInode {
    // SAFETY: caller contract.
    let s = unsafe { sb_ref(sb) };
    let Some(sb_arc) = mod_sb_data(s).and_then(|d| d.sb.upgrade()) else {
        return core::ptr::null_mut();
    };
    match icache::ilookup5(&sb_arc, hashval, &|i: &Inode| {
        test_cb(core::ptr::from_ref(i).cast::<HkInode>(), ctx)
    }) {
        Some(i) => inode_into_raw(i),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_icache_lookup);

/// Lookup an inode in `sb`'s icache by its `ino` directly.
///
/// # Safety
/// `sb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_icache_lookup_ino(sb: *const HkSb, ino: u64) -> *mut HkInode {
    // SAFETY: caller contract.
    let s = unsafe { sb_ref(sb) };
    let Some(sb_arc) = mod_sb_data(s).and_then(|d| d.sb.upgrade()) else {
        return core::ptr::null_mut();
    };
    match icache::ilookup5(&sb_arc, ino, &|i: &Inode| i.ino == ino) {
        Some(i) => inode_into_raw(i),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_icache_lookup_ino);

/// Insert `inode` into the icache under `hashval`.
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_icache_insert(inode: *const HkInode, hashval: u64) {
    // SAFETY: borrow `InodeRef` without taking ownership of caller's reference.
    let r = ManuallyDrop::new(unsafe { InodeRef::from_raw(inode.cast::<Inode>()) });
    icache::insert_inode_hash(&r, hashval);
}
export_symbol!(hk_icache_insert);

/// Atomically lookup-or-insert `candidate` into `sb`'s icache (Linux `iget5`).
/// Consumes `candidate` and returns an owned `*mut HkInode` (either existing or `candidate`).
///
/// # Safety
/// `sb`, `candidate` (owned), and `test_cb` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_icache_iget5(
    sb: *const HkSb,
    hashval: u64,
    test_cb: extern "C" fn(*const HkInode, *mut c_void) -> bool,
    ctx: *mut c_void,
    candidate: *mut HkInode,
) -> *mut HkInode {
    // SAFETY: caller transfers ownership of `candidate`.
    let cand = unsafe { inode_from_raw(candidate) };
    // SAFETY: caller contract.
    let s = unsafe { sb_ref(sb) };
    let Some(sb_arc) = mod_sb_data(s).and_then(|d| d.sb.upgrade()) else {
        return core::ptr::null_mut();
    };
    let mut cand_opt = Some(cand);
    match icache::iget5(
        &sb_arc,
        hashval,
        &|i: &Inode| test_cb(core::ptr::from_ref(i).cast::<HkInode>(), ctx),
        || Ok(cand_opt.take().expect("iget5 called once")),
    ) {
        Ok(i) => inode_into_raw(i),
        Err(_) => core::ptr::null_mut(),
    }
}
export_symbol!(hk_icache_iget5);

/// Remove `inode` from the icache hash table.
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_icache_remove(inode: *const HkInode) {
    // SAFETY: caller contract.
    icache::remove_inode_hash(unsafe { inode_ref(inode) });
}
export_symbol!(hk_icache_remove);

/// Rehash `inode` under a new `hashval` in the icache (e.g. vfat rename changes `i_pos`).
///
/// # Safety
/// `inode` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_icache_rehash(inode: *const HkInode, hashval: u64) {
    // SAFETY: borrow `InodeRef` without taking ownership of caller's reference.
    let r = ManuallyDrop::new(unsafe { InodeRef::from_raw(inode.cast::<Inode>()) });
    icache::rehash(&r, hashval);
}
export_symbol!(hk_icache_rehash);

// Dentry, directory emit, file & fsync helpers

/// Return `dentry`'s filesystem-private `d_time` stamp.
///
/// # Safety
/// `dentry` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dentry_d_time(dentry: *const HkDentry) -> u64 {
    // SAFETY: caller contract.
    unsafe { &*dentry.cast::<Dentry>() }.d_time()
}
export_symbol!(hk_dentry_d_time);

/// Set `dentry`'s filesystem-private `d_time` stamp.
///
/// # Safety
/// `dentry` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dentry_set_d_time(dentry: *const HkDentry, t: u64) {
    // SAFETY: caller contract.
    unsafe { &*dentry.cast::<Dentry>() }.set_d_time(t);
}
export_symbol!(hk_dentry_set_d_time);

/// Return an owned reference to `dentry`'s inode, or null if negative.
///
/// # Safety
/// `dentry` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dentry_inode(dentry: *const HkDentry) -> *mut HkInode {
    // SAFETY: caller contract.
    match unsafe { &*dentry.cast::<Dentry>() }.get_inode() {
        Some(i) => inode_into_raw(i),
        None => core::ptr::null_mut(),
    }
}
export_symbol!(hk_dentry_inode);

/// Return a borrowed pointer to `file`'s inode, or null if unset.
///
/// # Safety
/// `file` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_file_inode(file: *const HkFile) -> *const HkInode {
    // SAFETY: caller contract; `file` holds its dentry/inode live.
    unsafe { &*file.cast::<File>() }
        .get_inode()
        .map_or(core::ptr::null(), |i| {
            core::ptr::from_ref::<Inode>(&*i).cast::<HkInode>()
        })
}
export_symbol!(hk_file_inode);

/// Current directory iteration position (`ctx.pos`).
///
/// # Safety
/// `ctx` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dir_pos(ctx: *const HkDirCtx) -> u64 {
    // SAFETY: caller contract.
    unsafe { &*ctx.cast::<DirContext<'_>>() }.pos
}
export_symbol!(hk_dir_pos);

/// Update directory iteration position (`ctx.pos`).
///
/// # Safety
/// `ctx` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dir_set_pos(ctx: *mut HkDirCtx, pos: u64) {
    // SAFETY: caller contract.
    unsafe { &mut *ctx.cast::<DirContext<'_>>() }.pos = pos;
}
export_symbol!(hk_dir_set_pos);

/// Emit one directory entry at `pos` into `ctx` (returns `false` when buffer is full).
///
/// # Safety
/// `ctx` must be valid; `name` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_dir_emit(
    ctx: *mut HkDirCtx,
    pos: u64,
    ino: u64,
    ftype: u8,
    name: *const u8,
    len: usize,
) -> bool {
    // SAFETY: caller contract.
    let c = unsafe { &mut *ctx.cast::<DirContext<'_>>() };
    // SAFETY: caller contract.
    let slice = unsafe { core::slice::from_raw_parts(name, len) };
    let file_type = match ftype {
        4 => FileType::Directory,
        8 => FileType::Regular,
        10 => FileType::Symlink,
        2 => FileType::CharDev,
        6 => FileType::BlockDev,
        1 => FileType::Fifo,
        12 => FileType::Socket,
        _ => FileType::Regular,
    };
    let Ok(name_vec) = crate::util::kmem::try_to_vec(slice) else {
        return false;
    };
    c.emit_at(
        pos,
        DirEntry {
            ino,
            file_type,
            name: name_vec,
        },
    )
}
export_symbol!(hk_dir_emit);

/// Case-insensitive name hash (Linux `full_name_hash` case-folded ASCII).
///
/// # Safety
/// `name` must be readable for `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_name_hash_nocase(name: *const u8, len: usize) -> u64 {
    // SAFETY: caller contract.
    crate::fs::name::name_hash_nocase(unsafe { core::slice::from_raw_parts(name, len) })
}
export_symbol!(hk_name_hash_nocase);

/// `simple_fsync_noflush` for module `fsync` implementations.
///
/// # Safety
/// `file` must be valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hk_simple_fsync_noflush(
    file: *const HkFile,
    start: u64,
    end: u64,
    datasync: bool,
) -> i32 {
    // SAFETY: caller contract.
    let f = unsafe { &*file.cast::<File>() };
    err_to_i32(crate::fs::libfs::simple_fsync_noflush(
        f, start, end, datasync,
    ))
}
export_symbol!(hk_simple_fsync_noflush);
