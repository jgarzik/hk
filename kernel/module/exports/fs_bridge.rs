//! Bridge adapting a `.ko` module's `#[repr(C)]` `HkFsOps` into hk's kernel
//! VFS traits (`FileSystemType`, `SuperOps`, `InodeOps`, `FileOps`, `Aops`,
//! `DentryOps`, `ExportOps`), pinning the owning module's refcount for the
//! lifetime of every mounted superblock.

use crate::util::kmem::TryReserveExt;
use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use crate::fs::dentry::{Dentry, DentryOps, DentryRef, LookupBits, d_find_alias_by};
use crate::fs::direct_io::{self, DirectIoOps};
use crate::fs::fhandle::{Encoded, ExportOps};
use crate::fs::file::{DirContext, File, FileOps, RwFlags};
use crate::fs::inode::{
    DevId, Found, Iattr, Inode, InodeAttr, InodeMode, InodeOps, InodeRef, RcuInode, TimeUpdate,
    Timespec, generic_fillattr, generic_update_time, setattr_copy, setattr_prepare,
};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::pageio::buffer::{self, MapBh, MappingMetadataBhs};
use crate::fs::pageio::fs_writeback::{SyncMode, WritebackControl, mark_inode_dirty};
use crate::fs::pageio::mpage;
use crate::fs::superblock::{
    FileSystemType, FsContext, FsInfo, FsSupers, FsType, SbLocked, StatFs, SuperBlock,
    SuperBlockData, SuperOps, get_tree_bdev, get_tree_nodev, kill_anon_super, kill_block_super,
    register_fs, unregister_fs,
};
use crate::mm::cache::filemap::{self, AddressSpace, Aops};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};
use crate::util::list::ArcList;

use super::super::fs_abi::{
    HK_ATTR_ATIME, HK_ATTR_ATIME_SET, HK_ATTR_BLKSIZE, HK_ATTR_BLOCKS, HK_ATTR_CTIME,
    HK_ATTR_FORCE, HK_ATTR_GID, HK_ATTR_KILL_SGID, HK_ATTR_KILL_SUID, HK_ATTR_MODE, HK_ATTR_MTIME,
    HK_ATTR_MTIME_SET, HK_ATTR_OPEN, HK_ATTR_SIZE, HK_ATTR_TOUCH, HK_ATTR_UID, HK_TIME_ATIME,
    HK_TIME_MTIME_CTIME, HkDentry, HkDentryOps, HkDirCtx, HkFile, HkFound, HkFsOps, HkIattr,
    HkInode, HkInodeAttr, HkMapBh, HkRcuInode, HkSb, HkStatFs, HkTimespec,
};
use super::super::loader::Module;
use super::super::{errno_to_err, errno_to_result};

fn ts_to_hk(ts: Timespec) -> HkTimespec {
    HkTimespec {
        sec: ts.sec,
        nsec: i64::from(ts.nsec),
    }
}

pub(super) fn hk_ts_from(ts: HkTimespec) -> Timespec {
    Timespec {
        sec: ts.sec,
        nsec: ts.nsec.clamp(0, 999_999_999) as u32,
    }
}

fn iattr_to_hk(attr: &Iattr) -> HkIattr {
    let mut valid = 0u32;
    let mode = match attr.mode {
        Some(m) => {
            valid |= HK_ATTR_MODE;
            m
        }
        None => 0,
    };
    let uid = match attr.uid {
        Some(u) => {
            valid |= HK_ATTR_UID;
            u
        }
        None => 0,
    };
    let gid = match attr.gid {
        Some(g) => {
            valid |= HK_ATTR_GID;
            g
        }
        None => 0,
    };
    let size = match attr.size {
        Some(s) => {
            valid |= HK_ATTR_SIZE;
            s
        }
        None => 0,
    };
    let atime = match attr.atime {
        Some(t) => {
            valid |= HK_ATTR_ATIME;
            ts_to_hk(t)
        }
        None => HkTimespec::default(),
    };
    let mtime = match attr.mtime {
        Some(t) => {
            valid |= HK_ATTR_MTIME;
            ts_to_hk(t)
        }
        None => HkTimespec::default(),
    };
    let ctime = match attr.ctime {
        Some(t) => {
            valid |= HK_ATTR_CTIME;
            ts_to_hk(t)
        }
        None => HkTimespec::default(),
    };
    if attr.atime_set {
        valid |= HK_ATTR_ATIME_SET;
    }
    if attr.mtime_set {
        valid |= HK_ATTR_MTIME_SET;
    }
    if attr.force {
        valid |= HK_ATTR_FORCE;
    }
    if attr.kill_suid {
        valid |= HK_ATTR_KILL_SUID;
    }
    if attr.kill_sgid {
        valid |= HK_ATTR_KILL_SGID;
    }
    if attr.open {
        valid |= HK_ATTR_OPEN;
    }
    if attr.touch {
        valid |= HK_ATTR_TOUCH;
    }
    HkIattr {
        valid,
        mode,
        _pad: 0,
        uid,
        gid,
        size,
        atime,
        mtime,
        ctime,
    }
}

/// Convert an owned `*mut HkInode` returned by a module callback back to `InodeRef`.
///
/// # Safety
/// `ptr` must be a non-null pointer originally produced by `InodeRef::into_raw` in
/// `hk_inode_new`/`hk_inode_ref`/`hk_icache_*`, transferring ownership here.
pub(super) unsafe fn inode_from_raw(ptr: *mut HkInode) -> InodeRef {
    // SAFETY: caller contract.
    unsafe { InodeRef::from_raw(ptr.cast::<Inode>()) }
}

/// Transfer ownership of an `InodeRef` to a module as `*mut HkInode`.
pub(super) fn inode_into_raw(inode: InodeRef) -> *mut HkInode {
    InodeRef::into_raw(inode).cast_mut().cast::<HkInode>()
}

/// Per-superblock wrapper holding the module's opaque `s_fs_info` pointer and
/// its drop callback. (The owning `.ko` module is pinned by `SuperBlock._owner`
/// in `alloc_super`, matching Linux `get_filesystem`/`put_filesystem`.)
pub(super) struct ModuleSbData {
    pub(super) sb: Weak<SuperBlock>,
    source: Vec<u8>,
    /// Set once during `fill_super`, read lock-free on every VFS op.
    data: spin::Once<(*mut c_void, Option<extern "C" fn(*mut c_void)>)>,
}

// SAFETY: module filesystem data pointer is shared across threads under the
// module's own synchronization (exact same contract as `SuperBlockData`).
unsafe impl Send for ModuleSbData {}
// SAFETY: see above.
unsafe impl Sync for ModuleSbData {}

impl SuperBlockData for ModuleSbData {}

impl ModuleSbData {
    pub(super) fn set_data(&self, ptr: *mut c_void, drop_fn: Option<extern "C" fn(*mut c_void)>) {
        self.data.call_once(|| (ptr, drop_fn));
    }

    pub(super) fn get_data(&self) -> *mut c_void {
        self.data
            .get()
            .map_or(core::ptr::null_mut(), |&(ptr, _)| ptr)
    }

    pub(super) fn source(&self) -> &[u8] {
        &self.source
    }
}

impl Drop for ModuleSbData {
    fn drop(&mut self) {
        if let Some(&(ptr, drop_fn)) = self.data.get()
            && !ptr.is_null()
            && let Some(f) = drop_fn
        {
            f(ptr);
        }
    }
}

/// Per-inode private data wrapper holding a module's opaque pointer + drop fn
/// and optional `MappingMetadataBhs` for dirty metadata buffer tracking
/// (`fsync` / `evict_inode`), stored once in `Inode::data`.
///
/// The module's opaque pointer is released synchronously in `evict_inode` (via
/// `drop_ptr`, while the owning `.ko` module is still pinned), while `mmb`
/// stays alive until `Inode`'s RCU callback (`i_callback`) drops this struct a
/// grace period after `mmb_invalidate`.
pub(super) struct ModuleInodeData {
    ptr: AtomicPtr<c_void>,
    drop_fn: Option<extern "C" fn(*mut c_void)>,
    mmb: Option<MappingMetadataBhs>,
}

// SAFETY: module private inode data pointer is shared across threads under the
// module's own synchronization; `mmb` is `Send + Sync`.
unsafe impl Send for ModuleInodeData {}
// SAFETY: see above.
unsafe impl Sync for ModuleInodeData {}

impl ModuleInodeData {
    pub(super) fn new(
        ptr: *mut c_void,
        drop_fn: Option<extern "C" fn(*mut c_void)>,
        mmb: Option<MappingMetadataBhs>,
    ) -> Self {
        Self {
            ptr: AtomicPtr::new(ptr),
            drop_fn,
            mmb,
        }
    }

    pub(super) fn set_ptr(&self, ptr: *mut c_void) {
        self.ptr.store(ptr, Ordering::Release);
    }

    pub(super) fn ptr(&self) -> *mut c_void {
        self.ptr.load(Ordering::Acquire)
    }

    /// Invoke `drop_fn` once if a non-null module pointer is attached, clearing
    /// the slot atomically so `Drop` will not double-free it.
    fn drop_ptr(&self) {
        let p = self.ptr.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null()
            && let Some(f) = self.drop_fn
        {
            f(p);
        }
    }
}

impl Drop for ModuleInodeData {
    fn drop(&mut self) {
        self.drop_ptr();
        if let Some(ref mmb) = self.mmb {
            // SAFETY: either dropped from `Inode`'s RCU callback a grace period
            // after `evict_inode` invalidated `mmb`, or dropped immediately on
            // `hk_inode_new` OOM before any buffer was ever attached (`used == false`).
            unsafe { mmb.rcu_passed() };
        }
    }
}

/// Run `f` on `inode`'s `MappingMetadataBhs` (returns `EIO` if not created with `has_mmb`).
pub(super) fn with_inode_mmb<R>(
    inode: &Inode,
    f: impl FnOnce(&MappingMetadataBhs) -> R,
) -> Result<R, KernelError> {
    let mmb = inode
        .data::<ModuleInodeData>()
        .and_then(|d| d.mmb.as_ref())
        .ok_or(KernelError::Io)?;
    Ok(f(mmb))
}

/// Extract `&ModuleSbData` from a superblock.
pub(super) fn mod_sb_data(sb: &SuperBlock) -> Option<&ModuleSbData> {
    // SAFETY: `ModuleFs::put_super` releases `s_fs_info` only via `kill_fs_info_rcu`,
    // and callers hold an active reference on `sb`, a live inode of `sb`, or `put_super`.
    unsafe { sb.fs_info_ref::<ModuleSbData>() }
}

/// Extract `&ModuleFs` from a superblock's registered [`FileSystemType`].
fn fs_of_sb(sb: &SuperBlock) -> Option<&ModuleFs> {
    sb.fs_type.mod_fs.as_deref()
}

/// Extract `&ModuleFs` from an inode.
fn fs_of_inode(inode: &Inode) -> Option<&ModuleFs> {
    let sb = inode.superblock()?;
    fs_of_sb(sb)
}

/// Kernel adapter for one registered `.ko` filesystem, hung directly off
/// [`FileSystemType::mod_fs`].
pub(crate) struct ModuleFs {
    pub(crate) ops: HkFsOps,
    has_d_ops: bool,
    has_d_revalidate: bool,
    has_d_revalidate_rcu: bool,
}

/// Opaque registration handle returned to `hk_register_fs` / `hk_unregister_fs`.
pub(super) struct ModFsReg {
    fs_type: Arc<FileSystemType>,
}

// SAFETY: `HkFsOps` contains immutable static code pointers inside a pinned `.ko`
// module that cannot unload while registered or mounted.
unsafe impl Send for ModuleFs {}
// SAFETY: see above.
unsafe impl Sync for ModuleFs {}

/// Live module superblock `HkDentryOps` table keyed by `SuperBlock` address.
///
/// Allows RCU-context dentry ops (`mod_d_hash`, `mod_d_compare`,
/// `mod_d_revalidate_rcu`) to look up copied function pointers without
/// upgrading or dropping `Arc<SuperBlock>` inside an RCU read guard (dropping
/// the last `Arc<SuperBlock>` can sleep via `BlockDevice::drop` -> `iput`).
///
/// Entries are removed and `synchronize_rcu()` is waited for in
/// `mod_kill_block_super` before `SuperBlock` drops its `_owner: ModuleRef`,
/// guaranteeing module `.text` remains mapped for every RCU reader.
struct ModSbDopsEntry {
    sb_addr: usize,
    ops: HkDentryOps,
}

// SAFETY: `HkDentryOps` contains immutable static code pointers inside a pinned
// module whose unload waits on `synchronize_rcu()` in `mod_kill_block_super`.
unsafe impl Send for ModSbDopsEntry {}

static MOD_SB_DOPS: crate::sync::Spinlock<Vec<ModSbDopsEntry>> =
    crate::sync::Spinlock::new(Vec::new());

fn register_sb_dops(sb: &SuperBlock, ops: HkDentryOps) -> Result<(), KernelError> {
    let sb_addr = core::ptr::from_ref(sb).addr();
    let mut entry = Some(ModSbDopsEntry { sb_addr, ops });
    crate::util::kmem::grow_locked(
        || MOD_SB_DOPS.lock(),
        |g| &mut **g,
        |mut list| {
            if let Some(e) = entry.take() {
                list.push(e);
            }
        },
    )
}

fn unregister_sb_dops(sb: &SuperBlock) {
    let sb_addr = core::ptr::from_ref(sb).addr();
    MOD_SB_DOPS.lock().retain(|e| e.sb_addr != sb_addr);
}

#[inline]
fn sb_dops_rcu(dentry: &Dentry) -> Option<HkDentryOps> {
    let sb_addr = Weak::as_ptr(&dentry.sb).addr();
    let list = MOD_SB_DOPS.lock();
    list.iter().find(|e| e.sb_addr == sb_addr).map(|e| e.ops)
}

/// Shared static `DentryOps` tables for loadable filesystem modules.
static MOD_DENTRY_OPS_NOREVAL: DentryOps = DentryOps {
    d_hash: Some(mod_d_hash),
    d_compare: Some(mod_d_compare),
    ..DentryOps::NONE
};

static MOD_DENTRY_OPS: DentryOps = DentryOps {
    d_hash: Some(mod_d_hash),
    d_compare: Some(mod_d_compare),
    d_revalidate: Some(mod_d_revalidate),
    ..DentryOps::NONE
};

static MOD_DENTRY_OPS_RCU: DentryOps = DentryOps {
    d_hash: Some(mod_d_hash),
    d_compare: Some(mod_d_compare),
    d_revalidate: Some(mod_d_revalidate),
    d_revalidate_rcu: Some(mod_d_revalidate_rcu),
    ..DentryOps::NONE
};

fn mod_d_hash(parent: &Dentry, name: &[u8]) -> u64 {
    if let Some(d_ops) = sb_dops_rcu(parent)
        && let Some(f) = d_ops.d_hash
    {
        return f(
            core::ptr::from_ref(parent).cast::<HkDentry>(),
            name.as_ptr(),
            name.len(),
        );
    }
    crate::fs::name::name_hash(name)
}

fn mod_d_compare(dentry: &Dentry, stored: &[u8], name: &[u8]) -> bool {
    if let Some(d_ops) = sb_dops_rcu(dentry)
        && let Some(f) = d_ops.d_compare
    {
        return f(
            core::ptr::from_ref(dentry).cast::<HkDentry>(),
            stored.as_ptr(),
            stored.len(),
            name.as_ptr(),
            name.len(),
        );
    }
    stored == name
}

fn mod_d_revalidate(
    dir: &Inode,
    dentry: &Dentry,
    inode: Option<&Inode>,
    flags: LookupBits,
) -> Result<bool, KernelError> {
    if let Some(fs) = fs_of_inode(dir)
        && let Some(f) = fs.ops.d_ops.d_revalidate
    {
        let i_ptr = inode.map_or(core::ptr::null(), |i| {
            core::ptr::from_ref(i).cast::<HkInode>()
        });
        let rc = f(
            core::ptr::from_ref(dir).cast::<HkInode>(),
            core::ptr::from_ref(dentry).cast::<HkDentry>(),
            i_ptr,
            flags.bits(),
        );
        if rc < 0 {
            return Err(errno_to_err(rc));
        }
        return Ok(rc != 0);
    }
    Ok(true)
}

fn mod_d_revalidate_rcu(
    dir: RcuInode<'_>,
    dentry: &Dentry,
    inode: Option<RcuInode<'_>>,
    flags: LookupBits,
) -> Result<bool, KernelError> {
    if let Some(d_ops) = sb_dops_rcu(dentry)
        && let Some(f) = d_ops.d_revalidate_rcu
    {
        let i_ptr = inode.map_or(core::ptr::null(), |i| i.as_ptr().cast::<HkRcuInode>());
        let rc = f(
            dir.as_ptr().cast::<HkRcuInode>(),
            core::ptr::from_ref(dentry).cast::<HkDentry>(),
            i_ptr,
            flags.bits(),
        );
        if rc < 0 {
            return Err(errno_to_err(rc));
        }
        return Ok(rc != 0);
    }
    Err(KernelError::NoChild)
}

impl ModuleFs {
    pub(crate) fn i_ops(&self) -> &'static dyn InodeOps {
        if self.ops.maps_cache != 0 {
            &MOD_INODE_OPS_CACHE
        } else {
            &MOD_INODE_OPS_NOCACHE
        }
    }

    pub(crate) fn f_ops(&self) -> &'static dyn FileOps {
        &MOD_FILE_OPS
    }

    pub(crate) fn aops(&self) -> &'static dyn Aops {
        &MOD_AOPS
    }

    fn s_ops(&self) -> &'static dyn SuperOps {
        if self.ops.export_ops.encode_fh.is_some() {
            &MOD_SUPER_OPS_EXPORT
        } else {
            &MOD_SUPER_OPS_NOEXPORT
        }
    }

    fn call_get_block(
        &self,
        inode: &Inode,
        iblock: u64,
        bh: &MapBh,
        create: bool,
    ) -> Result<(), KernelError> {
        let Some(f) = self.ops.get_block else {
            return Err(KernelError::OperationNotSupported);
        };
        let rc = f(
            core::ptr::from_ref(inode).cast::<HkInode>(),
            iblock,
            core::ptr::from_ref(bh).cast::<HkMapBh>(),
            create,
        );
        errno_to_result(rc)
    }

    fn mmu_private_atomic<'a>(&self, inode: &'a Inode) -> Option<&'a AtomicU64> {
        let f = self.ops.mmu_private_ptr?;
        let p = f(core::ptr::from_ref(inode).cast::<HkInode>());
        if p.is_null() {
            None
        } else {
            // SAFETY: module guarantees the returned `AtomicU64` lives inside `inode`'s
            // private data for as long as `inode` is borrowed.
            Some(unsafe { &*p })
        }
    }

    fn call_write_failed(&self, inode: &Inode, to: u64) {
        if let Some(f) = self.ops.write_failed {
            f(core::ptr::from_ref(inode).cast::<HkInode>(), to);
        }
    }

    fn call_post_write(
        &self,
        inode: &Inode,
        start: u64,
        end: u64,
        is_dio: bool,
    ) -> Result<(), KernelError> {
        if let Some(f) = self.ops.post_write {
            return errno_to_result(f(
                core::ptr::from_ref(inode).cast::<HkInode>(),
                start,
                end,
                is_dio,
            ));
        }
        Ok(())
    }

    pub(crate) fn buffered_write(
        &self,
        inode: &InodeRef,
        from: &mut IovSource<'_>,
        pos: u64,
    ) -> Result<usize, KernelError> {
        if from.is_empty() {
            return Ok(0);
        }
        let max_sz = if self.ops.max_file_size != 0 {
            self.ops.max_file_size
        } else {
            i64::MAX as u64
        };
        if pos.saturating_add(from.len() as u64) > max_sz {
            return Err(KernelError::FileTooLarge);
        }
        let n = filemap::write_iter(inode, from, pos)?;
        crate::mm::cache::writeback::balance_dirty_pages(inode);
        Ok(n)
    }
}

impl DirectIoOps for ModuleFs {
    fn get_block(
        &self,
        inode: &Inode,
        iblock: u64,
        bh: &MapBh,
        create: bool,
    ) -> Result<(), KernelError> {
        self.call_get_block(inode, iblock, bh, create)
    }

    fn mmu_private(&self, inode: &Inode) -> u64 {
        match self.mmu_private_atomic(inode) {
            Some(a) => a.load(Ordering::Relaxed),
            None => u64::MAX,
        }
    }

    fn write_failed(&self, inode: &Inode, to: u64) {
        self.call_write_failed(inode, to);
    }

    fn post_write(
        &self,
        inode: &Inode,
        start: u64,
        end: u64,
        is_dio: bool,
    ) -> Result<(), KernelError> {
        self.call_post_write(inode, start, end, is_dio)
    }

    fn buffered_write(
        &self,
        inode: &InodeRef,
        from: &mut IovSource<'_>,
        pos: u64,
    ) -> Result<usize, KernelError> {
        ModuleFs::buffered_write(self, inode, from, pos)
    }
}

/// Static trampoline `GetBlock` for `buffer::*` / `mpage::*` functions.
pub(super) fn mod_get_block_trampoline(
    inode: &Inode,
    iblock: u64,
    bh: &MapBh,
    create: bool,
) -> Result<(), KernelError> {
    let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
    fs.call_get_block(inode, iblock, bh, create)
}

fn mod_get_block_bmap_trampoline(
    inode: &Inode,
    iblock: u64,
    bh: &MapBh,
    create: bool,
) -> Result<(), KernelError> {
    let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
    if let Some(f) = fs.ops.get_block_bmap {
        let rc = f(
            core::ptr::from_ref(inode).cast::<HkInode>(),
            iblock,
            core::ptr::from_ref(bh).cast::<HkMapBh>(),
        );
        return errno_to_result(rc);
    }
    fs.call_get_block(inode, iblock, bh, create)
}

// Aops (page cache via buffer heads & mpage)

struct ModAops;

static MOD_AOPS: ModAops = ModAops;

impl Aops for ModAops {
    fn dirty_folio(&self, m: &AddressSpace, phys: u64) {
        buffer::block_dirty_folio(m, phys);
    }

    fn read_folio(
        &self,
        inode: &Inode,
        page: crate::mm::alloc::folio::FolioLock<'_>,
        index: u64,
    ) -> Result<(), KernelError> {
        let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
        if let Some(f) = fs.ops.read_inline_page {
            let pa = page.phys();
            page.zero_all();
            let rc = f(
                core::ptr::from_ref(inode).cast::<HkInode>(),
                index,
                page.virt_mut_ptr(),
                1 << crate::mm::PAGE_SHIFT,
            );
            if rc > 0 {
                filemap::set_uptodate(pa.as_u64());
                return Ok(());
            }
            if rc < 0 {
                return errno_to_result(rc);
            }
        }
        mpage::mpage_read_folio(inode, page, mod_get_block_trampoline);
        Ok(())
    }

    fn writepage(
        &self,
        inode: &Inode,
        page: &crate::mm::alloc::folio::FolioLock<'_>,
        _index: u64,
    ) -> Result<(), KernelError> {
        mpage::mpage_write_folio(inode, page, mod_get_block_trampoline)
    }

    fn write_begin(
        &self,
        inode: &Inode,
        pos: u64,
        len: usize,
    ) -> Result<crate::mm::alloc::folio::LockedFolio, KernelError> {
        let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
        if let Some(pre) = fs.ops.pre_write {
            errno_to_result(pre(core::ptr::from_ref(inode).cast::<HkInode>(), pos, len))?;
        }
        let r = if fs.ops.use_cont_write != 0
            && let Some(mmu) = fs.mmu_private_atomic(inode)
        {
            buffer::cont_write_begin(inode, pos, len, mod_get_block_trampoline, mmu)
        } else {
            buffer::block_write_begin(inode, pos, len, mod_get_block_trampoline)
        };
        if r.is_err() {
            fs.call_write_failed(inode, pos + len as u64);
        }
        r
    }

    fn write_end(
        &self,
        inode: &Inode,
        pos: u64,
        len: usize,
        copied: usize,
        page: crate::mm::alloc::folio::LockedFolio,
    ) -> usize {
        let written = buffer::generic_write_end(inode, pos, len, copied, page);
        if let Some(fs) = fs_of_inode(inode) {
            if written < len {
                fs.call_write_failed(inode, pos + len as u64);
            }
            if written > 0 {
                let _ = fs.call_post_write(inode, pos, pos + written as u64, false);
            }
        }
        written
    }

    fn invalidate_folio(
        &self,
        m: &AddressSpace,
        page: &crate::mm::alloc::folio::FolioLock<'_>,
        offset: usize,
        length: usize,
    ) {
        buffer::block_invalidate_folio(m, page, offset, length);
    }

    fn release_folio(&self, m: &AddressSpace, phys: u64) -> bool {
        buffer::try_to_free_buffers(Some(m), phys)
    }

    fn bmap(&self, inode: &Inode, block: u64) -> Result<u64, KernelError> {
        Ok(buffer::generic_block_bmap(
            inode,
            block,
            mod_get_block_bmap_trampoline,
        ))
    }
}

// ExportOps

struct ModExportOps;

static MOD_EXPORT_OPS: ModExportOps = ModExportOps;

impl ExportOps for ModExportOps {
    fn encode_fh(&self, inode: &InodeRef, fh: &mut [u32]) -> Encoded {
        let Some(fs) = fs_of_inode(inode) else {
            return Err(0);
        };
        let Some(f) = fs.ops.export_ops.encode_fh else {
            return Err(0);
        };
        let rc = f(
            core::ptr::from_ref(&**inode).cast::<HkInode>(),
            fh.as_mut_ptr(),
            fh.len(),
        );
        if rc < 0 {
            Err((-rc) as usize)
        } else {
            let ty = ((rc >> 16) & 0xff) as u8;
            let words = (rc & 0xffff) as usize;
            Ok((ty, words))
        }
    }

    fn fh_to_dentry(
        &self,
        sb: &Arc<SuperBlock>,
        fh: &[u32],
        ty: i32,
    ) -> Result<Option<DentryRef>, KernelError> {
        let Some(fs) = fs_of_sb(sb) else {
            return Ok(None);
        };
        let Some(f) = fs.ops.export_ops.fh_to_inode else {
            return Ok(None);
        };
        let mut err = 0i32;
        let ptr = f(
            core::ptr::from_ref(&**sb).cast::<HkSb>(),
            fh.as_ptr(),
            fh.len(),
            ty,
            &raw mut err,
        );
        if err < 0 {
            return Err(errno_to_err(err));
        }
        if ptr.is_null() {
            return Ok(None);
        }
        // SAFETY: `fh_to_inode` returns an owned `*mut HkInode` from `hk_inode_ref`/`hk_icache_*`.
        let inode = unsafe { inode_from_raw(ptr) };
        Ok(d_find_alias_by(&inode, |_| true))
    }
}

// SuperOps

struct ModSuperOps {
    has_export: bool,
}

static MOD_SUPER_OPS_NOEXPORT: ModSuperOps = ModSuperOps { has_export: false };
static MOD_SUPER_OPS_EXPORT: ModSuperOps = ModSuperOps { has_export: true };

impl SuperOps for ModSuperOps {
    fn write_inode(&self, inode: &Inode, wbc: &WritebackControl) -> Result<(), KernelError> {
        let Some(fs) = fs_of_inode(inode) else {
            return Ok(());
        };
        let Some(f) = fs.ops.write_inode else {
            return Ok(());
        };
        errno_to_result(f(
            core::ptr::from_ref(inode).cast::<HkInode>(),
            wbc.sync_mode == SyncMode::All,
        ))
    }

    fn sync_inode_metadata(
        &self,
        inode: &Inode,
        wbc: &WritebackControl,
    ) -> Result<(), KernelError> {
        let Some(fs) = fs_of_inode(inode) else {
            return Ok(());
        };
        let Some(f) = fs.ops.sync_inode_metadata else {
            return Ok(());
        };
        errno_to_result(f(
            core::ptr::from_ref(inode).cast::<HkInode>(),
            wbc.sync_mode == SyncMode::All,
        ))
    }

    fn put_super(&self, sb: &SuperBlock) {
        if let Some(fs) = fs_of_sb(sb)
            && let Some(f) = fs.ops.put_super
        {
            f(core::ptr::from_ref(sb).cast::<HkSb>());
        }
        sb.kill_fs_info_rcu();
    }

    fn sync_fs(&self, sb: &SuperBlock, wait: bool) -> Result<(), KernelError> {
        let Some(fs) = fs_of_sb(sb) else {
            return Ok(());
        };
        let Some(f) = fs.ops.sync_fs else {
            return Ok(());
        };
        errno_to_result(f(core::ptr::from_ref(sb).cast::<HkSb>(), wait))
    }

    fn statfs(&self, sb: &SuperBlock) -> Result<StatFs, KernelError> {
        let Some(fs) = fs_of_sb(sb) else {
            return Ok(StatFs::default());
        };
        let Some(f) = fs.ops.statfs else {
            return Ok(StatFs::default());
        };
        let mut out = HkStatFs::default();
        errno_to_result(f(core::ptr::from_ref(sb).cast::<HkSb>(), &raw mut out))?;
        Ok(StatFs {
            f_type: out.f_type as u64,
            f_bsize: out.f_bsize,
            f_blocks: out.f_blocks,
            f_bfree: out.f_bfree,
            f_bavail: out.f_bavail,
            f_files: out.f_files,
            f_ffree: out.f_ffree,
            f_namelen: out.f_namelen,
        })
    }

    fn remount(&self, sb: &SuperBlock, ro: bool, data: &[u8]) -> Result<(), KernelError> {
        let Some(fs) = fs_of_sb(sb) else {
            return Ok(());
        };
        let Some(f) = fs.ops.remount else {
            return Ok(());
        };
        errno_to_result(f(
            core::ptr::from_ref(sb).cast::<HkSb>(),
            ro,
            data.as_ptr(),
            data.len(),
        ))
    }

    fn show_options(&self, sb: &SuperBlock, out: &mut Vec<u8>) {
        extern "C" fn emit_cb(ctx: *mut c_void, ptr: *const u8, len: usize) {
            if ptr.is_null() || len == 0 {
                return;
            }
            // SAFETY: `ctx` is `&mut Vec<u8>` passed directly below; `ptr..ptr+len` is valid.
            let out = unsafe { &mut *ctx.cast::<Vec<u8>>() };
            // SAFETY: caller contract.
            let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
            let _ = out.ktry_reserve(slice.len());
            if out.capacity() - out.len() >= slice.len() {
                out.extend_from_slice(slice);
            }
        }
        if let Some(fs) = fs_of_sb(sb)
            && let Some(f) = fs.ops.show_options
        {
            f(
                core::ptr::from_ref(sb).cast::<HkSb>(),
                emit_cb,
                core::ptr::from_mut(out).cast::<c_void>(),
            );
        }
    }

    fn export_op(&self) -> Option<&'static dyn ExportOps> {
        self.has_export
            .then_some(&MOD_EXPORT_OPS as &'static dyn ExportOps)
    }
}

// InodeOps

struct ModInodeOps {
    maps_cache: bool,
}

static MOD_INODE_OPS_NOCACHE: ModInodeOps = ModInodeOps { maps_cache: false };
static MOD_INODE_OPS_CACHE: ModInodeOps = ModInodeOps { maps_cache: true };

impl InodeOps for ModInodeOps {
    fn lookup(&self, dir: &Inode, name: &[u8], flags: LookupBits) -> Result<Found, KernelError> {
        let fs = fs_of_inode(dir).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.lookup else {
            return Err(KernelError::NotFound);
        };
        let mut out = HkFound {
            inode: core::ptr::null_mut(),
            d_time: 0,
        };
        errno_to_result(f(
            core::ptr::from_ref(dir).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
            flags.bits(),
            &raw mut out,
        ))?;
        let inode = if out.inode.is_null() {
            None
        } else {
            // SAFETY: `lookup` returns an owned `*mut HkInode`.
            Some(unsafe { inode_from_raw(out.inode) })
        };
        Ok(Found {
            inode,
            d_time: out.d_time,
        })
    }

    fn create(&self, dir: &Inode, name: &[u8], mode: InodeMode) -> Result<InodeRef, KernelError> {
        let fs = fs_of_inode(dir).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.create else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut err = 0i32;
        let ptr = f(
            core::ptr::from_ref(dir).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
            mode.raw(),
            &raw mut err,
        );
        if ptr.is_null() {
            return Err(errno_to_err(err));
        }
        // SAFETY: `create` returns an owned `*mut HkInode`.
        Ok(unsafe { inode_from_raw(ptr) })
    }

    fn mkdir(&self, dir: &Inode, name: &[u8], mode: InodeMode) -> Result<InodeRef, KernelError> {
        let fs = fs_of_inode(dir).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.mkdir else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut err = 0i32;
        let ptr = f(
            core::ptr::from_ref(dir).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
            mode.raw(),
            &raw mut err,
        );
        if ptr.is_null() {
            return Err(errno_to_err(err));
        }
        // SAFETY: `mkdir` returns an owned `*mut HkInode`.
        Ok(unsafe { inode_from_raw(ptr) })
    }

    fn mknod(
        &self,
        dir: &Inode,
        name: &[u8],
        mode: InodeMode,
        rdev: DevId,
    ) -> Result<InodeRef, KernelError> {
        let fs = fs_of_inode(dir).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.mknod else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut err = 0i32;
        let ptr = f(
            core::ptr::from_ref(dir).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
            mode.raw(),
            u64::from(rdev.to_user()),
            &raw mut err,
        );
        if ptr.is_null() {
            return Err(errno_to_err(err));
        }
        // SAFETY: `mknod` returns an owned `*mut HkInode`.
        Ok(unsafe { inode_from_raw(ptr) })
    }

    fn symlink(&self, dir: &Inode, name: &[u8], target: &[u8]) -> Result<InodeRef, KernelError> {
        let fs = fs_of_inode(dir).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.symlink else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut err = 0i32;
        let ptr = f(
            core::ptr::from_ref(dir).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
            target.as_ptr(),
            target.len(),
            &raw mut err,
        );
        if ptr.is_null() {
            return Err(errno_to_err(err));
        }
        // SAFETY: `symlink` returns an owned `*mut HkInode`.
        Ok(unsafe { inode_from_raw(ptr) })
    }

    fn readlink(&self, inode: &Inode) -> Result<Vec<u8>, KernelError> {
        let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.readlink else {
            return Err(KernelError::OperationNotSupported);
        };
        let mut buf = crate::util::kmem::try_vec(4096, 0u8)?;
        let n = f(
            core::ptr::from_ref(inode).cast::<HkInode>(),
            buf.as_mut_ptr(),
            buf.len(),
        );
        if n < 0 {
            return Err(errno_to_err(n as i32));
        }
        buf.truncate((n as usize).min(buf.len()));
        Ok(buf)
    }

    fn link(&self, dir: &Inode, name: &[u8], inode: &InodeRef) -> Result<(), KernelError> {
        let fs = fs_of_inode(dir).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.link else {
            return Err(KernelError::OperationNotSupported);
        };
        errno_to_result(f(
            core::ptr::from_ref(dir).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
            core::ptr::from_ref(&**inode).cast::<HkInode>(),
        ))
    }

    fn unlink(&self, dir: &Inode, name: &[u8], d: &Dentry) -> Result<(), KernelError> {
        let fs = fs_of_inode(dir).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.unlink else {
            return Err(KernelError::OperationNotSupported);
        };
        errno_to_result(f(
            core::ptr::from_ref(dir).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
            core::ptr::from_ref(d).cast::<HkDentry>(),
        ))
    }

    fn rmdir(&self, dir: &Inode, name: &[u8], d: &Dentry) -> Result<(), KernelError> {
        let fs = fs_of_inode(dir).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.rmdir else {
            return Err(KernelError::OperationNotSupported);
        };
        errno_to_result(f(
            core::ptr::from_ref(dir).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
            core::ptr::from_ref(d).cast::<HkDentry>(),
        ))
    }

    fn rename(
        &self,
        old_dir: &Inode,
        old_name: &[u8],
        new_dir: &InodeRef,
        new_name: &[u8],
        flags: u32,
    ) -> Result<(), KernelError> {
        let fs = fs_of_inode(old_dir).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.rename else {
            return Err(KernelError::OperationNotSupported);
        };
        errno_to_result(f(
            core::ptr::from_ref(old_dir).cast::<HkInode>(),
            old_name.as_ptr(),
            old_name.len(),
            core::ptr::from_ref(&**new_dir).cast::<HkInode>(),
            new_name.as_ptr(),
            new_name.len(),
            flags,
        ))
    }

    fn fallocate(
        &self,
        inode: &InodeRef,
        mode: i32,
        offset: u64,
        len: u64,
    ) -> Result<(), KernelError> {
        let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.fallocate else {
            return Err(KernelError::OperationNotSupported);
        };
        errno_to_result(f(
            core::ptr::from_ref(&**inode).cast::<HkInode>(),
            mode,
            offset,
            len,
        ))
    }

    fn maps_cache(&self) -> bool {
        self.maps_cache
    }

    fn update_time(&self, inode: &Inode, what: TimeUpdate, now: Timespec) {
        if let Some(fs) = fs_of_inode(inode)
            && let Some(f) = fs.ops.update_time
        {
            let w = match what {
                TimeUpdate::Atime => HK_TIME_ATIME,
                TimeUpdate::CMtime => HK_TIME_MTIME_CTIME,
            };
            f(
                core::ptr::from_ref(inode).cast::<HkInode>(),
                w,
                ts_to_hk(now),
            );
        } else {
            generic_update_time(inode, what, now);
            mark_inode_dirty(inode);
        }
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        setattr_prepare(inode, attr)?;
        let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
        if let Some(f) = fs.ops.setattr {
            let hk = iattr_to_hk(attr);
            errno_to_result(f(
                core::ptr::from_ref(&**inode).cast::<HkInode>(),
                &raw const hk,
            ))
        } else {
            if attr.size.is_some() {
                return Err(KernelError::OperationNotSupported);
            }
            setattr_copy(inode, attr);
            mark_inode_dirty(inode);
            Ok(())
        }
    }

    fn getattr(&self, inode: &Inode) -> InodeAttr {
        let mut a = generic_fillattr(inode);
        if let Some(fs) = fs_of_inode(inode)
            && let Some(f) = fs.ops.getattr
        {
            let mut out = HkInodeAttr::default();
            f(core::ptr::from_ref(inode).cast::<HkInode>(), &raw mut out);
            if out.valid_mask & HK_ATTR_BLOCKS != 0 {
                a.blocks = out.blocks;
            }
            if out.valid_mask & HK_ATTR_BLKSIZE != 0 {
                a.blksize = out.blksize;
            }
        }
        a
    }

    fn evict_inode(&self, inode: &Inode) {
        if let Some(fs) = fs_of_inode(inode)
            && let Some(f) = fs.ops.evict_inode
        {
            f(core::ptr::from_ref(inode).cast::<HkInode>());
        }
        if let Some(d) = inode.data::<ModuleInodeData>() {
            if let Some(ref mmb) = d.mmb {
                buffer::mmb_invalidate(mmb);
            }
            d.drop_ptr();
        }
    }

    fn getxattr(&self, inode: &Inode, name: &[u8], value: &mut [u8]) -> Result<usize, KernelError> {
        let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.getxattr else {
            return Err(KernelError::OperationNotSupported);
        };
        let n = f(
            core::ptr::from_ref(inode).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
            value.as_mut_ptr(),
            value.len(),
        );
        if n < 0 {
            Err(errno_to_err(n as i32))
        } else {
            Ok(n as usize)
        }
    }

    fn setxattr(
        &self,
        inode: &Inode,
        name: &[u8],
        value: &[u8],
        flags: u32,
    ) -> Result<(), KernelError> {
        let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.setxattr else {
            return Err(KernelError::OperationNotSupported);
        };
        errno_to_result(f(
            core::ptr::from_ref(inode).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
            value.as_ptr(),
            value.len(),
            flags,
        ))
    }

    fn listxattr(&self, inode: &Inode, list: &mut [u8]) -> Result<usize, KernelError> {
        let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.listxattr else {
            return Err(KernelError::OperationNotSupported);
        };
        let n = f(
            core::ptr::from_ref(inode).cast::<HkInode>(),
            list.as_mut_ptr(),
            list.len(),
        );
        if n < 0 {
            Err(errno_to_err(n as i32))
        } else {
            Ok(n as usize)
        }
    }

    fn removexattr(&self, inode: &Inode, name: &[u8]) -> Result<(), KernelError> {
        let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.removexattr else {
            return Err(KernelError::OperationNotSupported);
        };
        errno_to_result(f(
            core::ptr::from_ref(inode).cast::<HkInode>(),
            name.as_ptr(),
            name.len(),
        ))
    }
}

// FileOps

struct ModFileOps;

static MOD_FILE_OPS: ModFileOps = ModFileOps;

impl FileOps for ModFileOps {
    fn f_mode(&self, file: &File) -> crate::fs::FMode {
        if let Some(inode) = file.get_inode()
            && inode.mode().is_file()
            && fs_of_inode(&inode).is_some_and(|fs| fs.ops.can_odirect != 0)
        {
            crate::fs::FMode::CAN_ODIRECT | crate::fs::FMode::CAN_ASYNC_DIO
        } else {
            crate::fs::FMode::empty()
        }
    }

    fn dio_submit(
        &self,
        file: &File,
        io: Arc<dyn crate::block::dio::AsyncIo>,
        pos: u64,
        write: bool,
        flags: RwFlags,
    ) -> Result<Option<usize>, KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let fs = fs_of_inode(&inode).ok_or(KernelError::Io)?;
        direct_io::submit(fs, file, io, pos, write, flags)
    }

    fn mmap(
        &self,
        file: &File,
        _req: &crate::fs::MmapReq,
    ) -> Result<crate::fs::MmapSpec, KernelError> {
        match file.get_inode() {
            Some(i) if i.mode().is_dir() => Err(KernelError::NoDevice),
            _ => Ok(crate::fs::MmapSpec::page_cache()),
        }
    }

    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        if flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let fs = fs_of_inode(&inode).ok_or(KernelError::Io)?;
        let pos = at.unwrap_or_else(|| file.get_pos());
        if let Some(read_fn) = fs.ops.read_file {
            let mut total = 0usize;
            let mut kbuf = crate::util::kmem::try_vec(to.len().min(65536), 0u8)?;
            while !to.is_empty() {
                let chunk = to.len().min(kbuf.len());
                let n = read_fn(
                    core::ptr::from_ref(file).cast::<HkFile>(),
                    pos + total as u64,
                    kbuf.as_mut_ptr(),
                    chunk,
                );
                if n < 0 {
                    if total > 0 {
                        break;
                    }
                    return Err(errno_to_err(n as i32));
                }
                let got = (n as usize).min(chunk);
                if got == 0 {
                    break;
                }
                let copied = to.copy_to(&kbuf[..got])?;
                total += copied;
                if copied < got || got < chunk {
                    break;
                }
            }
            if at.is_none() {
                file.advance_pos(total as u64);
            }
            return Ok(total);
        }
        let n = if fs.ops.can_odirect != 0
            && flags.contains(RwFlags::DIRECT)
            && to.pinnable()
            && inode.mode().is_file()
        {
            direct_io::read(fs, &inode, to, pos)?
        } else {
            filemap::read_iter(&inode, to, pos)?
        };
        if at.is_none() {
            file.advance_pos(n as u64);
        }
        Ok(n)
    }

    fn write_iter(
        &self,
        file: &File,
        from: &mut IovSource<'_>,
        at: Option<u64>,
        flags: RwFlags,
    ) -> Result<usize, KernelError> {
        if flags.nowait() {
            return Err(KernelError::OperationNotSupported);
        }
        crate::fs::file::generic_file_write_iter(file, from, at, flags, |inode, from, pos| {
            let fs = fs_of_inode(inode).ok_or(KernelError::Io)?;
            if let Some(write_fn) = fs.ops.write_file {
                let mut total = 0usize;
                let mut kbuf = crate::util::kmem::try_vec(from.len().min(65536), 0u8)?;
                while !from.is_empty() {
                    let chunk = from.len().min(kbuf.len());
                    let got = from.copy_from(&mut kbuf[..chunk])?;
                    if got == 0 {
                        break;
                    }
                    let n = write_fn(
                        core::ptr::from_ref(file).cast::<HkFile>(),
                        pos + total as u64,
                        kbuf.as_ptr(),
                        got,
                    );
                    if n < 0 {
                        if total > 0 {
                            break;
                        }
                        return Err(errno_to_err(n as i32));
                    }
                    let written = (n as usize).min(got);
                    total += written;
                    if written < got {
                        break;
                    }
                }
                return Ok(total);
            }
            if fs.ops.can_odirect != 0
                && flags.contains(RwFlags::DIRECT)
                && from.pinnable()
                && !from.is_empty()
            {
                direct_io::write(fs, inode, from, pos)
            } else {
                fs.buffered_write(inode, from, pos)
            }
        })
    }

    fn fsync(&self, file: &File, start: u64, end: u64, datasync: bool) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        if let Some(fs) = fs_of_inode(&inode)
            && let Some(f) = fs.ops.fsync
        {
            return errno_to_result(f(
                core::ptr::from_ref(file).cast::<HkFile>(),
                start,
                end,
                datasync,
            ));
        }
        crate::fs::libfs::simple_fsync_noflush(file, start, end, datasync)?;
        if let Some(sb) = inode.superblock()
            && let Some(bdev) = sb.bdev()
        {
            crate::block::bdev::blkdev_issue_flush(bdev)?;
        }
        Ok(())
    }

    fn readdir(&self, file: &File, ctx: &mut DirContext<'_>) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let fs = fs_of_inode(&inode).ok_or(KernelError::Io)?;
        let Some(f) = fs.ops.readdir else {
            return Err(KernelError::NotDirectory);
        };
        errno_to_result(f(
            core::ptr::from_ref(file).cast::<HkFile>(),
            core::ptr::from_mut(ctx).cast::<HkDirCtx>(),
        ))
    }
}

// Registration & mount trampoline

fn mod_kill_block_super(sb: &SuperBlock, g: crate::fs::superblock::SbUmount<'_>) {
    kill_block_super(sb, g);
    unregister_sb_dops(sb);
    // Drain any RCU dentry-op reader that copied a module function pointer
    // from `MOD_SB_DOPS` before `SuperBlock` releases `_owner: ModuleRef`.
    crate::sync::rcu::synchronize();
}

fn mod_kill_anon_super(sb: &SuperBlock, g: crate::fs::superblock::SbUmount<'_>) {
    kill_anon_super(sb, g);
    unregister_sb_dops(sb);
    crate::sync::rcu::synchronize();
}

fn mod_fs_fill(fs: &ModuleFs, fc: &FsContext<'_>, sb: &Arc<SuperBlock>) -> Result<(), KernelError> {
    if fs.has_d_revalidate_rcu {
        sb.set_d_op(&MOD_DENTRY_OPS_RCU);
    } else if fs.has_d_revalidate {
        sb.set_d_op(&MOD_DENTRY_OPS);
    } else if fs.has_d_ops {
        sb.set_d_op(&MOD_DENTRY_OPS_NOREVAL);
    }
    let mut source = Vec::new();
    source
        .ktry_reserve_exact(fc.source.len())
        .map_err(|_| KernelError::OutOfMemory)?;
    source.extend_from_slice(fc.source);
    let sb_data = try_arc(ModuleSbData {
        sb: Arc::downgrade(sb),
        source,
        data: spin::Once::new(),
    })?;
    sb.set_fs_info(FsInfo::new(sb_data)?);
    if fs.has_d_ops {
        register_sb_dops(sb, fs.ops.d_ops)?;
    }
    let rc = (fs.ops.fill_super)(
        core::ptr::from_ref(&**sb).cast::<HkSb>(),
        fc.data.as_ptr(),
        fc.data.len(),
    );
    if rc != 0 {
        if fs.has_d_ops {
            unregister_sb_dops(sb);
        }
        sb.kill_fs_info_rcu();
        return errno_to_result(rc);
    }
    Ok(())
}

fn mod_fs_mount(fc: &FsContext<'_>) -> Result<SbLocked, KernelError> {
    let fs = fc.fs_type.mod_fs.as_deref().ok_or(KernelError::NoDevice)?;
    let s_op = fs.s_ops();
    if fs.ops.fs_flags & super::super::fs_abi::FS_REQUIRES_DEV != 0 {
        get_tree_bdev(fc, s_op, |sb| mod_fs_fill(fs, fc, sb))
    } else {
        get_tree_nodev(fc, s_op, |sb| mod_fs_fill(fs, fc, sb))
    }
}

/// Register a module filesystem and return an opaque handle for `unregister`.
pub(super) fn register_mod_fs(
    ops: HkFsOps,
    owner: Option<Arc<Module>>,
) -> Result<*mut ModFsReg, KernelError> {
    if ops.name.is_null() {
        return Err(KernelError::InvalidArgument);
    }
    // SAFETY: `ops.name` is a NUL-terminated C string inside the module's static memory.
    let name_str = unsafe { core::ffi::CStr::from_ptr(ops.name.cast()) }
        .to_str()
        .map_err(|_| KernelError::InvalidArgument)?;
    let mut name_buf = String::new();
    name_buf
        .ktry_reserve_exact(name_str.len())
        .map_err(|_| KernelError::OutOfMemory)?;
    name_buf.push_str(name_str);

    let has_d_revalidate = ops.d_ops.d_revalidate.is_some();
    let has_d_revalidate_rcu = ops.d_ops.d_revalidate_rcu.is_some();
    let has_d_ops = ops.d_ops.d_hash.is_some()
        || ops.d_ops.d_compare.is_some()
        || has_d_revalidate
        || has_d_revalidate_rcu;

    let mfs = try_box(ModuleFs {
        ops,
        has_d_ops,
        has_d_revalidate,
        has_d_revalidate_rcu,
    })?;
    let kill_sb = if ops.fs_flags & super::super::fs_abi::FS_REQUIRES_DEV != 0 {
        mod_kill_block_super
    } else {
        mod_kill_anon_super
    };
    let fs_type = try_arc(FileSystemType {
        name: Cow::Owned(name_buf),
        fs_flags: ops.fs_flags,
        mount: mod_fs_mount,
        kill_sb,
        owner,
        mod_fs: Some(mfs),
        fs_supers: FsSupers::new(ArcList::new()),
    })?;

    let ft_handle = FsType::Dyn(fs_type.clone());
    register_fs(ft_handle.clone())?;

    match try_box(ModFsReg { fs_type }) {
        Ok(reg) => Ok(Box::into_raw(reg)),
        Err(e) => {
            let _ = unregister_fs(&ft_handle);
            Err(e)
        }
    }
}

/// Unregister a module filesystem previously registered via `register_mod_fs`.
///
/// # Safety
/// `handle` must have been returned by `register_mod_fs` and no superblocks of
/// this filesystem may remain active (enforced by module refcount).
pub(super) unsafe fn unregister_mod_fs(handle: *mut ModFsReg) -> Result<(), KernelError> {
    if handle.is_null() {
        return Err(KernelError::InvalidArgument);
    }
    // SAFETY: `handle` came from `Box::into_raw` in `register_mod_fs`.
    let reg = unsafe { Box::from_raw(handle) };
    unregister_fs(&FsType::Dyn(reg.fs_type))
}
