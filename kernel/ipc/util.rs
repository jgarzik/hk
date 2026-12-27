//! IPC Utilities - ID allocation, permission checking, common infrastructure
//!
//! This module provides:
//! - ID allocation with sequence numbers (prevents ABA problems)
//! - Permission checking following Linux semantics
//! - Common traits and structures for IPC objects

use crate::sync::{SpinRwLock, Spinlock};
use crate::util::idr::{Idr, IdrAllocError};
use crate::util::rbtree::{RbTree, RbTreeNode, RbTreeNodeReservation};
use crate::util::xarray::{FreedNodes, Preload};
use alloc::sync::Arc;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::ipc::{IPC_CREAT, IPC_EXCL, IPC_PRIVATE};
use crate::task::{Cred, Gid, Uid};
use crate::time::realtime_secs;
use crate::util::error::{KernelError, KernelResult};

// ID Allocation Constants

/// Maximum index value (15 bits for 32k entries)
const IPCMNI: u32 = 32768;

/// Shift for sequence number in ID
const IPCMNI_SEQ_SHIFT: u32 = 16;

/// Maximum sequence value
const IPCMNI_SEQ_MAX: u32 = 0x8000;

// IPC Permission Structure (kernel-internal)

/// Mutable fields of KernIpcPerm, inside its lock (Linux: ipcperms() is
/// called with the object lock held)
pub struct KernIpcPermMutable {
    /// IPC identifier (composite: seq << 16 | idx) - set once during allocation
    pub id: i32,
    /// Current owner UID - can be changed via IPC_SET
    pub uid: u32,
    /// Current owner GID - can be changed via IPC_SET
    pub gid: u32,
    /// Permission mode bits (rwxrwxrwx, plus high flags such as SHM_DEST)
    pub mode: u16,
    /// Sequence number for ID validation - set once during allocation
    pub seq: u32,
    /// Last change time in seconds (creation, IPC_SET, semctl SETVAL/SETALL)
    pub ctime: i64,
}

/// Kernel IPC permission structure
///
/// This is the kernel-internal version, NOT the user-space ABI structure.
/// Each IPC object embeds this for common permission/ID tracking.
///
/// # Locking
/// The mutable fields are inside `lock` (spin leaf).
pub struct KernIpcPerm {
    /// The mutable fields (Linux kern_ipc_perm.lock)
    pub lock: Spinlock<KernIpcPermMutable>,
    /// Deletion marker (lock-free, checked under RCU-like patterns)
    pub deleted: AtomicBool,
    /// User-supplied key; IPC_PRIVATE once a removed shm segment lives
    /// on (Linux ipc_set_key_private), changed under the table's lock
    key: core::sync::atomic::AtomicI32,
    /// Creator UID (immutable after creation)
    pub cuid: u32,
    /// Creator GID (immutable after creation)
    pub cgid: u32,
}

impl KernIpcPerm {
    /// Create new permission structure from the current task's credentials.
    pub fn new(key: i32, mode: u16) -> Self {
        crate::task::with_current_cred(|cred| Self::new_with_cred(key, mode, cred))
    }

    /// Create new permission structure from explicit credentials.
    pub fn new_with_cred(key: i32, mode: u16, cred: &Cred) -> Self {
        let uid = cred.euid.raw();
        let gid = cred.egid.raw();
        Self {
            lock: Spinlock::new(KernIpcPermMutable {
                id: -1,
                uid,
                gid,
                mode: mode & 0o777,
                seq: 0,
                ctime: realtime_secs(),
            }),
            deleted: AtomicBool::new(false),
            key: core::sync::atomic::AtomicI32::new(key),
            cuid: uid,
            cgid: gid,
        }
    }

    /// The owner may change the object (IPC_SET, IPC_RMID): its uid, its
    /// creator, or CAP_SYS_ADMIN (Linux ipcctl_obtain_check)
    pub fn is_owner_cred(inner: &KernIpcPermMutable, perm_cuid: u32, cred: &Cred) -> bool {
        let uid = cred.euid.raw();
        uid == inner.uid
            || uid == perm_cuid
            || crate::fs::dac::capable(cred, crate::task::CAP_SYS_ADMIN)
    }

    /// Update owner UID, GID, low 9 permission bits (preserving high flags
    /// such as `SHM_DEST`), and `ctime` (Linux `ipc_update_perm`).
    pub fn update_perm_at(&self, uid: Uid, gid: Gid, mode: u16, now: i64) {
        let mut inner = self.lock.lock();
        inner.uid = uid.raw();
        inner.gid = gid.raw();
        inner.mode = (inner.mode & !0o777) | (mode & 0o777);
        inner.ctime = now;
    }

    /// Update `ctime` to the current time (e.g., `semctl(SETVAL)` / `SETALL`).
    pub fn touch_ctime(&self) {
        self.lock.lock().ctime = realtime_secs();
    }

    /// The key (IPC_PRIVATE after `IpcIds::set_key_private`)
    pub fn key(&self) -> i32 {
        self.key.load(Ordering::Relaxed)
    }

    /// Mark as deleted
    pub fn mark_deleted(&self) {
        self.deleted.store(true, Ordering::Release);
    }

    /// Check if deleted
    pub fn is_deleted(&self) -> bool {
        self.deleted.load(Ordering::Acquire)
    }

    /// Fill user-space `ipc64_perm` structure and return `ctime` from the
    /// same lock acquisition.
    pub fn fill_ipc64_perm(&self, out: &mut crate::ipc::Ipc64Perm) -> i64 {
        let inner = self.lock.lock();
        out.key = self.key();
        out.uid = inner.uid;
        out.gid = inner.gid;
        out.cuid = self.cuid;
        out.cgid = self.cgid;
        out.mode = inner.mode;
        out.seq = inner.seq as u16;
        out.__pad1 = [0; 2];
        out.__pad2 = 0;
        out.__pad3 = 0;
        out.__unused1 = 0;
        out.__unused2 = 0;
        inner.ctime
    }
}

/// Lookup and permission mode for [`IpcIds::stat_object`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatKind {
    /// `IPC_STAT`: look up by composite ID, check read permission, return `0`.
    Id,
    /// `MSG_STAT` / `SEM_STAT` / `SHM_STAT`: look up by table slot index,
    /// check read permission, return the object's full composite IPC ID.
    Index,
    /// `MSG_STAT_ANY` / `SEM_STAT_ANY` / `SHM_STAT_ANY`: look up by table slot
    /// index without the read permission check (Linux 4.17+ semantics), return
    /// the object's full composite IPC ID.
    IndexAny,
}

// IPC Object Trait

/// Trait for all IPC objects (shm segments, sem arrays, msg queues)
pub trait IpcObject: Send + Sync {
    /// Get the permission structure
    fn perm(&self) -> &KernIpcPerm;

    /// Called when object should be freed
    fn destroy(&self);
}

// IPC IDs Table

/// Inner state of IPC IDs table (protected by SpinRwLock)
pub struct IpcIdsInner<T> {
    /// Number of allocated IDs
    pub in_use: u32,
    /// Global sequence number
    pub seq: u32,
    /// Index -> `Arc::into_raw(obj) as u64` (Linux `ipcs_idr`).
    /// Owns one strong `Arc<T>` reference per occupied slot; removed
    /// references and retired XArray nodes are dropped after unlocking.
    ipcs_idr: Idr,
    /// Key -> index, for non-private keys (Linux `key_ht`)
    pub key_map: RbTree<i32, u32>,
    _marker: PhantomData<Arc<T>>,
}

impl<T> IpcIdsInner<T> {
    fn new() -> Self {
        Self {
            in_use: 0,
            seq: 0,
            ipcs_idr: Idr::new(),
            key_map: RbTree::new(),
            _marker: PhantomData,
        }
    }

    /// Borrow the object at slot `idx` while `self` is locked.
    fn get(&self, idx: u32) -> Option<&T> {
        let raw = self.ipcs_idr.find(idx)?;
        // SAFETY: every entry in `ipcs_idr` is a live `Arc::into_raw` owned by
        // `self` until removed or destroyed.
        Some(unsafe { &*crate::util::addr::word::<T>(raw).cast_const() })
    }

    /// Clone an `Arc<T>` for the object at slot `idx` while `self` is locked.
    fn get_arc(&self, idx: u32) -> Option<Arc<T>> {
        let raw = self.ipcs_idr.find(idx)?;
        let ptr = crate::util::addr::word::<T>(raw).cast_const();
        // SAFETY: every entry in `ipcs_idr` is a live `Arc::into_raw` owned by
        // `self` until removed or destroyed.
        unsafe {
            Arc::increment_strong_count(ptr);
            Some(Arc::from_raw(ptr))
        }
    }

    /// Set the cyclic allocation cursor (tests forcing wrap-around).
    #[cfg(test)]
    pub fn set_cursor(&mut self, next: u32) {
        self.ipcs_idr.set_cursor(next);
    }
}

impl<T> Drop for IpcIdsInner<T> {
    fn drop(&mut self) {
        self.ipcs_idr.destroy(&mut |raw| {
            // SAFETY: every entry in `ipcs_idr` is an `Arc::into_raw` inserted
            // by `IpcIds::alloc_id` and owned by `self` until removed or
            // destroyed here.
            drop(unsafe { Arc::from_raw(crate::util::addr::word::<T>(raw).cast_const()) });
        });
    }
}

/// What a removal took off the table, freed after the lock
type IdsRemoved<T> = (Arc<T>, FreedNodes, Option<RbTreeNode<i32, u32>>);

/// IPC IDs table - manages IPC object IDs for a namespace (one per
/// object type, Linux ipc_ids)
pub struct IpcIds<T> {
    /// Serializes creation and removal (Linux ids->rwsem, held for write
    /// by ipcget, IPC_RMID and IPC_SET): a key's lookup, the limit
    /// checks and the insert are one step, so IPC_CREAT|IPC_EXCL creates
    /// one object and the namespace totals never overshoot. Sleeping;
    /// `inner` (the lookup table, Linux's idr) is taken under it.
    pub rwsem: crate::sync::RwSem<()>,
    pub inner: SpinRwLock<IpcIdsInner<T>>,
}

impl<T: IpcObject> IpcIds<T> {
    /// Create new empty IDs table
    pub fn new() -> Self {
        Self {
            rwsem: crate::sync::RwSem::new(()),
            inner: SpinRwLock::new(IpcIdsInner::new()),
        }
    }

    /// Insert `obj` under a new id, the next free index after the last
    /// one given, cyclically (Linux `ipc_addid`, `ipc_idr_alloc`); called
    /// with `rwsem` held for write. The id on success.
    pub(super) fn alloc_id(&self, obj: Arc<T>, max_ids: u32) -> KernelResult<i32> {
        let key = obj.perm().key();
        let key_res = if key != IPC_PRIVATE {
            Some(RbTreeNodeReservation::new()?)
        } else {
            None
        };
        let mut pre = None;
        loop {
            let mut inner = self.inner.write();

            if inner.in_use >= max_ids || inner.in_use >= IPCMNI {
                return Err(KernelError::NoSpace);
            }

            let raw = Arc::as_ptr(&obj) as u64;
            let (idx, wrapped) = match inner
                .ipcs_idr
                .alloc_cyclic(raw, 0, IPCMNI - 1, pre.as_mut())
            {
                Ok(pair) => pair,
                Err(IdrAllocError::NoSpace) => return Err(KernelError::NoSpace),
                Err(IdrAllocError::NeedPreload) => {
                    drop(inner);
                    if pre.is_some() {
                        return Err(KernelError::OutOfMemory);
                    }
                    pre = Some(Preload::new().ok_or(KernelError::OutOfMemory)?);
                    continue;
                }
            };
            // Transfer the table's strong reference for the stored raw pointer.
            let _ = Arc::into_raw(obj.clone());

            // Update sequence number whenever cyclic allocation wraps
            if wrapped {
                inner.seq = inner.seq.wrapping_add(1);
                if inner.seq >= IPCMNI_SEQ_MAX {
                    inner.seq = 0;
                }
            }

            // Calculate composite ID
            let id = ((inner.seq << IPCMNI_SEQ_SHIFT) | idx) as i32;

            // Update object's perm (lock protected)
            {
                let mut perm = obj.perm().lock.lock();
                perm.id = id;
                perm.seq = inner.seq;
            }

            if let Some(r) = key_res {
                inner.key_map.insert(r.into_node(key, idx));
            }
            inner.in_use += 1;

            return Ok(id);
        }
    }

    /// Look up object by composite ID
    pub fn find_by_id(&self, id: i32) -> Option<Arc<T>> {
        if id < 0 {
            return None;
        }
        let inner = self.inner.read();
        let idx = (id as u32) & (IPCMNI - 1);

        if let Some(obj) = inner.get(idx) {
            let perm = obj.perm();
            if perm.lock.lock().id == id && !perm.is_deleted() {
                return inner.get_arc(idx);
            }
        }
        None
    }

    /// Look up an IPC object by composite ID and run `perm_check` against its
    /// [`KernIpcPerm`] (Linux `ipcctl_obtain_check` / `ipc_obtain_object_check`).
    pub fn obtain_check<F>(&self, id: i32, perm_check: F) -> KernelResult<Arc<T>>
    where
        F: FnOnce(&KernIpcPerm) -> KernelResult<()>,
    {
        let obj = self.find_by_id(id).ok_or(KernelError::InvalidArgument)?;
        perm_check(obj.perm())?;
        Ok(obj)
    }

    /// Look up an IPC object by composite ID and verify that the current task
    /// may mutate or remove it (`IPC_SET` / `IPC_RMID`): effective UID matches
    /// owner or creator UID, or caller holds `CAP_SYS_ADMIN` (Linux
    /// `ipcctl_obtain_check`).
    ///
    /// Callers must hold `self.rwsem.write()`.
    pub fn obtain_for_set_or_rmid(&self, id: i32) -> KernelResult<Arc<T>> {
        crate::task::with_current_cred(|cred| self.obtain_for_set_or_rmid_cred(id, cred))
    }

    /// Credential-explicit variant of [`Self::obtain_for_set_or_rmid`].
    pub fn obtain_for_set_or_rmid_cred(&self, id: i32, cred: &Cred) -> KernelResult<Arc<T>> {
        self.obtain_check(id, |perm| {
            if KernIpcPerm::is_owner_cred(&perm.lock.lock(), perm.cuid, cred) {
                Ok(())
            } else {
                Err(KernelError::NotPermitted)
            }
        })
    }

    /// Update an IPC object's owner UID, GID, low 9 permission mode bits
    /// (preserving high flags such as `SHM_DEST`), and `ctime` (Linux
    /// `ipc_update_perm`).
    ///
    /// Callers must hold `self.rwsem.write()` and any per-object lock ordered
    /// above `KernIpcPerm.lock`.
    pub fn update_perm(&self, perm: &KernIpcPerm, uid: Uid, gid: Gid, mode: u16) {
        perm.update_perm_at(uid, gid, mode, realtime_secs());
    }

    /// Look up an IPC object for `IPC_STAT` / `*_STAT` / `*_STAT_ANY`, checking
    /// read permission when required (Linux `ipc_obtain_object_idr` + `ipcperms`).
    ///
    /// Returns `(obj, ret)` where `ret` is `0` for [`StatKind::Id`] and the
    /// object's full composite IPC ID for [`StatKind::Index`] /
    /// [`StatKind::IndexAny`].
    pub fn stat_object(&self, id_or_idx: i32, kind: StatKind) -> KernelResult<(Arc<T>, i32)> {
        crate::task::with_current_cred(|cred| self.stat_object_cred(id_or_idx, kind, cred))
    }

    /// Credential-explicit variant of [`Self::stat_object`].
    pub fn stat_object_cred(
        &self,
        id_or_idx: i32,
        kind: StatKind,
        cred: &Cred,
    ) -> KernelResult<(Arc<T>, i32)> {
        let einval = KernelError::InvalidArgument;
        let (obj, ret) = match kind {
            StatKind::Id => (self.find_by_id(id_or_idx).ok_or(einval)?, 0),
            StatKind::Index | StatKind::IndexAny => self.find_by_idx(id_or_idx).ok_or(einval)?,
        };
        if kind != StatKind::IndexAny {
            ipc_checkperm_cred(obj.perm(), IPC_PERM_READ, cred)?;
        }
        Ok((obj, ret))
    }

    /// Look up object by key
    pub fn find_by_key(&self, key: i32) -> Option<Arc<T>> {
        if key == IPC_PRIVATE {
            return None;
        }

        let inner = self.inner.read();
        if let Some(&idx) = inner.key_map.get(&key)
            && let Some(obj) = inner.get(idx)
            && !obj.perm().is_deleted()
        {
            return inner.get_arc(idx);
        }
        None
    }

    /// Remove object by ID (Linux ipc_rmid); its nodes are freed after
    /// the lock
    pub fn remove(&self, id: i32) -> Option<Arc<T>> {
        let (obj, retired, key) = self.unlink(id)?;
        drop(retired);
        drop(key);
        Some(obj)
    }

    /// Take index `id`'s entry and key off the table (optionally requiring
    /// `Arc::ptr_eq` against `expected` inside the same write lock hold).
    fn unlink_if(&self, id: i32, expected: Option<&Arc<T>>) -> Option<IdsRemoved<T>> {
        if id < 0 {
            return None;
        }
        let mut inner = self.inner.write();
        let idx = (id as u32) & (IPCMNI - 1);
        let obj = inner.get(idx)?;
        if let Some(exp) = expected
            && !core::ptr::eq(obj, Arc::as_ptr(exp))
        {
            return None;
        }
        let key = obj.perm().key();
        obj.perm().mark_deleted();
        let key = (key != IPC_PRIVATE)
            .then(|| inner.key_map.remove_node(&key))
            .flatten();
        let (old, retired) = inner.ipcs_idr.remove(idx);
        let raw = old?;
        inner.in_use -= 1;
        // SAFETY: `raw` is the `Arc::into_raw` inserted by `alloc_id` and
        // removed once here.
        let arc = unsafe { Arc::from_raw(crate::util::addr::word::<T>(raw).cast_const()) };
        Some((arc, retired, key))
    }

    /// Take index `id`'s entry and key off the table
    fn unlink(&self, id: i32) -> Option<IdsRemoved<T>> {
        self.unlink_if(id, None)
    }

    /// Remove `obj` (id `id`) if it is still the one in the table (a
    /// removed shm segment's last detach), checking `Arc::ptr_eq` atomically
    /// inside `inner.write()`.
    pub fn remove_obj(&self, id: i32, obj: &Arc<T>) {
        let gone = self.unlink_if(id, Some(obj));
        drop(gone);
    }

    /// Drop `obj`'s key so lookups by key miss it while it stays found
    /// by id (Linux ipc_set_key_private)
    pub fn set_key_private(&self, obj: &T) {
        let mut inner = self.inner.write();
        let key = obj.perm().key();
        // Freed after the lock
        let _node = (key != IPC_PRIVATE)
            .then(|| inner.key_map.remove_node(&key))
            .flatten();
        obj.perm().key.store(IPC_PRIVATE, Ordering::Relaxed);
        drop(inner);
    }

    /// The object at table index `idx` and its id (SHM_STAT; Linux
    /// ipc_obtain_object_idr)
    pub fn find_by_idx(&self, idx: i32) -> Option<(Arc<T>, i32)> {
        let idx = u32::try_from(idx).ok().filter(|&i| i < IPCMNI)?;
        let inner = self.inner.read();
        let obj = inner.get(idx)?;
        let perm = obj.perm();
        let id = perm.lock.lock().id;
        (!perm.is_deleted()).then(|| (inner.get_arc(idx).expect("locked IDR entry"), id))
    }

    /// The highest index in use, -1 if none (Linux ipc_get_maxidx)
    pub fn max_idx(&self) -> i32 {
        self.inner
            .read()
            .ipcs_idr
            .last_id()
            .map_or(-1, |i| i as i32)
    }

    /// Highest index in use clamped to `>= 0` for `IPC_INFO` / `MSG_INFO` /
    /// `SEM_INFO` / `SHM_INFO` return values (Linux returns `0` when empty).
    pub fn max_id(&self) -> i32 {
        self.max_idx().max(0)
    }

    /// `f` on every live object and its id, in index order, in one walk
    /// under the table's read lock: `f` must not allocate or sleep
    pub fn for_each(&self, mut f: impl FnMut(&T, i32)) {
        let inner = self.inner.read();
        let mut cur = 0u32;
        while let Some((idx, raw)) = inner.ipcs_idr.get_next(cur) {
            // SAFETY: `raw` is a live `Arc::into_raw` owned by `ipcs_idr`
            // while `inner` is read-locked.
            let obj = unsafe { &*crate::util::addr::word::<T>(raw).cast_const() };
            if !obj.perm().is_deleted() {
                let id = obj.perm().lock.lock().id;
                f(obj, id);
            }
            match idx.checked_add(1) {
                Some(n) => cur = n,
                None => break,
            }
        }
    }

    /// Every live object with its id, in index order: one walk under
    /// the table's read lock into a buffer sized before taking it
    /// (nothing allocates under the lock; a table that grew meanwhile
    /// is walked again)
    pub fn snapshot(&self) -> KernelResult<alloc::vec::Vec<(Arc<T>, i32)>> {
        loop {
            let n = self.inner.read().in_use as usize;
            let mut v = alloc::vec::Vec::new();
            v.try_reserve_exact(n)
                .map_err(|_| KernelError::OutOfMemory)?;
            let inner = self.inner.read();
            if inner.in_use as usize > v.capacity() {
                continue;
            }
            let mut cur = 0u32;
            while let Some((idx, raw)) = inner.ipcs_idr.get_next(cur) {
                let ptr = crate::util::addr::word::<T>(raw).cast_const();
                // SAFETY: `raw` is a live `Arc::into_raw` owned by `ipcs_idr`
                // while `inner` is read-locked.
                let obj = unsafe { &*ptr };
                if !obj.perm().is_deleted() {
                    let id = obj.perm().lock.lock().id;
                    // SAFETY: `ptr` is a live `Arc::into_raw` owned by `ipcs_idr`.
                    let arc = unsafe {
                        Arc::increment_strong_count(ptr);
                        Arc::from_raw(ptr)
                    };
                    v.push((arc, id));
                }
                match idx.checked_add(1) {
                    Some(n) => cur = n,
                    None => break,
                }
            }
            return Ok(v);
        }
    }

    /// Objects in the table (Linux ids->in_use)
    pub fn in_use(&self) -> u32 {
        self.inner.read().in_use
    }
}

// Permission Checking

/// Permission flags for ipc_checkperm
pub const IPC_PERM_READ: u16 = 0o444;
pub const IPC_PERM_WRITE: u16 = 0o222;

/// Check IPC permissions against the current task's credentials.
///
/// Follows Linux's `ipcperms()` logic: uses bitwise checking to ensure all
/// requested permission bits are present in the granted bits.
///
/// Acquires the lock internally, following Linux's pattern.
/// Returns `Ok(())` on success, `Err(KernelError::PermissionDenied)` (`-EACCES`) on failure.
pub fn ipc_checkperm(perm: &KernIpcPerm, flag: u16) -> KernelResult<()> {
    crate::task::with_current_cred(|cred| ipc_checkperm_cred(perm, flag, cred))
}

/// Credential-explicit variant of [`ipc_checkperm`] (Linux `ipcperms()`).
pub fn ipc_checkperm_cred(perm: &KernIpcPerm, flag: u16, cred: &Cred) -> KernelResult<()> {
    let euid = cred.euid.raw();

    // Extract requested permission bits (collapse to lowest 3 bits like Linux)
    // Linux: requested_mode = (flag >> 6) | (flag >> 3) | flag
    let requested = ((flag >> 6) | (flag >> 3) | flag) & 0o7;

    let inner = perm.lock.lock();

    // Determine which permission bits apply based on user/group matching
    // Linux shifts granted_mode based on owner/group/other
    let granted = if euid == perm.cuid || euid == inner.uid {
        // Owner permissions
        (inner.mode >> 6) & 0o7
    } else if crate::fs::dac::in_group(cred, perm.cgid) || crate::fs::dac::in_group(cred, inner.gid)
    {
        // Group permissions (Linux in_group_p: fsgid or a supplementary
        // group)
        (inner.mode >> 3) & 0o7
    } else {
        // Other permissions
        inner.mode & 0o7
    };

    // Check if all requested bits are present in granted bits
    // Linux: (requested_mode & ~granted_mode & 0007) means "any bit requested but not granted"
    // We invert: (granted & requested) == requested means "all requested bits are granted"
    if (granted & requested) == requested
        || crate::fs::dac::capable(cred, crate::task::CAP_IPC_OWNER)
    {
        return Ok(());
    }

    Err(KernelError::PermissionDenied)
}

/// What ipcget needs from each IPC type (Linux struct ipc_ops)
pub struct IpcOps<T, N, C, A>
where
    N: FnOnce(i32, u16) -> KernelResult<Arc<T>>,
    C: FnOnce(&T) -> KernelResult<()>,
    A: FnOnce(&T),
{
    /// Build a new object (Linux newary/newseg/newque up to ipc_addid):
    /// the namespace limits are checked here, under `ids.rwsem`
    pub new: N,
    /// Extra checks on an existing object (Linux more_checks: semget's
    /// nsems, shmget's size)
    pub more_checks: C,
    /// After the insert succeeded: charge the namespace totals (Linux
    /// newary/newseg add used_sems/shm_tot after ipc_addid), so a failed
    /// insert leaves nothing to undo
    pub added: A,
}

/// Generic IPC get operation (Linux ipcget, ipcget_new, ipcget_public):
/// under `ids.rwsem` (write) across the key lookup, the permission and
/// type checks, and the creation and insert
pub fn ipcget<T: IpcObject + 'static, N, C, A>(
    ids: &IpcIds<T>,
    key: i32,
    flags: i32,
    max_ids: u32,
    ops: IpcOps<T, N, C, A>,
) -> KernelResult<i32>
where
    N: FnOnce(i32, u16) -> KernelResult<Arc<T>>,
    C: FnOnce(&T) -> KernelResult<()>,
    A: FnOnce(&T),
{
    let mode = (flags as u16) & 0o777;
    let _w = ids.rwsem.write();

    if key != IPC_PRIVATE
        && let Some(existing) = ids.find_by_key(key)
    {
        if flags & IPC_CREAT != 0 && flags & IPC_EXCL != 0 {
            return Err(KernelError::AlreadyExists);
        }
        // Linux ipc_check_perms: ipcperms on the caller's mode bits
        // (EACCES), then the type's own checks
        let perm = existing.perm();
        ipc_checkperm(perm, mode)?;
        (ops.more_checks)(&existing)?;
        return Ok(perm.lock.lock().id);
    }
    if key != IPC_PRIVATE && flags & IPC_CREAT == 0 {
        return Err(KernelError::NotFound);
    }
    let obj = (ops.new)(key, mode)?;
    let id = ids.alloc_id(obj.clone(), max_ids)?;
    (ops.added)(&obj);
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::{CAP_IPC_OWNER, CAP_SYS_ADMIN, KernelCap};
    use core::sync::atomic::AtomicUsize;

    struct DummyObj {
        perm: KernIpcPerm,
        destroyed: AtomicUsize,
    }

    impl DummyObj {
        fn new(key: i32, mode: u16, cred: &Cred) -> Arc<Self> {
            Arc::new(Self {
                perm: KernIpcPerm::new_with_cred(key, mode, cred),
                destroyed: AtomicUsize::new(0),
            })
        }
    }

    impl IpcObject for DummyObj {
        fn perm(&self) -> &KernIpcPerm {
            &self.perm
        }

        fn destroy(&self) {
            self.destroyed.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn cred_with_cap(uid: u32, gid: u32, cap: crate::task::Cap) -> Cred {
        let mut c = Cred::new(Uid::new(uid), Gid::new(gid));
        c.cap_effective = KernelCap(cap.bit());
        c.cap_permitted = c.cap_effective;
        c
    }

    #[test]
    fn alloc_lookup_and_max_id() {
        let ids: IpcIds<DummyObj> = IpcIds::new();
        let owner = Cred::new(Uid::new(1000), Gid::new(1000));

        assert_eq!(ids.in_use(), 0);
        assert_eq!(ids.max_idx(), -1);
        assert_eq!(ids.max_id(), 0);

        let a = DummyObj::new(0x1111, 0o600, &owner);
        let id_a = ids.alloc_id(a, 16).expect("alloc a");
        let b = DummyObj::new(IPC_PRIVATE, 0o640, &owner);
        let id_b = ids.alloc_id(b, 16).expect("alloc b");

        // The first two ids are indexes 0 and 1 (Linux last_idx -1)
        assert_eq!((id_a, id_b), (0, 1));
        assert_eq!(ids.in_use(), 2);
        assert_eq!(ids.max_idx(), 1);
        assert_eq!(ids.max_id(), 1);
        assert!(ids.find_by_id(id_a).is_some());
        assert!(ids.find_by_id(id_b).is_some());
        assert!(ids.find_by_key(0x1111).is_some());
        assert!(ids.find_by_key(IPC_PRIVATE).is_none());

        // Negative IDs and bit-15 aliasing must not match live slots.
        assert!(ids.find_by_id(-1).is_none());
        assert!(ids.find_by_id(i32::MIN | id_a).is_none());
        assert!(ids.find_by_id(id_a | (IPCMNI as i32)).is_none());

        // Limit enforcement returns ENOSPC.
        let c = DummyObj::new(IPC_PRIVATE, 0o600, &owner);
        assert_eq!(ids.alloc_id(c, 2), Err(KernelError::NoSpace));

        // Remove highest entry shrinks max_id.
        let removed_b = ids.remove(id_b).expect("remove b");
        assert!(removed_b.perm().is_deleted());
        assert_eq!(ids.max_id(), 0);
        assert!(ids.find_by_id(id_b).is_none());

        // Remove last remaining entry returns max_idx = -1, max_id = 0.
        ids.remove(id_a).expect("remove a");
        assert_eq!(ids.in_use(), 0);
        assert_eq!(ids.max_idx(), -1);
        assert_eq!(ids.max_id(), 0);
    }

    #[test]
    fn sequence_wrapping_and_slot_reuse() {
        let ids: IpcIds<DummyObj> = IpcIds::new();
        let owner = Cred::new(Uid::new(1000), Gid::new(1000));

        // Advance past end of index space so the next allocation wraps to slot 0.
        ids.inner.write().set_cursor(IPCMNI);
        let obj0 = DummyObj::new(IPC_PRIVATE, 0o600, &owner);
        let id0 = ids.alloc_id(obj0, 16).expect("alloc wrapped slot 0");
        assert_eq!((id0 as u32) & (IPCMNI - 1), 0);
        assert_eq!((id0 as u32) >> IPCMNI_SEQ_SHIFT, 1);
        assert_ne!(id0, 0);

        // Slot 0 holds id0; raw index 0 does not match find_by_id, only find_by_idx.
        assert!(ids.find_by_id(0).is_none());
        assert!(ids.find_by_id(id0).is_some());
        let (_, found_id) = ids.find_by_idx(0).expect("find_by_idx(0)");
        assert_eq!(found_id, id0);

        // Removing slot 0 and wrapping again increments seq again (ABA prevention).
        ids.remove(id0).expect("remove id0");
        ids.inner.write().set_cursor(IPCMNI);
        let obj0_b = DummyObj::new(IPC_PRIVATE, 0o600, &owner);
        let id0_b = ids.alloc_id(obj0_b, 16).expect("realloc wrapped slot 0");
        assert_eq!((id0_b as u32) & (IPCMNI - 1), 0);
        assert_eq!((id0_b as u32) >> IPCMNI_SEQ_SHIFT, 2);
        assert!(ids.find_by_id(id0).is_none());
        assert!(ids.find_by_id(id0_b).is_some());

        // Sequence wraps from IPCMNI_SEQ_MAX - 1 back to 0.
        ids.remove(id0_b).expect("remove id0_b");
        {
            let mut inner = ids.inner.write();
            inner.set_cursor(IPCMNI);
            inner.seq = IPCMNI_SEQ_MAX - 1;
        }
        let obj_wrap = DummyObj::new(IPC_PRIVATE, 0o600, &owner);
        let id_wrap = ids.alloc_id(obj_wrap, 16).expect("alloc seq wrap");
        assert_eq!((id_wrap as u32) >> IPCMNI_SEQ_SHIFT, 0);
        assert_eq!((id_wrap as u32) & (IPCMNI - 1), 0);
    }

    #[test]
    fn obtain_check_owner_creator_and_cap_sys_admin() {
        let ids: IpcIds<DummyObj> = IpcIds::new();
        let creator = Cred::new(Uid::new(1000), Gid::new(1000));
        let new_owner = Cred::new(Uid::new(2000), Gid::new(2000));
        let stranger = Cred::new(Uid::new(3000), Gid::new(3000));
        let admin = cred_with_cap(3000, 3000, CAP_SYS_ADMIN);

        let obj = DummyObj::new(IPC_PRIVATE, 0o600, &creator);
        let id = ids.alloc_id(obj.clone(), 16).expect("alloc");

        // Creator succeeds, stranger fails EPERM, CAP_SYS_ADMIN succeeds.
        assert!(ids.obtain_for_set_or_rmid_cred(id, &creator).is_ok());
        assert_eq!(
            ids.obtain_for_set_or_rmid_cred(id, &stranger).err(),
            Some(KernelError::NotPermitted)
        );
        assert!(ids.obtain_for_set_or_rmid_cred(id, &admin).is_ok());

        // Transfer ownership via update_perm: both new owner AND original creator pass.
        ids.update_perm(obj.perm(), Uid::new(2000), Gid::new(2000), 0o640);
        assert!(ids.obtain_for_set_or_rmid_cred(id, &new_owner).is_ok());
        assert!(ids.obtain_for_set_or_rmid_cred(id, &creator).is_ok());
        assert_eq!(
            ids.obtain_for_set_or_rmid_cred(id, &stranger).err(),
            Some(KernelError::NotPermitted)
        );

        // Missing ID fails EINVAL.
        assert_eq!(
            ids.obtain_for_set_or_rmid_cred(id + 99, &admin).err(),
            Some(KernelError::InvalidArgument)
        );
    }

    #[test]
    fn update_perm_masks_mode_preserves_high_bits_and_updates_ctime() {
        let owner = Cred::new(Uid::new(1000), Gid::new(1000));
        let perm = KernIpcPerm::new_with_cred(0x42, 0o600, &owner);

        // Simulate SHM_DEST high flag bit set on mode.
        perm.lock.lock().mode |= 0o1000;

        // Incoming mode includes bogus high bits (0o7000) that must be masked out.
        perm.update_perm_at(Uid::new(1001), Gid::new(1002), 0o7644, 1_700_000_123);

        let inner = perm.lock.lock();
        assert_eq!(inner.uid, 1001);
        assert_eq!(inner.gid, 1002);
        assert_eq!(inner.mode, 0o1644);
        assert_eq!(inner.ctime, 1_700_000_123);
        assert_eq!(perm.cuid, 1000);
        assert_eq!(perm.cgid, 1000);
    }

    #[test]
    fn stat_object_by_id_by_index_and_by_index_any() {
        let ids: IpcIds<DummyObj> = IpcIds::new();
        let owner = Cred::new(Uid::new(1000), Gid::new(1000));
        let group_reader = Cred::new(Uid::new(1500), Gid::new(1000));
        let stranger = Cred::new(Uid::new(2000), Gid::new(2000));
        let ipc_owner = cred_with_cap(2000, 2000, CAP_IPC_OWNER);

        // Place object at slot 0 with non-zero sequence so full_id != 0.
        ids.inner.write().set_cursor(IPCMNI);
        let obj = DummyObj::new(IPC_PRIVATE, 0o640, &owner);
        let full_id = ids.alloc_id(obj, 16).expect("alloc");
        assert_ne!(full_id, 0);

        // Id returns 0 and requires full composite ID + read permission.
        assert_eq!(
            ids.stat_object_cred(full_id, StatKind::Id, &owner)
                .expect("owner Id")
                .1,
            0
        );
        assert_eq!(
            ids.stat_object_cred(full_id, StatKind::Id, &group_reader)
                .expect("group Id")
                .1,
            0
        );
        assert_eq!(
            ids.stat_object_cred(full_id, StatKind::Id, &stranger).err(),
            Some(KernelError::PermissionDenied)
        );
        assert_eq!(
            ids.stat_object_cred(full_id, StatKind::Id, &ipc_owner)
                .expect("CAP_IPC_OWNER Id")
                .1,
            0
        );
        assert_eq!(
            ids.stat_object_cred(0, StatKind::Id, &owner).err(),
            Some(KernelError::InvalidArgument)
        );

        // Index looks up slot index 0, enforces read perm, and returns full_id.
        assert_eq!(
            ids.stat_object_cred(0, StatKind::Index, &owner)
                .expect("owner Index")
                .1,
            full_id
        );
        assert_eq!(
            ids.stat_object_cred(0, StatKind::Index, &stranger).err(),
            Some(KernelError::PermissionDenied)
        );
        assert_eq!(
            ids.stat_object_cred(-1, StatKind::Index, &owner).err(),
            Some(KernelError::InvalidArgument)
        );
        assert_eq!(
            ids.stat_object_cred(IPCMNI as i32, StatKind::Index, &owner)
                .err(),
            Some(KernelError::InvalidArgument)
        );

        // IndexAny skips read perm check and returns full_id even for stranger.
        assert_eq!(
            ids.stat_object_cred(0, StatKind::IndexAny, &stranger)
                .expect("stranger IndexAny")
                .1,
            full_id
        );
    }
}
