//! IPC Utilities - ID allocation, permission checking, common infrastructure
//!
//! This module provides:
//! - ID allocation with sequence numbers (prevents ABA problems)
//! - Permission checking following Linux semantics
//! - Common traits and structures for IPC objects

use crate::sync::spin::{Mutex, RwLock};
use crate::util::rbtree::{RbTree, RbTreeNode, RbTreeNodeReservation};
use alloc::sync::Arc;
use core::ops::Deref;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::ipc::{IPC_CREAT, IPC_EXCL, IPC_PRIVATE};
use crate::util::error::{KernelError, KernelResult};

// ============================================================================
// ID Allocation Constants
// ============================================================================

/// Maximum index value (15 bits for 32k entries)
const IPCMNI: u32 = 32768;

/// Shift for sequence number in ID
const IPCMNI_SEQ_SHIFT: u32 = 16;

/// Maximum sequence value
const IPCMNI_SEQ_MAX: u32 = 0x8000;

// ============================================================================
// IPC Permission Structure (kernel-internal)
// ============================================================================

/// Mutable fields of KernIpcPerm, inside its lock (Linux: ipcperms() is
/// called with the object lock held)
pub struct KernIpcPermMutable {
    /// IPC identifier (composite: seq << 16 | idx) - set once during allocation
    pub id: i32,
    /// Current owner UID - can be changed via IPC_SET
    pub uid: u32,
    /// Current owner GID - can be changed via IPC_SET
    pub gid: u32,
    /// Permission mode bits (rwxrwxrwx) - can be changed via IPC_SET
    pub mode: u16,
    /// Sequence number for ID validation - set once during allocation
    pub seq: u32,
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
    pub lock: Mutex<KernIpcPermMutable>,
    /// Deletion marker (lock-free, checked under RCU-like patterns)
    pub deleted: AtomicBool,
    /// User-supplied key; IPC_PRIVATE once a removed shm segment lives
    /// on (Linux ipc_set_key_private), changed under the table's lock
    key: core::sync::atomic::AtomicI32,
    /// Creator UID (immutable after creation)
    pub cuid: u32,
    /// Creator GID (immutable after creation)
    pub cgid: u32,
    /// Reference count (lock-free)
    pub refcount: AtomicU32,
}

impl KernIpcPerm {
    /// Create new permission structure
    pub fn new(key: i32, mode: u16) -> Self {
        let cred = crate::task::percpu::current_cred();
        let uid = cred.euid;
        let gid = cred.egid;
        Self {
            lock: Mutex::new(KernIpcPermMutable {
                id: -1,
                uid,
                gid,
                mode: mode & 0o777,
                seq: 0,
            }),
            deleted: AtomicBool::new(false),
            key: core::sync::atomic::AtomicI32::new(key),
            cuid: uid,
            cgid: gid,
            refcount: AtomicU32::new(1),
        }
    }

    /// The owner may change the object (IPC_SET, IPC_RMID): its uid, its
    /// creator, or CAP_SYS_ADMIN (Linux ipcctl_obtain_check)
    pub fn is_owner(inner: &KernIpcPermMutable, perm_cuid: u32, uid: u32) -> bool {
        uid == inner.uid || uid == perm_cuid || crate::task::capable(crate::task::CAP_SYS_ADMIN)
    }

    /// Increment reference count
    ///
    /// Returns false if object is being deleted (refcount was 0)
    pub fn get_ref(&self) -> bool {
        loop {
            let current = self.refcount.load(Ordering::Acquire);
            if current == 0 {
                return false;
            }
            if self
                .refcount
                .compare_exchange_weak(current, current + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// Decrement reference count
    ///
    /// Returns true if this was the last reference
    pub fn put_ref(&self) -> bool {
        let prev = self.refcount.fetch_sub(1, Ordering::AcqRel);
        prev == 1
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

    /// Fill user-space ipc64_perm structure
    ///
    /// Acquires the lock internally.
    pub fn fill_ipc64_perm(&self, out: &mut crate::ipc::Ipc64Perm) {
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
    }
}

// ============================================================================
// IPC Object Trait
// ============================================================================

/// Trait for all IPC objects (shm segments, sem arrays, msg queues)
pub trait IpcObject: Send + Sync {
    /// Get the permission structure
    fn perm(&self) -> &KernIpcPerm;

    /// Called when object should be freed
    fn destroy(&self);
}

/// Counted reference to an IPC object, returned by `IpcIds` lookups
///
/// Holds one `perm.get_ref()` reference, released by `put_ref()` on drop,
/// so every exit path (including `?`) balances the refcount.
pub struct IpcRef<T: IpcObject>(Arc<T>);

impl<T: IpcObject> Deref for IpcRef<T> {
    type Target = Arc<T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: IpcObject> Drop for IpcRef<T> {
    fn drop(&mut self) {
        self.0.perm().put_ref();
    }
}

// ============================================================================
// IPC IDs Table
// ============================================================================

/// Inner state of IPC IDs table (protected by RwLock)
pub struct IpcIdsInner<T> {
    /// Number of allocated IDs
    pub in_use: u32,
    /// Global sequence number
    pub seq: u32,
    /// Last allocated index (for cyclic allocation)
    pub last_idx: u32,
    /// Index -> object (Linux ipcs_idr): nodes reserved before the lock
    pub entries: RbTree<u32, Arc<T>>,
    /// Key -> index, for non-private keys (Linux key_ht)
    pub key_map: RbTree<i32, u32>,
}

impl<T> IpcIdsInner<T> {
    fn new() -> Self {
        Self {
            in_use: 0,
            seq: 0,
            last_idx: 0,
            entries: RbTree::new(),
            key_map: RbTree::new(),
        }
    }

    /// The first index in `from..to` with no entry: a walk up the keys
    /// from `from` to the first gap
    fn free_idx(&self, from: u32, to: u32) -> Option<u32> {
        let mut want = from;
        for (&k, _) in self.entries.range_from(&from) {
            if k != want {
                break;
            }
            want += 1;
        }
        (want < to).then_some(want)
    }
}

/// The nodes an insert into the table uses, allocated under
/// `IpcIds.rwsem` before `IpcIds.inner` is taken (Linux ipc_addid:
/// idr_preload(GFP_KERNEL), then idr_alloc_cyclic(GFP_NOWAIT) under the
/// lock)
struct IdsPreload<T> {
    entry: RbTreeNodeReservation<u32, Arc<T>>,
    key: Option<RbTreeNodeReservation<i32, u32>>,
}

/// What a removal took off the table, freed after the lock
type IdsRemoved<T> = (RbTreeNode<u32, Arc<T>>, Option<RbTreeNode<i32, u32>>);

/// IPC IDs table - manages IPC object IDs for a namespace (one per
/// object type, Linux ipc_ids)
pub struct IpcIds<T> {
    /// Serializes creation and removal (Linux ids->rwsem, held for write
    /// by ipcget, IPC_RMID and IPC_SET): a key's lookup, the limit
    /// checks and the insert are one step, so IPC_CREAT|IPC_EXCL creates
    /// one object and the namespace totals never overshoot. Sleeping;
    /// `inner` (the lookup table, Linux's idr) is taken under it.
    pub rwsem: crate::sync::RwSem<()>,
    pub inner: RwLock<IpcIdsInner<T>>,
}

impl<T: IpcObject> IpcIds<T> {
    /// Create new empty IDs table
    pub fn new() -> Self {
        Self {
            rwsem: crate::sync::RwSem::new(()),
            inner: RwLock::new(IpcIdsInner::new()),
        }
    }

    /// Insert `obj` under a new id, the next free index after the last
    /// one given, cyclically (Linux ipc_addid, ipc_idr_alloc); called
    /// with `rwsem` held for write. The id on success.
    fn alloc_id(&self, obj: Arc<T>, max_ids: u32) -> KernelResult<i32> {
        let key = obj.perm().key();
        let pre = IdsPreload {
            entry: RbTreeNodeReservation::new()?,
            key: if key != IPC_PRIVATE {
                Some(RbTreeNodeReservation::new()?)
            } else {
                None
            },
        };
        let mut inner = self.inner.write();

        if inner.in_use >= max_ids || inner.in_use >= IPCMNI {
            return Err(KernelError::NoSpace);
        }

        // Find free index (cyclic allocation)
        let start_idx = inner.last_idx;
        let idx = inner
            .free_idx(start_idx + 1, IPCMNI)
            .or_else(|| inner.free_idx(0, start_idx + 1))
            .ok_or(KernelError::NoSpace)?;

        // Update sequence number on wrap
        if idx <= inner.last_idx && inner.in_use > 0 {
            inner.seq = inner.seq.wrapping_add(1);
            if inner.seq >= IPCMNI_SEQ_MAX {
                inner.seq = 0;
            }
        }

        inner.last_idx = idx;

        // Calculate composite ID
        let id = ((inner.seq << IPCMNI_SEQ_SHIFT) | idx) as i32;

        // Update object's perm (lock protected)
        {
            let mut perm = obj.perm().lock.lock();
            perm.id = id;
            perm.seq = inner.seq;
        }

        // Insert into maps: the nodes are the preloaded ones
        inner.entries.insert(pre.entry.into_node(idx, obj));
        if let Some(r) = pre.key {
            inner.key_map.insert(r.into_node(key, idx));
        }
        inner.in_use += 1;

        Ok(id)
    }

    /// Look up object by ID
    pub fn find_by_id(&self, id: i32) -> Option<IpcRef<T>> {
        let inner = self.inner.read();
        let idx = (id as u32) & (IPCMNI - 1);
        let seq = ((id as u32) >> IPCMNI_SEQ_SHIFT) & (IPCMNI_SEQ_MAX - 1);

        if let Some(obj) = inner.entries.get(&idx) {
            let perm = obj.perm();
            let cur = perm.lock.lock().seq;
            if cur == seq && !perm.is_deleted() && perm.get_ref() {
                return Some(IpcRef(obj.clone()));
            }
        }
        None
    }

    /// Look up object by key
    pub fn find_by_key(&self, key: i32) -> Option<IpcRef<T>> {
        if key == IPC_PRIVATE {
            return None;
        }

        let inner = self.inner.read();
        if let Some(&idx) = inner.key_map.get(&key)
            && let Some(obj) = inner.entries.get(&idx)
            && !obj.perm().is_deleted()
            && obj.perm().get_ref()
        {
            return Some(IpcRef(obj.clone()));
        }
        None
    }

    /// Remove object by ID (Linux ipc_rmid); its nodes are freed after
    /// the lock
    pub fn remove(&self, id: i32) -> Option<Arc<T>> {
        let (entry, key) = self.unlink(id)?;
        drop(key);
        Some(entry.to_key_value().1)
    }

    /// Take index `id`'s entry and key off the table (optionally requiring
    /// `Arc::ptr_eq` against `expected` inside the same write lock hold).
    fn unlink_if(&self, id: i32, expected: Option<&Arc<T>>) -> Option<IdsRemoved<T>> {
        let mut inner = self.inner.write();
        let idx = (id as u32) & (IPCMNI - 1);
        let obj = inner.entries.get(&idx)?;
        if let Some(exp) = expected
            && !Arc::ptr_eq(obj, exp)
        {
            return None;
        }
        let key = obj.perm().key();
        obj.perm().mark_deleted();
        let key = (key != IPC_PRIVATE)
            .then(|| inner.key_map.remove_node(&key))
            .flatten();
        let entry = inner.entries.remove_node(&idx)?;
        inner.in_use -= 1;
        Some((entry, key))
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
    pub fn find_by_idx(&self, idx: i32) -> Option<(IpcRef<T>, i32)> {
        let idx = u32::try_from(idx).ok().filter(|&i| i < IPCMNI)?;
        let inner = self.inner.read();
        let obj = inner.entries.get(&idx)?;
        let perm = obj.perm();
        let id = perm.lock.lock().id;
        (!perm.is_deleted() && perm.get_ref()).then(|| (IpcRef(obj.clone()), id))
    }

    /// The highest index in use, -1 if none (Linux ipc_get_maxidx)
    pub fn max_idx(&self) -> i32 {
        self.inner
            .read()
            .entries
            .last()
            .map_or(-1, |(&i, _)| i as i32)
    }

    /// `f` on every live object and its id, in index order, in one walk
    /// under the table's read lock: `f` must not allocate or sleep
    pub fn for_each(&self, mut f: impl FnMut(&T, i32)) {
        let inner = self.inner.read();
        for obj in inner
            .entries
            .iter()
            .map(|(_, o)| o)
            .filter(|o| !o.perm().is_deleted())
        {
            let id = obj.perm().lock.lock().id;
            f(obj, id);
        }
    }

    /// Every live object with its id, in index order: one walk under
    /// the table's read lock into a buffer sized before taking it
    /// (nothing allocates under the lock; a table that grew meanwhile
    /// is walked again)
    pub fn snapshot(&self) -> KernelResult<alloc::vec::Vec<(Arc<T>, i32)>> {
        loop {
            let n = self.inner.read().entries.len();
            let mut v = alloc::vec::Vec::new();
            v.try_reserve_exact(n)
                .map_err(|_| KernelError::OutOfMemory)?;
            let inner = self.inner.read();
            if inner.entries.len() > v.capacity() {
                continue;
            }
            for obj in inner
                .entries
                .iter()
                .map(|(_, o)| o)
                .filter(|o| !o.perm().is_deleted())
            {
                let id = obj.perm().lock.lock().id;
                v.push((obj.clone(), id));
            }
            return Ok(v);
        }
    }

    /// Objects in the table (Linux ids->in_use)
    pub fn in_use(&self) -> u32 {
        self.inner.read().in_use
    }
}

// ============================================================================
// Permission Checking
// ============================================================================

/// Permission flags for ipc_checkperm
pub const IPC_PERM_READ: u16 = 0o444;
pub const IPC_PERM_WRITE: u16 = 0o222;

/// Check IPC permissions
///
/// Follows Linux's ipcperms() logic: uses bitwise checking to ensure all
/// requested permission bits are present in the granted bits.
///
/// Acquires the lock internally, following Linux's pattern.
/// Returns Ok(()) on success, Err(-EACCES) on failure
pub fn ipc_checkperm(perm: &KernIpcPerm, flag: u16) -> KernelResult<()> {
    let cred = crate::task::percpu::current_cred();
    let euid = cred.euid;

    // Extract requested permission bits (collapse to lowest 3 bits like Linux)
    // Linux: requested_mode = (flag >> 6) | (flag >> 3) | flag
    let requested = ((flag >> 6) | (flag >> 3) | flag) & 0o7;

    let inner = perm.lock.lock();

    // Determine which permission bits apply based on user/group matching
    // Linux shifts granted_mode based on owner/group/other
    let granted = if euid == perm.cuid || euid == inner.uid {
        // Owner permissions
        (inner.mode >> 6) & 0o7
    } else if crate::fs::dac::in_group(&cred, perm.cgid)
        || crate::fs::dac::in_group(&cred, inner.gid)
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
    if (granted & requested) == requested || crate::task::capable(crate::task::CAP_IPC_OWNER) {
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
