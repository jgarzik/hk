//! Mount - filesystem mount infrastructure
//!
//! Manages the mount tree that connects filesystems into a unified namespace.

use crate::util::kmem::TryReserveExt;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use crate::sync::LockedBy;
use crate::sync::rcu::{RcuPuts, RcuReadGuard};
use crate::sync::{LockedByEither, RwSem, RwSemReadGuard, RwSemWriteGuard, SeqLock, UniqueOwner};
use crate::util::list::{BoxList, Link, List, OwnedList, Owner};
use crate::util::rcuhlist::{HNode, RcuHList};
use ::core::ptr::NonNull;
use ::core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering, fence};
use alloc::boxed::Box;

use super::KernelError;
use super::dentry::{Dentry, DentryRef};
pub mod mntput;
pub mod mount_api;
pub mod ns;
pub mod pnode;
pub mod syscall;
#[cfg(test)]
mod tests;
mod tree;
mod umount;

use super::superblock::SbActive;
use crate::task::task_work::CallbackHead;
use crate::util::ida::Ida;
use crate::util::kalloc::{arc_nofail, try_arc};
use crate::util::percpu_alloc::PcpSlot;
use core::sync::atomic::AtomicBool;
pub use mntput::MountRef;
use mntput::{__cleanup_mnt, MNT_NS_INTERNAL, MntOwned};
pub use ns::{MntNamespace, mnt_ns_same_owner};
#[cfg(test)]
pub(in crate::fs) use tests::{test_mnt, test_mnt_root};
pub use tree::*;
use tree::{
    KNULLFS, KNULLFS_FILE, check_for_nsfs_mounts, detach_mnt, graft, has_locked_children,
    lock_mnt_tree, lock_mount, may_copy_tree, may_propagate, mnt_change_mountpoint, where_to_mount,
};
pub use umount::*;
use umount::{put_umounted, put_unhung};

/// Ignore set-user/group-ID bits on exec (Linux MNT_NOSUID)
pub const MNT_NOSUID: u32 = 0x1;
/// No access to device nodes (Linux MNT_NODEV)
pub const MNT_NODEV: u32 = 0x2;
/// No program execution (Linux MNT_NOEXEC)
pub const MNT_NOEXEC: u32 = 0x4;
/// No atime updates (Linux MNT_NOATIME)
pub const MNT_NOATIME: u32 = 0x8;
/// No atime updates on directories (Linux MNT_NODIRATIME)
pub const MNT_NODIRATIME: u32 = 0x10;
/// atime updated only when older than mtime/ctime or a day (Linux
/// MNT_RELATIME, the default)
pub const MNT_RELATIME: u32 = 0x20;
/// The atime flags (Linux MNT_ATIME_MASK)
pub const MNT_ATIME_MASK: u32 = MNT_NOATIME | MNT_NODIRATIME | MNT_RELATIME;
/// This mount is read-only, whatever its superblock (Linux MNT_READONLY)
pub const MNT_READONLY: u32 = 0x40;
/// Symlinks on this mount are not followed (Linux MNT_NOSYMFOLLOW)
pub const MNT_NOSYMFOLLOW: u32 = 0x80;
/// The flags mount(2) sets (Linux MNT_USER_SETTABLE_MASK): a remount
/// replaces these and keeps the rest
const MNT_USER_SETTABLE_MASK: u32 =
    MNT_NOSUID | MNT_NODEV | MNT_NOEXEC | MNT_ATIME_MASK | MNT_READONLY | MNT_NOSYMFOLLOW;
/// New write access through the mount waits (Linux MNT_WRITE_HOLD):
/// set only under MOUNT_LOCK while writers are counted, never seen by
/// [`Mount::flags`]
const MNT_WRITE_HOLD: u32 = 0x200;
/// Cannot be bind-mounted (Linux T_UNBINDABLE, in `t_flags`)
const T_UNBINDABLE: u32 = 0x1;
/// Anonymous detached mount created by `fsmount(2)` or `open_tree(OPEN_TREE_CLONE)`
/// (Linux `MNT_NS_INTERNAL`/anonymous `mnt_ns` before `move_mount(2)` attaches it).
/// Cleared under `NAMESPACE_SEM` write when attached to a namespace.
const T_DETACHED: u32 = 0x2;
/// A copy for a less privileged user namespace keeps its atime flags
/// (Linux MNT_LOCK_ATIME), and each lock below the flag it names, set
/// then: a remount may not drop it (lock_mnt_tree). Set under
/// MOUNT_LOCK, never cleared, copied by a clone.
pub const MNT_LOCK_ATIME: u32 = 0x4_0000;
/// Keeps MNT_NOEXEC (Linux MNT_LOCK_NOEXEC)
pub const MNT_LOCK_NOEXEC: u32 = 0x8_0000;
/// Keeps MNT_NOSUID (Linux MNT_LOCK_NOSUID)
pub const MNT_LOCK_NOSUID: u32 = 0x10_0000;
/// Keeps MNT_NODEV (Linux MNT_LOCK_NODEV)
pub const MNT_LOCK_NODEV: u32 = 0x20_0000;
/// Keeps MNT_READONLY (Linux MNT_LOCK_READONLY)
pub const MNT_LOCK_READONLY: u32 = 0x40_0000;
/// Cannot be unmounted, moved or pivoted away (Linux MNT_LOCKED: a mount
/// a less privileged namespace copied, which would uncover what is
/// under it; the initial root is protected by having no parent)
pub const MNT_LOCKED: u32 = 0x80_0000;
/// Taken out by a synchronous umount (Linux MNT_SYNC_UMOUNT): a
/// lockless walk that raced it gives back the reference it took
/// (legitimize), so the umount's puts are the last; set under
/// MOUNT_LOCK, never cleared
pub const MNT_SYNC_UMOUNT: u32 = 0x200_0000;
/// Unmounted, or committed to it by an umount under way (Linux
/// MNT_UMOUNT): set under MOUNT_LOCK, never cleared
pub const MNT_UMOUNT: u32 = 0x800_0000;
/// The kernel's state in `mnt_flags`, not copied by a clone (Linux
/// MNT_INTERNAL_FLAGS)
const MNT_INTERNAL_FLAGS: u32 = MNT_SYNC_UMOUNT | MNT_LOCKED | MNT_UMOUNT;

/// What [`MOUNT_LOCK`] owns: the mount tree's links, with
/// NAMESPACE_SEM ([`NsTree`]); `&MntHash` (a locking read) holds them
/// still
pub struct MntHash {
    /// The last mount change's number, of any namespace (Linux
    /// fs/namespace.c `event`, under mount_lock held for writing)
    event: u64,
}

impl MntHash {
    /// Namespace `id` changed (Linux touch_mnt_namespace): a new number
    fn touch(&mut self, id: u64) {
        self.event += 1;
        crate::ns::tree::mnt_set_event(id, self.event);
    }

    /// Namespace `id` lost mounts to an umount that took its number
    /// first (Linux __touch_mnt_namespace): the current number
    fn touch_cur(&mut self, id: u64) {
        crate::ns::tree::mnt_set_event(id, self.event);
    }
}

// SAFETY: one value, built here for MOUNT_LOCK alone (private field)
// and reachable only through its guards
unsafe impl UniqueOwner for MntHash {}

/// Every write of a mount's `mnt_flags` and every change of the mount
/// tree's links (Linux mount_lock, lock_mount_hash: a seqlock whose
/// sequence lockless readers may check; read_seqlock_excl is
/// `read_excl`); under NAMESPACE_SEM and s_umount, above RENAME_LOCK
/// (d_path, path_is_under) and leaves
pub static MOUNT_LOCK: SeqLock<MntHash> = SeqLock::new(MntHash { event: 0 });

/// Old mount -> its copy, from [`Mount::clone_tree`]
pub type MountMap = Vec<(MountRef, MountRef)>;

/// What NAMESPACE_SEM owns: the mount tree's links (each mount's
/// `mnt_mounts`), changed with MOUNT_LOCK also held; `&NsTree`
/// (either side held) holds them still. Also what an umount leaves
/// for [`namespace_unlock`] (Linux `unmounted`, `ex_mountpoints`,
/// "protected by namespace_sem"): filled under MOUNT_LOCK write,
/// where nothing that may sleep is put or dropped.
pub struct NsTree {
    /// The unmounted mounts, each entry a reference, put a grace
    /// period after the unlock (Linux unmounted); made on first use
    unmounted: Option<UmountList>,
    /// Mountpoints whose last mount left, dropped (their dentries put)
    /// after the unlock (Linux ex_mountpoints)
    ex_mountpoints: BoxList<MpHashA>,
    /// The namespaces whose mount tables changed, touched after the
    /// unlock (Linux touch_mnt_namespace)
    touched: Touched,
}

/// The ids of namespaces changed under one hold of NAMESPACE_SEM, whose
/// pollers are woken after the unlock: a few, or with `all` every mount
/// namespace's (spurious wakeups; each change number was bumped at the
/// change). No allocation: umount_tree records them under MOUNT_LOCK
#[derive(Clone, Copy)]
struct Touched {
    ids: [u64; 4],
    n: usize,
    all: bool,
}

impl Touched {
    const fn new() -> Self {
        Self {
            ids: [0; 4],
            n: 0,
            all: false,
        }
    }

    /// Namespace `id` changed: its wakeup after the unlock (its number
    /// was set under MOUNT_LOCK)
    fn add(&mut self, id: u64) {
        if id == 0 || id == MNT_NS_INTERNAL {
            return;
        }
        if self.all || self.ids[..self.n].contains(&id) {
            return;
        }
        match self.ids.get_mut(self.n) {
            Some(s) => {
                *s = id;
                self.n += 1;
            }
            None => self.all = true,
        }
    }

    /// Wake the changed namespaces' pollers (Linux touch_mnt_namespace's
    /// wake_up_interruptible), with no lock held; only their change
    /// numbers and pollers are referenced, never a namespace
    fn wake(self) {
        use crate::ns::tree::{mnt_events, mnt_events_from};
        if !self.all {
            for &id in &self.ids[..self.n] {
                if let Some(e) = mnt_events(id) {
                    e.poll.wake_all();
                }
            }
            return;
        }
        let mut at = 0;
        while let Some((id, e)) = mnt_events_from(at) {
            e.poll.wake_all();
            at = id + 1;
        }
    }
}

// SAFETY: one value, built here for NAMESPACE_SEM alone (private
// fields) and reachable only through its guards
unsafe impl UniqueOwner for NsTree {}

impl NsTree {
    /// Namespace `id`'s mount table changed (Linux touch_mnt_namespace,
    /// under mount_lock): a new number now, its pollers woken after the
    /// unlock
    pub(super) fn touch(&mut self, ml: &mut MntHash, id: u64) {
        if id != 0 && id != MNT_NS_INTERNAL {
            ml.touch(id);
        }
        self.touched.add(id);
    }

    /// [`touch`](Self::touch) for an umount, whose number was taken
    /// before it (Linux __touch_mnt_namespace)
    fn touch_cur(&mut self, ml: &mut MntHash, id: u64) {
        if id != 0 && id != MNT_NS_INTERNAL {
            ml.touch_cur(id);
        }
        self.touched.add(id);
    }

    /// Put `m`'s reference a grace period after [`namespace_unlock`]
    /// (Linux hlist_add_head on unmounted)
    fn add_unmounted(&mut self, m: Arc<Mount>) {
        self.unmounted
            .get_or_insert_with(UmountList::new)
            .push_back(m);
    }

    /// A mount left `mp` (Linux maybe_free_mountpoint onto
    /// ex_mountpoints), under MOUNT_LOCK write: a last one's
    /// mountpoint and dentry go in [`namespace_unlock`]
    fn maybe_free_mountpoint(&mut self, ml: &mut MntHash, mp: MpPtr) {
        if let Some(b) = put_mp(ml, mp) {
            self.ex_mountpoints.push_back(b);
        }
    }
}

/// Mount topology changes: attach, umount, namespace copy, pivot_root;
/// /proc mount lists and is_local_mountpoint read under it (Linux
/// namespace_sem, a sleeping rw_semaphore). Outside it: the
/// mountpoint's i_rwsem; inside it: s_umount, then MOUNT_LOCK.
static NAMESPACE_SEM: RwSem<NsTree> = RwSem::new(NsTree {
    unmounted: None,
    ex_mountpoints: BoxList::new(),
    touched: Touched::new(),
});

/// NAMESPACE_SEM held shared
pub type NsRead = RwSemReadGuard<'static, NsTree>;

/// NAMESPACE_SEM held exclusive (Linux namespace_lock): its drop is
/// [`namespace_unlock`]
pub struct NsWrite(core::mem::ManuallyDrop<RwSemWriteGuard<'static, NsTree>>);

impl core::ops::Deref for NsWrite {
    type Target = NsTree;
    fn deref(&self) -> &NsTree {
        &self.0
    }
}

impl core::ops::DerefMut for NsWrite {
    fn deref_mut(&mut self) -> &mut NsTree {
        &mut self.0
    }
}

impl Drop for NsWrite {
    fn drop(&mut self) {
        namespace_unlock(self);
    }
}

/// Take NAMESPACE_SEM for a topology change (Linux namespace_lock)
pub fn namespace_lock() -> NsWrite {
    NsWrite(core::mem::ManuallyDrop::new(NAMESPACE_SEM.write()))
}

/// Release NAMESPACE_SEM (Linux namespace_unlock): what umounts left
/// is taken off first, then the semaphore released; the mountpoints
/// go, then, a grace period later (no fast put that saw a mount in
/// its namespace still runs), the unmounted mounts' references, a
/// last one's teardown queued for this task
fn namespace_unlock(ns: &mut NsWrite) {
    let head = ns.unmounted.take();
    let list = core::mem::take(&mut ns.ex_mountpoints);
    let touched = core::mem::replace(&mut ns.touched, Touched::new());
    // SAFETY: from NsWrite's drop, once; the guard is not used after
    unsafe { core::mem::ManuallyDrop::drop(&mut ns.0) };
    drop(list);
    touched.wake();
    let Some(head) = head.filter(|h| !h.is_empty()) else {
        return;
    };
    crate::sync::rcu::synchronize();
    put_umounted(head);
}

/// Take NAMESPACE_SEM to read the mount tree (Linux
/// down_read(&namespace_sem))
pub fn namespace_read() -> NsRead {
    NAMESPACE_SEM.read()
}

/// A held lock under which no mount's `mnt_mounts` changes:
/// NAMESPACE_SEM ([`NsTree`], either side) or MOUNT_LOCK ([`MntHash`])
pub trait Stable {
    /// `m`'s submounts
    fn mounts<'a>(&'a self, m: &'a Mount) -> &'a OwnedList<MntChild>;
}

impl Stable for NsTree {
    fn mounts<'a>(&'a self, m: &'a Mount) -> &'a OwnedList<MntChild> {
        m.mnt_mounts.access_a(self)
    }
}

impl Stable for MntHash {
    fn mounts<'a>(&'a self, m: &'a Mount) -> &'a OwnedList<MntChild> {
        m.mnt_mounts.access_b(self)
    }
}

crate::owned_adapter!(pub MntChild, Mount, mnt_child, mnt_child_owner);
crate::owned_adapter!(pub MntListA, Mount, mnt_list, mnt_list_owner);

/// An umount's list of mounts (Linux lists through mnt_list), each
/// entry a reference: under NAMESPACE_SEM write, the unmounted
/// until namespace_unlock puts them
pub type UmountList = OwnedList<MntListA>;

/// Mount ids: the lowest free one, from 0 (Linux mnt_id_ida, now an
/// XA_FLAGS_ALLOC xarray: the kernel's tmpfs gets 0, the nullfs root
/// 1); allocated outside every lock, freed in any context (a mount's
/// drop)
static MNT_IDS: Ida = Ida::new();

/// Never-reused mount ids start above this (Linux MNT_UNIQUE_ID_OFFSET,
/// 2^31 since 6.11), clear of the reused 32-bit ones
const MNT_UNIQUE_ID_OFFSET: u64 = 1 << 31;

/// The next never-reused mount id (Linux mnt_id_ctr + 1)
static MNT_ID_UNIQUE: AtomicU64 = AtomicU64::new(MNT_UNIQUE_ID_OFFSET + 1);

/// A mount point in the namespace (Linux struct mount / vfsmount)
///
/// Held through [`MountRef`] (a per-CPU count, Linux mnt_pcp, exact
/// once out of its namespace); the last reference's teardown
/// (`cleanup`) is deferred (`fs::mount::mntput`), so a reference may be dropped
/// under any lock but MOUNT_LOCK. References beyond its caller's and
/// the tree's make it busy for umount.
pub struct Mount {
    /// The mounted filesystem's superblock, an active reference (Linux
    /// mnt_sb and its s_active), released by the teardown
    pub sb: MntOwned<SbActive>,

    /// Root dentry of the mounted filesystem (Linux mnt_root)
    pub root: MntOwned<DentryRef>,
    /// `root` is its superblock's root, not a bind mount of a directory
    /// below it (Linux mnt_root == sb->s_root, both fixed once the
    /// mount is made): immutable
    root_is_sb_root: bool,

    /// Parent mount (Linux mnt_parent): a `Weak`'s raw pointer
    /// (`Weak::into_raw`: no reference to the mount), null for none.
    /// Written under NAMESPACE_SEM write and MOUNT_LOCK write, read
    /// under either, or under RCU with MOUNT_LOCK's sequence checked.
    mnt_parent: AtomicPtr<Mount>,
    /// Where it is mounted (Linux mnt_mountpoint): no reference, the
    /// dentry pinned by its [`Mountpoint`] (m_dentry) while set; null
    /// for none. Set with `mnt_parent`; cleared with it, or (a mount
    /// already unhung) under MOUNT_LOCK alone.
    mnt_mountpoint: AtomicPtr<Dentry>,
    /// Its [`Mountpoint`] (Linux mnt_mp), which counts it: set and
    /// cleared with `mnt_mountpoint`; null for none
    mnt_mp: AtomicPtr<Mountpoint>,
    /// On its mountpoint's `m_list` (Linux mnt_mp_list) while `mnt_mp`
    /// is set, under MOUNT_LOCK
    mnt_mp_list: Link,
    /// The mount hung on its root (Linux overmount), no reference: set
    /// when one is made visible there, cleared when it leaves; written
    /// under NAMESPACE_SEM write and MOUNT_LOCK write, read under either
    overmount: AtomicPtr<Mount>,

    /// Submounts, each holding a reference (Linux mnt_mounts): changed
    /// under NAMESPACE_SEM write and MOUNT_LOCK, read under either
    mnt_mounts: LockedByEither<OwnedList<MntChild>, NsTree, MntHash>,
    /// On the parent's `mnt_mounts` (Linux mnt_child)
    mnt_child: Link,
    mnt_child_owner: Owner,
    /// On an umount's list (Linux mnt_list: its set, candidates, or the
    /// unmounted), under NAMESPACE_SEM write
    mnt_list: Link,
    mnt_list_owner: Owner,

    /// Per-mount MNT_* flags (Linux mnt_flags): MNT_NOSUID, MNT_NODEV,
    /// MNT_NOEXEC
    mnt_flags: AtomicU32,

    /// Propagation: peer group, peer ring, slaves, master (Linux
    /// mnt_group_id, mnt_share, mnt_slave_list, mnt_slave, mnt_master;
    /// fs/mount/pnode.rs), under NAMESPACE_SEM
    pub(super) prop: LockedBy<pnode::PropLinks, NsTree>,
    /// Topology flags (Linux mnt_t_flags: T_UNBINDABLE), written only
    /// under NAMESPACE_SEM write, read lock-free
    t_flags: AtomicU32,
    /// Id of the mount namespace this mount is in, 0 if none (Linux
    /// mnt_ns): written only under NAMESPACE_SEM write (commit_tree,
    /// namespace root and copy, umount), read under NAMESPACE_SEM
    mnt_ns: AtomicU64,

    /// Marked by a first umount2(MNT_EXPIRE) (Linux mnt_expiry_mark)
    expiry: core::sync::atomic::AtomicBool,

    /// Holders of write access through this mount, per CPU (Linux
    /// mnt_pcp's mnt_writers): a writer adds to any CPU's part, a
    /// holder sums them with MNT_WRITE_HOLD set (`want_write`,
    /// `hold_writers`)
    mnt_writers: PcpSlot,

    /// Id in /proc/<pid>/mountinfo and statx (Linux mnt_id): reused
    pub mnt_id: u32,
    /// Id never reused (Linux mnt_id_unique, STATX_MNT_ID_UNIQUE)
    pub mnt_id_unique: u64,
    /// What was mounted: the source argument, or the fs type for
    /// mounts made by the kernel (Linux mnt_devname)
    pub devname: super::name::FileName,

    /// Its references' count, per CPU ([`MountRef`], Linux mnt_pcp's
    /// mnt_count)
    pub(super) mnt_pcp: PcpSlot,
    /// Its last reference went (Linux MNT_DOOMED): set under MOUNT_LOCK
    /// write by that put
    pub(super) doomed: AtomicBool,

    /// The cover it leaves at its parent if both are unmounted at once
    /// and it is locked (Linux mnt_cover, allocated with the mount so
    /// the umount cannot fail): taken once, under MOUNT_LOCK write
    mnt_cover: LockedBy<Option<Arc<MntCover>>, MntHash>,
    /// The covers its unmounted submounts left (Linux mnt_covers): added
    /// under MOUNT_LOCK write, read under RCU by `__lookup_mnt` once this
    /// mount is unmounted, released by its teardown
    mnt_covers: RcuHList<CoverA, MntHash>,

    /// In the mount hash while attached (Linux mnt_hash), its chain's
    /// reference released a grace period after it leaves (`mnt_puts`)
    mnt_hash: HNode,
    /// The mount hash's deferred releases (`RcuHRef::defer_put`)
    mnt_puts: RcuPuts,

    /// The deferred teardown's head (Linux mnt_rcu as task_work, or
    /// mnt_llist on delayed_mntput_list)
    pub(super) mnt_task_work: CallbackHead,
    /// The free a grace period after the teardown (Linux mnt_rcu)
    mnt_rcu: crate::sync::rcu::RcuHead,

    /// On its superblock's `s_mounts` (Linux mnt_instance)
    pub(super) mnt_instance: crate::util::list::Link,
}

impl Mount {
    /// A new mount, its first reference, or ENOMEM (Linux alloc_vfsmnt)
    pub fn alloc(
        sb: SbActive,
        root: DentryRef,
        flags: u32,
        devname: super::name::FileName,
    ) -> Result<MountRef, KernelError> {
        let pcp = PcpSlot::new()?;
        let cover = try_arc(MntCover::new())?;
        let m = try_arc(Self::init(
            sb,
            root,
            flags,
            devname,
            (pcp, PcpSlot::new()?),
            cover,
            MNT_IDS.try_alloc()?,
        ))?;
        m.sb.add_mount(&m);
        Ok(MountRef::first(m))
    }

    /// [`Mount::alloc`] for a tree copy, which cannot unwind a partial
    /// copy (its peer groups and attachments) on failure
    fn alloc_nofail(
        sb: SbActive,
        root: DentryRef,
        flags: u32,
        devname: super::name::FileName,
    ) -> MountRef {
        let pcp = PcpSlot::new_nofail();
        let w = PcpSlot::new_nofail();
        let m = arc_nofail(Self::init(
            sb,
            root,
            flags,
            devname,
            (pcp, w),
            arc_nofail(MntCover::new()),
            MNT_IDS.alloc(),
        ));
        m.sb.add_mount(&m);
        MountRef::first(m)
    }

    /// A mount with id `mnt_id`, which its drop gives back; `pcp` are
    /// its count's and its writers' parts
    fn init(
        sb: SbActive,
        root: DentryRef,
        flags: u32,
        devname: super::name::FileName,
        pcp: (PcpSlot, PcpSlot),
        cover: Arc<MntCover>,
        mnt_id: u32,
    ) -> Self {
        let (mnt_pcp, mnt_writers) = pcp;
        let root_is_sb_root = sb
            .root
            .read()
            .as_ref()
            .is_some_and(|r| DentryRef::ptr_eq(r, &root));
        Self {
            sb: MntOwned::new(sb),
            root: MntOwned::new(root),
            root_is_sb_root,
            mnt_parent: AtomicPtr::new(core::ptr::null_mut()),
            mnt_mountpoint: AtomicPtr::new(core::ptr::null_mut()),
            mnt_mp: AtomicPtr::new(core::ptr::null_mut()),
            mnt_mp_list: Link::new(),
            overmount: AtomicPtr::new(core::ptr::null_mut()),
            mnt_mounts: LockedByEither::new(OwnedList::new()),
            mnt_child: Link::new(),
            mnt_child_owner: Owner::new(),
            mnt_list: Link::new(),
            mnt_list_owner: Owner::new(),
            mnt_flags: AtomicU32::new(flags),
            mnt_writers,
            expiry: core::sync::atomic::AtomicBool::new(false),
            prop: LockedBy::new(pnode::PropLinks::new()),
            t_flags: AtomicU32::new(0),
            mnt_ns: AtomicU64::new(0),
            mnt_id,
            mnt_id_unique: MNT_ID_UNIQUE.fetch_add(1, Ordering::Relaxed),
            devname,
            mnt_pcp,
            doomed: AtomicBool::new(false),
            mnt_cover: LockedBy::new(Some(cover)),
            mnt_covers: RcuHList::new(),
            mnt_hash: HNode::new(),
            mnt_puts: RcuPuts::new(),
            mnt_task_work: CallbackHead::new(__cleanup_mnt),
            mnt_rcu: crate::sync::rcu::RcuHead::new(),
            mnt_instance: crate::util::list::Link::new(),
        }
    }

    /// A copy of `self` for a namespace copy into namespace `ns`: same
    /// filesystem, root, flags (not the kernel's: Linux clone_mnt) and
    /// source, new ids, not attached; a peer of `self`, or with CL_SLAVE
    /// in `flag` its slave
    fn copy(&self, g: &mut NsTree, ns: u64, flag: u32) -> MountRef {
        let c = Self::alloc_nofail(
            self.sb.clone(),
            self.root.clone(),
            self.flags() & !MNT_INTERNAL_FLAGS,
            self.devname.clone(),
        );
        c.inherit_t_flags(self);
        c.set_ns(ns);
        pnode::clone_links(g, self, &c, flag);
        c
    }

    /// Id of the mount namespace this mount is in, 0 if none; stable
    /// under NAMESPACE_SEM
    pub(super) fn ns(&self) -> u64 {
        self.mnt_ns.load(Ordering::Relaxed)
    }

    /// Mounted in some namespace, not a kernel mount (Linux is_mounted:
    /// mnt_ns neither NULL nor MNT_NS_INTERNAL)
    pub fn is_mounted(&self) -> bool {
        let ns = self.ns();
        ns != 0 && ns != MNT_NS_INTERNAL
    }

    /// A kernel mount, in no namespace of its own (Linux kern_mount's
    /// MNT_NS_INTERNAL): its references take the fast path, and it is
    /// never taken out; set before the mount is shared
    pub(super) fn set_internal(&self) {
        self.mnt_ns.store(MNT_NS_INTERNAL, Ordering::Relaxed);
    }

    /// Put it in namespace `ns` (0: none); under NAMESPACE_SEM write
    fn set_ns(&self, ns: u64) {
        self.mnt_ns.store(ns, Ordering::Relaxed);
    }

    /// MNT_* flags (MNT_WRITE_HOLD, a MOUNT_LOCK holder's, left out:
    /// Linux clone_mnt and remount clear it from what they copy)
    pub fn flags(&self) -> u32 {
        self.mnt_flags.load(Ordering::Relaxed) & !MNT_WRITE_HOLD
    }

    /// Replace the MNT_* flags (mount, remount): turning MNT_READONLY on
    /// is EBUSY, nothing changed, while anyone holds write access
    /// through the mount (Linux mnt_make_readonly)
    pub fn set_flags(&self, f: u32) -> Result<(), KernelError> {
        let _ml = MOUNT_LOCK.write();
        // Only what mount(2) sets changes (Linux set_mount_attributes):
        // the locks and the kernel's state stay, the hold is not seen
        let f = (f & MNT_USER_SETTABLE_MASK) | (self.flags() & !MNT_USER_SETTABLE_MASK);
        // Linux mnt_make_readonly: writers held off; read-only only if
        // none holds access, set before the hold is released
        if f & MNT_READONLY != 0 && self.flags() & MNT_READONLY == 0 {
            let free = self.hold_writers();
            if free {
                self.mnt_flags.store(f, Ordering::SeqCst);
            }
            self.unhold_writers();
            return if free { Ok(()) } else { Err(KernelError::Busy) };
        }
        self.mnt_flags.store(f, Ordering::SeqCst);
        Ok(())
    }

    /// Hold new writers off (Linux mnt_hold_writers), under MOUNT_LOCK:
    /// true if none holds write access now. The flag is stored before
    /// the parts are summed (smp_mb), and a writer adds before it looks
    /// at the flag, so a writer the sum misses waits, then sees the
    /// read-only state set before `unhold_writers`.
    pub(super) fn hold_writers(&self) -> bool {
        self.mnt_flags.fetch_or(MNT_WRITE_HOLD, Ordering::SeqCst);
        fence(Ordering::SeqCst);
        self.mnt_writers.sum() <= 0
    }

    /// Let writers in again (Linux mnt_unhold_writers), under
    /// MOUNT_LOCK: after the read-only state they must see (smp_wmb)
    pub(super) fn unhold_writers(&self) {
        fence(Ordering::Release);
        self.mnt_flags.fetch_and(!MNT_WRITE_HOLD, Ordering::Release);
    }

    /// A remount to MNT_* flags `f` keeps every flag a lock holds
    /// (Linux can_change_locked_flags): no lock is ever cleared, so no
    /// lock is needed to read them
    pub fn can_change_locked_flags(&self, f: u32) -> bool {
        let fl = self.flags();
        let keeps = |lock: u32, flag: u32| fl & lock == 0 || f & flag != 0;
        keeps(MNT_LOCK_READONLY, MNT_READONLY)
            && keeps(MNT_LOCK_NODEV, MNT_NODEV)
            && keeps(MNT_LOCK_NOSUID, MNT_NOSUID)
            && keeps(MNT_LOCK_NOEXEC, MNT_NOEXEC)
            && (fl & MNT_LOCK_ATIME == 0 || fl & MNT_ATIME_MASK == f & MNT_ATIME_MASK)
    }

    /// Set (`on`) or clear MNT_* bits that need no other checks, under
    /// MOUNT_LOCK as every mnt_flags write
    pub fn mark(&self, bits: u32, on: bool) {
        self.mark_in(&mut MOUNT_LOCK.write(), bits, on);
    }

    /// [`Mount::mark`] for a holder of MOUNT_LOCK write
    pub(super) fn mark_in(&self, _ml: &mut MntHash, bits: u32, on: bool) {
        if on {
            self.mnt_flags.fetch_or(bits, Ordering::SeqCst);
        } else {
            self.mnt_flags.fetch_and(!bits, Ordering::SeqCst);
        }
    }

    /// Cannot be bind-mounted (Linux IS_MNT_UNBINDABLE)
    pub fn is_unbindable(&self) -> bool {
        self.t_flags.load(Ordering::Acquire) & T_UNBINDABLE != 0
    }

    /// A new copy of `old` stays unbindable if `old` is (Linux clone_mnt:
    /// `mnt_t_flags = old->mnt_t_flags & T_UNBINDABLE`); not yet visible
    fn inherit_t_flags(&self, old: &Mount) {
        let t = old.t_flags.load(Ordering::Acquire) & T_UNBINDABLE;
        self.t_flags.store(t, Ordering::Release);
    }

    /// Make it (un)bindable; the caller holds NAMESPACE_SEM write (Linux
    /// change_mnt_propagation, EXCL[namespace_sem])
    pub(super) fn set_unbindable(&self, on: bool) {
        if on {
            self.t_flags.fetch_or(T_UNBINDABLE, Ordering::Release);
        } else {
            self.t_flags.fetch_and(!T_UNBINDABLE, Ordering::Release);
        }
    }

    /// True if this mount is an unattached anonymous mount created by `fsmount`
    /// or `open_tree(OPEN_TREE_CLONE)`.
    pub fn is_detached(&self) -> bool {
        self.t_flags.load(Ordering::Acquire) & T_DETACHED != 0
    }

    /// Mark or clear the anonymous detached mount state.
    pub(super) fn set_detached(&self, on: bool) {
        if on {
            self.t_flags.fetch_or(T_DETACHED, Ordering::Release);
        } else {
            self.t_flags.fetch_and(!T_DETACHED, Ordering::Release);
        }
    }

    /// True if this mount currently has any child submounts (locks `MOUNT_LOCK`
    /// for reading; used by autofs `ASKUMOUNT`/`EXPIRE`).
    pub fn has_any_children(&self) -> bool {
        self.has_children(&*MOUNT_LOCK.read_excl())
    }

    /// Return the mountpoint `(name, ino)` of the first direct child submount
    /// attached beneath this mount (used by autofs indirect expire).
    /// Reads the inode number under RCU without acquiring/dropping an `InodeRef`
    /// while holding `NAMESPACE_SEM`.
    pub fn first_child_mp(&self) -> Option<(Vec<u8>, u64)> {
        let g = namespace_read();
        let child = self.kids(&*g).next()?;
        let mp = child.get_mountpoint(&*g)?;
        let ino = {
            let rcu = crate::sync::rcu::read_lock();
            mp.d_inode_rcu(&rcu)
                .map_or(1, crate::fs::inode::RcuInode::ino)
        };
        Some((mp.name().to_vec(), ino))
    }

    /// This mount or its superblock is read-only (Linux
    /// __mnt_is_readonly)
    pub fn is_readonly(&self) -> bool {
        self.flags() & MNT_READONLY != 0 || self.sb.rdonly()
    }

    /// Release what want_write took (Linux mnt_put_write_access): from
    /// any CPU's part, the sum adds up
    pub(super) fn put_write(&self) {
        self.mnt_writers.add(-1);
    }

    /// Take write access (Linux mnt_get_write_access): count first,
    /// then (smp_mb) wait out a hold, spinning (a holder holds MOUNT_LOCK
    /// and never waits for writers), then (smp_rmb) EROFS if read-only
    pub(super) fn get_write(&self) -> Result<(), KernelError> {
        self.mnt_writers.add(1);
        fence(Ordering::SeqCst);
        while self.mnt_flags.load(Ordering::Relaxed) & MNT_WRITE_HOLD != 0 {
            core::hint::spin_loop();
        }
        fence(Ordering::Acquire);
        // Linux mnt_is_readonly: a read-only remount in progress too
        if self.sb.readonly_or_remounting() || self.is_readonly() {
            self.mnt_writers.add(-1);
            return Err(KernelError::ReadOnlyFs);
        }
        Ok(())
    }

    /// A use of the mount ended (Linux mntput): an MNT_EXPIRE mark
    /// goes; read first, so the common case writes nothing
    pub fn clear_expiry(&self) {
        if self.expiry.load(Ordering::Relaxed) {
            self.expiry.store(false, Ordering::Relaxed);
        }
    }

    /// The mountpoint dentry, a new reference, under a lock that holds
    /// the tree's links still (Linux mnt_mountpoint under namespace_sem
    /// or mount_lock)
    pub fn get_mountpoint(&self, _s: &impl Stable) -> Option<DentryRef> {
        let _g = crate::sync::rcu::read_lock();
        let d = self.mnt_mountpoint.load(Ordering::Acquire);
        // SAFETY: a set `mnt_mountpoint` was pinned by its mountpoint
        // when read, and a dentry is freed only a grace period after
        // its last reference goes, which waits for `_g`; `try_get`
        // refuses a dead one
        unsafe { d.as_ref() }.and_then(DentryRef::try_get)
    }

    /// The parent mount, unless it is gone (Linux mnt_parent: a
    /// lazily unmounted parent's teardown may be queued), under a lock
    /// that holds the tree's links still
    pub fn get_parent(&self, s: &impl Stable) -> Option<MountRef> {
        MountRef::try_get_mnt(self.parent_in(s)?)
    }

    /// Like [`Self::get_parent`], when the caller already holds `MOUNT_LOCK`
    /// (avoids recursive `MOUNT_LOCK` acquisition when `parent.ns() == 0`).
    pub(super) fn get_parent_locked(&self, ml: &MntHash) -> Option<MountRef> {
        MountRef::try_get_mnt_locked(self.parent_in(ml)?, ml)
    }

    /// It hangs on a parent (Linux mnt_has_parent), under a lock that
    /// holds the tree's links still
    pub fn has_parent(&self, _s: &impl Stable) -> bool {
        !self.mnt_parent.load(Ordering::Relaxed).is_null()
    }

    /// Hang it on `parent` at `mp` (Linux mnt_set_mountpoint), under
    /// MOUNT_LOCK write (and NAMESPACE_SEM write): the mountpoint counts
    /// this mount, which names its dentry
    pub(super) fn set_mountpoint(&self, ml: &mut MntHash, parent: &MountRef, mp: MpPtr) {
        // SAFETY: the caller holds `mp` (a pin or a mount on it), and
        // MOUNT_LOCK, under which alone it is freed
        let m = unsafe { mp.get() };
        *m.m_count.access_mut(ml) += 1;
        // SAFETY: on no mountpoint's list (`mnt_mp` is null: hung once),
        // and it leaves this one in `take_mountpoint`, before it is
        // freed (a mount is off its mountpoint before its teardown)
        unsafe { m.m_list.access_mut(ml).push_back(self) };
        let w = Weak::into_raw(MountRef::downgrade(parent)).cast_mut();
        let old = self.mnt_parent.swap(w, Ordering::Release);
        debug_assert!(old.is_null(), "mount: hung twice");
        self.mnt_mp.store(mp.0.as_ptr(), Ordering::Release);
        self.mnt_mountpoint
            .store(DentryRef::as_ptr(&m.m_dentry).cast_mut(), Ordering::Release);
    }

    /// Clear the parent link, and the parent's overmount if it is this
    /// mount (Linux __umount_mnt), under MOUNT_LOCK write (and
    /// NAMESPACE_SEM write); the `Weak` it held is the caller's to drop
    fn take_parent(&self, _ml: &mut MntHash) -> Option<Weak<Mount>> {
        let p = self
            .mnt_parent
            .swap(core::ptr::null_mut(), Ordering::Relaxed);
        // SAFETY: a parent lives while this mount hangs on it (`up`)
        if let Some(parent) = unsafe { p.as_ref() } {
            let me = core::ptr::from_ref(self).cast_mut();
            let _ = parent.overmount.compare_exchange(
                me,
                core::ptr::null_mut(),
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        // SAFETY: a set link came from `Weak::into_raw` (`set_mountpoint`)
        // and is given back once, here
        (!p.is_null()).then(|| unsafe { Weak::from_raw(p) })
    }

    /// Clear the mountpoint links, under MOUNT_LOCK: the mountpoint they
    /// named, which still counts this mount until the caller's
    /// `put_mp`
    fn take_mountpoint(&self, ml: &mut MntHash) -> Option<MpPtr> {
        self.mnt_mountpoint
            .store(core::ptr::null_mut(), Ordering::Relaxed);
        let mp = NonNull::new(self.mnt_mp.swap(core::ptr::null_mut(), Ordering::Relaxed))?;
        // SAFETY: this mount still counts it, under MOUNT_LOCK; the
        // mount is on its list (`set_mountpoint`)
        unsafe { MpPtr(mp).get().m_list.access_mut(ml).remove(self) };
        Some(MpPtr(mp))
    }

    /// Its mountpoint (Linux mnt_mp), under a lock that holds the tree's
    /// links still: None for a mount on no parent. It stays while the
    /// lock is held (the mount counts it, and leaves it only under
    /// MOUNT_LOCK, or once off its parent).
    pub(super) fn mp_in(&self, _s: &impl Stable) -> Option<MpPtr> {
        if self.mnt_parent.load(Ordering::Relaxed).is_null() {
            return None;
        }
        NonNull::new(self.mnt_mp.load(Ordering::Relaxed)).map(MpPtr)
    }

    /// Where it is mounted (Linux mnt_mountpoint), for comparison or a
    /// lookup under a lock that holds the tree's links still: null for
    /// none
    pub(super) fn mountpoint_in(&self, _s: &impl Stable) -> *const Dentry {
        self.mnt_mountpoint.load(Ordering::Relaxed).cast_const()
    }

    /// The mount on its root (Linux overmount), null for none, under a
    /// lock that holds the tree's links still
    pub(super) fn overmount_in(&self, _s: &impl Stable) -> *const Mount {
        self.overmount.load(Ordering::Relaxed).cast_const()
    }

    /// Its submounts, borrowed from the lock that holds them still
    pub(super) fn kids_in<'a>(
        &'a self,
        s: &'a impl Stable,
    ) -> crate::util::list::Iter<'a, MntChild> {
        s.mounts(self).iter()
    }

    /// The parent mount and the mountpoint in it, borrowed from a
    /// locking read of MOUNT_LOCK (Linux mnt_parent, mnt_mountpoint
    /// under mount_lock): no reference taken. None for a mount on no
    /// parent.
    pub fn up<'a>(&'a self, _ml: &'a MntHash) -> Option<(&'a Mount, &'a Dentry)> {
        let parent = self.mnt_parent.load(Ordering::Relaxed).cast_const();
        let mp = self.mnt_mountpoint.load(Ordering::Relaxed).cast_const();
        if parent.is_null() || mp.is_null() {
            return None;
        }
        // SAFETY: both links change only under MOUNT_LOCK (attach_mnt,
        // detach_mnt, a teardown's unhang_children, each clearing both
        // in one section), so they stay while `_ml` is held and `self` lives.
        // The mountpoint is pinned by its `Mountpoint` while set. The
        // parent's memory is kept by a counted
        // reference, or once those are gone by its queued teardown's
        // `Arc`, which cannot finish (nor release its root) before
        // unhanging `self`, under MOUNT_LOCK write.
        Some(unsafe { (&*parent, &*mp) })
    }

    /// The parent mount and the mountpoint in it, borrowed for an RCU
    /// read guard's life with no reference (Linux READ_ONCE of
    /// mnt_parent and mnt_mountpoint in an RCU walk): a walk on them
    /// checks MOUNT_LOCK's sequence after. None for a mount on no
    /// parent.
    pub fn up_rcu<'g>(
        &self,
        _g: &'g crate::sync::rcu::RcuReadGuard,
    ) -> Option<(&'g Mount, &'g Dentry)> {
        let parent = self.mnt_parent.load(Ordering::Acquire).cast_const();
        let mp = self.mnt_mountpoint.load(Ordering::Acquire).cast_const();
        if parent.is_null() || mp.is_null() {
            return None;
        }
        // SAFETY: each link was set when read under the guard: the parent
        // then still had `self` hung on it, and is freed only a grace
        // period after its teardown, which unhangs `self` first
        // (`kfree_rcu` in `__cleanup_mnt`); the mountpoint was then
        // pinned by its `Mountpoint`, and a dentry is freed only a grace
        // period after its last one goes. Both frees wait for `_g`.
        Some(unsafe { (&*parent, &*mp) })
    }

    /// The root dentry, borrowed for an RCU read guard's life with no
    /// reference (Linux READ_ONCE(mnt->mnt_root) in an RCU walk), for a
    /// mount reached under that guard: what __follow_mount_rcu steps
    /// onto, which the walk confirms by its `d_seq` and MOUNT_LOCK's
    /// sequence
    pub(super) fn root_rcu<'g>(&'g self, _g: &'g RcuReadGuard) -> &'g Dentry {
        // SAFETY: `self` was reached under the guard: held by the walk,
        // or found in the mount hash, whose chain keeps a reference
        // until a grace period after the mount leaves it; either way its
        // teardown, which puts the root, comes after the guard began.
        // A dentry is freed a grace period after its last put
        // (`dentry_kill`'s call_rcu), which waits for the guard; the
        // address `root_addr` reads stays in place after the teardown.
        unsafe { &*self.root_addr() }
    }

    /// The root dentry's address, read even after the teardown released
    /// it (Linux compares mnt_root of a mount an RCU walk reached): for
    /// comparison only
    pub(super) fn root_addr(&self) -> *const Dentry {
        // SAFETY: the cell holds a `DentryRef`'s bits, which `take`
        // leaves in place; only its address is read
        DentryRef::as_ptr(unsafe { &*self.root.stale() })
    }

    /// The parent mount, borrowed from the lock `_s` holds the tree
    /// still with: its link changes only under NAMESPACE_SEM write and
    /// MOUNT_LOCK both, and a parent's teardown unhangs its submounts
    /// under both before it goes
    pub(super) fn parent_in<'a>(&'a self, _s: &'a impl Stable) -> Option<&'a Mount> {
        let p = self.mnt_parent.load(Ordering::Relaxed);
        // SAFETY: as above: while `_s` is held the link stays and the
        // parent, which still has `self` hung on it, lives
        unsafe { p.as_ref() }
    }

    /// `self`'s submounts, under a lock that holds them still
    pub fn kids<'a>(&'a self, s: &'a impl Stable) -> Kids<'a> {
        let list = s.mounts(self);
        Kids {
            list,
            next: entry(list.front()),
        }
    }

    /// Something is mounted on this mount
    pub fn has_children(&self, s: &impl Stable) -> bool {
        !s.mounts(self).is_empty()
    }

    /// Deep clone a mount tree for a new namespace
    ///
    /// Creates a copy of the entire mount tree rooted at this mount.
    /// Each mount in the new tree references the same superblock/dentry
    /// as the original (the filesystem data is shared), but the mount
    /// structures themselves are independent (Linux copy_mnt_ns'
    /// copy_tree with CL_COPY_UNBINDABLE): peers of the originals, or
    /// with `slave` (a copy for another user namespace) their slaves
    /// (CL_SLAVE).
    ///
    /// This is used by CLONE_NEWNS to give a new mount namespace its
    /// own view of the mount hierarchy. A submount's copy keeps
    /// MNT_LOCKED, the root's does not (Linux copy_tree); a copy for
    /// another user namespace is locked whole (lock_mnt_tree).
    pub fn clone_tree(
        root: &MountRef,
        ns: u64,
        slave: bool,
    ) -> Result<(MountRef, MountMap), KernelError> {
        let flag = if slave { pnode::CL_SLAVE } else { 0 };
        let mut g = namespace_lock();
        // A mount namespace file is left out with what is under it
        // (copy_tree without CL_COPY_MNT_NS_FILE), EPERM for a locked
        // one: what it hides would show
        let ns_file = |m: &Mount| super::filesystems::pseudo::nsfs::is_mnt_ns_file(&m.root);
        if walk(root, &*g).any(|m| ns_file(&m) && m.flags() & MNT_LOCKED != 0) {
            return Err(KernelError::NotPermitted);
        }
        let new_root = root.copy(&mut g, ns, flag);
        let mut map = alloc::vec![(root.clone(), new_root.clone())];
        copy_below(&mut g, root, &new_root, |g, o| {
            if ns_file(o) {
                return None;
            }
            let c = o.copy(g, ns, flag);
            if o.flags() & MNT_LOCKED != 0 {
                c.mark(MNT_LOCKED, true);
            }
            map.push((o.clone(), c.clone()));
            Some(c)
        });
        if slave {
            lock_mnt_tree(&g, &new_root);
        }
        Ok((new_root, map))
    }
}

/// A mount's submounts in order, each a new reference (Linux
/// list_for_each_entry over mnt_mounts); borrows the lock that holds
/// the list still
pub struct Kids<'a> {
    list: &'a OwnedList<MntChild>,
    next: Option<MountRef>,
}

impl Iterator for Kids<'_> {
    type Item = MountRef;
    fn next(&mut self) -> Option<MountRef> {
        let c = self.next.take()?;
        self.next = entry(self.list.next(&c));
        Some(c)
    }
}

/// A reference to a submount taken from its parent's `mnt_mounts`,
/// whose lock the caller holds: each entry there is counted
/// (`attach_mnt`)
fn entry(c: Option<Arc<Mount>>) -> Option<MountRef> {
    c.as_deref().map(MountRef::entry_ref)
}

/// The mount after `p` in a walk of the tree at `root`, parents first
/// (Linux next_mnt: the first submount, else the next sibling of the
/// nearest mount up to `root` that has one; no stack)
pub fn next_mnt(p: &MountRef, root: &Mount, s: &impl Stable) -> Option<MountRef> {
    if let Some(c) = entry(s.mounts(p).front()) {
        return Some(c);
    }
    let mut p = p.clone();
    while !core::ptr::eq(MountRef::as_ptr(&p), root) {
        let parent = p.get_parent(s)?;
        if let Some(n) = entry(s.mounts(&parent).next(&p)) {
            return Some(n);
        }
        p = parent;
    }
    None
}

/// `f` on `root` and every mount below it, parents first, borrowed
/// from the lock `s` holds the tree still with (Linux umount_tree's
/// next_mnt walk): no reference is taken or put, as a walk must not
/// that clears `mnt_ns` before the grace period
fn for_each_mnt<'a, S: Stable>(root: &'a Mount, s: &'a S, mut f: impl FnMut(&'a Mount)) {
    let mut p = root;
    loop {
        f(p);
        if let Some(c) = s.mounts(p).first() {
            p = c;
            continue;
        }
        // The next sibling of the nearest mount up to `root` that has one
        loop {
            if core::ptr::eq(p, root) {
                return;
            }
            let Some(parent) = p.parent_in(s) else {
                return;
            };
            if let Some(n) = s.mounts(parent).next_ref(p) {
                p = n;
                break;
            }
            p = parent;
        }
    }
}

/// `root` and every mount below it, parents first, by [`next_mnt`]
pub fn walk<'a, S: Stable>(root: &'a MountRef, s: &'a S) -> Walk<'a, S> {
    Walk {
        root,
        s,
        next: Some(root.clone()),
    }
}

/// Iterator of [`walk`]
pub struct Walk<'a, S: Stable> {
    root: &'a MountRef,
    s: &'a S,
    next: Option<MountRef>,
}

impl<S: Stable> Iterator for Walk<'_, S> {
    type Item = MountRef;
    fn next(&mut self) -> Option<MountRef> {
        let c = self.next.take()?;
        self.next = next_mnt(&c, self.root, self.s);
        Some(c)
    }
}

/// Copies of the mounts below `src` hung on `top`, a copy of `src`, at
/// the same places and in the same shape (Linux copy_tree's next_mnt
/// walk, its source and copy cursors climbing together); `copy` makes
/// each one, or None to leave it out with what is under it (Linux
/// skip_mnt_tree). Under NAMESPACE_SEM write.
fn copy_below(
    ns: &mut NsTree,
    src: &MountRef,
    top: &MountRef,
    mut copy: impl FnMut(&mut NsTree, &MountRef) -> Option<MountRef>,
) {
    let (mut p, mut q) = (src.clone(), top.clone());
    let mut next = next_mnt(src, src, &*ns);
    while let Some(s) = next {
        // An attached mount has both, set together under MOUNT_LOCK
        let sp = s
            .get_parent(&*ns)
            .expect("mount: submount without a parent");
        let mp = s.mp_in(&*ns).expect("mount: submount without a mountpoint");
        while !MountRef::ptr_eq(&p, &sp) {
            let (Some(pp), Some(qp)) = (p.get_parent(&*ns), q.get_parent(&*ns)) else {
                unreachable!("mount: copy cursor climbed past the top");
            };
            (p, q) = (pp, qp);
        }
        let Some(c) = copy(ns, &s) else {
            // Past its last descendant (Linux skip_mnt_tree)
            let mut last = s;
            while let Some(k) = last.kids(&*ns).last() {
                last = k;
            }
            next = next_mnt(&last, src, &*ns);
            continue;
        };
        attach_mnt(ns, c.clone(), &q, mp);
        (p, q) = (s, c);
        next = next_mnt(&p, src, &*ns);
    }
}

/// What an unmounted locked mount leaves at its unmounted parent
/// instead of staying hung there (Linux struct mnt_cover): a lookup on
/// the parent at the mountpoint finds a stand-in, so what the mount hid
/// stays hidden. The cover counts its mountpoint, which keeps the
/// dentry; the parent's teardown releases both.
pub struct MntCover {
    /// On the parent's `mnt_covers` (Linux node), read under RCU
    node: HNode,
    /// On its mountpoint's `m_covers` (Linux pin), under MOUNT_LOCK
    pin: Link,
    /// The parent whose `mnt_covers` holds it, for comparison and to
    /// take it off there (Linux: hlist_del_rcu needs no head): set
    /// before it is linked, under MOUNT_LOCK write; the parent lives
    /// while it is linked (its teardown takes it off first)
    parent: AtomicPtr<Mount>,
    /// The mountpoint dentry, for comparison only (Linux dentry): set
    /// before the cover is linked, under MOUNT_LOCK write
    dentry: AtomicPtr<Dentry>,
    /// Its mountpoint, counted (Linux mp; m_covers' pin)
    mp: AtomicPtr<Mountpoint>,
    /// The free a grace period after it leaves its list
    rcu: crate::sync::rcu::RcuHead,
}

impl MntCover {
    fn new() -> Self {
        Self {
            node: HNode::new(),
            pin: Link::new(),
            parent: AtomicPtr::new(core::ptr::null_mut()),
            dentry: AtomicPtr::new(core::ptr::null_mut()),
            mp: AtomicPtr::new(core::ptr::null_mut()),
            rcu: crate::sync::rcu::RcuHead::new(),
        }
    }
}

crate::hadapter!(CoverA, MntCover, node);
crate::adapter!(CoverPinA, MntCover, pin);
crate::rcu_head!(MntCover, rcu);

/// A dentry something is mounted on (Linux struct mountpoint): in
/// `MountTables.mp` while `m_count` attached mounts sit on it, holding
/// the dentry, which is marked mounted (DCACHE_MOUNTED) meanwhile.
/// Changed under MOUNT_LOCK (its locking read or write).
pub struct Mountpoint {
    /// In its hash bucket (Linux m_hash)
    m_hash: Link,
    /// The dentry (Linux m_dentry, a reference)
    m_dentry: DentryRef,
    /// Mounts attached on it (Linux m_count), changed only under MOUNT_LOCK
    m_count: LockedBy<u32, MntHash>,
    /// The mounts hung on it (Linux m_list, through `Mount.mnt_mp_list`;
    /// no reference: each counts the mountpoint while it is on it).
    /// Covers counted in `m_count` are not on it.
    m_list: LockedBy<List<MntMpA>, MntHash>,
    /// The covers left on it (Linux m_covers, through `MntCover.pin`;
    /// no reference: each is its parent's `mnt_covers`', and counts the
    /// mountpoint while it is on it)
    m_covers: LockedBy<List<CoverPinA>, MntHash>,
}

crate::adapter!(MpHashA, Mountpoint, m_hash);
crate::adapter!(MntMpA, Mount, mnt_mp_list);
crate::hadapter!(MntHashA, Mount, mnt_hash);

/// A mountpoint hash bucket (Linux mountpoint_hashtable's hlist_head)
type MpBucket = LockedBy<BoxList<MpHashA>, MntHash>;
/// A mount hash chain (Linux mount_hashtable's hlist_head), read under
/// RCU
type MBucket = RcuHList<MntHashA, MntHash>;

/// The mount and mountpoint hash tables (Linux mount_hashtable and
/// mountpoint_hashtable), sized at boot by [`mnt_hash_init`]; changed
/// under MOUNT_LOCK
struct MountTables {
    m: Box<[MBucket]>,
    mp: Box<[MpBucket]>,
}

static MOUNT_TABLES: spin::Once<MountTables> = spin::Once::new();

/// Buckets for `pages` pages of RAM (Linux alloc_large_system_hash
/// with scale 19: one per 512 KiB, rounded up to a power of two)
fn mhash_entries(pages: u64) -> usize {
    usize::try_from(pages >> 7)
        .unwrap_or(usize::MAX)
        .clamp(1 << 8, 1 << 20)
        .next_power_of_two()
}

/// Allocate the mount and mountpoint hash tables (Linux mnt_init):
/// before the first mount. Like Linux, no memory for them is fatal.
pub fn mnt_hash_init(pages: u64) {
    MOUNT_TABLES.call_once(|| {
        let n = mhash_entries(pages);
        let mut m = Vec::new();
        let mut mp = Vec::new();
        m.ktry_reserve_exact(n)
            .and_then(|()| mp.ktry_reserve_exact(n))
            .expect("mount: no memory for the mount hash tables");
        m.extend((0..n).map(|_| MBucket::new()));
        mp.extend((0..n).map(|_| LockedBy::new(BoxList::new())));
        MountTables {
            m: m.into_boxed_slice(),
            mp: mp.into_boxed_slice(),
        }
    });
}

fn tables() -> &'static MountTables {
    #[cfg(test)]
    mnt_hash_init(0);
    MOUNT_TABLES
        .get()
        .expect("mount: hash tables used before mnt_init")
}

/// An address's hash part (Linux: the pointer over L1_CACHE_BYTES)
fn addr_key<T>(p: *const T) -> usize {
    p.addr() / 64
}

/// The bucket of `n` buckets for `tmp` (Linux: tmp + (tmp >> shift),
/// masked)
fn bucket_of(tmp: usize, n: usize) -> usize {
    tmp.wrapping_add(tmp >> n.trailing_zeros()) & (n - 1)
}

/// The mount hash chain of children of `parent` on `d` (Linux m_hash)
fn m_hash(parent: *const Mount, d: *const Dentry) -> &'static MBucket {
    let t = &tables().m;
    &t[bucket_of(addr_key(parent).wrapping_add(addr_key(d)), t.len())]
}

/// The mountpoint bucket of `d` (Linux mp_hash)
fn mp_hash(d: *const Dentry) -> &'static MpBucket {
    let t = &tables().mp;
    &t[bucket_of(addr_key(d), t.len())]
}

/// A [`Mountpoint`] held by a mount on it or a pin (its `m_count`), so
/// it stays in the hash (Linux struct mountpoint *)
#[derive(Clone, Copy)]
pub(super) struct MpPtr(NonNull<Mountpoint>);

// SAFETY: names a Mountpoint (a dentry reference and a counter, both
// Sync), dereferenced only under MOUNT_LOCK or NAMESPACE_SEM
unsafe impl Send for MpPtr {}
// SAFETY: as above
unsafe impl Sync for MpPtr {}

impl MpPtr {
    /// The mountpoint, borrowed
    ///
    /// # Safety
    /// It is still counted (a mount on it or a pin), and stays so for the
    /// borrow: the caller holds MOUNT_LOCK, or NAMESPACE_SEM while a
    /// mount on it is hung there.
    unsafe fn get<'a>(self) -> &'a Mountpoint {
        // SAFETY: the caller's contract: a counted mountpoint is in the
        // hash, which owns its box, until its count reaches zero under
        // MOUNT_LOCK
        unsafe { self.0.as_ref() }
    }

    /// The dentry, a new reference (Linux dget(mp->m_dentry))
    ///
    /// # Safety
    /// As [`MpPtr::get`].
    pub(super) unsafe fn dentry(self) -> DentryRef {
        // SAFETY: the caller's contract
        unsafe { self.get() }.m_dentry.clone()
    }
}

/// A pin on a mountpoint (Linux pinned_mountpoint): it stays in the hash
/// until [`unpin_mountpoint`], under MOUNT_LOCK
#[must_use]
pub(super) struct MpPin(MpPtr);

impl MpPin {
    pub(super) fn mp(&self) -> MpPtr {
        self.0
    }
}

/// The mountpoint of `d`, if one exists (Linux lookup_mountpoint)
fn lookup_mountpoint(ml: &MntHash, d: &Dentry) -> Option<MpPtr> {
    mp_hash(d)
        .access(ml)
        .iter()
        .find(|mp| core::ptr::eq(DentryRef::as_ptr(&mp.m_dentry), d))
        .map(|mp| MpPtr(NonNull::from(mp)))
}

/// Pin `d`'s mountpoint, made if it has none (Linux get_mountpoint,
/// d_set_mounted): a new one is allocated outside MOUNT_LOCK, and the
/// lookup repeated (one may have come or gone meanwhile); one left over
/// goes after the unlock
pub(super) fn get_mountpoint(d: &DentryRef) -> MpPin {
    let mut new: Option<Box<Mountpoint>> = None;
    loop {
        let pinned = {
            let mut ml = MOUNT_LOCK.read_excl();
            if let Some(mp) = lookup_mountpoint(&ml, d) {
                Some(pin_mp(&mut ml, mp))
            } else if let Some(b) = new.take() {
                *b.m_count.access_mut(&mut ml) = 1;
                d.set_mounted(true);
                let mp = MpPtr(NonNull::from(&*b));
                mp_hash(DentryRef::as_ptr(d))
                    .access_mut(&mut ml)
                    .push_back(b);
                Some(MpPin(mp))
            } else {
                None
            }
        };
        if let Some(p) = pinned {
            drop(new);
            return p;
        }
        new = Some(crate::util::kalloc::box_nofail(Mountpoint {
            m_hash: Link::new(),
            m_dentry: d.clone(),
            m_count: LockedBy::new(0),
            m_list: LockedBy::new(List::new()),
            m_covers: LockedBy::new(List::new()),
        }));
    }
}

/// Pin a mountpoint that is counted already (Linux pinning old_mp for
/// pivot_root); under MOUNT_LOCK
fn pin_mp(ml: &mut MntHash, mp: MpPtr) -> MpPin {
    // SAFETY: counted (the caller's contract), under MOUNT_LOCK
    *unsafe { mp.get() }.m_count.access_mut(ml) += 1;
    MpPin(mp)
}

/// Let go of a pin (Linux unpin_mountpoint); under MOUNT_LOCK, the
/// mountpoint handed back by a last one is the caller's to drop after
/// the unlock
pub(super) fn unpin_mountpoint(ml: &mut MntHash, p: MpPin) -> Option<Box<Mountpoint>> {
    put_mp(ml, p.0)
}

/// A mount or pin left `mp` (Linux maybe_free_mountpoint); under
/// MOUNT_LOCK: the last one takes the mountpoint out and unmarks the
/// dentry, and hands it back to be dropped (its dentry put) after the
/// unlock
fn put_mp(ml: &mut MntHash, mp: MpPtr) -> Option<Box<Mountpoint>> {
    // SAFETY: counted by what leaves it here, under MOUNT_LOCK
    let m = unsafe { mp.get() };
    let cnt = m.m_count.access_mut(ml);
    *cnt -= 1;
    if *cnt != 0 {
        return None;
    }
    m.m_dentry.set_mounted(false);
    mp_hash(DentryRef::as_ptr(&m.m_dentry))
        .access_mut(ml)
        .remove_first(|e| core::ptr::eq(e, mp.0.as_ptr()))
}

/// The child of `parent` mounted on `d` (Linux __lookup_mnt): one walk
/// of its hash chain under an RCU read guard, comparing each entry's
/// `parent` and `mountpoint`, which a lockless caller checks with
/// MOUNT_LOCK's sequence after. An unmounted `parent` with a cover left
/// at `d` gives the stand-in: the kernel's nullfs for a directory, its
/// file for anything else.
pub(super) fn __lookup_mnt<'g>(
    parent: &Mount,
    d: &Dentry,
    g: &'g RcuReadGuard,
) -> Option<&'g Mount> {
    let c = m_hash(parent, d).iter(g).find(|c| {
        core::ptr::eq(c.mnt_parent.load(Ordering::Acquire), parent)
            && core::ptr::eq(c.mnt_mountpoint.load(Ordering::Acquire), d)
    });
    if c.is_some() {
        return c;
    }
    // A stale flag is harmless: a lockless caller rechecks the sequence
    // after a miss
    if parent.mnt_flags.load(Ordering::Relaxed) & MNT_UMOUNT == 0 {
        return None;
    }
    let dp = core::ptr::from_ref(d).cast_mut();
    if !parent
        .mnt_covers
        .iter(g)
        .any(|c| c.dentry.load(Ordering::Acquire) == dp)
    {
        return None;
    }
    let dir = d.d_inode_rcu(g).is_some_and(|i| i.mode().is_dir());
    let stand_in = if dir { &KNULLFS } else { &KNULLFS_FILE };
    stand_in.get().map(|m| &**m)
}

/// Take `m` out of the mount hash (Linux hlist_del_init_rcu of
/// mnt_hash), before its `parent` or `mountpoint` changes; under
/// MOUNT_LOCK write. The chain's reference goes a grace period later.
fn unhash_mnt(ml: &mut MntHash, m: &Mount) {
    let p = m.mnt_parent.load(Ordering::Relaxed).cast_const();
    let d = m.mnt_mountpoint.load(Ordering::Relaxed).cast_const();
    if !p.is_null()
        && !d.is_null()
        && let Some(r) = m_hash(p, d).del_init(m, ml)
    {
        r.defer_put();
    }
}

impl Mount {
    /// Let go of the mountpoint of a mount already off its parent and
    /// out of the mount hash (Linux umount_mnt's put_mountpoint)
    fn put_mountpoint(&self) {
        let gone = {
            let mut ml = MOUNT_LOCK.read_excl();
            self.take_mountpoint(&mut ml)
                .and_then(|mp| put_mp(&mut ml, mp))
        };
        drop(gone);
    }

    /// Tear the mount down (Linux cleanup_mnt, with mntput_no_expire's
    /// release of the submounts still hung on it): off its
    /// superblock's s_mounts, its submounts and mountpoint let go, its
    /// id freed, then its root dentry and its active reference to the
    /// superblock released (Linux deactivate_super: the last one shuts
    /// the filesystem down). Sleeps.
    ///
    /// # Safety
    /// Once per mount, with no counted reference left or to come: it is
    /// doomed, or it never had a reference.
    pub(super) unsafe fn cleanup(&self) {
        // Off s_mounts first (Linux mntput_no_expire's list_del of
        // mnt_instance). The list's reference to this memory goes with
        // the lock released; it is not the last (the caller's is: a
        // mount that never had a reference was never listed)
        let listed = {
            let mut l = self.sb.s_mounts.lock();
            // SAFETY: a linked mnt_instance is on its superblock's list
            self.mnt_instance
                .is_linked()
                .then(|| unsafe { l.remove(self) })
        };
        drop(listed);
        // A tree torn down whole (a namespace's last reference) still
        // has its submounts hung on it: each loses its parent and
        // mountpoint, and the reference this one held
        // (Linux mntput_no_expire's stuck children: out of any namespace,
        // as their doomed parent is, so put by the exact path)
        put_unhung(self.unhang_children());
        self.drop_covers();
        pnode::teardown_prop(self);
        self.put_mountpoint();
        MNT_IDS.free(self.mnt_id);
        // SAFETY: the caller's contract: no reference can reach these
        // any more, and this is their one release
        let (root, sb) = unsafe { (self.root.take(), self.sb.take()) };
        drop(root);
        drop(sb);
    }

    /// Release the covers its submounts left (Linux mntput_no_expire's
    /// drop_cover): all in one MOUNT_LOCK write section, each off the
    /// list, freed a grace period later, its mountpoint put; a last
    /// mountpoint is dropped after the unlock (Linux shrink_dentry_list)
    fn drop_covers(&self) {
        if self.mnt_covers.is_empty() {
            return;
        }
        let mut list = BoxList::<MpHashA>::new();
        {
            let mut ml = MOUNT_LOCK.write();
            while let Some(c) = self.mnt_covers.remove_first(|_| true, &mut ml) {
                let mp = NonNull::new(c.item().mp.load(Ordering::Relaxed)).map(MpPtr);
                if let Some(mp) = mp {
                    // SAFETY: the cover counts it and is on its list
                    // (`leave_cover`), under MOUNT_LOCK
                    unsafe { mp.get().m_covers.access_mut(&mut ml).remove(c.item()) };
                }
                c.defer();
                if let Some(b) = mp.and_then(|mp| put_mp(&mut ml, mp)) {
                    list.push_back(b);
                }
            }
        }
        drop(list);
    }

    /// Unhang every submount (Linux umount_mnt for each) in one
    /// section under NAMESPACE_SEM write and MOUNT_LOCK: each loses its
    /// parent link and its mountpoint there (a last mountpoint to
    /// ex_mountpoints), and moves, with the reference it held, to the
    /// list returned (intrusive: nothing allocated), released after the
    /// locks
    fn unhang_children(&self) -> OwnedList<MntChild> {
        let mut out = OwnedList::new();
        if !self.has_children(&*MOUNT_LOCK.read_excl()) {
            return out;
        }
        let mut ns = namespace_lock();
        let mut ml = MOUNT_LOCK.write();
        while let Some(c) = self.mnt_mounts.access_mut(&mut ns, &mut ml).pop_front() {
            // A doomed mount is in no namespace, nor what hangs on it
            // (umount and put_mnt_ns clear the whole tree)
            debug_assert_eq!(c.ns(), 0, "mount: a doomed mount's submount in a namespace");
            unhash_mnt(&mut ml, &c);
            drop(c.take_parent(&mut ml));
            // Off its mountpoint with its parent (Linux umount_mnt), so
            // a mountpoint's m_list holds hung mounts only
            if let Some(mp) = c.take_mountpoint(&mut ml) {
                ns.maybe_free_mountpoint(&mut ml, mp);
            }
            out.push_back(c);
        }
        out
    }
}

impl MountRef {
    /// Write access through this mount (Linux mnt_want_write): EROFS
    /// for a read-only mount or superblock; hold the guard across the
    /// modification
    pub fn want_write(&self) -> Result<super::superblock::WriteAccess, KernelError> {
        self.get_write()?;
        Ok(super::superblock::WriteAccess::mnt(self.clone()))
    }
}

crate::rcu_head!(Mount, mnt_rcu);
crate::rcu_puts!(Mount, mnt_puts);

/// The memory of a mount: torn down already, unless it never had a
/// reference (`Mount::alloc` failed to allocate its `Arc`)
impl Drop for Mount {
    fn drop(&mut self) {
        let p = *self.mnt_parent.get_mut();
        if !p.is_null() {
            // SAFETY: from `Weak::into_raw` (`set_mountpoint`), not given
            // back (the link is still set)
            drop(unsafe { Weak::from_raw(p) });
        }
        if !*self.doomed.get_mut() {
            // SAFETY: never referenced (`&mut self`), so this is its one
            // teardown
            unsafe { self.cleanup() };
        }
    }
}
