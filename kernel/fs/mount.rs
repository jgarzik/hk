//! Mount - filesystem mount infrastructure
//!
//! Manages the mount tree that connects filesystems into a unified namespace.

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
pub use super::mntput::MountRef;
use super::mntput::{__cleanup_mnt, MNT_NS_INTERNAL, MntOwned};
use super::path_ref::Path;
use super::superblock::{FsContext, SbActive, SuperBlock, vfs_get_tree};
use crate::task::task_work::CallbackHead;
use crate::util::ida::Ida;
use crate::util::kalloc::{arc_nofail, try_arc};
use crate::util::percpu_alloc::PcpSlot;
use core::sync::atomic::AtomicBool;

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
pub const MNT_USER_SETTABLE_MASK: u32 =
    MNT_NOSUID | MNT_NODEV | MNT_NOEXEC | MNT_ATIME_MASK | MNT_READONLY | MNT_NOSYMFOLLOW;
/// New write access through the mount waits (Linux MNT_WRITE_HOLD):
/// set only under MOUNT_LOCK while writers are counted, never seen by
/// [`Mount::flags`]
const MNT_WRITE_HOLD: u32 = 0x200;
/// Cannot be bind-mounted (Linux T_UNBINDABLE, in `t_flags`)
pub const T_UNBINDABLE: u32 = 0x1;
/// Anonymous detached mount created by `fsmount(2)` or `open_tree(OPEN_TREE_CLONE)`
/// (Linux `MNT_NS_INTERNAL`/anonymous `mnt_ns` before `move_mount(2)` attaches it).
/// Cleared under `NAMESPACE_SEM` write when attached to a namespace.
pub const T_DETACHED: u32 = 0x2;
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
/// (`cleanup`) is deferred (`fs::mntput`), so a reference may be dropped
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
    /// fs/pnode.rs), under NAMESPACE_SEM
    pub(super) prop: LockedBy<super::pnode::PropLinks, NsTree>,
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
            prop: LockedBy::new(super::pnode::PropLinks::new()),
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
        super::pnode::clone_links(g, self, &c, flag);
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
            mp.d_inode_rcu(&rcu).map_or(1, |i| i.ino)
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
        let flag = if slave { super::pnode::CL_SLAVE } else { 0 };
        let mut g = namespace_lock();
        // A mount namespace file is left out with what is under it
        // (copy_tree without CL_COPY_MNT_NS_FILE), EPERM for a locked
        // one: what it hides would show
        let ns_file = |m: &Mount| super::pseudo::nsfs::is_mnt_ns_file(&m.root);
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
pub(super) fn copy_below(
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
        m.try_reserve_exact(n)
            .and_then(|()| mp.try_reserve_exact(n))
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

/// The kernel threads' nullfs mount (Linux knullfs, an internal mount)
static KNULLFS: spin::Once<MountRef> = spin::Once::new();

/// A second mount of knullfs's superblock rooted on its regular file
/// (Linux knullfs_file): a cover's stand-in for a mount on a file
static KNULLFS_FILE: spin::Once<MountRef> = spin::Once::new();

/// The initial mount tree (Linux init_mount_tree, 7.0+): a nullfs mount
/// (id 1) is the namespace root and the mutable rootfs, a tmpfs under
/// the type name "rootfs" (id 2), is mounted on it. Root and cwd go to the rootfs, so it can be
/// pivoted away or unmounted like any other mount. Then the private
/// nullfs kernel threads start in (id 3, Linux 7.3 knullfs), and a
/// mount of it on its regular file (id 4, Linux 7.4 knullfs_file), the
/// stand-ins a cover shows. Returns the rootfs.
pub fn init_mount_tree() -> Result<MountRef, KernelError> {
    let nullfs = &super::nullfs::NULLFS_TYPE;
    let null = attach(
        vfs_get_tree(&FsContext::new(nullfs, b""))?.unlock(),
        None,
        0,
        b"nullfs".as_slice().into(),
    )?;
    let rootfs_type = &super::ramfs::tmpfs::ROOTFS_TYPE;
    let sb = vfs_get_tree(&FsContext::new(rootfs_type, b""))?.unlock();
    let on = Path::new(null.clone(), null.root.clone());
    let rootfs = attach(sb, Some(on), 0, b"rootfs".as_slice().into())?;
    let ksb = vfs_get_tree(&FsContext::new(nullfs, b""))?.unlock();
    let root = ksb.get_root().ok_or(KernelError::InvalidArgument)?;
    let file = super::nullfs::new_file(&ksb)?;
    let k = Mount::alloc(ksb.clone(), root, MNT_READONLY, b"nullfs".as_slice().into())?;
    k.set_internal();
    super::fsstruct::kthread_fs_init(k.clone());
    KNULLFS.call_once(|| k);
    // Linux knullfs_file_mount: writable, so a write to it is dropped
    let f = Mount::alloc(ksb, file, 0, b"nullfs".as_slice().into())?;
    f.set_internal();
    KNULLFS_FILE.call_once(|| f);
    Ok(rootfs)
}

/// Mount `sb` on `mountpoint` (None: as the namespace root) with MNT_*
/// flags `mnt_flags`, which are set before the mount becomes visible
/// (Linux do_new_mount_fc: vfs_create_mount, then do_add_mount; no
/// window with weaker flags). The new mount is a child of the mount the
/// mountpoint is in.
pub fn attach(
    sb: SbActive,
    mountpoint: Option<Path>,
    mnt_flags: u32,
    devname: super::name::FileName,
) -> Result<MountRef, KernelError> {
    let root = sb.get_root().ok_or(KernelError::InvalidArgument)?;
    let mount = Mount::alloc(sb, root, mnt_flags, devname)?;
    let mnt_ns = crate::ns::current_mnt_ns();
    if let Some(mp) = mountpoint {
        // Under the mountpoint's i_rwsem (Linux lock_mount), which rmdir
        // and a rename replacing it hold: a directory removed meanwhile
        // is refused, one being removed sees this mount (EBUSY)
        let mut l = lock_mount(&mp)?;
        // Linux do_add_mount
        if !check_mnt(&l.at.mnt) {
            return Err(KernelError::InvalidArgument);
        }
        graft(&mut l.ns, mount.clone(), &l.at)?;
    } else {
        let _ns = namespace_lock();
        // A namespace's root is set once (Linux alloc_mnt_ns' tree root)
        mnt_ns.set_root(mount.clone())?;
        mount.set_ns(mnt_ns.id());
    }
    Ok(mount)
}

/// A new mount of `sb` with flags `mnt_flags` would show more than the
/// caller's mount namespace, owned by another user namespace than the
/// initial one, already shows (Linux mount_too_revealing): for procfs
/// and sysfs, unless a mount of the same type there is fully visible
/// (`mnt_already_visible`), whose locked flags the new mount then takes
pub fn mount_too_revealing(sb: &SuperBlock, mnt_flags: &mut u32) -> bool {
    let ns = crate::ns::current_mnt_ns();
    if Arc::ptr_eq(&ns.user_ns, &crate::ns::INIT_USER_NS) {
        return false;
    }
    if sb.fs_type.fs_flags & super::superblock::fs_flags::FS_USERNS_MOUNT_RESTRICTED == 0 {
        return false;
    }
    !mnt_already_visible(&ns, sb, mnt_flags)
}

/// A mount of `sb`'s type in `ns` shows its whole filesystem (Linux
/// mnt_already_visible): rooted at the filesystem's root, no more
/// restrictive than `new` in its locked read-only and atime flags, and
/// no locked submount covering anything but a permanently empty
/// directory; `new` takes its locked flags. Under NAMESPACE_SEM read.
fn mnt_already_visible(ns: &crate::ns::MntNamespace, sb: &SuperBlock, new: &mut u32) -> bool {
    let Some(root) = ns.get_root() else {
        return false;
    };
    let g = namespace_read();
    let flags = *new;
    let found = walk(&root, &*g).find_map(|m| {
        if !core::ptr::eq(m.sb.fs_type, sb.fs_type) {
            return None;
        }
        if !m
            .sb
            .get_root()
            .is_some_and(|r| DentryRef::ptr_eq(&r, &m.root))
        {
            return None;
        }
        let mut mf = m.flags();
        // Read-only hidden in the superblock flags
        if m.sb.rdonly() {
            mf |= MNT_LOCK_READONLY;
        }
        if mf & MNT_LOCK_READONLY != 0 && flags & MNT_READONLY == 0 {
            return None;
        }
        if mf & MNT_LOCK_ATIME != 0 && mf & MNT_ATIME_MASK != flags & MNT_ATIME_MASK {
            return None;
        }
        let hides = m.kids(&*g).any(|c| {
            c.flags() & MNT_LOCKED != 0
                && !c
                    .get_mountpoint(&*g)
                    .and_then(|d| d.get_inode())
                    .is_some_and(|i| i.i_op().is_empty_dir(&i))
        });
        (!hides).then_some(mf & (MNT_LOCK_READONLY | MNT_LOCK_ATIME))
    });
    match found {
        Some(locks) => {
            *new |= locks;
            true
        }
        None => false,
    }
}

/// `m` is in the caller's mount namespace (Linux check_mnt); under
/// NAMESPACE_SEM, or an optimistic early check as Linux's
pub fn check_mnt(m: &Mount) -> bool {
    m.ns() == crate::ns::current_mnt_ns().id()
}

/// Namespace `id` changed outside NAMESPACE_SEM (a remount: Linux
/// set_mount_attributes' touch_mnt_namespace under mount_lock): a new
/// number, its pollers woken after the lock
pub fn touch_mnt_ns(id: u64) {
    if id == 0 || id == MNT_NS_INTERNAL {
        return;
    }
    MOUNT_LOCK.write().touch(id);
    if let Some(e) = crate::ns::tree::mnt_events(id) {
        e.poll.wake_all();
    }
}

/// The tree at `m`, just hung on its parent, joins the parent's
/// namespace (Linux commit_tree); under NAMESPACE_SEM write
pub(super) fn commit_tree(ns: &mut NsTree, m: &MountRef) {
    let id = m.parent_in(ns).map_or(0, Mount::ns);
    for t in walk(m, ns) {
        t.set_ns(id);
    }
    ns.touch(&mut MOUNT_LOCK.write(), id);
}

/// A new mount of `m`'s filesystem rooted at `root`, with its flags
/// and source, in propagation as `flag` says (Linux clone_mnt); not
/// attached
fn clone_mnt(ns: &mut NsTree, m: &Mount, root: DentryRef, flag: u32) -> MountRef {
    let c = Mount::alloc_nofail(
        m.sb.clone(),
        root,
        m.flags() & !MNT_INTERNAL_FLAGS,
        m.devname.clone(),
    );
    c.inherit_t_flags(m);
    super::pnode::clone_links(ns, m, &c, flag);
    c
}

/// `f` on `root` and every mount below it, parents first, by
/// [`next_mnt`], with the guard free for `f` to change propagation
/// under
pub(super) fn for_each_mut(
    ns: &mut NsTree,
    root: &MountRef,
    mut f: impl FnMut(&mut NsTree, &MountRef),
) {
    let mut t = Some(root.clone());
    while let Some(c) = t {
        f(ns, &c);
        t = next_mnt(&c, root, &*ns);
    }
}

/// One mount [`copy_tree`] copies: its source, the entry of the copy
/// it hangs on, and where (the copy's root for the top)
pub(super) struct CopyEnt {
    src: MountRef,
    parent: usize,
    at: DentryRef,
}

/// `d` is a mount namespace file of a namespace no newer than the
/// caller's (Linux mnt_ns_loop): mounting it in the caller's namespace
/// could make a reference loop (a namespace whose tree holds itself)
pub fn mnt_ns_loop(d: &Dentry) -> bool {
    super::pseudo::nsfs::mnt_ns_from_dentry(d)
        .is_some_and(|m| crate::ns::current_mnt_ns().id() >= m.id())
}

/// No mount of the tree at `m` is a namespace file that could make a
/// loop (Linux check_for_nsfs_mounts)
fn check_for_nsfs_mounts(ns: &NsTree, m: &MountRef) -> bool {
    !walk(m, ns).any(|t| mnt_ns_loop(&t.root))
}

/// What copy_tree copies of `m` at `root`, parents first: the mounts
/// below `root`; an unbindable submount is left out with whatever is
/// under it, EPERM if it is also locked (it hides what is under it).
/// Without `ns_files` (Linux CL_COPY_MNT_NS_FILE) a mount namespace
/// file is not copied: EINVAL at the top, a submount left out with
/// what is under it, EPERM if it is locked.
pub(super) fn copy_plan(
    ns: &NsTree,
    m: &MountRef,
    root: &DentryRef,
    ns_files: bool,
) -> Result<Vec<CopyEnt>, KernelError> {
    let is_ns_file = |d: &Dentry| !ns_files && super::pseudo::nsfs::is_mnt_ns_file(d);
    if is_ns_file(root) {
        return Err(KernelError::InvalidArgument);
    }
    let mut plan = alloc::vec![CopyEnt {
        src: m.clone(),
        parent: 0,
        at: root.clone(),
    }];
    let mut i = 0;
    while i < plan.len() {
        let src = plan[i].src.clone();
        for c in src.kids(ns) {
            let Some(mp) = c.get_mountpoint(ns) else {
                continue;
            };
            if i == 0 && !super::is_subdir(&mp, root) {
                continue;
            }
            if c.is_unbindable() || is_ns_file(&c.root) {
                if c.flags() & MNT_LOCKED != 0 {
                    return Err(KernelError::NotPermitted);
                }
                continue;
            }
            plan.push(CopyEnt {
                src: c,
                parent: i,
                at: mp,
            });
        }
        i += 1;
    }
    Ok(plan)
}

/// The copies of `plan` (Linux copy_tree), each in propagation as
/// `flag` says: the top loses MNT_LOCKED (clone_mnt), a submount keeps
/// it (it still hides what is under it); under NAMESPACE_SEM write
pub(super) fn copy_tree(ns: &mut NsTree, plan: &[CopyEnt], flag: u32) -> MountRef {
    let mut out: Vec<MountRef> = Vec::new();
    for (k, e) in plan.iter().enumerate() {
        let root = if k == 0 { &e.at } else { &e.src.root };
        let n = clone_mnt(ns, &e.src, root.clone(), flag);
        if k > 0 {
            if e.src.flags() & MNT_LOCKED != 0 {
                n.mark(MNT_LOCKED, true);
            }
            // On its source's mountpoint (Linux copy_tree's
            // attach_mnt on src_parent->mnt_mp)
            let mp = e
                .src
                .mp_in(&*ns)
                .expect("mount: submount without a mountpoint");
            attach_mnt(ns, n.clone(), &out[e.parent], mp);
        }
        out.push(n);
    }
    out.swap_remove(0)
}

/// The tree at `m` goes to a less privileged user namespace (Linux
/// lock_mnt_tree): each mount's atime flags and each of its read-only,
/// nodev, nosuid and noexec flags are locked on, and every mount below
/// `m` is MNT_LOCKED, so what it hides stays hidden; under
/// NAMESPACE_SEM
fn lock_mnt_tree(ns: &NsTree, m: &Mount) {
    let _ml = MOUNT_LOCK.write();
    for_each_mnt(m, ns, |p| {
        let fl = p.flags();
        let mut add = MNT_LOCK_ATIME;
        for (flag, lock) in [
            (MNT_READONLY, MNT_LOCK_READONLY),
            (MNT_NODEV, MNT_LOCK_NODEV),
            (MNT_NOSUID, MNT_LOCK_NOSUID),
            (MNT_NOEXEC, MNT_LOCK_NOEXEC),
        ] {
            if fl & flag != 0 {
                add |= lock;
            }
        }
        if !core::ptr::eq(p, m) {
            add |= MNT_LOCKED;
        }
        p.mnt_flags.fetch_or(add, Ordering::SeqCst);
    });
}

/// A mount under `d` in `m` is locked (Linux has_locked_children): a
/// bind of `d` alone would uncover what it hides
fn has_locked_children(ns: &NsTree, m: &Mount, d: &DentryRef) -> bool {
    m.kids(ns).any(|c| {
        c.get_mountpoint(ns)
            .is_some_and(|mp| super::is_subdir(&mp, d))
            && c.flags() & MNT_LOCKED != 0
    })
}

/// The tree at `p` may be copied by the caller (Linux may_copy_tree):
/// it is in the caller's namespace, or is a namespace file
fn may_copy_tree(p: &Path) -> bool {
    check_mnt(&p.mnt) || super::pseudo::nsfs::ns_of_dentry(&p.dentry).is_some()
}

/// Bind `old` (with its submounts if `rec`) on `mp` (Linux do_loopback,
/// __do_loopback and graft_tree), in Linux's order: a mount namespace
/// file that could make a loop is refused (EINVAL); the target must be
/// in the caller's namespace, the source bindable and in it too or a
/// namespace file (EINVAL), a lone bind must not uncover a locked
/// submount (EINVAL), a recursive one not leave out a locked
/// unbindable one (EPERM) nor copy a mount namespace file that could
/// make a loop (EINVAL); a directory goes only on a directory and a
/// file on a file (ENOTDIR)
pub fn do_loopback(old: &Path, mp: &Path, rec: bool) -> Result<(), KernelError> {
    if mnt_ns_loop(&old.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    let mut l = lock_mount(mp)?;
    let (ns, mp): (&mut NsTree, _) = (&mut l.ns, &l.at);
    if !check_mnt(&mp.mnt) || old.mnt.is_unbindable() || !may_copy_tree(old) {
        return Err(KernelError::InvalidArgument);
    }
    if !rec && has_locked_children(ns, &old.mnt, &old.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    let plan = if rec {
        let plan = copy_plan(ns, &old.mnt, &old.dentry, true)?;
        if plan[1..].iter().any(|e| mnt_ns_loop(&e.src.root)) {
            return Err(KernelError::InvalidArgument);
        }
        plan
    } else {
        alloc::vec![CopyEnt {
            src: old.mnt.clone(),
            parent: 0,
            at: old.dentry.clone(),
        }]
    };
    let is_dir = |d: &Dentry| d.get_inode().is_some_and(|i| i.mode().is_dir());
    if is_dir(&mp.dentry) != is_dir(&old.dentry) {
        return Err(KernelError::NotDirectory);
    }
    let t = copy_tree(ns, &plan, 0);
    graft(ns, t, mp)
}

// ============================================================================
// Umount Support
// ============================================================================

/// Umount flags (from Linux)
pub mod umount_flags {
    /// Force unmount even if busy
    pub const MNT_FORCE: i32 = 1;
    /// Lazy unmount - detach now, cleanup later
    pub const MNT_DETACH: i32 = 2;
    /// Unmount only an unused mount marked by an earlier call
    pub const MNT_EXPIRE: i32 = 4;
    /// Don't follow symlinks in path
    pub const UMOUNT_NOFOLLOW: i32 = 8;
}

/// The references umount's caller and the tree hold on its target
/// (Linux do_umount's propagate_mount_busy(mnt, 2)): the caller's and
/// the parent's (a propagated copy: the parent's alone)
const UMOUNT_REFS: isize = 2;

/// [`umount_tree`]: a synchronous umount (Linux UMOUNT_SYNC)
const UMOUNT_SYNC: u32 = 1;
/// [`umount_tree`]: what propagation takes goes too (Linux
/// UMOUNT_PROPAGATE)
const UMOUNT_PROPAGATE: u32 = 2;
/// [`umount_tree`]: every mount unmounted with its parent leaves a
/// cover there, locked or not (Linux UMOUNT_COVER: __detach_mounts)
const UMOUNT_COVER: u32 = 4;

/// Unmount `mount` (Linux can_umount, do_umount): EINVAL for a mount
/// of another namespace, a locked one, or an unattached one (the
/// namespace root); the caller's own root is instead remounted
/// read-only (do_umount_root). MNT_DETACH takes the whole subtree out of
/// the namespace at once, busy or not: open files keep working, the
/// filesystem goes with its last user. Otherwise a mount with
/// submounts or users is EBUSY, MNT_FORCE too. MNT_EXPIRE (not with
/// MNT_FORCE or MNT_DETACH, not the root) is EBUSY for a mount with
/// submounts or users, else only marks an unmarked mount (EAGAIN).
pub fn do_umount(mount: MountRef, flags: i32) -> Result<(), KernelError> {
    use umount_flags::{MNT_DETACH, MNT_EXPIRE, MNT_FORCE};
    // Linux can_umount, optimistic; repeated under NAMESPACE_SEM
    if !check_mnt(&mount) || mount.flags() & MNT_LOCKED != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let detach = flags & MNT_DETACH != 0;
    let is_root = crate::task::percpu::current_fs()
        .is_some_and(|fs| MountRef::ptr_eq(&fs.get_root().mnt, &mount));
    if flags & MNT_EXPIRE != 0 {
        if is_root || flags & (MNT_FORCE | MNT_DETACH) != 0 {
            return Err(KernelError::InvalidArgument);
        }
        // Busy first: a submount, or references beyond the caller's and
        // the parent's (Linux: under lock_mount_hash, before
        // namespace_lock), then the mark
        let busy = {
            let ml = MOUNT_LOCK.write();
            mount.has_children(&*ml) || mount.mnt_get_count() != UMOUNT_REFS
        };
        if busy {
            return Err(KernelError::Busy);
        }
        if !mount.expiry.swap(true, Ordering::SeqCst) {
            return Err(KernelError::WouldBlock);
        }
    }
    if is_root && !detach {
        // Linux do_umount_root: a reconfigure to read-only, no options
        let _s = mount.sb.s_umount.write();
        if mount.sb.rdonly() {
            return Ok(());
        }
        return super::superblock::reconfigure_super(&mount.sb, true, &[]);
    }
    {
        let mut ns = namespace_lock();
        let mut ml = MOUNT_LOCK.write();
        // Linux: repeated now that the locks are held
        if !check_mnt(&mount) || mount.flags() & MNT_LOCKED != 0 || !mount.has_parent(&*ns) {
            return Err(KernelError::InvalidArgument);
        }
        // The umount's change number (Linux do_umount: event++)
        ml.event += 1;
        if detach {
            umount_tree(&mut ns, &mut ml, &mount, UMOUNT_PROPAGATE);
        } else {
            if super::pnode::propagate_mount_busy(&ns, &mut ml, &mount, UMOUNT_REFS) {
                return Err(KernelError::Busy);
            }
            umount_tree(&mut ns, &mut ml, &mount, UMOUNT_PROPAGATE | UMOUNT_SYNC);
        }
        // MOUNT_LOCK, then NAMESPACE_SEM (namespace_unlock: the
        // references put a grace period later by this task, so a last
        // one's teardown runs before the syscall returns)
    }

    // The filesystem is written back by its shutdown, when the last
    // active reference goes (Linux deactivate_super ->
    // generic_shutdown_super's sync_filesystem): here, once the
    // caller's reference is put, or later, with its last user, after a
    // lazy umount or with another mount left
    Ok(())
}

/// A mount namespace's last reference went (Linux put_mnt_ns): its whole
/// tree is unmounted at once (Linux umount_tree of the root, no
/// propagation) under NAMESPACE_SEM write and MOUNT_LOCK write; a grace
/// period after the unlock (Linux namespace_unlock) the tree's
/// references are put, then the caller's to the root, which may sleep.
/// A mount still used elsewhere (an open file, another task's cwd)
/// lives on, detached.
pub fn put_mnt_ns(root: MountRef) {
    {
        let mut ns = namespace_lock();
        umount_tree(&mut ns, &mut MOUNT_LOCK.write(), &root, 0);
    }
    drop(root);
}

/// Unmount the tree at `mnt` (Linux umount_tree), under NAMESPACE_SEM
/// write and MOUNT_LOCK write throughout: each of its mounts is marked
/// MNT_UMOUNT and taken off its parent's list, and with
/// UMOUNT_PROPAGATE what propagation takes along joins them; all leave
/// propagation together (bulk_make_private), then each leaves its
/// namespace and comes off its parent and mountpoint. Nothing is put or
/// freed that may sleep: each mount's reference goes on the unmounted
/// list, a last mountpoint on ex_mountpoints, both released by
/// [`namespace_unlock`], the references a grace period later (none may
/// be put by the exact path before).
fn umount_tree(ns: &mut NsTree, ml: &mut MntHash, mnt: &Mount, how: u32) {
    if how & UMOUNT_PROPAGATE != 0 {
        super::pnode::propagate_mount_unlock(ns, ml, mnt);
    }
    // Gather the mounts to umount
    let mut set = UmountList::new();
    for_each_mnt(mnt, &*ns, |p| {
        // A mount is unmounted once
        debug_assert_eq!(p.flags() & MNT_UMOUNT, 0, "mount: unmounted twice");
        p.mnt_flags.fetch_or(MNT_UMOUNT, Ordering::SeqCst);
        set.push_back(MountRef::entry_ref(p).into_entry());
    });
    // Hide them from their parents' lists; the set's references keep
    // them
    for p in set.iter() {
        if let Some(e) = unlist(ns, ml, p) {
            // SAFETY: entries of mnt_mounts are references (`attach_mnt`)
            unsafe { MountRef::from_entry(e) }.put_held();
        }
    }
    // Add propagated mounts to the set
    if how & UMOUNT_PROPAGATE != 0 {
        super::pnode::propagate_umount(ns, ml, &mut set);
    }
    super::pnode::bulk_make_private(ns, &set);
    while let Some(p) = set.pop_front() {
        ns.touch_cur(ml, p.ns());
        p.set_ns(0);
        if how & UMOUNT_SYNC != 0 {
            p.mnt_flags.fetch_or(MNT_SYNC_UMOUNT, Ordering::SeqCst);
        }
        if p.has_parent(&*ml) {
            if needs_cover(ml, &p, how) {
                leave_cover(ml, &p);
            }
            umount_mnt(ns, ml, &p);
        }
        ns.add_unmounted(p);
    }
}

/// Take `m` off its parent's list (Linux list_del_init of mnt_child),
/// under both locks: the list's reference, None if it is on none
fn unlist(ns: &mut NsTree, ml: &mut MntHash, m: &Mount) -> Option<Arc<Mount>> {
    let p = m.mnt_parent.load(Ordering::Relaxed).cast_const();
    // SAFETY: a parent lives while `m` hangs on it (`up`)
    let parent = unsafe { p.as_ref() }?;
    parent.mnt_mounts.access_mut(ns, ml).remove(m)
}

/// `m` committed to unmounting (Linux umount_one's MNT_UMOUNT and
/// list_del_init of mnt_child), under NAMESPACE_SEM write and
/// MOUNT_LOCK write; the caller holds a reference past the list's
pub(super) fn hide_mnt(ns: &mut NsTree, ml: &mut MntHash, m: &Mount) {
    m.mnt_flags.fetch_or(MNT_UMOUNT, Ordering::SeqCst);
    if let Some(e) = unlist(ns, ml, m) {
        // SAFETY: entries of mnt_mounts are references (`attach_mnt`)
        unsafe { MountRef::from_entry(e) }.put_held();
    }
}

/// Move `m` onto `to` at `mp` (Linux mnt_change_mountpoint, for
/// propagate_umount's reparent), under NAMESPACE_SEM write and
/// MOUNT_LOCK write: a last old mountpoint goes on ex_mountpoints
pub(super) fn change_mountpoint(
    ns: &mut NsTree,
    ml: &mut MntHash,
    to: &MountRef,
    mp: MpPtr,
    m: &Mount,
) {
    let (w, old) = mnt_change_mountpoint(ns, ml, to, mp, m);
    // The old parent link's `Weak`: at most a free (Linux kfree under
    // mount_lock), never a teardown
    drop(w);
    if let Some(b) = old {
        ns.ex_mountpoints.push_back(b);
    }
}

/// `m` off its parent and mountpoint, out of the mount hash (Linux
/// umount_mnt; already off the parent's list), under NAMESPACE_SEM
/// write and MOUNT_LOCK write: a last mountpoint goes on
/// ex_mountpoints
fn umount_mnt(ns: &mut NsTree, ml: &mut MntHash, m: &Mount) {
    unhash_mnt(ml, m);
    // The parent link's `Weak`: at most a free (Linux kfree under
    // mount_lock), never a teardown
    drop(m.take_parent(ml));
    if let Some(mp) = m.take_mountpoint(ml) {
        ns.maybe_free_mountpoint(ml, mp);
    }
}

/// `m`, unmounted with its parent, must leave the mountpoint covered
/// (Linux needs_cover): not for a synchronous umount (nothing held it),
/// only when the parent goes too, and then for every mount with
/// UMOUNT_COVER, else for a locked one; under MOUNT_LOCK
fn needs_cover(ml: &MntHash, m: &Mount, how: u32) -> bool {
    if how & UMOUNT_SYNC != 0 {
        return false;
    }
    m.parent_in(ml).is_some_and(|p| {
        p.flags() & MNT_UMOUNT != 0 && (how & UMOUNT_COVER != 0 || m.flags() & MNT_LOCKED != 0)
    })
}

/// Leave `m`'s cover at its parent before `m` comes off it (Linux
/// leave_cover): a lookup on the parent at the mountpoint keeps finding
/// a mount instead of what `m` covered; the cover counts the
/// mountpoint, which `m` lets go of next. Under MOUNT_LOCK write.
fn leave_cover(ml: &mut MntHash, m: &Mount) {
    let (Some(cover), Some(mp)) = (m.mnt_cover.access_mut(ml).take(), m.mp_in(&*ml)) else {
        return;
    };
    // SAFETY: `m` still counts it, under MOUNT_LOCK
    *unsafe { mp.get() }.m_count.access_mut(ml) += 1;
    cover.mp.store(mp.0.as_ptr(), Ordering::Relaxed);
    cover
        .dentry
        .store(m.mountpoint_in(&*ml).cast_mut(), Ordering::Release);
    let p = m.mnt_parent.load(Ordering::Relaxed);
    cover.parent.store(p, Ordering::Relaxed);
    // SAFETY: counted above, under MOUNT_LOCK; the cover is on no
    // mountpoint's list (taken once from its mount) and leaves this
    // one before it is freed (`drop_cover`, `drop_covers`)
    unsafe {
        mp.get()
            .m_covers
            .access_mut(ml)
            .push_back(Arc::as_ptr(&cover))
    };
    // SAFETY: `m` hangs on it (`mp_in` saw the link), so it lives
    let parent = unsafe { &*p };
    parent.mnt_covers.add_head(cover, ml);
}

/// Take the cover `c` off its mountpoint and its parent, freed a grace
/// period later (Linux drop_cover); under MOUNT_LOCK write. The
/// mountpoint's count goes: a last one is handed back, dropped after
/// the unlock.
fn drop_cover(ml: &mut MntHash, c: &MntCover) -> Option<Box<Mountpoint>> {
    let mp = MpPtr(NonNull::new(c.mp.load(Ordering::Relaxed))?);
    // SAFETY: the cover counts it and is on its list (`leave_cover`),
    // under MOUNT_LOCK
    unsafe { mp.get().m_covers.access_mut(ml).remove(c) };
    let p = c.parent.load(Ordering::Relaxed);
    // SAFETY: linked on its parent's `mnt_covers`, so the parent lives
    // (its teardown takes it off under MOUNT_LOCK, held here)
    if let Some(parent) = unsafe { p.as_ref() }
        && let Some(r) = parent.mnt_covers.del_init(c, ml)
    {
        r.defer();
    }
    put_mp(ml, mp)
}

/// Put the references on an umount's list (Linux namespace_unlock's
/// mntput of each unmounted mount)
fn put_umounted(mut l: UmountList) {
    while let Some(e) = l.pop_front() {
        // SAFETY: umount list entries are references (`into_entry`)
        drop(unsafe { MountRef::from_entry(e) });
    }
}

/// Release submounts unhung onto `l` (their parent and mountpoint
/// links cleared under MOUNT_LOCK write, their namespace left a grace
/// period ago or never held): the reference each list entry held
/// (Linux umount_mnt, then mntput)
fn put_unhung(mut l: OwnedList<MntChild>) {
    while let Some(c) = l.pop_front() {
        // SAFETY: entries of mnt_mounts are references (`attach_mnt`),
        // moved onto `l` as they were
        drop(unsafe { MountRef::from_entry(c) });
    }
}

/// Take `m` (and what is mounted below it) off its parent; under
/// NAMESPACE_SEM write
fn detach_mnt(ns: &mut NsTree, m: &MountRef) -> Option<MountRef> {
    let parent = m.get_parent(&*ns);
    // A tree change under MOUNT_LOCK (Linux umount_tree under
    // lock_mount_hash), for the walks that check its sequence; the
    // mountpoint goes after the unlock, the parent's tree reference to
    // `m` to the caller (a move hangs it elsewhere, an umount releases
    // it)
    let mut ml = MOUNT_LOCK.write();
    unhash_mnt(&mut ml, m);
    let link = parent
        .as_ref()
        .and_then(|p| p.mnt_mounts.access_mut(ns, &mut ml).remove(m))
        // SAFETY: entries of mnt_mounts are references (`attach_mnt`)
        .map(|c| unsafe { MountRef::from_entry(c) });
    let w = m.take_parent(&mut ml);
    // The put hands back a last one to drop after the unlock
    let gone = m
        .take_mountpoint(&mut ml)
        .and_then(|mp| put_mp(&mut ml, mp));
    drop(ml);
    drop(gone);
    drop(w);
    link
}

/// Hang `m` on `parent` at `mp`, which the caller holds (Linux
/// attach_mnt, under lock_mount_hash: here MOUNT_LOCK, for the walks
/// that check its sequence); under NAMESPACE_SEM write
pub(super) fn attach_mnt(ns: &mut NsTree, m: MountRef, parent: &MountRef, mp: MpPtr) {
    let mut ml = MOUNT_LOCK.write();
    m.set_mountpoint(&mut ml, parent, mp);
    make_visible(ns, &mut ml, m);
}

/// `m`, just hung on its parent, joins the tree (Linux make_visible):
/// its parent's overmount if it is on the parent's root, in the mount
/// hash, and on the parent's list, with the caller's reference
fn make_visible(ns: &mut NsTree, ml: &mut MntHash, m: MountRef) {
    let p = m.mnt_parent.load(Ordering::Relaxed).cast_const();
    let d = m.mnt_mountpoint.load(Ordering::Relaxed).cast_const();
    // SAFETY: just hung there by the caller under these locks: the
    // parent lives while `m` hangs on it (`up`)
    let parent = unsafe { &*p };
    if core::ptr::eq(d, parent.root_addr()) {
        parent
            .overmount
            .store(MountRef::as_ptr(&m).cast_mut(), Ordering::Relaxed);
    }
    m_hash(p, d).add_head(MountRef::arc_of(&m), ml);
    parent
        .mnt_mounts
        .access_mut(ns, ml)
        .push_back(m.into_entry());
}

/// Move `m` onto `parent` at `mp`, which the caller holds (Linux
/// mnt_change_mountpoint): off its old parent's list and the hash, on
/// the new ones, with the reference the old list held; under
/// NAMESPACE_SEM write and MOUNT_LOCK write. What is left of the old
/// links is the caller's to drop after the unlock.
fn mnt_change_mountpoint(
    ns: &mut NsTree,
    ml: &mut MntHash,
    parent: &MountRef,
    mp: MpPtr,
    m: &Mount,
) -> (Option<Weak<Mount>>, Option<Box<Mountpoint>>) {
    unhash_mnt(ml, m);
    let old = m.mnt_parent.load(Ordering::Relaxed).cast_const();
    // SAFETY: `m` hangs on it (the caller's contract), so it lives
    let old = unsafe { &*old };
    let entry = old
        .mnt_mounts
        .access_mut(ns, ml)
        .remove(m)
        .expect("mount: a mount moved off a parent it is not on");
    // SAFETY: entries of mnt_mounts are references (`attach_mnt`)
    let m = unsafe { MountRef::from_entry(entry) };
    let w = m.take_parent(ml);
    let old_mp = m.take_mountpoint(ml);
    m.set_mountpoint(ml, parent, mp);
    make_visible(ns, ml, m);
    (w, old_mp.and_then(|o| put_mp(ml, o)))
}

/// The topmost mount stacked on `m`'s root (Linux topmost_overmount),
/// borrowed from the lock `_s` holds the tree still with
pub(super) fn topmost_overmount<'a>(m: &'a Mount, _s: &'a impl Stable) -> &'a Mount {
    let mut m = m;
    loop {
        let o = m.overmount.load(Ordering::Relaxed);
        // SAFETY: an overmount hangs on `m`, which keeps it (its list
        // entry) until it leaves under both locks, one of them held
        match unsafe { o.as_ref() } {
            Some(o) => m = o,
            None => return m,
        }
    }
}

/// [`attach_mnt`] at `at`, its mountpoint pinned meanwhile (Linux
/// lock_mount's get_mountpoint around the attach); under NAMESPACE_SEM
/// write
pub(super) fn attach_at(ns: &mut NsTree, m: MountRef, at: &Path) {
    let pin = get_mountpoint(&at.dentry);
    attach_mnt(ns, m, &at.mnt, pin.mp());
    let gone = unpin_mountpoint(&mut MOUNT_LOCK.read_excl(), pin);
    drop(gone);
}

/// Hang the tree at `t` on `at` and, under a shared mount, propagate
/// it (Linux attach_recursive_mnt): the tree gets peer groups, its
/// copies are made and hung on their mountpoints before any of them
/// joins the namespace, so the propagation walk passes them by; then
/// the original and each copy join it in turn. One that lands where a
/// mount already is goes under it: that mount moves onto the root of
/// the topmost mount of the new tree's root (Linux's tucking), taking
/// its lock along. A copy in a namespace of another user namespace is
/// locked (lock_mnt_tree). Under NAMESPACE_SEM write.
fn graft(ns: &mut NsTree, t: MountRef, at: &Path) -> Result<(), KernelError> {
    let source = MountRef::clone(&t);
    // A mountpoint for where a mount tucked under goes (Linux: get
    // before anything is done)
    let top_root = topmost_overmount(&source, &*ns).root.clone();
    let root = get_mountpoint(&top_root);
    let dest = get_mountpoint(&at.dentry);
    let shared = super::pnode::is_shared(ns, &at.mnt);
    let ids = if shared {
        may_propagate(ns, &source, at)
            .and_then(|()| super::pnode::invent_group_ids(ns, &source, true))
    } else {
        Ok(())
    };
    if let Err(e) = ids {
        unpin_both(root, dest);
        return Err(e);
    }
    let copies = if shared {
        super::pnode::propagate_mnt(ns, &at.mnt, dest.mp(), &source)
    } else {
        Vec::new()
    };
    if shared {
        // Linux set_mnt_shared over the source tree
        for t in walk(&source, &*ns) {
            t.set_unbindable(false);
        }
    }
    // The original now in its copies' state: on its mountpoint, not
    // visible (Linux mnt_set_mountpoint)
    source.set_mountpoint(&mut MOUNT_LOCK.write(), &at.mnt, dest.mp());
    // The original first, then the copies newest first (Linux tree_list)
    let dest_ns = at.mnt.ns();
    for child in core::iter::once(t).chain(copies.into_iter().rev()) {
        let is_source = MountRef::ptr_eq(&child, &source);
        commit_one(ns, child, is_source, root.mp(), dest_ns);
    }
    unpin_both(root, dest);
    Ok(())
}

/// The tree at `t` may be copied where a mount at `at` propagates
/// (Linux propagate_mnt's copy_tree without CL_COPY_MNT_NS_FILE): if
/// any copy is made, its top is no mount namespace file (EINVAL) and
/// no locked submount is one (EPERM); what is not copied is left out
fn may_propagate(ns: &NsTree, t: &MountRef, at: &Path) -> Result<(), KernelError> {
    if !super::pnode::propagates(ns, &at.mnt, &at.dentry) {
        return Ok(());
    }
    copy_plan(ns, t, &t.root, false).map(drop)
}

/// Let go of graft's pins, after MOUNT_LOCK what they leave
fn unpin_both(a: MpPin, b: MpPin) {
    let gone = {
        let mut ml = MOUNT_LOCK.read_excl();
        (unpin_mountpoint(&mut ml, a), unpin_mountpoint(&mut ml, b))
    };
    drop(gone);
}

/// One mount of graft's list joins the namespace and the tree (Linux
/// attach_recursive_mnt's loop over tree_list: __lookup_mnt, then
/// commit_tree, then a mount found there tucked over `child`'s topmost
/// overmount at `root_mp`); under NAMESPACE_SEM write
fn commit_one(ns: &mut NsTree, child: MountRef, is_source: bool, root_mp: MpPtr, dest_ns: u64) {
    // Propagated into a namespace of another user namespace (Linux:
    // its parent's mnt_ns->user_ns not the destination's)
    let pns = child.parent_in(&*ns).map_or(0, Mount::ns);
    if pns != dest_ns && !crate::ns::mnt_ns_same_owner(pns, dest_ns) {
        lock_mnt_tree(ns, &child);
    }
    let q = {
        let _ml = MOUNT_LOCK.read_excl();
        let p = child.mnt_parent.load(Ordering::Relaxed).cast_const();
        let d = child.mnt_mountpoint.load(Ordering::Relaxed).cast_const();
        let g = crate::sync::rcu::read_lock();
        // SAFETY: just hung there under NAMESPACE_SEM, which is held: the
        // parent lives while it hangs (`up`), the dentry is pinned by
        // its mountpoint
        let (p, d) = unsafe { (&*p, &*d) };
        // On its parent's list (in the hash only while there)
        __lookup_mnt(p, d, &g).map(MountRef::entry_ref)
    };
    commit_tree(ns, &child);
    let r = MountRef::entry_ref(topmost_overmount(&child, &*ns));
    let c = MountRef::clone(&child);
    let (w, gone) = {
        let mut ml = MOUNT_LOCK.write();
        make_visible(ns, &mut ml, child);
        match &q {
            Some(q) => {
                // A lock on `q` hid what is under it: the new mount takes
                // that job; `q` keeps its own unless the new mount is the
                // caller's (a propagated copy goes with its original)
                if q.flags() & MNT_LOCKED != 0 {
                    c.mnt_flags.fetch_or(MNT_LOCKED, Ordering::SeqCst);
                    if is_source {
                        q.mnt_flags.fetch_and(!MNT_LOCKED, Ordering::SeqCst);
                    }
                }
                mnt_change_mountpoint(ns, &mut ml, &r, root_mp, q)
            }
            None => (None, None),
        }
    };
    drop(gone);
    drop(w);
}
/// Where `m` is mounted, past mounts stacked on their parent's root,
/// as a path holding references (Linux choose_mountpoint): None for a
/// mount on no parent, or when the climb meets `root`. The climb runs
/// under an RCU read guard and MOUNT_LOCK's sequence, and is repeated
/// if a mount change raced it (legitimize_mnt).
pub fn choose_mountpoint(m: &Mount, root: &Path) -> Option<Path> {
    loop {
        let g = crate::sync::rcu::read_lock();
        let seq = MOUNT_LOCK.read_begin();
        let Some((pm, pd)) = choose_mountpoint_rcu(m, (&root.mnt, &root.dentry), &g) else {
            if !MOUNT_LOCK.read_retry(seq) {
                return None;
            }
            continue;
        };
        // The mountpoint is held while the child is hung there, which
        // the unmoved sequence vouches for (Linux __legitimize_path)
        let put = match MountRef::legitimize(pm, seq) {
            Ok(mnt) => match DentryRef::try_get(pd) {
                Some(d) => return Some(Path::new(mnt, d)),
                None => Some(mnt),
            },
            Err(put) => put,
        };
        // Puts after the guard (Linux rcu_read_unlock; path_put)
        drop(g);
        drop(put);
    }
}

/// One climb of [`choose_mountpoint`] (Linux choose_mountpoint_rcu),
/// stopping at the root (`root`: its mount and dentry)
pub(super) fn choose_mountpoint_rcu<'g>(
    m: &'g Mount,
    root: (&Mount, &Dentry),
    g: &'g crate::sync::rcu::RcuReadGuard,
) -> Option<(&'g Mount, &'g Dentry)> {
    let mut m = m;
    while let Some((p, mp)) = m.up_rcu(g) {
        if core::ptr::eq(mp, root.1) && core::ptr::eq(p, root.0) {
            return None;
        }
        if !core::ptr::eq(mp, p.root_addr()) {
            return Some((p, mp));
        }
        m = p;
    }
    None
}

/// `d` is still under `m`'s root (Linux path_connected): always on a
/// mount of a whole file system; a rename may have taken a directory
/// out of a bind mount's subtree, and ".." from it must not climb past
/// the mount's root unseen. `m` is held, or was reached under `g`.
pub fn path_connected(m: &Mount, d: &Dentry, g: &RcuReadGuard) -> bool {
    m.root_is_sb_root || super::dentry::is_subdir_borrowed(d, m.root_rcu(g))
}

/// `p` is at or below `root`, across mounts (Linux path_is_under:
/// is_path_reachable under mount_lock's locking read, the mounts
/// borrowed from it, then is_subdir, which reads RENAME_LOCK's
/// sequence inside it)
pub fn is_path_reachable(p: &Path, root: &Path) -> bool {
    let ml = MOUNT_LOCK.read_excl();
    let (mut mnt, mut d): (&Mount, &Dentry) = (&p.mnt, &p.dentry);
    while !core::ptr::eq(mnt, MountRef::as_ptr(&root.mnt)) {
        match mnt.up(&ml) {
            Some(up) => (mnt, d) = up,
            None => return false,
        }
    }
    super::dentry::is_subdir_borrowed(d, &root.dentry)
}

/// What [`lock_mount`] holds: NAMESPACE_SEM write, the mountpoint's
/// i_rwsem, and where to mount (Linux pinned_mountpoint's parent and
/// dentry)
pub(super) struct LockedMp {
    pub(super) ns: NsWrite,
    _dir: super::inode::InodeLockArc,
    pub(super) at: Path,
}

/// Where a mount on `p` goes (Linux where_to_mount): on the root of the
/// topmost mount stacked on `p`, else on `p` itself; under MOUNT_LOCK
fn where_to_mount(p: &Path, ml: &MntHash) -> Path {
    let g = crate::sync::rcu::read_lock();
    match __lookup_mnt(&p.mnt, &p.dentry, &g) {
        Some(m) => {
            let m = topmost_overmount(m, ml);
            // In the hash, so on its parent's list, held still by
            // MOUNT_LOCK
            Path::new(MountRef::entry_ref(m), m.root.clone())
        }
        None => p.clone(),
    }
}

/// Lock the place to mount on `p` (Linux do_lock_mount): the target's
/// i_rwsem, then NAMESPACE_SEM; repeated if what is mounted there
/// changed meanwhile. A directory removed meanwhile, or a path on a
/// mount in no namespace, is ENOENT.
fn lock_mount(p: &Path) -> Result<LockedMp, KernelError> {
    loop {
        let at = where_to_mount(p, &MOUNT_LOCK.read_excl());
        let dir = at.dentry.get_inode().ok_or(KernelError::NotFound)?;
        let lock = dir.lock_arc();
        let ns = namespace_lock();
        let now = where_to_mount(p, &MOUNT_LOCK.read_excl());
        if !now.same(&at) {
            // Something moved: again
            drop(now);
            drop(ns);
            drop(lock);
            continue;
        }
        // A name removed meanwhile (Linux do_lock_mount: cant_mount,
        // under the dentry's inode lock, which the removal holds)
        if dir.is_dead() || at.dentry.cant_mount() || !p.mnt.is_mounted() {
            return Err(KernelError::NotFound);
        }
        return Ok(LockedMp { ns, _dir: lock, at });
    }
}

/// MS_MOVE (Linux do_move_mount): `old` must be the root of a mount,
/// a directory goes only on a directory (EINVAL); then, in
/// Linux's order, `old` in the caller's namespace, attached, unlocked,
/// not under a shared mount, and the target in the namespace too
/// (EINVAL), holding no mount namespace file that could make a loop and
/// not into its own subtree (ELOOP); a mount namespace file does not
/// propagate (EINVAL)
pub fn do_move(old: &Path, mp: &Path) -> Result<(), KernelError> {
    if !DentryRef::ptr_eq(&old.dentry, &old.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    let is_dir = |d: &Dentry| d.get_inode().is_some_and(|i| i.mode().is_dir());
    if is_dir(&mp.dentry) != is_dir(&old.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    let mut l = lock_mount(mp)?;
    let (ns, mp): (&mut NsTree, _) = (&mut l.ns, &l.at);
    let shared = |m: &Mount| super::pnode::is_shared(ns, m);
    let parent = old.mnt.get_parent(&*ns);
    if !check_mnt(&old.mnt)
        || parent.is_none()
        || old.mnt.flags() & MNT_LOCKED != 0
        || parent.is_some_and(|p| shared(&p))
        || !check_mnt(&mp.mnt)
    {
        return Err(KernelError::InvalidArgument);
    }
    // An unbindable tree not under a shared mount
    if shared(&mp.mnt) && walk(&old.mnt, &*ns).any(|m| m.is_unbindable()) {
        return Err(KernelError::InvalidArgument);
    }
    // Nor a mount namespace file that could make a loop, nor into its
    // own subtree (ELOOP)
    if !check_for_nsfs_mounts(ns, &old.mnt) || is_path_reachable(mp, old) {
        return Err(KernelError::TooManySymlinks);
    }
    // What propagation refuses, and peer groups, before anything moves
    // (Linux attach_recursive_mnt's propagate_mnt and invent_group_ids
    // precede the detach), so the graft cannot fail
    if super::pnode::is_shared(ns, &mp.mnt) {
        may_propagate(ns, &old.mnt, mp)?;
        super::pnode::invent_group_ids(ns, &old.mnt, true)?;
    }
    // It has a parent (checked above): it moves with its tree reference
    let Some(t) = detach_mnt(ns, &old.mnt) else {
        unreachable!("mount: an attached mount off no parent");
    };
    graft(ns, t, mp)
}

/// Create a detached anonymous mount of `sb` for `fsmount(2)` (Linux
/// `vfs_create_mount` + anonymous mount namespace before `move_mount`).
pub fn create_detached_mount(
    sb: SbActive,
    mnt_flags: u32,
    devname: super::name::FileName,
) -> Result<MountRef, KernelError> {
    let root = sb.get_root().ok_or(KernelError::InvalidArgument)?;
    let mount = Mount::alloc(sb, root, mnt_flags, devname)?;
    mount.set_detached(true);
    Ok(mount)
}

/// Clone `src` (and its submounts if `recursive`) into a detached anonymous
/// mount tree for `open_tree(OPEN_TREE_CLONE)` (Linux `clone_private_mount` /
/// `do_open_tree`).
pub fn clone_detached_tree(src: &Path, recursive: bool) -> Result<MountRef, KernelError> {
    if mnt_ns_loop(&src.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    let mut ns = namespace_lock();
    if src.mnt.is_unbindable() || (!may_copy_tree(src) && !src.mnt.is_detached()) {
        return Err(KernelError::InvalidArgument);
    }
    if !recursive && has_locked_children(&ns, &src.mnt, &src.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    let plan = if recursive {
        let plan = copy_plan(&ns, &src.mnt, &src.dentry, true)?;
        if plan[1..].iter().any(|e| mnt_ns_loop(&e.src.root)) {
            return Err(KernelError::InvalidArgument);
        }
        plan
    } else {
        alloc::vec![CopyEnt {
            src: src.mnt.clone(),
            parent: 0,
            at: src.dentry.clone(),
        }]
    };
    let t = copy_tree(&mut ns, &plan, super::pnode::CL_PRIVATE);
    t.set_detached(true);
    Ok(t)
}

/// Lock the parent mountpoint directly beneath the topmost mount on `p` for
/// `move_mount(..., MOVE_MOUNT_BENEATH)` (Linux `do_lock_mount` with `beneath`).
/// Returns `(LockedMp, top_mnt)`.
fn lock_mount_beneath(p: &Path) -> Result<(LockedMp, MountRef), KernelError> {
    loop {
        let (top_mnt, parent, mp_dentry) = {
            // Keep `top` alive until `ml` (`MOUNT_LOCK`) is released so
            // dropping `MountRef`/`DentryRef` never triggers `put_slow` or
            // `dentry_kill` under `MOUNT_LOCK`.
            let top_out;
            let res = {
                let ml = MOUNT_LOCK.read_excl();
                let top = where_to_mount(p, &ml);
                let out = if !DentryRef::ptr_eq(&top.dentry, &top.mnt.root) {
                    Err(KernelError::InvalidArgument)
                } else if let Some(parent) = top.mnt.get_parent_locked(&ml)
                    && let Some(mp_dentry) = top.mnt.get_mountpoint(&*ml)
                {
                    Ok((top.mnt.clone(), parent, mp_dentry))
                } else {
                    Err(KernelError::InvalidArgument)
                };
                top_out = top;
                out
            };
            drop(top_out);
            res?
        };
        let dir = mp_dentry.get_inode().ok_or(KernelError::NotFound)?;
        let lock = dir.lock_arc();
        let ns = namespace_lock();
        let now = where_to_mount(p, &MOUNT_LOCK.read_excl());
        let same = MountRef::ptr_eq(&now.mnt, &top_mnt)
            && now
                .mnt
                .get_parent(&*ns)
                .is_some_and(|cur_p| MountRef::ptr_eq(&cur_p, &parent))
            && now
                .mnt
                .get_mountpoint(&*ns)
                .is_some_and(|cur_d| DentryRef::ptr_eq(&cur_d, &mp_dentry));
        if !same {
            drop(now);
            drop(ns);
            drop(lock);
            continue;
        }
        if top_mnt.flags() & MNT_LOCKED != 0 || !check_mnt(&parent) {
            return Err(KernelError::InvalidArgument);
        }
        if let Some(fs) = crate::task::percpu::current_fs()
            && MountRef::ptr_eq(&top_mnt, &fs.get_root().mnt)
        {
            return Err(KernelError::InvalidArgument);
        }
        if dir.is_dead() || mp_dentry.cant_mount() || !parent.is_mounted() {
            return Err(KernelError::NotFound);
        }
        return Ok((
            LockedMp {
                ns,
                _dir: lock,
                at: Path::new(parent, mp_dentry),
            },
            top_mnt,
        ));
    }
}

/// True if `p1` is an ancestor of (or equal to) `p2` in the mount tree (Linux `mount_is_ancestor`).
fn mount_is_ancestor(ns: &NsTree, p1: &MountRef, p2: &MountRef) -> bool {
    let mut cur = p2.clone();
    loop {
        if MountRef::ptr_eq(&cur, p1) {
            return true;
        }
        let Some(parent) = cur.get_parent(ns) else {
            return false;
        };
        cur = parent;
    }
}

/// Linux `can_move_mount_beneath`: validate that `from` may be tucked beneath
/// `top_mnt` (which is mounted on `mp = (parent, mp_dentry)`).
fn can_move_mount_beneath(
    ns: &NsTree,
    from: &MountRef,
    top_mnt: &MountRef,
    mp: &Path,
) -> Result<(), KernelError> {
    if mount_is_ancestor(ns, top_mnt, from) {
        return Err(KernelError::InvalidArgument);
    }
    if super::pnode::propagation_would_overmount(ns, &mp.mnt, top_mnt, &mp.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    if check_mnt(from) && super::pnode::propagation_would_overmount(ns, &mp.mnt, from, &mp.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Attach a detached mount or move an attached mount for `move_mount(2)`
/// (Linux `do_move_mount`), supporting `MOVE_MOUNT_BENEATH`.
pub fn do_move_mount_api(from: &Path, to: &Path, beneath: bool) -> Result<(), KernelError> {
    if !DentryRef::ptr_eq(&from.dentry, &from.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    let is_dir = |d: &Dentry| d.get_inode().is_some_and(|i| i.mode().is_dir());
    if is_dir(&to.dentry) != is_dir(&from.dentry) {
        return Err(KernelError::InvalidArgument);
    }

    let (mut l, top_mnt) = if beneath {
        let (locked, top) = lock_mount_beneath(to)?;
        (locked, Some(top))
    } else {
        (lock_mount(to)?, None)
    };
    let (ns, mp): (&mut NsTree, _) = (&mut l.ns, &l.at);
    if !check_mnt(&mp.mnt) {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(ref top) = top_mnt {
        can_move_mount_beneath(ns, &from.mnt, top, mp)?;
    }

    let shared = |m: &Mount| super::pnode::is_shared(ns, m);
    if from.mnt.is_detached() {
        if !check_for_nsfs_mounts(ns, &from.mnt) {
            return Err(KernelError::TooManySymlinks);
        }
        if shared(&mp.mnt) && walk(&from.mnt, &*ns).any(|m| m.is_unbindable()) {
            return Err(KernelError::InvalidArgument);
        }
        if shared(&mp.mnt) {
            may_propagate(ns, &from.mnt, mp)?;
            super::pnode::invent_group_ids(ns, &from.mnt, true)?;
        }
        from.mnt.set_detached(false);
        let res = graft(ns, from.mnt.clone(), mp);
        if res.is_err() {
            from.mnt.set_detached(true);
        }
        return res;
    }

    // Attached mount move (same rules as MS_MOVE, with optional beneath tucking).
    let parent = from.mnt.get_parent(&*ns);
    if !check_mnt(&from.mnt)
        || parent.is_none()
        || from.mnt.flags() & MNT_LOCKED != 0
        || parent.is_some_and(|p| shared(&p))
    {
        return Err(KernelError::InvalidArgument);
    }
    if shared(&mp.mnt) && walk(&from.mnt, &*ns).any(|m| m.is_unbindable()) {
        return Err(KernelError::InvalidArgument);
    }
    if !check_for_nsfs_mounts(ns, &from.mnt) || is_path_reachable(mp, from) {
        return Err(KernelError::TooManySymlinks);
    }
    if beneath && is_path_reachable(to, from) {
        return Err(KernelError::TooManySymlinks);
    }
    if shared(&mp.mnt) {
        may_propagate(ns, &from.mnt, mp)?;
        super::pnode::invent_group_ids(ns, &from.mnt, true)?;
    }
    let Some(t) = detach_mnt(ns, &from.mnt) else {
        unreachable!("move_mount: an attached mount off no parent");
    };
    graft(ns, t, mp)
}

/// `move_mount(..., MOVE_MOUNT_SET_GROUP)` (Linux `do_set_group`).
pub fn do_set_group(from: &Path, to: &Path) -> Result<(), KernelError> {
    let mut ns = namespace_lock();
    if !DentryRef::ptr_eq(&from.dentry, &from.mnt.root)
        || !DentryRef::ptr_eq(&to.dentry, &to.mnt.root)
    {
        return Err(KernelError::InvalidArgument);
    }
    if !check_mnt(&from.mnt) || (!check_mnt(&to.mnt) && !to.mnt.is_detached()) {
        return Err(KernelError::InvalidArgument);
    }
    if !Arc::ptr_eq(&from.mnt.sb, &to.mnt.sb) {
        return Err(KernelError::InvalidArgument);
    }
    if !super::is_subdir(&to.mnt.root, &from.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    if has_locked_children(&ns, &from.mnt, &to.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    super::pnode::set_group(&mut ns, &from.mnt, &to.mnt)?;
    let id = to.mnt.ns();
    if id != 0 && id != MNT_NS_INTERNAL {
        ns.touch(&mut MOUNT_LOCK.write(), id);
    }
    Ok(())
}

/// Apply `mount_setattr(2)` attribute and/or propagation changes to `path.mnt`
/// (and its submounts if `recursive`). Works on both attached mounts in the
/// caller's namespace and detached mounts from `fsmount`/`open_tree`.
pub fn do_mount_setattr(
    path: &Path,
    set_bits: u32,
    clr_bits: u32,
    prop: Option<super::pnode::Prop>,
    recursive: bool,
) -> Result<(), KernelError> {
    if !DentryRef::ptr_eq(&path.dentry, &path.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    let mut ns = namespace_lock();
    let attached = check_mnt(&path.mnt);
    if !attached && !path.mnt.is_detached() {
        return Err(KernelError::InvalidArgument);
    }
    // Allocate peer group IDs before mutating any flags or propagation (Linux
    // mount_setattr_prepare / change_type) so MS_SHARED actually creates a group.
    if prop == Some(super::pnode::Prop::Shared) {
        super::pnode::invent_group_ids(&mut ns, &path.mnt, recursive)?;
    }
    let targets: Vec<MountRef> = if recursive {
        walk(&path.mnt, &*ns).collect()
    } else {
        alloc::vec![path.mnt.clone()]
    };

    // Validate locked flags across all target mounts before mutating any mount.
    let mut new_flags: Vec<(u32, u32)> = Vec::new();
    new_flags
        .try_reserve(targets.len())
        .map_err(|_| KernelError::OutOfMemory)?;
    for m in &targets {
        let old = m.flags();
        let next = (old & !clr_bits) | set_bits;
        if !m.can_change_locked_flags(next) {
            return Err(KernelError::NotPermitted);
        }
        new_flags.push((old, next));
    }

    // Apply flag changes; roll back on EBUSY (active writers on ro transition).
    if set_bits != 0 || clr_bits != 0 {
        for (idx, (m, &(_old, next))) in targets.iter().zip(new_flags.iter()).enumerate() {
            if let Err(e) = m.set_flags(next) {
                for j in 0..idx {
                    let _ = targets[j].set_flags(new_flags[j].0);
                }
                return Err(e);
            }
        }
    }

    if let Some(p) = prop {
        for m in &targets {
            super::pnode::change_mnt_propagation(&mut ns, m, p);
        }
    }

    if attached {
        let id = path.mnt.ns();
        ns.touch(&mut MOUNT_LOCK.write(), id);
    }
    Ok(())
}

/// Snapshot of mount metadata gathered under `NAMESPACE_SEM` read for `statmount(2)`.
pub struct StatMountData {
    pub sb: SbActive,
    pub sb_dev_major: u32,
    pub sb_dev_minor: u32,
    pub sb_flags: u32,
    pub mnt_id: u64,
    pub mnt_parent_id: u64,
    pub mnt_id_old: u32,
    pub mnt_parent_id_old: u32,
    pub mnt_flags: u32,
    pub mnt_propagation: u64,
    pub mnt_peer_group: u64,
    pub mnt_master: u64,
    pub propagate_from: u64,
    pub fs_type: &'static str,
    pub mnt_root: Vec<u8>,
    pub mnt_point: Vec<u8>,
}

/// Look up a visible mount by its unique 64-bit `mnt_id_unique` for `statmount(2)`.
pub fn statmount_lookup(mnt_id_unique: u64) -> Result<StatMountData, KernelError> {
    let fs = crate::task::percpu::current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let ns_obj = crate::ns::current_mnt_ns();
    let g = namespace_read();
    let top = ns_obj.get_root().ok_or(KernelError::NotFound)?;

    let found = walk(&top, &*g).find(|m| m.mnt_id_unique == mnt_id_unique);
    let Some(m) = found else {
        return Err(KernelError::NotFound);
    };
    let (mnt_point, reached) = super::dentry::d_path(&Path::new(m.clone(), m.root.clone()), &root);
    if !reached {
        return Err(KernelError::NotFound);
    }

    let (sb_dev_major, sb_dev_minor) = m.sb.dev_major_minor();
    let (mnt_parent_id, mnt_parent_id_old) = m
        .parent_in(&*g)
        .map_or((m.mnt_id_unique, m.mnt_id), |p| (p.mnt_id_unique, p.mnt_id));
    let (mnt_propagation, mnt_peer_group, mnt_master, propagate_from) =
        super::pnode::propagation_info(&g, &m, &root);
    let mnt_root =
        m.sb.s_op
            .show_path(&m.root)
            .unwrap_or_else(|| super::dentry::dentry_path(&m.root).unwrap_or_default());

    Ok(StatMountData {
        sb: m.sb.clone(),
        sb_dev_major,
        sb_dev_minor,
        sb_flags: m.sb.flags(),
        mnt_id: m.mnt_id_unique,
        mnt_parent_id,
        mnt_id_old: m.mnt_id,
        mnt_parent_id_old,
        mnt_flags: m.flags(),
        mnt_propagation,
        mnt_peer_group,
        mnt_master,
        propagate_from,
        fs_type: m.sb.fs_type.name,
        mnt_root,
        mnt_point,
    })
}

/// List all visible mounts reachable under `parent_unique` (excluding
/// `parent_unique` itself; when `parent_unique == u64::MAX`, `LSMT_ROOT`,
/// includes the caller's root mount and all reachable descendants), matching
/// Linux `do_listmount`.
pub fn listmount_lookup(
    parent_unique: u64,
    last_unique: u64,
    reverse: bool,
    max: usize,
) -> Result<Vec<u64>, KernelError> {
    let fs = crate::task::percpu::current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let ns_obj = crate::ns::current_mnt_ns();
    let g = namespace_read();
    let top = ns_obj.get_root().ok_or(KernelError::NotFound)?;

    let (parent, orig) = if parent_unique == u64::MAX {
        (root.mnt.clone(), root.clone())
    } else {
        let Some(m) = walk(&top, &*g).find(|m| m.mnt_id_unique == parent_unique) else {
            return Err(KernelError::NotFound);
        };
        let orig = Path::new(m.clone(), m.root.clone());
        let (_, reached) = super::dentry::d_path(&orig, &root);
        if !reached {
            return Err(KernelError::NotFound);
        }
        (m, orig)
    };

    let mut ids: Vec<u64> = walk(&parent, &*g)
        .filter(|c| {
            if c.mnt_id_unique == parent_unique {
                return false;
            }
            let (_, reached) = super::dentry::d_path(&Path::new(c.clone(), c.root.clone()), &orig);
            reached
        })
        .map(|c| c.mnt_id_unique)
        .collect();

    if reverse {
        ids.sort_unstable_by(|a, b| b.cmp(a));
        if last_unique != 0 {
            ids.retain(|&id| id < last_unique);
        }
    } else {
        ids.sort_unstable();
        if last_unique != 0 {
            ids.retain(|&id| id > last_unique);
        }
    }
    if ids.len() > max {
        ids.truncate(max);
    }
    Ok(ids)
}

/// Locate an `autofs` mount in the caller's mount namespace for
/// `AUTOFS_DEV_IOCTL_OPENMOUNT` (Linux `find_autofs_mount`), even if a backing
/// filesystem is currently mounted on top of it. Matches by `devid`
/// (`new_encode_dev(major, minor)`) and/or mountpoint path.
pub fn open_autofs_mount(devid: u32, path_hint: &[u8]) -> Result<Path, KernelError> {
    let fs = crate::task::percpu::current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let ns_obj = crate::ns::current_mnt_ns();
    let g = namespace_read();
    let top = ns_obj.get_root().ok_or(KernelError::NotFound)?;

    let mut fallback: Option<MountRef> = None;
    for m in walk(&top, &*g) {
        if m.sb.fs_type.name != "autofs" {
            continue;
        }
        let (mp, reached) = super::dentry::d_path(&Path::new(m.clone(), m.root.clone()), &root);
        if !reached {
            continue;
        }
        let (maj, min) = m.sb.dev_major_minor();
        let m_dev = super::chardev::DevId::new(maj as u16, min as u16).to_user() as u32;
        if devid != 0 && m_dev == devid {
            if path_hint.is_empty() || mp.as_slice() == path_hint {
                return Ok(Path::new(m.clone(), m.root.clone()));
            }
            fallback = Some(m);
        } else if devid == 0 && !path_hint.is_empty() && mp.as_slice() == path_hint {
            return Ok(Path::new(m.clone(), m.root.clone()));
        }
    }
    if let Some(m) = fallback {
        return Ok(Path::new(m.clone(), m.root.clone()));
    }
    Err(KernelError::NotFound)
}

/// Check if `path_bytes` is a mountpoint in the caller's mount namespace for
/// `AUTOFS_DEV_IOCTL_ISMOUNTPOINT`. Returns `Ok(Some((devid, magic)))` if
/// matched (honoring `req_type` when non-zero), or `Ok(None)` if not a
/// mountpoint.
pub fn is_mountpoint_at(
    path_bytes: &[u8],
    req_type: u32,
) -> Result<Option<(u32, u32)>, KernelError> {
    if path_bytes.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let fs = crate::task::percpu::current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let ns_obj = crate::ns::current_mnt_ns();
    let found_sb: Option<(u32, SbActive)> = {
        let g = namespace_read();
        let top = ns_obj.get_root().ok_or(KernelError::NotFound)?;
        let mut matched: Option<(u32, SbActive)> = None;
        for m in walk(&top, &*g) {
            let (mp, reached) = super::dentry::d_path(&Path::new(m.clone(), m.root.clone()), &root);
            if !reached || mp.as_slice() != path_bytes {
                continue;
            }
            if req_type != 0 {
                let Some(t) = super::autofs::sb_autofs_type(&m.sb) else {
                    continue;
                };
                if t & req_type == 0 {
                    continue;
                }
            }
            let (maj, min) = m.sb.dev_major_minor();
            let dev = super::chardev::DevId::new(maj as u16, min as u16).to_user() as u32;
            matched = Some((dev, m.sb.clone()));
            // Keep scanning so the topmost matching mount at `path_bytes` wins.
        }
        matched
    };
    if let Some((dev, sb)) = found_sb {
        let magic = sb.s_op.statfs(&sb).map_or(0, |st| st.f_type as u32);
        return Ok(Some((dev, magic)));
    }
    Ok(None)
}

/// pivot_root (Linux 6.8 SYSCALL pivot_root): `new` becomes the root of
/// the caller's namespace view and the old root (the caller's root,
/// which must be a mount root on a parent, like `new`) moves to
/// `put_old`, reachable from `new`. Every task rooted or standing at
/// the old root follows (chroot_fs_refs).
pub fn do_pivot_root(new: &Path, put_old: &Path) -> Result<(), KernelError> {
    let root = crate::task::percpu::current_fs()
        .ok_or(KernelError::InvalidArgument)?
        .get_root();
    let mut l = lock_mount(put_old)?;
    let (ns, put_old): (&mut NsTree, _) = (&mut l.ns, &l.at);
    // Only a mount in the namespace has a parent NAMESPACE_SEM pins
    // (Linux check_mnt before reading them)
    if !check_mnt(&root.mnt) || !check_mnt(&new.mnt) {
        return Err(KernelError::InvalidArgument);
    }
    // Nothing moves under a shared mount here without propagating
    // (Linux: put_old's mount, new's parent, root's parent not shared)
    let shared = |m: Option<MountRef>| m.is_some_and(|m| super::pnode::is_shared(ns, &m));
    if shared(Some(put_old.mnt.clone()))
        || shared(new.mnt.get_parent(&*ns))
        || shared(root.mnt.get_parent(&*ns))
    {
        return Err(KernelError::InvalidArgument);
    }
    if new.mnt.flags() & MNT_LOCKED != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if new.dentry.d_unlinked() {
        return Err(KernelError::NotFound);
    }
    if MountRef::ptr_eq(&new.mnt, &root.mnt) || MountRef::ptr_eq(&put_old.mnt, &root.mnt) {
        return Err(KernelError::Busy);
    }
    let mounted = |p: &Path| DentryRef::ptr_eq(&p.dentry, &p.mnt.root) && p.mnt.has_parent(&*ns);
    if !mounted(&root) || !mounted(new) {
        return Err(KernelError::InvalidArgument);
    }
    if !is_path_reachable(put_old, new) || !is_path_reachable(new, &root) {
        return Err(KernelError::InvalidArgument);
    }
    let (Some(root_parent), Some(root_mp)) = (root.mnt.get_parent(&*ns), root.mnt.mp_in(&*ns))
    else {
        return Err(KernelError::InvalidArgument);
    };
    // Kept while the old root comes off it (Linux pivot_root's old_mp)
    let root_mp = pin_mp(&mut MOUNT_LOCK.read_excl(), root_mp);
    // Both are mounted (checked above): each comes off its parent with
    // the tree reference it moves with
    let (Some(tn), Some(tr)) = (detach_mnt(ns, &new.mnt), detach_mnt(ns, &root.mnt)) else {
        unreachable!("pivot_root: a mounted mount off no parent");
    };
    if root.mnt.flags() & MNT_LOCKED != 0 {
        new.mnt.mark(MNT_LOCKED, true);
        root.mnt.mark(MNT_LOCKED, false);
    }
    attach_at(ns, tr, put_old);
    attach_mnt(ns, tn, &root_parent, root_mp.mp());
    // Linux path_pivot_root: touch_mnt_namespace
    ns.touch(&mut MOUNT_LOCK.write(), new.mnt.ns());
    let gone = unpin_mountpoint(&mut MOUNT_LOCK.read_excl(), root_mp);
    drop(l);
    drop(gone);
    chroot_fs_refs(&root, &Path::new(new.mnt.clone(), new.mnt.root.clone()));
    Ok(())
}

/// Every task whose root or cwd is `old` moves to `new` (Linux
/// chroot_fs_refs)
fn chroot_fs_refs(old: &Path, new: &Path) {
    use crate::task::tasklist::{GlobalTaskTable, task_ref};
    // Gathered with no allocation under TASKLIST
    let tasks = GlobalTaskTable::collect_tasks(|_, t| Some(task_ref(t.task)));
    for t in tasks {
        let Some(fs) = super::get_task_fs(&t) else {
            continue;
        };
        fs.replace_refs(old, new);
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
        // Off s_mounts first, so no walk of it borrows the mount after
        // this (the list's contract, `WeakList`)
        let weak = {
            let mut l = self.sb.s_mounts.lock();
            // SAFETY: a linked mnt_instance is on its superblock's list
            self.mnt_instance
                .is_linked()
                .then(|| unsafe { l.remove(self) })
        };
        drop(weak);
        // A tree torn down whole (a namespace's last reference) still
        // has its submounts hung on it: each loses its parent and
        // mountpoint, and the reference this one held
        // (Linux mntput_no_expire's stuck children: out of any namespace,
        // as their doomed parent is, so put by the exact path)
        put_unhung(self.unhang_children());
        self.drop_covers();
        super::pnode::teardown_prop(self);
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

/// Unmount everything mounted on `d`, in every namespace (Linux
/// detach_mounts / __detach_mounts: a name removed, an invalidated
/// dentry's subtree): under NAMESPACE_SEM write and MOUNT_LOCK write,
/// the mountpoint pinned meanwhile, `d` leaves the dcache first (no
/// lookup finds what the mounts covered), then each mount on it goes
/// with its tree, every submount leaving a cover at its unmounted
/// parent (umount_tree with UMOUNT_COVER: what it hid stays hidden from
/// whoever still holds a place in the tree; the unmounted ones'
/// references are put by [`namespace_unlock`]), then the covers left on
/// `d` itself go, as the dentry does.
///
/// Whether anything was detached or dropped (false: nothing mounted).
pub fn detach_mounts(d: &DentryRef) -> bool {
    if !d.is_mountpoint() {
        return false;
    }
    let mut ns = namespace_lock();
    let mut freed = BoxList::<MpHashA>::new();
    let gone = {
        let mut ml = MOUNT_LOCK.write();
        let Some(mp) = lookup_mountpoint(&ml, d) else {
            return false;
        };
        let pin = pin_mp(&mut ml, mp);
        // The name goes first, what covered it second (Linux, in the
        // same mount_lock section); d_drop takes and puts no last
        // reference (the caller's and the mountpoint's outlive it)
        let _ = super::dentry::d_drop(d);
        ml.event += 1;
        let mut any = false;
        // Each pass takes the list's head off it (Linux: while
        // (mp.node.next)), so the loop ends
        // SAFETY: pinned, under MOUNT_LOCK
        while let Some(m) = unsafe { mp.get() }.m_list.access(&ml).front() {
            // SAFETY: a mount on the list hangs on its parent (both
            // links set and cleared together under MOUNT_LOCK write),
            // whose mnt_mounts holds a reference to it
            let m = unsafe { &*m };
            if m.flags() & MNT_UMOUNT != 0 {
                // Linux: an unmounted mount left connected comes off
                // (umount_mnt); here none is left so (covers stand in
                // for them), and its umount's list holds its reference
                umount_mnt(&mut ns, &mut ml, m);
            } else {
                // Hung and mounted: its tree's umount takes it off
                umount_tree(&mut ns, &mut ml, m, UMOUNT_COVER);
            }
            any = true;
        }
        // The covers left on it go with the dentry
        // SAFETY: pinned, under MOUNT_LOCK
        while let Some(c) = unsafe { mp.get() }.m_covers.access(&ml).front() {
            // SAFETY: a cover on the list is linked at its parent, which
            // holds it (`leave_cover`), under MOUNT_LOCK
            if let Some(b) = drop_cover(&mut ml, unsafe { &*c }) {
                freed.push_back(b);
            }
            any = true;
        }
        (unpin_mountpoint(&mut ml, pin), any)
    };
    // The mountpoint (its dentry reference) after the semaphore, as
    // namespace_unlock frees ex_mountpoints
    drop(ns);
    drop(gone.0);
    drop(freed);
    gone.1
}

/// Something is mounted on `d` in the caller's mount namespace (Linux
/// is_local_mountpoint, __is_local_mountpoint under namespace_sem
/// read): a walk of the namespace's mounts for one whose mountpoint is
/// the dentry `d`
pub fn is_local_mountpoint(d: &DentryRef) -> bool {
    // Nothing is mounted on this dentry anywhere: no walk (Linux
    // d_mountpoint)
    if !d.is_mountpoint() {
        return false;
    }
    let ns = namespace_read();
    let Some(root) = crate::ns::current_mnt_ns().get_root() else {
        return false;
    };
    walk(&root, &*ns).any(|m| {
        m.get_mountpoint(&*ns)
            .is_some_and(|mp| DentryRef::ptr_eq(&mp, d))
    })
}

/// Where a walk lands on `p` (Linux traverse_mounts): the root of the
/// topmost mount stacked on it, else `p` itself
/// Step across one mount stacked on `p` (Linux `lookup_mnt` /
/// `follow_down_one`), returning `None` if nothing is mounted on `p`.
pub fn follow_mount_one(p: &Path) -> Option<Path> {
    if !p.dentry.is_mountpoint() {
        return None;
    }
    lookup_mnt(p).map(|m| Path::new(m.clone(), m.root.clone()))
}

pub fn follow_mount(p: Path) -> Path {
    let mut p = p;
    while p.dentry.is_mountpoint() {
        match lookup_mnt(&p) {
            Some(m) => p = Path::new(m.clone(), m.root.clone()),
            None => break,
        }
    }
    p
}

/// The mount on `p` (Linux lookup_mnt): a child of `p.mnt` on
/// `p.dentry`, found in the mount hash under an RCU read guard with
/// MOUNT_LOCK's sequence sampled, and a reference taken to it
/// (legitimize_mnt); repeated if a mount change raced
fn lookup_mnt(p: &Path) -> Option<MountRef> {
    loop {
        let g = crate::sync::rcu::read_lock();
        let seq = MOUNT_LOCK.read_begin();
        let put = match __lookup_mnt(&p.mnt, &p.dentry, &g) {
            None if !MOUNT_LOCK.read_retry(seq) => return None,
            None => None,
            Some(c) => match MountRef::legitimize(c, seq) {
                Ok(m) => return Some(m),
                Err(put) => put,
            },
        };
        // A put after the guard (Linux legitimize_mnt's mntput)
        drop(g);
        drop(put);
    }
}

/// An unattached nullfs mount, for unit tests
#[cfg(test)]
pub(super) fn test_mnt() -> MountRef {
    let t = &super::nullfs::NULLFS_TYPE;
    let sb = vfs_get_tree(&FsContext::new(t, b"")).unwrap().unlock();
    let root = sb.get_root().unwrap();
    Mount::alloc(sb, root, 0, b"t".as_slice().into()).unwrap()
}

/// An unattached mount whose root is `root`, for unit tests
#[cfg(test)]
pub(super) fn test_mnt_root(root: DentryRef) -> MountRef {
    let t = &super::nullfs::NULLFS_TYPE;
    let sb = vfs_get_tree(&FsContext::new(t, b"")).unwrap().unlock();
    Mount::alloc(sb, root, 0, b"t".as_slice().into()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mnt() -> MountRef {
        test_mnt()
    }

    /// A new mount on `parent`'s root
    fn hang(ns: &mut NsTree, parent: &MountRef) -> MountRef {
        let c = mnt();
        attach_at(
            ns,
            c.clone(),
            &Path::new(parent.clone(), parent.root.clone()),
        );
        c
    }

    fn locked(m: &Mount) -> bool {
        m.flags() & MNT_LOCKED != 0
    }

    #[test]
    fn copy_tree_locks_submounts_not_top() {
        let mut ns = namespace_lock();
        let top = mnt();
        top.mark(MNT_LOCKED, true);
        let c = hang(&mut ns, &top);
        c.mark(MNT_LOCKED, true);
        let g = hang(&mut ns, &c);
        let plan = copy_plan(&ns, &top, &top.root, true).unwrap();
        let t = copy_tree(&mut ns, &plan, 0);
        assert!(!locked(&t));
        let kids: Vec<_> = t.kids(&*ns).collect();
        assert_eq!(kids.len(), 1);
        assert!(locked(&kids[0]));
        let grand: Vec<_> = kids[0].kids(&*ns).collect();
        assert_eq!(grand.len(), 1);
        assert!(!locked(&grand[0]));
        assert_eq!(walk(&t, &*ns).count(), 3);
        drop(g);
    }

    #[test]
    fn copy_plan_locked_unbindable_is_eperm() {
        let mut ns = namespace_lock();
        let top = mnt();
        let c = hang(&mut ns, &top);
        c.set_unbindable(true);
        let plan = copy_plan(&ns, &top, &top.root, true).unwrap();
        assert_eq!(plan.len(), 1);
        c.mark(MNT_LOCKED, true);
        let r = copy_plan(&ns, &top, &top.root, true);
        assert!(matches!(r, Err(KernelError::NotPermitted)));
    }

    /// The mount hash finds a child by (parent, mountpoint), the latest
    /// stacked one first; the mountpoint stays, the dentry marked,
    /// while any mount sits on it (Linux m_count)
    #[test]
    fn mount_hash_and_mountpoint() {
        let mut ns = namespace_lock();
        let top = mnt();
        let at = Path::new(top.clone(), top.root.clone());
        let a = hang(&mut ns, &top);
        let b = hang(&mut ns, &top);
        assert!(top.root.is_mountpoint());
        // Both point at the dentry's one mountpoint (Linux mnt_mp),
        // which counts them
        let (ma, mb) = (a.mp_in(&*ns).unwrap(), b.mp_in(&*ns).unwrap());
        assert_eq!(ma.0, mb.0);
        // SAFETY: counted by `a` and `b`, under NAMESPACE_SEM
        let m = unsafe { ma.get() };
        assert!(DentryRef::ptr_eq(&m.m_dentry, &top.root));
        assert_eq!(*m.m_count.access(&MOUNT_LOCK.read_excl()), 2);
        let found = lookup_mnt(&at).unwrap();
        assert!(MountRef::ptr_eq(&found, &b));
        drop(found);
        assert!(detach_mnt(&mut ns, &b).is_some());
        assert!(lookup_mnt(&at).is_some_and(|m| MountRef::ptr_eq(&m, &a)));
        assert!(top.root.is_mountpoint());
        // The links name the parent and the dentry its mountpoint pins
        let mp = a.get_mountpoint(&*ns).unwrap();
        assert!(DentryRef::ptr_eq(&mp, &top.root));
        assert!(
            a.get_parent(&*ns)
                .is_some_and(|p| MountRef::ptr_eq(&p, &top))
        );
        drop(mp);
        assert!(detach_mnt(&mut ns, &a).is_some());
        assert!(lookup_mnt(&at).is_none() && !top.root.is_mountpoint());
        assert!(a.get_mountpoint(&*ns).is_none() && !a.has_parent(&*ns));
        assert!(a.mnt_mp.load(Ordering::Relaxed).is_null());
    }

    /// A held write access makes a read-only flip EBUSY (Linux
    /// mnt_make_readonly over mnt_get_writers' per-CPU sum); once it
    /// goes the flip succeeds, the hold never shows in the flags, and
    /// new writers get EROFS
    #[test]
    fn writers_block_readonly() {
        let m = mnt();
        let w = m.want_write().unwrap();
        assert!(matches!(m.set_flags(MNT_READONLY), Err(KernelError::Busy)));
        assert_eq!(m.flags() & (MNT_READONLY | MNT_WRITE_HOLD), 0);
        drop(w);
        assert!(m.set_flags(MNT_READONLY).is_ok());
        assert_eq!(m.flags(), MNT_READONLY);
        assert!(matches!(m.want_write(), Err(KernelError::ReadOnlyFs)));
    }

    /// umount_tree runs whole in its caller's MOUNT_LOCK write section
    /// (Linux umount_tree under lock_mount_hash), propagation included:
    /// a peer's copy at the same place goes along, a mount over that
    /// copy slides down to its place (reparent), and both unmounted
    /// mounts wait on the unmounted list for namespace_unlock
    #[test]
    fn umount_tree_propagates_under_mount_lock() {
        use super::super::pnode::{
            Prop, change_mnt_propagation, clone_links, invent_group_ids, is_shared,
        };
        let mut ns = namespace_lock();
        let a = mnt();
        let b = Mount::alloc(a.sb.clone(), a.root.clone(), 0, b"b".as_slice().into()).unwrap();
        invent_group_ids(&mut ns, &a, false).unwrap();
        clone_links(&mut ns, &a, &b, 0);
        assert!(is_shared(&ns, &b));
        let c = hang(&mut ns, &a);
        let d = hang(&mut ns, &b);
        let e = hang(&mut ns, &d);
        umount_tree(&mut ns, &mut MOUNT_LOCK.write(), &c, UMOUNT_PROPAGATE);
        for m in [&c, &d] {
            assert_ne!(m.flags() & MNT_UMOUNT, 0);
            assert!(!m.has_parent(&*ns));
        }
        assert_eq!(e.flags() & MNT_UMOUNT, 0);
        assert!(e.get_parent(&*ns).is_some_and(|p| MountRef::ptr_eq(&p, &b)));
        assert!(DentryRef::ptr_eq(&e.get_mountpoint(&*ns).unwrap(), &a.root));
        assert_eq!(ns.unmounted.as_ref().map_or(0, |l| l.len()), 2);
        drop(ns);
        let mut ns = namespace_lock();
        assert!(ns.unmounted.as_ref().is_none_or(|l| l.is_empty()));
        assert!(detach_mnt(&mut ns, &e).is_some());
        change_mnt_propagation(&mut ns, &a, Prop::Private);
        change_mnt_propagation(&mut ns, &b, Prop::Private);
    }

    /// The mounts on a mountpoint's `m_list`
    fn on_mp(d: &Dentry) -> usize {
        let ml = MOUNT_LOCK.read_excl();
        // SAFETY: found under MOUNT_LOCK, which is held for the read
        lookup_mountpoint(&ml, d).map_or(0, |mp| unsafe { mp.get() }.m_list.access(&ml).len())
    }

    /// detach_mounts takes every mount off the dentry, each pass the
    /// list's head (it ends); a second call finds nothing. An unhung
    /// submount (a teardown's unhang_children) leaves its mountpoint's
    /// list with its parent link, so detach_mounts never meets a
    /// parentless mount there.
    #[test]
    fn detach_mounts_empties_mountpoint() {
        let a = mnt();
        let mut ns = namespace_lock();
        let c1 = hang(&mut ns, &a);
        let c2 = hang(&mut ns, &a);
        drop(ns);
        assert_eq!(on_mp(&a.root), 2);
        assert!(detach_mounts(&a.root));
        assert_eq!(on_mp(&a.root), 0);
        for c in [&c1, &c2] {
            assert_ne!(c.flags() & MNT_UMOUNT, 0);
            assert!(!c.has_parent(&*MOUNT_LOCK.read_excl()));
        }
        assert!(!detach_mounts(&a.root));
        let p = mnt();
        let mut ns = namespace_lock();
        let q = hang(&mut ns, &p);
        drop(ns);
        assert_eq!(on_mp(&p.root), 1);
        let l = p.unhang_children();
        assert_eq!(on_mp(&p.root), 0);
        put_unhung(l);
        assert!(!q.has_parent(&*MOUNT_LOCK.read_excl()));
        assert!(!detach_mounts(&p.root));
    }

    /// detach_mounts drops a hashed mountpoint from the dcache in its
    /// MOUNT_LOCK section, putting the tree's references, none the
    /// last: the caller's is all that is left once the mountpoint goes
    #[test]
    fn detach_mounts_drops_dentry() {
        let a = mnt();
        let d = Dentry::alloc(&a.root, b"mp", Some(a.root.get_inode().unwrap())).unwrap();
        let c = mnt();
        let mut ns = namespace_lock();
        attach_at(&mut ns, c.clone(), &Path::new(a.clone(), d.clone()));
        drop(ns);
        assert!(!d.d_unhashed() && d.is_mountpoint());
        assert!(detach_mounts(&d));
        assert!(d.d_unhashed() && a.root.lookup_child(b"mp").is_none());
        assert_eq!(DentryRef::count(&d), 1);
        assert!(!detach_mounts(&d));
    }

    #[test]
    fn locked_child_blocks_lone_bind() {
        let mut ns = namespace_lock();
        let top = mnt();
        let c = hang(&mut ns, &top);
        assert!(!has_locked_children(&ns, &top, &top.root));
        c.mark(MNT_LOCKED, true);
        assert!(has_locked_children(&ns, &top, &top.root));
    }
}
