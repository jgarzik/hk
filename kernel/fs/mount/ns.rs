//! Mount namespace implementation (Linux `fs/namespace.c` mount namespace part)
//!
//! Each mount namespace has its own view of the filesystem hierarchy.
//! When `CLONE_NEWNS` is used, the entire mount tree is cloned.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use super::{Mount, MountRef};
use crate::ns::{CLONE_NEWNS, Namespace, NsCommon, NsRef, UserNamespace, init_user_ns, inum, tree};
use crate::sync::SpinRwLock;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::{arc_nofail, try_arc};

/// The mount namespaces' tree (Linux `mnt_ns_tree`).
const MNT_TREE: tree::Tree = tree::Tree::Type(CLONE_NEWNS);

/// A mount namespace's change number and the pollers of its mount lists
/// (Linux `mnt_namespace.event`, `.poll`).
pub struct MntEvents {
    /// Written under `MOUNT_LOCK` write (`fs::mount`), read lock-free by
    /// pollers (Linux `READ_ONCE(ns->event)`).
    event: AtomicU64,
    pub poll: crate::sync::waitqueue::WaitQueue,
}

impl MntEvents {
    const fn new() -> Self {
        Self {
            event: AtomicU64::new(0),
            poll: crate::sync::waitqueue::WaitQueue::new(),
        }
    }

    /// Its number is now `e` (Linux `touch_mnt_namespace`'s `ns->event =
    /// ++event`), under `MOUNT_LOCK` write; pollers are woken by the caller.
    pub fn set(&self, e: u64) {
        self.event.store(e, Ordering::Relaxed);
    }

    /// The number of its last change (Linux `READ_ONCE(ns->event)`).
    pub fn event(&self) -> u64 {
        self.event.load(Ordering::Relaxed)
    }
}

/// Mount namespace — per-namespace mount tree.
///
/// Each mount namespace has its own view of the filesystem hierarchy.
/// When `CLONE_NEWNS` is used, the entire mount tree is cloned.
pub struct MntNamespace {
    /// Root mount of this namespace.
    pub root: SpinRwLock<Option<MountRef>>,
    /// Its inode number and nsfs dentry (Linux `ns`).
    pub ns: NsCommon,
    /// The user namespace that owns it (Linux `mnt_namespace.user_ns`),
    /// set at creation.
    pub user_ns: Arc<UserNamespace>,
    /// Its change number and pollers, also listed with it in the
    /// namespace tree so a change reaches them by id with no reference
    /// to the namespace.
    pub events: Arc<MntEvents>,
}

impl Namespace for MntNamespace {
    fn ns_common(&self) -> &NsCommon {
        &self.ns
    }

    fn ns_owner(&self) -> Option<&UserNamespace> {
        Some(&self.user_ns)
    }
}

impl Drop for MntNamespace {
    /// Linux `put_mnt_ns`: the tree is unmounted whole (sleeps: the last
    /// reference goes in thread context with nothing held, an exit or
    /// unshare/setns, or a namespace file's deferred release); first
    /// it leaves the namespace tree (Linux `mnt_ns_tree_remove`).
    fn drop(&mut self) {
        tree::remove(&self.ns);
        if let Some(root) = self.root.get_mut().take() {
            super::put_mnt_ns(root);
        }
    }
}

impl MntNamespace {
    /// A new empty mount namespace owned by `user_ns`, not yet in the
    /// namespace tree, or `ENOMEM` (Linux `alloc_mnt_ns`).
    fn alloc(user_ns: Arc<UserNamespace>) -> Result<Arc<Self>, KernelError> {
        let events = try_arc(MntEvents::new())?;
        try_arc(Self::with(
            NsCommon::new(inum::Inum::alloc()?),
            user_ns,
            events,
        ))
    }

    /// Create initial mount namespace (boot: failure cannot be reported).
    fn new_init() -> Arc<Self> {
        let ns = arc_nofail(Self::with(
            NsCommon::init(inum::Inum::fixed(inum::MNT_INIT)),
            init_user_ns().clone(),
            arc_nofail(MntEvents::new()),
        ));
        // Linux mnt_init -> init_mount_tree: ns_tree_add(&init_mnt_ns)
        tree::add(&NsRef::Mnt(ns.clone()), tree::Nodes::nofail());
        ns
    }

    /// Its id, never reused, what `Mount::mnt_ns` names (Linux
    /// `mnt_ns->ns.ns_id`).
    pub fn id(&self) -> u64 {
        self.ns.ns_id
    }

    /// The mounts in it (Linux `mnt_ns->nr_mounts`), by a walk of its
    /// tree under `NAMESPACE_SEM` read.
    pub fn nr_mounts(&self) -> usize {
        let Some(root) = self.get_root() else {
            return 0;
        };
        let g = super::namespace_read();
        super::walk(&root, &*g).count()
    }

    /// An empty namespace with common part `ns`, owned by `user_ns`.
    fn with(ns: NsCommon, user_ns: Arc<UserNamespace>, events: Arc<MntEvents>) -> Self {
        Self {
            root: SpinRwLock::new(None),
            ns,
            user_ns,
            events,
        }
    }

    /// Clone this namespace for `CLONE_NEWNS`, owned by `user_ns` (Linux
    /// `copy_mnt_ns`).
    ///
    /// Deep-copies the entire mount tree so the new namespace has
    /// an independent view of the filesystem hierarchy: peers of the
    /// originals, or their slaves for another user namespace (`CL_SLAVE`).
    /// `fs` (the new task's, or the unsharer's own) moves its root and
    /// pwd to the copies of their mounts.
    pub fn clone_ns(
        &self,
        fs: Option<&crate::fs::FsStruct>,
        user_ns: &Arc<UserNamespace>,
    ) -> KernelResult<Arc<Self>> {
        // Its tree node first: once the copy is built, listing it
        // cannot fail.
        let nodes = tree::Nodes::new()?;
        let new_ns = Self::alloc(user_ns.clone())?;
        let slave = !Arc::ptr_eq(user_ns, &self.user_ns);
        let old_root = self.get_root();
        if let Some(old_root) = old_root {
            let (new_root, map) = Mount::clone_tree(&old_root, new_ns.id(), slave)?;
            *new_ns.root.write() = Some(new_root);
            if let Some(fs) = fs {
                fs.repoint(&map);
            }
        }
        // Listed only now, whole (Linux copy_mnt_ns: ns_tree_add_raw at
        // the end), so NS_MNT_GET_NEXT/PREV never find a namespace
        // half built or whose copy failed.
        tree::add(&NsRef::Mnt(new_ns.clone()), nodes);
        Ok(new_ns)
    }

    /// Set the root mount, once (Linux: a namespace's root never
    /// changes): the tree's reference to it; `EBUSY` if one is set.
    pub fn set_root(&self, mount: MountRef) -> KernelResult<()> {
        let mut root = self.root.write();
        if root.is_some() {
            // A live root is never replaced (Linux: set once): its
            // tree's references would leave by the fast path, uncounted.
            return Err(KernelError::Busy);
        }
        *root = Some(mount);
        Ok(())
    }

    /// Get the root mount.
    pub fn get_root(&self) -> Option<MountRef> {
        self.root.read().clone()
    }

    /// Where `"/"` lands in this namespace (Linux `LOOKUP_DOWN` from the
    /// namespace root): the topmost mount on the nullfs root, the
    /// rootfs until something is pivoted or mounted over it.
    pub fn root_path(&self) -> Option<crate::fs::Path> {
        let m = self.get_root()?;
        Some(super::follow_mount(crate::fs::Path::new(
            m.clone(),
            m.root.clone(),
        )))
    }
}

/// The mount namespaces numbered `a` and `b` are owned by the same user
/// namespace (Linux `a->user_ns == b->user_ns`, each found from a mount's
/// `mnt_ns`); false if either is gone.
pub fn mnt_ns_same_owner(a: u64, b: u64) -> bool {
    // No reference taken: graft calls this under NAMESPACE_SEM, which a
    // mount namespace's last put takes.
    match (tree::owner_id(MNT_TREE, a), tree::owner_id(MNT_TREE, b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// The live mount namespace after (or with `previous` before) the one
/// numbered `id` in id order whose owner the caller has `CAP_SYS_ADMIN`
/// over (Linux `get_sequential_mnt_ns`, `ns_tree_adjoined_rcu`): `ENOENT`
/// past the end; a dying one is skipped, an inactive one is not (Linux
/// `ns_ref_get`, not `ns_get_unless_inactive`).
pub fn mnt_ns_adjoined(id: u64, previous: bool) -> Result<Arc<MntNamespace>, KernelError> {
    // Linux also requires ns_capable_noaudit(mntns->user_ns,
    // CAP_SYS_ADMIN) per candidate; hk's capabilities ignore user
    // namespaces (BUGS.md), so that is the caller's
    // may_see_all_namespaces check, already made.
    match tree::adjoined_any(MNT_TREE, id, previous) {
        Some(NsRef::Mnt(m)) => Ok(m),
        Some(_) => unreachable!("ns: not a mount namespace in its tree"),
        None => Err(KernelError::NotFound),
    }
}

/// Initial mount namespace.
static INIT_MNT_NS: spin::Once<Arc<MntNamespace>> = spin::Once::new();

/// Initialize the initial mount namespace at boot.
pub fn init() {
    INIT_MNT_NS.call_once(MntNamespace::new_init);
}

/// Borrow the initial mount namespace (Linux `&init_mnt_ns`).
pub fn init_mnt_ns() -> &'static Arc<MntNamespace> {
    #[cfg(not(test))]
    {
        INIT_MNT_NS
            .get()
            .expect("fs: init_mnt_ns accessed before ns::init_early")
    }
    #[cfg(test)]
    {
        INIT_MNT_NS.call_once(MntNamespace::new_init)
    }
}
