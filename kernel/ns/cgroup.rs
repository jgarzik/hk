//! Cgroup namespace implementation
//!
//! The cgroup namespace virtualizes the cgroup hierarchy for processes.
//! A process in a cgroup namespace sees its cgroup as the root ("/")
//! of the hierarchy, providing isolation for containers.
//!
//! ## How It Works
//!
//! When a process creates a new cgroup namespace (via `unshare(CLONE_NEWCGROUP)`
//! or `clone(CLONE_NEWCGROUP)`), its current cgroup becomes the root of the
//! namespace. All cgroup paths are then reported relative to this root.
//!
//! For example, if a process in `/docker/container1` creates a cgroup namespace,
//! it will see its cgroup as `/` in `/proc/self/cgroup`.

use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc};
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::cgroup::{CGROUP_ROOT, Cgroup};

/// Cgroup namespace
///
/// Virtualizes the cgroup hierarchy by storing a root cgroup that
/// the process sees as "/".
pub struct CgroupNamespace {
    /// Root cgroup for this namespace
    /// Processes in this namespace see this cgroup as "/"
    root: Arc<Cgroup>,
    /// Its inode number and nsfs dentry (Linux ns)
    pub ns: super::NsCommon,
    /// The user namespace that owns it (Linux cgroup_namespace.user_ns)
    pub user_ns: Arc<super::UserNamespace>,
}

impl CgroupNamespace {
    /// Create the initial cgroup namespace (rooted at the real root cgroup)
    fn new_init() -> Arc<Self> {
        // The default hierarchy's root (Linux init_cgroup_ns.root_cset:
        // init_css_set), which cgroup_init_early made at boot, before any
        // task or namespace exists
        let ns = arc_nofail(Self {
            root: CGROUP_ROOT
                .root_cgroup()
                .expect("cgroup: cgroup_init_early runs first"),
            ns: super::NsCommon::init(super::inum::Inum::fixed(super::inum::CGROUP_INIT)),
            user_ns: super::init_user_ns().clone(),
        });
        // Linux cgroup_init: ns_tree_add(&init_cgroup_ns)
        super::tree::add(
            &super::NsRef::Cgroup(ns.clone()),
            super::tree::Nodes::nofail(),
        );
        ns
    }

    /// Get the root cgroup for this namespace
    pub fn root(&self) -> Arc<Cgroup> {
        self.root.clone()
    }

    /// Clone this namespace (for CLONE_NEWCGROUP)
    ///
    /// Creates a new cgroup namespace rooted at the given cgroup, owned
    /// by `user_ns`, or ENOMEM (Linux copy_cgroup_ns). Typically called
    /// with the current task's cgroup.
    pub fn clone_ns(
        &self,
        new_root: Arc<Cgroup>,
        user_ns: &Arc<super::UserNamespace>,
    ) -> Result<Arc<Self>, KernelError> {
        let nodes = super::tree::Nodes::new()?;
        let ns = super::NsCommon::new(super::inum::Inum::alloc()?);
        let ns = try_arc(Self {
            root: new_root,
            ns,
            user_ns: user_ns.clone(),
        })?;
        // Linux copy_cgroup_ns: ns_tree_add
        super::tree::add(&super::NsRef::Cgroup(ns.clone()), nodes);
        Ok(ns)
    }

    /// The path of `cgroup` seen from this namespace (Linux
    /// cgroup_path_ns): from its root, "/.." for each level up
    pub fn translate_path(&self, cgroup: &Cgroup) -> Vec<u8> {
        cgroup.path_from(&self.root)
    }
}

/// Initial (root) cgroup namespace
static INIT_CGROUP_NS: spin::Once<Arc<CgroupNamespace>> = spin::Once::new();

/// Initialize the initial cgroup namespace at boot (after `cgroup_init_early`).
pub fn init() {
    INIT_CGROUP_NS.call_once(CgroupNamespace::new_init);
}

/// Borrow the initial (root) cgroup namespace (Linux `&init_cgroup_ns`).
pub fn init_cgroup_ns() -> &'static Arc<CgroupNamespace> {
    #[cfg(not(test))]
    {
        INIT_CGROUP_NS
            .get()
            .expect("ns: init_cgroup_ns accessed before ns::init")
    }
    #[cfg(test)]
    {
        INIT_CGROUP_NS.call_once(|| {
            crate::cgroup::cgroup_init_early();
            CgroupNamespace::new_init()
        })
    }
}
