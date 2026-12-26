//! Control Groups (cgroups) v2 implementation
//!
//! Cgroups provide a mechanism for organizing processes into hierarchical groups
//! and applying resource limits and accounting to those groups.
//!
//! This implementation follows the Linux cgroup v2 (unified hierarchy) model:
//! - Single unified hierarchy
//! - All controllers follow the same tree structure
//! - Tasks can only be in leaf cgroups (no internal process constraint)
//!
//! # Architecture
//!
//! - `Cgroup`: A node in the hierarchy, contains tasks and child cgroups
//! - `CgroupSubsysState` (CSS): Per-controller per-cgroup state
//! - `CgroupRoot`: The root of the unified hierarchy
//!
//! # Controllers
//!
//! - `pids`: Limits number of tasks in a cgroup
//! - `freezer`: Freeze/thaw task execution
//! - `cpu`: CPU bandwidth limits and weights
//! - `memory`: Memory usage limits and accounting
//! - `io`: Block I/O bandwidth limits

use crate::fs::filesystems::kernfs::{KNode, KernfsRoot};
use crate::sync::RwSem;
use crate::sync::SpinRwLock;
use crate::util::kalloc::{arc_nofail, try_arc};
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use spin::LazyLock;

use crate::task::{Pid, Task};
use crate::util::error::KernelError;

pub mod subsys;

pub mod cgroupfs;

// Re-export controller modules
pub mod cpu;
pub mod freezer;
pub mod io;
pub mod pids;

pub use subsys::{CgroupSubsysOps, ControllerType, CssPrivate};

/// Cgroup - a node in the cgroup hierarchy
///
/// Represents a single cgroup in the unified hierarchy.
/// Each cgroup can contain tasks and child cgroups.
///
/// ## Thread Safety
///
/// - `children`, `subsys`: sleeping RwSems, written under CGROUP_MUTEX
///   (Linux cgroup_mutex; lookups read `children` as kernfs_rwsem's
///   readers do); thread context, never under a spin lock
/// - `tasks`: spin SpinRwLock (Linux css_set_lock), a leaf
pub struct Cgroup {
    /// Name of this cgroup (directory name, empty for root): bytes, any
    /// but '/', NUL and newline (Linux kernfs, cgroup_mkdir)
    pub name: Vec<u8>,

    /// Parent cgroup (None for root)
    /// Fixed at creation
    parent: Option<Weak<Cgroup>>,

    /// Child cgroups (name -> Cgroup)
    children: RwSem<BTreeMap<Vec<u8>, Arc<Cgroup>>>,

    /// Hierarchy depth (0 for root)
    pub level: u32,

    /// Ancestor chain (indexed by level, for O(1) ancestor lookup)
    /// ancestors[0] = root, ancestors[level-1] = parent; fixed at
    /// creation (Linux cgrp->ancestors[], allocated with the cgroup)
    ancestors: alloc::boxed::Box<[Weak<Cgroup>]>,

    /// Per-controller subsystem state (controller_type -> css)
    /// Only populated for controllers enabled on this cgroup
    subsys: RwSem<BTreeMap<ControllerType, Arc<CgroupSubsysState>>>,

    /// Tasks currently in this cgroup (pid list for iteration)
    /// Member tasks, linked through `Task.cg_node` (Linux css_set->tasks
    /// under css_set_lock): nothing allocates to join
    tasks: SpinRwLock<crate::util::list::List<CgTask>>,

    /// Removed (Linux CGRP_DEAD): set under CGROUP_MUTEX by rmdir, read
    /// under it (and lock-free by the file paths, which then fail
    /// ENODEV as kernfs does for a removed node)
    dead: AtomicBool,

    /// Subtree control - which controllers are enabled for children
    /// Bitmask of ControllerType values
    subtree_control: AtomicU64,

    /// Frozen state (for cgroup.freeze)
    pub frozen: AtomicBool,

    /// Directory node in the unified cgroup2 kernfs hierarchy (Linux
    /// `cgrp->kn`). Set once at cgroup creation before the cgroup becomes
    /// visible.
    kn: spin::Once<Arc<KNode>>,

    /// `cgroup.events` attribute node in this cgroup's directory, cached for
    /// lock-free `kernfs_notify` on `populated` / `frozen` transitions.
    events_kn: spin::Once<Arc<KNode>>,

    /// Total live tasks in this cgroup and its descendants, for O(1)
    /// lock-free `populated` reporting and exact 0↔1 `cgroup.events`
    /// notifications.
    subtree_tasks: AtomicU64,
}

crate::adapter!(CgTask, Task, cg_node);

impl Cgroup {
    /// Create a new cgroup as a child of parent, or ENOMEM (under `CGROUP_MUTEX`)
    pub fn new(
        _hier: &mut CgroupHierarchy,
        name: Vec<u8>,
        parent: Option<&Arc<Cgroup>>,
    ) -> Result<Arc<Self>, KernelError> {
        // The ancestor chain, built before the cgroup (Linux
        // cgroup_create fills cgrp->ancestors[] once)
        let mut ancestors = crate::util::kmem::KVec::new();
        if let Some(p) = parent {
            ancestors.try_reserve(p.ancestors.len() + 1)?;
            for a in p.ancestors.iter() {
                ancestors.try_push(a.clone())?;
            }
            ancestors.try_push(Arc::downgrade(p))?;
        }
        let ancestors = ancestors.into_vec().into_boxed_slice();
        try_arc(Self::fresh(name, parent, ancestors))
    }

    /// A root cgroup made at boot (failure cannot be reported)
    pub fn new_root(_hier: &mut CgroupHierarchy, name: Vec<u8>) -> Arc<Self> {
        arc_nofail(Self::fresh(name, None, Vec::new().into_boxed_slice()))
    }

    /// A cgroup's state
    fn fresh(
        name: Vec<u8>,
        parent: Option<&Arc<Cgroup>>,
        ancestors: alloc::boxed::Box<[Weak<Cgroup>]>,
    ) -> Self {
        let level = parent.map(|p| p.level + 1).unwrap_or(0);

        Self {
            name,
            parent: parent.map(Arc::downgrade),
            children: RwSem::new(BTreeMap::new()),
            level,
            ancestors,
            subsys: RwSem::new(BTreeMap::new()),
            tasks: SpinRwLock::new(crate::util::list::List::new()),
            dead: AtomicBool::new(false),
            subtree_control: AtomicU64::new(0),
            frozen: AtomicBool::new(false),
            kn: spin::Once::new(),
            events_kn: spin::Once::new(),
            subtree_tasks: AtomicU64::new(0),
        }
    }

    /// Attach this cgroup's directory `KNode` (once, at creation).
    pub(crate) fn set_kn(&self, kn: Arc<KNode>) {
        self.kn.call_once(|| kn);
    }

    /// This cgroup's directory `KNode` in the unified cgroup2 kernfs tree.
    pub fn kn(&self) -> Arc<KNode> {
        self.kn
            .get()
            .expect("cgroup: kernfs node not initialized")
            .clone()
    }

    /// Attach this cgroup's `cgroup.events` attribute `KNode` (once, at creation).
    pub(crate) fn set_events_kn(&self, kn: Arc<KNode>) {
        self.events_kn.call_once(|| kn);
    }

    /// Notify pollers of this cgroup's `cgroup.events` file (Linux
    /// `cgroup_file_notify(&cgrp->events_file)` -> `kernfs_notify`).
    pub fn notify_events(&self) {
        if let Some(kn) = self.events_kn.get() {
            kn.notify();
        }
    }

    /// True if this cgroup or any descendant has live tasks (Linux
    /// `cgroup_is_populated`).
    pub fn is_populated(&self) -> bool {
        self.subtree_tasks.load(Ordering::Acquire) > 0
    }

    /// Get parent cgroup
    pub fn parent(&self) -> Option<Arc<Cgroup>> {
        self.parent.as_ref().and_then(Weak::upgrade)
    }

    /// Lookup child by name
    pub fn lookup_child(&self, name: &[u8]) -> Option<Arc<Cgroup>> {
        self.children.read().get(name).cloned()
    }

    /// Get all child cgroups
    pub fn children(&self) -> Vec<Arc<Cgroup>> {
        self.children.read().values().cloned().collect()
    }

    /// Add a child cgroup (under `CGROUP_MUTEX`)
    pub fn add_child(
        &self,
        _hier: &mut CgroupHierarchy,
        child: Arc<Cgroup>,
    ) -> Result<(), KernelError> {
        let name = child.name.clone();
        let mut children = self.children.write();
        if children.contains_key(&name) {
            return Err(KernelError::AlreadyExists);
        }
        children.insert(name, child);
        Ok(())
    }

    /// Remove a child cgroup (under `CGROUP_MUTEX`)
    pub fn remove_child(&self, _hier: &mut CgroupHierarchy, name: &[u8]) -> Option<Arc<Cgroup>> {
        let mut children = self.children.write();
        children.remove(name)
    }

    /// Get CSS for a controller (if enabled)
    pub fn css(&self, controller: ControllerType) -> Option<Arc<CgroupSubsysState>> {
        self.subsys.read().get(&controller).cloned()
    }

    /// Set CSS for a controller (under `CGROUP_MUTEX`).
    pub fn set_css(
        &self,
        _hier: &mut CgroupHierarchy,
        controller: ControllerType,
        css: Arc<CgroupSubsysState>,
    ) {
        let mut s = self.subsys.write();
        s.insert(controller, css);
    }

    /// Remove CSS for a controller (under `CGROUP_MUTEX`).
    pub fn remove_css(
        &self,
        _hier: &mut CgroupHierarchy,
        controller: ControllerType,
    ) -> Option<Arc<CgroupSubsysState>> {
        let mut s = self.subsys.write();
        s.remove(&controller)
    }

    /// Get all enabled controllers for this cgroup
    pub fn enabled_controllers(&self) -> Vec<ControllerType> {
        self.subsys.read().keys().cloned().collect()
    }

    /// Each enabled controller's state with its ops, read before any
    /// spin lock is taken (Linux: the css_set a migration moves to is
    /// found under cgroup_mutex, before css_set_lock)
    fn css_ops(&self) -> CssOps {
        self.subsys
            .read()
            .iter()
            .filter_map(|(&c, css)| Some((css.clone(), CGROUP_ROOT.get_controller(c)?)))
            .collect()
    }

    /// Update `subtree_tasks` on `self` and all ancestors by +1 (`inc = true`)
    /// or -1 (`inc = false`), returning `(notify_self, ancestor_mask, overflow)`
    /// for 0↔1 populated transitions without allocating.
    fn update_populated_counts(&self, inc: bool) -> (bool, u64, bool) {
        let step = |cg: &Cgroup| -> bool {
            if inc {
                cg.subtree_tasks.fetch_add(1, Ordering::AcqRel) == 0
            } else {
                cg.subtree_tasks.fetch_sub(1, Ordering::AcqRel) == 1
            }
        };
        let notify_self = step(self);
        let mut mask = 0u64;
        let mut overflow = false;
        for (i, a) in self.ancestors.iter().enumerate() {
            if let Some(anc) = a.upgrade()
                && step(&anc)
            {
                if i < 64 {
                    mask |= 1u64 << i;
                } else {
                    overflow = true;
                }
            }
        }
        (notify_self, mask, overflow)
    }

    /// Fire `kernfs_notify` on `self` and any ancestors flagged by
    /// [`Self::update_populated_counts`], called after releasing `self.tasks`.
    fn flush_populated_notify(&self, notify_self: bool, mask: u64, overflow: bool) {
        if notify_self {
            self.notify_events();
        }
        if mask != 0 || overflow {
            for (i, a) in self.ancestors.iter().enumerate() {
                if ((i < 64 && (mask & (1u64 << i)) != 0) || (i >= 64 && overflow))
                    && let Some(anc) = a.upgrade()
                {
                    anc.notify_events();
                }
            }
        }
    }

    /// Add task `t` to this cgroup, which becomes its `Task.cgroup`
    pub fn add_task(&self, t: &Task) {
        let mut transition = None;
        {
            let mut tasks = self.tasks.write();
            if !t.cg_node.is_linked() {
                // SAFETY: the task stays live while linked: it leaves when it
                // exits (detach_task) or, at the latest, is freed (its Drop)
                unsafe { tasks.push_back(t) };
                transition = Some(self.update_populated_counts(true));
            }
        }
        if let Some((ns, mask, ov)) = transition {
            self.flush_populated_notify(ns, mask, ov);
        }
    }

    /// Remove task `t`, whose `Task.cgroup` this is, from this cgroup
    pub fn remove_task(&self, t: &Task) {
        let mut transition = None;
        {
            let mut tasks = self.tasks.write();
            if t.cg_node.is_linked() {
                // SAFETY: a task's node is only ever on the list of the
                // cgroup its `Task.cgroup` names, which the callers pass
                unsafe { tasks.remove(t) };
                transition = Some(self.update_populated_counts(false));
            }
        }
        if let Some((ns, mask, ov)) = transition {
            self.flush_populated_notify(ns, mask, ov);
        }
    }

    /// Simulate a populated count change in host unit tests (exercises the
    /// exact same `update_populated_counts` + `flush_populated_notify` path).
    #[cfg(test)]
    pub(crate) fn test_bump_populated(&self, inc: bool) {
        let (ns, mask, ov) = self.update_populated_counts(inc);
        self.flush_populated_notify(ns, mask, ov);
    }

    /// Removed by rmdir (Linux cgroup_is_dead)
    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::Acquire)
    }

    /// What `f` picks of each member task (Linux css_task_iter, into a
    /// buffer): room for every member is made before the lock, the
    /// buffer filled under it with nothing allocated, again if the list
    /// grew in between; ENOMEM. `f` runs under `tasks` (a spin lock) on
    /// a task that may be exiting: it reads the task's own fields and
    /// takes no reference to it.
    pub fn collect_tasks<T>(&self, f: impl Fn(&Task) -> Option<T>) -> Result<Vec<T>, KernelError> {
        loop {
            let n = self.tasks.read().len();
            let mut v = Vec::new();
            crate::util::kmem::try_reserve(&mut v, n)?;
            let tasks = self.tasks.read();
            if tasks.len() > v.capacity() {
                continue;
            }
            v.extend(tasks.iter().filter_map(&f));
            return Ok(v);
        }
    }

    /// `f` on each member task, under `tasks`' read lock (a spin lock):
    /// for what must not fail and so cannot gather the members first,
    /// a controller's attach and detach when it is enabled or disabled
    /// for a populated cgroup. `f` neither sleeps nor allocates, and
    /// takes no reference to the task (it may be exiting).
    pub fn for_each_task(&self, f: impl FnMut(&Task)) {
        self.tasks.read().iter().for_each(f);
    }

    /// This cgroup is `anc` or below it (Linux cgroup_is_descendant):
    /// no reference is taken, so it may be asked under a spin lock
    pub fn is_descendant(&self, anc: &Cgroup) -> bool {
        core::ptr::eq(self, anc)
            || self
                .ancestors
                .get(anc.level as usize)
                .is_some_and(|a| core::ptr::eq(a.as_ptr(), anc))
    }

    /// Check if cgroup is empty (no tasks, no children)
    pub fn is_empty(&self) -> bool {
        // The sleeping lock first, never under the spin one
        let no_children = self.children.read().is_empty();
        no_children && self.tasks.read().is_empty()
    }

    /// Check if this cgroup or any ancestor is frozen (non-recursive)
    pub fn is_frozen(&self) -> bool {
        if self.frozen.load(Ordering::Acquire) {
            return true;
        }
        for a in self.ancestors.iter().rev() {
            if let Some(parent) = a.upgrade()
                && parent.frozen.load(Ordering::Acquire)
            {
                return true;
            }
        }
        false
    }

    /// This cgroup's own cgroup.freeze, ancestors aside
    pub fn self_frozen(&self) -> bool {
        self.frozen.load(Ordering::Acquire)
    }

    /// Set frozen state (under CGROUP_MUTEX: cgroup.freeze writes) and notify
    /// `cgroup.events` on every affected cgroup whose effective frozen state
    /// changed (Linux `cgroup_freeze_task` -> `cgroup_file_notify`).
    pub fn set_frozen(&self, freeze: bool) {
        let prev = self.frozen.swap(freeze, Ordering::AcqRel);
        if prev == freeze {
            return;
        }
        let ancestor_frozen = self.ancestors.iter().any(|a| {
            a.upgrade()
                .is_some_and(|p| p.frozen.load(Ordering::Acquire))
        });
        if ancestor_frozen {
            return;
        }
        self.notify_events();
        let mut stack = self.children();
        while let Some(child) = stack.pop() {
            if child.self_frozen() {
                continue;
            }
            child.notify_events();
            stack.extend(child.children());
        }
    }

    /// The full path of this cgroup, its names' bytes as they are
    pub fn path(&self) -> Vec<u8> {
        if self.level == 0 {
            return Vec::from(b"/".as_slice());
        }
        let mut path = Vec::new();
        for cg in self.ancestors.iter().filter_map(|a| a.upgrade()) {
            if cg.level > 0 {
                path.push(b'/');
                path.extend_from_slice(&cg.name);
            }
        }
        path.push(b'/');
        path.extend_from_slice(&self.name);
        path
    }

    /// This cgroup or its ancestor at `level` (at most its own)
    fn at_level(&self, anc: &[Weak<Cgroup>], level: u32) -> *const Cgroup {
        if level == self.level {
            core::ptr::from_ref(self)
        } else {
            anc.get(level as usize)
                .map_or(core::ptr::null(), Weak::as_ptr)
        }
    }

    /// The path to this cgroup from `from` (Linux kernfs_path_from_node,
    /// as cgroup_path_ns uses it): "/" for `from` itself, else "/.." for
    /// each level from `from` up to their common ancestor, then "/name"
    /// for each level down to this one
    pub fn path_from(&self, from: &Cgroup) -> Vec<u8> {
        if core::ptr::eq(self, from) {
            return Vec::from(b"/".as_slice());
        }
        let common = (0..=self.level.min(from.level))
            .take_while(|&l| self.at_level(&self.ancestors, l) == from.at_level(&from.ancestors, l))
            .last();
        // Different hierarchies: the full path
        let Some(common) = common else {
            return self.path();
        };
        // The ancestors below the common one, nearest first
        let mut up = Vec::new();
        let mut cur = self.parent();
        while let Some(c) = cur.filter(|c| c.level > common) {
            cur = c.parent();
            up.push(c);
        }
        let mut p = Vec::new();
        for _ in common..from.level {
            p.extend_from_slice(b"/..");
        }
        for c in up.iter().rev() {
            p.push(b'/');
            p.extend_from_slice(&c.name);
        }
        if common < self.level {
            p.push(b'/');
            p.extend_from_slice(&self.name);
        }
        p
    }

    /// Read the current `subtree_control` bitmask
    pub fn subtree_control_mask(&self) -> u64 {
        self.subtree_control.load(Ordering::Acquire)
    }

    /// Check subtree_control for a controller
    pub fn subtree_control_enabled(&self, controller: ControllerType) -> bool {
        (self.subtree_control_mask() & (1 << controller as u64)) != 0
    }

    /// Publish an updated `subtree_control` bitmask atomically under
    /// `CGROUP_MUTEX` (single Release store, avoiding torn multi-token updates).
    pub fn set_subtree_control(&self, _hier: &mut CgroupHierarchy, mask: u64) {
        self.subtree_control.store(mask, Ordering::Release);
    }
}

/// Cgroup Subsystem State (CSS)
///
/// Per-controller per-cgroup state. Each controller has one CSS per cgroup
/// where it's enabled. The CSS holds controller-specific data and provides
/// a link back to the cgroup.
pub struct CgroupSubsysState {
    /// Back-pointer to the cgroup
    pub cgroup: Weak<Cgroup>,

    /// Controller-specific private data (immutable once constructed; no
    /// spinlock on hot fault/fork/migration paths)
    private: Option<Arc<dyn CssPrivate>>,
}

impl CgroupSubsysState {
    /// Create a new CSS for a cgroup
    pub fn new(
        cgroup: &Arc<Cgroup>,
        private: Option<Arc<dyn CssPrivate>>,
    ) -> Result<Arc<Self>, KernelError> {
        try_arc(Self {
            cgroup: Arc::downgrade(cgroup),
            private,
        })
    }

    /// Get the cgroup this CSS belongs to
    pub fn cgroup(&self) -> Option<Arc<Cgroup>> {
        self.cgroup.upgrade()
    }

    /// Get controller-specific private data
    pub fn private(&self) -> Option<Arc<dyn CssPrivate>> {
        self.private.clone()
    }

    /// Get private data cast to a specific type
    pub fn private_as<T: CssPrivate + 'static>(&self) -> Option<Arc<T>> {
        self.private()
            .and_then(|p| p.as_any_arc().downcast::<T>().ok())
    }
}

/// Hierarchy-wide token protected by [`CGROUP_MUTEX`] (Linux `cgroup_mutex`).
pub struct CgroupHierarchy;

impl CgroupHierarchy {
    const fn new() -> Self {
        Self
    }
}

/// Cgroup Root - The unified hierarchy root
///
/// In cgroup v2, there is a single unified hierarchy with one root.
/// This structure holds global state for the entire hierarchy.
pub struct CgroupRoot {
    /// Root cgroup of the hierarchy (set once at early boot)
    root_cgrp: spin::Once<Arc<Cgroup>>,
    /// Shared kernfs hierarchy root for cgroup2 (Linux `cgrp_dfl_root.kf_root`)
    kf_root: spin::Once<Arc<KernfsRoot>>,
    /// Hierarchy mount option flags (Linux `cgrp_dfl_root.flags`)
    flags: AtomicU32,
}

impl CgroupRoot {
    /// Create a new cgroup hierarchy root
    pub const fn new() -> Self {
        Self {
            root_cgrp: spin::Once::new(),
            kf_root: spin::Once::new(),
            flags: AtomicU32::new(0),
        }
    }

    /// Get the root cgroup (lock-free after boot init)
    pub fn root_cgroup(&self) -> Option<Arc<Cgroup>> {
        self.root_cgrp.get().cloned()
    }

    /// Set the root cgroup (once at early boot)
    pub fn set_root_cgroup(&self, cg: Arc<Cgroup>) {
        self.root_cgrp.call_once(|| cg);
    }

    /// Get the shared kernfs root for cgroup2 (lock-free after boot init)
    pub fn kernfs_root(&self) -> Option<Arc<KernfsRoot>> {
        self.kf_root.get().cloned()
    }

    /// Set the shared kernfs root (once at early boot)
    pub fn set_kernfs_root(&self, kf_root: Arc<KernfsRoot>) {
        self.kf_root.call_once(|| kf_root);
    }

    /// Current cgroup2 hierarchy mount option flags
    pub fn flags(&self) -> u32 {
        self.flags.load(Ordering::Acquire)
    }

    /// Update cgroup2 hierarchy mount option flags
    pub fn set_flags(&self, flags: u32) {
        self.flags.store(flags, Ordering::Release);
    }

    /// A controller's operations (Linux cgroup_subsys[]: a static table)
    pub fn get_controller(
        &self,
        controller: ControllerType,
    ) -> Option<&'static dyn CgroupSubsysOps> {
        Some(controller_ops(controller))
    }

    /// Every controller (Linux for_each_subsys)
    pub fn registered_controllers(&self) -> [ControllerType; 5] {
        [
            ControllerType::Pids,
            ControllerType::Freezer,
            ControllerType::Cpu,
            ControllerType::Memory,
            ControllerType::Io,
        ]
    }
}

/// A controller's operations (Linux cgroup_subsys[])
fn controller_ops(c: ControllerType) -> &'static dyn CgroupSubsysOps {
    match c {
        ControllerType::Pids => &pids::PIDS_CONTROLLER,
        ControllerType::Freezer => &freezer::FREEZER_CONTROLLER,
        ControllerType::Cpu => &cpu::CPU_CONTROLLER,
        ControllerType::Memory => &crate::mm::memcontrol::MEMORY_CONTROLLER,
        ControllerType::Io => &io::IO_CONTROLLER,
    }
}

/// Global unified cgroup hierarchy root
pub static CGROUP_ROOT: LazyLock<Arc<CgroupRoot>> = LazyLock::new(|| arc_nofail(CgroupRoot::new()));

/// The cgroup of task `t` (`Task.cgroup`, Linux task->cgroups)
pub fn get_task_cgroup(t: &Task) -> Option<Arc<Cgroup>> {
    t.cgroup.lock().clone()
}

/// Task `t`'s cgroup is `root` or below it (Linux
/// task_under_cgroup_hierarchy), read under `Task.cgroup` with no
/// reference taken: a task that has left its cgroup (exiting) is under
/// none
pub fn task_under(t: &Task, root: &Cgroup) -> bool {
    t.cgroup
        .lock()
        .as_ref()
        .is_some_and(|cg| cg.is_descendant(root))
}

/// Set the cgroup of task `t` (the old one is dropped after its lock)
pub fn set_task_cgroup(t: &Task, cgroup: Arc<Cgroup>) {
    let old = t.cgroup.lock().replace(cgroup);
    drop(old);
}

/// Take task `t` out of its cgroup pointer
pub fn remove_task_cgroup(t: &Task) -> Option<Arc<Cgroup>> {
    t.cgroup.lock().take()
}

/// The default hierarchy's root cgroup and shared kernfs root (Linux
/// `cgroup_init_early`: `init_cgroup_root` of `cgrp_dfl_root`, which the
/// initial cgroup namespace points at), once at boot before anything reaches a
/// cgroup; every cgroup2 mount shows this one hierarchy.
pub fn cgroup_init_early() {
    let root = CGROUP_ROOT.clone();
    let mut hier = CGROUP_MUTEX.lock();
    if root.root_cgroup().is_some() {
        return;
    }
    let root_cg = Cgroup::new_root(&mut hier, Vec::new());
    let kf_root = KernfsRoot::new_with_priv(
        Some(&cgroupfs::CGROUP_SYSCALL_OPS),
        arc_nofail(cgroupfs::CgDirPriv::new(&root_cg)),
    );
    root_cg.set_kn(kf_root.kn.clone());
    cgroupfs::populate_core_files(&root_cg).expect("cgroup: root core files");
    root.set_kernfs_root(kf_root);
    root.set_root_cgroup(root_cg);
}

/// The controllers' states and root control files in the root cgroup (Linux
/// `cgroup_init`: `cgroup_init_subsys` for each), once at boot after
/// [`cgroup_init_early`].
pub fn cgroup_init() {
    let root = CGROUP_ROOT.clone();
    let root_cg = root
        .root_cgroup()
        .expect("cgroup: cgroup_init_early runs first");
    let mut hier = CGROUP_MUTEX.lock();

    // Initialize CSS and kernfs control files for root cgroup for each controller
    for controller in root.registered_controllers() {
        if root_cg.css(controller).is_some() {
            continue;
        }
        if let Some(ops) = root.get_controller(controller)
            && let Ok(private) = ops.css_alloc(None)
            && let Ok(css) = CgroupSubsysState::new(&root_cg, Some(private))
        {
            if controller == ControllerType::Memory {
                crate::mm::memcontrol::bind_cgroup(&css, &root_cg);
            }
            root_cg.set_css(&mut hier, controller, css);
            let _ = cgroupfs::populate_subsys_files(&root_cg, controller);
        }
    }
}

/// Move the process `pid` names into `target` (Linux cgroup_migrate,
/// under CGROUP_MUTEX and CGROUP_THREADGROUP_RWSEM write): every
/// controller's can_attach for every live thread first, so a refusal
/// moves none; then each thread under its own cgroup pointer's lock,
/// which exit also takes to detach it, so a thread that exits meanwhile
/// is skipped, never re-attached
pub fn migrate_thread_group(
    _hier: &CgroupHierarchy,
    _tg: &crate::sync::RwSemWriteGuard<'_, ()>,
    target: &Arc<Cgroup>,
    pid: Pid,
) -> Result<(), KernelError> {
    let threads = thread_group(pid)?;
    let to = target.css_ops();
    for t in &threads {
        for (css, ops) in &to {
            ops.can_attach(css, t.tid() as Pid)?;
        }
    }
    // The source cgroup's controllers, read once per distinct source
    // (the threads of a group almost always share one)
    let mut from: Option<(Arc<Cgroup>, CssOps)> = None;
    for t in &threads {
        migrate_one(target, &to, t, &mut from);
    }
    Ok(())
}

/// A cgroup's enabled controllers with their operations
type CssOps = Vec<(Arc<CgroupSubsysState>, &'static dyn CgroupSubsysOps)>;

/// Thread `t`'s move (Linux cgroup_migrate_execute for one task) to
/// `target`, whose controllers are `to`. Its current cgroup's
/// controllers are read first, outside the task's cgroup lock (Linux
/// cgroup_migrate_add_src / prepare_dst under cgroup_mutex, before
/// css_set_lock). That cgroup stays current until the lock is taken:
/// other migrations (CGROUP_MUTEX) and post_fork
/// (CGROUP_THREADGROUP_RWSEM) are held off, and exit marks the thread
/// exiting before it clears the pointer
fn migrate_one(
    target: &Arc<Cgroup>,
    to: &[(Arc<CgroupSubsysState>, &dyn CgroupSubsysOps)],
    t: &Task,
    cache: &mut Option<(Arc<Cgroup>, CssOps)>,
) {
    let old = get_task_cgroup(t);
    if old.as_ref().is_some_and(|o| Arc::ptr_eq(o, target)) {
        return;
    }
    if let Some(o) = &old
        && !cache.as_ref().is_some_and(|(c, _)| Arc::ptr_eq(c, o))
    {
        *cache = Some((o.clone(), o.css_ops()));
    }
    let empty = CssOps::new();
    let from = match (&old, cache.as_ref()) {
        (Some(_), Some((_, ops))) => ops,
        _ => &empty,
    };
    // Drop any replaced `Arc<Cgroup>` outside `t.cgroup.lock()`.
    let prev = {
        let mut slot = t.cgroup.lock();
        // Exiting: exit owns it (Linux skips PF_EXITING). Exit sets the flag
        // before it detaches under this lock, so a thread seen live here is
        // detached from wherever this leaves it
        if t.has_flag(crate::task::pf::EXITING) {
            return;
        }
        let pid = t.tid() as Pid;
        let prev = slot.replace(target.clone());
        if let Some(ref old_cg) = prev {
            for (css, ops) in from {
                ops.detach(css, pid);
            }
            old_cg.remove_task(t);
        }
        for (css, ops) in to {
            ops.attach(css, pid);
        }
        target.add_task(t);
        prev
    };
    drop(prev);
}

/// Detach the exiting task `t` from its cgroup (Linux cgroup_exit):
/// from exit_current while it still runs, before it is a zombie, so no
/// reap can remove it from the task list first.
///
/// CGROUP_THREADGROUP_RWSEM is held shared from the read of the
/// cgroup's controllers to the task's leaving its list (Linux takes it
/// in exit_signals, around PF_EXITING, and uncharges through the
/// css_set the task keeps; hk has no css_set, so what the task is
/// charged to is what its cgroup has enabled). A cgroup.subtree_control
/// write, which holds it exclusively while it charges or uncharges
/// every listed member for a controller it turns on or off, therefore
/// sees this task either still a member, which its exit then uncharges
/// with the new set, or gone, never between the two.
pub fn detach_task(t: &Task) {
    let _tg = CGROUP_THREADGROUP_RWSEM.read();
    let root = CGROUP_ROOT.clone();
    let pid = t.tid();
    if let Some(cg) = remove_task_cgroup(t) {
        for controller in cg.enabled_controllers() {
            if let Some(css) = cg.css(controller)
                && let Some(ops) = root.get_controller(controller)
            {
                ops.exit(&css, pid);
            }
        }
        cg.remove_task(t);
    }
}

/// The cgroup hierarchy's sleeping lock (Linux cgroup_mutex): mkdir,
/// rmdir, cgroup.procs, subtree_control and freeze writes, and a
/// CLONE_INTO_CGROUP fork from admission to post_fork; whoever holds it
/// sees a cgroup's death and membership settle together. Under a
/// cgroupfs directory's i_rwsem; above `Cgroup.{children, subsys}`,
/// every cgroup spin lock and TASKLIST.
pub static CGROUP_MUTEX: crate::sync::Mutex<CgroupHierarchy> =
    crate::sync::Mutex::new(CgroupHierarchy::new());

/// Fork and exit against migration (Linux cgroup_threadgroup_rwsem,
/// its default global form): a fork holds it shared from admission to
/// post_fork and an exit while it leaves its cgroup ([`detach_task`]);
/// a cgroup.procs write holds it exclusively while it moves a thread
/// group, and a cgroup.subtree_control write while it charges or
/// uncharges a cgroup's members, so no thread is created in the old
/// cgroup behind a migration and none leaves half counted. Under
/// CGROUP_MUTEX; above `Cgroup.subsys`, TASKLIST and the cgroup spin
/// locks.
pub static CGROUP_THREADGROUP_RWSEM: crate::sync::RwSem<()> = crate::sync::RwSem::new(());

/// The threads of the process `pid` names in the caller's pid
/// namespace (any of its threads; 0: the caller's): ESRCH if none
/// (Linux cgroup_procs_write_start finds the task by find_task_by_vpid,
/// then its group leader's whole group; exiting threads are skipped);
/// ENOMEM
pub fn thread_group(pid: Pid) -> Result<Vec<crate::task::tasklist::TaskRef>, KernelError> {
    use crate::task::current::current;
    use crate::task::tasklist::{GlobalTaskTable, find_task_by_vpid, task_ref};
    let t = if pid == 0 {
        task_ref(&current())
    } else {
        find_task_by_vpid(pid).ok_or(KernelError::NoProcess)?
    };
    GlobalTaskTable::collect_group(&t, |_, x| {
        (!x.task.has_flag(crate::task::pf::EXITING)).then(|| task_ref(x.task))
    })
}

/// Create a child cgroup with permissions `mode` (Linux `cgroup_mkdir`: EINVAL
/// for a name with a newline, which would break `/proc/<pid>/cgroup`; ENODEV
/// in a removed parent). Allocates the cgroup, its kernfs directory `KNode`,
/// core control files, and enabled controller CSSs + files, unwinding cleanly
/// on any allocation failure.
pub fn cgroup_mkdir_mode(
    parent: &Arc<Cgroup>,
    name: &[u8],
    mode: u16,
) -> Result<Arc<Cgroup>, KernelError> {
    if name.contains(&b'\n') {
        return Err(KernelError::InvalidArgument);
    }
    let mut hier = CGROUP_MUTEX.lock();
    if parent.is_dead() {
        return Err(KernelError::NoDevice);
    }
    let root = CGROUP_ROOT.clone();

    // Check if name already exists
    if parent.lookup_child(name).is_some() {
        return Err(KernelError::AlreadyExists);
    }

    // Create new cgroup and its kernfs directory node owned by the creator's
    // `fsuid`/`fsgid` (Linux `cgroup_kn_set_ugid`).
    let new_cg = Cgroup::new(&mut hier, Vec::from(name), Some(parent))?;
    let priv_data: Arc<dyn core::any::Any + Send + Sync> =
        try_arc(cgroupfs::CgDirPriv::new(&new_cg))?;
    let (uid, gid) = cgroupfs::cgroup_kn_creator_ugid();
    let child_kn = parent
        .kn()
        .create_dir_priv(name, mode, uid, gid, priv_data)?;
    new_cg.set_kn(child_kn.clone());

    // Populate core files and enabled controller CSS + files. Track created
    // CSSs so any partial failure unwinds via `css_free` and `child_kn.remove()`
    // (preventing permanent `MEMCG_TABLE` slot leaks or stray kernfs nodes).
    let mut created: Vec<(&'static dyn CgroupSubsysOps, Arc<CgroupSubsysState>)> = Vec::new();
    let res: Result<(), KernelError> = (|| {
        cgroupfs::populate_core_files(&new_cg)?;
        for controller in root.registered_controllers() {
            if parent.subtree_control_enabled(controller)
                && let Some(ops) = root.get_controller(controller)
            {
                let parent_css = parent.css(controller);
                let private = ops.css_alloc(parent_css.as_ref())?;
                let css = CgroupSubsysState::new(&new_cg, Some(private))?;
                if controller == ControllerType::Memory {
                    crate::mm::memcontrol::bind_cgroup(&css, &new_cg);
                }
                new_cg.set_css(&mut hier, controller, css.clone());
                created.push((ops, css));
                cgroupfs::populate_subsys_files(&new_cg, controller)?;
            }
        }
        parent.add_child(&mut hier, new_cg.clone())
    })();
    if let Err(e) = res {
        child_kn.remove();
        for (ops, css) in created.into_iter().rev() {
            ops.css_free(&css);
        }
        return Err(e);
    }

    Ok(new_cg)
}

/// Create a child cgroup with default mode `0o755` (for host unit tests).
#[cfg(test)]
pub fn cgroup_mkdir(parent: &Arc<Cgroup>, name: &[u8]) -> Result<Arc<Cgroup>, KernelError> {
    cgroup_mkdir_mode(parent, name, 0o755)
}

/// Destroy the cgroup owning directory `kn` (Linux `cgroup_rmdir` /
/// `cgroup_destroy_locked`, under `CGROUP_MUTEX`). When `break_active` is true
/// (called via `kernfs::SyscallOps::rmdir`, which holds an active ref on `kn`),
/// breaks active protection before locking `CGROUP_MUTEX` so `kn.remove()` can
/// drain cleanly without self-deadlocking.
pub(crate) fn cgroup_destroy_kn(kn: &Arc<KNode>, break_active: bool) -> Result<(), KernelError> {
    let _brk = break_active.then(|| kn.break_active_protection());
    let mut hier = CGROUP_MUTEX.lock();
    if kn.removed() {
        return Err(KernelError::NoDevice);
    }
    let child = cgroupfs::cgroup_of_kn(kn)
        .filter(|c| !c.is_dead())
        .ok_or(KernelError::NoDevice)?;
    let parent = child.parent().ok_or(KernelError::Busy)?;

    // Check if empty
    if !child.is_empty() {
        return Err(KernelError::Busy);
    }
    child.dead.store(true, Ordering::Release);

    // Cleanup CSS for all controllers
    let root = CGROUP_ROOT.clone();
    for controller in child.enabled_controllers() {
        if let Some(css) = child.remove_css(&mut hier, controller)
            && let Some(ops) = root.get_controller(controller)
        {
            ops.css_free(&css);
        }
    }

    // Remove from parent hierarchy and unlink kernfs subtree (safe under
    // CGROUP_MUTEX: every cgroupfs store breaks active protection before
    // taking CGROUP_MUTEX, and no show takes CGROUP_MUTEX).
    parent.remove_child(&mut hier, &child.name);
    kn.remove();

    Ok(())
}

/// Remove a child cgroup by name (for host unit tests not holding a kernfs
/// active reference).
#[cfg(test)]
pub fn cgroup_rmdir(parent: &Arc<Cgroup>, name: &[u8]) -> Result<(), KernelError> {
    let child_kn = {
        let _hier = CGROUP_MUTEX.lock();
        parent.lookup_child(name).ok_or(KernelError::NotFound)?.kn()
    };
    cgroup_destroy_kn(&child_kn, false)
}

// ============================================================================
// Helper functions for task integration (clone/exit)
// ============================================================================

/// A child admitted into its cgroup before it exists (Linux
/// cgroup_can_fork .. cgroup_post_fork / cgroup_cancel_fork): the
/// controllers' charges are held; dropping it (the fork failed) gives
/// them back, `post_fork` makes the child a member
pub struct ForkCg {
    cg: Arc<Cgroup>,
    /// The controllers whose `can_fork` admitted it
    charged: Vec<ControllerType>,
    /// CGROUP_THREADGROUP_RWSEM, shared, until post_fork (Linux
    /// cgroup_threadgroup_change_begin in cgroup_css_set_fork); dropped
    /// after the charges are given back
    _tg: crate::sync::RwSemReadGuard<'static, ()>,
    /// CLONE_INTO_CGROUP: CGROUP_MUTEX until post_fork (Linux
    /// cgroup_css_set_fork .. cgroup_css_set_put_fork), released last
    _lock: Option<crate::sync::MutexGuard<'static, CgroupHierarchy>>,
}

/// Admit a new task into its cgroup (Linux cgroup_css_set_fork +
/// cgroup_can_fork): `into`, the CLONE_INTO_CGROUP one, which is locked
/// and must not be dead (ENODEV), else the parent's, read under
/// CGROUP_THREADGROUP_RWSEM so no migration moves the parent in between;
/// every enabled controller's `can_fork`, undone if a later one
/// refuses. None when the parent is in no cgroup.
pub fn can_fork(into: Option<Arc<Cgroup>>) -> Result<Option<ForkCg>, KernelError> {
    let lock = into.is_some().then(|| CGROUP_MUTEX.lock());
    let tg = CGROUP_THREADGROUP_RWSEM.read();
    let cg = match into {
        Some(cg) if cg.is_dead() => return Err(KernelError::NoDevice),
        Some(cg) => cg,
        None => match get_task_cgroup(&crate::task::current::current()) {
            Some(cg) => cg,
            None => return Ok(None),
        },
    };
    let mut fc = ForkCg {
        cg: cg.clone(),
        charged: Vec::new(),
        _tg: tg,
        _lock: lock,
    };
    for controller in cg.enabled_controllers() {
        if let Some(css) = cg.css(controller)
            && let Some(ops) = CGROUP_ROOT.get_controller(controller)
        {
            ops.can_fork(&css)?;
            fc.charged.push(controller);
        }
    }
    Ok(Some(fc))
}

impl ForkCg {
    /// The child exists: it joins the cgroup, keeping the charges
    /// (Linux cgroup_post_fork)
    pub fn post_fork(mut self, child: &Task) {
        self.charged.clear();
        self.cg.add_task(child);
        set_task_cgroup(child, self.cg.clone());
    }
}

impl Drop for ForkCg {
    /// Linux cgroup_cancel_fork
    fn drop(&mut self) {
        for &controller in &self.charged {
            if let Some(css) = self.cg.css(controller)
                && let Some(ops) = CGROUP_ROOT.get_controller(controller)
            {
                ops.cancel_fork(&css);
            }
        }
    }
}
