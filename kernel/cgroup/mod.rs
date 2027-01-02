//! Control Groups (cgroups) v2 implementation
//!
//! Cgroups provide a mechanism for organizing processes into hierarchical groups
//! and applying resource limits and accounting to those groups.
//!
//! This implementation follows the Linux cgroup v2 (unified hierarchy) model:
//! - Single unified hierarchy with no-internal-processes enforcement on
//!   non-root cgroups
//! - Effective-CSS inheritance for all controllers
//! - `pids` charges held across zombie exit until task reap (`release_task`)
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
//! - `memory`: Memory usage limits and accounting (`mm/memcontrol.rs`)
//! - `freezer`, `cpu`, `io`: `cgroup.freeze`, CPU bandwidth and weights,
//!   and block I/O limits are stored and read back; nothing freezes or
//!   throttles a task by them (BUGS.md, "cgroup controller application gaps")

use crate::fs::filesystems::kernfs::{KNode, KernfsRoot};
use crate::sync::RwSem;
use crate::sync::SpinRwLock;
use crate::util::kalloc::{arc_nofail, try_arc};
use crate::util::kmem::{KVec, TryReserveExt};
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::task::{Pid, Task};
use crate::util::error::KernelError;

pub mod subsys;

pub mod cgroupfs;

// Re-export controller modules
mod cpu;
mod freezer;
pub mod io;
mod pids;

pub(crate) use pids::PidsState;
pub use subsys::{CgroupSubsysOps, ControllerType, CssPrivate};

/// Monotonic cgroup ID generator (eliminates raw-pointer ABA in `path_from`
/// and `is_descendant` when a dead cgroup's memory is recycled).
static NEXT_CGROUP_ID: AtomicU64 = AtomicU64::new(1);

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
    /// Monotonic unique ID (never reused)
    pub id: u64,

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
    /// ancestors[0] = (root.id, root), ancestors[level-1] = (parent.id, parent);
    /// fixed at creation (Linux cgrp->ancestors[], allocated with the cgroup)
    ancestors: alloc::boxed::Box<[(u64, Weak<Cgroup>)]>,

    /// Per-controller subsystem state indexed by `ControllerType::idx()`
    /// Only populated for controllers enabled directly on this cgroup
    subsys: RwSem<[Option<Arc<CgroupSubsysState>>; ControllerType::COUNT]>,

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

    /// Total live descendant cgroups in this subtree (Linux
    /// `cgrp->nr_descendants`), updated atomically on mkdir/rmdir.
    nr_descendants: AtomicU64,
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
        // cgroup_create fills cgrp->ancestors[] once); exact capacity avoids
        // infallible shrink reallocation in `into_boxed_slice()`.
        let mut ancestors = Vec::new();
        if let Some(p) = parent {
            ancestors.ktry_reserve_exact(p.ancestors.len() + 1)?;
            for (id, a) in p.ancestors.iter() {
                ancestors.push((*id, a.clone()));
            }
            ancestors.push((p.id, Arc::downgrade(p)));
        }
        let ancestors = ancestors.into_boxed_slice();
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
        ancestors: alloc::boxed::Box<[(u64, Weak<Cgroup>)]>,
    ) -> Self {
        let id = NEXT_CGROUP_ID.fetch_add(1, Ordering::Relaxed);
        let level = parent.map(|p| p.level + 1).unwrap_or(0);

        Self {
            id,
            name,
            parent: parent.map(Arc::downgrade),
            children: RwSem::new(BTreeMap::new()),
            level,
            ancestors,
            subsys: RwSem::new([const { None }; ControllerType::COUNT]),
            tasks: SpinRwLock::new(crate::util::list::List::new()),
            dead: AtomicBool::new(false),
            subtree_control: AtomicU64::new(0),
            frozen: AtomicBool::new(false),
            kn: spin::Once::new(),
            events_kn: spin::Once::new(),
            subtree_tasks: AtomicU64::new(0),
            nr_descendants: AtomicU64::new(0),
        }
    }

    /// Attach this cgroup's directory `KNode` (once, at creation).
    fn set_kn(&self, kn: Arc<KNode>) {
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
    fn notify_events(&self) {
        if let Some(kn) = self.events_kn.get() {
            kn.notify();
        }
    }

    /// True if this cgroup or any descendant has live tasks (Linux
    /// `cgroup_is_populated`).
    pub fn is_populated(&self) -> bool {
        self.subtree_tasks.load(Ordering::Acquire) > 0
    }

    /// Total live descendant cgroups in this subtree (Linux
    /// `cgrp->nr_descendants`), O(1) lock-free.
    pub fn nr_descendants(&self) -> u64 {
        self.nr_descendants.load(Ordering::Acquire)
    }

    /// True if this cgroup has direct live member tasks.
    pub(crate) fn has_tasks(&self) -> bool {
        !self.tasks.read().is_empty()
    }

    /// Get parent cgroup
    pub fn parent(&self) -> Option<Arc<Cgroup>> {
        self.parent.as_ref().and_then(Weak::upgrade)
    }

    /// Lookup child by name
    pub fn lookup_child(&self, name: &[u8]) -> Option<Arc<Cgroup>> {
        self.children.read().get(name).cloned()
    }

    /// Collect direct child cgroups fallibly.
    pub(crate) fn try_children(&self) -> Result<KVec<Arc<Cgroup>>, KernelError> {
        let guard = self.children.read();
        let mut out = KVec::try_with_capacity(guard.len())?;
        for c in guard.values() {
            out.try_push(c.clone())?;
        }
        Ok(out)
    }

    /// Collect `self` and all live descendant cgroups iteratively (fallible,
    /// thread context under `CGROUP_MUTEX`).
    pub(crate) fn collect_subtree(self: &Arc<Self>) -> Result<KVec<Arc<Cgroup>>, KernelError> {
        let mut out = KVec::new();
        out.try_push(self.clone())?;
        let mut idx = 0usize;
        while idx < out.len() {
            let cur = out[idx].clone();
            idx += 1;
            let kids = cur.try_children()?;
            for k in kids.into_vec() {
                out.try_push(k)?;
            }
            if idx & 0xff == 0 {
                crate::task::sched::cond_resched();
            }
        }
        Ok(out)
    }

    /// Adjust `nr_descendants` on `self` and all ancestors by +1 or -1.
    fn bump_descendants(&self, inc: bool) {
        let step = |cg: &Cgroup| {
            if inc {
                cg.nr_descendants.fetch_add(1, Ordering::AcqRel);
            } else {
                cg.nr_descendants.fetch_sub(1, Ordering::AcqRel);
            }
        };
        step(self);
        for (_, a) in self.ancestors.iter() {
            if let Some(anc) = a.upgrade() {
                step(&anc);
            }
        }
    }

    /// Add a child cgroup (under `CGROUP_MUTEX`)
    fn add_child(
        &self,
        _hier: &mut CgroupHierarchy,
        child: Arc<Cgroup>,
    ) -> Result<(), KernelError> {
        let mut name = Vec::new();
        name.ktry_reserve_exact(child.name.len())?;
        name.extend_from_slice(&child.name);
        let mut children = self.children.write();
        if children.contains_key(&name) {
            return Err(KernelError::AlreadyExists);
        }
        children.insert(name, child);
        drop(children);
        self.bump_descendants(true);
        Ok(())
    }

    /// Remove a child cgroup (under `CGROUP_MUTEX`)
    pub fn remove_child(&self, _hier: &mut CgroupHierarchy, name: &[u8]) -> Option<Arc<Cgroup>> {
        let removed = self.children.write().remove(name);
        if removed.is_some() {
            self.bump_descendants(false);
        }
        removed
    }

    /// Get CSS enabled directly on this cgroup (if any)
    pub fn css(&self, controller: ControllerType) -> Option<Arc<CgroupSubsysState>> {
        self.subsys.read()[controller.idx()].clone()
    }

    /// Effective CSS for `controller`: this cgroup's own CSS if enabled, else
    /// the nearest ancestor's CSS (Linux `cgroup_e_css`).
    pub fn effective_css(&self, controller: ControllerType) -> Option<Arc<CgroupSubsysState>> {
        if let Some(css) = self.css(controller) {
            return Some(css);
        }
        for (_, a) in self.ancestors.iter().rev() {
            if let Some(anc) = a.upgrade()
                && let Some(css) = anc.css(controller)
            {
                return Some(css);
            }
        }
        None
    }

    /// Set CSS for a controller (under `CGROUP_MUTEX`).
    pub fn set_css(
        &self,
        _hier: &mut CgroupHierarchy,
        controller: ControllerType,
        css: Arc<CgroupSubsysState>,
    ) {
        self.subsys.write()[controller.idx()] = Some(css);
    }

    /// Remove CSS for a controller (under `CGROUP_MUTEX`).
    pub fn remove_css(
        &self,
        _hier: &mut CgroupHierarchy,
        controller: ControllerType,
    ) -> Option<Arc<CgroupSubsysState>> {
        self.subsys.write()[controller.idx()].take()
    }

    /// Effective CSS and operations for all 5 controllers (fixed array, zero
    /// heap allocation; read before taking any spin lock).
    fn effective_css_ops(&self) -> CssOps {
        let mut out: CssOps = [const { None }; ControllerType::COUNT];
        for ctrl in CGROUP_ROOT.registered_controllers() {
            if let Some(css) = self.effective_css(ctrl) {
                out[ctrl.idx()] = Some((css, CGROUP_ROOT.get_controller(ctrl)));
            }
        }
        out
    }

    /// Nearest common ancestor of `a` and `b` in the unified hierarchy.
    pub(crate) fn common_ancestor(a: &Arc<Cgroup>, b: &Arc<Cgroup>) -> Arc<Cgroup> {
        if a.id == b.id {
            return a.clone();
        }
        let max_l = a.level.min(b.level);
        let mut common_level = 0u32;
        for l in 0..=max_l {
            if a.id_at_level(l) == b.id_at_level(l) {
                common_level = l;
            } else {
                break;
            }
        }
        if common_level == a.level {
            a.clone()
        } else if common_level == b.level {
            b.clone()
        } else {
            a.ancestors
                .get(common_level as usize)
                .and_then(|(_, w)| w.upgrade())
                .unwrap_or_else(|| {
                    CGROUP_ROOT
                        .root_cgroup()
                        .expect("cgroup: root cgroup initialized")
                })
        }
    }

    /// Update `subtree_tasks` on `self` and all ancestors by +1 (`inc = true`)
    /// or -1 (`inc = false`), returning `(notify_self, ancestor_mask, overflow)`
    /// for 0↔1 populated transitions without allocating. Called OUTSIDE
    /// `self.tasks` and `Task.cgroup` so upgraded `Arc<Cgroup>`s never drop
    /// under a spinlock.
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
        for (i, (_, a)) in self.ancestors.iter().enumerate() {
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
    /// [`Self::update_populated_counts`], called with NO spinlocks held.
    fn flush_populated_notify(&self, notify_self: bool, mask: u64, overflow: bool) {
        if notify_self {
            self.notify_events();
        }
        if mask != 0 || overflow {
            for (i, (_, a)) in self.ancestors.iter().enumerate() {
                if ((i < 64 && (mask & (1u64 << i)) != 0) || (i >= 64 && overflow))
                    && let Some(anc) = a.upgrade()
                {
                    anc.notify_events();
                }
            }
        }
    }

    /// Link `t` into `self.tasks` under the spinlock only; returns `true` if
    /// `t` was newly linked.
    fn link_task_locked(&self, t: &Task) -> bool {
        let mut tasks = self.tasks.write();
        if !t.cg_node.is_linked() {
            // SAFETY: the task stays live while linked: it leaves when it
            // exits (detach_task) or, at the latest, is freed (its Drop)
            unsafe { tasks.push_back(t) };
            true
        } else {
            false
        }
    }

    /// Unlink `t` from `self.tasks` under the spinlock only; returns `true` if
    /// `t` was unlinked.
    fn unlink_task_locked(&self, t: &Task) -> bool {
        let mut tasks = self.tasks.write();
        if t.cg_node.is_linked() {
            // SAFETY: a task's node is only ever on the list of the
            // cgroup its `Task.cgroup` names, which the callers pass
            unsafe { tasks.remove(t) };
            true
        } else {
            false
        }
    }

    /// Add task `t` to this cgroup (must be called with NO spinlocks held).
    pub(crate) fn add_task(&self, t: &Task) {
        if self.link_task_locked(t) {
            let (ns, mask, ov) = self.update_populated_counts(true);
            self.flush_populated_notify(ns, mask, ov);
        }
    }

    /// Remove task `t` from this cgroup (must be called with NO spinlocks held).
    pub(crate) fn remove_task(&self, t: &Task) {
        if self.unlink_task_locked(t) {
            let (ns, mask, ov) = self.update_populated_counts(false);
            self.flush_populated_notify(ns, mask, ov);
        }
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
        let mut slack = 16usize;
        loop {
            let n = self.tasks.read().len().saturating_add(slack);
            let mut v = Vec::new();
            v.ktry_reserve(n)?;
            let tasks = self.tasks.read();
            if tasks.len() > v.capacity() {
                drop(tasks);
                slack = slack.saturating_mul(2).min(4096);
                crate::task::sched::cond_resched();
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
    /// compares monotonic IDs without taking references (safe under spinlocks
    /// and immune to raw-pointer ABA).
    fn is_descendant(&self, anc: &Cgroup) -> bool {
        self.id == anc.id
            || self
                .ancestors
                .get(anc.level as usize)
                .is_some_and(|&(id, _)| id == anc.id)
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
        for (_, a) in self.ancestors.iter().rev() {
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
    pub fn set_frozen(&self, freeze: bool) -> Result<(), KernelError> {
        let mut stack = self.try_children()?;
        let prev = self.frozen.swap(freeze, Ordering::AcqRel);
        if prev == freeze {
            return Ok(());
        }
        let ancestor_frozen = self.ancestors.iter().any(|(_, a)| {
            a.upgrade()
                .is_some_and(|p| p.frozen.load(Ordering::Acquire))
        });
        if ancestor_frozen {
            return Ok(());
        }
        self.notify_events();
        let mut steps = 0u32;
        while let Some(child) = stack.pop() {
            if child.self_frozen() {
                continue;
            }
            child.notify_events();
            if let Ok(kids) = child.try_children() {
                for k in kids.into_vec() {
                    let _ = stack.try_push(k);
                }
            }
            steps = steps.wrapping_add(1);
            if steps & 0xff == 0 {
                crate::task::sched::cond_resched();
            }
        }
        Ok(())
    }

    /// The full path of this cgroup, its names' bytes as they are
    pub fn path(&self) -> Vec<u8> {
        if self.level == 0 {
            return Vec::from(b"/".as_slice());
        }
        let mut path = Vec::new();
        for (_, a) in self.ancestors.iter() {
            if let Some(cg) = a.upgrade()
                && cg.level > 0
            {
                if path.ktry_reserve(1 + cg.name.len()).is_err() {
                    return Vec::new();
                }
                path.push(b'/');
                path.extend_from_slice(&cg.name);
            }
        }
        if path.ktry_reserve(1 + self.name.len()).is_err() {
            return Vec::new();
        }
        path.push(b'/');
        path.extend_from_slice(&self.name);
        path
    }

    /// Monotonic ID of this cgroup or its ancestor at `level` (0 if out of range)
    fn id_at_level(&self, level: u32) -> u64 {
        if level == self.level {
            self.id
        } else {
            self.ancestors.get(level as usize).map_or(0, |&(id, _)| id)
        }
    }

    /// The path to this cgroup from `from` (Linux kernfs_path_from_node,
    /// as cgroup_path_ns uses it): "/" for `from` itself, else "/.." for
    /// each level from `from` up to their common ancestor, then "/name"
    /// for each level down to this one
    pub fn path_from(&self, from: &Cgroup) -> Vec<u8> {
        if self.id == from.id {
            return Vec::from(b"/".as_slice());
        }
        let common = (0..=self.level.min(from.level))
            .take_while(|&l| {
                let a = self.id_at_level(l);
                a != 0 && a == from.id_at_level(l)
            })
            .last();
        // Different hierarchies: the full path
        let Some(common) = common else {
            return self.path();
        };
        // The ancestors below the common one, nearest first
        let mut up = KVec::new();
        let mut cur = self.parent();
        while let Some(c) = cur.filter(|c| c.level > common) {
            cur = c.parent();
            if up.try_push(c).is_err() {
                return Vec::new();
            }
        }
        let mut p = Vec::new();
        let dots = (from.level - common) as usize;
        if p.ktry_reserve(dots.saturating_mul(3)).is_err() {
            return Vec::new();
        }
        for _ in 0..dots {
            p.extend_from_slice(b"/..");
        }
        for c in up.iter().rev() {
            if p.ktry_reserve(1 + c.name.len()).is_err() {
                return Vec::new();
            }
            p.push(b'/');
            p.extend_from_slice(&c.name);
        }
        if common < self.level {
            if p.ktry_reserve(1 + self.name.len()).is_err() {
                return Vec::new();
            }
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
    fn set_root_cgroup(&self, cg: Arc<Cgroup>) {
        self.root_cgrp.call_once(|| cg);
    }

    /// Get the shared kernfs root for cgroup2 (lock-free after boot init)
    pub fn kernfs_root(&self) -> Option<Arc<KernfsRoot>> {
        self.kf_root.get().cloned()
    }

    /// Set the shared kernfs root (once at early boot)
    fn set_kernfs_root(&self, kf_root: Arc<KernfsRoot>) {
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
    pub fn get_controller(&self, controller: ControllerType) -> &'static dyn CgroupSubsysOps {
        controller_ops(controller)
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
pub static CGROUP_ROOT: CgroupRoot = CgroupRoot::new();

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
fn set_task_cgroup(t: &Task, cgroup: Arc<Cgroup>) {
    let old = t.cgroup.lock().replace(cgroup);
    drop(old);
}

/// The default hierarchy's root cgroup and shared kernfs root (Linux
/// `cgroup_init_early`: `init_cgroup_root` of `cgrp_dfl_root`, which the
/// initial cgroup namespace points at), once at boot before anything reaches a
/// cgroup; every cgroup2 mount shows this one hierarchy.
pub fn cgroup_init_early() {
    let root = &CGROUP_ROOT;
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
    let root = &CGROUP_ROOT;
    let root_cg = root
        .root_cgroup()
        .expect("cgroup: cgroup_init_early runs first");
    let mut hier = CGROUP_MUTEX.lock();

    // Initialize CSS and kernfs control files for root cgroup for each controller
    for controller in root.registered_controllers() {
        if root_cg.css(controller).is_some() {
            continue;
        }
        if let Ok(private) = root.get_controller(controller).css_alloc(None)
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

/// Check DAC write permission on a cgroupfs `KNode` for `cred`.
fn knode_may_write(kn: &KNode, cred: &crate::task::Cred) -> bool {
    let (uid, gid, perm) = kn.dac_attrs();
    crate::fs::dac::permission_ids(cred, uid, gid, perm, kn.is_dir(), crate::fs::dac::MAY_WRITE)
        .is_ok()
}

/// Check write permission on `cg`'s directory and its `cgroup.procs` file.
fn cgroup_may_write_procs(cg: &Cgroup, cred: &crate::task::Cred) -> bool {
    let dir = cg.kn();
    if !knode_may_write(&dir, cred) {
        return false;
    }
    dir.find(b"cgroup.procs")
        .is_some_and(|p| knode_may_write(&p, cred))
}

/// Delegation boundary check (Linux `cgroup_attach_permissions`): requires
/// write permission on the common ancestor of `src` and `dst`, and (when
/// `check_dst` is true, i.e., `CLONE_INTO_CGROUP`) on `dst` itself.
fn cgroup_attach_permissions(
    src: &Arc<Cgroup>,
    dst: &Arc<Cgroup>,
    check_dst: bool,
) -> Result<(), KernelError> {
    let cur = crate::task::current::current();
    let cred = cur.cred();
    if check_dst && !cgroup_may_write_procs(dst, &cred) {
        return Err(KernelError::PermissionDenied);
    }
    if src.id != dst.id {
        let common = Cgroup::common_ancestor(src, dst);
        if !cgroup_may_write_procs(&common, &cred) {
            return Err(KernelError::PermissionDenied);
        }
    }
    Ok(())
}

/// Target-task credential check for `cgroup.procs` writes (Linux
/// `cgroup_procs_write_permission`): caller must have `CAP_SYS_ADMIN` or
/// `cred.euid == target.uid || cred.euid == target.suid`, and pass
/// `cgroup_attach_permissions`.
fn cgroup_procs_write_permission(
    target_task: &Task,
    src: &Arc<Cgroup>,
    dst: &Arc<Cgroup>,
) -> Result<(), KernelError> {
    if target_task.has_flag(crate::task::pf::KTHREAD) {
        return Err(KernelError::InvalidArgument);
    }
    let cur = crate::task::current::current();
    let cred = cur.cred();
    let tcred = target_task.cred();
    let may_target = cred.has_cap(crate::task::CAP_SYS_ADMIN)
        || cred.euid == tcred.uid
        || cred.euid == tcred.suid;
    if !may_target {
        return Err(KernelError::PermissionDenied);
    }
    cgroup_attach_permissions(src, dst, false)
}

/// Move the process `pid` names into `target` (Linux cgroup_migrate,
/// under CGROUP_MUTEX and CGROUP_THREADGROUP_RWSEM write): checks target
/// credentials, delegation boundary, no-internal-processes rule, and every
/// controller's `can_attach` before moving any thread.
pub fn migrate_thread_group(
    _hier: &CgroupHierarchy,
    _tg: &crate::sync::RwSemWriteGuard<'_, ()>,
    target: &Arc<Cgroup>,
    pid: Pid,
) -> Result<(), KernelError> {
    let threads = thread_group(pid)?;
    let Some(first) = threads.first() else {
        return Err(KernelError::NoProcess);
    };
    let root_cg = CGROUP_ROOT
        .root_cgroup()
        .expect("cgroup: root cgroup initialized");
    let src_cg = get_task_cgroup(first).unwrap_or(root_cg);
    cgroup_procs_write_permission(first, &src_cg, target)?;
    // Linux cgroup_migrate_vet_dst: non-root cgroups with subtree_control != 0
    // cannot hold internal processes.
    if target.parent().is_some() && target.subtree_control_mask() != 0 {
        return Err(KernelError::Busy);
    }
    let to = target.effective_css_ops();
    for t in &threads {
        if t.has_flag(crate::task::pf::KTHREAD) {
            return Err(KernelError::InvalidArgument);
        }
        for (css, ops) in to.iter().flatten() {
            ops.can_attach(css, t.tid() as Pid)?;
        }
    }
    // The source cgroup's effective controllers, cached per distinct source
    let mut from: Option<(Arc<Cgroup>, CssOps)> = None;
    for (idx, t) in threads.iter().enumerate() {
        migrate_one(target, &to, t, &mut from);
        if (idx + 1) & 0xff == 0 {
            crate::task::sched::cond_resched();
        }
    }
    Ok(())
}

/// A cgroup's effective controllers with their operations (fixed array, zero
/// heap allocation).
type CssOps =
    [Option<(Arc<CgroupSubsysState>, &'static dyn CgroupSubsysOps)>; ControllerType::COUNT];

/// Thread `t`'s move (Linux cgroup_migrate_execute for one task) to `target`,
/// whose effective controllers are `to`. Attaches destination and updates
/// destination populated/pids counts BEFORE detaching source so shared
/// ancestors never see transient dips or spurious `cgroup.events` wakeups.
/// Holds `Task.cgroup` only around the pointer swap and intrusive list move
/// (never calling `notify_events` or dropping `Arc<Cgroup>` under spinlocks).
fn migrate_one(
    target: &Arc<Cgroup>,
    to: &CssOps,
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
        *cache = Some((o.clone(), o.effective_css_ops()));
    }
    let empty: CssOps = [const { None }; ControllerType::COUNT];
    let from: &CssOps = match (&old, cache.as_ref()) {
        (Some(_), Some((_, ops))) => ops,
        _ => &empty,
    };

    let (prev, unlinked, linked) = {
        let mut slot = t.cgroup.lock();
        if t.has_flag(crate::task::pf::EXITING) {
            return;
        }
        let prev = slot.replace(target.clone());
        let unlinked = prev
            .as_ref()
            .is_some_and(|old_cg| old_cg.unlink_task_locked(t));
        let linked = target.link_task_locked(t);
        (prev, unlinked, linked)
    };

    // Outside Task.cgroup and Cgroup.tasks (still under CGROUP_THREADGROUP_RWSEM
    // write): charge destination before uncharging source so common ancestors
    // never dip transiently.
    let pid = t.tid() as Pid;
    let new_pids = to[ControllerType::Pids.idx()]
        .as_ref()
        .and_then(|(css, _)| css.private_as::<PidsState>())
        .filter(|p| !p.is_root());
    let old_pids = t.pids_charge.lock().clone();
    let pids_same = match (&old_pids, &new_pids) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    };
    if !pids_same {
        if let Some(ref np) = new_pids {
            np.charge();
        }
        let replaced = {
            let mut slot = t.pids_charge.lock();
            core::mem::replace(&mut *slot, new_pids)
        };
        if let Some(op) = replaced {
            op.uncharge();
        }
    }
    drop(old_pids);

    for idx in 0..ControllerType::COUNT {
        if idx == ControllerType::Pids.idx() {
            continue;
        }
        match (&from[idx], &to[idx]) {
            (Some((f_css, _)), Some((t_css, _))) if Arc::ptr_eq(f_css, t_css) => {}
            (f, dst) => {
                if let Some((t_css, ops)) = dst {
                    ops.attach(t_css, pid);
                }
                if let Some((f_css, ops)) = f {
                    ops.detach(f_css, pid);
                }
            }
        }
    }

    // Increment destination populated counts BEFORE decrementing source so
    // common ancestors never flip 1 -> 0 -> 1.
    let add_notify = linked.then(|| target.update_populated_counts(true));
    let rem_notify = if unlinked {
        prev.as_ref()
            .map(|old_cg| old_cg.update_populated_counts(false))
    } else {
        None
    };
    if let Some((ns, mask, ov)) = add_notify {
        target.flush_populated_notify(ns, mask, ov);
    }
    if let (Some(old_cg), Some((ns, mask, ov))) = (&prev, rem_notify) {
        old_cg.flush_populated_notify(ns, mask, ov);
    }
    drop(prev);
}

/// Detach the exiting task `t` from its cgroup (Linux cgroup_exit):
/// from exit_current while it still runs, before it is a zombie, so no
/// reap can remove it from the task list first. Note: `pids` charges stay
/// attached on `t.pids_charge` until [`release_task`] at reap time.
pub fn detach_task(t: &Task) {
    let _tg = CGROUP_THREADGROUP_RWSEM.read();
    let pid = t.tid();
    let (cg, unlinked) = {
        let mut slot = t.cgroup.lock();
        match slot.take() {
            Some(cg) => {
                let unlinked = cg.unlink_task_locked(t);
                (Some(cg), unlinked)
            }
            None => (None, false),
        }
    };
    if let Some(cg) = cg {
        for (css, ops) in cg.effective_css_ops().iter().flatten() {
            ops.exit(css, pid);
        }
        if unlinked {
            let (ns, mask, ov) = cg.update_populated_counts(false);
            cg.flush_populated_notify(ns, mask, ov);
        }
    }
}

/// Release a reaped task's `pids` charge (Linux `pids_release` called from
/// `release_task`). Safe outside `TASKLIST` (only touches leaf `Task.pids_charge`
/// and lock-free atomic counters).
pub fn release_task(t: &Task) {
    let charge = t.pids_charge.lock().take();
    if let Some(p) = charge {
        p.uncharge();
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
fn thread_group(pid: Pid) -> Result<Vec<crate::task::tasklist::TaskRef>, KernelError> {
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
    let root = &CGROUP_ROOT;

    // Check if name already exists
    if parent.lookup_child(name).is_some() {
        return Err(KernelError::AlreadyExists);
    }

    // Create new cgroup and its kernfs directory node owned by the creator's
    // `fsuid`/`fsgid` (Linux `cgroup_kn_set_ugid`).
    let mut name_vec = Vec::new();
    name_vec.ktry_reserve_exact(name.len())?;
    name_vec.extend_from_slice(name);
    let new_cg = Cgroup::new(&mut hier, name_vec, Some(parent))?;
    let priv_data: Arc<dyn core::any::Any + Send + Sync> =
        try_arc(cgroupfs::CgDirPriv::new(&new_cg))?;
    let (uid, gid) = cgroupfs::cgroup_kn_creator_ugid();
    let child_kn = parent
        .kn()
        .create_dir_priv(name, mode, uid, gid, priv_data)?;
    new_cg.set_kn(child_kn.clone());

    // Populate core files and enabled controller CSS + files. Track created
    // CSSs in a fixed array so any partial failure unwinds via `css_free` and
    // `child_kn.remove()` without allocating.
    let mut created: [Option<(&'static dyn CgroupSubsysOps, Arc<CgroupSubsysState>)>;
        ControllerType::COUNT] = [const { None }; ControllerType::COUNT];
    let mut n_created = 0usize;
    let res: Result<(), KernelError> = (|| {
        cgroupfs::populate_core_files(&new_cg)?;
        for controller in root.registered_controllers() {
            if parent.subtree_control_enabled(controller) {
                let ops = root.get_controller(controller);
                let parent_css = parent.effective_css(controller);
                let private = ops.css_alloc(parent_css.as_ref())?;
                let css = CgroupSubsysState::new(&new_cg, Some(private))?;
                if controller == ControllerType::Memory {
                    crate::mm::memcontrol::bind_cgroup(&css, &new_cg);
                }
                new_cg.set_css(&mut hier, controller, css.clone());
                created[n_created] = Some((ops, css));
                n_created += 1;
                cgroupfs::populate_subsys_files(&new_cg, controller)?;
            }
        }
        parent.add_child(&mut hier, new_cg.clone())
    })();
    if let Err(e) = res {
        child_kn.remove();
        for entry in created[..n_created].iter_mut().rev() {
            if let Some((ops, css)) = entry.take() {
                ops.css_free(&css);
            }
        }
        return Err(e);
    }

    Ok(new_cg)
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
    let root = &CGROUP_ROOT;
    for controller in root.registered_controllers() {
        if let Some(css) = child.remove_css(&mut hier, controller) {
            root.get_controller(controller).css_free(&css);
        }
    }

    // Remove from parent hierarchy and unlink kernfs subtree (safe under
    // CGROUP_MUTEX: every cgroupfs store breaks active protection before
    // taking CGROUP_MUTEX, and no show takes CGROUP_MUTEX).
    parent.remove_child(&mut hier, &child.name);
    kn.remove();

    Ok(())
}

// Helper functions for task integration (clone/exit)

/// A child admitted into its cgroup before it exists (Linux
/// cgroup_can_fork .. cgroup_post_fork / cgroup_cancel_fork): the
/// controllers' charges are held; dropping it (the fork failed) gives
/// them back, `post_fork` makes the child a member. Zero heap allocations.
pub struct ForkCg {
    cg: Arc<Cgroup>,
    /// Exact `PidsState` charged by `can_fork` (installed onto `child.pids_charge`
    /// in `post_fork`, or uncharged on `Drop` if fork fails).
    pids_charge: Option<Arc<PidsState>>,
    /// Other controllers whose `can_fork` admitted it (exact CSS charged).
    charged: [Option<(ControllerType, Arc<CgroupSubsysState>)>; ControllerType::COUNT],
    /// CGROUP_THREADGROUP_RWSEM, shared, until post_fork (Linux
    /// cgroup_threadgroup_change_begin in cgroup_css_set_fork); dropped
    /// after the charges are given back
    _tg: crate::sync::RwSemReadGuard<'static, ()>,
    /// CLONE_INTO_CGROUP: CGROUP_MUTEX until post_fork (Linux
    /// cgroup_css_set_fork .. cgroup_css_set_put_fork), released last
    _lock: Option<crate::sync::MutexGuard<'static, CgroupHierarchy>>,
}

/// Admit a boot/UMH task into the root cgroup (no limits charged on root).
pub fn can_fork_root() -> Option<ForkCg> {
    let root = CGROUP_ROOT.root_cgroup()?;
    let tg = CGROUP_THREADGROUP_RWSEM.read();
    Some(ForkCg {
        cg: root,
        pids_charge: None,
        charged: [const { None }; ControllerType::COUNT],
        _tg: tg,
        _lock: None,
    })
}

/// Admit a new task into its cgroup (Linux cgroup_css_set_fork +
/// cgroup_can_fork): `into`, the CLONE_INTO_CGROUP one, which is locked,
/// permission-checked, vetted for no-internal-processes (`EBUSY`) and
/// `CLONE_THREAD` domain rules (`EOPNOTSUPP`), and must not be dead
/// (`ENOENT`), else the parent's, read under `CGROUP_THREADGROUP_RWSEM`.
pub fn can_fork(into: Option<Arc<Cgroup>>, is_thread: bool) -> Result<Option<ForkCg>, KernelError> {
    let lock = into.is_some().then(|| CGROUP_MUTEX.lock());
    let tg = CGROUP_THREADGROUP_RWSEM.read();
    let cur_cg = get_task_cgroup(&crate::task::current::current());
    let cg = match into {
        Some(cg) => {
            if cg.is_dead() {
                return Err(KernelError::NotFound);
            }
            let src = cur_cg.unwrap_or_else(|| {
                CGROUP_ROOT
                    .root_cgroup()
                    .expect("cgroup: root cgroup initialized")
            });
            if is_thread && src.id != cg.id {
                return Err(KernelError::OperationNotSupported);
            }
            cgroup_attach_permissions(&src, &cg, true)?;
            if cg.parent().is_some() && cg.subtree_control_mask() != 0 {
                return Err(KernelError::Busy);
            }
            cg
        }
        None => match cur_cg {
            Some(cg) => cg,
            None => return Ok(None),
        },
    };
    let mut fc = ForkCg {
        cg: cg.clone(),
        pids_charge: None,
        charged: [const { None }; ControllerType::COUNT],
        _tg: tg,
        _lock: lock,
    };
    for controller in CGROUP_ROOT.registered_controllers() {
        let Some(css) = cg.effective_css(controller) else {
            continue;
        };
        if controller == ControllerType::Pids {
            if let Some(st) = css.private_as::<PidsState>()
                && !st.is_root()
            {
                st.try_charge().map_err(|over| {
                    over.record_max_event();
                    KernelError::WouldBlock
                })?;
                fc.pids_charge = Some(st);
            }
        } else {
            CGROUP_ROOT.get_controller(controller).can_fork(&css)?;
            fc.charged[controller.idx()] = Some((controller, css));
        }
    }
    Ok(Some(fc))
}

impl ForkCg {
    /// The child exists: install its `pids_charge` and `Task.cgroup` BEFORE
    /// linking it into `cg.tasks` (Linux cgroup_post_fork), keeping all charges.
    pub fn post_fork(mut self, child: &Task) {
        if let Some(p) = self.pids_charge.take() {
            let old = child.pids_charge.lock().replace(p);
            drop(old);
        }
        for slot in &mut self.charged {
            *slot = None;
        }
        set_task_cgroup(child, self.cg.clone());
        self.cg.add_task(child);
    }
}

impl Drop for ForkCg {
    /// Linux cgroup_cancel_fork
    fn drop(&mut self) {
        if let Some(p) = self.pids_charge.take() {
            p.uncharge();
        }
        for slot in &mut self.charged {
            if let Some((controller, css)) = slot.take() {
                CGROUP_ROOT.get_controller(controller).cancel_fork(&css);
            }
        }
    }
}
