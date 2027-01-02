//! Cgroupfs - cgroup v2 virtual filesystem on `kernfs` (Linux `kernel/cgroup/cgroup.c`)
//!
//! All cgroup2 mounts share one unified `kernfs` hierarchy (`CGROUP_ROOT.kernfs_root()`)
//! and one `SuperBlock` (keyed by `(KernfsRoot, ns = 0)` via `kernfs_get_tree`).
//! Each `Cgroup` owns its directory `KNode`, its core control file `KNode`s, and
//! the `KNode`s of its enabled controllers' files.
//!
//! - `mkdir`/`rmdir` run through `kernfs::SyscallOps` (`CGROUP_SYSCALL_OPS`).
//! - `CgroupNamespace` isolation sets `Mount.root` via `SuperOps::mount_root` ->
//!   `kernfs::vfs::kernfs_node_dentry(sb, &ns_root_cg.kn())` while sharing the
//!   same `SuperBlock`.
//! - `cgroup.events` notifications call `kernfs::KNode::notify` when `populated`
//!   or `frozen` flips 0↔1, waking pollers with `POLLPRI | POLLERR`.
//! - Writes to cgroupfs files break kernfs active protection before taking
//!   `CGROUP_MUTEX` (Linux `cgroup_kn_lock_live`), preventing AB-BA deadlocks
//!   with `KNode::remove` active-ref draining during `rmdir` and
//!   `cgroup.subtree_control` controller teardown.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;

use crate::cgroup::{
    CGROUP_MUTEX, CGROUP_ROOT, CGROUP_THREADGROUP_RWSEM, Cgroup, CgroupHierarchy, CgroupSubsysOps,
    CgroupSubsysState, ControllerType, cgroup_destroy_kn, cgroup_mkdir_mode,
};
use crate::fs::KernelError;
use crate::fs::dentry::{Dentry, DentryRef};
use crate::fs::filesystems::kernfs::{self, Attr, KNode, SyscallOps};
use crate::fs::inode::Inode;
use crate::fs::seq_file::SeqBuf;
use crate::fs::superblock::{FileSystemType, StatFs, SuperBlock, SuperOps, sb_flag_word};
use crate::task::Pid;
use crate::util::kalloc::try_arc;
use crate::util::kstrtox::kstrtoint;
use crate::util::string::{strim, until_nul};

/// Cgroup2 superblock magic (Linux `CGROUP2_SUPER_MAGIC`)
const CGROUP2_SUPER_MAGIC: u64 = 0x63677270;

/// Cgroup2 hierarchy mount flags (Linux `CGRP_ROOT_*`)
mod cgrp_flags {
    pub const NS_DELEGATE: u32 = 1 << 0;
    pub const FAVOR_DYNMODS: u32 = 1 << 1;
    pub const MEMORY_LOCAL_EVENTS: u32 = 1 << 2;
    pub const MEMORY_RECURSIVE_PROT: u32 = 1 << 3;
    pub const MEMORY_HUGETLB_ACCOUNTING: u32 = 1 << 4;
    pub const PIDS_LOCAL_EVENTS: u32 = 1 << 5;
}

/// Private data stored on each cgroup directory `KNode` (`KNode.priv_data`,
/// Linux `kn->priv`). Holds a `Weak<Cgroup>` so the `Cgroup -> Arc<KNode>`
/// ownership edge never forms a reference cycle.
pub(crate) struct CgDirPriv {
    cgroup: Weak<Cgroup>,
}

impl CgDirPriv {
    pub(crate) fn new(cg: &Arc<Cgroup>) -> Self {
        Self {
            cgroup: Arc::downgrade(cg),
        }
    }
}

/// Resolve the `Cgroup` behind a kernfs directory node, if it is a live cgroup
/// directory node.
pub(crate) fn cgroup_of_kn(kn: &KNode) -> Option<Arc<Cgroup>> {
    kn.priv_data::<CgDirPriv>()?.cgroup.upgrade()
}

/// Resolve the live `Cgroup` from a VFS inode (for `CLONE_INTO_CGROUP`, Linux
/// `cgroup_get_from_file`): `EBADF` if `inode` is not a cgroup2 directory,
/// `ENOENT` if the cgroup has been removed.
fn cgroup_from_inode(inode: &Inode) -> Result<Arc<Cgroup>, KernelError> {
    let kn = kernfs::vfs::knode(inode).ok_or(KernelError::BadFd)?;
    if !kn.is_dir() {
        return Err(KernelError::BadFd);
    }
    let priv_data = kn.priv_data::<CgDirPriv>().ok_or(KernelError::BadFd)?;
    if kn.removed() {
        return Err(KernelError::NotFound);
    }
    priv_data
        .cgroup
        .upgrade()
        .filter(|c| !c.is_dead())
        .ok_or(KernelError::NotFound)
}

/// The cgroup the caller's CLONE_INTO_CGROUP fd names (Linux
/// cgroup_get_from_file): EBADF for no file or a file that is not a
/// cgroup directory, ENOENT for a removed one
/// (css_tryget_online_from_dir)
pub fn cgroup_from_fd(fd: i32) -> Result<Arc<Cgroup>, KernelError> {
    let file = crate::task::current::current()
        .files()
        .and_then(|t| t.lock().get(crate::task::Fd::from_raw(fd)))
        .ok_or(KernelError::BadFd)?;
    let inode = file.get_inode().ok_or(KernelError::BadFd)?;
    cgroup_from_inode(&inode)
}

// Core Control Files & Controller Files (kernfs Attrs)

/// Built-in cgroup2 control file types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CgroupControlFileType {
    /// `cgroup.procs` - list/migrate processes (TGIDs)
    Procs,
    /// `cgroup.controllers` - available controllers
    Controllers,
    /// `cgroup.subtree_control` - enabled controllers for children
    SubtreeControl,
    /// `cgroup.events` - populated/frozen event notifications (pollable)
    Events,
    /// `cgroup.type` - domain vs threaded mode
    Type,
    /// `cgroup.stat` - hierarchy statistics
    Stat,
}

impl CgroupControlFileType {
    /// Filename for this control file type
    fn filename(&self) -> &'static str {
        match self {
            Self::Procs => "cgroup.procs",
            Self::Controllers => "cgroup.controllers",
            Self::SubtreeControl => "cgroup.subtree_control",
            Self::Events => "cgroup.events",
            Self::Type => "cgroup.type",
            Self::Stat => "cgroup.stat",
        }
    }

    /// Permission mode bits
    fn mode(&self) -> u16 {
        match self {
            Self::Procs | Self::SubtreeControl => 0o644,
            Self::Controllers | Self::Events | Self::Type | Self::Stat => 0o444,
        }
    }

    /// All built-in core control files
    fn all() -> &'static [Self] {
        &[
            Self::Procs,
            Self::Controllers,
            Self::SubtreeControl,
            Self::Events,
            Self::Type,
            Self::Stat,
        ]
    }
}

/// `kernfs::Attr` implementation for built-in `cgroup.*` control files
struct ControlAttr {
    cgroup: Weak<Cgroup>,
    file_type: CgroupControlFileType,
}

impl Attr for ControlAttr {
    fn show(&self, out: &mut SeqBuf) -> Result<(), KernelError> {
        let cg = self
            .cgroup
            .upgrade()
            .filter(|c| !c.is_dead())
            .ok_or(KernelError::NoDevice)?;
        show_control_file_content(&cg, self.file_type, out)
    }

    fn store_node(&self, kn: &KNode, data: &[u8]) -> Result<usize, KernelError> {
        // Linux `cgroup_kn_lock_live`: break active protection before acquiring
        // `CGROUP_MUTEX` so `KNode::remove` under `CGROUP_MUTEX` (from `rmdir`
        // or `subtree_control`) never deadlocks draining this write.
        let _brk = kn.break_active_protection();
        let mut hier = CGROUP_MUTEX.lock();
        if kn.removed() {
            return Err(KernelError::NoDevice);
        }
        let cg = self
            .cgroup
            .upgrade()
            .filter(|c| !c.is_dead())
            .ok_or(KernelError::NoDevice)?;
        handle_control_file_write(&mut hier, &cg, self.file_type, data)?;
        Ok(data.len())
    }

    /// Linux cgroup_kf_ops: a cgroup file takes a write of up to a page
    /// whole, a longer one not at all
    fn atomic_write_len(&self) -> usize {
        kernfs::ATTR_MAX
    }

    /// Linux cgroup_seqfile_show: cgroup control files are unbounded seq_files
    fn max_show_len(&self) -> Option<usize> {
        None
    }
}

/// `kernfs::Attr` implementation for controller-specific files (`pids.*`,
/// `memory.*`, `cpu.*`, `io.*`, `cgroup.freeze`)
struct SubsysAttr {
    cgroup: Weak<Cgroup>,
    controller: ControllerType,
    file_name: &'static str,
}

impl Attr for SubsysAttr {
    fn show(&self, out: &mut SeqBuf) -> Result<(), KernelError> {
        let cg = self
            .cgroup
            .upgrade()
            .filter(|c| !c.is_dead())
            .ok_or(KernelError::NoDevice)?;
        show_subsys_file_content(&cg, self.controller, self.file_name, out)
    }

    fn store_node(&self, kn: &KNode, data: &[u8]) -> Result<usize, KernelError> {
        let _brk = kn.break_active_protection();
        let _hier = CGROUP_MUTEX.lock();
        if kn.removed() {
            return Err(KernelError::NoDevice);
        }
        let cg = self
            .cgroup
            .upgrade()
            .filter(|c| !c.is_dead())
            .ok_or(KernelError::NoDevice)?;
        handle_subsys_file_write(&cg, self.controller, self.file_name, data)?;
        Ok(data.len())
    }

    /// Linux cgroup_kf_ops: a cgroup file takes a write of up to a page
    /// whole, a longer one not at all
    fn atomic_write_len(&self) -> usize {
        kernfs::ATTR_MAX
    }

    /// Linux cgroup_seqfile_show: cgroup controller files are unbounded seq_files
    fn max_show_len(&self) -> Option<usize> {
        None
    }
}

/// Creator `(uid, gid)` for a newly created cgroup directory (Linux
/// `cgroup_kn_set_ugid`: uses `current_fsuid()` and `current_fsgid()`).
pub(crate) fn cgroup_kn_creator_ugid() -> (u32, u32) {
    crate::task::current::with_current_cred(|c| (c.fsuid.raw(), c.fsgid.raw()))
}

/// Populate the built-in `cgroup.*` kernfs files inside `cg.kn()`, inheriting
/// the directory's owner UID/GID (Linux `cgroup_add_file` +
/// `cgroup_kn_set_ugid`). Omits `cgroup.events` and `cgroup.type` on the root
/// cgroup (`CFTYPE_NOT_ON_ROOT`).
pub(crate) fn populate_core_files(cg: &Arc<Cgroup>) -> Result<(), KernelError> {
    let dir = cg.kn();
    let (uid, gid) = dir.ugid();
    let is_root = cg.parent().is_none();
    for &file_type in CgroupControlFileType::all() {
        if is_root
            && matches!(
                file_type,
                CgroupControlFileType::Events | CgroupControlFileType::Type
            )
        {
            continue;
        }
        let attr: Arc<dyn Attr> = try_arc(ControlAttr {
            cgroup: Arc::downgrade(cg),
            file_type,
        })?;
        let kn = dir.create_file_ugid(
            file_type.filename().as_bytes(),
            file_type.mode(),
            uid,
            gid,
            attr,
        )?;
        if file_type == CgroupControlFileType::Events {
            cg.set_events_kn(kn);
        }
    }
    Ok(())
}

/// Populate the kernfs files for `controller` inside `cg.kn()`, inheriting the
/// directory's owner UID/GID (Linux `cgroup_addrm_files(..., is_add = true)` +
/// `cgroup_add_file`). Skips `CFTYPE_NOT_ON_ROOT` files on the root cgroup.
pub(crate) fn populate_subsys_files(
    cg: &Arc<Cgroup>,
    controller: ControllerType,
) -> Result<(), KernelError> {
    let ops = CGROUP_ROOT.get_controller(controller);
    let dir = cg.kn();
    let (uid, gid) = dir.ugid();
    let is_root = cg.parent().is_none();
    let files = ops.control_files();
    for (idx, cf) in files.iter().enumerate() {
        if is_root && cf.not_on_root {
            continue;
        }
        let attr: Arc<dyn Attr> = match try_arc(SubsysAttr {
            cgroup: Arc::downgrade(cg),
            controller,
            file_name: cf.name,
        }) {
            Ok(a) => a,
            Err(e) => {
                for prev in &files[..idx] {
                    if !(is_root && prev.not_on_root) {
                        dir.remove_child(prev.name.as_bytes());
                    }
                }
                return Err(e);
            }
        };
        if let Err(e) = dir.create_file_ugid(cf.name.as_bytes(), cf.mode, uid, gid, attr) {
            for prev in &files[..idx] {
                if !(is_root && prev.not_on_root) {
                    dir.remove_child(prev.name.as_bytes());
                }
            }
            return Err(e);
        }
    }
    Ok(())
}

/// Remove the kernfs files for `controller` from `cg.kn()` (Linux
/// `cgroup_addrm_files(..., is_add = false)`).
fn clear_subsys_files(cg: &Cgroup, controller: ControllerType) {
    let ops = CGROUP_ROOT.get_controller(controller);
    let dir = cg.kn();
    for cf in ops.control_files() {
        dir.remove_child(cf.name.as_bytes());
    }
}

// Content Generation & Write Handlers

/// Format content for a built-in control file into `out`
fn show_control_file_content(
    cgroup: &Arc<Cgroup>,
    file_type: CgroupControlFileType,
    out: &mut SeqBuf,
) -> Result<(), KernelError> {
    match file_type {
        CgroupControlFileType::Procs => {
            // Each member process once (its threads share a tgid), as
            // the reader's pid namespace numbers it: 0 for one it does
            // not number, which is still listed (Linux
            // cgroup_procs_show: task_pid_vnr)
            let ns = crate::task::pid::current_pid_ns();
            let mut procs = cgroup.collect_tasks(|t| {
                let g = crate::sync::rcu::read_lock();
                Some((t.pid, t.tgid_nr_ns(ns, &g)))
            })?;
            procs.sort_unstable();
            procs.dedup_by_key(|p| p.0);
            for (_, nr) in procs {
                let _ = writeln!(out, "{nr}");
            }
            Ok(())
        }
        CgroupControlFileType::Controllers => {
            let is_root = cgroup.parent().is_none();
            let mut first = true;
            for ctrl in CGROUP_ROOT.registered_controllers() {
                if !is_root && cgroup.css(ctrl).is_none() {
                    continue;
                }
                if !first {
                    let _ = out.write_char(' ');
                }
                let _ = out.write_str(ctrl.name());
                first = false;
            }
            let _ = out.write_char('\n');
            Ok(())
        }
        CgroupControlFileType::SubtreeControl => {
            let mut first = true;
            for ctrl in ControllerType::all() {
                if cgroup.subtree_control_enabled(*ctrl) {
                    if !first {
                        let _ = out.write_char(' ');
                    }
                    let _ = out.write_str(ctrl.name());
                    first = false;
                }
            }
            let _ = out.write_char('\n');
            Ok(())
        }
        CgroupControlFileType::Events => {
            let populated = u8::from(cgroup.is_populated());
            let frozen = u8::from(cgroup.is_frozen());
            let _ = writeln!(out, "populated {populated}\nfrozen {frozen}");
            Ok(())
        }
        CgroupControlFileType::Type => {
            let _ = out.write_str("domain\n");
            Ok(())
        }
        CgroupControlFileType::Stat => {
            let nr_descendants = cgroup.nr_descendants();
            let nr_dying_descendants = 0u64;
            let _ = writeln!(
                out,
                "nr_descendants {nr_descendants}\nnr_dying_descendants {nr_dying_descendants}"
            );
            Ok(())
        }
    }
}

/// The pid a cgroup.procs write names (Linux cgroup_procs_write_start:
/// kstrtoint, base 0, of the stripped text; EINVAL if malformed, out
/// of an int or negative)
fn procs_pid(data: &[u8]) -> Result<Pid, KernelError> {
    kstrtoint(strim(until_nul(data)), 0)
        .ok()
        .and_then(|pid| Pid::try_from(pid).ok())
        .ok_or(KernelError::InvalidArgument)
}

/// Handle write to a built-in control file (under `CGROUP_MUTEX`)
fn handle_control_file_write(
    hier: &mut CgroupHierarchy,
    cgroup: &Arc<Cgroup>,
    file_type: CgroupControlFileType,
    data: &[u8],
) -> Result<(), KernelError> {
    match file_type {
        CgroupControlFileType::Procs => {
            let pid = procs_pid(data)?;
            let tg = CGROUP_THREADGROUP_RWSEM.write();
            crate::cgroup::migrate_thread_group(hier, &tg, cgroup, pid)
        }
        CgroupControlFileType::SubtreeControl => handle_subtree_control_write(hier, cgroup, data),
        _ => Err(KernelError::OperationNotSupported),
    }
}

/// Transfer controller charges for every live task in `subtree` (a direct
/// child and all its descendants) from `from_css` to `to_css`, under
/// `CGROUP_MUTEX` and `CGROUP_THREADGROUP_RWSEM` write.
///
/// For `ControllerType::Pids`, charges `to_pids` before uncharging `from_pids`
/// and swaps `Task.pids_charge`; because the caller keeps strong references to
/// both `from_css` and `to_css` across this call, replacing `Task.pids_charge`
/// never drops the last `Arc<PidsState>` under a spinlock.
fn transfer_subtree_css(
    subtree: &[Arc<Cgroup>],
    ctrl: ControllerType,
    ops: &'static dyn CgroupSubsysOps,
    from_css: Option<&Arc<CgroupSubsysState>>,
    to_css: Option<&Arc<CgroupSubsysState>>,
) {
    if ctrl == ControllerType::Pids {
        let from_pids = from_css.and_then(|c| c.private_as::<crate::cgroup::PidsState>());
        let to_pids = to_css
            .and_then(|c| c.private_as::<crate::cgroup::PidsState>())
            .filter(|p| !p.is_root());
        for node in subtree {
            node.for_each_task(|t| {
                if let Some(ref tp) = to_pids {
                    tp.charge();
                }
                let replaced = {
                    let mut slot = t.pids_charge.lock();
                    core::mem::replace(&mut *slot, to_pids.clone())
                };
                if let Some(old) = replaced {
                    old.uncharge();
                    // `from_pids` keeps `old`'s strong count >= 2 here when
                    // `old` is the subtree's prior effective PidsState.
                    drop(old);
                }
            });
        }
        drop(from_pids);
        return;
    }
    for node in subtree {
        node.for_each_task(|t| {
            let tid = t.tid();
            if let Some(dst) = to_css {
                ops.attach(dst, tid);
            }
            if let Some(src) = from_css {
                ops.detach(src, tid);
            }
        });
    }
}

/// Parse and apply a `cgroup.subtree_control` write under `CGROUP_MUTEX`,
/// dynamically creating/removing controller CSSs and kernfs control files on
/// existing direct child cgroups and transferring charges across all live
/// descendants (Linux `cgroup_subtree_control_write` + `cgroup_apply_control`
/// + `cgroup_addrm_files`).
fn handle_subtree_control_write(
    hier: &mut CgroupHierarchy,
    cgroup: &Arc<Cgroup>,
    data: &[u8],
) -> Result<(), KernelError> {
    let s = core::str::from_utf8(until_nul(data)).map_err(|_| KernelError::InvalidArgument)?;
    let mut enable_mask = 0u64;
    let mut disable_mask = 0u64;
    for token in s.split_whitespace() {
        let (on, name) = match (token.strip_prefix('+'), token.strip_prefix('-')) {
            (Some(n), _) => (true, n),
            (_, Some(n)) => (false, n),
            _ => return Err(KernelError::InvalidArgument),
        };
        let ctrl = ControllerType::from_name(name).ok_or(KernelError::InvalidArgument)?;
        let bit = 1u64 << ctrl as u64;
        // Linux cgroup_subtree_control_write: last token for a controller wins.
        if on {
            enable_mask |= bit;
            disable_mask &= !bit;
        } else {
            disable_mask |= bit;
            enable_mask &= !bit;
        }
    }

    let is_root = cgroup.parent().is_none();
    if !is_root && enable_mask != 0 {
        for ctrl in CGROUP_ROOT.registered_controllers() {
            let bit = 1u64 << ctrl as u64;
            if enable_mask & bit != 0 && cgroup.css(ctrl).is_none() {
                return Err(KernelError::NotFound);
            }
        }
    }

    let old_mask = cgroup.subtree_control_mask();
    let new_mask = (old_mask | enable_mask) & !disable_mask;
    if new_mask == old_mask {
        return Ok(());
    }

    let added = new_mask & !old_mask;
    let removed = old_mask & !new_mask;
    let children = cgroup.try_children()?;

    // Refuse disabling a controller still enabled in a child's subtree_control.
    if removed != 0 {
        for child in &children {
            if child.subtree_control_mask() & removed != 0 {
                return Err(KernelError::Busy);
            }
        }
    }

    // No-internal-processes rule (Linux cgroup_enable_threaded /
    // cgroup_subtree_control_write): non-root cgroups with live direct tasks
    // cannot enable controllers in subtree_control.
    if !is_root && added != 0 && cgroup.has_tasks() {
        return Err(KernelError::Busy);
    }

    // Pre-collect each direct child's full descendant subtree fallibly before
    // mutating any CSS so rollback and disable never need to allocate.
    let mut subtrees = crate::util::kmem::KVec::try_with_capacity(children.len())?;
    for child in &children {
        subtrees.try_push(child.collect_subtree()?)?;
    }

    struct CreatedCss {
        child_idx: usize,
        ctrl: ControllerType,
        ops: &'static dyn CgroupSubsysOps,
        parent_css: Option<Arc<CgroupSubsysState>>,
        css: Arc<CgroupSubsysState>,
    }

    // Enable newly added controllers on existing children, rolling back cleanly
    // if any allocation fails.
    let mut created: crate::util::kmem::KVec<CreatedCss> = crate::util::kmem::KVec::new();
    let add_res: Result<(), KernelError> = (|| {
        for ctrl in CGROUP_ROOT.registered_controllers() {
            let bit = 1u64 << ctrl as u64;
            if added & bit == 0 {
                continue;
            }
            let ops = CGROUP_ROOT.get_controller(ctrl);
            let parent_css = cgroup.effective_css(ctrl);
            for (child_idx, child) in children.iter().enumerate() {
                if child.css(ctrl).is_some() {
                    continue;
                }
                let private = ops.css_alloc(parent_css.as_ref())?;
                let css = CgroupSubsysState::new(child, Some(private))?;
                if ctrl == ControllerType::Memory {
                    crate::mm::memcontrol::bind_cgroup(&css, child);
                }
                created.try_reserve(1)?;
                {
                    let _tg = CGROUP_THREADGROUP_RWSEM.write();
                    transfer_subtree_css(
                        &subtrees[child_idx],
                        ctrl,
                        ops,
                        parent_css.as_ref(),
                        Some(&css),
                    );
                    child.set_css(hier, ctrl, css.clone());
                }
                let _ = created.try_push(CreatedCss {
                    child_idx,
                    ctrl,
                    ops,
                    parent_css: parent_css.clone(),
                    css,
                });
                populate_subsys_files(child, ctrl)?;
                if (child_idx + 1) & 0x3f == 0 {
                    crate::task::sched::cond_resched();
                }
            }
        }
        Ok(())
    })();
    if let Err(e) = add_res {
        for CreatedCss {
            child_idx,
            ctrl,
            ops,
            parent_css,
            css,
        } in created.into_vec().into_iter().rev()
        {
            let child = &children[child_idx];
            clear_subsys_files(child, ctrl);
            {
                let _tg = CGROUP_THREADGROUP_RWSEM.write();
                transfer_subtree_css(
                    &subtrees[child_idx],
                    ctrl,
                    ops,
                    Some(&css),
                    parent_css.as_ref(),
                );
                child.remove_css(hier, ctrl);
            }
            ops.css_free(&css);
        }
        return Err(e);
    }

    // Disable removed controllers on existing children: remove kernfs files
    // first (no threadgroup lock held across active drain), then transfer
    // charges back to `parent`'s effective CSS and free.
    for ctrl in CGROUP_ROOT.registered_controllers() {
        let bit = 1u64 << ctrl as u64;
        if removed & bit == 0 {
            continue;
        }
        let ops = CGROUP_ROOT.get_controller(ctrl);
        let parent_css = cgroup.effective_css(ctrl);
        for (child_idx, child) in children.iter().enumerate() {
            if let Some(css) = child.css(ctrl) {
                clear_subsys_files(child, ctrl);
                {
                    let _tg = CGROUP_THREADGROUP_RWSEM.write();
                    transfer_subtree_css(
                        &subtrees[child_idx],
                        ctrl,
                        ops,
                        Some(&css),
                        parent_css.as_ref(),
                    );
                    child.remove_css(hier, ctrl);
                }
                ops.css_free(&css);
            }
            if (child_idx + 1) & 0x3f == 0 {
                crate::task::sched::cond_resched();
            }
        }
    }

    cgroup.set_subtree_control(hier, new_mask);
    Ok(())
}

/// Format content for a controller-specific file into `out`
fn show_subsys_file_content(
    cgroup: &Arc<Cgroup>,
    controller: ControllerType,
    file_name: &str,
    out: &mut SeqBuf,
) -> Result<(), KernelError> {
    let css = cgroup.css(controller).ok_or(KernelError::NotFound)?;

    for cf in CGROUP_ROOT.get_controller(controller).control_files() {
        if cf.name == file_name
            && let Some(read_fn) = cf.read
        {
            return read_fn(&css, out);
        }
    }

    Err(KernelError::OperationNotSupported)
}

/// Handle write to a controller-specific file
fn handle_subsys_file_write(
    cgroup: &Arc<Cgroup>,
    controller: ControllerType,
    file_name: &str,
    data: &[u8],
) -> Result<(), KernelError> {
    let css = cgroup.css(controller).ok_or(KernelError::NotFound)?;

    for cf in CGROUP_ROOT.get_controller(controller).control_files() {
        if cf.name == file_name
            && let Some(write_fn) = cf.write
        {
            return write_fn(&css, data);
        }
    }

    Err(KernelError::OperationNotSupported)
}

// kernfs SyscallOps (mkdir / rmdir / options)

/// Cgroup2 `kernfs_syscall_ops` (Linux `cgroup_kf_syscall_ops`)
pub(crate) struct CgroupSyscallOps;

impl SyscallOps for CgroupSyscallOps {
    fn mkdir(&self, parent: &Arc<KNode>, name: &[u8], mode: u16) -> Result<(), KernelError> {
        let parent_cg = cgroup_of_kn(parent).ok_or(KernelError::NoDevice)?;
        cgroup_mkdir_mode(&parent_cg, name, mode)?;
        Ok(())
    }

    fn rmdir(&self, kn: &Arc<KNode>) -> Result<(), KernelError> {
        cgroup_destroy_kn(kn, true)
    }

    fn show_options(&self, _sb: &SuperBlock, out: &mut Vec<u8>) {
        format_cgroup_options(CGROUP_ROOT.flags(), out);
    }

    fn remount(&self, _sb: &SuperBlock, _ro: bool, data: &[u8]) -> Result<(), KernelError> {
        let (set, clr) = parse_cgroup_opts(data)?;
        CGROUP_ROOT.set_flags(set & !clr);
        Ok(())
    }
}

/// Static cgroup2 `kernfs_syscall_ops`
pub(crate) static CGROUP_SYSCALL_OPS: CgroupSyscallOps = CgroupSyscallOps;

// Mount Options & Superblock Operations

/// Parse comma-separated cgroup2 mount options (Linux `cgroup2_parse_param`).
/// Returns `(set_bits, clear_bits)`.
fn parse_cgroup_opts(data: &[u8]) -> Result<(u32, u32), KernelError> {
    let mut set = 0u32;
    let mut clr = 0u32;
    for opt in data.split(|&b| b == b',') {
        if opt.is_empty() || sb_flag_word(opt) {
            continue;
        }
        match opt {
            b"nsdelegate" => set |= cgrp_flags::NS_DELEGATE,
            b"favordynmods" => {
                set |= cgrp_flags::FAVOR_DYNMODS;
                clr &= !cgrp_flags::FAVOR_DYNMODS;
            }
            b"nofavordynmods" => {
                clr |= cgrp_flags::FAVOR_DYNMODS;
                set &= !cgrp_flags::FAVOR_DYNMODS;
            }
            b"memory_localevents" => set |= cgrp_flags::MEMORY_LOCAL_EVENTS,
            b"memory_recursiveprot" => set |= cgrp_flags::MEMORY_RECURSIVE_PROT,
            b"memory_hugetlb_accounting" => set |= cgrp_flags::MEMORY_HUGETLB_ACCOUNTING,
            b"pids_localevents" => set |= cgrp_flags::PIDS_LOCAL_EVENTS,
            _ => return Err(KernelError::InvalidArgument),
        }
    }
    Ok((set, clr))
}

/// Format active cgroup2 mount options for `/proc/mounts` (Linux
/// `cgroup_show_options`).
fn format_cgroup_options(flags: u32, out: &mut Vec<u8>) {
    for &(bit, name) in &[
        (cgrp_flags::NS_DELEGATE, &b",nsdelegate"[..]),
        (cgrp_flags::FAVOR_DYNMODS, b",favordynmods"),
        (cgrp_flags::MEMORY_LOCAL_EVENTS, b",memory_localevents"),
        (cgrp_flags::MEMORY_RECURSIVE_PROT, b",memory_recursiveprot"),
        (
            cgrp_flags::MEMORY_HUGETLB_ACCOUNTING,
            b",memory_hugetlb_accounting",
        ),
        (cgrp_flags::PIDS_LOCAL_EVENTS, b",pids_localevents"),
    ] {
        if flags & bit != 0 {
            out.extend_from_slice(name);
        }
    }
}

/// Cgroupfs super ops
struct CgroupfsSuperOps;

impl SuperOps for CgroupfsSuperOps {
    fn statfs(&self, _sb: &SuperBlock) -> Result<StatFs, KernelError> {
        crate::fs::libfs::simple_statfs(CGROUP2_SUPER_MAGIC)
    }

    fn remount(&self, sb: &SuperBlock, ro: bool, data: &[u8]) -> Result<(), KernelError> {
        CGROUP_SYSCALL_OPS.remount(sb, ro, data)
    }

    fn show_options(&self, sb: &SuperBlock, out: &mut Vec<u8>) {
        CGROUP_SYSCALL_OPS.show_options(sb, out);
    }

    fn show_path(&self, root: &Dentry) -> Option<Vec<u8>> {
        let inode = root.get_inode()?;
        let kn = kernfs::vfs::knode(&inode)?;
        let cg = cgroup_of_kn(&kn)?;
        Some(crate::ns::current_cgroup_ns().translate_path(&cg))
    }

    /// Mount root dentry for the caller's `CgroupNamespace` (Linux
    /// `cgroup_do_mount` -> `kernfs_node_dentry`), called after `s_umount` is
    /// released so `kernfs_node_dentry` never nests `i_rwsem` under `s_umount`.
    fn mount_root(&self, sb: &Arc<SuperBlock>) -> Result<DentryRef, KernelError> {
        let ns_root_cg = crate::ns::current_cgroup_ns().root();
        if ns_root_cg.is_dead() {
            return Err(KernelError::NoDevice);
        }
        kernfs::vfs::kernfs_node_dentry(sb, &ns_root_cg.kn())
    }
}

/// Static cgroupfs super ops
static CGROUPFS_SUPER_OPS: CgroupfsSuperOps = CgroupfsSuperOps;

/// Mount cgroup2 (Linux `cgroup_get_tree` -> `kernfs_get_tree`): one shared
/// `SuperBlock` keyed on `CGROUP_ROOT.kernfs_root()`, filled if new; each mount
/// gets its `CgroupNamespace` root dentry via `CgroupfsSuperOps::mount_root`.
fn cgroupfs_mount(
    fc: &crate::fs::superblock::FsContext<'_>,
) -> Result<crate::fs::superblock::SbLocked, KernelError> {
    let (set, clr) = parse_cgroup_opts(fc.data)?;
    let kf_root = CGROUP_ROOT
        .kernfs_root()
        .ok_or(KernelError::InvalidArgument)?;
    let sb = kernfs::vfs::kernfs_get_tree(fc, &CGROUPFS_SUPER_OPS, &kf_root, 0)?;
    if !fc.data.is_empty() {
        let cur = CGROUP_ROOT.flags();
        CGROUP_ROOT.set_flags((cur | set) & !clr);
    }
    Ok(sb)
}

/// Cgroupfs filesystem type
pub static CGROUPFS_TYPE: FileSystemType = FileSystemType::new_static(
    "cgroup2",
    crate::fs::superblock::fs_flags::FS_PSEUDO,
    cgroupfs_mount,
    kernfs::vfs::kernfs_kill_sb,
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cgroup::{
        CGROUP_MUTEX, cgroup_destroy_kn, cgroup_init, cgroup_init_early, cgroup_mkdir_mode,
    };
    use crate::fs::dentry::LookupBits;
    use crate::fs::file::{DirContext, DirEntry, File, RwFlags, flags as fflags};
    use crate::fs::inode::{FileType, InodeMode};
    use crate::fs::iov_iter::{IovDest, IovSource};
    use crate::fs::mount::Mount;
    use crate::fs::namei::lookup_one;
    use crate::fs::superblock::{FsContext, vfs_get_tree};
    use crate::io::poll::{POLLERR, POLLPRI};
    use alloc::collections::BTreeMap;
    use alloc::vec;

    fn ensure_cgroup_init() {
        cgroup_init_early();
        cgroup_init();
    }

    /// A child cgroup with the default mode 0755
    fn cgroup_mkdir(parent: &Arc<Cgroup>, name: &[u8]) -> Result<Arc<Cgroup>, KernelError> {
        cgroup_mkdir_mode(parent, name, 0o755)
    }

    /// Remove a child cgroup by name, with no kernfs active reference
    /// held on its directory
    fn cgroup_rmdir(parent: &Arc<Cgroup>, name: &[u8]) -> Result<(), KernelError> {
        let child_kn = {
            let _hier = CGROUP_MUTEX.lock();
            parent.lookup_child(name).ok_or(KernelError::NotFound)?.kn()
        };
        cgroup_destroy_kn(&child_kn, false)
    }

    /// A populated count change as `add_task` / `remove_task` make it
    fn bump_populated(cg: &Cgroup, inc: bool) {
        let (ns, mask, ov) = cg.update_populated_counts(inc);
        cg.flush_populated_notify(ns, mask, ov);
    }

    fn mount_test_sb() -> crate::fs::superblock::SbActive {
        ensure_cgroup_init();
        vfs_get_tree(&FsContext::new(&CGROUPFS_TYPE, b""))
            .expect("cgroup2 vfs_get_tree")
            .unlock()
    }

    fn open_kernfs_file(dentry: &DentryRef, flags: u32) -> crate::fs::FileRef {
        let inode = dentry.get_inode().expect("positive dentry");
        let f = File::try_alloc(dentry.clone(), None, flags, inode.i_fop()).expect("alloc file");
        f.f_op.open(&f).expect("kernfs open");
        f
    }

    fn read_chunk(file: &File, len: usize) -> Vec<u8> {
        let mut buf = vec![0u8; len];
        let mut dst = IovDest::kernel(&mut buf);
        let n = file
            .f_op
            .read_iter(file, &mut dst, None, RwFlags::default())
            .expect("read_iter");
        buf.truncate(n);
        buf
    }

    fn write_all(file: &File, data: &[u8]) -> usize {
        let mut src = IovSource::kernel(data);
        file.f_op
            .write_iter(file, &mut src, None, RwFlags::default())
            .expect("write_iter")
    }

    /// Poll on `cgroup.events` receives `POLLPRI | POLLERR` via
    /// `kernfs_notify` whenever `populated` (0↔1) or `frozen` (0↔1) changes,
    /// and clears the notification once the file is re-read from offset 0.
    #[test]
    fn cgroup_events_poll_notifies_on_populated_and_frozen() {
        let sb = mount_test_sb();
        let root_cg = CGROUP_ROOT.root_cgroup().unwrap();
        let cg = cgroup_mkdir(&root_cg, b"ut_cg_poll").expect("mkdir");
        let cg_dentry = kernfs::vfs::kernfs_node_dentry(&sb, &cg.kn()).expect("node_dentry");
        let ev_dentry = {
            let dir = cg_dentry.get_inode().unwrap();
            let _l = dir.lock_shared();
            lookup_one(&cg_dentry, b"cgroup.events", LookupBits::empty()).expect("lookup events")
        };

        let f = open_kernfs_file(&ev_dentry, fflags::O_RDONLY);
        assert!(f.f_op.f_mode(&f).contains(crate::fs::FMode::CAN_POLL));

        // Initial poll: no event pending yet.
        let initial = f.f_op.poll(&f, None);
        assert_eq!(initial & (POLLPRI | POLLERR), 0);
        assert_eq!(read_chunk(&f, 64), b"populated 0\nfrozen 0\n");

        // Populated 0 -> 1 fires kernfs_notify.
        bump_populated(&cg, true);
        let mask = f.f_op.poll(&f, None);
        assert_eq!(mask & (POLLPRI | POLLERR), POLLPRI | POLLERR);

        // Seeking back to 0 and reading updates the snapshot and clears poll.
        f.f_op.llseek(&f, 0, 0).expect("llseek 0");
        assert_eq!(read_chunk(&f, 64), b"populated 1\nfrozen 0\n");
        assert_eq!(f.f_op.poll(&f, None) & (POLLPRI | POLLERR), 0);

        // Frozen 0 -> 1 fires kernfs_notify.
        cg.set_frozen(true);
        assert_eq!(
            f.f_op.poll(&f, None) & (POLLPRI | POLLERR),
            POLLPRI | POLLERR
        );
        f.f_op.llseek(&f, 0, 0).expect("llseek 0");
        assert_eq!(read_chunk(&f, 64), b"populated 1\nfrozen 1\n");
        assert_eq!(f.f_op.poll(&f, None) & (POLLPRI | POLLERR), 0);

        // Frozen 1 -> 0 and populated 1 -> 0 each fire kernfs_notify.
        cg.set_frozen(false);
        assert_eq!(
            f.f_op.poll(&f, None) & (POLLPRI | POLLERR),
            POLLPRI | POLLERR
        );
        f.f_op.llseek(&f, 0, 0).expect("llseek 0");
        assert_eq!(read_chunk(&f, 64), b"populated 1\nfrozen 0\n");

        bump_populated(&cg, false);
        assert_eq!(
            f.f_op.poll(&f, None) & (POLLPRI | POLLERR),
            POLLPRI | POLLERR
        );
        f.f_op.llseek(&f, 0, 0).expect("llseek 0");
        assert_eq!(read_chunk(&f, 64), b"populated 0\nfrozen 0\n");

        drop(f);
        drop(ev_dentry);
        drop(cg_dentry);
        cgroup_rmdir(&root_cg, b"ut_cg_poll").expect("rmdir");
    }

    /// `readdir` and `stat`/`lookup` report identical, unique, stable
    /// inode numbers for every directory, core file, and controller file
    /// (including multiple files from the same controller such as `pids.*`).
    #[test]
    fn readdir_and_stat_share_unique_stable_ino() {
        let sb = mount_test_sb();
        let root_cg = CGROUP_ROOT.root_cgroup().unwrap();
        let cg = cgroup_mkdir(&root_cg, b"ut_cg_ino").expect("mkdir ut_cg_ino");

        // Enable +pids on root so `ut_cg_ino` has all 4 pids.* files, and
        // create a child directory inside `ut_cg_ino` so directories, core
        // files, and controller files are all tested in isolation.
        let root_d = sb.get_root().expect("sb root");
        let root_sc_d = {
            let i = root_d.get_inode().unwrap();
            let _l = i.lock_shared();
            lookup_one(&root_d, b"cgroup.subtree_control", LookupBits::empty()).unwrap()
        };
        let root_sc_f = open_kernfs_file(&root_sc_d, fflags::O_RDWR);
        write_all(&root_sc_f, b"+pids");
        drop(root_sc_f);
        drop(root_sc_d);

        let _child = cgroup_mkdir(&cg, b"sub").expect("mkdir sub");
        let cg_d = kernfs::vfs::kernfs_node_dentry(&sb, &cg.kn()).expect("node_dentry");
        let dir_f = open_kernfs_file(&cg_d, fflags::O_RDONLY);

        let mut entries: Vec<DirEntry> = Vec::new();
        {
            let mut actor = |e: &DirEntry, _off: u64| {
                entries.push(e.clone());
                true
            };
            let mut ctx = DirContext::new(0, &mut actor);
            dir_f.f_op.readdir(&dir_f, &mut ctx).expect("readdir");
        }

        // Collect all non-dot entries and verify every inode number is unique.
        let mut by_ino: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut seen_pids = 0usize;
        let mut seen_sub = false;
        let dir_inode = cg_d.get_inode().unwrap();
        for e in &entries {
            if e.name == b"." || e.name == b".." {
                continue;
            }
            assert!(
                by_ino.insert(e.ino, e.name.clone()).is_none(),
                "duplicate inode number {} for {:?}",
                e.ino,
                core::str::from_utf8(&e.name)
            );
            if e.name.starts_with(b"pids.") {
                seen_pids += 1;
            }
            if e.name == b"sub" {
                seen_sub = true;
                assert_eq!(e.file_type, FileType::Directory);
            }
            // Look up the same name and verify stat/lookup ino matches readdir.
            let d1 = {
                let _l = dir_inode.lock_shared();
                lookup_one(&cg_d, &e.name, LookupBits::empty()).expect("lookup 1")
            };
            let i1 = d1.get_inode().unwrap();
            assert_eq!(i1.ino, e.ino, "readdir vs lookup ino mismatch");
            let attr = i1.i_op().getattr(&i1);
            assert_eq!(attr.ino, e.ino, "readdir vs getattr ino mismatch");
            if e.file_type == FileType::Regular {
                assert_eq!(attr.nlink, 1);
            }
        }
        // All 4 pids.* files + child directory must appear with distinct inos.
        assert_eq!(seen_pids, 4);
        assert!(seen_sub);

        drop(dir_f);
        drop(cg_d);
        cgroup_rmdir(&cg, b"sub").expect("rmdir sub");
        cgroup_rmdir(&root_cg, b"ut_cg_ino").expect("rmdir ut_cg_ino");
    }

    /// Chunked reads from one open `File` slice a per-open buffered
    /// snapshot (`OpenAttr.buf`) and never mix two versions even if the cgroup
    /// state changes between read calls.
    #[test]
    fn chunked_read_uses_per_open_snapshot() {
        let sb = mount_test_sb();
        let root_cg = CGROUP_ROOT.root_cgroup().unwrap();
        let cg = cgroup_mkdir(&root_cg, b"ut_cg_chunk").expect("mkdir");
        let cg_dentry = kernfs::vfs::kernfs_node_dentry(&sb, &cg.kn()).expect("node_dentry");
        let ev_dentry = {
            let dir = cg_dentry.get_inode().unwrap();
            let _l = dir.lock_shared();
            lookup_one(&cg_dentry, b"cgroup.events", LookupBits::empty()).expect("lookup events")
        };

        let f = open_kernfs_file(&ev_dentry, fflags::O_RDONLY);

        // First chunk reads the beginning of "populated 0\nfrozen 0\n".
        let c1 = read_chunk(&f, 10);
        assert_eq!(c1, b"populated ");

        // Mutate BOTH populated and frozen before the second chunk!
        bump_populated(&cg, true);
        cg.set_frozen(true);

        // Continuing read must still finish the original snapshot ("0\nfrozen 0\n"),
        // NEVER mixing old prefix with new suffix ("0\nfrozen 1\n" or "1\nfrozen 1\n").
        let c2 = read_chunk(&f, 64);
        assert_eq!(c2, b"0\nfrozen 0\n");
        let mut combined = c1;
        combined.extend_from_slice(&c2);
        assert_eq!(combined, b"populated 0\nfrozen 0\n");

        // Rewinding to offset 0 refreshes the snapshot to the new state.
        f.f_op.llseek(&f, 0, 0).expect("llseek 0");
        assert_eq!(read_chunk(&f, 64), b"populated 1\nfrozen 1\n");

        bump_populated(&cg, false);
        cg.set_frozen(false);
        drop(f);
        drop(ev_dentry);
        drop(cg_dentry);
        cgroup_rmdir(&root_cg, b"ut_cg_chunk").expect("rmdir");
    }

    /// `kernfs_syscall_ops` (`mkdir`/`rmdir`), `kernfs_node_dentry` for nested
    /// sub-node mount roots sharing ONE `SuperBlock`, and `EPERM` on sysfs.
    #[test]
    fn kernfs_mkdir_rmdir_and_node_dentry_mount_root() {
        let sb = mount_test_sb();
        let root_d = sb.get_root().expect("sb root");
        let root_i = root_d.get_inode().unwrap();

        // Create /ut_cg_sub and /ut_cg_sub/leaf through KernfsIops::mkdir!
        let sub_i = {
            let _l = root_i.lock();
            root_i
                .i_op()
                .mkdir(&root_i, b"ut_cg_sub", InodeMode::directory(0o755))
                .expect("kernfs mkdir parent")
        };
        let sub_kn = kernfs::vfs::knode(&sub_i).expect("sub knode");
        let sub_d = kernfs::vfs::kernfs_node_dentry(&sb, &sub_kn).expect("node_dentry sub");
        assert_eq!(sub_d.get_inode().unwrap().ino, sub_kn.ino);

        let leaf_i = {
            let _l = sub_i.lock();
            sub_i
                .i_op()
                .mkdir(&sub_i, b"leaf", InodeMode::directory(0o755))
                .expect("kernfs mkdir leaf")
        };
        let leaf_kn = kernfs::vfs::knode(&leaf_i).expect("leaf knode");

        // Resolve nested KNode directly to its DentryRef via kernfs_node_dentry.
        let leaf_d = kernfs::vfs::kernfs_node_dentry(&sb, &leaf_kn).expect("node_dentry leaf");
        assert_eq!(leaf_d.get_inode().unwrap().ino, leaf_kn.ino);

        // Mount rooted at `sub_d` shares the exact same SuperBlock as a root mount!
        let m_root =
            Mount::alloc(sb.clone(), root_d.clone(), 0, b"cgroup2".as_slice().into()).unwrap();
        let m_ns =
            Mount::alloc(sb.clone(), sub_d.clone(), 0, b"cgroup2".as_slice().into()).unwrap();
        assert!(Arc::ptr_eq(&m_root.sb, &m_ns.sb));
        assert!(DentryRef::ptr_eq(&m_ns.root, &sub_d));
        assert_eq!(
            m_ns.root.get_inode().unwrap().ino,
            sub_kn.ino,
            "namespace mount root inode matches sub-cgroup KNode"
        );
        drop(m_ns);
        drop(m_root);

        // Removing non-empty parent fails with EBUSY; removing leaf then parent succeeds.
        {
            let _l = root_i.lock();
            let err = root_i.i_op().rmdir(&root_i, b"ut_cg_sub", &sub_d);
            assert!(matches!(err, Err(KernelError::Busy)));
        }
        {
            let _l = sub_i.lock();
            sub_i
                .i_op()
                .rmdir(&sub_i, b"leaf", &leaf_d)
                .expect("kernfs rmdir leaf");
        }
        assert!(leaf_kn.removed());
        assert!(matches!(
            kernfs::vfs::kernfs_node_dentry(&sb, &leaf_kn),
            Err(KernelError::NotFound)
        ));
        {
            let _l = root_i.lock();
            root_i
                .i_op()
                .rmdir(&root_i, b"ut_cg_sub", &sub_d)
                .expect("kernfs rmdir sub");
        }
        assert!(sub_kn.removed());

        // Sysfs has no SyscallOps: mkdir must fail with EPERM!
        let sys_sb = vfs_get_tree(&FsContext::new(&kernfs::sysfs::SYSFS_TYPE, b""))
            .expect("sysfs vfs_get_tree")
            .unlock();
        let sys_root = sys_sb.get_root().unwrap().get_inode().unwrap();
        let sys_err = sys_root
            .i_op()
            .mkdir(&sys_root, b"no_mkdir", InodeMode::directory(0o755));
        assert!(matches!(sys_err, Err(KernelError::NotPermitted)));
    }

    /// Writing `+pids` / `-pids` to `cgroup.subtree_control` dynamically adds
    /// and removes `pids.*` `KNode` files on existing child cgroups.
    #[test]
    fn subtree_control_dynamically_adds_and_removes_child_files() {
        let sb = mount_test_sb();
        let root_cg = CGROUP_ROOT.root_cgroup().unwrap();
        let parent = cgroup_mkdir(&root_cg, b"ut_cg_sc_p").expect("mkdir p");
        // Ensure parent itself has pids enabled by enabling +pids on root first.
        let root_d = sb.get_root().unwrap();
        let root_sc_d = {
            let i = root_d.get_inode().unwrap();
            let _l = i.lock_shared();
            lookup_one(&root_d, b"cgroup.subtree_control", LookupBits::empty()).unwrap()
        };
        let root_sc_f = open_kernfs_file(&root_sc_d, fflags::O_RDWR);
        write_all(&root_sc_f, b"+pids");

        // Parent now has pids CSS dynamically added!
        assert!(parent.kn().find(b"pids.max").is_some());

        // Create child BEFORE parent enables +pids in its own subtree_control.
        let child = cgroup_mkdir(&parent, b"c").expect("mkdir c");
        assert!(child.kn().find(b"pids.max").is_none());

        // Enable +pids on parent -> child dynamically gets pids.* KNodes.
        let p_d = kernfs::vfs::kernfs_node_dentry(&sb, &parent.kn()).unwrap();
        let p_sc_d = {
            let i = p_d.get_inode().unwrap();
            let _l = i.lock_shared();
            lookup_one(&p_d, b"cgroup.subtree_control", LookupBits::empty()).unwrap()
        };
        let p_sc_f = open_kernfs_file(&p_sc_d, fflags::O_RDWR);
        write_all(&p_sc_f, b"+pids");
        assert!(child.kn().find(b"pids.max").is_some());
        assert!(child.kn().find(b"pids.current").is_some());

        // Disable -pids on parent -> child's pids.* KNodes are removed.
        write_all(&p_sc_f, b"-pids");
        assert!(child.kn().find(b"pids.max").is_none());
        assert!(child.kn().find(b"pids.current").is_none());

        drop(p_sc_f);
        drop(p_sc_d);
        drop(p_d);
        drop(root_sc_f);
        drop(root_sc_d);
        cgroup_rmdir(&parent, b"c").expect("rmdir c");
        cgroup_rmdir(&root_cg, b"ut_cg_sc_p").expect("rmdir p");
    }

    #[test]
    fn mount_options_parse_and_show() {
        let (set, clr) =
            parse_cgroup_opts(b"nsdelegate,memory_recursiveprot,memory_localevents,ro").unwrap();
        assert_eq!(clr, 0);
        let mut out = Vec::new();
        format_cgroup_options(set, &mut out);
        assert_eq!(out, b",nsdelegate,memory_localevents,memory_recursiveprot");
        assert!(matches!(
            parse_cgroup_opts(b"no_such_cgroup_opt"),
            Err(KernelError::InvalidArgument)
        ));
    }

    /// A cgroup created by a non-root `fsuid`/`fsgid` must own its
    /// directory and control files (core + controller files), and controller
    /// files added later via `cgroup.subtree_control` must inherit the target
    /// cgroup directory's owner UID/GID.
    #[test]
    fn cgroup_mkdir_and_subtree_control_set_ugid_from_creator() {
        use crate::task::current::set_test_current;
        use crate::task::{Cred, Gid, Task, TaskAlloc, TaskInit, TaskInner, TaskKind, Uid};
        use crate::util::cpumask::CpuSet;

        let sb = mount_test_sb();
        let root_cg = CGROUP_ROOT.root_cgroup().unwrap();

        // Ensure +pids is enabled on root so newly created children under root
        // also receive controller files during `cgroup_mkdir`.
        let root_d = sb.get_root().unwrap();
        let root_sc_d = {
            let i = root_d.get_inode().unwrap();
            let _l = i.lock_shared();
            lookup_one(&root_d, b"cgroup.subtree_control", LookupBits::empty()).unwrap()
        };
        let root_sc_f = open_kernfs_file(&root_sc_d, fflags::O_RDWR);
        write_all(&root_sc_f, b"+pids");
        drop(root_sc_f);
        drop(root_sc_d);

        let make_task_with_fsugid = |fsuid: u32, fsgid: u32| -> Arc<Task> {
            let mut cred = Cred::new(Uid::new(fsuid), Gid::new(fsgid));
            // Keep real/effective uid distinct to prove fsuid/fsgid are used.
            cred.uid = Uid::ROOT;
            cred.euid = Uid::ROOT;
            cred.gid = Gid::ROOT;
            cred.egid = Gid::ROOT;
            cred.fsuid = Uid::new(fsuid);
            cred.fsgid = Gid::new(fsgid);
            Task::alloc(TaskInit {
                tid: 0,
                pid: 0,
                thread_pid: None,
                kind: TaskKind::UserProcess,
                kstack_top: 0,
                cpu: 0,
                cpus: CpuSet::all(),
                cred: Arc::new(cred),
                mm: None,
                alloc: TaskAlloc::named(b"cg-ugid"),
                sig: crate::signal::TaskSignalState::new(),
                inner: TaskInner::new(0),
            })
            .expect("Task::alloc")
        };

        let lookup_uid_gid = |dir_d: &DentryRef, name: &[u8]| -> (u32, u32) {
            let dir_i = dir_d.get_inode().unwrap();
            let d = {
                let _l = dir_i.lock_shared();
                lookup_one(dir_d, name, LookupBits::empty()).expect("lookup")
            };
            let i = d.get_inode().unwrap();
            (i.uid(), i.gid())
        };

        // 1. Create parent cgroup as fsuid=1000, fsgid=1001.
        let parent_cg = {
            let _cur = set_test_current(make_task_with_fsugid(1000, 1001));
            cgroup_mkdir(&root_cg, b"ut_cg_ugid").expect("mkdir ut_cg_ugid")
        };
        struct CgCleanup {
            parent: Arc<Cgroup>,
            root: Arc<Cgroup>,
            has_child: bool,
        }
        impl Drop for CgCleanup {
            fn drop(&mut self) {
                if self.has_child {
                    let _ = cgroup_rmdir(&self.parent, b"sub");
                }
                let _ = cgroup_rmdir(&self.root, b"ut_cg_ugid");
            }
        }
        let mut cleanup = CgCleanup {
            parent: parent_cg.clone(),
            root: root_cg.clone(),
            has_child: false,
        };

        let p_d = kernfs::vfs::kernfs_node_dentry(&sb, &parent_cg.kn()).expect("node_dentry");
        let p_i = p_d.get_inode().unwrap();
        assert_eq!(
            (p_i.uid(), p_i.gid()),
            (1000, 1001),
            "new cgroup directory must inherit creator's fsuid/fsgid"
        );
        assert_eq!(
            lookup_uid_gid(&p_d, b"cgroup.procs"),
            (1000, 1001),
            "cgroup.procs must inherit creator's fsuid/fsgid"
        );
        assert_eq!(
            lookup_uid_gid(&p_d, b"cgroup.events"),
            (1000, 1001),
            "cgroup.events must inherit creator's fsuid/fsgid"
        );
        assert_eq!(
            lookup_uid_gid(&p_d, b"pids.max"),
            (1000, 1001),
            "controller files created at mkdir must inherit creator's fsuid/fsgid"
        );

        // 2. Create child `sub` as fsuid=2000, fsgid=2001 BEFORE parent enables
        //    +pids in its subtree_control.
        let sub_cg = {
            let _cur = set_test_current(make_task_with_fsugid(2000, 2001));
            cgroup_mkdir(&parent_cg, b"sub").expect("mkdir sub")
        };
        cleanup.has_child = true;
        assert!(sub_cg.kn().find(b"pids.max").is_none());

        // 3. As root (0:0), write `+pids` to parent's `cgroup.subtree_control`.
        //    Dynamically added `sub/pids.max` must inherit `sub`'s dir owner (2000:2001).
        let p_sc_d = {
            let _l = p_i.lock_shared();
            lookup_one(&p_d, b"cgroup.subtree_control", LookupBits::empty()).unwrap()
        };
        let p_sc_f = open_kernfs_file(&p_sc_d, fflags::O_RDWR);
        write_all(&p_sc_f, b"+pids");

        let sub_d = kernfs::vfs::kernfs_node_dentry(&sb, &sub_cg.kn()).expect("node_dentry sub");
        assert_eq!(
            lookup_uid_gid(&sub_d, b"pids.max"),
            (2000, 2001),
            "controller files added via subtree_control must inherit cgroup dir owner"
        );

        write_all(&p_sc_f, b"-pids");
        drop(sub_d);
        drop(p_sc_f);
        drop(p_sc_d);
        drop(p_i);
        drop(p_d);
        drop(cleanup);
    }

    /// `cgroup.procs` is an unbounded seq_file (Linux `cgroup_seqfile_show`),
    /// not capped at `ATTR_MAX - 1` like sysfs attributes, and reports
    /// `i_size == 0` (Linux `cgroup_add_file`).
    #[test]
    fn cgroup_procs_not_truncated_at_page() {
        use crate::task::{Cred, Gid, Task, TaskAlloc, TaskInit, TaskInner, TaskKind, Uid};
        use crate::util::cpumask::CpuSet;

        let sb = mount_test_sb();
        let root_cg = CGROUP_ROOT.root_cgroup().unwrap();
        let cg = cgroup_mkdir(&root_cg, b"ut_cg_large").expect("mkdir ut_cg_large");
        struct LargeCleanup {
            root: Arc<Cgroup>,
            cg: Arc<Cgroup>,
            tasks: Vec<Arc<crate::task::Task>>,
        }
        impl Drop for LargeCleanup {
            fn drop(&mut self) {
                for t in &self.tasks {
                    self.cg.remove_task(t);
                }
                let _ = cgroup_rmdir(&self.root, b"ut_cg_large");
            }
        }
        let mut cleanup = LargeCleanup {
            root: root_cg,
            cg: cg.clone(),
            tasks: Vec::with_capacity(900),
        };

        // 900 processes with 5-digit PIDs (10000..10900): 900 * 6 = 5400 bytes > PAGE_SIZE.
        for i in 0..900u64 {
            let pid = 10000 + i;
            let t = Task::alloc(TaskInit {
                tid: pid,
                pid,
                thread_pid: None,
                kind: TaskKind::UserProcess,
                kstack_top: 0,
                cpu: 0,
                cpus: CpuSet::all(),
                cred: Arc::new(Cred::new(Uid::ROOT, Gid::ROOT)),
                mm: None,
                alloc: TaskAlloc::named(b"cg-large"),
                sig: crate::signal::TaskSignalState::new(),
                inner: TaskInner::new(0),
            })
            .expect("Task::alloc");
            cg.add_task(&t);
            cleanup.tasks.push(t);
        }

        let cg_d = kernfs::vfs::kernfs_node_dentry(&sb, &cg.kn()).expect("node_dentry");
        let procs_d = {
            let dir = cg_d.get_inode().unwrap();
            let _l = dir.lock_shared();
            lookup_one(&cg_d, b"cgroup.procs", LookupBits::empty()).expect("lookup cgroup.procs")
        };
        let procs_inode = procs_d.get_inode().unwrap();
        assert_eq!(
            procs_inode.get_size(),
            0,
            "cgroup control file i_size must be 0"
        );

        let f = open_kernfs_file(&procs_d, fflags::O_RDONLY);
        let mut out = Vec::new();
        loop {
            let chunk = read_chunk(&f, 1024);
            if chunk.is_empty() {
                break;
            }
            out.extend_from_slice(&chunk);
        }

        drop(f);
        drop(procs_inode);
        drop(procs_d);
        drop(cg_d);
        drop(cleanup);

        assert!(
            out.len() > kernfs::ATTR_MAX,
            "output len {} <= page",
            out.len()
        );
        assert_eq!(out.last(), Some(&b'\n'), "must not truncate mid-line");
        let lines: Vec<&[u8]> = out
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .collect();
        assert_eq!(lines.len(), 900);
    }

    #[test]
    fn descendants_controllers_effective_css_and_conflicts() {
        let sb = mount_test_sb();
        let root = CGROUP_ROOT.root_cgroup().expect("root cgroup");
        // Enable pids on root so direct children inherit it.
        {
            let mut hier = CGROUP_MUTEX.lock();
            handle_subtree_control_write(&mut hier, &root, b"+pids").expect("+pids on root");
        }
        let a = cgroup_mkdir(&root, b"r2_a").expect("mkdir r2_a");
        let b = cgroup_mkdir(&a, b"r2_b").expect("mkdir r2_b");
        let c = cgroup_mkdir(&b, b"r2_c").expect("mkdir r2_c");

        // nr_descendants counts full subtree (b + c = 2 under a, c = 1 under b).
        assert_eq!(a.nr_descendants(), 2);
        assert_eq!(b.nr_descendants(), 1);
        assert_eq!(c.nr_descendants(), 0);

        // Non-root cgroup.controllers lists only controllers enabled by parent.
        let a_bytes = crate::fs::seq_file::try_generate(|buf| {
            show_control_file_content(&a, CgroupControlFileType::Controllers, buf)
        })
        .unwrap();
        let a_ctrls = core::str::from_utf8(&a_bytes).unwrap();
        assert!(a_ctrls.contains("pids"), "a controllers: {a_ctrls:?}");
        let b_bytes = crate::fs::seq_file::try_generate(|buf| {
            show_control_file_content(&b, CgroupControlFileType::Controllers, buf)
        })
        .unwrap();
        assert_eq!(b_bytes, b"\n", "b has no parent-enabled controllers");

        // Effective CSS on grandchild c inherits a's pids CSS.
        let a_css = a.css(ControllerType::Pids).expect("a pids css");
        let c_eff = c
            .effective_css(ControllerType::Pids)
            .expect("c effective pids");
        assert!(Arc::ptr_eq(&a_css, &c_eff));

        // "+pids -pids" in one write: last token wins (matches Linux
        // cgroup_subtree_control_write), leaving pids disabled on `a`.
        {
            let mut hier = CGROUP_MUTEX.lock();
            handle_subtree_control_write(&mut hier, &a, b"+pids -pids").expect("+pids -pids");
        }
        assert!(!a.subtree_control_enabled(ControllerType::Pids));

        // Root omits CFTYPE_NOT_ON_ROOT files like cgroup.freeze and pids.max.
        assert!(root.kn().find(b"cgroup.freeze").is_none());
        assert!(root.kn().find(b"pids.max").is_none());
        assert!(root.kn().find(b"cgroup.events").is_none());

        drop(c);
        drop(b);
        cgroup_rmdir(&a.lookup_child(b"r2_b").unwrap(), b"r2_c").unwrap();
        assert_eq!(a.nr_descendants(), 1);
        cgroup_rmdir(&a, b"r2_b").unwrap();
        assert_eq!(a.nr_descendants(), 0);
        drop(a);
        cgroup_rmdir(&root, b"r2_a").unwrap();
        drop(sb);
    }
}
