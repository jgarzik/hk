//! Linux-compatible namespace infrastructure
//!
//! This module implements the namespace proxy (nsproxy) pattern from Linux,
//! providing per-task namespace isolation. Each task has an NsProxy that
//! holds references to its namespaces (UTS, mount, PID, user, etc.).
//!
//! ## Design Overview
//!
//! Following Linux's `struct nsproxy` pattern:
//! - Each task has an `Arc<NsProxy>` (via `Task.nsproxy` field)
//! - Multiple tasks can share the same NsProxy (threads)
//! - Clone with CLONE_NEW* flags creates new namespace(s)
//! - Reference counting via Arc handles cleanup
//!
//! ## Locking
//!
//! - `Task.alloc_lock` (Linux task_lock): the nsproxy field (lock-free
//!   for the task itself, which alone replaces it)
//! - Per-namespace data: `crate::sync::SpinRwLock` (read-heavy)
//!
//! ## Lock Ordering
//!
//! VFS locks → Namespace locks → Filesystem context → Per-CPU scheduler → TASKLIST

pub mod cgroup;
pub mod common;
pub mod inum;
pub mod listns;
pub mod pid;
pub mod setns;
pub mod tree;
pub mod user;
pub mod uts;

use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::{arc_nofail, try_arc};
use alloc::sync::Arc;
use spin::LazyLock;

pub use crate::fs::mount::ns::{INIT_MNT_NS, MntEvents, MntNamespace, init_mnt_ns};
pub use crate::net::netns::{ActiveNetRef, INIT_NET_NS, NetNamespace, NetRef};
pub use cgroup::{CgroupNamespace, INIT_CGROUP_NS};
pub use common::{ActiveNsRef, Namespace, NsActive, NsCommon, NsRef};
pub use pid::{INIT_PID_NS, PidNamespace};
pub use setns::sys_setns;
#[cfg(test)]
pub use user::UidGidMap;
pub use user::{INIT_USER_NS, UserNamespace};
pub use uts::{INIT_UTS_NS, UtsNamespace};

use crate::ipc::{INIT_IPC_NS, IpcNamespace};

// ============================================================================
// Namespace Clone Flags (Linux compatible)
// ============================================================================

/// Create new mount namespace (CLONE_NEWNS)
pub const CLONE_NEWNS: u64 = 0x0002_0000;

/// Create new cgroup namespace
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;

/// Create new UTS namespace (hostname, domainname)
pub const CLONE_NEWUTS: u64 = 0x0400_0000;

/// Create new IPC namespace
pub const CLONE_NEWIPC: u64 = 0x0800_0000;

/// Create new user namespace
pub const CLONE_NEWUSER: u64 = 0x1000_0000;

/// Create new PID namespace
pub const CLONE_NEWPID: u64 = 0x2000_0000;

/// Create new network namespace
pub const CLONE_NEWNET: u64 = 0x4000_0000;

/// Mask of all namespace clone flags
pub const CLONE_NS_FLAGS: u64 = CLONE_NEWNS
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWPID
    | CLONE_NEWNET
    | CLONE_NEWUSER
    | CLONE_NEWCGROUP;

// ============================================================================
// NsProxy - Namespace Proxy
// ============================================================================

/// Namespace proxy - holds active references to all non-user namespaces for a
/// task (and a passive reference to its user namespace, whose active reference
/// is held by the task's credentials in `TaskInner.user_ns`).
///
/// Like Linux's `struct nsproxy`, this is shared between threads
/// that share namespaces. When a CLONE_NEW* flag is used, a new
/// NsProxy is created with the new namespace.
///
/// ## Reference Counting
///
/// NsProxy is reference-counted via Arc. Multiple tasks can share
/// the same NsProxy (e.g., threads created without CLONE_NEW* flags).
/// Active namespace references are held via [`NsActive<T>`], so dropping
/// the last `Arc<NsProxy>` automatically puts every active reference
/// exactly once.
pub struct NsProxy {
    /// UTS namespace (hostname, domainname)
    pub uts_ns: NsActive<UtsNamespace>,

    /// Mount namespace (filesystem view)
    pub mnt_ns: NsActive<MntNamespace>,

    /// PID namespace its children go to (Linux pid_ns_for_children;
    /// the task's own is `Task::pid_ns`)
    pub pid_ns: NsActive<PidNamespace>,

    /// User namespace (UID/GID mapping); the task's credentials hold the
    /// active reference (`TaskInner.user_ns`)
    pub user_ns: Arc<UserNamespace>,

    /// IPC namespace (SysV IPC isolation)
    pub ipc_ns: NsActive<IpcNamespace>,

    /// Network namespace (network stack isolation)
    pub net_ns: ActiveNetRef,

    /// Cgroup namespace (cgroup hierarchy virtualization)
    pub cgroup_ns: NsActive<CgroupNamespace>,
    // Future namespaces:
    // pub time_ns: NsActive<TimeNamespace>,
}

impl NsProxy {
    /// Create the initial (root) nsproxy
    fn new_init() -> Self {
        Self {
            uts_ns: NsActive::new_initial(INIT_UTS_NS.clone()),
            mnt_ns: NsActive::new_initial(INIT_MNT_NS.clone()),
            pid_ns: NsActive::new_initial(INIT_PID_NS.clone()),
            user_ns: INIT_USER_NS.clone(),
            ipc_ns: NsActive::new_initial(INIT_IPC_NS.clone()),
            net_ns: ActiveNetRef::new(INIT_NET_NS.clone()),
            cgroup_ns: NsActive::new_initial(INIT_CGROUP_NS.clone()),
        }
    }

    /// A copy sharing every namespace (Linux create_new_namespaces with
    /// no flags)
    pub fn dup(&self) -> Self {
        Self {
            uts_ns: self.uts_ns.clone(),
            mnt_ns: self.mnt_ns.clone(),
            pid_ns: self.pid_ns.clone(),
            user_ns: self.user_ns.clone(),
            ipc_ns: self.ipc_ns.clone(),
            net_ns: self.net_ns.clone(),
            cgroup_ns: self.cgroup_ns.clone(),
        }
    }

    /// Copy this nsproxy, optionally creating new namespaces
    ///
    /// For each CLONE_NEW* flag set, create a new namespace.
    /// For flags not set, share the existing namespace.
    ///
    /// # Arguments
    /// * `flags` - Clone flags (CLONE_NEWUTS, CLONE_NEWNS, etc.)
    ///
    /// # Returns
    /// * `Ok(Arc<NsProxy>)` - New nsproxy (may share namespaces with self)
    /// * `Err(errno)` - On allocation failure
    pub fn copy(&self, flags: u64, fs: Option<&crate::fs::FsStruct>) -> KernelResult<Arc<Self>> {
        // First: every new namespace is owned by it (Linux
        // create_new_namespaces' user_ns, the new creds')
        let user_ns = if flags & CLONE_NEWUSER != 0 {
            UserNamespace::clone_ns(&self.user_ns)?
        } else {
            self.user_ns.clone()
        };

        let uts_ns = if flags & CLONE_NEWUTS != 0 {
            NsActive::new_initial(self.uts_ns.clone_ns(&user_ns)?)
        } else {
            self.uts_ns.clone()
        };

        let mnt_ns = if flags & CLONE_NEWNS != 0 {
            NsActive::new_initial(self.mnt_ns.clone_ns(fs, &user_ns)?)
        } else {
            self.mnt_ns.clone()
        };

        let pid_ns = if flags & CLONE_NEWPID != 0 {
            NsActive::new_initial(PidNamespace::clone_ns(self.pid_ns.passive(), &user_ns)?)
        } else {
            self.pid_ns.clone()
        };

        let ipc_ns = if flags & CLONE_NEWIPC != 0 {
            NsActive::new_initial(self.ipc_ns.clone_ns(&user_ns)?)
        } else {
            self.ipc_ns.clone()
        };

        let net_ns = if flags & CLONE_NEWNET != 0 {
            ActiveNetRef::new(self.net_ns.clone_ns(&user_ns)?)
        } else {
            self.net_ns.clone()
        };

        let cgroup_ns = if flags & CLONE_NEWCGROUP != 0 {
            // Rooted at the caller's cgroup (Linux copy_cgroup_ns:
            // current's css_set, the parent's for a clone)
            let cg = crate::task::current::current().cgroup.lock().clone();
            NsActive::new_initial(
                self.cgroup_ns
                    .clone_ns(cg.unwrap_or_else(|| self.cgroup_ns.root()), &user_ns)?,
            )
        } else {
            self.cgroup_ns.clone()
        };

        try_arc(Self {
            uts_ns,
            mnt_ns,
            pid_ns,
            user_ns,
            ipc_ns,
            net_ns,
            cgroup_ns,
        })
    }
}

/// Initial (root) namespace proxy
///
/// All tasks inherit from this unless they create new namespaces.
pub static INIT_NSPROXY: LazyLock<Arc<NsProxy>> = LazyLock::new(|| arc_nofail(NsProxy::new_init()));

// ============================================================================
// Task-NsProxy Mapping (following FsStruct pattern)
// ============================================================================

// =============================================================================
// Task NS accessors - Task.nsproxy under its alloc_lock (Linux task_lock)
// =============================================================================

use crate::task::Task;
use crate::task::current::current;

/// Initialize the nsproxy of task `t`
///
/// Called when creating a new task to set up its namespace context, or
/// by the task itself (unshare, setns; Linux switch_task_namespaces).
pub fn init_task_ns(t: &Task, nsproxy: Arc<NsProxy>) {
    let old = t.task_lock().set_nsproxy(Some(nsproxy));
    drop(old);
}

/// The NsProxy of task `t`
///
/// Returns a cloned Arc (increments refcount), under its alloc_lock;
/// the current task's is `current().nsproxy()`, lock-free (Linux
/// current->nsproxy).
pub fn get_task_ns(t: &Task) -> Option<Arc<NsProxy>> {
    t.task_lock().nsproxy().cloned()
}

/// Remove nsproxy when task exits
///
/// This decrements the Arc refcount. If this was the last reference
/// (no other tasks sharing this NsProxy), the NsProxy is dropped,
/// which in turn drops the namespace references (after the task's
/// alloc_lock is released: a network namespace's teardown takes RTNL).
pub fn exit_task_ns(t: &Task) {
    let ns = t.task_lock().set_nsproxy(None);
    drop(ns);
}

/// New namespaces other than a user namespace need CAP_SYS_ADMIN (Linux
/// copy_namespaces, unshare_nsproxy_namespaces); a user namespace alone
/// needs none. Linux checks in the new user namespace when CLONE_NEWUSER
/// comes with them, where the caller holds every capability; hk's user
/// namespaces grant none (BUGS.md), so it checks the caller's own.
fn may_create_namespaces(ns_flags: u64) -> bool {
    ns_flags & !CLONE_NEWUSER == 0 || crate::task::capable(crate::task::CAP_SYS_ADMIN)
}

/// The namespaces a child of the caller gets (Linux copy_namespaces,
/// reading current->nsproxy lock-free): new ones for the CLONE_NEW*
/// flags, else the caller's. `child_fs` is
/// the child's fs context, moved to the copies of its root's and cwd's
/// mounts in a new mount namespace. Built before the child is visible,
/// so a failure leaves nothing behind.
pub fn fork_nsproxy(
    flags: u64,
    child_fs: Option<&crate::fs::FsStruct>,
) -> KernelResult<Arc<NsProxy>> {
    let ns_flags = flags & CLONE_NS_FLAGS;
    // CLONE_NEWNS with a shared fs struct was refused before any work
    // (`fork::clone_flags_ok`, Linux copy_process); the child's own
    // copy follows its new mounts
    if !may_create_namespaces(ns_flags) {
        return Err(KernelError::NotPermitted);
    }
    // A new ipc namespace cannot share the undo list (Linux
    // copy_namespaces): the old namespace's arrays are unreachable
    // from it
    let both = CLONE_NEWIPC | CLONE_SYSVSEM;
    if flags & both == both {
        return Err(KernelError::InvalidArgument);
    }
    let parent_ns = current().nsproxy().unwrap_or_else(|| INIT_NSPROXY.clone());
    if ns_flags == 0 {
        return Ok(parent_ns);
    }
    parent_ns.copy(ns_flags, child_fs)
}

// ============================================================================
// Accessor Functions (for syscall handlers)
// ============================================================================

/// Get current task's UTS namespace
///
/// Returns the UTS namespace for the calling task, or the init
/// namespace if no namespace context is set.
pub fn current_uts_ns() -> Arc<UtsNamespace> {
    current()
        .nsproxy()
        .map(|ns| ns.uts_ns.passive().clone())
        .unwrap_or_else(|| INIT_UTS_NS.clone())
}

/// Get current task's mount namespace
///
/// Returns the mount namespace for the calling task, or the init
/// namespace if no namespace context is set.
pub fn current_mnt_ns() -> Arc<MntNamespace> {
    current()
        .nsproxy()
        .map(|ns| ns.mnt_ns.passive().clone())
        .unwrap_or_else(|| INIT_MNT_NS.clone())
}

/// Get current task's cgroup namespace
///
/// Returns the cgroup namespace for the calling task, or the init
/// namespace if no namespace context is set.
pub fn current_cgroup_ns() -> Arc<CgroupNamespace> {
    current()
        .nsproxy()
        .map(|ns| ns.cgroup_ns.passive().clone())
        .unwrap_or_else(|| INIT_CGROUP_NS.clone())
}

/// Get current task's user namespace
///
/// Returns the user namespace for the calling task, or the init
/// namespace if no namespace context is set.
pub fn current_user_ns() -> Arc<UserNamespace> {
    current()
        .nsproxy()
        .map(|ns| ns.user_ns.clone())
        .unwrap_or_else(|| INIT_USER_NS.clone())
}

/// `ns` is one of the caller's own namespaces (Linux
/// is_current_namespace): its nsproxy's, its credentials' user
/// namespace, its own pid namespace (Linux task_active_pid_ns)
pub fn is_current_namespace(ns: &NsRef) -> bool {
    let np = current().nsproxy().unwrap_or_else(|| INIT_NSPROXY.clone());
    match ns {
        NsRef::Mnt(n) => Arc::ptr_eq(n, np.mnt_ns.passive()),
        NsRef::Uts(n) => Arc::ptr_eq(n, np.uts_ns.passive()),
        NsRef::Ipc(n) => Arc::ptr_eq(n, np.ipc_ns.passive()),
        NsRef::Net(n) => Arc::ptr_eq(n.passive(), np.net_ns.passive()),
        NsRef::Pid(n) => core::ptr::eq(Arc::as_ptr(n), crate::task::pid::current_pid_ns()),
        NsRef::User(n) => Arc::ptr_eq(n, &np.user_ns),
        NsRef::Cgroup(n) => Arc::ptr_eq(n, np.cgroup_ns.passive()),
    }
}

/// The caller may see every namespace (Linux may_see_all_namespaces):
/// in the initial pid namespace with CAP_SYS_ADMIN over its owner (hk's
/// capabilities ignore user namespaces, BUGS.md: the caller's own)
pub fn may_see_all_namespaces() -> bool {
    crate::task::pid::current_pid_ns().level == 0
        && crate::task::capable(crate::task::CAP_SYS_ADMIN)
}

/// Get current task's network namespace
///
/// Returns the network namespace for the calling task, or the init
/// namespace if no namespace context is set.
pub fn current_net_ns() -> NetRef {
    current()
        .nsproxy()
        .map(|ns| ns.net_ns.to_net_ref())
        .unwrap_or_else(|| INIT_NET_NS.clone())
}

// ============================================================================
// Unshare Syscall
// ============================================================================

/// Currently supported namespace flags for unshare
///
/// We support UTS, mount, PID, user, IPC, and network namespaces.
const SUPPORTED_NS_FLAGS: u64 = CLONE_NEWUTS
    | CLONE_NEWNS
    | CLONE_NEWPID
    | CLONE_NEWUSER
    | CLONE_NEWIPC
    | CLONE_NEWNET
    | CLONE_NEWCGROUP;

/// CLONE_SYSVSEM flag - used by unshare to detach from shared semundo
const CLONE_SYSVSEM: u64 = 0x00040000;

/// sys_unshare - disassociate parts of the process execution context
///
/// Creates new namespaces for the calling process, disassociating from
/// the parent's namespace(s).
///
/// # Arguments
/// * `unshare_flags` - Bitwise OR of CLONE_NEW* flags
///
/// # Returns
/// * 0 on success
/// * -EPERM if unprivileged and namespace requires privilege
/// * -EINVAL if unsupported flags are specified
///
/// # Notes
/// Unlike clone(), unshare() always affects the calling thread.
/// The new namespace takes effect immediately.
pub fn sys_unshare(unshare_flags: u64) -> KernelResult<()> {
    let ns_flags = unshare_flags & CLONE_NS_FLAGS;
    // A new ipc namespace also leaves the undo list (Linux ksys_unshare):
    // the old namespace's arrays are unreachable from it
    let sysvsem = unshare_flags & (CLONE_SYSVSEM | CLONE_NEWIPC) != 0;
    if ns_flags & !SUPPORTED_NS_FLAGS != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !may_create_namespaces(ns_flags) {
        return Err(KernelError::NotPermitted);
    }
    // Everything new is made before anything changes (Linux
    // unshare_fs, unshare_nsproxy_namespaces, then the switch): a
    // failure leaves the task as it was. CLONE_NEWNS implies CLONE_FS:
    // a private fs struct, moved to the copies of its mounts
    let mut new = None;
    if ns_flags != 0 {
        let fs = if ns_flags & CLONE_NEWNS != 0 {
            crate::task::current::current_fs()
                .map(|f| f.copy())
                .transpose()?
        } else {
            None
        };
        let current_ns = current().nsproxy().unwrap_or_else(|| INIT_NSPROXY.clone());
        let ns = current_ns.copy(ns_flags, fs.as_deref())?;
        new = Some((fs, ns));
    }
    if sysvsem {
        // Detach from the undo list as exit does (Linux exit_sem): its
        // adjustments are applied if this task was the last sharing it
        crate::ipc::sem::exit_sem(&current());
    }
    if let Some((fs, ns)) = new {
        if let Some(f) = fs {
            crate::fs::init_task_fs(&current(), f);
        }
        switch_task_namespaces(&current(), ns);
    }
    Ok(())
}

/// Switch task `t`'s namespaces to a new nsproxy
///
/// This atomically replaces the task's nsproxy. Used by both
/// unshare() and setns(). A new user namespace is the task's
/// credentials' too, which move their active reference to it (Linux
/// commit_creds -> switch_cred_namespaces).
pub fn switch_task_namespaces(t: &Task, new_ns: Arc<NsProxy>) {
    crate::task::cred::switch_cred_namespaces(t, &new_ns.user_ns);
    init_task_ns(t, new_ns);
}
