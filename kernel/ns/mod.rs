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
//! A namespace's data lock is a leaf, taken with no task lock held: the
//! `Arc<NsProxy>` is cloned out under `alloc_lock` first (doc/LOCKING.md).

mod cgroup;
mod common;
pub mod inum;
pub mod listns;
pub mod pid;
mod setns;
pub mod tree;
mod user;
pub mod uts;

use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::{arc_nofail, try_arc};
use alloc::sync::Arc;

pub use crate::fs::mount::ns::{MntEvents, MntNamespace, init_mnt_ns};
pub use crate::net::core::netns::{ActiveNetRef, NetNamespace, NetRef};
pub use cgroup::{CgroupNamespace, init_cgroup_ns};
pub use common::{ActiveNsRef, Namespace, NsActive, NsCommon, NsRef};
pub use pid::{PidNamespace, init_pid_ns};
pub use setns::sys_setns;
#[cfg(test)]
pub use user::UidGidMap;
pub use user::{UserNamespace, init_user_ns};
pub use uts::{UtsNamespace, init_uts_ns};

use crate::ipc::{IpcNamespace, init_ipc_ns};

// Namespace Clone Flags (Linux compatible)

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

// NsProxy - Namespace Proxy

/// Namespace proxy - holds active references to all non-user namespaces for a
/// task. A task's user namespace lives on its credentials (`Cred.user_ns`),
/// matching Linux `struct nsproxy` and `struct cred`.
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

    /// IPC namespace (SysV IPC isolation)
    pub ipc_ns: NsActive<IpcNamespace>,

    /// Network namespace (network stack isolation)
    pub net_ns: ActiveNetRef,

    /// Cgroup namespace (cgroup hierarchy virtualization)
    pub cgroup_ns: NsActive<CgroupNamespace>,
}

impl NsProxy {
    /// Create the initial (root) nsproxy
    fn new_init() -> Self {
        Self {
            uts_ns: NsActive::new_initial(init_uts_ns().clone()),
            mnt_ns: NsActive::new_initial(init_mnt_ns().clone()),
            pid_ns: NsActive::new_initial(init_pid_ns().clone()),
            ipc_ns: NsActive::new_initial(init_ipc_ns().clone()),
            net_ns: ActiveNetRef::new(crate::net::init_net_ns()),
            cgroup_ns: NsActive::new_initial(init_cgroup_ns().clone()),
        }
    }

    /// A copy sharing every namespace (Linux create_new_namespaces with
    /// no flags)
    pub fn dup(&self) -> Self {
        Self {
            uts_ns: self.uts_ns.clone(),
            mnt_ns: self.mnt_ns.clone(),
            pid_ns: self.pid_ns.clone(),
            ipc_ns: self.ipc_ns.clone(),
            net_ns: self.net_ns.clone(),
            cgroup_ns: self.cgroup_ns.clone(),
        }
    }

    /// Copy this nsproxy, optionally creating new non-user namespaces owned by
    /// `user_ns` (Linux `create_new_namespaces`).
    ///
    /// For each non-user `CLONE_NEW*` flag set, create a new namespace owned
    /// by `user_ns`. For flags not set, share the existing namespace. `fs` is
    /// the fs context a new mount namespace moves to the copies of its root's
    /// and cwd's mounts. `self` is the caller's: `CLONE_NEWPID` is `EINVAL`
    /// unless the caller is in the pid namespace its children get.
    pub fn copy(
        &self,
        flags: u64,
        user_ns: &Arc<UserNamespace>,
        fs: Option<&crate::fs::FsStruct>,
        cgroup_root: Option<&Arc<crate::cgroup::Cgroup>>,
    ) -> KernelResult<Arc<Self>> {
        let uts_ns = if flags & CLONE_NEWUTS != 0 {
            NsActive::new_initial(self.uts_ns.clone_ns(user_ns)?)
        } else {
            self.uts_ns.clone()
        };

        let mnt_ns = if flags & CLONE_NEWNS != 0 {
            NsActive::new_initial(self.mnt_ns.clone_ns(fs, user_ns)?)
        } else {
            self.mnt_ns.clone()
        };

        let pid_ns = if flags & CLONE_NEWPID != 0 {
            // Only from inside the namespace the children are made in
            // (Linux copy_pid_ns): one made by unshare that no child
            // entered yet would be left with no init, and its
            // descendants with it
            let inside = core::ptr::eq(
                crate::task::pid::current_pid_ns(),
                Arc::as_ptr(self.pid_ns.passive()),
            );
            if !inside {
                return Err(KernelError::InvalidArgument);
            }
            NsActive::new_initial(PidNamespace::clone_ns(self.pid_ns.passive(), user_ns)?)
        } else {
            self.pid_ns.clone()
        };

        let ipc_ns = if flags & CLONE_NEWIPC != 0 {
            NsActive::new_initial(self.ipc_ns.clone_ns(user_ns)?)
        } else {
            self.ipc_ns.clone()
        };

        let net_ns = if flags & CLONE_NEWNET != 0 {
            ActiveNetRef::new(self.net_ns.clone_ns(user_ns)?)
        } else {
            self.net_ns.clone()
        };

        let cgroup_ns = if flags & CLONE_NEWCGROUP != 0 {
            // Rooted at the target cgroup (CLONE_INTO_CGROUP, Linux
            // ef2c41cf38a7) or else the caller's current cgroup.
            let cg = cgroup_root
                .cloned()
                .or_else(|| crate::task::current::current().cgroup.lock().clone());
            NsActive::new_initial(
                self.cgroup_ns
                    .clone_ns(cg.unwrap_or_else(|| self.cgroup_ns.root()), user_ns)?,
            )
        } else {
            self.cgroup_ns.clone()
        };

        try_arc(Self {
            uts_ns,
            mnt_ns,
            pid_ns,
            ipc_ns,
            net_ns,
            cgroup_ns,
        })
    }
}

/// Initial (root) namespace proxy
///
/// All tasks inherit from this unless they create new namespaces.
static INIT_NSPROXY: spin::Once<Arc<NsProxy>> = spin::Once::new();

/// Initialize the early initial namespaces and `init_struct_pid` that do not
/// depend on `init_net` or `CGROUP_ROOT` (called before `net::init()`).
pub fn init_early() {
    user::init();
    uts::init();
    pid::init();
    crate::task::pid::init();
    crate::ipc::init();
    crate::fs::mount::ns::init();
}

/// Initialize the initial cgroup namespace (after `cgroup::cgroup_init_early`)
/// and the initial `NsProxy` (after `net::init`).
pub fn init() {
    cgroup::init();
    INIT_NSPROXY.call_once(|| arc_nofail(NsProxy::new_init()));
}

/// Borrow the initial (root) namespace proxy (Linux `&init_nsproxy`).
pub fn init_nsproxy() -> &'static Arc<NsProxy> {
    #[cfg(not(test))]
    {
        INIT_NSPROXY
            .get()
            .expect("ns: init_nsproxy accessed before ns::init")
    }
    #[cfg(test)]
    {
        INIT_NSPROXY.call_once(|| arc_nofail(NsProxy::new_init()))
    }
}

// Task NS accessors - Task.nsproxy under its alloc_lock (Linux task_lock)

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
/// reading current->nsproxy lock-free): new ones for the non-user CLONE_NEW*
/// flags (owned by `user_ns`, the child's credentials' user namespace), else
/// the caller's. `child_fs` is the child's fs context, moved to the copies of
/// its root's and cwd's mounts in a new mount namespace. Built before the
/// child is visible, so a failure leaves nothing behind.
pub fn fork_nsproxy(
    flags: u64,
    user_ns: &Arc<UserNamespace>,
    child_fs: Option<&crate::fs::FsStruct>,
    cgroup_root: Option<&Arc<crate::cgroup::Cgroup>>,
) -> KernelResult<Arc<NsProxy>> {
    let ns_flags = flags & (CLONE_NS_FLAGS & !CLONE_NEWUSER);
    // CLONE_NEWNS with a shared fs struct was refused before any work
    // (`fork::clone_flags_ok`, Linux copy_process); the child's own
    // copy follows its new mounts
    if !may_create_namespaces(ns_flags) {
        return Err(KernelError::NotPermitted);
    }
    // A new ipc namespace cannot share the undo list (Linux
    // copy_namespaces): the old namespace's arrays are unreachable
    // from it
    let both = CLONE_NEWIPC | crate::task::clone_flags::CLONE_SYSVSEM;
    if flags & both == both {
        return Err(KernelError::InvalidArgument);
    }
    let parent_ns = current()
        .nsproxy()
        .unwrap_or_else(|| init_nsproxy().clone());
    if ns_flags == 0 {
        return Ok(parent_ns);
    }
    parent_ns.copy(ns_flags, user_ns, child_fs, cgroup_root)
}

// Accessor Functions (for syscall handlers)

/// Get current task's UTS namespace
///
/// Returns the UTS namespace for the calling task, or the init
/// namespace if no namespace context is set.
pub fn current_uts_ns() -> Arc<UtsNamespace> {
    current()
        .nsproxy()
        .map(|ns| ns.uts_ns.passive().clone())
        .unwrap_or_else(|| init_uts_ns().clone())
}

/// Get current task's mount namespace
///
/// Returns the mount namespace for the calling task, or the init
/// namespace if no namespace context is set.
pub fn current_mnt_ns() -> Arc<MntNamespace> {
    current()
        .nsproxy()
        .map(|ns| ns.mnt_ns.passive().clone())
        .unwrap_or_else(|| init_mnt_ns().clone())
}

/// Get current task's cgroup namespace
///
/// Returns the cgroup namespace for the calling task, or the init
/// namespace if no namespace context is set.
pub fn current_cgroup_ns() -> Arc<CgroupNamespace> {
    current()
        .nsproxy()
        .map(|ns| ns.cgroup_ns.passive().clone())
        .unwrap_or_else(|| init_cgroup_ns().clone())
}

/// Get current task's user namespace (from its credentials, Linux
/// `current_user_ns`).
pub fn current_user_ns() -> Arc<UserNamespace> {
    crate::task::with_current_cred(crate::task::Cred::user_ns)
}

/// `ns` is one of the caller's own namespaces (Linux
/// is_current_namespace): its nsproxy's, its credentials' user
/// namespace, its own pid namespace (Linux task_active_pid_ns)
pub fn is_current_namespace(ns: &NsRef) -> bool {
    if let NsRef::User(n) = ns {
        return Arc::ptr_eq(n, &current_user_ns());
    }
    let np = current()
        .nsproxy()
        .unwrap_or_else(|| init_nsproxy().clone());
    match ns {
        NsRef::Mnt(n) => Arc::ptr_eq(n, np.mnt_ns.passive()),
        NsRef::Uts(n) => Arc::ptr_eq(n, np.uts_ns.passive()),
        NsRef::Ipc(n) => Arc::ptr_eq(n, np.ipc_ns.passive()),
        NsRef::Net(n) => Arc::ptr_eq(n.passive(), np.net_ns.passive()),
        NsRef::Pid(n) => core::ptr::eq(Arc::as_ptr(n), crate::task::pid::current_pid_ns()),
        NsRef::User(_) => unreachable!(),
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
        .unwrap_or_else(crate::net::init_net_ns)
}

/// The non-user namespaces unshare(2) moves the caller to for the
/// `CLONE_NEW*` flags in `flags` (owned by `user_ns`), `None` if no
/// non-user namespace flag is set (Linux `unshare_nsproxy_namespaces`):
/// not yet installed. `fs` is the fs context the caller will have, moved
/// to the copies of its root's and cwd's mounts in a new mount namespace.
/// `EPERM` without `CAP_SYS_ADMIN`; `ENOMEM`, `ENOSPC`.
pub fn unshare_nsproxy(
    flags: u64,
    user_ns: &Arc<UserNamespace>,
    fs: Option<&crate::fs::FsStruct>,
) -> KernelResult<Option<Arc<NsProxy>>> {
    let ns_flags = flags & (CLONE_NS_FLAGS & !CLONE_NEWUSER);
    if ns_flags == 0 {
        return Ok(None);
    }
    if !may_create_namespaces(ns_flags) {
        return Err(KernelError::NotPermitted);
    }
    let cur = current()
        .nsproxy()
        .unwrap_or_else(|| init_nsproxy().clone());
    cur.copy(ns_flags, user_ns, fs, None).map(Some)
}

/// Switch task `t`'s non-user namespaces to a new nsproxy (Linux
/// `switch_task_namespaces`).
///
/// Atomically replaces `Task.nsproxy`. Used by both `unshare()` and
/// `setns()`. User namespace changes go through `cred::commit_creds`.
pub fn switch_task_namespaces(t: &Task, new_ns: Arc<NsProxy>) {
    init_task_ns(t, new_ns);
}
