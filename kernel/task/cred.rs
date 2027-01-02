//! Task credentials, identity newtypes, and credential transitions
//!
//! Mirrors Linux `kernel/cred.c`:
//! - [`Uid`] and [`Gid`] distinct `#[repr(transparent)]` newtypes
//! - [`Cred`], [`CredRcu`], [`TaskCred`], [`CredOverride`], [`CredGuard`], and [`GroupInfo`]
//! - Single [`prepare_creds`] / edit / [`commit_creds`] and [`override_creds`] lifecycles
//! - Pure credential transition helpers shared by `set*uid` / `set*gid`
//! - `capget` and `capset` syscalls

use super::Task;
use super::cap::{
    CAP_EMPTY_SET, CAP_FULL_SET, CAP_SETPCAP, Cap, KernelCap, cap_fix_setfsuid, cap_fix_setuid,
    capable,
};
use super::clone_flags::CLONE_THREAD;
use super::current::{current, current_tid, with_current_cred};
use super::tasklist::TASKLIST;
use super::ucount::{Ucount, UcountsRef, flag_nproc_exceeded};
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::{arc_nofail, try_arc};
use alloc::sync::Arc;
use core::fmt;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicPtr, Ordering};

// Uid / Gid newtypes

/// User ID newtype (Linux `kuid_t`).
///
/// Distinct from [`Gid`] so accidentally swapping a user ID and group ID
/// is caught at compile time.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Uid(u32);

impl Uid {
    /// Superuser UID (`0`).
    pub const ROOT: Self = Self(0);
    /// Invalid / sentinel UID (`u32::MAX`, `-1` in `setre*`/`setres*`/`setfsuid`).
    const INVALID: Self = Self(u32::MAX);

    /// Wrap a raw `u32` UID (at syscall/ABI or filesystem boundaries).
    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Convert a raw `-1`-sentinel `u32` into `Option<Uid>` (`None` for [`Self::INVALID`]).
    #[inline]
    pub const fn from_opt(raw: u32) -> Option<Self> {
        if raw == Self::INVALID.0 {
            None
        } else {
            Some(Self(raw))
        }
    }

    /// Return the underlying raw `u32`.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// True if this is root (`Uid::ROOT`).
    #[inline]
    pub const fn is_root(self) -> bool {
        self.0 == Self::ROOT.0
    }

    /// True if this is not the invalid sentinel (`Uid::INVALID`).
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != Self::INVALID.0
    }
}

impl fmt::Display for Uid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Group ID newtype (Linux `kgid_t`).
///
/// Distinct from [`Uid`] so accidentally swapping a group ID and user ID
/// is caught at compile time.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Gid(u32);

impl Gid {
    /// Root GID (`0`).
    pub const ROOT: Self = Self(0);
    /// Invalid / sentinel GID (`u32::MAX`, `-1` in `setre*`/`setres*`/`setfsgid`).
    const INVALID: Self = Self(u32::MAX);

    /// Wrap a raw `u32` GID (at syscall/ABI or filesystem boundaries).
    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Convert a raw `-1`-sentinel `u32` into `Option<Gid>` (`None` for [`Self::INVALID`]).
    #[inline]
    pub const fn from_opt(raw: u32) -> Option<Self> {
        if raw == Self::INVALID.0 {
            None
        } else {
            Some(Self(raw))
        }
    }

    /// Return the underlying raw `u32`.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// True if this is root (`Gid::ROOT`).
    #[inline]
    pub const fn is_root(self) -> bool {
        self.0 == Self::ROOT.0
    }

    /// True if this is not the invalid sentinel (`Gid::INVALID`).
    #[inline]
    pub const fn is_valid(self) -> bool {
        self.0 != Self::INVALID.0
    }
}

impl fmt::Display for Gid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

// Cred, CredRcu, GroupInfo

/// Task credentials (Linux-compatible model)
///
/// Linux has multiple credential sets: real, effective, saved, filesystem.
/// For permission checking, fsuid/fsgid are used. This tracks all eight IDs
/// as Linux does, plus the five capability sets.
///
/// Mirrors Linux's `struct cred` from `include/linux/cred.h`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cred {
    /// Real user ID
    pub uid: Uid,
    /// Real group ID
    pub gid: Gid,
    /// Saved set-user-ID (for setuid binaries and privilege switching)
    pub suid: Uid,
    /// Saved set-group-ID (for setgid binaries and privilege switching)
    pub sgid: Gid,
    /// Effective user ID
    pub euid: Uid,
    /// Effective group ID
    pub egid: Gid,
    /// Filesystem user ID (used for permission checks)
    pub fsuid: Uid,
    /// Filesystem group ID (used for permission checks)
    pub fsgid: Gid,

    // Capability sets (mirrors Linux's struct cred)
    /// Capabilities children can inherit
    pub cap_inheritable: KernelCap,
    /// Capabilities we're permitted to use
    pub cap_permitted: KernelCap,
    /// Capabilities we can actually use (checked by capable())
    pub cap_effective: KernelCap,
    /// Capability bounding set (limits caps that can be gained)
    pub cap_bset: KernelCap,
    /// Ambient capability set (automatically inherited by children)
    pub cap_ambient: KernelCap,
    /// Capability securebits (Linux `cred->securebits`: `securebits::SECBIT_*`)
    pub securebits: u32,
    /// Supplementary groups, sorted (Linux `group_info`)
    pub groups: GroupInfo,
    /// The real uid's counters (Linux `cred->ucounts`): a counted
    /// reference, pointed at a new uid's by `set_cred_ucounts` before a
    /// uid change is committed
    pub ucounts: UcountsRef,
    /// Owning user namespace (Linux `cred->user_ns`): `None` represents
    /// `init_user_ns()` so static `INIT_CRED` and `const fn` constructors need
    /// no runtime allocation; active reference while listed is kept in
    /// `TaskInner.user_ns` and moved by `commit_creds`.
    pub user_ns: UserNsRef,
    /// Its deferred release once a task stops publishing it (Linux
    /// `cred->rcu`, `put_cred_rcu`): `TaskCred`'s retired references
    /// go through `put_rcu`
    pub rcu: CredRcu,
}

/// A [`Cred`]'s user namespace reference (Linux `cred->user_ns`).
///
/// `None` denotes the initial user namespace (`init_user_ns()`), keeping
/// `Cred::root()` a `const fn` without touching boot-time `Once` singletons.
#[derive(Clone)]
pub struct UserNsRef(Option<Arc<crate::ns::UserNamespace>>);

impl UserNsRef {
    pub const INIT: Self = Self(None);

    pub fn from_arc(ns: Arc<crate::ns::UserNamespace>) -> Self {
        Self(Some(ns))
    }

    pub fn get(&self) -> Arc<crate::ns::UserNamespace> {
        self.0
            .clone()
            .unwrap_or_else(|| crate::ns::init_user_ns().clone())
    }
}

impl PartialEq for UserNsRef {
    fn eq(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, Some(b)) | (Some(b), None) => b.level == 0,
        }
    }
}

impl Eq for UserNsRef {}

impl fmt::Debug for UserNsRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            None => f.write_str("UserNsRef(init)"),
            Some(ns) => write!(f, "UserNsRef(level={})", ns.level),
        }
    }
}

/// A [`Cred`]'s `RcuPuts`: a copy gets a fresh one, and it takes no
/// part in comparison or printing
#[derive(Default)]
pub struct CredRcu(crate::sync::rcu::RcuPuts);

impl CredRcu {
    pub const fn new() -> Self {
        Self(crate::sync::rcu::RcuPuts::new())
    }
}

impl Clone for CredRcu {
    fn clone(&self) -> Self {
        Self::new()
    }
}

impl PartialEq for CredRcu {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for CredRcu {}

impl fmt::Debug for CredRcu {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredRcu")
    }
}

// SAFETY: a field of Cred named for this use only (CredRcu.0)
unsafe impl crate::sync::rcu::HasRcuPuts for Cred {
    fn rcu_puts(&self) -> &crate::sync::rcu::RcuPuts {
        &self.rcu.0
    }
}

/// Supplementary group list (Linux `struct group_info`): sorted and
/// shared, replaced whole by `setgroups`; empty without an allocation
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GroupInfo(Option<Arc<[Gid]>>);

/// Linux `NGROUPS_MAX`
pub const NGROUPS_MAX: usize = 65536;

impl GroupInfo {
    pub const EMPTY: Self = Self(None);

    /// A list from any order (Linux `groups_sort`; duplicates kept, as
    /// Linux does)
    pub fn new(mut gids: alloc::vec::Vec<Gid>) -> Self {
        if gids.is_empty() {
            return Self::EMPTY;
        }
        gids.sort_unstable();
        Self(Some(gids.into()))
    }

    pub fn as_slice(&self) -> &[Gid] {
        self.0.as_deref().unwrap_or(&[])
    }

    /// Linux `groups_search`
    pub fn contains(&self, gid: Gid) -> bool {
        self.as_slice().binary_search(&gid).is_ok()
    }
}

impl Cred {
    /// Root credentials (uid=0, gid=0, full capabilities)
    pub const fn root() -> Self {
        Self {
            uid: Uid::ROOT,
            gid: Gid::ROOT,
            suid: Uid::ROOT,
            sgid: Gid::ROOT,
            euid: Uid::ROOT,
            egid: Gid::ROOT,
            fsuid: Uid::ROOT,
            fsgid: Gid::ROOT,
            cap_inheritable: CAP_EMPTY_SET,
            cap_permitted: CAP_FULL_SET,
            cap_effective: CAP_FULL_SET,
            cap_bset: CAP_FULL_SET,
            cap_ambient: CAP_EMPTY_SET, // Ambient starts empty even for root
            securebits: 0,
            groups: GroupInfo::EMPTY,
            ucounts: UcountsRef::INIT,
            user_ns: UserNsRef::INIT,
            rcu: CredRcu::new(),
        }
    }

    /// This credential set's owning user namespace (Linux `cred->user_ns`).
    pub fn user_ns(&self) -> Arc<crate::ns::UserNamespace> {
        self.user_ns.get()
    }

    /// Create credentials for a specific user/group
    ///
    /// Sets all credential fields (uid, suid, euid, fsuid) to the same value.
    /// For root (`Uid::ROOT`), grants full capabilities.
    /// For non-root, grants empty capabilities. The counters are root's
    /// until `set_cred_ucounts` points them at `uid`'s.
    #[cfg(test)]
    pub const fn new(uid: Uid, gid: Gid) -> Self {
        let (caps, bset) = if uid.is_root() {
            (CAP_FULL_SET, CAP_FULL_SET)
        } else {
            (CAP_EMPTY_SET, CAP_FULL_SET) // Bounding set is full even for non-root
        };

        Self {
            uid,
            gid,
            suid: uid,
            sgid: gid,
            euid: uid,
            egid: gid,
            fsuid: uid,
            fsgid: gid,
            cap_inheritable: CAP_EMPTY_SET,
            cap_permitted: caps,
            cap_effective: caps,
            cap_bset: bset,
            cap_ambient: CAP_EMPTY_SET,
            securebits: 0,
            groups: GroupInfo::EMPTY,
            ucounts: UcountsRef::INIT,
            user_ns: UserNsRef::INIT,
            rcu: CredRcu::new(),
        }
    }

    /// Whether `cap` is set in the effective capability set.
    #[inline]
    pub const fn has_cap(&self, cap: Cap) -> bool {
        self.cap_effective.has(cap)
    }

    /// Linux `in_group_p`: matches `fsgid` or any supplementary group.
    #[inline]
    pub fn in_group(&self, gid: Gid) -> bool {
        self.fsgid == gid || self.groups.contains(gid)
    }
}

impl Default for Cred {
    fn default() -> Self {
        Self::root()
    }
}

// Linux-style prepare_creds / edit / commit_creds builder

/// Uniquely-owned mutable credential draft returned by [`prepare_creds`].
///
/// The backing `Arc<Cred>` is allocated up front so OOM is reported by
/// [`prepare_creds`] before any edits, callers mutate the draft in place
/// via `DerefMut<Target = Cred>`, and [`commit_creds`] publishes it
/// infallibly. Dropping a `PreparedCred` without committing aborts the
/// credential change (Linux `abort_creds`).
pub struct PreparedCred(Arc<Cred>);

impl PreparedCred {
    /// Wrap a newly constructed [`Cred`] into a uniquely-owned draft.
    fn from_cred(cred: Cred) -> Result<Self, KernelError> {
        Ok(Self(try_arc(cred)?))
    }

    /// Consume the draft and return the underlying `Arc<Cred>`.
    pub fn into_arc(self) -> Arc<Cred> {
        self.0
    }
}

impl Deref for PreparedCred {
    type Target = Cred;
    #[inline]
    fn deref(&self) -> &Cred {
        &self.0
    }
}

impl DerefMut for PreparedCred {
    #[inline]
    fn deref_mut(&mut self) -> &mut Cred {
        Arc::get_mut(&mut self.0).expect("PreparedCred is uniquely owned")
    }
}

/// Prepare a mutable credential draft cloned once from the current task's
/// credentials (Linux `prepare_creds`).
pub fn prepare_creds() -> Result<PreparedCred, KernelError> {
    let draft = with_current_cred(Cred::clone);
    PreparedCred::from_cred(draft)
}

/// Publish a prepared credential set to the current task (Linux
/// `commit_creds`).
///
/// Handles all side effects in one place:
/// - checks `PF_NPROC_EXCEEDED` and migrates `Ucount::Nproc` when real UID /
///   `ucounts` changed;
/// - clears `mm.dumpable` and `pdeath_signal` when effective/fs IDs changed
///   or permitted capabilities increased;
/// - publishes the new `Arc<Cred>` lock-free (`rcu_assign_pointer`), retiring
///   the old credentials via `put_rcu`.
pub fn commit_creds(new: PreparedCred) {
    let new = new.into_arc();
    let me = current();
    if me.tid() == 0 {
        return; // The boot task keeps its static root credentials
    }
    let (old_ucounts, ids_changed, user_ns_changed) = {
        // Objective credentials, not an override in force (Linux commit_creds
        // replaces real_cred and cred together).
        let g = crate::sync::rcu::read_lock();
        let old = me.cred_rcu(&g);
        let gains_caps = new.cap_permitted.0 & !old.cap_permitted.0 != 0;
        let ids_changed = old.euid != new.euid
            || old.egid != new.egid
            || old.fsuid != new.fsuid
            || old.fsgid != new.fsgid
            || gains_caps;
        let user_ns_changed = old.user_ns != new.user_ns;
        (old.ucounts.clone(), ids_changed, user_ns_changed)
    };
    let new_user_ns = user_ns_changed.then(|| new.user_ns());

    if old_ucounts.uid() != new.uid {
        flag_nproc_exceeded(&new);
    }
    // Move the task's RLIMIT_NPROC charge to its new user (Linux
    // commit_creds: inc_rlimit_ucounts before, dec after the switch).
    let moved = old_ucounts != new.ucounts;
    if moved {
        new.ucounts.inc(Ucount::Nproc, 1);
    }

    if ids_changed {
        // SAFETY: the task itself
        if let Some(mm) = unsafe { Task::mm(&me) } {
            // On the mm: every thread sharing it (Linux set_dumpable(task->mm))
            mm.set_dumpable(crate::task::dumpable::SUID_DUMP_DISABLE);
        }
        // Its parent no longer signals it at death (Linux commit_creds:
        // pdeath_signal = 0 before the new set is published); lock-free
        // atomic on Task.
        me.set_pdeath_signal(None);
    }

    // SAFETY: the task itself
    unsafe { me.set_cred(new) };

    if let Some(ns) = new_user_ns {
        switch_cred_namespaces(&me, &ns);
    }

    if moved {
        old_ucounts.dec(Ucount::Nproc, 1);
    }
}

/// Copy credentials for fork/clone (Linux `copy_creds`):
/// - `CLONE_THREAD`: share the `Arc<Cred>`
/// - Otherwise (fork): allocate an independent deep copy
pub fn copy_creds(clone_flags: u64, parent_cred: &Arc<Cred>) -> Result<Arc<Cred>, KernelError> {
    if clone_flags & CLONE_THREAD != 0 {
        Ok(parent_cred.clone())
    } else {
        try_arc((**parent_cred).clone())
    }
}

/// Task `t` (the caller itself) moves to user namespace `new` (Linux
/// `commit_creds` -> `switch_cred_namespaces` when the user namespace
/// changes): the active reference its credentials hold moves, under
/// `TASKLIST`, as `TaskInner.user_ns` is written; the old namespace is
/// dropped after it.
fn switch_cred_namespaces(t: &Task, new: &Arc<crate::ns::UserNamespace>) {
    let old = {
        let mut table = TASKLIST.write();
        let Some(mut v) = table.view_mut(t) else {
            return;
        };
        if v.user_ns
            .as_ref()
            .is_some_and(|u| Arc::ptr_eq(u.passive(), new))
        {
            return;
        }
        v.user_ns
            .replace(crate::ns::NsActive::new_initial(new.clone()))
    };
    drop(old);
}

// Deduplicated UID/GID transition helpers (pure, unit-testable)

/// Apply selective `(ruid, euid, suid)` updates to `new` and run the
/// Linux `cap_fix_setuid` transition; `fsuid` becomes the effective uid
/// whether or not that was given (Linux __sys_setreuid,
/// __sys_setresuid: `new->fsuid = new->euid`)
fn apply_resuid(
    old: &Cred,
    new: &mut Cred,
    ruid: Option<Uid>,
    euid: Option<Uid>,
    suid: Option<Uid>,
) {
    if let Some(u) = ruid {
        new.uid = u;
    }
    if let Some(u) = euid {
        new.euid = u;
    }
    if let Some(u) = suid {
        new.suid = u;
    }
    new.fsuid = new.euid;
    cap_fix_setuid(old, new);
}

/// Apply selective `(rgid, egid, sgid)` updates to `new`; `fsgid`
/// becomes the effective gid whether or not that was given (Linux
/// __sys_setregid, __sys_setresgid)
fn apply_resgid(new: &mut Cred, rgid: Option<Gid>, egid: Option<Gid>, sgid: Option<Gid>) {
    if let Some(g) = rgid {
        new.gid = g;
    }
    if let Some(g) = egid {
        new.egid = g;
    }
    if let Some(g) = sgid {
        new.sgid = g;
    }
    new.fsgid = new.egid;
}

/// The call changes nothing: each id is absent or the one in place,
/// the effective one also the filesystem one (Linux __sys_setresuid,
/// __sys_setresgid: "check for no-op"), so fsuid is left as setfsuid
/// set it
fn res_noop<T: PartialEq + Copy>(given: [Option<T>; 3], cur: [T; 3], fs: T) -> bool {
    let [r, e, s] = given;
    r.is_none_or(|v| v == cur[0])
        && e.is_none_or(|v| v == cur[1] && v == fs)
        && s.is_none_or(|v| v == cur[2])
}

/// Validate and apply Linux `setuid(uid)` semantics onto `new`.
pub fn transition_setuid(
    old: &Cred,
    new: &mut Cred,
    uid: Uid,
    can_setuid: impl FnOnce() -> bool,
) -> KernelResult<()> {
    if !uid.is_valid() {
        return Err(KernelError::InvalidArgument);
    }
    if can_setuid() {
        apply_resuid(old, new, Some(uid), Some(uid), Some(uid));
        return Ok(());
    }
    if uid == old.uid || uid == old.suid {
        apply_resuid(old, new, None, Some(uid), None);
        return Ok(());
    }
    Err(KernelError::NotPermitted)
}

/// Validate and apply Linux `setgid(gid)` semantics onto `new`.
pub fn transition_setgid(
    old: &Cred,
    new: &mut Cred,
    gid: Gid,
    can_setgid: impl FnOnce() -> bool,
) -> KernelResult<()> {
    if !gid.is_valid() {
        return Err(KernelError::InvalidArgument);
    }
    if can_setgid() {
        apply_resgid(new, Some(gid), Some(gid), Some(gid));
        return Ok(());
    }
    if gid == old.gid || gid == old.sgid {
        apply_resgid(new, None, Some(gid), None);
        return Ok(());
    }
    Err(KernelError::NotPermitted)
}

/// Validate and apply Linux `setresuid(ruid, euid, suid)` semantics onto `new`.
pub fn transition_setresuid(
    old: &Cred,
    new: &mut Cred,
    ruid: Option<Uid>,
    euid: Option<Uid>,
    suid: Option<Uid>,
    mut can_setuid: impl FnMut() -> bool,
) -> KernelResult<()> {
    if [ruid, euid, suid]
        .into_iter()
        .flatten()
        .any(|u| !u.is_valid())
    {
        return Err(KernelError::InvalidArgument);
    }
    if res_noop([ruid, euid, suid], [old.uid, old.euid, old.suid], old.fsuid) {
        return Ok(());
    }
    let is_permitted = |v: Uid| v == old.uid || v == old.euid || v == old.suid;
    for target in [ruid, euid, suid].into_iter().flatten() {
        if !is_permitted(target) && !can_setuid() {
            return Err(KernelError::NotPermitted);
        }
    }
    apply_resuid(old, new, ruid, euid, suid);
    Ok(())
}

/// Validate and apply Linux `setresgid(rgid, egid, sgid)` semantics onto `new`.
pub fn transition_setresgid(
    old: &Cred,
    new: &mut Cred,
    rgid: Option<Gid>,
    egid: Option<Gid>,
    sgid: Option<Gid>,
    mut can_setgid: impl FnMut() -> bool,
) -> KernelResult<()> {
    if [rgid, egid, sgid]
        .into_iter()
        .flatten()
        .any(|g| !g.is_valid())
    {
        return Err(KernelError::InvalidArgument);
    }
    if res_noop([rgid, egid, sgid], [old.gid, old.egid, old.sgid], old.fsgid) {
        return Ok(());
    }
    let is_permitted = |v: Gid| v == old.gid || v == old.egid || v == old.sgid;
    for target in [rgid, egid, sgid].into_iter().flatten() {
        if !is_permitted(target) && !can_setgid() {
            return Err(KernelError::NotPermitted);
        }
    }
    apply_resgid(new, rgid, egid, sgid);
    Ok(())
}

/// Validate and apply Linux `setreuid(ruid, euid)` semantics onto `new`.
pub fn transition_setreuid(
    old: &Cred,
    new: &mut Cred,
    ruid: Option<Uid>,
    euid: Option<Uid>,
    mut can_setuid: impl FnMut() -> bool,
) -> KernelResult<()> {
    if [ruid, euid].into_iter().flatten().any(|u| !u.is_valid()) {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(r) = ruid
        && r != old.uid
        && r != old.euid
        && !can_setuid()
    {
        return Err(KernelError::NotPermitted);
    }
    if let Some(e) = euid
        && e != old.uid
        && e != old.euid
        && e != old.suid
        && !can_setuid()
    {
        return Err(KernelError::NotPermitted);
    }
    // Linux: suid = new_euid if (ruid != -1) || (euid != -1 && new_euid != old.uid)
    let new_suid = if ruid.is_some() {
        Some(euid.unwrap_or(old.euid))
    } else if euid.is_some_and(|e| e != old.uid) {
        euid
    } else {
        None
    };
    apply_resuid(old, new, ruid, euid, new_suid);
    Ok(())
}

/// Validate and apply Linux `setregid(rgid, egid)` semantics onto `new`.
pub fn transition_setregid(
    old: &Cred,
    new: &mut Cred,
    rgid: Option<Gid>,
    egid: Option<Gid>,
    mut can_setgid: impl FnMut() -> bool,
) -> KernelResult<()> {
    if [rgid, egid].into_iter().flatten().any(|g| !g.is_valid()) {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(r) = rgid
        && r != old.gid
        && r != old.egid
        && !can_setgid()
    {
        return Err(KernelError::NotPermitted);
    }
    if let Some(e) = egid
        && e != old.gid
        && e != old.egid
        && e != old.sgid
        && !can_setgid()
    {
        return Err(KernelError::NotPermitted);
    }
    // Linux: sgid = new_egid if (rgid != -1) || (egid != -1 && new_egid != old.gid)
    let new_sgid = if rgid.is_some() {
        Some(egid.unwrap_or(old.egid))
    } else if egid.is_some_and(|e| e != old.gid) {
        egid
    } else {
        None
    };
    apply_resgid(new, rgid, egid, new_sgid);
    Ok(())
}

/// Validate and apply Linux `setfsuid(fsuid)` semantics onto `new`.
///
/// Returns `true` if `new` was updated and should be committed.
pub fn transition_setfsuid(
    old: &Cred,
    new: &mut Cred,
    fsuid: Uid,
    can_setuid: impl FnOnce() -> bool,
) -> bool {
    if !fsuid.is_valid() {
        return false;
    }
    let permitted = fsuid == old.uid
        || fsuid == old.euid
        || fsuid == old.suid
        || fsuid == old.fsuid
        || can_setuid();
    if !permitted {
        return false;
    }
    new.fsuid = fsuid;
    cap_fix_setfsuid(old, new);
    true
}

/// Validate and apply Linux `setfsgid(fsgid)` semantics onto `new`.
///
/// Returns `true` if `new` was updated and should be committed.
pub fn transition_setfsgid(
    old: &Cred,
    new: &mut Cred,
    fsgid: Gid,
    can_setgid: impl FnOnce() -> bool,
) -> bool {
    if !fsgid.is_valid() {
        return false;
    }
    let permitted = fsgid == old.gid
        || fsgid == old.egid
        || fsgid == old.sgid
        || fsgid == old.fsgid
        || can_setgid();
    if !permitted {
        return false;
    }
    new.fsgid = fsgid;
    true
}

// Capability syscalls (capget, capset)

/// Legacy 32-bit capability version
const _LINUX_CAPABILITY_VERSION_1: u32 = 0x19980330;
/// Deprecated 64-bit capability version
const _LINUX_CAPABILITY_VERSION_2: u32 = 0x20071026;
/// Current 64-bit capability version
const _LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;
/// Number of u32s per capability set in version 3
const _LINUX_CAPABILITY_U32S_3: usize = 2;

/// User-space capability header (for syscall ABI)
///
/// Matches Linux's `struct __user_cap_header_struct`
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CapUserHeader {
    pub version: u32,
    pub pid: i32,
}
crate::pod!(CapUserHeader { version, pid });

/// User-space capability data (for syscall ABI)
///
/// Matches Linux's `struct __user_cap_data_struct`
/// Note: For version 3, userspace provides an array of 2 of these
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct CapUserData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}
crate::pod!(CapUserData {
    effective,
    permitted,
    inheritable
});

/// Validate capability header version and return number of u32s to copy
///
/// If the version is invalid, writes the current version back to the header
/// and returns EINVAL.
fn cap_validate_magic(header: UserPtr<CapUserHeader>) -> KernelResult<(usize, i32)> {
    use crate::uaccess::{get_user, put_user};

    if header.is_null() {
        return Err(KernelError::BadAddress);
    }
    let hdr: CapUserHeader = get_user::<CapUserHeader>(header.addr())?;
    match hdr.version {
        _LINUX_CAPABILITY_VERSION_1 => Ok((1, hdr.pid)),
        _LINUX_CAPABILITY_VERSION_2 | _LINUX_CAPABILITY_VERSION_3 => {
            Ok((_LINUX_CAPABILITY_U32S_3, hdr.pid))
        }
        _ => {
            let current_version = CapUserHeader {
                version: _LINUX_CAPABILITY_VERSION_3,
                pid: 0,
            };
            let _ = put_user::<CapUserHeader>(header.addr(), current_version);
            Err(KernelError::InvalidArgument)
        }
    }
}

/// Encode `cred`'s capability sets into the two v3 `CapUserData` words.
fn cap_data_of(cred: &Cred) -> [CapUserData; 2] {
    [
        CapUserData {
            effective: cred.cap_effective.low(),
            permitted: cred.cap_permitted.low(),
            inheritable: cred.cap_inheritable.low(),
        },
        CapUserData {
            effective: cred.cap_effective.high(),
            permitted: cred.cap_permitted.high(),
            inheritable: cred.cap_inheritable.high(),
        },
    ]
}

/// sys_capget - get capabilities of a process or thread
pub fn sys_capget(header: UserPtr<CapUserHeader>, data: UserPtr<CapUserData>) -> KernelResult<()> {
    use crate::uaccess::put_user;

    let (tocopy, pid) = match cap_validate_magic(header) {
        Ok(r) => r,
        Err(KernelError::InvalidArgument) if data.is_null() => return Ok(()),
        Err(e) => return Err(e),
    };

    if data.is_null() {
        return Ok(());
    }

    if pid < 0 {
        return Err(KernelError::InvalidArgument);
    }

    let current_tid = super::pid::vnr(current_tid()) as i32;
    let kdata = if pid == 0 || pid == current_tid {
        with_current_cred(cap_data_of)
    } else {
        let rcu = crate::sync::rcu::read_lock();
        let target =
            crate::task::tasklist::vpid_task(pid as u64, &rcu).ok_or(KernelError::NoProcess)?;
        cap_data_of(target.cred_rcu(&rcu))
    };

    for (i, item) in kdata.iter().enumerate().take(tocopy) {
        let dst = data.offset(i).ok_or(KernelError::BadAddress)?;
        put_user::<CapUserData>(dst.addr(), *item)?;
    }
    Ok(())
}

/// sys_capset - set capabilities of current thread
pub fn sys_capset(header: UserPtr<CapUserHeader>, data: UserPtr<CapUserData>) -> KernelResult<()> {
    use crate::uaccess::get_user;

    let (tocopy, pid) = cap_validate_magic(header)?;

    let current_tid = super::pid::vnr(current_tid()) as i32;
    if pid != 0 && pid != current_tid {
        return Err(KernelError::NotPermitted);
    }

    let mut kdata = [CapUserData::default(); 2];
    for (i, item) in kdata.iter_mut().enumerate().take(tocopy) {
        let src = data.offset(i).ok_or(KernelError::BadAddress)?;
        *item = get_user::<CapUserData>(src.addr())?;
    }

    // Mask invalid capability bits (Linux `sys_capset` / `CAP_VALID_MASK`)
    let mask = CAP_FULL_SET;
    let effective = KernelCap::from_u32s(kdata[0].effective, kdata[1].effective).intersect(&mask);
    let permitted = KernelCap::from_u32s(kdata[0].permitted, kdata[1].permitted).intersect(&mask);
    let inheritable =
        KernelCap::from_u32s(kdata[0].inheritable, kdata[1].inheritable).intersect(&mask);

    // Validate and edit on a single prepared credential draft
    let mut new = prepare_creds()?;
    // Linux `security/commoncap.c` `cap_capset`:
    // 1. Without CAP_SETPCAP, new pI must be subset of old pI | old pP
    // 2. Always, new pI must be subset of old pI | old bset
    // 3. New pP must be subset of old pP
    // 4. New pE must be subset of new pP
    if !capable(CAP_SETPCAP)
        && !inheritable.is_subset(&new.cap_inheritable.union(&new.cap_permitted))
    {
        return Err(KernelError::NotPermitted);
    }
    if !inheritable.is_subset(&new.cap_inheritable.union(&new.cap_bset))
        || !permitted.is_subset(&new.cap_permitted)
        || !effective.is_subset(&permitted)
    {
        return Err(KernelError::NotPermitted);
    }

    // Preserve ambient invariant: pA' = pA & pP' & pI'
    new.cap_effective = effective;
    new.cap_permitted = permitted;
    new.cap_inheritable = inheritable;
    new.cap_ambient = new
        .cap_ambient
        .intersect(&permitted.intersect(&inheritable));
    commit_creds(new);
    Ok(())
}

/// The credentials of the boot task (no allocation)
static INIT_CRED: Cred = Cred::root();

/// A task's credentials pointer (Linux task->real_cred / cred, `__rcu`):
/// an `Arc<Cred>` turned raw, or the boot task's static `INIT_CRED`.
/// Only the task itself replaces it (or its creator before it first
/// runs: Linux commit_creds' rcu_assign_pointer), publishing with
/// Release; the replaced reference is dropped a grace period later
/// (`put_rcu`, Linux put_cred_rcu), so a reader under an RCU read
/// guard (Linux __task_cred) or the task itself (current_cred) reads
/// a live set.
///
/// # Invariants
/// The pointer is `INIT_CRED` or an `Arc::into_raw` whose count the
/// cell holds; a replaced one is handed to `put_rcu`, never dropped at
/// once.
pub(super) struct TaskCred(AtomicPtr<Cred>);

impl TaskCred {
    pub(super) fn new(c: Arc<Cred>) -> Self {
        Self(AtomicPtr::new(Arc::into_raw(c).cast_mut()))
    }

    pub(super) const fn boot() -> Self {
        Self(AtomicPtr::new((&raw const INIT_CRED).cast_mut()))
    }

    fn is_static(p: *const Cred) -> bool {
        core::ptr::eq(p, &raw const INIT_CRED)
    }

    /// The credentials, valid while `g` is held (Linux __task_cred:
    /// rcu_dereference)
    pub(super) fn read<'a>(&'a self, _g: &'a crate::sync::rcu::RcuReadGuard) -> &'a Cred {
        // SAFETY: a version published here stays allocated a grace
        // period after it is replaced (type invariant: put_rcu), so
        // until `_g` drops; the cell itself (borrowed for 'a) holds the
        // current one
        unsafe { &*self.0.load(Ordering::Acquire) }
    }

    /// The credentials, read by the task itself (Linux current_cred:
    /// rcu_dereference_protected, no reader lock)
    ///
    /// # Safety
    /// The caller is the task itself (the only writer), and drops the
    /// borrow before it replaces them.
    pub(super) unsafe fn own(&self) -> &Cred {
        // SAFETY: no one else replaces the version loaded (see above)
        unsafe { &*self.0.load(Ordering::Relaxed) }
    }

    /// A reference to the credentials (Linux get_task_cred)
    pub(super) fn arc(&self) -> Arc<Cred> {
        let g = crate::sync::rcu::read_lock();
        let p = core::ptr::from_ref(self.read(&g));
        if Self::is_static(p) {
            // The boot task's static set: no caller can fail here
            return arc_nofail(INIT_CRED.clone());
        }
        // SAFETY: `p` came from Arc::into_raw and is live under `g`
        // with a count held (the cell's, or one put_rcu drops after
        // `g`), so the count is nonzero
        unsafe {
            Arc::increment_strong_count(p);
            Arc::from_raw(p)
        }
    }

    /// Publish `new` (Linux commit_creds' rcu_assign_pointer); the old
    /// reference goes through `put_rcu`
    ///
    /// # Safety
    /// The caller is the task itself, or the task has not run yet.
    pub(super) unsafe fn replace(&self, new: Arc<Cred>) {
        let old = self.0.swap(Arc::into_raw(new).cast_mut(), Ordering::AcqRel);
        if Self::is_static(old) {
            return;
        }
        // SAFETY: from Arc::into_raw, the cell's count (invariant)
        let old = unsafe { Arc::from_raw(old) };
        // At the start of boot no other CPU runs a reader
        if crate::sync::rcu::can_queue() {
            crate::sync::rcu::put_rcu(old);
        }
    }
}

impl Drop for TaskCred {
    fn drop(&mut self) {
        let p = *self.0.get_mut();
        if !Self::is_static(p) {
            // SAFETY: the task's own count
            drop(unsafe { Arc::from_raw(p) });
        }
    }
}

/// A task's override credentials: an `Arc<Cred>` turned raw, or null
/// (Linux task->cred while override_creds is in force). Only the task
/// itself touches it, so the atomic is for the type only.
pub(super) struct CredOverride(AtomicPtr<Cred>);

impl CredOverride {
    pub(super) const fn none() -> Self {
        Self(AtomicPtr::new(core::ptr::null_mut()))
    }

    /// Install `p` (from `Arc::into_raw`, or null): the one in force
    /// before, its count passed to the caller
    fn swap(&self, p: *mut Cred) -> *mut Cred {
        self.0.swap(p, Ordering::Relaxed)
    }

    /// The override in force, borrowed
    ///
    /// # Safety
    /// The caller is the task itself, and drops the borrow before it
    /// reverts or replaces the override.
    pub(super) unsafe fn get(&self) -> Option<&Cred> {
        // SAFETY: from Arc::into_raw, holding the cell's count, which
        // only this task (the caller) gives up (see above)
        unsafe { self.0.load(Ordering::Relaxed).as_ref() }
    }

    /// # Safety
    /// The caller is the task itself.
    pub(super) unsafe fn arc(&self) -> Option<Arc<Cred>> {
        let p = self.0.load(Ordering::Relaxed);
        if p.is_null() {
            return None;
        }
        // SAFETY: `p` came from Arc::into_raw and holds the cell's
        // count; only this task (the caller) could replace it
        unsafe {
            Arc::increment_strong_count(p);
            Some(Arc::from_raw(p))
        }
    }
}

impl Drop for CredOverride {
    fn drop(&mut self) {
        let p = *self.0.get_mut();
        if !p.is_null() {
            // SAFETY: the cell's count (an override guard was forgotten)
            drop(unsafe { Arc::from_raw(p) });
        }
    }
}

/// The current task's override credentials in force (Linux
/// override_creds): reverted to those before when dropped
/// (revert_creds). A forgotten guard leaves them in force.
#[must_use]
pub struct CredGuard {
    /// The override before, with its count (null: none)
    old: *mut Cred,
}

/// Run the current task's own checks with `c` until the guard drops
/// (Linux override_creds); its objective credentials, which others see,
/// stay as they are. Guards nest; the boot task keeps its static root
/// credentials.
pub fn override_creds(c: Arc<Cred>) -> CredGuard {
    let me = current();
    assert_eq!(
        me.cred_borrows.load(Ordering::Acquire),
        0,
        "override_creds while credentials are borrowed"
    );
    CredGuard {
        old: me.cred_override.swap(Arc::into_raw(c).cast_mut()),
    }
}

impl Drop for CredGuard {
    fn drop(&mut self) {
        let me = current();
        assert_eq!(
            me.cred_borrows.load(Ordering::Acquire),
            0,
            "CredGuard dropped while credentials are borrowed"
        );
        let p = me.cred_override.swap(self.old);
        if !p.is_null() {
            // SAFETY: the count `override_creds` installed with it
            drop(unsafe { Arc::from_raw(p) });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::task::cap::{
        CAP_CHECKPOINT_RESTORE, CAP_CHOWN, CAP_DAC_OVERRIDE, CAP_FS_SET, CAP_LAST_CAP,
        CAP_NET_ADMIN, CAP_SETUID, CAP_VALID_MASK, securebits,
    };

    #[test]
    fn uid_gid_newtype_invariants() {
        assert_eq!(Uid::ROOT.raw(), 0);
        assert!(Uid::ROOT.is_root());
        assert!(Uid::ROOT.is_valid());
        assert!(!Uid::INVALID.is_valid());
        assert!(!Uid::INVALID.is_root());
        assert_eq!(Uid::from_opt(u32::MAX), None);
        assert_eq!(Uid::from_opt(1000), Some(Uid::new(1000)));
        assert_eq!(alloc::format!("{}", Uid::new(42)), "42");

        assert_eq!(Gid::ROOT.raw(), 0);
        assert!(Gid::ROOT.is_root());
        assert!(Gid::ROOT.is_valid());
        assert!(!Gid::INVALID.is_valid());
        assert!(!Gid::INVALID.is_root());
        assert_eq!(Gid::from_opt(u32::MAX), None);
        assert_eq!(Gid::from_opt(2000), Some(Gid::new(2000)));
        assert_eq!(alloc::format!("{}", Gid::new(99)), "99");
    }

    #[test]
    fn cap_newtype_bounds_and_bits() {
        assert_eq!(CAP_CHOWN.raw(), 0);
        assert_eq!(CAP_CHOWN.bit(), 1u64);
        assert_eq!(CAP_CHECKPOINT_RESTORE.raw(), 40);
        assert_eq!(CAP_LAST_CAP, CAP_CHECKPOINT_RESTORE);
        assert_eq!(CAP_CHECKPOINT_RESTORE.bit(), 1u64 << 40);

        for n in 0..=40 {
            let cap = Cap::from_u32(n).expect("valid cap");
            assert_eq!(cap.raw(), n);
            assert_eq!(cap.bit(), 1u64 << n);
            assert!(CAP_FULL_SET.has(cap));
            assert!(!CAP_EMPTY_SET.has(cap));
        }
        assert_eq!(Cap::from_u32(41), None);
        assert_eq!(Cap::from_u32(u32::MAX), None);
        assert_eq!(CAP_VALID_MASK, (1u64 << 41) - 1);

        let mut set = CAP_EMPTY_SET;
        set.raise(CAP_NET_ADMIN);
        assert!(set.has(CAP_NET_ADMIN));
        assert!(!set.has(CAP_SETUID));
        set.drop(CAP_NET_ADMIN);
        assert!(!set.has(CAP_NET_ADMIN));
    }

    #[test]
    fn cred_helpers_and_prepared_cred() {
        let mut c = Cred::new(Uid::new(1000), Gid::new(1000));
        assert!(!c.has_cap(CAP_DAC_OVERRIDE));
        c.groups = GroupInfo::new(alloc::vec![Gid::new(30), Gid::new(10), Gid::new(20)]);
        assert!(c.in_group(Gid::new(1000)));
        assert!(c.in_group(Gid::new(20)));
        assert!(!c.in_group(Gid::new(99)));
        assert_eq!(
            c.groups.as_slice(),
            &[Gid::new(10), Gid::new(20), Gid::new(30)]
        );

        let mut draft = PreparedCred::from_cred(c).expect("alloc PreparedCred");
        draft.cap_effective.raise(CAP_NET_ADMIN);
        assert!(draft.has_cap(CAP_NET_ADMIN));
        let arc = draft.into_arc();
        assert!(arc.has_cap(CAP_NET_ADMIN));
    }

    #[test]
    fn setuid_privileged_drops_caps_and_respects_keepcaps() {
        // Privileged root -> non-root permanently drops all caps
        let old = Cred::root();
        let mut new = old.clone();
        transition_setuid(&old, &mut new, Uid::new(1000), || true).expect("setuid");
        assert_eq!(
            (new.uid, new.euid, new.suid, new.fsuid),
            (
                Uid::new(1000),
                Uid::new(1000),
                Uid::new(1000),
                Uid::new(1000)
            )
        );
        assert_eq!(new.cap_permitted, CAP_EMPTY_SET);
        assert_eq!(new.cap_effective, CAP_EMPTY_SET);
        assert_eq!(new.cap_ambient, CAP_EMPTY_SET);

        // With PR_SET_KEEPCAPS (SECBIT_KEEP_CAPS): permitted preserved, effective & ambient cleared
        let mut old_keep = Cred::root();
        old_keep.securebits = securebits::SECBIT_KEEP_CAPS;
        old_keep.cap_inheritable = CAP_FULL_SET;
        old_keep.cap_ambient.raise(CAP_NET_ADMIN);
        let mut new_keep = old_keep.clone();
        transition_setuid(&old_keep, &mut new_keep, Uid::new(1000), || true)
            .expect("setuid keepcaps");
        assert_eq!(new_keep.cap_permitted, CAP_FULL_SET);
        assert_eq!(new_keep.cap_effective, CAP_EMPTY_SET);
        assert_eq!(new_keep.cap_ambient, CAP_EMPTY_SET);

        // Unprivileged setuid binary toggling euid between uid=1000 and suid=0
        let mut suid_prog = Cred::new(Uid::new(1000), Gid::new(1000));
        suid_prog.euid = Uid::ROOT;
        suid_prog.suid = Uid::ROOT;
        suid_prog.fsuid = Uid::ROOT;
        suid_prog.cap_permitted = CAP_FULL_SET;
        suid_prog.cap_effective = CAP_FULL_SET;

        let mut dropped = suid_prog.clone();
        transition_setuid(&suid_prog, &mut dropped, Uid::new(1000), || false)
            .expect("drop euid to real uid");
        assert_eq!(dropped.euid, Uid::new(1000));
        assert_eq!(dropped.fsuid, Uid::new(1000));
        assert_eq!(dropped.suid, Uid::ROOT);
        assert_eq!(dropped.cap_permitted, CAP_FULL_SET);
        assert_eq!(dropped.cap_effective, CAP_EMPTY_SET);

        // Switching euid back to 0 restores effective caps from permitted
        let mut restored = dropped.clone();
        transition_setuid(&dropped, &mut restored, Uid::ROOT, || false)
            .expect("restore euid to saved root");
        assert_eq!(restored.euid, Uid::ROOT);
        assert_eq!(restored.cap_effective, CAP_FULL_SET);

        // Unprivileged cannot switch to arbitrary UID
        let mut denied = dropped.clone();
        assert_eq!(
            transition_setuid(&dropped, &mut denied, Uid::new(2000), || false),
            Err(KernelError::NotPermitted)
        );
    }

    #[test]
    fn setreuid_and_setresuid_transitions() {
        let mut old = Cred::new(Uid::new(1000), Gid::new(1000));
        old.euid = Uid::new(2000);
        old.suid = Uid::new(3000);
        old.fsuid = Uid::new(2000);

        // setreuid(None, Some(3000)): euid != old.uid, so suid becomes 3000 and fsuid follows euid
        let mut new = old.clone();
        transition_setreuid(&old, &mut new, None, Some(Uid::new(3000)), || false)
            .expect("setreuid euid=suid");
        assert_eq!(new.uid, Uid::new(1000));
        assert_eq!(new.euid, Uid::new(3000));
        assert_eq!(new.fsuid, Uid::new(3000));
        assert_eq!(new.suid, Uid::new(3000));

        // setreuid(Some(2000), None): ruid changed, so suid becomes old.euid (2000)
        let mut new2 = old.clone();
        transition_setreuid(&old, &mut new2, Some(Uid::new(2000)), None, || false)
            .expect("setreuid ruid=euid");
        assert_eq!(new2.uid, Uid::new(2000));
        assert_eq!(new2.euid, Uid::new(2000));
        assert_eq!(new2.suid, Uid::new(2000));

        // setreuid(Some(3000), None): unprivileged cannot set ruid to suid
        let mut new3 = old.clone();
        assert_eq!(
            transition_setreuid(&old, &mut new3, Some(Uid::new(3000)), None, || false),
            Err(KernelError::NotPermitted)
        );

        // setresuid can set ruid to suid when unprivileged
        let mut new4 = old.clone();
        transition_setresuid(&old, &mut new4, Some(Uid::new(3000)), None, None, || false)
            .expect("setresuid ruid=suid");
        assert_eq!(new4.uid, Uid::new(3000));
        assert_eq!(new4.euid, Uid::new(2000));
        assert_eq!(new4.suid, Uid::new(3000));

        // setresuid privileged root -> non-root drops all caps
        let root = Cred::root();
        let mut dropped = root.clone();
        transition_setresuid(
            &root,
            &mut dropped,
            Some(Uid::new(1000)),
            Some(Uid::new(1000)),
            Some(Uid::new(1000)),
            || true,
        )
        .expect("setresuid drop root");
        assert_eq!(dropped.cap_permitted, CAP_EMPTY_SET);
        assert_eq!(dropped.cap_effective, CAP_EMPTY_SET);
    }

    #[test]
    fn setfsuid_cap_fs_set_and_setgid_transitions() {
        // Leaving fsuid 0 clears CAP_FS_SET from effective; returning restores it
        let root = Cred::root();
        let mut nonroot_fs = root.clone();
        assert!(transition_setfsuid(
            &root,
            &mut nonroot_fs,
            Uid::new(1000),
            || true
        ));
        assert_eq!(nonroot_fs.fsuid, Uid::new(1000));
        assert_eq!(nonroot_fs.cap_effective.0 & CAP_FS_SET.0, 0);
        assert!(nonroot_fs.has_cap(CAP_NET_ADMIN));

        let mut back_to_root = nonroot_fs.clone();
        assert!(transition_setfsuid(
            &nonroot_fs,
            &mut back_to_root,
            Uid::ROOT,
            || false
        ));
        assert_eq!(back_to_root.fsuid, Uid::ROOT);
        assert_eq!(back_to_root.cap_effective.0 & CAP_FS_SET.0, CAP_FS_SET.0);

        // Invalid sentinel does not change anything
        let mut unchanged = root.clone();
        assert!(!transition_setfsuid(
            &root,
            &mut unchanged,
            Uid::INVALID,
            || true
        ));

        // GID transitions: setgid, setregid, setresgid, setfsgid
        let mut g_old = Cred::new(Uid::new(1000), Gid::new(100));
        g_old.egid = Gid::new(200);
        g_old.sgid = Gid::new(300);
        g_old.fsgid = Gid::new(200);

        let mut g1 = g_old.clone();
        transition_setgid(&g_old, &mut g1, Gid::new(300), || false).expect("setgid to sgid");
        assert_eq!(g1.egid, Gid::new(300));
        assert_eq!(g1.fsgid, Gid::new(300));
        assert_eq!(g1.gid, Gid::new(100));

        let mut g2 = g_old.clone();
        transition_setregid(&g_old, &mut g2, Some(Gid::new(200)), None, || false)
            .expect("setregid rgid=egid");
        assert_eq!(g2.gid, Gid::new(200));
        assert_eq!(g2.sgid, Gid::new(200));

        let mut g3 = g_old.clone();
        transition_setresgid(
            &g_old,
            &mut g3,
            Some(Gid::new(300)),
            Some(Gid::new(100)),
            None,
            || false,
        )
        .expect("setresgid");
        assert_eq!(
            (g3.gid, g3.egid, g3.sgid, g3.fsgid),
            (Gid::new(300), Gid::new(100), Gid::new(300), Gid::new(100))
        );

        let mut g4 = g_old.clone();
        assert!(transition_setfsgid(&g_old, &mut g4, Gid::new(300), || {
            false
        }));
        assert_eq!(g4.fsgid, Gid::new(300));
        assert!(!transition_setfsgid(&g_old, &mut g4, Gid::new(999), || {
            false
        }));
    }

    #[test]
    fn setuid_and_setgid_transitions_reject_invalid_sentinel() {
        let root = Cred::root();
        let unpriv = Cred::new(Uid::new(1000), Gid::new(1000));

        let mut new = root.clone();
        assert_eq!(
            transition_setuid(&root, &mut new, Uid::INVALID, || true),
            Err(KernelError::InvalidArgument)
        );
        let mut new = unpriv.clone();
        assert_eq!(
            transition_setuid(&unpriv, &mut new, Uid::INVALID, || false),
            Err(KernelError::InvalidArgument)
        );

        let mut new = root.clone();
        assert_eq!(
            transition_setgid(&root, &mut new, Gid::INVALID, || true),
            Err(KernelError::InvalidArgument)
        );
        let mut new = unpriv.clone();
        assert_eq!(
            transition_setgid(&unpriv, &mut new, Gid::INVALID, || false),
            Err(KernelError::InvalidArgument)
        );

        let mut new = root.clone();
        assert_eq!(
            transition_setreuid(&root, &mut new, Some(Uid::INVALID), None, || true),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            transition_setregid(&root, &mut new, None, Some(Gid::INVALID), || true),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            transition_setresuid(&root, &mut new, None, None, Some(Uid::INVALID), || true),
            Err(KernelError::InvalidArgument)
        );
        assert_eq!(
            transition_setresgid(&root, &mut new, Some(Gid::INVALID), None, None, || true),
            Err(KernelError::InvalidArgument)
        );
    }
}
