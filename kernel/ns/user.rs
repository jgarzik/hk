//! User namespace implementation
//!
//! User namespaces provide isolation of security-related identifiers and
//! attributes, including UID/GID mappings. Each user namespace has its own
//! set of UIDs and GIDs that map to a (potentially different) set of IDs
//! in the parent namespace.
//!
//! ## Key Concepts
//!
//! - **UID/GID mapping**: maps IDs of this namespace to kernel IDs (the
//!   initial namespace's), as Linux kuid_t/kgid_t
//! - **Capabilities**: a user namespace grants none; every check is
//!   against the caller's one capability set (BUGS.md)
//! - **Owner**: the kernel uid of the task that created the namespace
//!
//! ## Linux Compatibility
//!
//! We follow Linux's user namespace semantics:
//! - A new user namespace starts with an unmapped state
//! - UID/GID maps are set via `/proc/<pid>/uid_map` and `/proc/<pid>/gid_map`
//! - Mappings can only be set once
//!
//! ## Locking
//!
//! - `UserNamespace.uid_map.inner`: SpinRwLock (the extents)
//! - `UserNamespace.gid_map.inner`: SpinRwLock (the extents and
//!   `setgroups_denied`)

use crate::sync::SpinRwLock;
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc};
use crate::util::kmem::{KVec, TryReserveExt};
use crate::util::kstrtox::kstrtouint;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::task::current;

/// The uid an id with no mapping shows as (Linux overflowuid)
const OVERFLOWUID: u32 = 65534;
/// The gid an id with no mapping shows as (Linux overflowgid)
const OVERFLOWGID: u32 = 65534;

/// Maximum user namespace nesting level (same as Linux)
const MAX_USER_NS_LEVEL: u32 = 32;

/// UID/GID mapping extent
///
/// Maps a range of IDs of this namespace to kernel IDs.
#[derive(Debug, Clone, Copy)]
pub struct UidGidExtent {
    /// First ID in this namespace
    pub first: u32,
    /// First kernel ID: `write_id_map` translates the parent-namespace
    /// ID written to the map file through the parent's map (Linux
    /// map_write)
    pub lower_first: u32,
    /// Number of consecutive IDs in the range
    pub count: u32,
}

#[derive(Default)]
struct UidGidMapInner {
    /// Mapping extents (Linux allows up to 340)
    extents: Vec<UidGidExtent>,
    /// For `gid_map`: whether `/proc/<pid>/setgroups` has been locked to
    /// `"deny"` (Linux USERNS_SETGROUPS_ALLOWED inverted; serialized with
    /// `extents` so `setgroups("deny")` cannot race `gid_map` setup).
    setgroups_denied: bool,
}

/// UID/GID map
///
/// Contains a set of extents that define the mapping between
/// IDs in this namespace and kernel IDs.
#[derive(Default)]
pub struct UidGidMap {
    inner: SpinRwLock<UidGidMapInner>,
}

impl UidGidMap {
    /// Create an identity map (for init namespace)
    ///
    /// Maps all IDs to themselves (0→0, 1→1, etc.)
    fn new_identity() -> Self {
        let map = Self::default();
        // Set identity mapping covering all possible IDs
        let _ = map.set_mapping(alloc::vec![UidGidExtent {
            first: 0,
            lower_first: 0,
            count: u32::MAX,
        }]);
        map
    }

    /// Map a contiguous range `[id, id + count)` from this namespace down to
    /// kernel IDs (Linux `map_id_range_down`): requires a single extent covering
    /// the entire range.
    fn map_id_range_down(&self, id: u32, count: u32) -> Option<u32> {
        if count == 0 {
            return None;
        }
        let end = u64::from(id) + u64::from(count);
        let inner = self.inner.read();
        for ext in inner.extents.iter() {
            let ext_start = u64::from(ext.first);
            let ext_end = ext_start + u64::from(ext.count);
            if u64::from(id) >= ext_start && end <= ext_end {
                return Some(ext.lower_first + (id - ext.first));
            }
        }
        None
    }

    /// Map an ID of this namespace to its kernel ID (Linux map_id_down)
    ///
    /// Returns None if the ID is not mapped.
    fn map_id_down(&self, id: u32) -> Option<u32> {
        let inner = self.inner.read();
        for ext in inner.extents.iter() {
            if id >= ext.first && id < ext.first.saturating_add(ext.count) {
                return Some(ext.lower_first.saturating_add(id - ext.first));
            }
        }
        None
    }

    /// Map a kernel ID to this namespace's ID (Linux map_id_up)
    ///
    /// Returns None if the ID is not mapped.
    fn map_id_up(&self, id: u32) -> Option<u32> {
        let inner = self.inner.read();
        for ext in inner.extents.iter() {
            if id >= ext.lower_first && id < ext.lower_first.saturating_add(ext.count) {
                return Some(ext.first.saturating_add(id - ext.lower_first));
            }
        }
        None
    }

    /// Set the mapping (can only be done once: EPERM if already set)
    pub fn set_mapping(&self, new_extents: Vec<UidGidExtent>) -> Result<(), KernelError> {
        let mut inner = self.inner.write();
        if !inner.extents.is_empty() {
            return Err(KernelError::NotPermitted); // already set
        }
        inner.extents = new_extents;
        Ok(())
    }

    /// Set the mapping only if `check` accepts the current `setgroups_denied`
    /// flag, atomically under the write lock.
    fn set_mapping_if(
        &self,
        new_extents: Vec<UidGidExtent>,
        check: impl FnOnce(bool) -> bool,
    ) -> Result<(), KernelError> {
        let mut inner = self.inner.write();
        if !inner.extents.is_empty() || !check(inner.setgroups_denied) {
            return Err(KernelError::NotPermitted);
        }
        inner.extents = new_extents;
        Ok(())
    }

    /// Check if the map has any extents defined
    pub fn is_set(&self) -> bool {
        !self.inner.read().extents.is_empty()
    }

    /// Format mapping extents in Linux `/proc/<pid>/{uid,gid}_map` format
    /// (`"%10u %10u %10u\n"` per extent), projecting `lower_first` through
    /// `project_lower` (Linux `uid_m_show`/`gid_m_show`). Pre-reserves fallibly
    /// outside the spin lock so no allocation occurs under `inner.read()`.
    fn format_map_with(&self, project_lower: impl Fn(u32) -> u32) -> Result<Vec<u8>, KernelError> {
        let mut copy: Vec<UidGidExtent> = Vec::new();
        loop {
            let n = self.inner.read().extents.len();
            if n == 0 {
                break;
            }
            if copy.capacity() < n {
                copy.ktry_reserve(n - copy.len())?;
            }
            let guard = self.inner.read();
            if guard.extents.len() <= copy.capacity() {
                copy.clear();
                copy.extend_from_slice(&guard.extents);
                break;
            }
        }
        // Each line is "%10u %10u %10u\n" (33 bytes).
        let mut out = KVec::try_with_capacity(copy.len().saturating_mul(33))?;
        struct KVecFmt<'a>(&'a mut KVec<u8>);
        impl core::fmt::Write for KVecFmt<'_> {
            fn write_str(&mut self, s: &str) -> core::fmt::Result {
                self.0
                    .try_extend_from_slice(s.as_bytes())
                    .map_err(|_| core::fmt::Error)
            }
        }
        for e in copy {
            let lower = project_lower(e.lower_first);
            let mut w = KVecFmt(&mut out);
            writeln!(w, "{:10} {:10} {:10}", e.first, lower, e.count)
                .map_err(|_| KernelError::OutOfMemory)?;
        }
        Ok(out.into_vec())
    }
}

/// Maximum number of extents in a UID/GID map (Linux UID_GID_MAP_MAX_EXTENTS)
const UID_GID_MAP_MAX_EXTENTS: usize = 340;

/// Parse `/proc/<pid>/{uid,gid}_map` lines (`<first> <lower_first> <count>`)
///
/// Matches Linux `map_write` (`kernel/user_namespace.c`): splits on `\n`
/// and rejects empty or blank lines; only a single trailing `\n` at the
/// end of the write is stripped.
fn parse_id_map(text: &str) -> Result<Vec<UidGidExtent>, KernelError> {
    let mut extents: Vec<UidGidExtent> = Vec::new();
    let body = text.strip_suffix('\n').unwrap_or(text);
    for line in body.split('\n') {
        let line = line.trim();
        if extents.len() >= UID_GID_MAP_MAX_EXTENTS {
            return Err(KernelError::InvalidArgument);
        }
        let mut parts = line.split_ascii_whitespace();
        let first: u32 = parts
            .next()
            .and_then(|s| kstrtouint(s.as_bytes(), 10).ok())
            .ok_or(KernelError::InvalidArgument)?;
        let lower_first: u32 = parts
            .next()
            .and_then(|s| kstrtouint(s.as_bytes(), 10).ok())
            .ok_or(KernelError::InvalidArgument)?;
        let count: u32 = parts
            .next()
            .and_then(|s| kstrtouint(s.as_bytes(), 10).ok())
            .ok_or(KernelError::InvalidArgument)?;
        if parts.next().is_some() || count == 0 {
            return Err(KernelError::InvalidArgument);
        }
        // Linux rejects IDs >= INVALID_UID (u32::MAX): first + count <= u32::MAX
        if u64::from(first) + u64::from(count) > u64::from(u32::MAX)
            || u64::from(lower_first) + u64::from(count) > u64::from(u32::MAX)
        {
            return Err(KernelError::InvalidArgument);
        }
        // Reject overlapping inside or outside ranges
        let f_end = u64::from(first) + u64::from(count);
        let l_end = u64::from(lower_first) + u64::from(count);
        for prev in &extents {
            let pf_end = u64::from(prev.first) + u64::from(prev.count);
            let pl_end = u64::from(prev.lower_first) + u64::from(prev.count);
            if (u64::from(first) < pf_end && u64::from(prev.first) < f_end)
                || (u64::from(lower_first) < pl_end && u64::from(prev.lower_first) < l_end)
            {
                return Err(KernelError::InvalidArgument);
            }
        }
        extents.ktry_reserve(1)?;
        extents.push(UidGidExtent {
            first,
            lower_first,
            count,
        });
    }
    if extents.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    Ok(extents)
}

/// User namespace
///
/// Provides isolation of user and group IDs.
pub struct UserNamespace {
    /// UID mapping
    pub uid_map: UidGidMap,

    /// GID mapping
    pub gid_map: UidGidMap,

    /// Nesting level (0 = init_user_ns, increases with each child)
    pub level: u32,

    /// Parent namespace (None for init_user_ns)
    pub parent: Option<Arc<UserNamespace>>,

    /// Creator's kernel effective uid (Linux user_namespace.owner)
    pub owner: u32,

    /// Creator's kernel effective gid (Linux user_namespace.group)
    pub group: u32,

    /// Its inode number and nsfs dentry (Linux ns)
    pub ns: super::NsCommon,
}

impl UserNamespace {
    /// Create the initial (root) user namespace
    fn new_init() -> Arc<Self> {
        // Boot: failure cannot be reported
        let ns = arc_nofail(Self {
            uid_map: UidGidMap::new_identity(),
            gid_map: UidGidMap::new_identity(),
            level: 0,
            parent: None,
            owner: 0,
            group: 0,
            ns: super::NsCommon::init(super::inum::Inum::fixed(super::inum::USER_INIT)),
        });
        // Linux user_namespaces_init: ns_tree_add(&init_user_ns)
        super::tree::add(
            &super::NsRef::User(ns.clone()),
            super::tree::Nodes::nofail(),
        );
        ns
    }

    /// Clone this namespace (create a child namespace)
    ///
    /// Called when a process unshares or clones with CLONE_NEWUSER.
    /// The child namespace starts with no UID/GID mappings. EPERM when
    /// chrooted (CVE-2015-2925) and ENOSPC past the maximum nesting level
    /// (Linux create_user_ns).
    pub fn clone_ns(parent: &Arc<UserNamespace>) -> Result<Arc<Self>, KernelError> {
        if crate::fs::fsstruct::current_chrooted() {
            return Err(KernelError::NotPermitted);
        }
        if !may_nest(parent.level) {
            return Err(KernelError::NoSpace);
        }

        // Linux create_user_ns: ns->owner = cred->euid, ns->group = cred->egid
        let (owner, group) = current::with_current_cred(|c| (c.euid.raw(), c.egid.raw()));
        let nodes = super::tree::Nodes::new()?;
        let inum = super::inum::Inum::alloc()?;

        let ns = try_arc(Self {
            uid_map: UidGidMap::default(),
            gid_map: UidGidMap::default(),
            level: parent.level + 1,
            parent: Some(parent.clone()),
            owner,
            group,
            ns: super::NsCommon::new(inum),
        })?;
        // Linux create_user_ns: ns_tree_add once made
        super::tree::add(&super::NsRef::User(ns.clone()), nodes);
        Ok(ns)
    }

    /// The uid `kuid` has in this namespace, None if it has none (Linux
    /// from_kuid)
    #[expect(
        clippy::wrong_self_convention,
        reason = "matches Linux from_kuid(ns, kuid)"
    )]
    pub fn from_kuid(&self, kuid: u32) -> Option<u32> {
        self.uid_map.map_id_up(kuid)
    }

    /// The kernel uid of this namespace's `uid`, None if it is not
    /// mapped (Linux make_kuid)
    pub fn to_kuid(&self, uid: u32) -> Option<u32> {
        self.uid_map.map_id_down(uid)
    }

    /// The id `kuid` has in this namespace, or the overflow uid 65534
    /// if it has none (Linux from_kuid_munged)
    #[expect(
        clippy::wrong_self_convention,
        reason = "matches Linux from_kuid_munged(ns, kuid)"
    )]
    pub fn from_kuid_munged(&self, kuid: u32) -> u32 {
        self.from_kuid(kuid).unwrap_or(OVERFLOWUID)
    }

    /// The gid `kgid` has in this namespace, None if it has none (Linux
    /// from_kgid)
    #[expect(
        clippy::wrong_self_convention,
        reason = "matches Linux from_kgid(ns, kgid)"
    )]
    pub fn from_kgid(&self, kgid: u32) -> Option<u32> {
        self.gid_map.map_id_up(kgid)
    }

    /// The id `kgid` has in this namespace, or the overflow gid 65534
    /// if it has none (Linux from_kgid_munged)
    #[expect(
        clippy::wrong_self_convention,
        reason = "matches Linux from_kgid_munged(ns, kgid)"
    )]
    pub fn from_kgid_munged(&self, kgid: u32) -> u32 {
        self.from_kgid(kgid).unwrap_or(OVERFLOWGID)
    }

    /// Whether `setgroups(2)` has been denied via `/proc/<pid>/setgroups`
    pub fn setgroups_denied(&self) -> bool {
        self.gid_map.inner.read().setgroups_denied
    }

    /// Whether `setgroups(2)` is permitted in this user namespace (Linux
    /// `userns_may_setgroups`): requires a `gid_map` and `setgroups` not denied.
    pub fn may_setgroups(&self) -> bool {
        let g = self.gid_map.inner.read();
        !g.extents.is_empty() && !g.setgroups_denied
    }

    /// True if `ns` is `self` or an ancestor of `self`.
    fn is_self_or_ancestor(&self, ns: &UserNamespace) -> bool {
        if core::ptr::eq(self, ns) {
            return true;
        }
        let mut p = self.parent.as_deref();
        while let Some(u) = p {
            if core::ptr::eq(u, ns) {
                return true;
            }
            p = u.parent.as_deref();
        }
        false
    }

    /// Write `/proc/<pid>/setgroups` (`"allow"` or `"deny"`, Linux
    /// proc_setgroups_write): checks both current and opener `f_cred`
    /// (`CAP_SYS_ADMIN` or creator of a non-init user namespace); `"deny"`
    /// fails with EPERM if `gid_map` is already set; `"allow"` fails with
    /// EPERM once denied or without privilege.
    pub fn write_setgroups(
        &self,
        text: &str,
        f_cred: &crate::task::Cred,
    ) -> Result<(), KernelError> {
        let s = text.strip_suffix('\n').unwrap_or(text);
        let may = |c: &crate::task::Cred| -> bool {
            c.has_cap(crate::task::CAP_SYS_ADMIN)
                || (self.parent.is_some() && self.owner == c.euid.raw())
        };
        let cur_ok = current::with_current_cred(may);
        if !cur_ok || !may(f_cred) {
            return Err(KernelError::NotPermitted);
        }
        match s {
            "deny" => {
                let mut g = self.gid_map.inner.write();
                if !g.extents.is_empty() {
                    return Err(KernelError::NotPermitted);
                }
                g.setgroups_denied = true;
                Ok(())
            }
            "allow" => {
                if self.gid_map.inner.read().setgroups_denied {
                    return Err(KernelError::NotPermitted);
                }
                Ok(())
            }
            _ => Err(KernelError::InvalidArgument),
        }
    }

    /// Write `/proc/<pid>/uid_map` (`is_gid == false`) or `gid_map` (`true`)
    /// (Linux map_write + new_idmap_permitted), enforcing both current and
    /// opener (`f_cred`) privileges and user-namespace ancestry.
    pub fn write_id_map(
        &self,
        text: &str,
        is_gid: bool,
        f_cred: &crate::task::Cred,
    ) -> Result<(), KernelError> {
        let mut extents = parse_id_map(text)?;
        let map = if is_gid { &self.gid_map } else { &self.uid_map };
        if map.is_set() {
            return Err(KernelError::NotPermitted);
        }
        let Some(ref parent) = self.parent else {
            return Err(KernelError::NotPermitted);
        };
        let opener_ns = f_cred.user_ns();
        let (cur_euid, cur_egid, cur_cap, cur_ns) = current::with_current_cred(|c| {
            let cap = if is_gid {
                crate::task::CAP_SETGID
            } else {
                crate::task::CAP_SETUID
            };
            (c.euid.raw(), c.egid.raw(), c.has_cap(cap), c.user_ns())
        });
        if !self.is_self_or_ancestor(&cur_ns) || !self.is_self_or_ancestor(&opener_ns) {
            return Err(KernelError::NotPermitted);
        }
        let lower_ns: &UserNamespace = if core::ptr::eq(Arc::as_ptr(&opener_ns), self) {
            parent
        } else {
            &opener_ns
        };
        let lower_map = if is_gid {
            &lower_ns.gid_map
        } else {
            &lower_ns.uid_map
        };
        // Linux map_write: translate each extent's lower_first through
        // lower_ns's map to kernel global IDs; fail EPERM if any range is
        // unmapped.
        for ext in &mut extents {
            let Some(klower) = lower_map.map_id_range_down(ext.lower_first, ext.count) else {
                return Err(KernelError::NotPermitted);
            };
            ext.lower_first = klower;
        }

        let cap = if is_gid {
            crate::task::CAP_SETGID
        } else {
            crate::task::CAP_SETUID
        };
        let has_cap = cur_cap && f_cred.has_cap(cap);
        let f_euid = f_cred.euid.raw();
        let f_egid = f_cred.egid.raw();
        let single_self = extents.len() == 1
            && extents[0].count == 1
            && self.owner == cur_euid
            && self.owner == f_euid;
        if is_gid {
            let egid_match = single_self
                && self.group == cur_egid
                && self.group == f_egid
                && extents[0].lower_first == cur_egid
                && extents[0].lower_first == f_egid;
            map.set_mapping_if(extents, |denied| has_cap || (egid_match && denied))
        } else {
            let euid_match = single_self
                && extents[0].lower_first == cur_euid
                && extents[0].lower_first == f_euid;
            if !(has_cap || euid_match) {
                return Err(KernelError::NotPermitted);
            }
            map.set_mapping(extents)
        }
    }

    /// Format `/proc/<pid>/{uid,gid}_map` from `reader`'s user namespace
    /// (Linux `uid_m_show` / `gid_m_show`).
    pub fn format_id_map(
        &self,
        reader: &UserNamespace,
        is_gid: bool,
    ) -> Result<Vec<u8>, KernelError> {
        let lower_ns: &UserNamespace = if core::ptr::eq(reader, self)
            && let Some(ref p) = reader.parent
        {
            p
        } else {
            reader
        };
        let map = if is_gid { &self.gid_map } else { &self.uid_map };
        map.format_map_with(|klower| {
            if is_gid {
                lower_ns.from_kgid(klower).unwrap_or(u32::MAX)
            } else {
                lower_ns.from_kuid(klower).unwrap_or(u32::MAX)
            }
        })
    }

    /// The kernel gid of this namespace's `gid`, None if it is not
    /// mapped (Linux make_kgid)
    pub fn to_kgid(&self, gid: u32) -> Option<u32> {
        self.gid_map.map_id_down(gid)
    }
}

/// Initial (root) user namespace
///
/// All processes belong to this namespace unless they create child namespaces.
/// This namespace has an identity UID/GID mapping.
static INIT_USER_NS: spin::Once<Arc<UserNamespace>> = spin::Once::new();

/// Initialize the initial user namespace at boot.
pub fn init() {
    INIT_USER_NS.call_once(UserNamespace::new_init);
}

/// Borrow the initial (root) user namespace (Linux `&init_user_ns`).
pub fn init_user_ns() -> &'static Arc<UserNamespace> {
    #[cfg(not(test))]
    {
        INIT_USER_NS
            .get()
            .expect("ns: init_user_ns accessed before ns::init_early")
    }
    #[cfg(test)]
    {
        INIT_USER_NS.call_once(UserNamespace::new_init)
    }
}

/// A child of a namespace at `level` may be made: past level 32 only
/// is ENOSPC (Linux create_user_ns), so 33 levels nest
fn may_nest(level: u32) -> bool {
    level <= MAX_USER_NS_LEVEL
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux create_user_ns: a parent past level 32 is refused, so
    /// levels 1 to 33 are made from parents at 0 to 32
    #[test]
    fn nests_33_levels() {
        assert!((0..=32).all(may_nest));
        assert!(!may_nest(33));
    }

    #[test]
    fn nested_id_map_translation() {
        let p = UidGidMap::default();
        p.set_mapping(alloc::vec![UidGidExtent {
            first: 0,
            lower_first: 1000,
            count: 10,
        }])
        .unwrap();
        assert_eq!(p.map_id_range_down(0, 1), Some(1000));
        assert_eq!(p.map_id_range_down(2, 5), Some(1002));
        assert_eq!(p.map_id_range_down(9, 2), None);
        assert_eq!(p.map_id_range_down(50, 1), None);
    }

    #[test]
    fn parse_id_map_rejects_blank_lines() {
        let inval = KernelError::InvalidArgument;
        for bad in [
            "",
            "\n",
            "\n0 0 1\n",
            "0 0 1\n\n",
            "0 0 1\n\n1 1 1\n",
            "   \n0 0 1\n",
        ] {
            assert_eq!(parse_id_map(bad).err(), Some(inval), "{bad:?}");
        }
        assert_eq!(parse_id_map("0 0 1").unwrap().len(), 1);
        assert_eq!(parse_id_map("0 0 1\n").unwrap().len(), 1);
        assert_eq!(parse_id_map("0 0 1\n1 1 1\n").unwrap().len(), 2);
    }
}
