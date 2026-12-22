//! Modern mount API (`fsmount`, `open_tree`, `move_mount`, `mount_setattr`,
//! `statmount`, `listmount`, autofs mount open) and mount unit tests.

use alloc::vec::Vec;

use crate::fs::KernelError;
use crate::fs::dentry::DentryRef;
use crate::fs::path_ref::Path;
use crate::fs::superblock::SbActive;

use super::*;

/// Create a detached anonymous mount of `sb` rooted at `root` (or
/// `sb.s_op.mount_root(&sb)` if `None`) for `fsmount(2)` (Linux
/// `vfs_create_mount` + anonymous mount namespace before `move_mount`).
pub fn create_detached_mount(
    sb: SbActive,
    root: Option<DentryRef>,
    mnt_flags: u32,
    devname: crate::fs::name::FileName,
) -> Result<MountRef, KernelError> {
    let root = match root {
        Some(r) => r,
        None => sb.s_op.mount_root(&sb)?,
    };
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
    let t = copy_tree(&mut ns, &plan, crate::fs::mount::pnode::CL_PRIVATE);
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
        if let Some(fs) = crate::task::current::current_fs()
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
    if crate::fs::mount::pnode::propagation_would_overmount(ns, &mp.mnt, top_mnt, &mp.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    if check_mnt(from)
        && crate::fs::mount::pnode::propagation_would_overmount(ns, &mp.mnt, from, &mp.dentry)
    {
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

    let shared = |m: &Mount| crate::fs::mount::pnode::is_shared(ns, m);
    if from.mnt.is_detached() {
        if !check_for_nsfs_mounts(ns, &from.mnt) {
            return Err(KernelError::TooManySymlinks);
        }
        if shared(&mp.mnt) && walk(&from.mnt, &*ns).any(|m| m.is_unbindable()) {
            return Err(KernelError::InvalidArgument);
        }
        if shared(&mp.mnt) {
            may_propagate(ns, &from.mnt, mp)?;
            crate::fs::mount::pnode::invent_group_ids(ns, &from.mnt, true)?;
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
        crate::fs::mount::pnode::invent_group_ids(ns, &from.mnt, true)?;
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
    if !crate::fs::is_subdir(&to.mnt.root, &from.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    if has_locked_children(&ns, &from.mnt, &to.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    crate::fs::mount::pnode::set_group(&mut ns, &from.mnt, &to.mnt)?;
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
    prop: Option<crate::fs::mount::pnode::Prop>,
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
    if prop == Some(crate::fs::mount::pnode::Prop::Shared) {
        crate::fs::mount::pnode::invent_group_ids(&mut ns, &path.mnt, recursive)?;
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
            crate::fs::mount::pnode::change_mnt_propagation(&mut ns, m, p);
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
    pub fs_type: crate::fs::superblock::FsType,
    pub mnt_root: Vec<u8>,
    pub mnt_point: Vec<u8>,
}

/// Look up a visible mount by its unique 64-bit `mnt_id_unique` for `statmount(2)`.
pub fn statmount_lookup(mnt_id_unique: u64) -> Result<StatMountData, KernelError> {
    let fs = crate::task::current::current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let ns_obj = crate::ns::current_mnt_ns();
    let g = namespace_read();
    let top = ns_obj.get_root().ok_or(KernelError::NotFound)?;

    let found = walk(&top, &*g).find(|m| m.mnt_id_unique == mnt_id_unique);
    let Some(m) = found else {
        return Err(KernelError::NotFound);
    };
    let (mnt_point, reached) =
        crate::fs::dentry::d_path(&Path::new(m.clone(), m.root.clone()), &root);
    if !reached {
        return Err(KernelError::NotFound);
    }

    let (sb_dev_major, sb_dev_minor) = m.sb.dev_major_minor();
    let (mnt_parent_id, mnt_parent_id_old) = m
        .parent_in(&*g)
        .map_or((m.mnt_id_unique, m.mnt_id), |p| (p.mnt_id_unique, p.mnt_id));
    let (mnt_propagation, mnt_peer_group, mnt_master, propagate_from) =
        crate::fs::mount::pnode::propagation_info(&g, &m, &root);
    let mnt_root =
        m.sb.s_op
            .show_path(&m.root)
            .unwrap_or_else(|| crate::fs::dentry::dentry_path(&m.root).unwrap_or_default());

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
        fs_type: m.sb.fs_type.clone(),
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
    let fs = crate::task::current::current_fs().ok_or(KernelError::NotFound)?;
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
        let (_, reached) = crate::fs::dentry::d_path(&orig, &root);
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
            let (_, reached) =
                crate::fs::dentry::d_path(&Path::new(c.clone(), c.root.clone()), &orig);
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
    let fs = crate::task::current::current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let ns_obj = crate::ns::current_mnt_ns();
    let g = namespace_read();
    let top = ns_obj.get_root().ok_or(KernelError::NotFound)?;

    let mut fallback: Option<MountRef> = None;
    for m in walk(&top, &*g) {
        if m.sb.fs_type.name != "autofs" {
            continue;
        }
        let (mp, reached) = crate::fs::dentry::d_path(&Path::new(m.clone(), m.root.clone()), &root);
        if !reached {
            continue;
        }
        let (maj, min) = m.sb.dev_major_minor();
        let m_dev = crate::fs::chardev::DevId::new(maj as u16, min as u16).to_user() as u32;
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
    let fs = crate::task::current::current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let ns_obj = crate::ns::current_mnt_ns();
    let found_sb: Option<(u32, SbActive)> = {
        let g = namespace_read();
        let top = ns_obj.get_root().ok_or(KernelError::NotFound)?;
        let mut matched: Option<(u32, SbActive)> = None;
        for m in walk(&top, &*g) {
            let (mp, reached) =
                crate::fs::dentry::d_path(&Path::new(m.clone(), m.root.clone()), &root);
            if !reached || mp.as_slice() != path_bytes {
                continue;
            }
            if req_type != 0 {
                let Some(t) = crate::fs::filesystems::autofs::sb_autofs_type(&m.sb) else {
                    continue;
                };
                if t & req_type == 0 {
                    continue;
                }
            }
            let (maj, min) = m.sb.dev_major_minor();
            let dev = crate::fs::chardev::DevId::new(maj as u16, min as u16).to_user() as u32;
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

/// An unattached nullfs mount, for unit tests
#[cfg(test)]
pub(in crate::fs) fn test_mnt() -> MountRef {
    use crate::fs::superblock::{FsContext, vfs_get_tree};
    let t = &crate::fs::filesystems::nullfs::NULLFS_TYPE;
    let sb = vfs_get_tree(&FsContext::new(t, b"")).unwrap().unlock();
    let root = sb.get_root().unwrap();
    Mount::alloc(sb, root, 0, b"t".as_slice().into()).unwrap()
}

/// An unattached mount whose root is `root`, for unit tests
#[cfg(test)]
pub(in crate::fs) fn test_mnt_root(root: DentryRef) -> MountRef {
    use crate::fs::superblock::{FsContext, vfs_get_tree};
    let t = &crate::fs::filesystems::nullfs::NULLFS_TYPE;
    let sb = vfs_get_tree(&FsContext::new(t, b"")).unwrap().unlock();
    Mount::alloc(sb, root, 0, b"t".as_slice().into()).unwrap()
}

#[cfg(test)]
mod tests {
    use super::super::tree::lookup_mnt;
    use super::super::umount::{UMOUNT_PROPAGATE, umount_tree};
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
        use crate::fs::mount::pnode::{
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
