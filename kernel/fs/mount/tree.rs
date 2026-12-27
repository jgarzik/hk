//! Mount tree attachment, cloning, loopback, move, pivot_root, and path
//! traversal (`init_mount_tree`, `attach`, `copy_tree`, `do_loopback`,
//! `do_move`, `do_pivot_root`, `follow_mount`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::mntput::MNT_NS_INTERNAL;
use crate::fs::KernelError;
use crate::fs::dentry::{Dentry, DentryRef};
use crate::fs::path_ref::Path;
use crate::fs::superblock::{FsContext, SbActive, SuperBlock, vfs_get_tree};
use crate::sync::rcu::RcuReadGuard;

use super::*;

/// The kernel threads' nullfs mount (Linux knullfs, an internal mount)
pub(super) static KNULLFS: spin::Once<MountRef> = spin::Once::new();

/// A second mount of knullfs's superblock rooted on its regular file
/// (Linux knullfs_file): a cover's stand-in for a mount on a file
pub(super) static KNULLFS_FILE: spin::Once<MountRef> = spin::Once::new();

/// The initial mount tree (Linux init_mount_tree, 7.0+): a nullfs mount
/// (id 1) is the namespace root and the mutable rootfs, a tmpfs under
/// the type name "rootfs" (id 2), is mounted on it. Root and cwd go to the rootfs, so it can be
/// pivoted away or unmounted like any other mount. Then the private
/// nullfs kernel threads start in (id 3, Linux 7.3 knullfs), and a
/// mount of it on its regular file (id 4, Linux 7.4 knullfs_file), the
/// stand-ins a cover shows. Returns the rootfs.
pub fn init_mount_tree() -> Result<MountRef, KernelError> {
    let nullfs = &crate::fs::filesystems::nullfs::NULLFS_TYPE;
    let null = attach(
        vfs_get_tree(&FsContext::new(nullfs, b""))?.unlock(),
        None,
        0,
        b"nullfs".as_slice().into(),
    )?;
    let rootfs_type = &crate::fs::filesystems::ramfs::tmpfs::ROOTFS_TYPE;
    let sb = vfs_get_tree(&FsContext::new(rootfs_type, b""))?.unlock();
    let on = Path::new(null.clone(), null.root.clone());
    let rootfs = attach(sb, Some(on), 0, b"rootfs".as_slice().into())?;
    let ksb = vfs_get_tree(&FsContext::new(nullfs, b""))?.unlock();
    let root = ksb.get_root().ok_or(KernelError::InvalidArgument)?;
    let file = crate::fs::filesystems::nullfs::new_file(&ksb)?;
    let k = Mount::alloc(ksb.clone(), root, MNT_READONLY, b"nullfs".as_slice().into())?;
    k.set_internal();
    crate::fs::fsstruct::kthread_fs_init(k.clone());
    KNULLFS.call_once(|| k);
    // Linux knullfs_file_mount: writable, so a write to it is dropped
    let f = Mount::alloc(ksb, file, 0, b"nullfs".as_slice().into())?;
    f.set_internal();
    KNULLFS_FILE.call_once(|| f);
    Ok(rootfs)
}

/// Mount `sb` on `mountpoint` (None: as the namespace root) with MNT_*
/// flags `mnt_flags`, which are set before the mount becomes visible
/// (Linux do_new_mount_fc: vfs_create_mount, then do_add_mount; no
/// window with weaker flags). The new mount is a child of the mount the
/// mountpoint is in; a superblock already mounted on that point (the
/// mountpoint is the root of a mount of it) is EBUSY.
pub fn attach(
    sb: SbActive,
    mountpoint: Option<Path>,
    mnt_flags: u32,
    devname: crate::fs::name::FileName,
) -> Result<MountRef, KernelError> {
    let root = sb.s_op.mount_root(&sb)?;
    let mount = Mount::alloc(sb, root, mnt_flags, devname)?;
    let mnt_ns = crate::ns::current_mnt_ns();
    if let Some(mp) = mountpoint {
        // Under the mountpoint's i_rwsem (Linux lock_mount), which rmdir
        // and a rename replacing it hold: a directory removed meanwhile
        // is refused, one being removed sees this mount (EBUSY)
        let mut l = lock_mount(&mp)?;
        // Linux do_add_mount
        if !check_mnt(&l.at.mnt) {
            return Err(KernelError::InvalidArgument);
        }
        // "Refuse the same filesystem on the same mount point"
        if Arc::ptr_eq(&l.at.mnt.sb, &mount.sb) && DentryRef::ptr_eq(&l.at.dentry, &l.at.mnt.root) {
            return Err(KernelError::Busy);
        }
        graft(&mut l.ns, mount.clone(), &l.at)?;
    } else {
        let _ns = namespace_lock();
        // A namespace's root is set once (Linux alloc_mnt_ns' tree root)
        mnt_ns.set_root(mount.clone())?;
        mount.set_ns(mnt_ns.id());
    }
    Ok(mount)
}

/// A new mount of `sb` with flags `mnt_flags` would show more than the
/// caller's mount namespace, owned by another user namespace than the
/// initial one, already shows (Linux mount_too_revealing): for procfs
/// and sysfs, unless a mount of the same type there is fully visible
/// (`mnt_already_visible`), whose locked flags the new mount then takes
pub fn mount_too_revealing(sb: &SuperBlock, mnt_flags: &mut u32) -> bool {
    let ns = crate::ns::current_mnt_ns();
    if Arc::ptr_eq(&ns.user_ns, crate::ns::init_user_ns()) {
        return false;
    }
    if sb.fs_type.fs_flags & crate::fs::superblock::fs_flags::FS_USERNS_MOUNT_RESTRICTED == 0 {
        return false;
    }
    !mnt_already_visible(&ns, sb, mnt_flags)
}

/// A mount of `sb`'s type in `ns` shows its whole filesystem (Linux
/// mnt_already_visible): rooted at the filesystem's root, no more
/// restrictive than `new` in its locked read-only and atime flags, and
/// no locked submount covering anything but a permanently empty
/// directory; `new` takes its locked flags. Under NAMESPACE_SEM read.
fn mnt_already_visible(ns: &super::MntNamespace, sb: &SuperBlock, new: &mut u32) -> bool {
    let Some(root) = ns.get_root() else {
        return false;
    };
    let g = namespace_read();
    let flags = *new;
    let found = walk(&root, &*g).find_map(|m| {
        if !m.sb.fs_type.ptr_eq(&sb.fs_type) {
            return None;
        }
        if !m
            .sb
            .get_root()
            .is_some_and(|r| DentryRef::ptr_eq(&r, &m.root))
        {
            return None;
        }
        let mut mf = m.flags();
        // Read-only hidden in the superblock flags
        if m.sb.rdonly() {
            mf |= MNT_LOCK_READONLY;
        }
        if mf & MNT_LOCK_READONLY != 0 && flags & MNT_READONLY == 0 {
            return None;
        }
        if mf & MNT_LOCK_ATIME != 0 && mf & MNT_ATIME_MASK != flags & MNT_ATIME_MASK {
            return None;
        }
        let hides = m.kids(&*g).any(|c| {
            c.flags() & MNT_LOCKED != 0
                && !c
                    .get_mountpoint(&*g)
                    .and_then(|d| d.get_inode())
                    .is_some_and(|i| i.i_op().is_empty_dir(&i))
        });
        (!hides).then_some(mf & (MNT_LOCK_READONLY | MNT_LOCK_ATIME))
    });
    match found {
        Some(locks) => {
            *new |= locks;
            true
        }
        None => false,
    }
}

/// `m` is in the caller's mount namespace (Linux check_mnt); under
/// NAMESPACE_SEM, or an optimistic early check as Linux's
pub fn check_mnt(m: &Mount) -> bool {
    m.ns() == crate::ns::current_mnt_ns().id()
}

/// Namespace `id` changed outside NAMESPACE_SEM (a remount: Linux
/// set_mount_attributes' touch_mnt_namespace under mount_lock): a new
/// number, its pollers woken after the lock
pub fn touch_mnt_ns(id: u64) {
    if id == 0 || id == MNT_NS_INTERNAL {
        return;
    }
    MOUNT_LOCK.write().touch(id);
    if let Some(e) = crate::ns::tree::mnt_events(id) {
        e.poll.wake_all();
    }
}

/// The tree at `m`, just hung on its parent, joins the parent's
/// namespace (Linux commit_tree); under NAMESPACE_SEM write
pub(in crate::fs) fn commit_tree(ns: &mut NsTree, m: &MountRef) {
    let id = m.parent_in(ns).map_or(0, Mount::ns);
    for t in walk(m, ns) {
        t.set_ns(id);
    }
    ns.touch(&mut MOUNT_LOCK.write(), id);
}

/// A new mount of `m`'s filesystem rooted at `root`, with its flags
/// and source, in propagation as `flag` says (Linux clone_mnt); not
/// attached
fn clone_mnt(ns: &mut NsTree, m: &Mount, root: DentryRef, flag: u32) -> MountRef {
    let c = Mount::alloc_nofail(
        m.sb.clone(),
        root,
        m.flags() & !MNT_INTERNAL_FLAGS,
        m.devname.clone(),
    );
    c.inherit_t_flags(m);
    crate::fs::mount::pnode::clone_links(ns, m, &c, flag);
    c
}

/// `f` on `root` and every mount below it, parents first, by
/// [`next_mnt`], with the guard free for `f` to change propagation
/// under
pub(in crate::fs) fn for_each_mut(
    ns: &mut NsTree,
    root: &MountRef,
    mut f: impl FnMut(&mut NsTree, &MountRef),
) {
    let mut t = Some(root.clone());
    while let Some(c) = t {
        f(ns, &c);
        t = next_mnt(&c, root, &*ns);
    }
}

/// One mount [`copy_tree`] copies: its source, the entry of the copy
/// it hangs on, and where (the copy's root for the top)
pub(in crate::fs) struct CopyEnt {
    pub(super) src: MountRef,
    pub(super) parent: usize,
    pub(super) at: DentryRef,
}

/// `d` is a mount namespace file of a namespace no newer than the
/// caller's (Linux mnt_ns_loop): mounting it in the caller's namespace
/// could make a reference loop (a namespace whose tree holds itself)
pub fn mnt_ns_loop(d: &Dentry) -> bool {
    crate::fs::filesystems::pseudo::nsfs::mnt_ns_from_dentry(d)
        .is_some_and(|m| crate::ns::current_mnt_ns().id() >= m.id())
}

/// No mount of the tree at `m` is a namespace file that could make a
/// loop (Linux check_for_nsfs_mounts)
pub(super) fn check_for_nsfs_mounts(ns: &NsTree, m: &MountRef) -> bool {
    !walk(m, ns).any(|t| mnt_ns_loop(&t.root))
}

/// What copy_tree copies of `m` at `root`, parents first: the mounts
/// below `root`; an unbindable submount is left out with whatever is
/// under it, EPERM if it is also locked (it hides what is under it).
/// Without `ns_files` (Linux CL_COPY_MNT_NS_FILE) a mount namespace
/// file is not copied: EINVAL at the top, a submount left out with
/// what is under it, EPERM if it is locked.
pub(in crate::fs) fn copy_plan(
    ns: &NsTree,
    m: &MountRef,
    root: &DentryRef,
    ns_files: bool,
) -> Result<Vec<CopyEnt>, KernelError> {
    let is_ns_file =
        |d: &Dentry| !ns_files && crate::fs::filesystems::pseudo::nsfs::is_mnt_ns_file(d);
    if is_ns_file(root) {
        return Err(KernelError::InvalidArgument);
    }
    let mut plan = alloc::vec![CopyEnt {
        src: m.clone(),
        parent: 0,
        at: root.clone(),
    }];
    let mut i = 0;
    while i < plan.len() {
        let src = plan[i].src.clone();
        for c in src.kids(ns) {
            let Some(mp) = c.get_mountpoint(ns) else {
                continue;
            };
            if i == 0 && !crate::fs::is_subdir(&mp, root) {
                continue;
            }
            if c.is_unbindable() || is_ns_file(&c.root) {
                if c.flags() & MNT_LOCKED != 0 {
                    return Err(KernelError::NotPermitted);
                }
                continue;
            }
            plan.push(CopyEnt {
                src: c,
                parent: i,
                at: mp,
            });
        }
        i += 1;
    }
    Ok(plan)
}

/// The copies of `plan` (Linux copy_tree), each in propagation as
/// `flag` says: the top loses MNT_LOCKED (clone_mnt), a submount keeps
/// it (it still hides what is under it); under NAMESPACE_SEM write
pub(in crate::fs) fn copy_tree(ns: &mut NsTree, plan: &[CopyEnt], flag: u32) -> MountRef {
    let mut out: Vec<MountRef> = Vec::new();
    for (k, e) in plan.iter().enumerate() {
        let root = if k == 0 { &e.at } else { &e.src.root };
        let n = clone_mnt(ns, &e.src, root.clone(), flag);
        if k > 0 {
            if e.src.flags() & MNT_LOCKED != 0 {
                n.mark(MNT_LOCKED, true);
            }
            // On its source's mountpoint (Linux copy_tree's
            // attach_mnt on src_parent->mnt_mp)
            let mp = e
                .src
                .mp_in(&*ns)
                .expect("mount: submount without a mountpoint");
            attach_mnt(ns, n.clone(), &out[e.parent], mp);
        }
        out.push(n);
    }
    out.swap_remove(0)
}

/// The tree at `m` goes to a less privileged user namespace (Linux
/// lock_mnt_tree): each mount's atime flags and each of its read-only,
/// nodev, nosuid and noexec flags are locked on, and every mount below
/// `m` is MNT_LOCKED, so what it hides stays hidden; under
/// NAMESPACE_SEM
pub(super) fn lock_mnt_tree(ns: &NsTree, m: &Mount) {
    let _ml = MOUNT_LOCK.write();
    for_each_mnt(m, ns, |p| {
        let fl = p.flags();
        let mut add = MNT_LOCK_ATIME;
        for (flag, lock) in [
            (MNT_READONLY, MNT_LOCK_READONLY),
            (MNT_NODEV, MNT_LOCK_NODEV),
            (MNT_NOSUID, MNT_LOCK_NOSUID),
            (MNT_NOEXEC, MNT_LOCK_NOEXEC),
        ] {
            if fl & flag != 0 {
                add |= lock;
            }
        }
        if !core::ptr::eq(p, m) {
            add |= MNT_LOCKED;
        }
        p.mnt_flags.fetch_or(add, Ordering::SeqCst);
    });
}

/// A mount under `d` in `m` is locked (Linux has_locked_children): a
/// bind of `d` alone would uncover what it hides
pub(super) fn has_locked_children(ns: &NsTree, m: &Mount, d: &DentryRef) -> bool {
    m.kids(ns).any(|c| {
        c.get_mountpoint(ns)
            .is_some_and(|mp| crate::fs::is_subdir(&mp, d))
            && c.flags() & MNT_LOCKED != 0
    })
}

/// The tree at `p` may be copied by the caller (Linux may_copy_tree):
/// it is in the caller's namespace, or is a namespace file
pub(super) fn may_copy_tree(p: &Path) -> bool {
    check_mnt(&p.mnt) || crate::fs::filesystems::pseudo::nsfs::ns_of_dentry(&p.dentry).is_some()
}

/// Bind `old` (with its submounts if `rec`) on `mp` (Linux do_loopback,
/// __do_loopback and graft_tree), in Linux's order: a mount namespace
/// file that could make a loop is refused (EINVAL); the target must be
/// in the caller's namespace, the source bindable and in it too or a
/// namespace file (EINVAL), a lone bind must not uncover a locked
/// submount (EINVAL), a recursive one not leave out a locked
/// unbindable one (EPERM) nor copy a mount namespace file that could
/// make a loop (EINVAL); a directory goes only on a directory and a
/// file on a file (ENOTDIR)
pub fn do_loopback(old: &Path, mp: &Path, rec: bool) -> Result<(), KernelError> {
    if mnt_ns_loop(&old.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    let mut l = lock_mount(mp)?;
    let (ns, mp): (&mut NsTree, _) = (&mut l.ns, &l.at);
    if !check_mnt(&mp.mnt) || old.mnt.is_unbindable() || !may_copy_tree(old) {
        return Err(KernelError::InvalidArgument);
    }
    if !rec && has_locked_children(ns, &old.mnt, &old.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    let plan = if rec {
        let plan = copy_plan(ns, &old.mnt, &old.dentry, true)?;
        if plan[1..].iter().any(|e| mnt_ns_loop(&e.src.root)) {
            return Err(KernelError::InvalidArgument);
        }
        plan
    } else {
        alloc::vec![CopyEnt {
            src: old.mnt.clone(),
            parent: 0,
            at: old.dentry.clone(),
        }]
    };
    let is_dir = |d: &Dentry| d.get_inode().is_some_and(|i| i.mode().is_dir());
    if is_dir(&mp.dentry) != is_dir(&old.dentry) {
        return Err(KernelError::NotDirectory);
    }
    let t = copy_tree(ns, &plan, 0);
    graft(ns, t, mp)
}

/// Take `m` (and what is mounted below it) off its parent; under
/// NAMESPACE_SEM write
pub(super) fn detach_mnt(ns: &mut NsTree, m: &MountRef) -> Option<MountRef> {
    let parent = m.get_parent(&*ns);
    // A tree change under MOUNT_LOCK (Linux umount_tree under
    // lock_mount_hash), for the walks that check its sequence; the
    // mountpoint goes after the unlock, the parent's tree reference to
    // `m` to the caller (a move hangs it elsewhere, an umount releases
    // it)
    let mut ml = MOUNT_LOCK.write();
    unhash_mnt(&mut ml, m);
    let link = parent
        .as_ref()
        .and_then(|p| p.mnt_mounts.access_mut(ns, &mut ml).remove(m))
        // SAFETY: entries of mnt_mounts are references (`attach_mnt`)
        .map(|c| unsafe { MountRef::from_entry(c) });
    let w = m.take_parent(&mut ml);
    // The put hands back a last one to drop after the unlock
    let gone = m
        .take_mountpoint(&mut ml)
        .and_then(|mp| put_mp(&mut ml, mp));
    drop(ml);
    drop(gone);
    drop(w);
    link
}

/// Hang `m` on `parent` at `mp`, which the caller holds (Linux
/// attach_mnt, under lock_mount_hash: here MOUNT_LOCK, for the walks
/// that check its sequence); under NAMESPACE_SEM write
pub(in crate::fs) fn attach_mnt(ns: &mut NsTree, m: MountRef, parent: &MountRef, mp: MpPtr) {
    let mut ml = MOUNT_LOCK.write();
    m.set_mountpoint(&mut ml, parent, mp);
    make_visible(ns, &mut ml, m);
}

/// `m`, just hung on its parent, joins the tree (Linux make_visible):
/// its parent's overmount if it is on the parent's root, in the mount
/// hash, and on the parent's list, with the caller's reference
fn make_visible(ns: &mut NsTree, ml: &mut MntHash, m: MountRef) {
    let p = m.mnt_parent.load(Ordering::Relaxed).cast_const();
    let d = m.mnt_mountpoint.load(Ordering::Relaxed).cast_const();
    // SAFETY: just hung there by the caller under these locks: the
    // parent lives while `m` hangs on it (`up`)
    let parent = unsafe { &*p };
    if core::ptr::eq(d, parent.root_addr()) {
        parent
            .overmount
            .store(MountRef::as_ptr(&m).cast_mut(), Ordering::Relaxed);
    }
    m_hash(p, d).add_head(MountRef::arc_of(&m), ml);
    parent
        .mnt_mounts
        .access_mut(ns, ml)
        .push_back(m.into_entry());
}

/// Move `m` onto `parent` at `mp`, which the caller holds (Linux
/// mnt_change_mountpoint): off its old parent's list and the hash, on
/// the new ones, with the reference the old list held; under
/// NAMESPACE_SEM write and MOUNT_LOCK write. What is left of the old
/// links is the caller's to drop after the unlock.
pub(super) fn mnt_change_mountpoint(
    ns: &mut NsTree,
    ml: &mut MntHash,
    parent: &MountRef,
    mp: MpPtr,
    m: &Mount,
) -> (Option<Weak<Mount>>, Option<Box<Mountpoint>>) {
    unhash_mnt(ml, m);
    let old = m.mnt_parent.load(Ordering::Relaxed).cast_const();
    // SAFETY: `m` hangs on it (the caller's contract), so it lives
    let old = unsafe { &*old };
    let entry = old
        .mnt_mounts
        .access_mut(ns, ml)
        .remove(m)
        .expect("mount: a mount moved off a parent it is not on");
    // SAFETY: entries of mnt_mounts are references (`attach_mnt`)
    let m = unsafe { MountRef::from_entry(entry) };
    let w = m.take_parent(ml);
    let old_mp = m.take_mountpoint(ml);
    m.set_mountpoint(ml, parent, mp);
    make_visible(ns, ml, m);
    (w, old_mp.and_then(|o| put_mp(ml, o)))
}

/// The topmost mount stacked on `m`'s root (Linux topmost_overmount),
/// borrowed from the lock `_s` holds the tree still with
pub(in crate::fs) fn topmost_overmount<'a>(m: &'a Mount, _s: &'a impl Stable) -> &'a Mount {
    let mut m = m;
    loop {
        let o = m.overmount.load(Ordering::Relaxed);
        // SAFETY: an overmount hangs on `m`, which keeps it (its list
        // entry) until it leaves under both locks, one of them held
        match unsafe { o.as_ref() } {
            Some(o) => m = o,
            None => return m,
        }
    }
}

/// [`attach_mnt`] at `at`, its mountpoint pinned meanwhile (Linux
/// lock_mount's get_mountpoint around the attach); under NAMESPACE_SEM
/// write
pub(in crate::fs) fn attach_at(ns: &mut NsTree, m: MountRef, at: &Path) {
    let pin = get_mountpoint(&at.dentry);
    attach_mnt(ns, m, &at.mnt, pin.mp());
    let gone = unpin_mountpoint(&mut MOUNT_LOCK.read_excl(), pin);
    drop(gone);
}

/// Hang the tree at `t` on `at` and, under a shared mount, propagate
/// it (Linux attach_recursive_mnt): the tree gets peer groups, its
/// copies are made and hung on their mountpoints before any of them
/// joins the namespace, so the propagation walk passes them by; then
/// the original and each copy join it in turn. One that lands where a
/// mount already is goes under it: that mount moves onto the root of
/// the topmost mount of the new tree's root (Linux's tucking), taking
/// its lock along. A copy in a namespace of another user namespace is
/// locked (lock_mnt_tree). Under NAMESPACE_SEM write.
pub(super) fn graft(ns: &mut NsTree, t: MountRef, at: &Path) -> Result<(), KernelError> {
    let source = MountRef::clone(&t);
    // A mountpoint for where a mount tucked under goes (Linux: get
    // before anything is done)
    let top_root = topmost_overmount(&source, &*ns).root.clone();
    let root = get_mountpoint(&top_root);
    let dest = get_mountpoint(&at.dentry);
    let shared = crate::fs::mount::pnode::is_shared(ns, &at.mnt);
    let ids = if shared {
        may_propagate(ns, &source, at)
            .and_then(|()| crate::fs::mount::pnode::invent_group_ids(ns, &source, true))
    } else {
        Ok(())
    };
    if let Err(e) = ids {
        unpin_both(root, dest);
        return Err(e);
    }
    let copies = if shared {
        crate::fs::mount::pnode::propagate_mnt(ns, &at.mnt, dest.mp(), &source)
    } else {
        Vec::new()
    };
    if shared {
        // Linux set_mnt_shared over the source tree
        for t in walk(&source, &*ns) {
            t.set_unbindable(false);
        }
    }
    // The original now in its copies' state: on its mountpoint, not
    // visible (Linux mnt_set_mountpoint)
    source.set_mountpoint(&mut MOUNT_LOCK.write(), &at.mnt, dest.mp());
    // The original first, then the copies newest first (Linux tree_list)
    let dest_ns = at.mnt.ns();
    for child in core::iter::once(t).chain(copies.into_iter().rev()) {
        let is_source = MountRef::ptr_eq(&child, &source);
        commit_one(ns, child, is_source, root.mp(), dest_ns);
    }
    unpin_both(root, dest);
    Ok(())
}

/// The tree at `t` may be copied where a mount at `at` propagates
/// (Linux propagate_mnt's copy_tree without CL_COPY_MNT_NS_FILE): if
/// any copy is made, its top is no mount namespace file (EINVAL) and
/// no locked submount is one (EPERM); what is not copied is left out
pub(super) fn may_propagate(ns: &NsTree, t: &MountRef, at: &Path) -> Result<(), KernelError> {
    if !crate::fs::mount::pnode::propagates(ns, &at.mnt, &at.dentry) {
        return Ok(());
    }
    copy_plan(ns, t, &t.root, false).map(drop)
}

/// Let go of graft's pins, after MOUNT_LOCK what they leave
fn unpin_both(a: MpPin, b: MpPin) {
    let gone = {
        let mut ml = MOUNT_LOCK.read_excl();
        (unpin_mountpoint(&mut ml, a), unpin_mountpoint(&mut ml, b))
    };
    drop(gone);
}

/// One mount of graft's list joins the namespace and the tree (Linux
/// attach_recursive_mnt's loop over tree_list: __lookup_mnt, then
/// commit_tree, then a mount found there tucked over `child`'s topmost
/// overmount at `root_mp`); under NAMESPACE_SEM write
fn commit_one(ns: &mut NsTree, child: MountRef, is_source: bool, root_mp: MpPtr, dest_ns: u64) {
    // Propagated into a namespace of another user namespace (Linux:
    // its parent's mnt_ns->user_ns not the destination's)
    let pns = child.parent_in(&*ns).map_or(0, Mount::ns);
    if pns != dest_ns && !super::mnt_ns_same_owner(pns, dest_ns) {
        lock_mnt_tree(ns, &child);
    }
    let q = {
        let _ml = MOUNT_LOCK.read_excl();
        let p = child.mnt_parent.load(Ordering::Relaxed).cast_const();
        let d = child.mnt_mountpoint.load(Ordering::Relaxed).cast_const();
        let g = crate::sync::rcu::read_lock();
        // SAFETY: just hung there under NAMESPACE_SEM, which is held: the
        // parent lives while it hangs (`up`), the dentry is pinned by
        // its mountpoint
        let (p, d) = unsafe { (&*p, &*d) };
        // On its parent's list (in the hash only while there)
        __lookup_mnt(p, d, &g).map(MountRef::entry_ref)
    };
    commit_tree(ns, &child);
    let r = MountRef::entry_ref(topmost_overmount(&child, &*ns));
    let c = MountRef::clone(&child);
    let (w, gone) = {
        let mut ml = MOUNT_LOCK.write();
        make_visible(ns, &mut ml, child);
        match &q {
            Some(q) => {
                // A lock on `q` hid what is under it: the new mount takes
                // that job; `q` keeps its own unless the new mount is the
                // caller's (a propagated copy goes with its original)
                if q.flags() & MNT_LOCKED != 0 {
                    c.mnt_flags.fetch_or(MNT_LOCKED, Ordering::SeqCst);
                    if is_source {
                        q.mnt_flags.fetch_and(!MNT_LOCKED, Ordering::SeqCst);
                    }
                }
                mnt_change_mountpoint(ns, &mut ml, &r, root_mp, q)
            }
            None => (None, None),
        }
    };
    drop(gone);
    drop(w);
}
/// Where `m` is mounted, past mounts stacked on their parent's root,
/// as a path holding references (Linux choose_mountpoint): None for a
/// mount on no parent, or when the climb meets `root`. The climb runs
/// under an RCU read guard and MOUNT_LOCK's sequence, and is repeated
/// if a mount change raced it (legitimize_mnt).
pub fn choose_mountpoint(m: &Mount, root: &Path) -> Option<Path> {
    loop {
        let g = crate::sync::rcu::read_lock();
        let seq = MOUNT_LOCK.read_begin();
        let Some((pm, pd)) = choose_mountpoint_rcu(m, (&root.mnt, &root.dentry), &g) else {
            if !MOUNT_LOCK.read_retry(seq) {
                return None;
            }
            continue;
        };
        // The mountpoint is held while the child is hung there, which
        // the unmoved sequence vouches for (Linux __legitimize_path)
        let put = match MountRef::legitimize(pm, seq) {
            Ok(mnt) => match DentryRef::try_get(pd) {
                Some(d) => return Some(Path::new(mnt, d)),
                None => Some(mnt),
            },
            Err(put) => put,
        };
        // Puts after the guard (Linux rcu_read_unlock; path_put)
        drop(g);
        drop(put);
    }
}

/// One climb of [`choose_mountpoint`] (Linux choose_mountpoint_rcu),
/// stopping at the root (`root`: its mount and dentry)
pub(in crate::fs) fn choose_mountpoint_rcu<'g>(
    m: &'g Mount,
    root: (&Mount, &Dentry),
    g: &'g crate::sync::rcu::RcuReadGuard,
) -> Option<(&'g Mount, &'g Dentry)> {
    let mut m = m;
    while let Some((p, mp)) = m.up_rcu(g) {
        if core::ptr::eq(mp, root.1) && core::ptr::eq(p, root.0) {
            return None;
        }
        if !core::ptr::eq(mp, p.root_addr()) {
            return Some((p, mp));
        }
        m = p;
    }
    None
}

/// `d` is still under `m`'s root (Linux path_connected): always on a
/// mount of a whole file system; a rename may have taken a directory
/// out of a bind mount's subtree, and ".." from it must not climb past
/// the mount's root unseen. `m` is held, or was reached under `g`.
pub fn path_connected(m: &Mount, d: &Dentry, g: &RcuReadGuard) -> bool {
    m.root_is_sb_root || crate::fs::dentry::is_subdir_borrowed(d, m.root_rcu(g))
}

/// `p` is at or below `root`, across mounts (Linux path_is_under:
/// is_path_reachable under mount_lock's locking read, the mounts
/// borrowed from it, then is_subdir, which reads RENAME_LOCK's
/// sequence inside it)
pub fn is_path_reachable(p: &Path, root: &Path) -> bool {
    let ml = MOUNT_LOCK.read_excl();
    let (mut mnt, mut d): (&Mount, &Dentry) = (&p.mnt, &p.dentry);
    while !core::ptr::eq(mnt, MountRef::as_ptr(&root.mnt)) {
        match mnt.up(&ml) {
            Some(up) => (mnt, d) = up,
            None => return false,
        }
    }
    crate::fs::dentry::is_subdir_borrowed(d, &root.dentry)
}

/// What [`lock_mount`] holds: NAMESPACE_SEM write, the mountpoint's
/// i_rwsem, and where to mount (Linux pinned_mountpoint's parent and
/// dentry)
pub(in crate::fs) struct LockedMp {
    pub(in crate::fs) ns: NsWrite,
    pub(super) _dir: crate::fs::inode::InodeLockArc,
    pub(in crate::fs) at: Path,
}

/// Where a mount on `p` goes (Linux where_to_mount): on the root of the
/// topmost mount stacked on `p`, else on `p` itself; under MOUNT_LOCK
pub(super) fn where_to_mount(p: &Path, ml: &MntHash) -> Path {
    let g = crate::sync::rcu::read_lock();
    match __lookup_mnt(&p.mnt, &p.dentry, &g) {
        Some(m) => {
            let m = topmost_overmount(m, ml);
            // In the hash, so on its parent's list, held still by
            // MOUNT_LOCK
            Path::new(MountRef::entry_ref(m), m.root.clone())
        }
        None => p.clone(),
    }
}

/// Lock the place to mount on `p` (Linux do_lock_mount): the target's
/// i_rwsem, then NAMESPACE_SEM; repeated if what is mounted there
/// changed meanwhile. A directory removed meanwhile, or a path on a
/// mount in no namespace, is ENOENT.
pub(super) fn lock_mount(p: &Path) -> Result<LockedMp, KernelError> {
    loop {
        let at = where_to_mount(p, &MOUNT_LOCK.read_excl());
        let dir = at.dentry.get_inode().ok_or(KernelError::NotFound)?;
        let lock = dir.lock_arc();
        let ns = namespace_lock();
        let now = where_to_mount(p, &MOUNT_LOCK.read_excl());
        if !now.same(&at) {
            // Something moved: again
            drop(now);
            drop(ns);
            drop(lock);
            continue;
        }
        // A name removed meanwhile (Linux do_lock_mount: cant_mount,
        // under the dentry's inode lock, which the removal holds)
        if dir.is_dead() || at.dentry.cant_mount() || !p.mnt.is_mounted() {
            return Err(KernelError::NotFound);
        }
        return Ok(LockedMp { ns, _dir: lock, at });
    }
}

/// MS_MOVE (Linux do_move_mount): `old` must be the root of a mount,
/// a directory goes only on a directory (EINVAL); then, in
/// Linux's order, `old` in the caller's namespace, attached, unlocked,
/// not under a shared mount, and the target in the namespace too
/// (EINVAL), holding no mount namespace file that could make a loop and
/// not into its own subtree (ELOOP); a mount namespace file does not
/// propagate (EINVAL)
pub fn do_move(old: &Path, mp: &Path) -> Result<(), KernelError> {
    if !DentryRef::ptr_eq(&old.dentry, &old.mnt.root) {
        return Err(KernelError::InvalidArgument);
    }
    let is_dir = |d: &Dentry| d.get_inode().is_some_and(|i| i.mode().is_dir());
    if is_dir(&mp.dentry) != is_dir(&old.dentry) {
        return Err(KernelError::InvalidArgument);
    }
    let mut l = lock_mount(mp)?;
    let (ns, mp): (&mut NsTree, _) = (&mut l.ns, &l.at);
    let shared = |m: &Mount| crate::fs::mount::pnode::is_shared(ns, m);
    let parent = old.mnt.get_parent(&*ns);
    if !check_mnt(&old.mnt)
        || parent.is_none()
        || old.mnt.flags() & MNT_LOCKED != 0
        || parent.is_some_and(|p| shared(&p))
        || !check_mnt(&mp.mnt)
    {
        return Err(KernelError::InvalidArgument);
    }
    // An unbindable tree not under a shared mount
    if shared(&mp.mnt) && walk(&old.mnt, &*ns).any(|m| m.is_unbindable()) {
        return Err(KernelError::InvalidArgument);
    }
    // Nor a mount namespace file that could make a loop, nor into its
    // own subtree (ELOOP)
    if !check_for_nsfs_mounts(ns, &old.mnt) || is_path_reachable(mp, old) {
        return Err(KernelError::TooManySymlinks);
    }
    // What propagation refuses, and peer groups, before anything moves
    // (Linux attach_recursive_mnt's propagate_mnt and invent_group_ids
    // precede the detach), so the graft cannot fail
    if crate::fs::mount::pnode::is_shared(ns, &mp.mnt) {
        may_propagate(ns, &old.mnt, mp)?;
        crate::fs::mount::pnode::invent_group_ids(ns, &old.mnt, true)?;
    }
    // It has a parent (checked above): it moves with its tree reference
    let Some(t) = detach_mnt(ns, &old.mnt) else {
        unreachable!("mount: an attached mount off no parent");
    };
    graft(ns, t, mp)
}

/// pivot_root (Linux 6.8 SYSCALL pivot_root): `new` becomes the root of
/// the caller's namespace view and the old root (the caller's root,
/// which must be a mount root on a parent, like `new`) moves to
/// `put_old`, reachable from `new`. Every task rooted or standing at
/// the old root follows (chroot_fs_refs).
pub fn do_pivot_root(new: &Path, put_old: &Path) -> Result<(), KernelError> {
    let root = crate::task::current::current_fs()
        .ok_or(KernelError::InvalidArgument)?
        .get_root();
    let mut l = lock_mount(put_old)?;
    let (ns, put_old): (&mut NsTree, _) = (&mut l.ns, &l.at);
    // Only a mount in the namespace has a parent NAMESPACE_SEM pins
    // (Linux check_mnt before reading them)
    if !check_mnt(&root.mnt) || !check_mnt(&new.mnt) {
        return Err(KernelError::InvalidArgument);
    }
    // Nothing moves under a shared mount here without propagating
    // (Linux: put_old's mount, new's parent, root's parent not shared)
    let shared =
        |m: Option<MountRef>| m.is_some_and(|m| crate::fs::mount::pnode::is_shared(ns, &m));
    if shared(Some(put_old.mnt.clone()))
        || shared(new.mnt.get_parent(&*ns))
        || shared(root.mnt.get_parent(&*ns))
    {
        return Err(KernelError::InvalidArgument);
    }
    if new.mnt.flags() & MNT_LOCKED != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if new.dentry.d_unlinked() {
        return Err(KernelError::NotFound);
    }
    if MountRef::ptr_eq(&new.mnt, &root.mnt) || MountRef::ptr_eq(&put_old.mnt, &root.mnt) {
        return Err(KernelError::Busy);
    }
    let mounted = |p: &Path| DentryRef::ptr_eq(&p.dentry, &p.mnt.root) && p.mnt.has_parent(&*ns);
    if !mounted(&root) || !mounted(new) {
        return Err(KernelError::InvalidArgument);
    }
    if !is_path_reachable(put_old, new) || !is_path_reachable(new, &root) {
        return Err(KernelError::InvalidArgument);
    }
    let (Some(root_parent), Some(root_mp)) = (root.mnt.get_parent(&*ns), root.mnt.mp_in(&*ns))
    else {
        return Err(KernelError::InvalidArgument);
    };
    // Kept while the old root comes off it (Linux pivot_root's old_mp)
    let root_mp = pin_mp(&mut MOUNT_LOCK.read_excl(), root_mp);
    // Both are mounted (checked above): each comes off its parent with
    // the tree reference it moves with
    let (Some(tn), Some(tr)) = (detach_mnt(ns, &new.mnt), detach_mnt(ns, &root.mnt)) else {
        unreachable!("pivot_root: a mounted mount off no parent");
    };
    if root.mnt.flags() & MNT_LOCKED != 0 {
        new.mnt.mark(MNT_LOCKED, true);
        root.mnt.mark(MNT_LOCKED, false);
    }
    attach_at(ns, tr, put_old);
    attach_mnt(ns, tn, &root_parent, root_mp.mp());
    // Linux path_pivot_root: touch_mnt_namespace
    ns.touch(&mut MOUNT_LOCK.write(), new.mnt.ns());
    let gone = unpin_mountpoint(&mut MOUNT_LOCK.read_excl(), root_mp);
    drop(l);
    drop(gone);
    chroot_fs_refs(&root, &Path::new(new.mnt.clone(), new.mnt.root.clone()));
    Ok(())
}

/// The paths one pass of [`chroot_fs_refs`] may replace before it puts
/// them
const CHROOT_BATCH: usize = 16;

/// Every task whose root or cwd is `old` moves to `new` (Linux
/// chroot_fs_refs): the mount tree has changed by now, so this cannot
/// fail and allocates nothing. The task list is walked in place, a
/// pass at a time; the paths a pass replaced are put after it, with no
/// lock held (Linux counts them and calls path_put after
/// tasklist_lock), and the walk starts over while a pass filled up: a
/// context already moved no longer matches `old`.
fn chroot_fs_refs(old: &Path, new: &Path) {
    loop {
        let mut gone = [const { None }; CHROOT_BATCH];
        let full = chroot_pass(old, new, &mut gone);
        drop(gone);
        if !full {
            return;
        }
    }
}

/// One pass of [`chroot_fs_refs`] under TASKLIST's read lock, each
/// task's fs context under its alloc_lock (Linux: tasklist_lock,
/// task_lock, fs->lock); the paths replaced go to `gone`. True if it
/// stopped for want of room there.
fn chroot_pass(old: &Path, new: &Path, gone: &mut [Option<Path>; CHROOT_BATCH]) -> bool {
    let mut n = 0;
    let table = crate::task::tasklist::TASKLIST.read();
    for t in table.iter() {
        // Room for a root and a cwd
        if n + 2 > CHROOT_BATCH {
            return true;
        }
        let g = t.task.task_lock();
        let fs = g.fs().map(|f| &**f);
        let Some(fs) = fs.or_else(|| crate::fs::fsstruct::kthread_fs_ref(t.task)) else {
            continue;
        };
        for p in fs.replace_refs(old, new).into_iter().flatten() {
            gone[n] = Some(p);
            n += 1;
        }
    }
    false
}

/// Where a walk lands on `p` (Linux traverse_mounts): the root of the
/// topmost mount stacked on it, else `p` itself
/// Step across one mount stacked on `p` (Linux `lookup_mnt` /
/// `follow_down_one`), returning `None` if nothing is mounted on `p`.
pub fn follow_mount_one(p: &Path) -> Option<Path> {
    if !p.dentry.is_mountpoint() {
        return None;
    }
    lookup_mnt(p).map(|m| Path::new(m.clone(), m.root.clone()))
}

pub fn follow_mount(p: Path) -> Path {
    let mut p = p;
    while p.dentry.is_mountpoint() {
        match lookup_mnt(&p) {
            Some(m) => p = Path::new(m.clone(), m.root.clone()),
            None => break,
        }
    }
    p
}

/// The mount on `p` (Linux lookup_mnt): a child of `p.mnt` on
/// `p.dentry`, found in the mount hash under an RCU read guard with
/// MOUNT_LOCK's sequence sampled, and a reference taken to it
/// (legitimize_mnt); repeated if a mount change raced
pub(super) fn lookup_mnt(p: &Path) -> Option<MountRef> {
    loop {
        let g = crate::sync::rcu::read_lock();
        let seq = MOUNT_LOCK.read_begin();
        let put = match __lookup_mnt(&p.mnt, &p.dentry, &g) {
            None if !MOUNT_LOCK.read_retry(seq) => return None,
            None => None,
            Some(c) => match MountRef::legitimize(c, seq) {
                Ok(m) => return Some(m),
                Err(put) => put,
            },
        };
        // A put after the guard (Linux legitimize_mnt's mntput)
        drop(g);
        drop(put);
    }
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
        let m_dev = m.sb.dev().to_user();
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
            let dev = m.sb.dev().to_user();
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
