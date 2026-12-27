//! Mount subsystem unit tests and test fixtures (`test_mnt`, `test_mnt_root`).

use alloc::vec::Vec;

use crate::fs::KernelError;
use crate::fs::dentry::DentryRef;
use crate::fs::path_ref::Path;

use super::tree::lookup_mnt;
use super::umount::{UMOUNT_PROPAGATE, umount_tree};
use super::*;

/// An unattached nullfs mount, for unit tests
pub(in crate::fs) fn test_mnt() -> MountRef {
    use crate::fs::superblock::{FsContext, vfs_get_tree};
    let t = &crate::fs::filesystems::nullfs::NULLFS_TYPE;
    let sb = vfs_get_tree(&FsContext::new(t, b"")).unwrap().unlock();
    let root = sb.get_root().unwrap();
    Mount::alloc(sb, root, 0, b"t".as_slice().into()).unwrap()
}

/// An unattached mount whose root is `root`, for unit tests
pub(in crate::fs) fn test_mnt_root(root: DentryRef) -> MountRef {
    use crate::fs::superblock::{FsContext, vfs_get_tree};
    let t = &crate::fs::filesystems::nullfs::NULLFS_TYPE;
    let sb = vfs_get_tree(&FsContext::new(t, b"")).unwrap().unlock();
    Mount::alloc(sb, root, 0, b"t".as_slice().into()).unwrap()
}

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
