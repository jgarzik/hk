//! Unmount, mount-tree teardown, cover management, and mountpoint detachment
//! (`do_umount`, `umount_tree`, `put_mnt_ns`, `detach_mounts`).

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::fs::KernelError;
use crate::fs::dentry::DentryRef;
use crate::util::list::OwnedList;

use super::*;

// ============================================================================
// Umount Support
// ============================================================================

/// Umount flags (from Linux)
pub mod umount_flags {
    /// Force unmount even if busy
    pub const MNT_FORCE: i32 = 1;
    /// Lazy unmount - detach now, cleanup later
    pub const MNT_DETACH: i32 = 2;
    /// Unmount only an unused mount marked by an earlier call
    pub const MNT_EXPIRE: i32 = 4;
    /// Don't follow symlinks in path
    pub const UMOUNT_NOFOLLOW: i32 = 8;
}

/// The references umount's caller and the tree hold on its target
/// (Linux do_umount's propagate_mount_busy(mnt, 2)): the caller's and
/// the parent's (a propagated copy: the parent's alone)
const UMOUNT_REFS: isize = 2;

/// [`umount_tree`]: a synchronous umount (Linux UMOUNT_SYNC)
const UMOUNT_SYNC: u32 = 1;
/// [`umount_tree`]: what propagation takes goes too (Linux
/// UMOUNT_PROPAGATE)
pub(super) const UMOUNT_PROPAGATE: u32 = 2;
/// [`umount_tree`]: every mount unmounted with its parent leaves a
/// cover there, locked or not (Linux UMOUNT_COVER: __detach_mounts)
const UMOUNT_COVER: u32 = 4;

/// Unmount `mount` (Linux can_umount, do_umount): EINVAL for a mount
/// of another namespace, a locked one, or an unattached one (the
/// namespace root); the caller's own root is instead remounted
/// read-only (do_umount_root). MNT_DETACH takes the whole subtree out of
/// the namespace at once, busy or not: open files keep working, the
/// filesystem goes with its last user. Otherwise a mount with
/// submounts or users is EBUSY, MNT_FORCE too. MNT_EXPIRE (not with
/// MNT_FORCE or MNT_DETACH, not the root) is EBUSY for a mount with
/// submounts or users, else only marks an unmarked mount (EAGAIN).
pub fn do_umount(mount: MountRef, flags: i32) -> Result<(), KernelError> {
    use umount_flags::{MNT_DETACH, MNT_EXPIRE, MNT_FORCE};
    // Linux can_umount, optimistic; repeated under NAMESPACE_SEM
    if !check_mnt(&mount) || mount.flags() & MNT_LOCKED != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let detach = flags & MNT_DETACH != 0;
    let is_root = crate::task::current::current_fs()
        .is_some_and(|fs| MountRef::ptr_eq(&fs.get_root().mnt, &mount));
    if flags & MNT_EXPIRE != 0 {
        if is_root || flags & (MNT_FORCE | MNT_DETACH) != 0 {
            return Err(KernelError::InvalidArgument);
        }
        // Busy first: a submount, or references beyond the caller's and
        // the parent's (Linux: under lock_mount_hash, before
        // namespace_lock), then the mark
        let busy = {
            let ml = MOUNT_LOCK.write();
            mount.has_children(&*ml) || mount.mnt_get_count() != UMOUNT_REFS
        };
        if busy {
            return Err(KernelError::Busy);
        }
        if !mount.expiry.swap(true, Ordering::SeqCst) {
            return Err(KernelError::WouldBlock);
        }
    }
    if is_root && !detach {
        // Linux do_umount_root: a reconfigure to read-only, no options
        let _s = mount.sb.s_umount.write();
        if mount.sb.rdonly() {
            return Ok(());
        }
        return crate::fs::superblock::reconfigure_super(&mount.sb, true, &[]);
    }
    {
        let mut ns = namespace_lock();
        let mut ml = MOUNT_LOCK.write();
        // Linux: repeated now that the locks are held
        if !check_mnt(&mount) || mount.flags() & MNT_LOCKED != 0 || !mount.has_parent(&*ns) {
            return Err(KernelError::InvalidArgument);
        }
        // The umount's change number (Linux do_umount: event++)
        ml.event += 1;
        if detach {
            umount_tree(&mut ns, &mut ml, &mount, UMOUNT_PROPAGATE);
        } else {
            if crate::fs::mount::pnode::propagate_mount_busy(&ns, &mut ml, &mount, UMOUNT_REFS) {
                return Err(KernelError::Busy);
            }
            umount_tree(&mut ns, &mut ml, &mount, UMOUNT_PROPAGATE | UMOUNT_SYNC);
        }
        // MOUNT_LOCK, then NAMESPACE_SEM (namespace_unlock: the
        // references put a grace period later by this task, so a last
        // one's teardown runs before the syscall returns)
    }

    // The filesystem is written back by its shutdown, when the last
    // active reference goes (Linux deactivate_super ->
    // generic_shutdown_super's sync_filesystem): here, once the
    // caller's reference is put, or later, with its last user, after a
    // lazy umount or with another mount left
    Ok(())
}

/// A mount namespace's last reference went (Linux put_mnt_ns): its whole
/// tree is unmounted at once (Linux umount_tree of the root, no
/// propagation) under NAMESPACE_SEM write and MOUNT_LOCK write; a grace
/// period after the unlock (Linux namespace_unlock) the tree's
/// references are put, then the caller's to the root, which may sleep.
/// A mount still used elsewhere (an open file, another task's cwd)
/// lives on, detached.
pub fn put_mnt_ns(root: MountRef) {
    {
        let mut ns = namespace_lock();
        umount_tree(&mut ns, &mut MOUNT_LOCK.write(), &root, 0);
    }
    drop(root);
}

/// Unmount the tree at `mnt` (Linux umount_tree), under NAMESPACE_SEM
/// write and MOUNT_LOCK write throughout: each of its mounts is marked
/// MNT_UMOUNT and taken off its parent's list, and with
/// UMOUNT_PROPAGATE what propagation takes along joins them; all leave
/// propagation together (bulk_make_private), then each leaves its
/// namespace and comes off its parent and mountpoint. Nothing is put or
/// freed that may sleep: each mount's reference goes on the unmounted
/// list, a last mountpoint on ex_mountpoints, both released by
/// [`namespace_unlock`], the references a grace period later (none may
/// be put by the exact path before).
pub(super) fn umount_tree(ns: &mut NsTree, ml: &mut MntHash, mnt: &Mount, how: u32) {
    if how & UMOUNT_PROPAGATE != 0 {
        crate::fs::mount::pnode::propagate_mount_unlock(ns, ml, mnt);
    }
    // Gather the mounts to umount
    let mut set = UmountList::new();
    for_each_mnt(mnt, &*ns, |p| {
        // A mount is unmounted once
        debug_assert_eq!(p.flags() & MNT_UMOUNT, 0, "mount: unmounted twice");
        p.mnt_flags.fetch_or(MNT_UMOUNT, Ordering::SeqCst);
        set.push_back(MountRef::entry_ref(p).into_entry());
    });
    // Hide them from their parents' lists; the set's references keep
    // them
    for p in set.iter() {
        if let Some(e) = unlist(ns, ml, p) {
            // SAFETY: entries of mnt_mounts are references (`attach_mnt`)
            unsafe { MountRef::from_entry(e) }.put_held();
        }
    }
    // Add propagated mounts to the set
    if how & UMOUNT_PROPAGATE != 0 {
        crate::fs::mount::pnode::propagate_umount(ns, ml, &mut set);
    }
    crate::fs::mount::pnode::bulk_make_private(ns, &set);
    while let Some(p) = set.pop_front() {
        ns.touch_cur(ml, p.ns());
        p.set_ns(0);
        if how & UMOUNT_SYNC != 0 {
            p.mnt_flags.fetch_or(MNT_SYNC_UMOUNT, Ordering::SeqCst);
        }
        if p.has_parent(&*ml) {
            if needs_cover(ml, &p, how) {
                leave_cover(ml, &p);
            }
            umount_mnt(ns, ml, &p);
        }
        ns.add_unmounted(p);
    }
}

/// Take `m` off its parent's list (Linux list_del_init of mnt_child),
/// under both locks: the list's reference, None if it is on none
fn unlist(ns: &mut NsTree, ml: &mut MntHash, m: &Mount) -> Option<Arc<Mount>> {
    let p = m.mnt_parent.load(Ordering::Relaxed).cast_const();
    // SAFETY: a parent lives while `m` hangs on it (`up`)
    let parent = unsafe { p.as_ref() }?;
    parent.mnt_mounts.access_mut(ns, ml).remove(m)
}

/// `m` committed to unmounting (Linux umount_one's MNT_UMOUNT and
/// list_del_init of mnt_child), under NAMESPACE_SEM write and
/// MOUNT_LOCK write; the caller holds a reference past the list's
pub(in crate::fs) fn hide_mnt(ns: &mut NsTree, ml: &mut MntHash, m: &Mount) {
    m.mnt_flags.fetch_or(MNT_UMOUNT, Ordering::SeqCst);
    if let Some(e) = unlist(ns, ml, m) {
        // SAFETY: entries of mnt_mounts are references (`attach_mnt`)
        unsafe { MountRef::from_entry(e) }.put_held();
    }
}

/// Move `m` onto `to` at `mp` (Linux mnt_change_mountpoint, for
/// propagate_umount's reparent), under NAMESPACE_SEM write and
/// MOUNT_LOCK write: a last old mountpoint goes on ex_mountpoints
pub(in crate::fs) fn change_mountpoint(
    ns: &mut NsTree,
    ml: &mut MntHash,
    to: &MountRef,
    mp: MpPtr,
    m: &Mount,
) {
    let (w, old) = mnt_change_mountpoint(ns, ml, to, mp, m);
    // The old parent link's `Weak`: at most a free (Linux kfree under
    // mount_lock), never a teardown
    drop(w);
    if let Some(b) = old {
        ns.ex_mountpoints.push_back(b);
    }
}

/// `m` off its parent and mountpoint, out of the mount hash (Linux
/// umount_mnt; already off the parent's list), under NAMESPACE_SEM
/// write and MOUNT_LOCK write: a last mountpoint goes on
/// ex_mountpoints
fn umount_mnt(ns: &mut NsTree, ml: &mut MntHash, m: &Mount) {
    unhash_mnt(ml, m);
    // The parent link's `Weak`: at most a free (Linux kfree under
    // mount_lock), never a teardown
    drop(m.take_parent(ml));
    if let Some(mp) = m.take_mountpoint(ml) {
        ns.maybe_free_mountpoint(ml, mp);
    }
}

/// `m`, unmounted with its parent, must leave the mountpoint covered
/// (Linux needs_cover): not for a synchronous umount (nothing held it),
/// only when the parent goes too, and then for every mount with
/// UMOUNT_COVER, else for a locked one; under MOUNT_LOCK
fn needs_cover(ml: &MntHash, m: &Mount, how: u32) -> bool {
    if how & UMOUNT_SYNC != 0 {
        return false;
    }
    m.parent_in(ml).is_some_and(|p| {
        p.flags() & MNT_UMOUNT != 0 && (how & UMOUNT_COVER != 0 || m.flags() & MNT_LOCKED != 0)
    })
}

/// Leave `m`'s cover at its parent before `m` comes off it (Linux
/// leave_cover): a lookup on the parent at the mountpoint keeps finding
/// a mount instead of what `m` covered; the cover counts the
/// mountpoint, which `m` lets go of next. Under MOUNT_LOCK write.
fn leave_cover(ml: &mut MntHash, m: &Mount) {
    let (Some(cover), Some(mp)) = (m.mnt_cover.access_mut(ml).take(), m.mp_in(&*ml)) else {
        return;
    };
    // SAFETY: `m` still counts it, under MOUNT_LOCK
    *unsafe { mp.get() }.m_count.access_mut(ml) += 1;
    cover.mp.store(mp.0.as_ptr(), Ordering::Relaxed);
    cover
        .dentry
        .store(m.mountpoint_in(&*ml).cast_mut(), Ordering::Release);
    let p = m.mnt_parent.load(Ordering::Relaxed);
    cover.parent.store(p, Ordering::Relaxed);
    // SAFETY: counted above, under MOUNT_LOCK; the cover is on no
    // mountpoint's list (taken once from its mount) and leaves this
    // one before it is freed (`drop_cover`, `drop_covers`)
    unsafe {
        mp.get()
            .m_covers
            .access_mut(ml)
            .push_back(Arc::as_ptr(&cover))
    };
    // SAFETY: `m` hangs on it (`mp_in` saw the link), so it lives
    let parent = unsafe { &*p };
    parent.mnt_covers.add_head(cover, ml);
}

/// Take the cover `c` off its mountpoint and its parent, freed a grace
/// period later (Linux drop_cover); under MOUNT_LOCK write. The
/// mountpoint's count goes: a last one is handed back, dropped after
/// the unlock.
fn drop_cover(ml: &mut MntHash, c: &MntCover) -> Option<Box<Mountpoint>> {
    let mp = MpPtr(NonNull::new(c.mp.load(Ordering::Relaxed))?);
    // SAFETY: the cover counts it and is on its list (`leave_cover`),
    // under MOUNT_LOCK
    unsafe { mp.get().m_covers.access_mut(ml).remove(c) };
    let p = c.parent.load(Ordering::Relaxed);
    // SAFETY: linked on its parent's `mnt_covers`, so the parent lives
    // (its teardown takes it off under MOUNT_LOCK, held here)
    if let Some(parent) = unsafe { p.as_ref() }
        && let Some(r) = parent.mnt_covers.del_init(c, ml)
    {
        r.defer();
    }
    put_mp(ml, mp)
}

/// Put the references on an umount's list (Linux namespace_unlock's
/// mntput of each unmounted mount)
pub(super) fn put_umounted(mut l: UmountList) {
    while let Some(e) = l.pop_front() {
        // SAFETY: umount list entries are references (`into_entry`)
        drop(unsafe { MountRef::from_entry(e) });
    }
}

/// Release submounts unhung onto `l` (their parent and mountpoint
/// links cleared under MOUNT_LOCK write, their namespace left a grace
/// period ago or never held): the reference each list entry held
/// (Linux umount_mnt, then mntput)
pub(super) fn put_unhung(mut l: OwnedList<MntChild>) {
    while let Some(c) = l.pop_front() {
        // SAFETY: entries of mnt_mounts are references (`attach_mnt`),
        // moved onto `l` as they were
        drop(unsafe { MountRef::from_entry(c) });
    }
}

/// Unmount everything mounted on `d`, in every namespace (Linux
/// detach_mounts / __detach_mounts: a name removed, an invalidated
/// dentry's subtree): under NAMESPACE_SEM write and MOUNT_LOCK write,
/// the mountpoint pinned meanwhile, `d` leaves the dcache first (no
/// lookup finds what the mounts covered), then each mount on it goes
/// with its tree, every submount leaving a cover at its unmounted
/// parent (umount_tree with UMOUNT_COVER: what it hid stays hidden from
/// whoever still holds a place in the tree; the unmounted ones'
/// references are put by [`namespace_unlock`]), then the covers left on
/// `d` itself go, as the dentry does.
///
/// Whether anything was detached or dropped (false: nothing mounted).
pub fn detach_mounts(d: &DentryRef) -> bool {
    if !d.is_mountpoint() {
        return false;
    }
    let mut ns = namespace_lock();
    let mut freed = BoxList::<MpHashA>::new();
    let gone = {
        let mut ml = MOUNT_LOCK.write();
        let Some(mp) = lookup_mountpoint(&ml, d) else {
            return false;
        };
        let pin = pin_mp(&mut ml, mp);
        // The name goes first, what covered it second (Linux, in the
        // same mount_lock section); d_drop takes and puts no last
        // reference (the caller's and the mountpoint's outlive it)
        let _ = crate::fs::dentry::d_drop(d);
        ml.event += 1;
        let mut any = false;
        // Each pass takes the list's head off it (Linux: while
        // (mp.node.next)), so the loop ends
        // SAFETY: pinned, under MOUNT_LOCK
        while let Some(m) = unsafe { mp.get() }.m_list.access(&ml).front() {
            // SAFETY: a mount on the list hangs on its parent (both
            // links set and cleared together under MOUNT_LOCK write),
            // whose mnt_mounts holds a reference to it
            let m = unsafe { &*m };
            if m.flags() & MNT_UMOUNT != 0 {
                // Linux: an unmounted mount left connected comes off
                // (umount_mnt); here none is left so (covers stand in
                // for them), and its umount's list holds its reference
                umount_mnt(&mut ns, &mut ml, m);
            } else {
                // Hung and mounted: its tree's umount takes it off
                umount_tree(&mut ns, &mut ml, m, UMOUNT_COVER);
            }
            any = true;
        }
        // The covers left on it go with the dentry
        // SAFETY: pinned, under MOUNT_LOCK
        while let Some(c) = unsafe { mp.get() }.m_covers.access(&ml).front() {
            // SAFETY: a cover on the list is linked at its parent, which
            // holds it (`leave_cover`), under MOUNT_LOCK
            if let Some(b) = drop_cover(&mut ml, unsafe { &*c }) {
                freed.push_back(b);
            }
            any = true;
        }
        (unpin_mountpoint(&mut ml, pin), any)
    };
    // The mountpoint (its dentry reference) after the semaphore, as
    // namespace_unlock frees ex_mountpoints
    drop(ns);
    drop(gone.0);
    drop(freed);
    gone.1
}

/// Something is mounted on `d` in the caller's mount namespace (Linux
/// is_local_mountpoint, __is_local_mountpoint under namespace_sem
/// read): a walk of the namespace's mounts for one whose mountpoint is
/// the dentry `d`
pub fn is_local_mountpoint(d: &DentryRef) -> bool {
    // Nothing is mounted on this dentry anywhere: no walk (Linux
    // d_mountpoint)
    if !d.is_mountpoint() {
        return false;
    }
    let ns = namespace_read();
    let Some(root) = crate::ns::current_mnt_ns().get_root() else {
        return false;
    };
    walk(&root, &*ns).any(|m| {
        m.get_mountpoint(&*ns)
            .is_some_and(|mp| DentryRef::ptr_eq(&mp, d))
    })
}
