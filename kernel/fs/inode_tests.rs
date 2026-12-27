//! Unit tests for VFS inodes (`kernel/fs/inode.rs`).

use super::*;

struct TestOps;

impl InodeOps for TestOps {}

static TEST_OPS: TestOps = TestOps;

/// Evictions `CountOps` saw
static EVICTS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Counts its evictions, each checked to run I_FREEING with no
/// reference to take (Linux evict after iput_final)
struct CountOps;

impl InodeOps for CountOps {
    fn evict_inode(&self, inode: &Inode) {
        assert!(inode.state() & I_FREEING != 0);
        assert!(inode.igrab().is_none(), "igrab of a freeing inode");
        EVICTS.fetch_add(1, Ordering::Relaxed);
    }
}

static COUNT_OPS: CountOps = CountOps;

/// ihold and igrab count up, iput down; only the last put evicts,
/// once, and from then on igrab refuses it
#[test]
fn last_iput_evicts_once() {
    let i = Inode::alloc(Inode::new(
        1,
        InodeMode::regular(0o644),
        0,
        0,
        0,
        Timespec::ZERO,
        None,
        &COUNT_OPS,
    ))
    .unwrap();
    assert_eq!(InodeRef::count(&i), 1);
    let held = i.clone();
    let grabbed = i.igrab().unwrap();
    assert!(InodeRef::ptr_eq(&grabbed, &i) && InodeRef::count(&i) == 3);
    drop((held, grabbed));
    assert_eq!(InodeRef::count(&i), 1);
    assert_eq!(i.state(), 0);
    assert_eq!(EVICTS.load(Ordering::Relaxed), 0);
    drop(i);
    assert_eq!(EVICTS.load(Ordering::Relaxed), 1);
}

#[test]
fn dio_count() {
    let i = Inode::alloc(Inode::new(
        1,
        InodeMode::regular(0o644),
        0,
        0,
        0,
        Timespec::ZERO,
        None,
        &TEST_OPS,
    ))
    .unwrap();
    // None in flight: no wait
    i.inode_dio_wait();
    i.inode_dio_begin();
    {
        let _g = i.dio_guard();
        assert_eq!(i.dio_count(), 2);
    }
    assert_eq!(i.dio_count(), 1);
    i.inode_dio_end();
    assert_eq!(i.dio_count(), 0);
    i.inode_dio_wait();
    // The wakeup's queue is the variable's, the same every time
    assert!(core::ptr::eq(
        var_waitqueue(i.dio_key()),
        var_waitqueue(i.dio_key())
    ));
}

#[test]
fn private_data_typed_and_rcu_drop() {
    use core::sync::atomic::AtomicUsize;

    struct Foo {
        val: u64,
        drops: Arc<AtomicUsize>,
    }
    impl Drop for Foo {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }
    struct Bar;

    let drops = Arc::new(AtomicUsize::new(0));
    let i = Inode::alloc(Inode::new(
        7,
        InodeMode::regular(0o644),
        0,
        0,
        0,
        Timespec::ZERO,
        None,
        &TEST_OPS,
    ))
    .unwrap();

    // Unset slot returns None
    assert!(i.data::<Foo>().is_none());

    // Set once and borrow lock-free
    i.set_data(Foo {
        val: 42,
        drops: drops.clone(),
    })
    .unwrap();
    assert_eq!(i.data::<Foo>().map(|f| f.val), Some(42));
    // Wrong type downcast returns None
    assert!(i.data::<Bar>().is_none());
    assert_eq!(drops.load(Ordering::Relaxed), 0);

    // Dropping the last InodeRef runs i_callback (synchronously in host tests)
    // and frees the private data.
    drop(i);
    assert_eq!(drops.load(Ordering::Relaxed), 1);
}

#[test]
#[should_panic(expected = "private data set twice")]
fn set_data_twice_panics() {
    let i = Inode::alloc(Inode::new(
        8,
        InodeMode::regular(0o644),
        0,
        0,
        0,
        Timespec::ZERO,
        None,
        &TEST_OPS,
    ))
    .unwrap();
    i.set_data(1u32).unwrap();
    let _ = i.set_data(2u32);
}

/// Custom `InodeOps` for testing atomic multi-field `setattr` and
/// single-hook positive/negative `lookup`.
struct AttrLookupOps;

impl InodeOps for AttrLookupOps {
    fn lookup(
        &self,
        dir: &Inode,
        name: &[u8],
        flags: super::super::dentry::LookupBits,
    ) -> Result<Found, KernelError> {
        match name {
            b"hit" => {
                let child = Inode::alloc(Inode::new(
                    99,
                    InodeMode::regular(0o644),
                    0,
                    0,
                    0,
                    Timespec::ZERO,
                    None,
                    &ATTR_LOOKUP_OPS,
                ))?;
                Ok(Found::positive_at(child, dir.iversion()))
            }
            b"auto" if flags.contains(super::super::dentry::LookupBits::AUTOMOUNT) => {
                let child = Inode::alloc(Inode::new(
                    100,
                    InodeMode::directory(0o755),
                    0,
                    0,
                    0,
                    Timespec::ZERO,
                    None,
                    &ATTR_LOOKUP_OPS,
                ))?;
                Ok(Found::positive(child))
            }
            b"neg" => Ok(Found::negative(dir.iversion())),
            _ => Err(KernelError::NotFound),
        }
    }

    fn setattr(&self, inode: &InodeRef, attr: &Iattr) -> Result<(), KernelError> {
        setattr_prepare(inode, attr)?;
        if let Some(sz) = attr.size {
            // Reject sentinel size to verify no partial attribute mutation on error
            if sz == 0xDEAD_BEEF {
                return Err(KernelError::Io);
            }
            inode.set_size(sz);
        }
        setattr_copy(inode, attr);
        Ok(())
    }
}

static ATTR_LOOKUP_OPS: AttrLookupOps = AttrLookupOps;

/// Verify `setattr_prepare_as` Linux errno order:
/// immutable/append -> swapfile -> uid/gid/mode/times/touch -> force
#[test]
fn setattr_prepare_errno_order() {
    use crate::task::GroupInfo;

    let i = Inode::alloc(Inode::new(
        10,
        InodeMode::regular(0o644),
        1000,
        1000,
        64,
        Timespec::ZERO,
        None,
        &ATTR_LOOKUP_OPS,
    ))
    .unwrap();

    use crate::task::{Gid as CredGid, Uid as CredUid};
    let owner = Cred::new(CredUid::new(1000), CredGid::new(1000));
    let mut other = Cred::new(CredUid::new(2000), CredGid::new(2000));
    let mut owner_in_grp = Cred::new(CredUid::new(1000), CredGid::new(1000));
    owner_in_grp.groups = GroupInfo::new(alloc::vec![CredGid::new(3000)]);

    // Unprivileged non-owner: uid/gid/mode/explicit-times -> EPERM
    assert_eq!(
        setattr_prepare_as(
            &other,
            &i,
            &Iattr {
                uid: Some(2000),
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );
    assert_eq!(
        setattr_prepare_as(
            &other,
            &i,
            &Iattr {
                gid: Some(2000),
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );
    assert_eq!(
        setattr_prepare_as(
            &other,
            &i,
            &Iattr {
                mode: Some(0o600),
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );
    assert_eq!(
        setattr_prepare_as(
            &other,
            &i,
            &Iattr {
                atime: Some(Timespec::from_secs(1)),
                atime_set: true,
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );

    // Touch (utimes NULL): non-owner without write bit -> EACCES; with write bit -> Ok
    assert_eq!(
        setattr_prepare_as(
            &other,
            &i,
            &Iattr {
                touch: true,
                ..Default::default()
            }
        ),
        Err(KernelError::PermissionDenied)
    );
    i.set_mode_perm(0o666);
    assert_eq!(
        setattr_prepare_as(
            &other,
            &i,
            &Iattr {
                touch: true,
                ..Default::default()
            }
        ),
        Ok(())
    );
    // Explicit mtime_set still requires owner even with 0o666 -> EPERM
    assert_eq!(
        setattr_prepare_as(
            &other,
            &i,
            &Iattr {
                mtime: Some(Timespec::from_secs(2)),
                mtime_set: true,
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );

    // Owner may keep own uid, change to supplementary group, chmod, explicit times
    assert_eq!(
        setattr_prepare_as(
            &owner_in_grp,
            &i,
            &Iattr {
                uid: Some(1000),
                gid: Some(3000),
                mode: Some(0o640),
                atime: Some(Timespec::from_secs(5)),
                atime_set: true,
                ..Default::default()
            }
        ),
        Ok(())
    );
    // Owner cannot chown to another uid without CAP_CHOWN
    assert_eq!(
        setattr_prepare_as(
            &owner,
            &i,
            &Iattr {
                uid: Some(2000),
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );
    // Owner cannot chgrp to group they are not in
    assert_eq!(
        setattr_prepare_as(
            &owner,
            &i,
            &Iattr {
                gid: Some(4000),
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );

    // Force bypasses ownership checks
    other.fsuid = CredUid::new(2000);
    assert_eq!(
        setattr_prepare_as(
            &other,
            &i,
            &Iattr {
                mode: Some(0o600),
                force: true,
                ..Default::default()
            }
        ),
        Ok(())
    );

    // S_IMMUTABLE beats everything (EPERM), even with force or swapfile
    i.set_swapfile(true);
    i.set_immutable(true);
    assert_eq!(
        setattr_prepare_as(
            &owner,
            &i,
            &Iattr {
                size: Some(0),
                force: true,
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );

    // Without immutable, S_SWAPFILE on size change -> ETXTBSY
    i.set_immutable(false);
    assert_eq!(
        setattr_prepare_as(
            &owner,
            &i,
            &Iattr {
                size: Some(0),
                force: true,
                ..Default::default()
            }
        ),
        Err(KernelError::TextBusy)
    );
    i.set_swapfile(false);

    // S_APPEND refuses mode/uid/gid/size/explicit-times/touch with EPERM
    i.set_iflag(iflags::S_APPEND, true);
    assert_eq!(
        setattr_prepare_as(
            &owner,
            &i,
            &Iattr {
                mode: Some(0o644),
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );
    assert_eq!(
        setattr_prepare_as(
            &owner,
            &i,
            &Iattr {
                size: Some(0),
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );
    assert_eq!(
        setattr_prepare_as(
            &owner,
            &i,
            &Iattr {
                touch: true,
                ..Default::default()
            }
        ),
        Err(KernelError::NotPermitted)
    );
}

/// Verify `notify_change`: SUID/SGID clearing on chown & truncate, and
/// atomic multi-field `Iattr` (including no partial updates on failure).
#[test]
fn notify_change_suid_sgid_and_multi_field() {
    let i = Inode::alloc(Inode::new(
        11,
        InodeMode::regular(0o6755), // SUID | SGID | rwxr-xr-x
        0,
        0,
        128,
        Timespec::ZERO,
        None,
        &ATTR_LOOKUP_OPS,
    ))
    .unwrap();

    // 1. Chown clears SUID and SGID (since S_IXGRP is set) on regular file
    {
        let _l = i.lock();
        notify_change(
            &i,
            &Iattr {
                uid: Some(1000),
                gid: Some(1000),
                kill_suid: true,
                kill_sgid: true,
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(i.uid(), 1000);
    assert_eq!(i.gid(), 1000);
    assert_eq!(i.mode().perm(), 0o0755);

    // 2. Truncate with kill_suid/kill_sgid clears set-id bits atomically with size
    i.set_mode_perm(0o6755);
    {
        let _l = i.lock();
        notify_change(
            &i,
            &Iattr {
                size: Some(32),
                kill_suid: true,
                kill_sgid: true,
                force: true,
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(i.get_size(), 32);
    assert_eq!(i.mode().perm(), 0o0755);

    // 3. Atomic multi-field Iattr applies mode + uid + gid + size + times together
    let t_a = Timespec::from_secs(100);
    let t_m = Timespec::from_secs(200);
    let t_c = Timespec::from_secs(300);
    {
        let _l = i.lock();
        notify_change(
            &i,
            &Iattr {
                mode: Some(0o640),
                uid: Some(500),
                gid: Some(600),
                size: Some(16),
                atime: Some(t_a),
                mtime: Some(t_m),
                ctime: Some(t_c),
                ..Default::default()
            },
        )
        .unwrap();
    }
    assert_eq!(i.mode().perm(), 0o640);
    assert_eq!(i.uid(), 500);
    assert_eq!(i.gid(), 600);
    assert_eq!(i.get_size(), 16);
    assert_eq!(i.atime(), t_a);
    assert_eq!(i.mtime(), t_m);
    assert_eq!(i.ctime(), t_c);

    // 4. Failed setattr leaves inode attributes unchanged (no partial mutation)
    {
        let _l = i.lock();
        let err = notify_change(
            &i,
            &Iattr {
                mode: Some(0o777),
                uid: Some(42),
                size: Some(0xDEAD_BEEF),
                ..Default::default()
            },
        );
        assert_eq!(err, Err(KernelError::Io));
    }
    assert_eq!(i.mode().perm(), 0o640);
    assert_eq!(i.uid(), 500);
    assert_eq!(i.get_size(), 16);
}

/// Verify `InodeOps::lookup` returning `Found` for positive,
/// negative (`d_time`), automount-flagged, and ENOENT lookups.
#[test]
fn unified_lookup_positive_negative_and_flags() {
    use super::super::dentry::LookupBits;

    let dir = Inode::alloc(Inode::new(
        12,
        InodeMode::directory(0o755),
        0,
        0,
        0,
        Timespec::ZERO,
        None,
        &ATTR_LOOKUP_OPS,
    ))
    .unwrap();
    dir.inc_iversion();
    dir.inc_iversion();
    assert_eq!(dir.iversion(), 2);

    // Positive entry carries inode and d_time
    let hit = dir
        .i_op()
        .lookup(&dir, b"hit", LookupBits::empty())
        .unwrap();
    assert_eq!(hit.inode.as_ref().map(|i| i.ino), Some(99));
    assert_eq!(hit.d_time, 2);

    // Negative dentry carries None inode and d_time
    let neg = dir
        .i_op()
        .lookup(&dir, b"neg", LookupBits::empty())
        .unwrap();
    assert!(neg.inode.is_none());
    assert_eq!(neg.d_time, 2);

    // LookupBits::AUTOMOUNT distinguishes traversal from create/unlink lookups
    assert!(
        dir.i_op()
            .lookup(&dir, b"auto", LookupBits::empty())
            .is_err()
    );
    let auto = dir
        .i_op()
        .lookup(&dir, b"auto", LookupBits::AUTOMOUNT)
        .unwrap();
    assert_eq!(auto.inode.as_ref().map(|i| i.ino), Some(100));

    // Missing non-cached entry returns ENOENT
    assert!(
        dir.i_op()
            .lookup(&dir, b"missing", LookupBits::empty())
            .is_err()
    );
}

#[test]
fn rcu_inode_and_perm_inode() {
    let i = Inode::alloc(Inode::new(
        77,
        InodeMode::regular(0o640),
        1000,
        2000,
        0,
        Timespec::from_secs(10),
        None,
        &NULL_INODE_OPS,
    ))
    .unwrap();
    i.set_data(0xDEAD_BEEFu32).unwrap();

    let rcu = i.as_rcu();
    assert_eq!(rcu.mode().raw(), InodeMode::regular(0o640).raw());
    assert_eq!((rcu.uid(), rcu.gid()), (1000, 2000));
    assert_eq!(rcu.data::<u32>(), Some(&0xDEAD_BEEF));

    rcu.set_uid(1001);
    rcu.set_gid(2002);
    assert_eq!((i.uid(), i.gid()), (1001, 2002));

    let perm_ref = PermInode::Ref(&i);
    let perm_rcu = PermInode::Rcu(rcu);
    assert!(!perm_ref.is_rcu());
    assert!(perm_rcu.is_rcu());
    assert_eq!(perm_rcu.uid(), 1001);
    assert_eq!(perm_rcu.gid(), 2002);
    assert_eq!(perm_rcu.data::<u32>(), Some(&0xDEAD_BEEF));

    // Default `get_link_rcu` refuses with ECHILD.
    assert_eq!(
        rcu.i_op().get_link_rcu(rcu).err(),
        Some(KernelError::NoChild)
    );

    // `permission_rcu` delegates through `InodeOps::permission` with `PermInode::Rcu`.
    let owner = crate::task::Cred::new(crate::task::Uid::new(1001), crate::task::Gid::new(2002));
    assert!(crate::fs::dac::permission_rcu(&owner, rcu, crate::fs::dac::MAY_READ).is_ok());
    let other = crate::task::Cred::new(crate::task::Uid::new(9999), crate::task::Gid::new(9999));
    assert_eq!(
        crate::fs::dac::permission_rcu(&other, rcu, crate::fs::dac::MAY_READ),
        Err(KernelError::PermissionDenied)
    );
}

#[test]
fn rcu_inode_fields_and_freeing_igrab() {
    let i = Inode::alloc(InodeInit {
        rdev: DevId::new(8, 3),
        ..Inode::new(
            4242,
            InodeMode::symlink(),
            500,
            600,
            0,
            Timespec::from_secs(123),
            None,
            &NULL_INODE_OPS,
        )
    })
    .unwrap();
    i.set_link(alloc::boxed::Box::from(&b"/target/path"[..]));
    i.set_data(0xCAFE_BABEu64).unwrap();
    i.inc_iversion();
    i.inc_iversion();

    let rcu = i.as_rcu();
    assert_eq!(rcu.ino(), 4242);
    assert_eq!(rcu.iversion(), 2);
    assert_eq!(rcu.rdev(), DevId::new(8, 3));
    assert_eq!(rcu.i_link(), Some(&b"/target/path"[..]));
    assert_eq!(rcu.data::<u64>(), Some(&0xCAFE_BABE));
    assert!(rcu.ptr_eq(&i));

    // Live inode: `RcuInode::igrab` succeeds and increments i_count.
    let n = InodeRef::count(&i);
    let grabbed = rcu.igrab().expect("live inode igrab");
    assert!(InodeRef::ptr_eq(&grabbed, &i));
    assert_eq!(InodeRef::count(&i), n + 1);
    drop(grabbed);

    // Simulate eviction in progress (`I_FREEING` with zero refcount path):
    // `igrab` must fail while drop-glue-free fields and `i_callback` slots
    // remain safely readable through `RcuInode`.
    let old_count = i.i_count.swap(0, Ordering::AcqRel);
    {
        let l = i.i_lock.lock();
        i.set_state(&l, I_FREEING);
    }
    assert!(rcu.igrab().is_none());
    assert_eq!(rcu.ino(), 4242);
    assert_eq!(rcu.iversion(), 2);
    assert_eq!(rcu.i_link(), Some(&b"/target/path"[..]));
    assert_eq!(rcu.data::<u64>(), Some(&0xCAFE_BABE));
    {
        let l = i.i_lock.lock();
        i.clear_state(&l, I_FREEING);
    }
    i.i_count.store(old_count, Ordering::Release);
}
