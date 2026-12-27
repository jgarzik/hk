use super::*;
use crate::fs::dentry::Dentry;
use crate::fs::inode::{InodeMode, InodeOps, InodeRef};
use core::sync::atomic::AtomicUsize;

/// Evictions of `T1`'s inodes
static EVICTS: AtomicUsize = AtomicUsize::new(0);

/// Checks the context its inodes are evicted in: the shutdown of a
/// last active reference, s_umount held for writing, with its
/// superblock's memory intact (a reference to it can be taken, and
/// dropped, harmlessly)
struct EvictOps;

impl InodeOps for EvictOps {
    fn evict_inode(&self, inode: &Inode) {
        let sb = inode
            .superblock()
            .expect("evicted after its superblock's memory");
        assert!(
            sb.s_umount.try_read().is_none(),
            "evicted outside the shutdown"
        );
        assert_eq!(sb.s_active.load(Ordering::Relaxed), 0);
        EVICTS.fetch_add(1, Ordering::Relaxed);
    }
}

static EVICT_OPS: EvictOps = EvictOps;

/// A buffer write error reaches s_wb_err through a `Weak`
/// with no reference taken (syncfs reports it), and harmlessly once
/// the superblock's last reference went
#[test]
fn wb_err_through_weak() {
    let sb = alloc_super(FsType::Static(&T1), &NULL_SUPER_OPS, 0).unwrap();
    let since = sb.s_wb_err.sample();
    let w = Arc::downgrade(&sb);
    sb_wb_err_set(&w, KernelError::Io);
    assert_eq!(sb.s_wb_err.check(since), Some(KernelError::Io));
    assert_eq!(Arc::strong_count(&sb), 1);
    destroy_unused_super(sb);
    sb_wb_err_set(&w, KernelError::Io);
    sb_wb_err_set(&Weak::new(), KernelError::Io);
}

/// A root directory whose eviction `EvictOps` checks
fn t_fill(sb: &Arc<SuperBlock>, ops: &'static dyn InodeOps) -> Result<(), KernelError> {
    let root = Inode::alloc(Inode::new(
        1,
        InodeMode::directory(0o755),
        0,
        0,
        0,
        crate::fs::inode::current_time(),
        Some(sb),
        ops,
    ))?;
    sb.set_root(DentryRef::new(Dentry::new_root(root, Arc::downgrade(sb)))?);
    Ok(())
}

fn t1_mount(fc: &FsContext<'_>) -> Result<SbLocked, KernelError> {
    get_tree_nodev(fc, &NULL_SUPER_OPS, |sb| t_fill(sb, &EVICT_OPS))
}

static T1: FileSystemType = FileSystemType::new_static("sbtest1", 0, t1_mount, kill_anon_super);

/// One superblock shared by every mount (Linux get_tree_single); its
/// fill checks it runs as Linux fill_super: listed, s_umount held
/// for writing, not yet born; it fails while `T2_FAIL` is set
fn t2_mount(fc: &FsContext<'_>) -> Result<SbLocked, KernelError> {
    get_tree_single(fc, &NULL_SUPER_OPS, |sb| {
        assert!(sb.s_umount.try_read().is_none());
        assert!(!sb.super_flags(SB_BORN));
        assert!(sb.s_list.is_linked() && sb.s_instances.is_linked());
        if T2_FAIL.load(Ordering::Relaxed) {
            return Err(KernelError::Io);
        }
        T2_FILLS.fetch_add(1, Ordering::Relaxed);
        t_fill(sb, &crate::fs::inode::NULL_INODE_OPS)
    })
}

static T2_FAIL: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static T2_FILLS: AtomicUsize = AtomicUsize::new(0);

static T2: FileSystemType = FileSystemType::new_static("sbtest2", 0, t2_mount, kill_anon_super);

/// An inode a failing fill made and kept (`T3`)
static T3_KEPT: std::sync::Mutex<Option<InodeRef>> = std::sync::Mutex::new(None);

/// A fill that makes an inode, keeps it past the shutdown (a bug
/// Linux's busy check reports), and fails before setting a root
fn t3_mount(fc: &FsContext<'_>) -> Result<SbLocked, KernelError> {
    get_tree_nodev(fc, &NULL_SUPER_OPS, |sb| {
        let inode = Inode::alloc(Inode::new(
            2,
            InodeMode::regular(0o644),
            0,
            0,
            0,
            crate::fs::inode::current_time(),
            Some(sb),
            &crate::fs::inode::NULL_INODE_OPS,
        ))?;
        *T3_KEPT.lock().unwrap() = Some(inode);
        Err(KernelError::Io)
    })
}

static T3: FileSystemType = FileSystemType::new_static("sbtest3", 0, t3_mount, kill_anon_super);

/// Drops of `T4Data`
static T4_DROPS: AtomicUsize = AtomicUsize::new(0);

/// A filesystem's data that counts its drop
struct T4Data;

impl SuperBlockData for T4Data {}

impl Drop for T4Data {
    fn drop(&mut self) {
        T4_DROPS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Another type's data
struct NullData;

impl SuperBlockData for NullData {}

fn t4_mount(fc: &FsContext<'_>) -> Result<SbLocked, KernelError> {
    let info = FsInfo::new(try_arc(T4Data)?)?;
    get_tree_nodev(fc, &NULL_SUPER_OPS, |sb| {
        sb.set_fs_info(info);
        t_fill(sb, &crate::fs::inode::NULL_INODE_OPS)
    })
}

/// Linux kernfs_kill_sb's shape: kill_anon_super, then the data
fn t4_kill_sb(sb: &SuperBlock, g: SbUmount<'_>) {
    kill_anon_super(sb, g);
    sb.kill_fs_info();
}

static T4: FileSystemType = FileSystemType::new_static("sbtest4", 0, t4_mount, t4_kill_sb);

/// Drops of `T5Data`
static T5_DROPS: AtomicUsize = AtomicUsize::new(0);
/// An inode `T5`'s fill made and a test keeps
static T5_KEPT: std::sync::Mutex<Option<InodeRef>> = std::sync::Mutex::new(None);

/// Data its inodes borrow (vfat's shape), counting its drop
struct T5Data;

impl SuperBlockData for T5Data {}

impl Drop for T5Data {
    fn drop(&mut self) {
        T5_DROPS.fetch_add(1, Ordering::Relaxed);
    }
}

/// vfat's put_super shape: the data released unless an inode is
/// busy (`kill_fs_info_rcu`)
struct T5Ops;

impl SuperOps for T5Ops {
    fn put_super(&self, sb: &SuperBlock) {
        sb.kill_fs_info_rcu();
    }
}

static T5_OPS: T5Ops = T5Ops;

/// A fill that sets the data, a root, and an inode kept in `T5_KEPT`
/// if `T5_KEEP`
fn t5_mount(fc: &FsContext<'_>) -> Result<SbLocked, KernelError> {
    let info = FsInfo::new(try_arc(T5Data)?)?;
    get_tree_nodev(fc, &T5_OPS, |sb| {
        sb.set_fs_info(info);
        t_fill(sb, &crate::fs::inode::NULL_INODE_OPS)?;
        if T5_KEEP.load(Ordering::Relaxed) {
            let inode = Inode::alloc(Inode::new(
                2,
                InodeMode::regular(0o644),
                0,
                0,
                0,
                crate::fs::inode::current_time(),
                Some(sb),
                &crate::fs::inode::NULL_INODE_OPS,
            ))?;
            *T5_KEPT.lock().unwrap() = Some(inode);
        }
        Ok(())
    })
}

static T5_KEEP: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

static T5: FileSystemType = FileSystemType::new_static("sbtest5", 0, t5_mount, kill_anon_super);

/// The active reference `T6Ops` drops from an eviction, and the
/// inode `T6`'s fill made
static T6_ACTIVE: std::sync::Mutex<Option<SbActive>> = std::sync::Mutex::new(None);
static T6_KEPT: std::sync::Mutex<Option<InodeRef>> = std::sync::Mutex::new(None);

/// An inode whose ->evict_inode runs its superblock's whole
/// shutdown: a put overlapping the shutdown (`inode::evict`)
struct T6Ops;

impl InodeOps for T6Ops {
    fn evict_inode(&self, _inode: &Inode) {
        let a = T6_ACTIVE.lock().unwrap().take();
        drop(a);
    }
}

static T6_IOPS: T6Ops = T6Ops;

fn t6_mount(fc: &FsContext<'_>) -> Result<SbLocked, KernelError> {
    get_tree_nodev(fc, &NULL_SUPER_OPS, |sb| {
        t_fill(sb, &crate::fs::inode::NULL_INODE_OPS)?;
        let inode = Inode::alloc(Inode::new(
            2,
            InodeMode::regular(0o644),
            0,
            0,
            0,
            crate::fs::inode::current_time(),
            Some(sb),
            &T6_IOPS,
        ))?;
        *T6_KEPT.lock().unwrap() = Some(inode);
        Ok(())
    })
}

static T6: FileSystemType = FileSystemType::new_static("sbtest6", 0, t6_mount, kill_anon_super);

fn get(t: &'static FileSystemType) -> Result<SbActive, KernelError> {
    vfs_get_tree(&FsContext::new(t, b"")).map(SbLocked::unlock)
}

/// A reference to its memory that outlives the last active one (the
/// umount): the shutdown runs in the active put, under s_umount, and
/// the drop afterwards only frees the memory
#[test]
fn memory_ref_outliving_umount_runs_no_shutdown() {
    let active = get(&T1).unwrap();
    let mem = Arc::clone(&active);
    let other = active.clone();
    drop(active);
    assert!(
        other.get_root().is_some(),
        "shut down with an active reference left"
    );
    assert_eq!(EVICTS.load(Ordering::Relaxed), 0);
    drop(other);
    // The last active put shut it down, though `mem` lives on
    assert!(mem.get_root().is_none());
    assert!(mem.super_flags(SB_DYING) && mem.super_flags(SB_DEAD));
    assert_eq!(EVICTS.load(Ordering::Relaxed), 1);
    // Walkers no longer reach it
    let mut seen = false;
    walk(
        |sb| seen |= Arc::ptr_eq(sb, &mem),
        |l| T1.fs_supers.access(l),
        super_lock_shared,
    );
    assert!(!seen);
    let gone = Arc::downgrade(&mem);
    drop(mem);
    assert!(gone.upgrade().is_none());
    assert_eq!(EVICTS.load(Ordering::Relaxed), 1);
}

/// An inode keeps its superblock's memory: one held
/// past the shutdown (a bug) still finds it, with its list, and its
/// eviction unlinks it there before the memory goes
#[test]
fn inode_keeps_its_superblock() {
    assert!(matches!(get(&T3), Err(KernelError::Io)));
    let inode = T3_KEPT.lock().unwrap().take().unwrap();
    let sb = Arc::downgrade(inode.superblock().unwrap());
    assert!(sb.upgrade().unwrap().super_flags(SB_DEAD));
    assert!(inode.i_sb_list.is_linked());
    drop(inode);
    assert!(sb.upgrade().is_none());
}

/// Data its inodes borrow goes after put_super once no inode is
/// left; an inode held past the shutdown (a bug, reported as "Busy
/// inodes after unmount") is poisoned, any later use of it panics,
/// and the data stays for a borrow taken before (`kill_fs_info_rcu`).
/// One test: `T5_KEEP` is shared. The inode is taken out of
/// `T5_KEPT` and leaked, never put: its eviction would panic too
#[test]
fn busy_inode_poisoned() {
    let sb = get(&T5).unwrap();
    let mem = Arc::clone(&sb);
    drop(sb);
    assert!(mem.s_fs_info.is_none());
    assert_eq!(T5_DROPS.load(Ordering::Relaxed), 1);
    drop(mem);
    T5_KEEP.store(true, Ordering::Relaxed);
    let sb = get(&T5).unwrap();
    T5_KEEP.store(false, Ordering::Relaxed);
    let w = Arc::downgrade(&sb);
    drop(sb);
    let s = w.upgrade().unwrap();
    assert!(s.super_flags(SB_DEAD));
    // SAFETY: the superblock is held, and the busy inode keeps
    // the data T5's put_super left (`kill_fs_info_rcu`)
    assert!(unsafe { s.fs_info_ref::<T5Data>() }.is_some());
    drop(s);
    assert_eq!(T5_DROPS.load(Ordering::Relaxed), 1);
    let inode = T5_KEPT.lock().unwrap().take().unwrap();
    assert_ne!(inode.state() & crate::fs::inode::istate::I_POISON, 0);
    let poisoned = |f: &dyn Fn(&Inode)| {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&inode)));
        r.unwrap_err().downcast_ref::<&str>() == Some(&"VFS: poisoned inode")
    };
    assert!(poisoned(&|i| {
        let _ = i.i_op();
    }));
    assert!(poisoned(&|i| {
        let _ = i.i_mapping();
    }));
    assert!(poisoned(&|i| {
        let _ = i.superblock();
    }));
    core::mem::forget(inode);
}

/// An inode put during its superblock's shutdown (a bug: nothing
/// may, LOCKING.md Inode cache) is off `s_inodes` in ->evict_inode,
/// so the shutdown finds no busy inode and releases what that
/// eviction may use; its eviction panics once it sees the shutdown
/// done (`inode::evict`). The inode is leaked by the panic
#[test]
fn evict_overlapping_shutdown_panics() {
    let sb = get(&T6).unwrap();
    let inode = T6_KEPT.lock().unwrap().take().unwrap();
    let w = Arc::downgrade(&sb);
    *T6_ACTIVE.lock().unwrap() = Some(sb);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(inode)));
    let msg = r.unwrap_err();
    assert_eq!(
        msg.downcast_ref::<&str>(),
        Some(&"VFS: inode evicted across its superblock's shutdown")
    );
    assert!(w.upgrade().unwrap().super_flags(SB_DEAD));
}

/// `sget` shares a live superblock (Linux grab_super: one more
/// active reference) and never a dead one, even while a walker's
/// passive reference keeps it listed (the walk goes on from it, and
/// its put unlists it); a new one is filled once, listed and locked,
/// born only after; a failed fill shuts the new one down
/// (deactivate_locked_super)
#[test]
fn sget_shares_live_not_dead() {
    T2_FAIL.store(true, Ordering::Relaxed);
    assert!(matches!(get(&T2), Err(KernelError::Io)));
    T2_FAIL.store(false, Ordering::Relaxed);
    let a = get(&T2).unwrap();
    assert!(a.super_flags(SB_BORN) && a.super_flags(SB_ACTIVE));
    let b = get(&T2).unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    assert_eq!(T2_FILLS.load(Ordering::Relaxed), 1);
    assert_eq!(a.s_active.load(Ordering::Relaxed), 2);
    let hold = next_live(None, |l| T2.fs_supers.access(l)).unwrap();
    assert!(Arc::ptr_eq(&hold, &a));
    let mem = Arc::clone(&a);
    drop((a, b));
    assert!(mem.super_flags(SB_DEAD));
    assert!(mem.s_list.is_linked() && mem.s_instances.is_linked());
    let c = get(&T2).unwrap();
    assert!(!Arc::ptr_eq(&c, &mem));
    assert_eq!(c.s_active.load(Ordering::Relaxed), 1);
    assert_eq!(T2_FILLS.load(Ordering::Relaxed), 2);
    // The walk goes on from the dead one it holds to the one listed
    // after it
    let mut cur = hold;
    let mut seen = false;
    while let Some(next) = next_live(Some(&cur), |l| &l.supers) {
        seen |= Arc::ptr_eq(&next, &c);
        cur = next;
    }
    assert!(seen);
    drop(cur);
    assert!(!mem.s_list.is_linked() && !mem.s_instances.is_linked());
}

/// s_fs_info goes at the filesystem's kill_sb (Linux: in thread
/// context, the shutdown's), not with the superblock's memory: a
/// reference to the superblock outliving the umount finds none; a
/// reference to the data taken before keeps it until it drops
#[test]
fn fs_info_goes_at_kill_sb() {
    let active = get(&T4).unwrap();
    let mem = Arc::clone(&active);
    let held = active.fs_info::<T4Data>().unwrap();
    assert!(active.fs_info::<NullData>().is_none());
    drop(active);
    assert!(mem.fs_info::<T4Data>().is_none());
    assert!(mem.s_fs_info.is_none());
    assert_eq!(T4_DROPS.load(Ordering::Relaxed), 0);
    drop(held);
    assert_eq!(T4_DROPS.load(Ordering::Relaxed), 1);
    drop(mem);
    assert_eq!(T4_DROPS.load(Ordering::Relaxed), 1);
}

fn t7_mount(fc: &FsContext<'_>) -> Result<SbLocked, KernelError> {
    get_tree_nodev(fc, &NULL_SUPER_OPS, |sb| {
        t_fill(sb, &crate::fs::inode::NULL_INODE_OPS)
    })
}

static T7: FileSystemType = FileSystemType::new_static("sbtest7", 0, t7_mount, kill_anon_super);

/// The shutdown takes a superblock off both lists (Linux put_super: the
/// last passive reference), whatever still holds its memory: a list
/// never reaches one whose memory is being released
#[test]
fn shutdown_unlists_with_memory_held() {
    let active = get(&T7).unwrap();
    let mem = Arc::clone(&active);
    assert!(mem.s_list.is_linked() && mem.s_instances.is_linked());
    drop(active);
    assert!(mem.super_flags(SB_DEAD));
    assert!(!mem.s_list.is_linked() && !mem.s_instances.is_linked());
}

#[test]
fn dyn_fs_type_registers_looks_up_and_unregisters() {
    let ft = Arc::new(FileSystemType {
        name: Cow::Borrowed("sbtest_dyn_mod"),
        fs_flags: 0,
        mount: t7_mount,
        kill_sb: kill_anon_super,
        owner: None,
        mod_fs: None,
        fs_supers: FsSupers::new(ArcList::new()),
    });
    let handle = FsType::Dyn(ft);
    assert!(find_filesystem("sbtest_dyn_mod").is_none());
    register_fs(handle.clone()).expect("register dyn fs");
    assert_eq!(register_fs(handle.clone()).err(), Some(KernelError::Busy));
    let found = find_filesystem("sbtest_dyn_mod").expect("find dyn fs");
    assert!(found.as_type().ptr_eq(&handle));
    drop(found);
    unregister_fs(&handle).expect("unregister dyn fs");
    assert!(find_filesystem("sbtest_dyn_mod").is_none());
    assert_eq!(
        unregister_fs(&handle).err(),
        Some(KernelError::InvalidArgument)
    );
}
