//! tracefs (Linux fs/tracefs/inode.c)
//!
//! A simple filesystem whose dentries are its directories: the tracing
//! code makes each file and directory with [`create_file`] /
//! [`create_dir`], a dentry instantiated under the parent's i_rwsem and
//! kept until [`remove`] takes it and what is below it away
//! (simple_recursive_removal); a lookup of any other name finds nothing
//! (simple_lookup) and its negative dentry goes at its last put
//! (tracefs_d_delete), so no cached dentry is ever stale and there is
//! no d_revalidate (Linux's is eventfs's alone). One superblock, held by
//! a kernel mount from the first file on (simple_pin_fs) and shown by
//! every mount (get_tree_single), at /sys/kernel/tracing.
//!
//! ## Locking
//!
//! Entries are made and removed under their directory's i_rwsem
//! (`fs::libfs`); the kernel mount's hold count is `PIN`, a spin leaf.
//! A file's operations run with no tracefs lock held (a write under
//! the file's i_rwsem, as every regular file's).

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::fs::KernelError;
use crate::fs::dentry::{Dentry, DentryRef};
use crate::fs::filesystems::kernfs::sysfs;
use crate::fs::inode::{Inode, InodeAttr, InodeMode, InodeOps, InodeRef};
use crate::fs::libfs::{
    self, OptSpec, OptVal, PinnedFs, SimpleFileData, SimpleFs, UnknownOptPolicy,
};
use crate::fs::superblock::{FileSystemType, StatFs, SuperBlock, SuperOps, fs_flags};
use crate::sync::Spinlock;
use crate::task::Cred;
use crate::util::kalloc::try_arc;

/// A tracefs file's operations (Linux the file_operations and i_private
/// given to tracefs_create_file); backed by [`libfs::SimpleFileOps`].
pub use crate::fs::libfs::SimpleFileOps as TraceFops;

/// Linux TRACEFS_MAGIC
pub const TRACEFS_MAGIC: u64 = 0x7472_6163;

/// The root's mode without a mode= option (Linux TRACEFS_DEFAULT_MODE)
const TRACEFS_DEFAULT_MODE: u16 = 0o700;

/// chown set the inode's owner, which then no longer follows the
/// root's (Linux TRACEFS_UID_PERM_SET)
const UID_PERM_SET: u32 = 1 << 0;
/// The same for its group (Linux TRACEFS_GID_PERM_SET)
const GID_PERM_SET: u32 = 1 << 1;
/// Set on every non-root tracefs inode (Linux `ti->private` non-NULL),
/// marking inodes whose owner/group follow the root unless pinned by chown.
const IS_CHILD: u32 = 1 << 2;

/// The tracefs data of `inode` (stored in [`SimpleFileData`])
fn ti(inode: &Inode) -> Option<&SimpleFileData> {
    inode.data::<SimpleFileData>()
}

fn is_child(data: &SimpleFileData) -> bool {
    data.flags().load(Ordering::Relaxed) & IS_CHILD != 0
}

/// Linux set_tracefs_inode_owner: an inode whose owner or group chown
/// never set takes the root's (no instances here: the root is the
/// mount's, d_inode(sb->s_root)), read with no reference, under the
/// superblock's root lock and an RCU guard (Linux's plain pointer).
/// Linux always has the root here: every tracefs inode has a
/// superblock, whose s_root is cleared by the shutdown only once no
/// inode is in use (a busy one is poisoned: `Inode::superblock` panics).
/// An inode with neither (a unit test's, with no superblock) keeps its
/// owner.
fn set_owner(inode: &Inode) {
    let Some(t) = ti(inode).filter(|t| is_child(t)) else {
        return;
    };
    let Some(sb) = inode.superblock() else { return };
    let r = sb.root.read();
    let g = crate::sync::rcu::read_lock();
    let Some(root) = r.as_ref().and_then(|d| d.d_inode_rcu(&g)) else {
        return;
    };
    let flags = t.flags().load(Ordering::Acquire);
    if flags & UID_PERM_SET == 0 {
        inode.set_uid(root.uid());
    }
    if flags & GID_PERM_SET == 0 {
        inode.set_gid(root.gid());
    }
}

/// Linux tracefs_dir_inode_operations and tracefs_file_inode_operations
struct TracefsIops;

impl InodeOps for TracefsIops {
    /// Linux simple_lookup: every entry is in the dcache, so a name
    /// that is not is not there
    fn lookup(
        &self,
        _dir: &Inode,
        _name: &[u8],
        _flags: crate::fs::dentry::LookupBits,
    ) -> Result<crate::fs::inode::Found, KernelError> {
        Err(KernelError::NotFound)
    }

    /// Linux tracefs_permission: the owner brought up to date, then
    /// generic_permission. In RCU walk (`MAY_NOT_BLOCK`), refuse child
    /// inodes so the walk drops to ref-walk before touching `Inode.sb`.
    fn permission(&self, inode: &Inode, cred: &Cred, mask: u32) -> Result<(), KernelError> {
        if mask & crate::fs::dac::MAY_NOT_BLOCK != 0 {
            if ti(inode).is_some_and(is_child) {
                return Err(KernelError::NoChild);
            }
        } else {
            set_owner(inode);
        }
        crate::fs::dac::generic_permission(cred, inode, mask)
    }

    /// Linux tracefs_getattr
    fn getattr(&self, inode: &Inode) -> InodeAttr {
        set_owner(inode);
        crate::fs::inode::generic_fillattr(inode)
    }

    /// Linux tracefs_setattr: bring owner up to date, validate, pin
    /// ATTR_UID / ATTR_GID on the inode, then copy attributes.
    fn setattr(&self, inode: &InodeRef, attr: &crate::fs::inode::Iattr) -> Result<(), KernelError> {
        set_owner(inode);
        crate::fs::inode::setattr_prepare(inode, attr)?;
        if let Some(t) = ti(inode) {
            let f = if attr.uid.is_some() { UID_PERM_SET } else { 0 }
                | if attr.gid.is_some() { GID_PERM_SET } else { 0 };
            if f != 0 {
                t.flags().fetch_or(f, Ordering::AcqRel);
            }
        }
        if attr.size.is_some() {
            return Err(KernelError::OperationNotSupported);
        }
        crate::fs::inode::setattr_copy(inode, attr);
        Ok(())
    }
}

static TRACEFS_IOPS: TracefsIops = TracefsIops;

/// The kernel mount's holds (Linux tracefs_mount, tracefs_mount_count)
static PIN: PinnedFs = PinnedFs::new();

static TRACEFS: SimpleFs = SimpleFs {
    fs_type: &TRACEFS_TYPE,
    pin: &PIN,
    i_op: &TRACEFS_IOPS,
    inherit_owner: true,
    child_flags: IS_CHILD,
};

/// A file `name` with permissions `perm` and operations `f` in `parent`
/// (None: the root) (Linux tracefs_create_file); to go with [`remove`]
pub fn create_file(
    name: &[u8],
    perm: u16,
    parent: Option<&DentryRef>,
    f: Arc<dyn TraceFops>,
) -> Result<DentryRef, KernelError> {
    libfs::simple_create_file(&TRACEFS, name, perm, parent, f)
}

/// A directory `name` in `parent` (None: the root), mode 0750 (Linux
/// tracefs_create_dir: no bits for others); to go with [`remove`]
pub fn create_dir(name: &[u8], parent: Option<&DentryRef>) -> Result<DentryRef, KernelError> {
    libfs::simple_create_dir(&TRACEFS, name, 0o750, parent)
}

/// Remove `d` and what is below it (Linux tracefs_remove:
/// simple_recursive_removal, each entry giving back its hold on the
/// kernel mount, remove_one)
pub fn remove(d: &DentryRef) {
    if libfs::simple_pin_fs(&TRACEFS_TYPE, &PIN).is_err() {
        return;
    }
    libfs::simple_recursive_removal(d, Some(&|_| libfs::simple_release_fs(&PIN)));
    libfs::simple_release_fs(&PIN);
}

struct TracefsSops;

impl SuperOps for TracefsSops {
    /// Linux d_make_persistent of every entry made
    fn d_persistent(&self) -> bool {
        true
    }

    fn statfs(&self, _sb: &SuperBlock) -> Result<StatFs, KernelError> {
        Ok(StatFs {
            f_type: TRACEFS_MAGIC,
            f_bsize: 4096,
            f_namelen: 255,
            ..StatFs::default()
        })
    }

    /// Linux tracefs_parse_param + tracefs_apply_options(remount): uid=,
    /// gid=, mode= (octal) set the root's, only those given; any other
    /// option is EINVAL (vfs_parse_fs_param: "Unknown parameter")
    fn remount(&self, sb: &SuperBlock, _ro: bool, data: &[u8]) -> Result<(), KernelError> {
        let o = parse_opts(data)?;
        // tracefs_reconfigure: the superblock's options are the new ones,
        // all of them (structure copy), then those given applied
        let new = (
            o.uid.unwrap_or(0),
            o.gid.unwrap_or(0),
            o.mode.unwrap_or(TRACEFS_DEFAULT_MODE),
        );
        with_fsi(sb, |f| *f.0.lock() = new);
        apply_options(sb, &o)
    }

    /// Linux tracefs_show_options: uid, gid when not 0, mode when not
    /// the default
    fn show_options(&self, sb: &SuperBlock, out: &mut Vec<u8>) {
        let Some((uid, gid, mode)) = with_fsi(sb, |f| *f.0.lock()) else {
            return;
        };
        libfs::simple_show_uid_gid_mode(out, uid, gid, mode, TRACEFS_DEFAULT_MODE);
    }
}

/// The superblock's mount options (Linux tracefs_fs_info in s_fs_info:
/// uid, gid, mode), a spin leaf: replaced by each mount or remount,
/// read by show_options
struct FsInfo(Spinlock<(u32, u32, u16)>);

impl crate::fs::superblock::SuperBlockData for FsInfo {}

/// `f` on the superblock's options
fn with_fsi<R>(sb: &SuperBlock, f: impl FnOnce(&FsInfo) -> R) -> Option<R> {
    sb.fs_info::<FsInfo>().map(|o| f(&o))
}

/// Linux tracefs_apply_options(sb, true): the root's mode, owner and
/// group as given; a new owner or group goes to every inode, which
/// follows the root's again (its PERM_SET flag cleared)
fn apply_options(sb: &SuperBlock, o: &TraceOpts) -> Result<(), KernelError> {
    let root = sb
        .get_root()
        .and_then(|r| r.get_inode())
        .ok_or(KernelError::Io)?;
    if let Some(m) = o.mode {
        root.set_mode_perm(m);
    }
    if let Some(u) = o.uid {
        root.set_uid(u);
    }
    if let Some(g) = o.gid {
        root.set_gid(g);
    }
    if o.uid.is_none() && o.gid.is_none() {
        return Ok(());
    }
    crate::fs::inode::for_each_sb_inode(sb, &mut |i| {
        if let Some(t) = ti(i) {
            if let Some(u) = o.uid {
                t.flags().fetch_and(!UID_PERM_SET, Ordering::AcqRel);
                i.set_uid(u);
            }
            if let Some(g) = o.gid {
                t.flags().fetch_and(!GID_PERM_SET, Ordering::AcqRel);
                i.set_gid(g);
            }
        }
        true
    });
    Ok(())
}

/// tracefs's mount options (Linux tracefs_fs_info: each set if given)
#[derive(Default)]
struct TraceOpts {
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<u16>,
}

const OPT_SPECS: &[OptSpec] = &[
    OptSpec::u32("uid"),
    OptSpec::u32("gid"),
    OptSpec::octal_mode("mode"),
];

/// Linux tracefs_param_specs (fsparam_uid, fsparam_gid, fsparam_u32oct)
fn parse_opts(data: &[u8]) -> Result<TraceOpts, KernelError> {
    let mut o = TraceOpts::default();
    libfs::fs_parse_bytes(data, OPT_SPECS, UnknownOptPolicy::Reject, |k, v| {
        match (k, v) {
            ("uid", OptVal::U32(u)) => o.uid = Some(u),
            ("gid", OptVal::U32(g)) => o.gid = Some(g),
            ("mode", OptVal::OctalMode(m)) => o.mode = Some(m),
            _ => return Err(KernelError::InvalidArgument),
        }
        Ok(())
    })?;
    Ok(o)
}

static TRACEFS_SOPS: TracefsSops = TracefsSops;

/// Linux tracefs_fill_super: simple_fill_super's root directory (inode
/// 1), then tracefs_apply_options(sb, false): the default mode
fn fill_super(sb: &Arc<SuperBlock>) -> Result<(), KernelError> {
    sb.set_d_op(&libfs::SIMPLE_DOPS);
    let fsi = FsInfo(Spinlock::new((0, 0, TRACEFS_DEFAULT_MODE)));
    sb.set_fs_info(crate::fs::superblock::FsInfo::new(try_arc(fsi)?)?);
    let mode = InodeMode::directory(TRACEFS_DEFAULT_MODE);
    let ri = libfs::simple_new_inode(
        Some(sb),
        1,
        mode,
        (0, 0),
        &TRACEFS_IOPS,
        SimpleFileData::new(None),
    )?;
    sb.set_root(DentryRef::new(Dentry::new_root(ri, Arc::downgrade(sb)))?);
    Ok(())
}

/// One superblock for every mount (Linux tracefs_get_tree:
/// get_tree_single, then the options applied, tracefs_reconfigure)
fn mount(
    fc: &crate::fs::superblock::FsContext<'_>,
) -> Result<crate::fs::superblock::SbLocked, KernelError> {
    let sb = crate::fs::superblock::get_tree_single(fc, &TRACEFS_SOPS, fill_super)?;
    sb.s_op.remount(&sb, sb.rdonly(), fc.data)?;
    Ok(sb)
}

/// tracefs's kill_sb: kill_anon_super, then its options freed (Linux
/// kill_anon_super alone, leaking the tracefs_fs_info its fill took
/// from the fs_context)
fn kill_sb(sb: &SuperBlock, g: crate::fs::superblock::SbUmount<'_>) {
    crate::fs::superblock::kill_anon_super(sb, g);
    sb.kill_fs_info();
}

pub static TRACEFS_TYPE: FileSystemType = FileSystemType {
    name: "tracefs",
    fs_flags: fs_flags::FS_PSEUDO,
    mount,
    kill_sb,
    owner: None,
    next: crate::fs::superblock::FsNext::new(None),
    fs_supers: crate::fs::superblock::FsSupers::new(crate::util::list::WeakList::new()),
};

/// Linux tracefs_init: /sys/kernel/tracing to mount it on, the type
pub fn init() {
    sysfs::mount_point(&sysfs::top_dir(b"kernel"), b"tracing");
    crate::fs::superblock::register_filesystem(&TRACEFS_TYPE).expect("tracefs type");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::iov_iter::{IovDest, IovSource};

    struct Nop;

    impl TraceFops for Nop {
        fn read(&self, _: &mut IovDest<'_>, _: &mut u64) -> Result<usize, KernelError> {
            Ok(0)
        }

        fn write(&self, from: &mut IovSource<'_>, _: &mut u64) -> Result<usize, KernelError> {
            Ok(from.len())
        }
    }

    /// The positive children's names, in readdir order
    fn names(d: &DentryRef) -> Vec<Vec<u8>> {
        let c = Dentry::alloc_cursor(d).unwrap();
        (1..)
            .map_while(|n| d.scan_positives(&c, true, n))
            .map(|c| c.name().to_vec())
            .collect()
    }

    fn create(
        parent: &DentryRef,
        name: &[u8],
        mode: InodeMode,
        f: Option<Arc<dyn TraceFops>>,
    ) -> Result<DentryRef, KernelError> {
        libfs::simple_create_in(&TRACEFS, parent, name, mode, f)
    }

    /// Entries are the dcache's: made under the directory (EEXIST for a
    /// taken name), and removed with what is below them
    /// (simple_recursive_removal): out of the tree, unlinked, the
    /// directories dead, the parent's link count back; a held dentry
    /// stays usable, unhashed
    #[test]
    // The i_rwsem reads the current task, an aarch64 per-CPU register a
    // host (EL0) test cannot read
    #[cfg_attr(target_arch = "aarch64", ignore)]
    fn create_and_remove() {
        let ri = libfs::simple_new_inode(
            None,
            1,
            InodeMode::directory(0o700),
            (0, 0),
            &TRACEFS_IOPS,
            SimpleFileData::new(None),
        )
        .unwrap();
        let root = DentryRef::new(Dentry::new_root(ri.clone(), alloc::sync::Weak::new())).unwrap();
        let nop: Arc<dyn TraceFops> = Arc::new(Nop);
        let reg = InodeMode::regular(0o640);
        let dir = InodeMode::directory(0o750);
        let _t = create(&root, b"trace", reg, Some(nop.clone())).unwrap();
        let ev = create(&root, b"events", dir, None).unwrap();
        let sys = create(&ev, b"sys", dir, None).unwrap();
        let en = create(&sys, b"enable", reg, Some(nop.clone())).unwrap();
        let dup = create(&root, b"events", dir, None);
        assert!(matches!(dup, Err(KernelError::AlreadyExists)));
        assert_eq!(names(&root), [b"trace".to_vec(), b"events".to_vec()]);
        assert_eq!(ri.get_nlink(), 3);
        let (evi, eni) = (ev.get_inode().unwrap(), en.get_inode().unwrap());
        libfs::simple_recursive_removal(&ev, None);
        assert!(root.lookup_child(b"events").is_none());
        assert_eq!(names(&root), [b"trace".to_vec()]);
        assert!(ev.d_unhashed() && sys.d_unhashed() && en.d_unhashed());
        assert!(evi.is_dead() && sys.get_inode().unwrap().is_dead());
        assert_eq!(
            (evi.get_nlink(), eni.get_nlink(), ri.get_nlink()),
            (0, 0, 2)
        );
        // A removed directory takes no new entries
        let late = create(&ev, b"x", reg, Some(nop));
        assert!(matches!(late, Err(KernelError::NotFound)));
        // The name may be made again
        assert!(create(&root, b"events", dir, None).is_ok());
        // With no superblock there is no root to follow: kept as made
        let t = root.lookup_child(b"trace").unwrap().get_inode().unwrap();
        ri.set_uid(7);
        set_owner(&t);
        assert_eq!(t.uid(), 0);
    }

    /// Linux set_tracefs_inode_owner: an entry follows the root's owner
    /// and group (d_inode(sb->s_root)) at each permission check and
    /// getattr, each unless chown set its own (PERM_SET); the root
    /// keeps its own
    #[test]
    // The i_rwsem reads the current task, an aarch64 per-CPU register a
    // host (EL0) test cannot read
    #[cfg_attr(target_arch = "aarch64", ignore)]
    fn owner_follows_root() {
        let fc = crate::fs::superblock::FsContext::new(&TRACEFS_TYPE, b"");
        let sb = crate::fs::superblock::vfs_get_tree(&fc).unwrap().unlock();
        let root = sb.get_root().unwrap();
        let ri = root.get_inode().unwrap();
        let nop: Arc<dyn TraceFops> = Arc::new(Nop);
        let d = create(&root, b"d", InodeMode::directory(0o755), None).unwrap();
        let f = create(&d, b"f", InodeMode::regular(0o644), Some(nop)).unwrap();
        let (di, fi) = (d.get_inode().unwrap(), f.get_inode().unwrap());
        ri.set_uid(1000);
        ri.set_gid(2000);
        let cred = Cred::root();
        assert!(TRACEFS_IOPS.permission(&fi, &cred, 0).is_ok());
        assert_eq!((fi.uid(), fi.gid()), (1000, 2000));
        let a = TRACEFS_IOPS.getattr(&di);
        assert_eq!((a.uid, a.gid), (1000, 2000));
        // chown of the owner alone pins it; the group still follows
        TRACEFS_IOPS
            .setattr(
                &fi,
                &crate::fs::inode::Iattr {
                    uid: Some(5),
                    force: true,
                    ..Default::default()
                },
            )
            .unwrap();
        ri.set_uid(3000);
        ri.set_gid(4000);
        set_owner(&fi);
        assert_eq!((fi.uid(), fi.gid()), (5, 4000));
        set_owner(&ri);
        assert_eq!((ri.uid(), ri.gid()), (3000, 4000));
        drop((di, fi, ri, f, d, root));
        drop(sb);
    }
}
