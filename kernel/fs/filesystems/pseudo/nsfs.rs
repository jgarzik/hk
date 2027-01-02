//! nsfs, the namespace files (Linux fs/nsfs.c)
//!
//! A namespace's file is an inode on the nsfs mount numbered as the
//! namespace (its `NsCommon.inum`), holding a reference to it (Linux
//! i_private, put at evict), under a dentry outside any tree named
//! "<type>:[<inum>]". While that dentry lives it is stashed in the
//! namespace (`NsCommon.stashed`), so every open of a
//! /proc/<pid>/ns/<type> link gets the same dentry and inode (Linux
//! ns_get_path / path_from_stashed); its kill clears the stash
//! (`ns_prune_dentry`, Linux ns_prune_dentry / stashed_dentry_prune).
//! An open namespace file, or a bind mount of one, keeps the namespace
//! alive; setns(2) joins the namespace the file holds.
//!
//! Locking: the stash is a compare-exchange on an atomic pointer; a
//! reader takes its reference under an RCU read guard (Linux
//! lockref_get_not_dead), and the dentry's memory outlives its kill by
//! a grace period. The last reference to a namespace may go with the
//! inode, so a namespace file's dentry is put only where sleeping is
//! allowed (a file's release, a mount's teardown, a path put in a
//! syscall), as Linux dput.

use alloc::sync::Arc;
use core::ptr::null_mut;
use core::sync::atomic::Ordering;

use super::NSFS;
use crate::fs::dentry::{Dentry, DentryOps, DentryRef};
use crate::fs::file::{File, FileOps};
use crate::fs::inode::{Inode, InodeMode, InodeOps};
use crate::fs::mount::ns::{MntNamespace, mnt_ns_adjoined};
use crate::fs::path_ref::Path;
use crate::ns::{ActiveNsRef, NsRef};
use crate::util::error::KernelError;

use crate::fs::ioctl::{IocDir, IoctlCmd};

/// The nsfs ioctls (Linux uapi nsfs.h: _IO(NSIO, n), _IOR(NSIO, n,
/// type))
const NS_GET_USERNS: u32 = 0xb701;
const NS_GET_PARENT: u32 = 0xb702;
const NS_GET_NSTYPE: u32 = 0xb703;
const NS_GET_OWNER_UID: u32 = 0xb704;
const NS_GET_MNTNS_ID: u32 = 0x8008_b705;
const NS_GET_PID_FROM_PIDNS: u32 = 0x8004_b706;
const NS_GET_TGID_FROM_PIDNS: u32 = 0x8004_b707;
const NS_GET_PID_IN_PIDNS: u32 = 0x8004_b708;
const NS_GET_TGID_IN_PIDNS: u32 = 0x8004_b709;
const NS_GET_ID: u32 = 0x8008_b70d;
/// The extensible ones, by number: _IOR with any size from
/// MNT_NS_INFO_SIZE_VER0 up (Linux extensible_ioctl_valid)
const NS_MNT_GET_INFO_NR: u8 = 10;
const NS_MNT_GET_NEXT_NR: u8 = 11;
const NS_MNT_GET_PREV_NR: u8 = 12;
/// struct mnt_ns_info's first published size
const MNT_NS_INFO_SIZE_VER0: usize = 16;

/// An extensible NSIO read ioctl numbered `nr` of at least
/// MNT_NS_INFO_SIZE_VER0 bytes: its size, None for another command
fn extensible(cmd: IoctlCmd, nr: u8) -> Option<usize> {
    let ok = cmd.dir() == IocDir::Read && cmd.ty() == 0xb7 && cmd.nr() == nr;
    let size = cmd.size();
    (ok && size >= MNT_NS_INFO_SIZE_VER0).then_some(size)
}

/// Linux `struct mnt_ns_info` (first published version, 16 bytes)
#[repr(C)]
#[derive(Clone, Copy)]
struct MntNsInfo {
    size: u32,
    nr_mounts: u32,
    mnt_ns_id: u64,
}
crate::pod!(MntNsInfo {
    size,
    nr_mounts,
    mnt_ns_id
});
const _: () = assert!(core::mem::size_of::<MntNsInfo>() == MNT_NS_INFO_SIZE_VER0);

/// Copy struct mnt_ns_info for `m` to `to`, the first `usize` bytes the
/// caller knows of (Linux copy_ns_info_to_user): size, mounts but the
/// root, id
fn copy_ns_info(m: &MntNamespace, to: u64, usize: usize) -> Result<(), KernelError> {
    use crate::util::pod::IntoBytes;
    let size = usize.min(MNT_NS_INFO_SIZE_VER0);
    let info = MntNsInfo {
        size: size as u32,
        nr_mounts: u32::try_from(m.nr_mounts().saturating_sub(1)).unwrap_or(u32::MAX),
        mnt_ns_id: m.id(),
    };
    crate::uaccess::copy_to_user(to, &info.as_bytes()[..size])
        .map_err(|_| KernelError::BadAddress)?;
    Ok(())
}

/// A pid namespace ioctl (Linux ns_ioctl's NS_GET_{PID,TGID}_{FROM,IN}_
/// PIDNS): the task `arg` names in `ns` (FROM) or in the caller's pid
/// namespace (IN), and its thread or thread-group id in the caller's
/// namespace (FROM) or in `ns` (IN); ESRCH if there is none or it has
/// no number there
fn pidns_ioctl(ns: &NsRef, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    use crate::task::pid::{nr_ns, vnr};
    use crate::task::tasklist::{find_task_by_pid_ns, find_task_by_vpid};
    let NsRef::Pid(p) = ns else {
        return Err(KernelError::InvalidArgument);
    };
    // A pid_t argument
    let nr = u64::from(arg as u32);
    let from = matches!(cmd, NS_GET_PID_FROM_PIDNS | NS_GET_TGID_FROM_PIDNS);
    let t = if from {
        find_task_by_pid_ns(nr, p)
    } else {
        find_task_by_vpid(nr)
    }
    .ok_or(KernelError::NoProcess)?;
    let n = match cmd {
        NS_GET_PID_FROM_PIDNS => vnr(t.tid()),
        NS_GET_TGID_FROM_PIDNS => vnr(t.pid),
        NS_GET_PID_IN_PIDNS => nr_ns(t.tid(), p),
        _ => nr_ns(t.pid, p),
    };
    match n {
        0 => Err(KernelError::NoProcess),
        n => Ok(i64::from(n)),
    }
}

/// NS_MNT_GET_NEXT / NS_MNT_GET_PREV (Linux ns_ioctl): the mount
/// namespace after or before `m` in id order the caller may see, as a
/// new O_CLOEXEC descriptor, with its struct mnt_ns_info copied to
/// `to` first when `to != 0` (EFAULT leaves no descriptor; `to == 0`
/// skips copying info and returns the fd).
fn mnt_ns_adjoined_fd(
    m: &MntNamespace,
    previous: bool,
    to: u64,
    usize: usize,
) -> Result<i64, KernelError> {
    let next = mnt_ns_adjoined(m.id(), previous)?;
    let fd = crate::task::fdtable::get_unused_fd_flags(crate::task::FD_CLOEXEC)?;
    let file = ns_file(NsRef::Mnt(next.clone()))?;
    if to != 0 {
        copy_ns_info(&next, to, usize)?;
    }
    Ok(i64::from(fd.install(file)))
}

/// A namespace file's operations (Linux ns_file_operations): it opens,
/// has no read or write (EINVAL), and answers the NS_GET_* ioctls
struct NsFileOps;

impl FileOps for NsFileOps {
    fn seekable(&self, _file: &File) -> bool {
        false
    }

    fn positional(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_read(&self, _file: &File) -> bool {
        false
    }

    fn can_splice_write(&self, _file: &File) -> bool {
        false
    }

    /// Linux ns_ioctl: NS_GET_USERNS and NS_GET_PARENT give a new
    /// O_CLOEXEC descriptor of the owning user namespace or the parent
    /// (pid and user namespaces only, else EINVAL); NS_GET_NSTYPE its
    /// CLONE_NEW* type; NS_GET_OWNER_UID a user namespace's creator's
    /// uid as the caller's user namespace sees it; NS_GET_ID its id
    /// (NS_GET_MNTNS_ID: a mount namespace's only); the pid namespace
    /// translations; NS_MNT_GET_INFO a mount namespace's struct
    /// mnt_ns_info, NS_MNT_GET_NEXT/PREV the next or previous one
    /// (EPERM unless the caller may see all namespaces). ENOTTY
    /// otherwise.
    fn ioctl(&self, file: &File, cmd: IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let ns = file
            .get_inode()
            .and_then(|i| get_proc_ns(&i))
            .ok_or(KernelError::NotTty)?;
        let next = extensible(cmd, NS_MNT_GET_NEXT_NR);
        let prev = extensible(cmd, NS_MNT_GET_PREV_NR);
        if (next.is_some() || prev.is_some()) && !crate::ns::may_see_all_namespaces() {
            return Err(KernelError::NotPermitted);
        }
        if let Some(usize) = extensible(cmd, NS_MNT_GET_INFO_NR) {
            let NsRef::Mnt(m) = &ns else {
                return Err(KernelError::InvalidArgument);
            };
            if arg == 0 {
                return Err(KernelError::InvalidArgument);
            }
            copy_ns_info(m, arg, usize)?;
            return Ok(0);
        }
        if let Some(usize) = next.or(prev) {
            let NsRef::Mnt(m) = &ns else {
                return Err(KernelError::InvalidArgument);
            };
            return mnt_ns_adjoined_fd(m, prev.is_some(), arg, usize);
        }
        let raw = cmd.raw();
        match raw {
            NS_GET_USERNS => open_related_ns(ns_get_owner(&ns)?),
            NS_GET_PARENT => open_related_ns(match &ns {
                NsRef::User(_) => ns_get_owner(&ns)?,
                NsRef::Pid(p) => pidns_get_parent(p)?,
                _ => return Err(KernelError::InvalidArgument),
            }),
            NS_GET_NSTYPE => Ok(ns.ns_type() as i64),
            NS_GET_OWNER_UID => {
                let NsRef::User(u) = &ns else {
                    return Err(KernelError::InvalidArgument);
                };
                crate::uaccess::ioctl_read(arg, || {
                    Ok(crate::ns::current_user_ns().from_kuid_munged(u.owner))
                })
            }
            NS_GET_PID_FROM_PIDNS
            | NS_GET_TGID_FROM_PIDNS
            | NS_GET_PID_IN_PIDNS
            | NS_GET_TGID_IN_PIDNS => pidns_ioctl(&ns, raw, arg),
            NS_GET_MNTNS_ID | NS_GET_ID => {
                if raw == NS_GET_MNTNS_ID && !matches!(ns, NsRef::Mnt(_)) {
                    return Err(KernelError::InvalidArgument);
                }
                crate::uaccess::ioctl_read(arg, || Ok(ns.common().ns_id))
            }
            _ => Err(KernelError::NotTty),
        }
    }
}

/// `ns`'s owning user namespace, if the caller's user namespace is it
/// or one of its ancestors (Linux ns_get_owner): EPERM if not, and for
/// the initial user namespace, which has none
fn ns_get_owner(ns: &NsRef) -> Result<NsRef, KernelError> {
    let mine = crate::ns::current_user_ns();
    let owner = ns.owner().ok_or(KernelError::NotPermitted)?;
    let mut p = Some(&owner);
    while let Some(u) = p {
        if Arc::ptr_eq(u, &mine) {
            return Ok(NsRef::User(owner.clone()));
        }
        p = u.parent.as_ref();
    }
    Err(KernelError::NotPermitted)
}

/// `ns`'s parent pid namespace, if the caller's pid namespace is it or
/// one of its ancestors (Linux pidns_get_parent): EPERM if not
fn pidns_get_parent(ns: &crate::ns::PidNamespace) -> Result<NsRef, KernelError> {
    let active = crate::task::pid::current_pid_ns();
    let parent = ns.parent.as_ref().ok_or(KernelError::NotPermitted)?;
    let mut p = Some(parent);
    while let Some(n) = p {
        if core::ptr::eq(Arc::as_ptr(n), active) {
            return Ok(NsRef::Pid(parent.clone()));
        }
        p = n.parent.as_ref();
    }
    Err(KernelError::NotPermitted)
}

/// A new O_CLOEXEC descriptor of `ns`'s file, opened read-only (Linux
/// open_related_ns)
fn open_related_ns(ns: NsRef) -> Result<i64, KernelError> {
    let fd = crate::task::fdtable::fd_install(ns_file(ns)?, crate::task::FD_CLOEXEC)?;
    Ok(i64::from(fd))
}

/// `ns`'s file opened read-only (Linux open_namespace_file)
fn ns_file(ns: NsRef) -> Result<crate::fs::FileRef, KernelError> {
    let path = ns_get_path(ns)?;
    let flags = crate::fs::flags::O_RDONLY;
    File::try_alloc(
        path.dentry.clone(),
        Some(path.mnt.clone()),
        flags,
        &NS_FILE_OPS,
    )
}

static NS_FILE_OPS: NsFileOps = NsFileOps;

/// nsfs's dentry operations (Linux ns_dentry_operations): its names
/// are plain bytes; a dentry's kill clears its namespace's stash
pub static NS_DENTRY_OPS: DentryOps = DentryOps {
    d_prune: Some(ns_prune_dentry),
    ..DentryOps::NONE
};

/// A namespace file inode's private data (Linux `i_private`): holds an
/// [`ActiveNsRef`] (`NsActive<T>` guard) until `evict_inode` (synchronously
/// in thread context so dropping a `MntNamespace` never runs in an RCU
/// callback) or drop. Creating one for an inactive namespace (e.g., via
/// `NS_MNT_GET_NEXT`) brings it and its owners back to life automatically,
/// and releasing it puts the active reference exactly once.
struct NsInode(crate::sync::Spinlock<Option<ActiveNsRef>>);

impl NsInode {
    fn new(ns: NsRef) -> Self {
        Self(crate::sync::Spinlock::new(Some(ActiveNsRef::from_ns_ref(
            ns,
        ))))
    }
}

struct NsInodeOps;

impl InodeOps for NsInodeOps {
    fn evict_inode(&self, inode: &Inode) {
        let ns = inode.data::<NsInode>().and_then(|n| n.0.lock().take());
        drop(ns);
    }
}

static NS_INODE_OPS: NsInodeOps = NsInodeOps;

/// The namespace an nsfs inode holds (Linux get_proc_ns), None for
/// any other inode
pub fn get_proc_ns(inode: &Inode) -> Option<NsRef> {
    inode
        .data::<NsInode>()?
        .0
        .lock()
        .as_ref()
        .map(ActiveNsRef::to_ns_ref)
}

/// `file` is a namespace file (Linux proc_ns_file: its f_op)
pub fn proc_ns_file(file: &File) -> bool {
    (file.f_op as &dyn core::any::Any).is::<NsFileOps>()
}

/// `d` is an nsfs dentry (Linux d_op == &ns_dentry_operations)
fn is_ns_dentry(d: &Dentry) -> bool {
    d.superblock()
        .is_some_and(|sb| core::ptr::eq(&raw const *sb.fs_type, NSFS.fs_type()))
}

/// The namespace an nsfs dentry's file holds, None for any other
/// dentry
pub fn ns_of_dentry(d: &Dentry) -> Option<NsRef> {
    if !is_ns_dentry(d) {
        return None;
    }
    let inode = d.get_inode()?;
    get_proc_ns(&inode)
}

/// Format `"<type>:[<inum>]"` into a fixed stack buffer (max 19 bytes:
/// `"cgroup:[4294967295]"`).
fn format_ns_name<'a>(ns: &NsRef, buf: &'a mut [u8; 32]) -> &'a [u8] {
    let mut pos = 0usize;
    let name = ns.name().as_bytes();
    buf[..name.len()].copy_from_slice(name);
    pos += name.len();
    buf[pos] = b':';
    buf[pos + 1] = b'[';
    pos += 2;
    let mut digits = [0u8; 10];
    let mut v = ns.inum();
    let mut k = digits.len();
    if v == 0 {
        k -= 1;
        digits[k] = b'0';
    } else {
        while v > 0 {
            k -= 1;
            digits[k] = b'0' + (v % 10) as u8;
            v /= 10;
        }
    }
    let dlen = digits.len() - k;
    buf[pos..pos + dlen].copy_from_slice(&digits[k..]);
    pos += dlen;
    buf[pos] = b']';
    pos += 1;
    &buf[..pos]
}

/// Fallibly allocate `"<type>:[<inum>]"` as a `Vec<u8>`.
pub(crate) fn format_ns_name_vec(ns: &NsRef) -> Result<alloc::vec::Vec<u8>, KernelError> {
    use crate::util::kmem::TryReserveExt;
    let mut stack = [0u8; 32];
    let slice = format_ns_name(ns, &mut stack);
    let mut out = alloc::vec::Vec::new();
    out.ktry_reserve_exact(slice.len())?;
    out.extend_from_slice(slice);
    Ok(out)
}

/// An nsfs mount's root, as mountinfo shows it: "<type>:[<inum>]"
/// (Linux nsfs_show_path)
pub(super) fn nsfs_show_path(root: &Dentry) -> Option<alloc::vec::Vec<u8>> {
    let ns = ns_of_dentry(root)?;
    format_ns_name_vec(&ns).ok()
}

/// The mount namespace `d`'s file holds, if it is a mount namespace
/// file (Linux mnt_ns_from_dentry)
pub fn mnt_ns_from_dentry(d: &Dentry) -> Option<Arc<MntNamespace>> {
    match ns_of_dentry(d)? {
        NsRef::Mnt(m) => Some(m),
        _ => None,
    }
}

/// `d` is a mount namespace file (Linux is_mnt_ns_file)
pub fn is_mnt_ns_file(d: &Dentry) -> bool {
    mnt_ns_from_dentry(d).is_some()
}

/// A dentry is killed: its namespace forgets it, if it is the one
/// stashed (Linux ns_prune_dentry: a dentry that lost the stash race
/// was never stashed)
fn ns_prune_dentry(d: &Dentry) {
    let Some(inode) = d.get_inode() else { return };
    let Some(ns) = get_proc_ns(&inode) else {
        return;
    };
    let me = core::ptr::from_ref(d).cast_mut();
    let _ =
        ns.common()
            .stashed
            .compare_exchange(me, null_mut(), Ordering::AcqRel, Ordering::Relaxed);
}

/// The stashed dentry of `ns`, a new reference if live, else the raw pointer
/// observed (null or a dying dentry whose last reference already dropped) so
/// `ns_get_path` can replace a dying stash directly with one CAS (Linux
/// `stash_dentry`).
fn stashed(ns: &NsRef) -> Result<DentryRef, *mut Dentry> {
    let _g = crate::sync::rcu::read_lock();
    let d = ns.common().stashed.load(Ordering::Acquire);
    if d.is_null() {
        return Err(null_mut());
    }
    // SAFETY: a stashed dentry is cleared from the stash by its kill
    // (`ns_prune_dentry`) before its memory's grace period starts, and
    // this read guard was taken before the load, so the memory is live;
    // `try_get` refuses one whose last reference went
    DentryRef::try_get(unsafe { &*d }).ok_or(d)
}

/// The file of `ns` (Linux ns_get_path): its stashed dentry, or a new
/// inode numbered as the namespace (S_IFREG | 0444, holding `ns`) under
/// a new dentry "<type>:[<inum>]" that becomes the stash; on the nsfs
/// mount. ENOMEM.
pub fn ns_get_path(ns: NsRef) -> Result<Path, KernelError> {
    let mnt = NSFS.mnt()?;
    if let Ok(d) = stashed(&ns) {
        return Ok(Path::new(mnt, d));
    }
    let inum = ns.inum();
    let inode = Inode::alloc(
        Inode::new(
            u64::from(inum),
            InodeMode::regular(0o444),
            0,
            0,
            0,
            crate::fs::inode::current_time(),
            Some(&mnt.sb),
            &NS_INODE_OPS,
        )
        .with_fop(&NS_FILE_OPS),
    )?;
    let mut name_buf = [0u8; 32];
    let name = format_ns_name(&ns, &mut name_buf);
    inode.set_data(NsInode::new(ns.clone()))?;
    let d = DentryRef::new(Dentry::new_pseudo(name, inode, &mnt.sb)?)?;
    let me = DentryRef::as_ptr(&d).cast_mut();
    // Start CAS from null_mut() after sleeping allocations (Linux stash_dentry)
    // so a stale dying-dentry address observed pre-allocation cannot ABA-match
    // a newly allocated live dentry at the same slab address.
    let mut old = null_mut();
    loop {
        match ns
            .common()
            .stashed
            .compare_exchange(old, me, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => return Ok(Path::new(mnt, d)),
            // Another thread holds or left a dying stash: grab the live entry
            // or retry CAS against the freshly observed dead/null pointer.
            Err(_) => match stashed(&ns) {
                Ok(live) => {
                    drop(d);
                    return Ok(Path::new(mnt, live));
                }
                Err(cur) => old = cur,
            },
        }
    }
}
