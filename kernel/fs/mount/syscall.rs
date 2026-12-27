//! Classic mount syscalls: mount(2), umount2(2), pivot_root(2)

use crate::fs::syscall::PATH_MAX;
use crate::fs::{DentryRef, KernelError, LookupFlags, Path};
use crate::uaccess::{UaccessError, UserPtr, strncpy_from_user, strncpy_from_user_str};
use crate::util::error::KernelResult;

/// mount(2) flags (Linux uapi/linux/mount.h)
mod ms {
    pub const RDONLY: u64 = 1;
    pub const NOSUID: u64 = 2;
    pub const NODEV: u64 = 4;
    pub const NOEXEC: u64 = 8;
    pub const SYNCHRONOUS: u64 = 16;
    pub const REMOUNT: u64 = 32;
    pub const DIRSYNC: u64 = 128;
    pub const NOSYMFOLLOW: u64 = 256;
    pub const BIND: u64 = 4096;
    pub const MOVE: u64 = 8192;
    pub const MANDLOCK: u64 = 64;
    pub const NOATIME: u64 = 1 << 10;
    pub const NODIRATIME: u64 = 1 << 11;
    pub const REC: u64 = 1 << 14;
    pub const SILENT: u64 = 1 << 15;
    pub const POSIXACL: u64 = 1 << 16;
    pub const UNBINDABLE: u64 = 1 << 17;
    pub const PRIVATE: u64 = 1 << 18;
    pub const SLAVE: u64 = 1 << 19;
    pub const SHARED: u64 = 1 << 20;
    pub const RELATIME: u64 = 1 << 21;
    pub const I_VERSION: u64 = 1 << 23;
    pub const STRICTATIME: u64 = 1 << 24;
    pub const LAZYTIME: u64 = 1 << 25;
    pub const NOUSER: u64 = 1 << 31;
    pub const MGC_VAL: u64 = 0xC0ED_0000;
    pub const MGC_MSK: u64 = 0xffff_0000;

    /// Flags hk honors, or may accept without effect because hk
    /// already behaves that way (no mandatory locks); everything else
    /// is EINVAL instead of being ignored
    pub const KNOWN: u64 = RDONLY
        | SYNCHRONOUS
        | DIRSYNC
        | NOSYMFOLLOW
        | BIND
        | MOVE
        | NOSUID
        | NODEV
        | NOEXEC
        | REMOUNT
        | MANDLOCK
        | NOATIME
        | NODIRATIME
        | REC
        | SILENT
        | POSIXACL
        | UNBINDABLE
        | PRIVATE
        | SLAVE
        | SHARED
        | RELATIME
        | I_VERSION
        | STRICTATIME
        | LAZYTIME;
}

/// Per-mount MNT_* flags of mount(2) flags (Linux path_mount): relatime
/// unless noatime or strictatime
fn mnt_flags(flags: u64) -> u32 {
    use super::{
        MNT_NOATIME, MNT_NODEV, MNT_NODIRATIME, MNT_NOEXEC, MNT_NOSUID, MNT_NOSYMFOLLOW,
        MNT_READONLY, MNT_RELATIME,
    };
    let mut f = 0;
    if flags & ms::NOATIME == 0 {
        f |= MNT_RELATIME;
    }
    if flags & ms::NOATIME != 0 {
        f |= MNT_NOATIME;
    }
    if flags & ms::NODIRATIME != 0 {
        f |= MNT_NODIRATIME;
    }
    if flags & ms::STRICTATIME != 0 {
        f &= !(MNT_RELATIME | MNT_NOATIME);
    }
    if flags & ms::RDONLY != 0 {
        f |= MNT_READONLY;
    }
    if flags & ms::NOSUID != 0 {
        f |= MNT_NOSUID;
    }
    if flags & ms::NODEV != 0 {
        f |= MNT_NODEV;
    }
    if flags & ms::NOEXEC != 0 {
        f |= MNT_NOEXEC;
    }
    if flags & ms::NOSYMFOLLOW != 0 {
        f |= MNT_NOSYMFOLLOW;
    }
    f
}

/// A remount's MNT_* flags: with no atime flag given, `old`'s atime
/// flags are kept (Linux path_mount)
fn remount_flags(flags: u64, old: u32) -> u32 {
    use super::MNT_ATIME_MASK;
    let f = mnt_flags(flags);
    let atime = ms::NOATIME | ms::NODIRATIME | ms::RELATIME | ms::STRICTATIME;
    if flags & atime != 0 {
        return f;
    }
    (f & !MNT_ATIME_MASK) | (old & MNT_ATIME_MASK)
}

/// SB_SYNCHRONOUS / SB_DIRSYNC of mount(2) flags
fn sb_sync_flags(flags: u64) -> u32 {
    use crate::fs::superblock::{SB_DIRSYNC, SB_SYNCHRONOUS};
    let mut f = 0;
    if flags & ms::SYNCHRONOUS != 0 {
        f |= SB_SYNCHRONOUS;
    }
    if flags & ms::DIRSYNC != 0 {
        f |= SB_DIRSYNC;
    }
    f
}

/// MS_REMOUNT (Linux do_remount): the mount's flags become exactly the
/// requested set, EPERM if that drops one a lock keeps
/// (can_change_locked_flags). The read-only switch goes first and is
/// all-or-nothing (EBUSY while files are open for writing or changes
/// are in progress, with nothing changed); only then the per-mount
/// flags are replaced.
fn remount(m: &super::MountRef, flags: u64, data: &[u8]) -> Result<(), KernelError> {
    if !m.can_change_locked_flags(remount_flags(flags, m.flags())) {
        return Err(KernelError::NotPermitted);
    }
    let _s = m.sb.s_umount.write();
    crate::fs::superblock::reconfigure_super(&m.sb, flags & ms::RDONLY != 0, data)?;
    m.sb.set_sync_flags(sb_sync_flags(flags));
    m.set_flags(remount_flags(flags, m.flags()))?;
    // Linux set_mount_attributes: touch_mnt_namespace (the caller's
    // namespace: check_mnt)
    super::touch_mnt_ns(crate::ns::current_mnt_ns().id());
    Ok(())
}

/// MS_REMOUNT|MS_BIND (Linux do_reconfigure_mnt): this mount's flags
/// only, read-only included, EPERM if that drops one a lock keeps; the
/// superblock is untouched
fn reconfigure_mnt(m: &super::MountRef, flags: u64) -> Result<(), KernelError> {
    if !m.can_change_locked_flags(remount_flags(flags, m.flags())) {
        return Err(KernelError::NotPermitted);
    }
    // s_umount shared, as Linux do_reconfigure_mnt: the superblock does
    // not change, MOUNT_LOCK serializes the flag writers
    let _s = m.sb.s_umount.read();
    m.set_flags(remount_flags(flags, m.flags()))?;
    super::touch_mnt_ns(crate::ns::current_mnt_ns().id());
    Ok(())
}

/// MS_SHARED / MS_SLAVE / MS_PRIVATE / MS_UNBINDABLE (Linux
/// do_change_type): exactly one type (else EINVAL), for the subtree
/// with MS_REC
fn change_type(m: &super::MountRef, flags: u64) -> Result<(), KernelError> {
    use super::pnode::{Prop, change_mnt_propagation, invent_group_ids};
    let p = match flags & !(ms::REC | ms::SILENT) {
        ms::SHARED => Prop::Shared,
        ms::SLAVE => Prop::Slave,
        ms::PRIVATE => Prop::Private,
        ms::UNBINDABLE => Prop::Unbindable,
        _ => return Err(KernelError::InvalidArgument),
    };
    let mut ns = super::namespace_lock();
    // Mounted in some namespace, not a kernel mount (Linux
    // may_change_propagation's IS_ERR_OR_NULL(mnt_ns): not necessarily
    // the caller's)
    if !m.is_mounted() {
        return Err(KernelError::InvalidArgument);
    }
    let rec = flags & ms::REC != 0;
    if p == Prop::Shared {
        invent_group_ids(&mut ns, m, rec)?;
    }
    if rec {
        super::for_each_mut(&mut ns, m, |ns, t| change_mnt_propagation(ns, t, p));
    } else {
        change_mnt_propagation(&mut ns, m, p);
    }
    // Linux do_change_type: touch_mnt_namespace
    ns.touch(&mut super::MOUNT_LOCK.write(), m.ns());
    Ok(())
}

/// The caller's mount (Linux check_mnt) whose root `target` is (Linux
/// path_mounted), else EINVAL: what remount works on
fn own_mount_at(target: &Path) -> Result<super::MountRef, KernelError> {
    if !super::check_mnt(&target.mnt) {
        return Err(KernelError::InvalidArgument);
    }
    mount_at(target)
}

/// Mount whose root `target` is (Linux path_mounted), else EINVAL
fn mount_at(target: &Path) -> Result<super::MountRef, KernelError> {
    if DentryRef::ptr_eq(&target.dentry, &target.mnt.root) {
        Ok(target.mnt.clone())
    } else {
        Err(KernelError::InvalidArgument)
    }
}

/// sys_mount - mount a filesystem (Linux do_mount + path_mount)
///
/// Order as in Linux: strings and the target are looked up first, then
/// MS_NOUSER (EINVAL) and CAP_SYS_ADMIN (EPERM), then path_mount's
/// dispatch: MS_REMOUNT|MS_BIND, MS_REMOUNT, MS_BIND, the propagation
/// types, MS_MOVE, else a new mount. Unsupported flags are EINVAL.
pub fn sys_mount(
    source_ptr: UserPtr<u8>,
    target_ptr: UserPtr<u8>,
    fstype_ptr: UserPtr<u8>,
    mut flags: u64,
    data_ptr: UserPtr<u8>,
) -> KernelResult<()> {
    // Linux copy_mount_string (strndup_user): EFAULT, EINVAL if too long;
    // type, then source, then the target as a path name. Source and type
    // may be absent for remount / propagation changes; a type is a name
    // of a registered filesystem: not text, no such one
    let too_long = |e| match e {
        UaccessError::TooLong => KernelError::InvalidArgument,
        _ => KernelError::BadAddress,
    };
    let fstype = if !fstype_ptr.is_null() {
        match strncpy_from_user_str(fstype_ptr.addr(), PATH_MAX) {
            Ok(s) => s,
            Err(UaccessError::Encoding) => return Err(KernelError::NoDevice),
            Err(e) => return Err(too_long(e)),
        }
    } else {
        Default::default()
    };
    let source = if !source_ptr.is_null() {
        strncpy_from_user(source_ptr.addr(), PATH_MAX).map_err(too_long)?
    } else {
        Default::default()
    };
    // Linux copy_mount_options: the options string, within a page
    let data = if !data_ptr.is_null() {
        strncpy_from_user(data_ptr.addr(), crate::mm::PAGE_SIZE as usize).map_err(too_long)?
    } else {
        Default::default()
    };
    let target = crate::fs::namei::getname(target_ptr, false)?;
    // A mount may cover a file (bind): the target is only followed
    let mp =
        crate::fs::namei::path_lookup(crate::fs::namei::Start::Cwd, &target, LookupFlags::open())?;

    if flags & ms::MGC_MSK == ms::MGC_VAL {
        flags &= !ms::MGC_MSK;
    }
    if flags & ms::NOUSER != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !crate::task::capable(crate::task::CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    if flags & !ms::KNOWN != 0 {
        crate::trace::compat::mntflag(flags & !ms::KNOWN);
        return Err(KernelError::InvalidArgument);
    }
    // Linux path_mount's order
    if flags & (ms::REMOUNT | ms::BIND) == ms::REMOUNT | ms::BIND {
        return reconfigure_mnt(&own_mount_at(&mp)?, flags);
    }
    if flags & ms::REMOUNT != 0 {
        return remount(&own_mount_at(&mp)?, flags, &data);
    }
    if flags & ms::BIND != 0 {
        let old = crate::fs::namei::path_lookup(
            crate::fs::namei::Start::Cwd,
            &source,
            LookupFlags::open(),
        );
        if source.is_empty() {
            return Err(KernelError::NotFound);
        }
        return super::do_loopback(&old?, &mp, flags & ms::REC != 0);
    }
    if flags & (ms::SHARED | ms::SLAVE | ms::PRIVATE | ms::UNBINDABLE) != 0 {
        return change_type(&mount_at(&mp)?, flags);
    }
    if flags & ms::MOVE != 0 {
        let old = crate::fs::namei::path_lookup(
            crate::fs::namei::Start::Cwd,
            &source,
            LookupFlags::open(),
        );
        if source.is_empty() {
            return Err(KernelError::NotFound);
        }
        return super::do_move(&old?, &mp);
    }
    new_mount(&source, &fstype, mp, flags, &data)
}

/// Mount a new instance of `fstype` on `mp` (Linux do_new_mount)
fn new_mount(
    source: &[u8],
    fstype: &str,
    mp: Path,
    flags: u64,
    data: &[u8],
) -> Result<(), KernelError> {
    let fs_type = super::mount_api::find_or_load_filesystem(fstype)?;
    if !mp
        .dentry
        .get_inode()
        .ok_or(KernelError::NotFound)?
        .mode()
        .is_dir()
    {
        return Err(KernelError::NotDirectory);
    }
    // Flags are set before the mount becomes visible (Linux
    // do_new_mount: a new superblock starts with the SB_* flags, the
    // mount gets the MNT_* ones; a shared superblock keeps its own)
    let mut sb_flags = sb_sync_flags(flags);
    if flags & ms::RDONLY != 0 {
        sb_flags |= crate::fs::superblock::SB_RDONLY;
    }
    let fc = crate::fs::superblock::FsContext {
        fs_type: fs_type.as_type(),
        sb_flags,
        source,
        data,
        fd_file: None,
    };
    // s_umount released before the mount is made (Linux
    // do_new_mount_fc)
    let sb = crate::fs::superblock::vfs_get_tree(&fc).map(crate::fs::superblock::SbLocked::unlock);
    // Linux do_new_mount_fc: "Mount too revealing"
    let mut revealing = false;
    let r = sb.and_then(|sb| {
        let mut mnt_flags = mnt_flags(flags);
        if super::mount_too_revealing(&sb, &mut mnt_flags) {
            revealing = true;
            return Err(KernelError::NotPermitted);
        }
        // Linux: no source is "none"
        let devname = if source.is_empty() {
            b"none".as_slice()
        } else {
            source
        };
        super::attach(sb, Some(mp), mnt_flags, devname.into())
    });
    match r {
        Ok(_) => Ok(()),
        Err(e) if revealing => Err(e),
        Err(
            e @ (KernelError::NotBlockDevice
            | KernelError::NoDevice
            | KernelError::Busy
            | KernelError::NotFound
            | KernelError::Io
            | KernelError::OutOfMemory
            // A writable mount of a read-only device (setup_bdev_super)
            | KernelError::PermissionDenied
            // No anonymous device number left (Linux get_anon_bdev)
            | KernelError::ProcessFileLimit),
        ) => Err(e),
        Err(_) => Err(KernelError::InvalidArgument),
    }
}

/// sys_umount2 (Linux ksys_umount): flags, the target (a mount's root,
/// followed unless UMOUNT_NOFOLLOW), CAP_SYS_ADMIN after the lookup,
/// then do_umount
pub fn sys_umount2(target_ptr: UserPtr<u8>, flags: i32) -> KernelResult<()> {
    use super::umount_flags::{MNT_DETACH, MNT_EXPIRE, MNT_FORCE, UMOUNT_NOFOLLOW};
    if flags & !(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let target = crate::fs::namei::getname(target_ptr, false)?;
    // Linux ksys_umount passes LOOKUP_MOUNTPOINT (plus LOOKUP_FOLLOW unless
    // UMOUNT_NOFOLLOW) and never triggers automounts on the target.
    let lf = LookupFlags {
        follow: flags & UMOUNT_NOFOLLOW == 0,
        no_automount: true,
        mountpoint: true,
        ..LookupFlags::open()
    };
    let target = crate::fs::namei::path_lookup(crate::fs::namei::Start::Cwd, &target, lf)?;
    if !crate::task::capable(crate::task::CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    // The lookup is not a use that clears an MNT_EXPIRE mark (Linux
    // path_umount: mntput_no_expire)
    let m = mount_at(&target)?;
    drop(target.into_mnt_noexpire());
    super::do_umount(m, flags)
}

/// pivot_root(new_root, put_old) (Linux: may_mount, both paths as
/// directories, then the mount rules of do_pivot_root)
pub fn sys_pivot_root(new_root_ptr: UserPtr<u8>, put_old_ptr: UserPtr<u8>) -> KernelResult<()> {
    if !crate::task::capable(crate::task::CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    let dir = |p: UserPtr<u8>| {
        let name = crate::fs::namei::getname(p, false)?;
        crate::fs::namei::path_lookup(crate::fs::namei::Start::Cwd, &name, LookupFlags::opendir())
    };
    let new = dir(new_root_ptr)?;
    let old = dir(put_old_ptr)?;
    super::do_pivot_root(&new, &old)
}
