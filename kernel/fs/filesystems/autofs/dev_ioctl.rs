//! `/dev/autofs` misc control device and `AUTOFS_DEV_IOCTL_*` handlers
//! (Linux `fs/autofs/dev-ioctl.c`).

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::chrdev::misc::register_misc_device;
use crate::fs::chardev::CharDevice;
use crate::fs::dentry::d_path;
use crate::fs::file::{File, flags as fflags};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::mount::{is_mountpoint_at, open_autofs_mount};
use crate::fs::open::sys_close;
use crate::fs::path_ref::Path;
use crate::task::current::{current_fs, current_pgid_vnr};
use crate::task::fdtable::{fd_install, fget};
use crate::task::{CAP_SYS_ADMIN, capable};
use crate::uaccess::{copy_from_user, copy_to_user, get_user};
use crate::util::error::KernelError;
use crate::util::kalloc::arc_nofail;
use crate::util::pod::IntoBytes;
use crate::util::string::strnlen;

use super::expire::autofs_do_expire;
use super::root::AUTOFS_FILE_OPS;
use super::{AutofsSbInfo, dir_get_requester, sbi_of_file, with_dir_children};

/// Misc device minor number for `/dev/autofs` (Linux `AUTOFS_MINOR`).
const AUTOFS_MINOR: u32 = 235;

const AUTOFS_DEV_IOCTL_VERSION_MAJOR: u32 = 1;
const AUTOFS_DEV_IOCTL_VERSION_MINOR: u32 = 1;

// `/dev/autofs` ioctls (`AUTOFS_DEV_IOCTL_*`)
const AUTOFS_DEV_IOCTL_VERSION: u32 = 0xc018_9371;
const AUTOFS_DEV_IOCTL_PROTOVER: u32 = 0xc018_9372;
const AUTOFS_DEV_IOCTL_PROTOSUBVER: u32 = 0xc018_9373;
const AUTOFS_DEV_IOCTL_OPENMOUNT: u32 = 0xc018_9374;
const AUTOFS_DEV_IOCTL_CLOSEMOUNT: u32 = 0xc018_9375;
const AUTOFS_DEV_IOCTL_READY: u32 = 0xc018_9376;
const AUTOFS_DEV_IOCTL_FAIL: u32 = 0xc018_9377;
const AUTOFS_DEV_IOCTL_SETPIPEFD: u32 = 0xc018_9378;
const AUTOFS_DEV_IOCTL_CATATONIC: u32 = 0xc018_9379;
const AUTOFS_DEV_IOCTL_TIMEOUT: u32 = 0xc018_937a;
const AUTOFS_DEV_IOCTL_REQUESTER: u32 = 0xc018_937b;
const AUTOFS_DEV_IOCTL_EXPIRE: u32 = 0xc018_937c;
const AUTOFS_DEV_IOCTL_ASKUMOUNT: u32 = 0xc018_937d;
const AUTOFS_DEV_IOCTL_ISMOUNTPOINT: u32 = 0xc018_937e;

const AUTOFS_DEV_IOCTL_HDR_SIZE: usize = 24;
const MAX_DEV_IOCTL_SIZE: usize = 4096;

/// Fixed 24-byte header of Linux `struct autofs_dev_ioctl`.
#[repr(C)]
#[derive(Clone, Copy)]
struct AutofsDevIoctlHdr {
    ver_major: u32,
    ver_minor: u32,
    size: u32,
    ioctlfd: i32,
    arg0: u32,
    arg1: u32,
}
crate::pod!(AutofsDevIoctlHdr {
    ver_major,
    ver_minor,
    size,
    ioctlfd,
    arg0,
    arg1
});

const _: () = assert!(core::mem::size_of::<AutofsDevIoctlHdr>() == AUTOFS_DEV_IOCTL_HDR_SIZE);

struct AutofsDevCharDevice;

impl CharDevice for AutofsDevCharDevice {
    fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        Err(KernelError::InvalidArgument)
    }

    fn write(&self, _file: &File, _from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Err(KernelError::InvalidArgument)
    }

    fn ioctl(&self, _file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        autofs_dev_ioctl(cmd.raw(), arg)
    }
}

fn copy_dev_ioctl_in(arg: u64) -> Result<(AutofsDevIoctlHdr, Vec<u8>), KernelError> {
    let hdr: AutofsDevIoctlHdr = get_user(arg).map_err(|_| KernelError::BadAddress)?;
    if hdr.ver_major != AUTOFS_DEV_IOCTL_VERSION_MAJOR {
        return Err(KernelError::InvalidArgument);
    }
    let total_size = hdr.size as usize;
    if !(AUTOFS_DEV_IOCTL_HDR_SIZE..=MAX_DEV_IOCTL_SIZE).contains(&total_size) {
        return Err(KernelError::InvalidArgument);
    }

    let path_len = total_size - AUTOFS_DEV_IOCTL_HDR_SIZE;
    let mut path_bytes = Vec::new();
    if path_len > 0 {
        path_bytes
            .try_reserve_exact(path_len)
            .map_err(|_| KernelError::OutOfMemory)?;
        path_bytes.resize(path_len, 0);
        let path_addr = arg
            .checked_add(AUTOFS_DEV_IOCTL_HDR_SIZE as u64)
            .ok_or(KernelError::BadAddress)?;
        copy_from_user(&mut path_bytes, path_addr, path_len)
            .map_err(|_| KernelError::BadAddress)?;
        path_bytes.truncate(strnlen(&path_bytes));
    }
    Ok((hdr, path_bytes))
}

fn autofs_dev_ioctl_openmount(
    hdr: &mut AutofsDevIoctlHdr,
    path_bytes: &[u8],
) -> Result<crate::task::Fd, KernelError> {
    let p = open_autofs_mount(hdr.arg0, path_bytes)?;
    let (mnt, dentry) = p.into_parts();
    let fl = fflags::O_RDONLY | fflags::O_DIRECTORY | fflags::O_CLOEXEC;
    let file = File::try_alloc(dentry, Some(mnt), fl, &AUTOFS_FILE_OPS)?;
    let fd = fd_install(file, fflags::O_CLOEXEC)?;
    hdr.ioctlfd = fd.raw();
    Ok(fd)
}

fn autofs_dev_ioctl_setpipefd(sbi: &AutofsSbInfo, new_pipefd: i32) -> Result<(), KernelError> {
    let new_pipe = fget(crate::task::Fd::from_raw(new_pipefd))?;
    // Serialize with `set_catatonic()` under `state -> pipe` and
    // drop any replaced `FileRef` outside the locks.
    let old_pipe = {
        let mut st = sbi.state.lock();
        st.pipefd = new_pipefd;
        let old = sbi.pipe.lock().replace(new_pipe);
        sbi.oz_pgrp.store(current_pgid_vnr(), Ordering::Release);
        sbi.catatonic.store(false, Ordering::Release);
        old
    };
    drop(old_pipe);
    Ok(())
}

fn autofs_dev_ioctl_sbi(
    cmd: u32,
    hdr: &mut AutofsDevIoctlHdr,
    path_bytes: &[u8],
) -> Result<i64, KernelError> {
    let f = fget(crate::task::Fd::from_raw(hdr.ioctlfd))?;
    let sbi = sbi_of_file(&f)?;
    match cmd {
        AUTOFS_DEV_IOCTL_PROTOVER => hdr.arg0 = sbi.state.lock().version,
        AUTOFS_DEV_IOCTL_PROTOSUBVER => hdr.arg0 = sbi.state.lock().sub_version,
        AUTOFS_DEV_IOCTL_READY => sbi.complete_waiter(hdr.arg0, 0)?,
        AUTOFS_DEV_IOCTL_FAIL => {
            let status = if hdr.arg1 == 0 {
                -KernelError::NotFound.errno()
            } else {
                hdr.arg1 as i32
            };
            sbi.complete_waiter(hdr.arg0, status)?;
        }
        AUTOFS_DEV_IOCTL_SETPIPEFD => autofs_dev_ioctl_setpipefd(&sbi, hdr.arg0 as i32)?,
        AUTOFS_DEV_IOCTL_CATATONIC => sbi.set_catatonic(),
        AUTOFS_DEV_IOCTL_TIMEOUT => {
            let new_t = u64::from(hdr.arg0) | (u64::from(hdr.arg1) << 32);
            let old_t = {
                let mut st = sbi.state.lock();
                let old = st.timeout_secs;
                st.timeout_secs = new_t;
                old
            };
            hdr.arg0 = old_t as u32;
            hdr.arg1 = (old_t >> 32) as u32;
        }
        AUTOFS_DEV_IOCTL_REQUESTER => {
            hdr.arg0 = u32::MAX;
            hdr.arg1 = u32::MAX;
            let (uid, gid) = lookup_requester_for_path(&f, path_bytes)?;
            hdr.arg0 = uid;
            hdr.arg1 = gid;
        }
        AUTOFS_DEV_IOCTL_EXPIRE => autofs_do_expire(&f, &sbi, hdr.arg0)?,
        AUTOFS_DEV_IOCTL_ASKUMOUNT => {
            hdr.arg0 = f.mnt().map_or(1, |m| u32::from(!m.has_any_children()));
        }
        _ => return Err(KernelError::NotTty),
    }
    Ok(0)
}

fn autofs_dev_ioctl(cmd: u32, arg: u64) -> Result<i64, KernelError> {
    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }

    let (mut hdr, path_bytes) = copy_dev_ioctl_in(arg)?;
    let mut opened_fd: Option<crate::task::Fd> = None;
    let ret: i64 = match cmd {
        AUTOFS_DEV_IOCTL_VERSION => {
            hdr.ver_major = AUTOFS_DEV_IOCTL_VERSION_MAJOR;
            hdr.ver_minor = AUTOFS_DEV_IOCTL_VERSION_MINOR;
            0
        }
        AUTOFS_DEV_IOCTL_OPENMOUNT => {
            opened_fd = Some(autofs_dev_ioctl_openmount(&mut hdr, &path_bytes)?);
            0
        }
        AUTOFS_DEV_IOCTL_CLOSEMOUNT => {
            sys_close(crate::task::Fd::from_raw(hdr.ioctlfd))?;
            0
        }
        AUTOFS_DEV_IOCTL_ISMOUNTPOINT => {
            if let Some((devid, magic)) = is_mountpoint_at(&path_bytes, hdr.arg0)? {
                hdr.arg0 = devid;
                hdr.arg1 = magic;
                1
            } else {
                hdr.arg0 = 0;
                hdr.arg1 = 0;
                0
            }
        }
        AUTOFS_DEV_IOCTL_PROTOVER
        | AUTOFS_DEV_IOCTL_PROTOSUBVER
        | AUTOFS_DEV_IOCTL_READY
        | AUTOFS_DEV_IOCTL_FAIL
        | AUTOFS_DEV_IOCTL_SETPIPEFD
        | AUTOFS_DEV_IOCTL_CATATONIC
        | AUTOFS_DEV_IOCTL_TIMEOUT
        | AUTOFS_DEV_IOCTL_REQUESTER
        | AUTOFS_DEV_IOCTL_EXPIRE
        | AUTOFS_DEV_IOCTL_ASKUMOUNT => autofs_dev_ioctl_sbi(cmd, &mut hdr, &path_bytes)?,
        _ => return Err(KernelError::NotTty),
    };

    // Write back updated 24-byte header (trailing path bytes remain unchanged).
    if copy_to_user(arg, hdr.as_bytes()).is_err() {
        if let Some(fd) = opened_fd {
            let _ = sys_close(fd);
        }
        return Err(KernelError::BadAddress);
    }
    Ok(ret)
}

/// Resolve `req_path` within the autofs mount opened on `file` and return the
/// per-dentry requester `(uid, gid)` recorded when that entry triggered a mount
/// (Linux `autofs_dev_ioctl_requester`).
fn lookup_requester_for_path(file: &File, req_path: &[u8]) -> Result<(u32, u32), KernelError> {
    if req_path.is_empty() {
        return Err(KernelError::InvalidArgument);
    }
    let mnt = file.mnt().ok_or(KernelError::InvalidArgument)?;
    let fs = current_fs().ok_or(KernelError::NotFound)?;
    let root = fs.get_root();
    let (mnt_path, reached) = d_path(&Path::new(mnt.clone(), mnt.root.clone()), &root);
    if !reached {
        return Err(KernelError::NotFound);
    }
    fn trim(b: &[u8]) -> &[u8] {
        let end = b.iter().rposition(|&c| c != b'/').map_or(0, |i| i + 1);
        if end == 0 && !b.is_empty() {
            b"/"
        } else {
            &b[..end]
        }
    }
    let target_path = trim(req_path);
    let base_path = trim(&mnt_path);

    let mut cur = mnt.root.get_inode().ok_or(KernelError::NotFound)?;
    if target_path != base_path {
        let rel = if base_path == b"/" {
            target_path
                .strip_prefix(b"/")
                .ok_or(KernelError::NotFound)?
        } else {
            target_path
                .strip_prefix(base_path)
                .and_then(|rest| rest.strip_prefix(b"/"))
                .ok_or(KernelError::NotFound)?
        };
        for comp in rel.split(|&b| b == b'/').filter(|c| !c.is_empty()) {
            let next = with_dir_children(&cur, |c| c.lock().get(comp).cloned())?;
            cur = next.ok_or(KernelError::NotFound)?;
        }
    }
    dir_get_requester(&cur).ok_or(KernelError::NotFound)
}

/// Register `/dev/autofs` (major 10, minor 235) under `MISC_CLASS`.
pub fn init_autofs_dev() {
    let _ = register_misc_device("autofs", AUTOFS_MINOR, arc_nofail(AutofsDevCharDevice));
}
