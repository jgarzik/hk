//! Module management syscalls: `init_module(2)`, `finit_module(2)`, and
//! `delete_module(2)` (Linux `kernel/module/main.c`).

use crate::fs::io::fget;
use crate::uaccess::{UserPtr, copy_from_user, strndup_user_bytes};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kmem::KVec;

use super::{MODULE_NAME_LEN, delete_module, load_module};

/// Upper bound on a `.ko` image size accepted from userspace (32 MiB).
const MAX_MODULE_SIZE: usize = 32 << 20;

/// Maximum length of module parameter string (`uargs`).
const MAX_PARAM_LEN: usize = 4096;

/// `init_module(module_image, len, param_values)`
pub fn sys_init_module(uimg: UserPtr<u8>, len: usize, uargs: UserPtr<u8>) -> KernelResult<()> {
    if !crate::task::capable(crate::task::CAP_SYS_MODULE) {
        return Err(KernelError::NotPermitted);
    }
    if super::modules_disabled() {
        return Err(KernelError::NotPermitted);
    }
    if len == 0 || len > MAX_MODULE_SIZE {
        return Err(KernelError::InvalidArgument);
    }
    let mut buf = KVec::try_filled(len, 0u8)?;
    copy_from_user(&mut buf, uimg.addr(), len)?;
    let args = read_param_string(uargs)?;
    load_module(&buf, &args, 0)
}

/// `finit_module(fd, param_values, flags)`
pub fn sys_finit_module(fd: crate::task::Fd, uargs: UserPtr<u8>, flags: u32) -> KernelResult<()> {
    if !crate::task::capable(crate::task::CAP_SYS_MODULE) {
        return Err(KernelError::NotPermitted);
    }
    if super::modules_disabled() {
        return Err(KernelError::NotPermitted);
    }
    let file = fget(fd)?;
    let inode = file.get_inode().ok_or(KernelError::InvalidArgument)?;
    if !inode.mode().is_file() {
        return Err(KernelError::InvalidArgument);
    }
    let size = usize::try_from(inode.get_size()).map_err(|_| KernelError::InvalidArgument)?;
    if size == 0 || size > MAX_MODULE_SIZE {
        return Err(KernelError::ExecFormat);
    }
    let args = read_param_string(uargs)?;

    let mut buf = KVec::try_filled(size, 0u8)?;
    let mut off = 0usize;
    while off < size {
        let n = file.pread(&mut buf[off..], off as u64)?;
        if n == 0 {
            break;
        }
        off += n;
    }
    load_module(&buf[..off], &args, flags)
}

/// `delete_module(name, flags)`
pub fn sys_delete_module(name_ptr: UserPtr<u8>, flags: u32) -> KernelResult<()> {
    if !crate::task::capable(crate::task::CAP_SYS_MODULE) {
        return Err(KernelError::NotPermitted);
    }
    if super::modules_disabled() {
        return Err(KernelError::NotPermitted);
    }
    let raw = strndup_user_bytes(name_ptr.addr(), MODULE_NAME_LEN)?;
    let name = core::str::from_utf8(&raw).map_err(|_| KernelError::InvalidArgument)?;
    delete_module(name, flags)
}

fn read_param_string(uargs: UserPtr<u8>) -> KernelResult<alloc::string::String> {
    if uargs.addr() == 0 {
        return Ok(alloc::string::String::new());
    }
    let raw = strndup_user_bytes(uargs.addr(), MAX_PARAM_LEN)?;
    alloc::string::String::from_utf8(raw).map_err(|_| KernelError::InvalidArgument)
}
