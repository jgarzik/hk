//! Autofs submount expiration (Linux `fs/autofs/expire.c`).

use crate::fs::file::File;
use crate::util::error::KernelError;

use super::waitq::{AUTOFS_PTYPE_EXPIRE_DIRECT, AUTOFS_PTYPE_EXPIRE_INDIRECT};
use super::{AUTOFS_TYPE_INDIRECT, AutofsSbInfo};

const AUTOFS_EXP_IMMEDIATE: u32 = 0x01;

pub(super) fn autofs_do_expire(
    file: &File,
    sbi: &AutofsSbInfo,
    how: u32,
) -> Result<(), KernelError> {
    if how & AUTOFS_EXP_IMMEDIATE == 0 {
        return Err(KernelError::WouldBlock);
    }
    let Some(mnt) = file.mnt() else {
        return Err(KernelError::WouldBlock);
    };
    if sbi.autofs_type() == AUTOFS_TYPE_INDIRECT {
        let Some((name, ino)) = mnt.first_child_mp() else {
            return Err(KernelError::WouldBlock);
        };
        sbi.wait_for_daemon(&name, AUTOFS_PTYPE_EXPIRE_INDIRECT, ino)
    } else {
        if !mnt.has_any_children() {
            return Err(KernelError::WouldBlock);
        }
        let ino = file.get_inode().map_or(1, |i| i.ino);
        sbi.wait_for_daemon(b"", AUTOFS_PTYPE_EXPIRE_DIRECT, ino)
    }
}
