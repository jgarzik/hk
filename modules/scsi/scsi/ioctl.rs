//! Shared `SG_IO` and SCSI ioctls (Linux `block/scsi_ioctl.c`,
//! `include/scsi/sg.h`).

#[cfg(not(test))]
use alloc::vec::Vec;
#[cfg(not(test))]
use hk_mod::drv_abi::Access;
#[cfg(not(test))]
use hk_mod::err::{EFAULT, EINVAL, EMSGSIZE, ENODEV, ENOMEM, ENOTTY, EPERM, ModResult};
#[cfg(not(test))]
use hk_mod::sync::monotonic_ns;
#[cfg(not(test))]
use hk_mod::try_vec;
#[cfg(not(test))]
use hk_mod::uaccess::{
    Pod, copy_from_user, copy_to_user, copy_val_from_user, copy_val_to_user, ioctl_read,
    ioctl_write,
};
#[cfg(not(test))]
use hk_scsi_abi::{
    Cdb, HkScsiCompletion, SCSI_DIR_FROM_DEV, SCSI_DIR_NONE, SCSI_DIR_TO_DEV, host_status,
};

#[cfg(not(test))]
use crate::cmd::ScsiCmd;
#[cfg(not(test))]
use crate::device::ScsiDevice;
#[cfg(not(test))]
use crate::perm::allowed;
#[cfg(not(test))]
use crate::state::CmdClass;

/// Which commands SG_IO sends
#[cfg(not(test))]
#[derive(Clone, Copy)]
pub(crate) enum Filter {
    /// All: the open of the device itself was the permission
    Any,
    /// Those that the caller may send through a file with this access
    By(Access),
}

#[cfg(not(test))]
impl Filter {
    fn passes(self, cdb: &[u8; 16]) -> bool {
        match self {
            Self::Any => true,
            Self::By(access) => allowed(cdb, access),
        }
    }
}

pub const SG_INTERFACE_ID_ORIG: i32 = b'S' as i32;
pub const SG_DXFER_NONE: i32 = -1;
pub const SG_DXFER_TO_DEV: i32 = -2;
pub const SG_DXFER_FROM_DEV: i32 = -3;
pub const SG_DXFER_TO_FROM_DEV: i32 = -4;

pub const SG_INFO_OK: u32 = 0x0;
pub const SG_INFO_CHECK: u32 = 0x1;
pub const DRIVER_SENSE: u16 = 0x08;
pub const SG_VERSION_NUM: i32 = 30536;
pub const SG_DEF_RESERVED_SIZE: i32 = 8 * 4096;

#[cfg(not(test))]
const SG_MAX_DXFER_LEN: usize = 4 * 1024 * 1024;
#[cfg(not(test))]
const SG_MAX_IOV: usize = 256;

pub mod ioc {
    pub const SG_EMULATED_HOST: u32 = 0x2203;
    pub const SG_GET_RESERVED_SIZE: u32 = 0x2272;
    pub const SG_SET_RESERVED_SIZE: u32 = 0x2275;
    pub const SG_GET_SCSI_ID: u32 = 0x2276;
    pub const SG_GET_SG_TABLESIZE: u32 = 0x227F;
    pub const SG_GET_VERSION_NUM: u32 = 0x2282;
    pub const SG_IO: u32 = 0x2285;
    pub const SG_GET_ACCESS_COUNT: u32 = 0x2289;
}

/// Scatter-gather element (Linux `struct sg_iovec`, 16 bytes on 64-bit).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SgIovec {
    pub iov_base: u64,
    pub iov_len: u64,
}

/// Synchronous SCSI passthrough header (Linux `struct sg_io_hdr`, 88 bytes on 64-bit).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SgIoHdr {
    pub interface_id: i32,
    pub dxfer_direction: i32,
    pub cmd_len: u8,
    pub mx_sb_len: u8,
    pub iovec_count: u16,
    pub dxfer_len: u32,
    pub dxferp: u64,
    pub cmdp: u64,
    pub sbp: u64,
    pub timeout: u32,
    pub flags: u32,
    pub pack_id: i32,
    pub _pad0: u32,
    pub usr_ptr: u64,
    pub status: u8,
    pub masked_status: u8,
    pub msg_status: u8,
    pub sb_len_wr: u8,
    pub host_status: u16,
    pub driver_status: u16,
    pub resid: i32,
    pub duration: u32,
    pub info: u32,
    pub _pad1: u32,
}

/// Device coordinates returned by `SG_GET_SCSI_ID` (Linux `struct sg_scsi_id`, 32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SgScsiId {
    pub host_no: i32,
    pub channel: i32,
    pub scsi_id: i32,
    pub lun: i32,
    pub scsi_type: i32,
    pub h_cmd_per_lun: i16,
    pub d_queue_depth: i16,
    pub unused: [i32; 2],
}

#[cfg(not(test))]
// SAFETY: `SgIovec` is `#[repr(C)]` with no padding and all bit patterns valid.
unsafe impl Pod for SgIovec {}
#[cfg(not(test))]
// SAFETY: `SgIoHdr` is `#[repr(C)]` with explicit padding fields and all bit patterns valid.
unsafe impl Pod for SgIoHdr {}
#[cfg(not(test))]
// SAFETY: `SgScsiId` is `#[repr(C)]` with no padding and all bit patterns valid.
unsafe impl Pod for SgScsiId {}

#[cfg(not(test))]
pub(crate) fn scsi_ioctl(sdev: &ScsiDevice, filter: Filter, cmd: u32, arg: u64) -> ModResult<i64> {
    match cmd {
        ioc::SG_IO => do_sg_io(sdev, filter, arg),
        ioc::SG_GET_VERSION_NUM => ioctl_read(arg, || Ok(SG_VERSION_NUM)),
        ioc::SG_GET_SCSI_ID => ioctl_read(arg, || Ok(fill_scsi_id(sdev))),
        ioc::SG_GET_SG_TABLESIZE => ioctl_read(arg, || Ok(i32::from(sdev.host().sg_tablesize()))),
        ioc::SG_GET_RESERVED_SIZE => ioctl_read(arg, || Ok(SG_DEF_RESERVED_SIZE)),
        ioc::SG_SET_RESERVED_SIZE => ioctl_write::<i32>(arg, |_| Ok(())),
        ioc::SG_EMULATED_HOST => ioctl_read(arg, || Ok(0i32)),
        ioc::SG_GET_ACCESS_COUNT => ioctl_read(arg, || Ok(1i32)),
        _ => Err(ENOTTY),
    }
}

#[cfg(not(test))]
fn fill_scsi_id(sdev: &ScsiDevice) -> SgScsiId {
    SgScsiId {
        host_no: sdev.host_no() as i32,
        channel: sdev.channel as i32,
        scsi_id: sdev.id as i32,
        lun: sdev.lun as i32,
        scsi_type: i32::from(sdev.dev_type),
        h_cmd_per_lun: sdev.host().cmd_per_lun(),
        d_queue_depth: sdev.queue_depth() as i16,
        unused: [0, 0],
    }
}

#[cfg(not(test))]
fn do_sg_io(sdev: &ScsiDevice, filter: Filter, arg: u64) -> ModResult<i64> {
    let mut hdr: SgIoHdr = copy_val_from_user(arg)?;

    if hdr.interface_id != SG_INTERFACE_ID_ORIG {
        return Err(EINVAL);
    }
    if hdr.cmd_len > 16 {
        return Err(EINVAL);
    }
    if hdr.cmd_len < 6 {
        return Err(EMSGSIZE);
    }
    if hdr.cmdp == 0 {
        return Err(EFAULT);
    }

    let (direction, copy_in, copy_out) = match hdr.dxfer_direction {
        SG_DXFER_NONE => (SCSI_DIR_NONE, false, false),
        SG_DXFER_TO_DEV => (SCSI_DIR_TO_DEV, true, false),
        SG_DXFER_FROM_DEV => (SCSI_DIR_FROM_DEV, false, true),
        SG_DXFER_TO_FROM_DEV => (SCSI_DIR_FROM_DEV, true, true),
        _ => return Err(EINVAL),
    };

    let mut raw_cdb = [0u8; 16];
    copy_from_user(&mut raw_cdb[..usize::from(hdr.cmd_len)], hdr.cmdp)?;
    if !filter.passes(&raw_cdb) {
        return Err(EPERM);
    }
    let cdb = Cdb::from_slice(&raw_cdb[..usize::from(hdr.cmd_len)]).ok_or(EINVAL)?;

    let dxfer_len = hdr.dxfer_len as usize;
    if dxfer_len > SG_MAX_DXFER_LEN {
        return Err(ENOMEM);
    }

    let mut iovs: Vec<SgIovec> = Vec::new();
    let mut kbuf: Vec<u8> = if direction != SCSI_DIR_NONE && dxfer_len > 0 {
        try_vec(dxfer_len, 0u8)?
    } else {
        Vec::new()
    };

    if direction != SCSI_DIR_NONE && dxfer_len > 0 {
        if hdr.iovec_count > 0 {
            let cnt = usize::from(hdr.iovec_count);
            if cnt > SG_MAX_IOV {
                return Err(EINVAL);
            }
            if hdr.dxferp == 0 {
                return Err(EFAULT);
            }
            iovs.try_reserve_exact(cnt).map_err(|_| ENOMEM)?;
            let mut total: usize = 0;
            for i in 0..cnt {
                let addr = hdr
                    .dxferp
                    .checked_add((i * core::mem::size_of::<SgIovec>()) as u64)
                    .ok_or(EFAULT)?;
                let iov: SgIovec = copy_val_from_user(addr)?;
                total = total.saturating_add(iov.iov_len as usize);
                iovs.push(iov);
            }
            if total < dxfer_len {
                return Err(EINVAL);
            }
            if copy_in {
                let mut off = 0usize;
                for iov in &iovs {
                    if off >= dxfer_len {
                        break;
                    }
                    let take = (iov.iov_len as usize).min(dxfer_len - off);
                    if take > 0 {
                        if iov.iov_base == 0 {
                            return Err(EFAULT);
                        }
                        copy_from_user(&mut kbuf[off..off + take], iov.iov_base)?;
                        off += take;
                    }
                }
            }
        } else {
            if hdr.dxferp == 0 {
                return Err(EFAULT);
            }
            if copy_in {
                copy_from_user(&mut kbuf, hdr.dxferp)?;
            }
        }
    }

    let timeout_ms = if hdr.timeout == 0 {
        sdev.timeout_secs().saturating_mul(1000)
    } else {
        hdr.timeout
    };

    let cmd = match direction {
        SCSI_DIR_NONE => ScsiCmd::no_data(cdb, timeout_ms),
        SCSI_DIR_FROM_DEV => ScsiCmd::read(cdb, &mut kbuf, timeout_ms),
        _ => ScsiCmd::write(cdb, &kbuf, timeout_ms),
    };

    let start_ns = monotonic_ns();
    let result = sdev.execute_cmd(&cmd, CmdClass::Normal);
    let elapsed_ms = ((monotonic_ns().saturating_sub(start_ns)) / 1_000_000) as u32;

    let comp = match result {
        Ok(c) => c,
        Err(e) if e == ENODEV => return Err(ENODEV),
        Err(e) if e == ENOMEM => return Err(ENOMEM),
        Err(e) if e == hk_mod::err::ETIMEDOUT => HkScsiCompletion {
            host_status: host_status::DID_TIME_OUT,
            ..HkScsiCompletion::default()
        },
        Err(_) => HkScsiCompletion {
            host_status: host_status::DID_ERROR,
            ..HkScsiCompletion::default()
        },
    };

    let transferred = comp.transferred.min(kbuf.len());
    if copy_out && transferred > 0 {
        if hdr.iovec_count > 0 {
            let mut off = 0usize;
            for iov in &iovs {
                if off >= transferred {
                    break;
                }
                let take = (iov.iov_len as usize).min(transferred - off);
                if take > 0 {
                    if iov.iov_base == 0 {
                        return Err(EFAULT);
                    }
                    copy_to_user(iov.iov_base, &kbuf[off..off + take])?;
                    off += take;
                }
            }
        } else {
            copy_to_user(hdr.dxferp, &kbuf[..transferred])?;
        }
    }

    let sense_len = (comp.sense_len as usize).min(comp.sense.len());
    let sb_len_wr = if sense_len > 0 && hdr.mx_sb_len > 0 && hdr.sbp != 0 {
        let n = sense_len.min(usize::from(hdr.mx_sb_len));
        copy_to_user(hdr.sbp, &comp.sense[..n])?;
        n as u8
    } else {
        0
    };

    hdr.status = comp.sam_status;
    hdr.masked_status = (comp.sam_status >> 1) & 0x7f;
    hdr.msg_status = 0;
    hdr.sb_len_wr = sb_len_wr;
    hdr.host_status = comp.host_status;
    hdr.driver_status = if sense_len > 0 { DRIVER_SENSE } else { 0 };
    let effective_len = if direction == SCSI_DIR_NONE {
        0
    } else {
        dxfer_len
    };
    hdr.resid = (effective_len as i32).saturating_sub(transferred as i32);
    hdr.duration = elapsed_ms;
    hdr.info = if hdr.status != 0 || hdr.host_status != 0 || hdr.driver_status != 0 {
        SG_INFO_CHECK
    } else {
        SG_INFO_OK
    };
    hdr._pad0 = 0;
    hdr._pad1 = 0;

    copy_val_to_user(arg, &hdr)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    #[test]
    fn sg_abi_layouts() {
        assert_eq!(size_of::<SgIovec>(), 16);
        assert_eq!(size_of::<SgScsiId>(), 32);
        assert_eq!(size_of::<SgIoHdr>(), 88);
        assert_eq!(offset_of!(SgIoHdr, interface_id), 0);
        assert_eq!(offset_of!(SgIoHdr, dxfer_direction), 4);
        assert_eq!(offset_of!(SgIoHdr, cmd_len), 8);
        assert_eq!(offset_of!(SgIoHdr, mx_sb_len), 9);
        assert_eq!(offset_of!(SgIoHdr, iovec_count), 10);
        assert_eq!(offset_of!(SgIoHdr, dxfer_len), 12);
        assert_eq!(offset_of!(SgIoHdr, dxferp), 16);
        assert_eq!(offset_of!(SgIoHdr, cmdp), 24);
        assert_eq!(offset_of!(SgIoHdr, sbp), 32);
        assert_eq!(offset_of!(SgIoHdr, timeout), 40);
        assert_eq!(offset_of!(SgIoHdr, flags), 44);
        assert_eq!(offset_of!(SgIoHdr, pack_id), 48);
        assert_eq!(offset_of!(SgIoHdr, usr_ptr), 56);
        assert_eq!(offset_of!(SgIoHdr, status), 64);
        assert_eq!(offset_of!(SgIoHdr, host_status), 68);
        assert_eq!(offset_of!(SgIoHdr, driver_status), 70);
        assert_eq!(offset_of!(SgIoHdr, resid), 72);
        assert_eq!(offset_of!(SgIoHdr, duration), 76);
        assert_eq!(offset_of!(SgIoHdr, info), 80);
    }
}
