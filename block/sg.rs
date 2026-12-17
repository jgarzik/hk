//! SCSI Generic (`sg`) Character Driver and `SG_IO` Passthrough
//! (Linux `drivers/scsi/sg.c`, `block/scsi_ioctl.c`, `include/scsi/sg.h`)
//!
//! Attaches a character device `/dev/sgN` (major 21, `/sys/class/scsi_generic/sgN`)
//! and `generic` symlink to every [`ScsiDevice`] discovered by the SCSI midlayer,
//! and exposes the shared [`scsi_ioctl`] / [`sd_ioctl`] handlers so `SG_IO`,
//! `SG_GET_VERSION_NUM`, `SG_GET_SCSI_ID`, and `SG_GET_SG_TABLESIZE` work on
//! both `/dev/sgN` and `/dev/sdX`.

use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, Ordering};

use crate::base::{Device, DeviceInfo, device_create};
use crate::fs::File;
use crate::fs::chardev::{
    CharDevice, DevId, major as chr_major, register_chardev, unregister_chardev,
};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::time::monotonic_ns;
use crate::uaccess::{
    copy_from_user, copy_to_user, copy_val_from_user, copy_val_to_user, ioctl_read, ioctl_write,
};
use crate::util::error::KernelError;
use crate::util::ida::Ida;
use crate::util::kalloc::try_arc;
use crate::util::kmem::try_vec;

use super::blkdev::Disk;
use super::scsi::{Cdb, DataDirection, ScsiCommand, ScsiError, host_status};
use super::scsi_midlayer::{
    SCSI_GENERIC_CLASS, ScsiDevice, SgAttachment, SgFactory, register_sg_factory,
};

// ============================================================================
// Linux `include/scsi/sg.h` ABI constants and structures
// ============================================================================

/// `sg_io_hdr_t::interface_id` required value (`'S'`)
pub const SG_INTERFACE_ID_ORIG: i32 = b'S' as i32;

/// Data transfer directions (`sg_io_hdr_t::dxfer_direction`)
pub const SG_DXFER_NONE: i32 = -1;
pub const SG_DXFER_TO_DEV: i32 = -2;
pub const SG_DXFER_FROM_DEV: i32 = -3;
pub const SG_DXFER_TO_FROM_DEV: i32 = -4;

/// `sg_io_hdr_t::info` flags
pub const SG_INFO_OK: u32 = 0x0;
pub const SG_INFO_CHECK: u32 = 0x1;

/// Obsolete `DRIVER_SENSE` bit still set by Linux `sg` / `scsi_ioctl`
pub const DRIVER_SENSE: u16 = 0x08;

/// Reported `sg` driver version (`3.5.36`)
pub const SG_VERSION_NUM: i32 = 30536;

/// Default reserved buffer size (`SG_DEF_RESERVED_SIZE = 8 * 4096`)
pub const SG_DEF_RESERVED_SIZE: i32 = 8 * 4096;

/// Default command timeout in `USER_HZ` (100 Hz) jiffies: 60 seconds
const SG_DEFAULT_TIMEOUT_USER_HZ: i32 = 60 * 100;

/// Cap single `SG_IO` data transfer at 4 MiB
const SG_MAX_DXFER_LEN: usize = 4 * 1024 * 1024;

/// Cap scatter-gather iovec entries per `SG_IO`
const SG_MAX_IOV: usize = 256;

/// `sg` ioctl command numbers (Linux `include/scsi/sg.h`)
pub mod ioc {
    pub const SG_SET_TIMEOUT: u32 = 0x2201;
    pub const SG_GET_TIMEOUT: u32 = 0x2202;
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

crate::pod!(
    SgIovec { iov_base, iov_len };
    SgIoHdr {
        interface_id, dxfer_direction, cmd_len, mx_sb_len, iovec_count,
        dxfer_len, dxferp, cmdp, sbp, timeout, flags, pack_id, _pad0,
        usr_ptr, status, masked_status, msg_status, sb_len_wr,
        host_status, driver_status, resid, duration, info, _pad1,
    };
    SgScsiId {
        host_no, channel, scsi_id, lun, scsi_type,
        h_cmd_per_lun, d_queue_depth, unused,
    };
);

// ============================================================================
// Shared `SG_IO` and SCSI ioctl implementation (/dev/sgN and /dev/sdX)
// ============================================================================

/// Execute `SG_IO` on `sdev` (Linux `sg_io` / `blk_fill_sghdr_rq`).
fn do_sg_io(sdev: &ScsiDevice, arg: u64) -> Result<i64, KernelError> {
    let mut hdr: SgIoHdr = copy_val_from_user(arg)?;

    if hdr.interface_id != SG_INTERFACE_ID_ORIG {
        return Err(KernelError::InvalidArgument);
    }
    if hdr.cmd_len == 0 || hdr.cmd_len > 16 {
        return Err(KernelError::InvalidArgument);
    }
    if hdr.cmdp == 0 {
        return Err(KernelError::BadAddress);
    }

    let (direction, copy_in, copy_out) = match hdr.dxfer_direction {
        SG_DXFER_NONE => (DataDirection::None, false, false),
        SG_DXFER_TO_DEV => (DataDirection::ToDevice, true, false),
        SG_DXFER_FROM_DEV => (DataDirection::FromDevice, false, true),
        SG_DXFER_TO_FROM_DEV => (DataDirection::FromDevice, true, true),
        _ => return Err(KernelError::InvalidArgument),
    };

    let mut raw_cdb = [0u8; 16];
    copy_from_user(
        &mut raw_cdb[..usize::from(hdr.cmd_len)],
        hdr.cmdp,
        usize::from(hdr.cmd_len),
    )?;
    let cdb = Cdb::from_slice(&raw_cdb[..usize::from(hdr.cmd_len)])
        .ok_or(KernelError::InvalidArgument)?;

    // Gather scatter-gather iovecs or flat user buffer into a contiguous DMA-safe
    // heap buffer.
    let dxfer_len = hdr.dxfer_len as usize;
    if dxfer_len > SG_MAX_DXFER_LEN {
        return Err(KernelError::OutOfMemory);
    }

    let mut iovs: Vec<SgIovec> = Vec::new();
    let mut kbuf: Vec<u8> = if direction != DataDirection::None && dxfer_len > 0 {
        try_vec(dxfer_len, 0u8)?
    } else {
        Vec::new()
    };

    if direction != DataDirection::None && dxfer_len > 0 {
        if hdr.iovec_count > 0 {
            let cnt = usize::from(hdr.iovec_count);
            if cnt > SG_MAX_IOV {
                return Err(KernelError::InvalidArgument);
            }
            if hdr.dxferp == 0 {
                return Err(KernelError::BadAddress);
            }
            iovs.try_reserve_exact(cnt)
                .map_err(|_| KernelError::OutOfMemory)?;
            let mut total: usize = 0;
            for i in 0..cnt {
                let addr = hdr
                    .dxferp
                    .checked_add((i * core::mem::size_of::<SgIovec>()) as u64)
                    .ok_or(KernelError::BadAddress)?;
                let iov: SgIovec = copy_val_from_user(addr)?;
                total = total.saturating_add(iov.iov_len as usize);
                iovs.push(iov);
            }
            if total < dxfer_len {
                return Err(KernelError::InvalidArgument);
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
                            return Err(KernelError::BadAddress);
                        }
                        copy_from_user(&mut kbuf[off..off + take], iov.iov_base, take)?;
                        off += take;
                    }
                }
            }
        } else {
            if hdr.dxferp == 0 {
                return Err(KernelError::BadAddress);
            }
            if copy_in {
                copy_from_user(&mut kbuf, hdr.dxferp, dxfer_len)?;
            }
        }
    }

    let timeout_ms = if hdr.timeout == 0 {
        sdev.timeout_secs().saturating_mul(1000)
    } else {
        hdr.timeout
    };

    let cmd = match direction {
        DataDirection::None => ScsiCommand::no_data(cdb, timeout_ms),
        DataDirection::FromDevice => {
            ScsiCommand::read(cdb, kbuf.as_mut_ptr(), kbuf.len(), timeout_ms)
        }
        DataDirection::ToDevice => {
            ScsiCommand::write(cdb, kbuf.as_mut_ptr(), kbuf.len(), timeout_ms)
        }
    };

    let start_ns = monotonic_ns();
    let result = sdev.execute_cmd(&cmd);
    let elapsed_ms = ((monotonic_ns().saturating_sub(start_ns)) / 1_000_000) as u32;

    let comp = match result {
        Ok(c) => c,
        Err(ScsiError::NoDevice) => return Err(KernelError::NoDevice),
        Err(ScsiError::NoMemory) => return Err(KernelError::OutOfMemory),
        Err(ScsiError::Timeout) => super::scsi::ScsiCompletion {
            transferred: 0,
            sam_status: 0,
            host_status: host_status::DID_TIME_OUT,
            sense: Default::default(),
        },
        Err(_) => super::scsi::ScsiCompletion {
            transferred: 0,
            sam_status: 0,
            host_status: host_status::DID_ERROR,
            sense: Default::default(),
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
                        return Err(KernelError::BadAddress);
                    }
                    copy_to_user(iov.iov_base, &kbuf[off..off + take])?;
                    off += take;
                }
            }
        } else {
            copy_to_user(hdr.dxferp, &kbuf[..transferred])?;
        }
    }

    let sb_len_wr = if comp.sense.len > 0 && hdr.mx_sb_len > 0 && hdr.sbp != 0 {
        let n = comp.sense.len.min(usize::from(hdr.mx_sb_len));
        copy_to_user(hdr.sbp, &comp.sense.buf[..n])?;
        n as u8
    } else {
        0
    };

    hdr.status = comp.sam_status;
    hdr.masked_status = (comp.sam_status >> 1) & 0x7f;
    hdr.msg_status = 0;
    hdr.sb_len_wr = sb_len_wr;
    hdr.host_status = comp.host_status;
    hdr.driver_status = if comp.sense.len > 0 { DRIVER_SENSE } else { 0 };
    let effective_len = if direction == DataDirection::None {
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

/// Shared SCSI ioctls (`SG_IO`, `SG_GET_VERSION_NUM`, `SG_GET_SCSI_ID`,
/// `SG_GET_SG_TABLESIZE`, etc.).
pub fn scsi_ioctl(sdev: &ScsiDevice, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    match cmd {
        ioc::SG_IO => do_sg_io(sdev, arg),
        ioc::SG_GET_VERSION_NUM => ioctl_read(arg, || Ok(SG_VERSION_NUM)),
        ioc::SG_GET_SCSI_ID => ioctl_read(arg, || Ok(fill_scsi_id(sdev))),
        ioc::SG_GET_SG_TABLESIZE => ioctl_read(arg, || Ok(i32::from(sdev.host().sg_tablesize()))),
        ioc::SG_GET_RESERVED_SIZE => ioctl_read(arg, || Ok(SG_DEF_RESERVED_SIZE)),
        ioc::SG_SET_RESERVED_SIZE => ioctl_write::<i32>(arg, |_| Ok(())),
        ioc::SG_EMULATED_HOST => ioctl_read(arg, || Ok(0i32)),
        ioc::SG_GET_ACCESS_COUNT => ioctl_read(arg, || Ok(1i32)),
        _ => Err(KernelError::NotTty),
    }
}

/// Block device ioctl callback installed on `sd` disks (`Disk.ioctl`, Linux
/// `sd_ioctl` -> `scsi_ioctl`).
pub fn sd_ioctl(disk: &Disk, cmd: u32, arg: u64) -> Result<i64, KernelError> {
    let sdev = disk
        .private
        .get()
        .and_then(|p| p.downcast_ref::<Arc<ScsiDevice>>())
        .ok_or(KernelError::NotTty)?;
    scsi_ioctl(sdev, cmd, arg)
}

// ============================================================================
// `/dev/sgN` character driver (major 21) and `SgFactory` registration
// ============================================================================

/// Minor number allocator for `/dev/sg0`, `/dev/sg1`, ... (Linux `sg_index_idr`).
static SG_INDEX: Ida = Ida::new();
const SG_MAX_DEVS: u32 = 256;

struct SgIndex(u32);

impl SgIndex {
    fn alloc() -> Result<Self, KernelError> {
        let i = SG_INDEX.alloc();
        if i >= SG_MAX_DEVS {
            SG_INDEX.free(i);
            return Err(KernelError::NoSpace);
        }
        Ok(Self(i))
    }
}

impl Drop for SgIndex {
    fn drop(&mut self) {
        SG_INDEX.free(self.0);
    }
}

/// Character device backing one `/dev/sgN` node.
struct SgCharDev {
    name: alloc::string::String,
    sdev: Arc<ScsiDevice>,
    timeout_user_hz: AtomicI32,
}

impl CharDevice for SgCharDev {
    fn name(&self) -> &str {
        &self.name
    }

    fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn write(&self, _file: &File, _from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn ioctl(&self, _file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        if !self.sdev.accepts_io() {
            return Err(KernelError::NoDevice);
        }
        match cmd {
            ioc::SG_GET_TIMEOUT => Ok(i64::from(self.timeout_user_hz.load(Ordering::Acquire))),
            ioc::SG_SET_TIMEOUT => ioctl_write::<i32>(arg, |val| {
                if val < 0 {
                    return Err(KernelError::InvalidArgument);
                }
                self.timeout_user_hz.store(val, Ordering::Release);
                Ok(())
            }),
            _ => scsi_ioctl(&self.sdev, cmd, arg),
        }
    }
}

/// Attachment owned by a [`ScsiDevice`] (Linux `Sg_device`).
struct SgDevice {
    _index: SgIndex,
    devt: DevId,
    cls_dev: Arc<Device>,
    sdev: Arc<ScsiDevice>,
}

impl SgAttachment for SgDevice {
    fn remove(&self) {
        if let Some(gd) = self.sdev.gendev() {
            gd.kobj().remove_child(b"generic");
        }
        self.cls_dev.del();
        unregister_chardev(self.devt);
    }
}

struct SgDriverFactory;

impl SgFactory for SgDriverFactory {
    fn attach(&self, sdev: &Arc<ScsiDevice>) -> Result<Arc<dyn SgAttachment>, KernelError> {
        let index = SgIndex::alloc()?;
        let minor = index.0 as u16;
        let devt = DevId::new(chr_major::SCSI_GENERIC, minor);
        let name = format!("sg{}", index.0);

        let cdev = try_arc(SgCharDev {
            name: name.clone(),
            sdev: sdev.clone(),
            timeout_user_hz: AtomicI32::new(SG_DEFAULT_TIMEOUT_USER_HZ),
        })?;
        register_chardev(devt, cdev)?;

        let parent = sdev.gendev();
        let cls_dev = match device_create(DeviceInfo {
            name,
            parent: parent.as_ref(),
            class: Some(&SCSI_GENERIC_CLASS),
            devt: Some(devt),
            data: Some(sdev.clone()),
            ..Default::default()
        }) {
            Ok(d) => d,
            Err(e) => {
                unregister_chardev(devt);
                return Err(e);
            }
        };

        if let Some(gd) = parent.as_ref() {
            let _ = gd.kobj().create_link(b"generic", cls_dev.kobj());
        }

        match try_arc(SgDevice {
            _index: index,
            devt,
            cls_dev: cls_dev.clone(),
            sdev: sdev.clone(),
        }) {
            Ok(sg) => Ok(sg),
            Err(e) => {
                if let Some(gd) = parent.as_ref() {
                    gd.kobj().remove_child(b"generic");
                }
                cls_dev.del();
                unregister_chardev(devt);
                Err(e)
            }
        }
    }
}

static SG_FACTORY_IMPL: SgDriverFactory = SgDriverFactory;

/// Initialize the `sg` driver and register its class-interface hook with the
/// SCSI midlayer (Linux `init_sg`).
pub fn sg_init() {
    register_sg_factory(&SG_FACTORY_IMPL);
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    /// Verify exact 64-bit Linux ABI sizes and field offsets for `sg_io_hdr_t`,
    /// `sg_scsi_id_t`, and `sg_iovec_t`.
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
        assert_eq!(offset_of!(SgIoHdr, masked_status), 65);
        assert_eq!(offset_of!(SgIoHdr, msg_status), 66);
        assert_eq!(offset_of!(SgIoHdr, sb_len_wr), 67);
        assert_eq!(offset_of!(SgIoHdr, host_status), 68);
        assert_eq!(offset_of!(SgIoHdr, driver_status), 70);
        assert_eq!(offset_of!(SgIoHdr, resid), 72);
        assert_eq!(offset_of!(SgIoHdr, duration), 76);
        assert_eq!(offset_of!(SgIoHdr, info), 80);
    }
}
