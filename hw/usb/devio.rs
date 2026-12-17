//! Userspace USB Device I/O (`usbfs`, Linux `drivers/usb/core/devio.c`)
//!
//! Exposes every `usb_device` as a character device at `/dev/bus/usb/BBB/DDD`
//! (char major 189, minor `(busnum - 1) * 128 + (devnum - 1)`):
//! - `read()` / `llseek()`: streams the 18-byte device descriptor followed by
//!   the active configuration descriptor bytes (for `lsusb`, libusb).
//! - Sync ioctls: `USBDEVFS_CONTROL`, `USBDEVFS_BULK`, `USBDEVFS_RESETEP`,
//!   `USBDEVFS_CLEAR_HALT`, `USBDEVFS_SETINTERFACE`, `USBDEVFS_SETCONFIGURATION`,
//!   `USBDEVFS_GETDRIVER`, `USBDEVFS_CLAIMINTERFACE`, `USBDEVFS_RELEASEINTERFACE`,
//!   `USBDEVFS_DISCONNECT_CLAIM`, `USBDEVFS_IOCTL` (`DISCONNECT`/`CONNECT`),
//!   `USBDEVFS_CONNECTINFO`, `USBDEVFS_RESET`, `USBDEVFS_GET_CAPABILITIES`,
//!   `USBDEVFS_GET_SPEED`.
//! - Async URB backend (libusb): `USBDEVFS_SUBMITURB`, `USBDEVFS_REAPURB`,
//!   `USBDEVFS_REAPURBNDELAY`, `USBDEVFS_DISCARDURB`, and `poll()`
//!   (`POLLOUT|POLLWRNORM` when completed URBs are queued; `POLLHUP|POLLERR` on
//!   disconnect).
//!
//! ## Locking (doc/LOCKING.md 3.10, USB Subsystem)
//!
//! - `UsbDevState.async_state` (`IrqSpinlock<AsyncState>`, Linux `ps->lock`):
//!   leaf protecting the intrusive `ArcList`s `pending` and `completed`; never
//!   allocates or sleeps under it. Taken from `usb_bh` completion callbacks and
//!   syscall threads; `ps.wait.wake_all()` runs after dropping it.
//! - `UsbDevState.ifclaimed` (`sync::Mutex<u64>`): serializes interface
//!   claim/release on one open fd. Never held across `device_release_driver`
//!   or `driver_probe_device`.
//! - `UsbDevNode.open_files` (`sync::Mutex<Vec<Weak<UsbDevState>>>`, Linux
//!   `udev->filelist` under `usbfs_mutex`): tracks live fds for disconnect
//!   cancellation and wakeup.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use crate::base::dd::{device_attach, device_release_driver, driver_probe_device};
use crate::base::{Bound, DevNode, Device, Driver};
use crate::fs::File;
use crate::fs::chardev::{
    CharDevice, DevId, major as chr_major, register_chardev, unregister_chardev,
};
use crate::fs::file::{FileOps, RwFlags, generic_llseek};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::{POLLERR, POLLHUP, POLLOUT, POLLWRNORM, PollTable};
use crate::sync::spin::Mutex as SpinMutex;
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{IrqSpinlock, Mutex, RwSem};
use crate::uaccess::{
    copy_from_user, copy_to_user, copy_val_from_user, copy_val_to_user, ioctl_read, ioctl_write,
};
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};
use crate::util::kmem::try_vec;
use crate::util::list::{ArcList, Link};

use super::driver::UsbIds;
use super::message::{clear_halt, usb_bulk_msg_len, usb_control_msg};
use super::urb::{Pipe, Urb, usb_kill_urb, usb_poison_urb, usb_submit_urb, usb_unlink_urb};
use super::usbcore::{USB_BUS, UsbDevNode};
use super::{SetupPacket, UsbError, UsbSpeed, descriptor_type};

// ============================================================================
// Linux `include/uapi/linux/usbdevice_fs.h` ABI Constants and Structs
// ============================================================================

/// Max transfer buffer accepted for a single sync/async usbfs transfer (256 KiB)
const USBFS_MAX_XFER_LEN: usize = 256 * 1024;

pub const USBDEVFS_MAXDRIVERNAME: usize = 255;

pub const USBDEVFS_URB_TYPE_ISO: u8 = 0;
pub const USBDEVFS_URB_TYPE_INTERRUPT: u8 = 1;
pub const USBDEVFS_URB_TYPE_CONTROL: u8 = 2;
pub const USBDEVFS_URB_TYPE_BULK: u8 = 3;

pub const USBDEVFS_CAP_NO_PACKET_SIZE_LIM: u32 = 0x04;
pub const USBDEVFS_CAP_REAP_AFTER_DISCONNECT: u32 = 0x10;

pub const USBDEVFS_DISCONNECT_CLAIM_IF_DRIVER: u32 = 0x01;
pub const USBDEVFS_DISCONNECT_CLAIM_EXCEPT_DRIVER: u32 = 0x02;

/// Linux `enum usb_device_speed` (`include/uapi/linux/usb/ch9.h`)
fn linux_usb_speed(s: UsbSpeed) -> i64 {
    match s {
        UsbSpeed::Low => 1,
        UsbSpeed::Full => 2,
        UsbSpeed::High => 3,
        UsbSpeed::Super => 5,
        UsbSpeed::SuperPlus => 6,
    }
}

/// 64-bit Linux `usbdevice_fs.h` ioctl command codes
pub mod ioc {
    pub const USBDEVFS_CONTROL: u32 = 0xC018_5500;
    pub const USBDEVFS_BULK: u32 = 0xC018_5502;
    pub const USBDEVFS_RESETEP: u32 = 0x8004_5503;
    pub const USBDEVFS_SETINTERFACE: u32 = 0x8008_5504;
    pub const USBDEVFS_SETCONFIGURATION: u32 = 0x8004_5505;
    pub const USBDEVFS_GETDRIVER: u32 = 0x4104_5508;
    pub const USBDEVFS_SUBMITURB: u32 = 0x8038_550A;
    pub const USBDEVFS_DISCARDURB: u32 = 0x0000_550B;
    pub const USBDEVFS_REAPURB: u32 = 0x4008_550C;
    pub const USBDEVFS_REAPURBNDELAY: u32 = 0x4008_550D;
    pub const USBDEVFS_CLAIMINTERFACE: u32 = 0x8004_550F;
    pub const USBDEVFS_RELEASEINTERFACE: u32 = 0x8004_5510;
    pub const USBDEVFS_CONNECTINFO: u32 = 0x4008_5511;
    pub const USBDEVFS_IOCTL: u32 = 0xC010_5512;
    pub const USBDEVFS_RESET: u32 = 0x0000_5514;
    pub const USBDEVFS_CLEAR_HALT: u32 = 0x8004_5515;
    pub const USBDEVFS_DISCONNECT: u32 = 0x0000_5516;
    pub const USBDEVFS_CONNECT: u32 = 0x0000_5517;
    pub const USBDEVFS_GET_CAPABILITIES: u32 = 0x8004_551A;
    pub const USBDEVFS_DISCONNECT_CLAIM: u32 = 0x8108_551B;
    pub const USBDEVFS_GET_SPEED: u32 = 0x0000_551F;
}

/// `struct usbdevfs_ctrltransfer` (24 bytes on 64-bit)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbdevfsCtrlTransfer {
    pub b_request_type: u8,
    pub b_request: u8,
    pub w_value: u16,
    pub w_index: u16,
    pub w_length: u16,
    pub timeout: u32,
    pub _pad: u32,
    pub data: u64,
}

/// `struct usbdevfs_bulktransfer` (24 bytes on 64-bit)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbdevfsBulkTransfer {
    pub ep: u32,
    pub len: u32,
    pub timeout: u32,
    pub _pad: u32,
    pub data: u64,
}

/// `struct usbdevfs_setinterface` (8 bytes)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbdevfsSetInterface {
    pub interface: u32,
    pub altsetting: u32,
}

/// `struct usbdevfs_getdriver` (260 bytes)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UsbdevfsGetDriver {
    pub interface: u32,
    pub driver: [u8; USBDEVFS_MAXDRIVERNAME + 1],
}

/// `struct usbdevfs_connectinfo` (8 bytes)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbdevfsConnectInfo {
    pub devnum: u32,
    pub slow: u8,
    pub _pad: [u8; 3],
}

/// `struct usbdevfs_urb` (56 bytes on 64-bit)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbdevfsUrb {
    pub urb_type: u8,
    pub endpoint: u8,
    pub _pad0: u16,
    pub status: i32,
    pub flags: u32,
    pub _pad1: u32,
    pub buffer: u64,
    pub buffer_length: i32,
    pub actual_length: i32,
    pub start_frame: i32,
    pub number_of_packets: u32,
    pub error_count: i32,
    pub signr: u32,
    pub usercontext: u64,
}

/// `struct usbdevfs_ioctl` (16 bytes on 64-bit)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbdevfsIoctl {
    pub ifno: i32,
    pub ioctl_code: i32,
    pub data: u64,
}

/// `struct usbdevfs_disconnect_claim` (264 bytes)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UsbdevfsDisconnectClaim {
    pub interface: u32,
    pub flags: u32,
    pub driver: [u8; USBDEVFS_MAXDRIVERNAME + 1],
}

crate::pod!(
    UsbdevfsCtrlTransfer { b_request_type, b_request, w_value, w_index, w_length, timeout, _pad, data };
    UsbdevfsBulkTransfer { ep, len, timeout, _pad, data };
    UsbdevfsSetInterface { interface, altsetting };
    UsbdevfsGetDriver { interface, driver };
    UsbdevfsConnectInfo { devnum, slow, _pad };
    UsbdevfsUrb {
        urb_type, endpoint, _pad0, status, flags, _pad1, buffer,
        buffer_length, actual_length, start_frame, number_of_packets,
        error_count, signr, usercontext,
    };
    UsbdevfsIoctl { ifno, ioctl_code, data };
    UsbdevfsDisconnectClaim { interface, flags, driver };
);

/// Convert `UsbError` to Linux negative errno for `usbdevfs_urb.status` and
/// sync ioctls (Linux `Documentation/driver-api/usb/error-codes.rst`).
fn usb_err_to_kernel(e: UsbError) -> KernelError {
    match e {
        UsbError::Stall => KernelError::BrokenPipe,
        UsbError::Timeout => KernelError::TimedOut,
        UsbError::Killed => KernelError::NotFound,
        UsbError::Unlinked => KernelError::ConnectionReset,
        UsbError::Shutdown => KernelError::Shutdown,
        UsbError::NoDevice => KernelError::NoDevice,
        UsbError::InvalidParam => KernelError::InvalidArgument,
        UsbError::NoResources => KernelError::OutOfMemory,
        UsbError::Overflow => KernelError::Overflow,
        UsbError::Busy => KernelError::Busy,
        _ => KernelError::Io,
    }
}

fn usb_err_to_neg_errno(e: UsbError) -> i32 {
    -usb_err_to_kernel(e).errno()
}

// ============================================================================
// `"usbfs"` pseudo-driver for claimed USB interfaces
// ============================================================================

/// Empty match table: `"usbfs"` never auto-probes, only explicitly bound by
/// `USBDEVFS_CLAIMINTERFACE` / `USBDEVFS_DISCONNECT_CLAIM`.
static USBFS_IDS: [super::driver::UsbDeviceId; 0] = [];

pub static USBFS_DRIVER: Driver = Driver::new(
    "usbfs",
    &USB_BUS,
    None,
    &UsbIds::Interface(&USBFS_IDS),
    usbfs_intf_probe,
);

struct BoundUsbfs {
    /// Owning open fd and claimed interface number; cleared on remove so
    /// `USBDEVFS_DISCONNECT` or device unplug clears `ps.ifclaimed` and no fd
    /// can ever release another fd's claim.
    owner: SpinMutex<Option<(Weak<UsbDevState>, u8)>>,
}

impl Bound for BoundUsbfs {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn remove(&self) {
        let prev = self.owner.lock().take();
        if let Some((weak, ifno)) = prev
            && ifno < 64
            && let Some(ps) = weak.upgrade()
        {
            *ps.ifclaimed.lock() &= !(1u64 << ifno);
        }
    }
}

fn usbfs_intf_probe(_dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError> {
    Ok(try_box(BoundUsbfs {
        owner: SpinMutex::new(None),
    })?)
}

fn is_usbfs_owned_by(idev: &Arc<Device>, ps: &Arc<UsbDevState>) -> bool {
    let Some(bound) = idev.drvdata() else {
        return false;
    };
    let Some(u) = bound.as_any().downcast_ref::<BoundUsbfs>() else {
        return false;
    };
    let g = u.owner.lock();
    g.as_ref()
        .and_then(|(w, _)| w.upgrade())
        .is_some_and(|owner| Arc::ptr_eq(&owner, ps))
}

fn set_usbfs_owner(idev: &Arc<Device>, ps: &Arc<UsbDevState>, ifno: u8) {
    if let Some(bound) = idev.drvdata()
        && let Some(u) = bound.as_any().downcast_ref::<BoundUsbfs>()
    {
        *u.owner.lock() = Some((Arc::downgrade(ps), ifno));
    }
}

// ============================================================================
// Root hub control request emulation (for `USBDEVFS_CONTROL` and async control)
// ============================================================================

fn root_hub_control(
    node: &UsbDevNode,
    setup: &SetupPacket,
    data: &mut [u8],
) -> Result<usize, UsbError> {
    // Standard GET_DESCRIPTOR (IN | Standard | Device)
    if setup.request_type == 0x80 && setup.request == 0x06 {
        let dtype = (setup.value >> 8) as u8;
        let src: &[u8] = match dtype {
            descriptor_type::DEVICE => &node.dev.raw_device_desc,
            descriptor_type::CONFIGURATION => &node.dev.raw_config_desc,
            _ => return Err(UsbError::Stall),
        };
        let n = src.len().min(data.len()).min(usize::from(setup.length));
        data[..n].copy_from_slice(&src[..n]);
        return Ok(n);
    }
    // Standard GET_STATUS (Device)
    if setup.request_type == 0x80 && setup.request == 0x00 && data.len() >= 2 {
        data[0] = 0x01; // Self-powered
        data[1] = 0x00;
        return Ok(2);
    }
    // Standard GET_CONFIGURATION
    if setup.request_type == 0x80 && setup.request == 0x08 && !data.is_empty() {
        data[0] = node.dev.config.value;
        return Ok(1);
    }
    // Hub Class GET_DESCRIPTOR (0x29 / 0x2A)
    if setup.request_type == 0xA0 && setup.request == 0x06 {
        let nports = node.maxchild.load(Ordering::Acquire);
        let dt = if node.dev.speed.is_super() {
            descriptor_type::SS_HUB
        } else {
            descriptor_type::HUB
        };
        let desc: [u8; 9] = [9, dt, nports, 0x09, 0x00, 10, 0, 0x00, 0xFF];
        let n = desc.len().min(data.len()).min(usize::from(setup.length));
        data[..n].copy_from_slice(&desc[..n]);
        return Ok(n);
    }
    Err(UsbError::Stall)
}

// ============================================================================
// Async URB queue and per-open `UsbDevState` (Linux `struct usb_dev_state`)
// ============================================================================

struct AsyncUrb {
    link: Link,
    user_urb_ptr: u64,
    user_buf_ptr: u64,
    is_in: bool,
    /// Present for hardware URBs; `None` for immediate root-hub control completions
    urb: spin::Once<Arc<Urb>>,
    /// Immediate response data (for root hub control URBs)
    rh_data: spin::Once<Vec<u8>>,
    status: AtomicI32,
    actual_length: AtomicU32,
}

crate::adapter!(AsyncLink, AsyncUrb, link);

struct AsyncState {
    pending: ArcList<AsyncLink>,
    completed: ArcList<AsyncLink>,
    disconnected: bool,
}

/// Per-open state of `/dev/bus/usb/BBB/DDD` (Linux `struct usb_dev_state`).
pub struct UsbDevState {
    node: Arc<UsbDevNode>,
    async_state: IrqSpinlock<AsyncState>,
    wait: WaitQueue,
    /// Bitmask of interface numbers claimed by this open fd
    ifclaimed: Mutex<u64>,
}

impl UsbDevState {
    fn is_disconnected(&self) -> bool {
        self.node.is_disconnected()
    }

    /// Called on device disconnect: mark disconnected under `async_state`,
    /// poison/cancel all pending URBs (blocking any concurrent submit), and
    /// wake sleepers.
    pub(super) fn notify_disconnect(&self) {
        self.async_state.lock().disconnected = true;
        let mut to_cancel: Vec<Arc<Urb>> = Vec::new();
        // Poison pending URBs cleanly one pass at a time without holding lock
        loop {
            let next_urb = {
                let st = self.async_state.lock();
                st.pending.iter().find_map(|a| {
                    a.urb
                        .get()
                        .cloned()
                        .filter(|u| !to_cancel.iter().any(|c| Arc::ptr_eq(c, u)))
                })
            };
            let Some(u) = next_urb else {
                break;
            };
            usb_poison_urb(&u);
            to_cancel.push(u);
        }
        self.wait.wake_all();
    }

    fn complete_async(&self, as_urb: &Arc<AsyncUrb>, status: i32, actual_len: usize) {
        as_urb.status.store(status, Ordering::Release);
        as_urb
            .actual_length
            .store(actual_len as u32, Ordering::Release);
        {
            let mut st = self.async_state.lock();
            if as_urb.link.is_linked() {
                // SAFETY: `as_urb.link` is exclusively linked on `st.pending`
                // until this callback moves it to `st.completed`.
                let item = unsafe { st.pending.remove(as_urb) };
                st.completed.push_back(item);
            }
        }
        self.wait.wake_all();
    }

    fn release_all_interfaces(self: &Arc<Self>) {
        let mask = {
            let mut c = self.ifclaimed.lock();
            core::mem::replace(&mut *c, 0)
        };
        if mask == 0 {
            return;
        }
        for ifno in 0..64u32 {
            if mask & (1u64 << ifno) != 0
                && let Some(idev) = self.node.find_interface(ifno as u8)
                && is_usbfs_owned_by(&idev, self)
            {
                device_release_driver(&idev);
            }
        }
    }

    fn cleanup_on_close(self: &Arc<Self>) {
        // Kill every still-pending URB (waits for its giveback completion)
        loop {
            let next = {
                let st = self.async_state.lock();
                st.pending.front().and_then(|a| a.urb.get().cloned())
            };
            let Some(u) = next else {
                break;
            };
            usb_kill_urb(&u);
        }
        // Drain completed list outside lock
        loop {
            let item = self.async_state.lock().completed.pop_front();
            let Some(item) = item else {
                break;
            };
            drop(item);
        }
        self.release_all_interfaces();
    }
}

// ============================================================================
// Sync & Async ioctl handlers
// ============================================================================

fn proc_control(ps: &UsbDevState, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() {
        return Err(KernelError::NoDevice);
    }
    let ctrl: UsbdevfsCtrlTransfer = copy_val_from_user(arg)?;
    let len = usize::from(ctrl.w_length);
    if len > USBFS_MAX_XFER_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let setup = SetupPacket {
        request_type: ctrl.b_request_type,
        request: ctrl.b_request,
        value: ctrl.w_value,
        index: ctrl.w_index,
        length: ctrl.w_length,
    };
    let mut kbuf = if len > 0 {
        if ctrl.data == 0 {
            return Err(KernelError::BadAddress);
        }
        try_vec(len, 0u8)?
    } else {
        Vec::new()
    };
    if !setup.is_in() && len > 0 {
        copy_from_user(&mut kbuf, ctrl.data, len)?;
    }
    let timeout_ms = if ctrl.timeout == 0 {
        5000
    } else {
        u64::from(ctrl.timeout)
    };
    let n = if ps.node.dev.slot_id == 0 {
        root_hub_control(&ps.node, &setup, &mut kbuf).map_err(usb_err_to_kernel)?
    } else {
        usb_control_msg(&ps.node.dev, &setup, &mut kbuf, timeout_ms).map_err(usb_err_to_kernel)?
    };
    if setup.is_in() && n > 0 {
        copy_to_user(ctrl.data, &kbuf[..n.min(len)])?;
    }
    Ok(n as i64)
}

/// Locate the interface owning non-zero endpoint `ep` and claim it for `ps`
/// (matching Linux `findintfep` + `checkintf`). Rejects EP0 (`EINVAL`) and
/// interfaces owned by another driver/fd (`EBUSY`).
fn claim_ep_interface(ps: &Arc<UsbDevState>, ep: u8) -> Result<(), KernelError> {
    if (ep & 0x0f) == 0 {
        return Err(KernelError::InvalidArgument);
    }
    let ifno = ps
        .node
        .dev
        .interfaces
        .iter()
        .find(|f| f.endpoints.iter().any(|e| e.address == ep))
        .map(|f| u32::from(f.number))
        .ok_or(KernelError::NotFound)?;
    claim_interface_num(ps, ifno)
}

fn proc_bulk(ps: &Arc<UsbDevState>, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() || ps.node.dev.slot_id == 0 {
        return Err(KernelError::NoDevice);
    }
    let bulk: UsbdevfsBulkTransfer = copy_val_from_user(arg)?;
    let len = bulk.len as usize;
    if len > USBFS_MAX_XFER_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let ep = bulk.ep as u8;
    claim_ep_interface(ps, ep)?;
    let is_in = (ep & 0x80) != 0;
    let pipe = if is_in {
        Pipe::bulk_in(ep)
    } else {
        Pipe::bulk_out(ep)
    };
    let mut kbuf = if len > 0 {
        if bulk.data == 0 {
            return Err(KernelError::BadAddress);
        }
        try_vec(len, 0u8)?
    } else {
        Vec::new()
    };
    if !is_in && len > 0 {
        copy_from_user(&mut kbuf, bulk.data, len)?;
    }
    let timeout_ms = if bulk.timeout == 0 {
        5000
    } else {
        u64::from(bulk.timeout)
    };
    let (res, n) = usb_bulk_msg_len(&ps.node.dev, pipe, &mut kbuf, timeout_ms);
    if is_in && n > 0 {
        copy_to_user(bulk.data, &kbuf[..n.min(len)])?;
    }
    res.map_err(usb_err_to_kernel)?;
    Ok(n as i64)
}

fn proc_clear_halt(ps: &Arc<UsbDevState>, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() || ps.node.dev.slot_id == 0 {
        return Err(KernelError::NoDevice);
    }
    ioctl_write::<u32>(arg, |ep| {
        let ep = ep as u8;
        claim_ep_interface(ps, ep)?;
        let pipe = if (ep & 0x80) != 0 {
            Pipe::bulk_in(ep)
        } else {
            Pipe::bulk_out(ep)
        };
        clear_halt(&ps.node.dev, pipe, 3000).map_err(usb_err_to_kernel)
    })
}

fn proc_resetep(ps: &Arc<UsbDevState>, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() || ps.node.dev.slot_id == 0 {
        return Err(KernelError::NoDevice);
    }
    ioctl_write::<u32>(arg, |ep| {
        let ep = ep as u8;
        claim_ep_interface(ps, ep)?;
        if let Some(hcd) = ps.node.dev.bus.get() {
            hcd.endpoint_reset(&ps.node.dev, ep);
        }
        Ok(())
    })
}

fn proc_setinterface(ps: &Arc<UsbDevState>, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() || ps.node.dev.slot_id == 0 {
        return Err(KernelError::NoDevice);
    }
    let si: UsbdevfsSetInterface = copy_val_from_user(arg)?;
    claim_interface_num(ps, si.interface)?;
    let alt = ps
        .node
        .dev
        .interfaces
        .iter()
        .find(|f| {
            u32::from(f.number) == si.interface && u32::from(f.alternate_setting) == si.altsetting
        })
        .ok_or(KernelError::InvalidArgument)?;
    if let Some(hcd) = ps.node.dev.bus.get() {
        hcd.configure_eps(ps.node.dev.slot_id, &alt.endpoints)
            .map_err(usb_err_to_kernel)?;
    }
    let setup = SetupPacket {
        request_type: 0x01, // OUT | Standard | Interface
        request: 0x0B,      // SET_INTERFACE
        value: si.altsetting as u16,
        index: si.interface as u16,
        length: 0,
    };
    usb_control_msg(&ps.node.dev, &setup, &mut [], 5000).map_err(usb_err_to_kernel)?;
    Ok(0)
}

fn proc_setconfiguration(ps: &UsbDevState, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() || ps.node.dev.slot_id == 0 {
        return Err(KernelError::NoDevice);
    }
    ioctl_write::<u32>(arg, |cfg| {
        if cfg > 255 || (cfg != 0 && cfg != u32::from(ps.node.dev.config.value)) {
            return Err(KernelError::InvalidArgument);
        }
        // Refuse configuration changes while any interface is bound to a driver
        // (Linux `proc_setconfig`: returns `-EBUSY`).
        if ps.node.has_bound_interface() {
            return Err(KernelError::Busy);
        }
        let hcd = ps.node.dev.bus.get().ok_or(KernelError::NoDevice)?;
        hcd.set_configuration(&ps.node.dev, cfg as u8, &ps.node.dev.interfaces)
            .map_err(usb_err_to_kernel)
    })
}

fn proc_getdriver(ps: &UsbDevState, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() {
        return Err(KernelError::NoDevice);
    }
    let mut gd: UsbdevfsGetDriver = copy_val_from_user(arg)?;
    if gd.interface > u32::from(u8::MAX) {
        return Err(KernelError::NoData);
    }
    let idev = ps
        .node
        .find_interface(gd.interface as u8)
        .ok_or(KernelError::NoData)?;
    let drv = idev.driver().ok_or(KernelError::NoData)?;
    gd.driver.fill(0);
    let bytes = drv.name.as_bytes();
    let n = bytes.len().min(USBDEVFS_MAXDRIVERNAME);
    gd.driver[..n].copy_from_slice(&bytes[..n]);
    copy_val_to_user(arg, &gd)?;
    Ok(0)
}

fn claim_interface_num(ps: &Arc<UsbDevState>, ifno: u32) -> Result<(), KernelError> {
    if ifno >= 64 {
        return Err(KernelError::InvalidArgument);
    }
    let idev = ps
        .node
        .find_interface(ifno as u8)
        .ok_or(KernelError::NotFound)?;
    if (*ps.ifclaimed.lock() & (1u64 << ifno)) != 0 && is_usbfs_owned_by(&idev, ps) {
        return Ok(());
    }
    if idev.driver().is_some() {
        return Err(KernelError::Busy);
    }
    driver_probe_device(&USBFS_DRIVER, &idev)?;
    set_usbfs_owner(&idev, ps, ifno as u8);
    *ps.ifclaimed.lock() |= 1u64 << ifno;
    Ok(())
}

fn proc_claiminterface(ps: &Arc<UsbDevState>, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() {
        return Err(KernelError::NoDevice);
    }
    ioctl_write::<u32>(arg, |ifno| claim_interface_num(ps, ifno))
}

fn proc_releaseinterface(ps: &Arc<UsbDevState>, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() {
        return Err(KernelError::NoDevice);
    }
    ioctl_write::<u32>(arg, |ifno| {
        if ifno >= 64 {
            return Err(KernelError::InvalidArgument);
        }
        let bit = 1u64 << ifno;
        {
            let mut c = ps.ifclaimed.lock();
            if *c & bit == 0 {
                return Err(KernelError::InvalidArgument);
            }
            *c &= !bit;
        }
        if let Some(idev) = ps.node.find_interface(ifno as u8)
            && is_usbfs_owned_by(&idev, ps)
        {
            device_release_driver(&idev);
        }
        Ok(())
    })
}

fn proc_disconnect_claim(ps: &Arc<UsbDevState>, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() {
        return Err(KernelError::NoDevice);
    }
    let dc: UsbdevfsDisconnectClaim = copy_val_from_user(arg)?;
    if dc.interface >= 64 {
        return Err(KernelError::InvalidArgument);
    }
    let idev = ps
        .node
        .find_interface(dc.interface as u8)
        .ok_or(KernelError::NotFound)?;
    let end = dc
        .driver
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(dc.driver.len());
    let req_name = core::str::from_utf8(&dc.driver[..end]).unwrap_or("");
    if let Some(drv) = idev.driver() {
        if core::ptr::eq(drv, &raw const USBFS_DRIVER) {
            if (*ps.ifclaimed.lock() & (1u64 << dc.interface)) != 0 && is_usbfs_owned_by(&idev, ps)
            {
                return Ok(0);
            }
            return Err(KernelError::Busy);
        }
        let drv_name = drv.name;
        let should_unbind = if dc.flags & USBDEVFS_DISCONNECT_CLAIM_IF_DRIVER != 0 {
            drv_name == req_name
        } else if dc.flags & USBDEVFS_DISCONNECT_CLAIM_EXCEPT_DRIVER != 0 {
            drv_name != req_name
        } else {
            true
        };
        if !should_unbind {
            return Err(KernelError::Busy);
        }
        device_release_driver(&idev);
    }
    claim_interface_num(ps, dc.interface)?;
    Ok(0)
}

fn proc_ioctl(ps: &UsbDevState, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() {
        return Err(KernelError::NoDevice);
    }
    let ci: UsbdevfsIoctl = copy_val_from_user(arg)?;
    if ci.ifno < 0 || ci.ifno >= 64 {
        return Err(KernelError::InvalidArgument);
    }
    let idev = ps
        .node
        .find_interface(ci.ifno as u8)
        .ok_or(KernelError::NotFound)?;
    match ci.ioctl_code as u32 {
        ioc::USBDEVFS_DISCONNECT => {
            if idev.driver().is_some() {
                device_release_driver(&idev);
            }
            Ok(0)
        }
        ioc::USBDEVFS_CONNECT => {
            let _ = device_attach(&idev);
            Ok(0)
        }
        _ => Err(KernelError::NotTty),
    }
}

fn proc_submiturb(ps: &Arc<UsbDevState>, arg: u64) -> Result<i64, KernelError> {
    if ps.is_disconnected() {
        return Err(KernelError::NoDevice);
    }
    let uurb: UsbdevfsUrb = copy_val_from_user(arg)?;
    if uurb.buffer_length < 0 || (uurb.buffer_length as usize) > USBFS_MAX_XFER_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let blen = uurb.buffer_length as usize;

    match uurb.urb_type {
        USBDEVFS_URB_TYPE_CONTROL => {
            if (uurb.endpoint & 0x0f) != 0 || blen < 8 {
                return Err(KernelError::InvalidArgument);
            }
            if uurb.buffer == 0 {
                return Err(KernelError::BadAddress);
            }
            let mut raw_setup = [0u8; 8];
            copy_from_user(&mut raw_setup, uurb.buffer, 8)?;
            let setup = SetupPacket {
                request_type: raw_setup[0],
                request: raw_setup[1],
                value: u16::from_le_bytes([raw_setup[2], raw_setup[3]]),
                index: u16::from_le_bytes([raw_setup[4], raw_setup[5]]),
                length: u16::from_le_bytes([raw_setup[6], raw_setup[7]]),
            };
            if blen - 8 < usize::from(setup.length) {
                return Err(KernelError::InvalidArgument);
            }
            let data_len = usize::from(setup.length);
            let user_buf_ptr = uurb.buffer.checked_add(8).ok_or(KernelError::BadAddress)?;
            let is_in = setup.is_in();

            let as_urb = try_arc(AsyncUrb {
                link: Link::new(),
                user_urb_ptr: arg,
                user_buf_ptr,
                is_in,
                urb: spin::Once::new(),
                rh_data: spin::Once::new(),
                status: AtomicI32::new(0),
                actual_length: AtomicU32::new(0),
            })?;

            // Root hub control requests complete immediately
            if ps.node.dev.slot_id == 0 {
                let mut kbuf = try_vec(data_len, 0u8)?;
                if !is_in && data_len > 0 {
                    copy_from_user(&mut kbuf, user_buf_ptr, data_len)?;
                }
                match root_hub_control(&ps.node, &setup, &mut kbuf) {
                    Ok(n) => {
                        kbuf.truncate(n);
                        as_urb.rh_data.call_once(|| kbuf);
                        as_urb.status.store(0, Ordering::Release);
                        as_urb.actual_length.store(n as u32, Ordering::Release);
                    }
                    Err(e) => {
                        as_urb
                            .status
                            .store(usb_err_to_neg_errno(e), Ordering::Release);
                    }
                }
                ps.async_state.lock().completed.push_back(as_urb);
                ps.wait.wake_all();
                return Ok(0);
            }

            let mut out_data = if !is_in && data_len > 0 {
                let mut v = try_vec(data_len, 0u8)?;
                copy_from_user(&mut v, user_buf_ptr, data_len)?;
                Some(v)
            } else {
                None
            };

            let ps_w = Arc::downgrade(ps);
            let as_w = Arc::downgrade(&as_urb);
            let cb = try_box(move |u: &Arc<Urb>| {
                if let (Some(p), Some(a)) = (ps_w.upgrade(), as_w.upgrade()) {
                    let st = match u.status() {
                        Ok(()) => 0,
                        Err(e) => usb_err_to_neg_errno(e),
                    };
                    p.complete_async(&a, st, u.actual_length());
                }
            })?;
            let urb = Urb::new(&ps.node.dev, Pipe::ctrl(), Some(setup), data_len, cb)
                .ok_or(KernelError::OutOfMemory)?;
            urb.fill(out_data.as_deref(), data_len)
                .map_err(usb_err_to_kernel)?;
            drop(out_data.take());
            as_urb.urb.call_once(|| urb.clone());
            {
                let mut st = ps.async_state.lock();
                if st.disconnected {
                    return Err(KernelError::NoDevice);
                }
                st.pending.push_back(as_urb.clone());
            }
            if let Err(e) = usb_submit_urb(&urb) {
                let mut st = ps.async_state.lock();
                if as_urb.link.is_linked() {
                    // SAFETY: just linked onto `st.pending`
                    let gone = unsafe { st.pending.remove(&as_urb) };
                    drop(st);
                    drop(gone);
                }
                return Err(usb_err_to_kernel(e));
            }
            Ok(0)
        }
        USBDEVFS_URB_TYPE_BULK | USBDEVFS_URB_TYPE_INTERRUPT => {
            if ps.node.dev.slot_id == 0 {
                return Err(KernelError::NoDevice);
            }
            let ep = uurb.endpoint;
            claim_ep_interface(ps, ep)?;
            let is_in = (ep & 0x80) != 0;
            let pipe = match (uurb.urb_type, is_in) {
                (USBDEVFS_URB_TYPE_BULK, true) => Pipe::bulk_in(ep),
                (USBDEVFS_URB_TYPE_BULK, false) => Pipe::bulk_out(ep),
                (USBDEVFS_URB_TYPE_INTERRUPT, true) => Pipe::interrupt_in(ep),
                _ => Pipe::interrupt_out(ep),
            };
            if blen > 0 && uurb.buffer == 0 {
                return Err(KernelError::BadAddress);
            }
            let mut out_data = if !is_in && blen > 0 {
                let mut v = try_vec(blen, 0u8)?;
                copy_from_user(&mut v, uurb.buffer, blen)?;
                Some(v)
            } else {
                None
            };
            let as_urb = try_arc(AsyncUrb {
                link: Link::new(),
                user_urb_ptr: arg,
                user_buf_ptr: uurb.buffer,
                is_in,
                urb: spin::Once::new(),
                rh_data: spin::Once::new(),
                status: AtomicI32::new(0),
                actual_length: AtomicU32::new(0),
            })?;
            let ps_w = Arc::downgrade(ps);
            let as_w = Arc::downgrade(&as_urb);
            let cb = try_box(move |u: &Arc<Urb>| {
                if let (Some(p), Some(a)) = (ps_w.upgrade(), as_w.upgrade()) {
                    let st = match u.status() {
                        Ok(()) => 0,
                        Err(e) => usb_err_to_neg_errno(e),
                    };
                    p.complete_async(&a, st, u.actual_length());
                }
            })?;
            let urb =
                Urb::new(&ps.node.dev, pipe, None, blen, cb).ok_or(KernelError::OutOfMemory)?;
            urb.fill(out_data.as_deref(), blen)
                .map_err(usb_err_to_kernel)?;
            drop(out_data.take());
            as_urb.urb.call_once(|| urb.clone());
            {
                let mut st = ps.async_state.lock();
                if st.disconnected {
                    return Err(KernelError::NoDevice);
                }
                st.pending.push_back(as_urb.clone());
            }
            if let Err(e) = usb_submit_urb(&urb) {
                let mut st = ps.async_state.lock();
                if as_urb.link.is_linked() {
                    // SAFETY: just linked onto `st.pending`
                    let gone = unsafe { st.pending.remove(&as_urb) };
                    drop(st);
                    drop(gone);
                }
                return Err(usb_err_to_kernel(e));
            }
            Ok(0)
        }
        USBDEVFS_URB_TYPE_ISO => Err(KernelError::InvalidArgument),
        _ => Err(KernelError::InvalidArgument),
    }
}

fn finish_reap(as_urb: &AsyncUrb, arg: u64) -> Result<i64, KernelError> {
    let status = as_urb.status.load(Ordering::Acquire);
    let actual_len = as_urb.actual_length.load(Ordering::Acquire) as usize;
    if as_urb.is_in && actual_len > 0 && as_urb.user_buf_ptr != 0 {
        if let Some(rh) = as_urb.rh_data.get() {
            let n = rh.len().min(actual_len);
            copy_to_user(as_urb.user_buf_ptr, &rh[..n])?;
        } else if let Some(urb) = as_urb.urb.get() {
            let mut tmp = try_vec(actual_len, 0u8)?;
            let n = urb.copy_out(&mut tmp).map_err(usb_err_to_kernel)?;
            copy_to_user(as_urb.user_buf_ptr, &tmp[..n.min(actual_len)])?;
        }
    }
    // Update `status` (offset 4) and `actual_length` (offset 28) in user's
    // `struct usbdevfs_urb`
    let st_addr = as_urb
        .user_urb_ptr
        .checked_add(core::mem::offset_of!(UsbdevfsUrb, status) as u64)
        .ok_or(KernelError::BadAddress)?;
    let al_addr = as_urb
        .user_urb_ptr
        .checked_add(core::mem::offset_of!(UsbdevfsUrb, actual_length) as u64)
        .ok_or(KernelError::BadAddress)?;
    copy_val_to_user(st_addr, &status)?;
    copy_val_to_user(al_addr, &(actual_len as i32))?;
    // Return pointer to the completed user URB
    copy_val_to_user(arg, &as_urb.user_urb_ptr)?;
    Ok(0)
}

fn proc_reapurb(ps: &UsbDevState, arg: u64, nonblock: bool) -> Result<i64, KernelError> {
    loop {
        let next = ps.async_state.lock().completed.pop_front();
        if let Some(as_urb) = next {
            return finish_reap(&as_urb, arg);
        }
        if ps.is_disconnected() {
            return Err(KernelError::NoDevice);
        }
        if nonblock {
            return Err(KernelError::WouldBlock);
        }
        ps.wait.wait_event_interruptible(|| {
            !ps.async_state.lock().completed.is_empty() || ps.is_disconnected()
        })?;
    }
}

fn proc_discardurb(ps: &UsbDevState, arg: u64) -> Result<i64, KernelError> {
    let urb = {
        let st = ps.async_state.lock();
        st.pending
            .iter()
            .find(|a| a.user_urb_ptr == arg)
            .and_then(|a| a.urb.get().cloned())
    };
    let Some(urb) = urb else {
        return Err(KernelError::InvalidArgument);
    };
    let _ = usb_unlink_urb(&urb);
    Ok(0)
}

// ============================================================================
// `FileOps` and `CharDevice` for `/dev/bus/usb/BBB/DDD` (major 189)
// ============================================================================

struct UsbDevFileOps;

static USBDEV_FOPS: UsbDevFileOps = UsbDevFileOps;

fn state_of(file: &File) -> Result<Arc<UsbDevState>, KernelError> {
    file.private
        .get()
        .and_then(|p| p.clone().downcast::<UsbDevState>().ok())
        .ok_or(KernelError::NoDevice)
}

impl FileOps for UsbDevFileOps {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let inode = file.get_inode().ok_or(KernelError::BadFd)?;
        let node = USB_NODES
            .read()
            .get(&inode.rdev)
            .cloned()
            .ok_or(KernelError::NoDevice)?;
        if node.is_disconnected() {
            return Err(KernelError::NoDevice);
        }
        let ps = try_arc(UsbDevState {
            node: node.clone(),
            async_state: IrqSpinlock::new(AsyncState {
                pending: ArcList::new(),
                completed: ArcList::new(),
                disconnected: false,
            }),
            wait: WaitQueue::new(),
            ifclaimed: Mutex::new(0),
        })?;
        node.add_open_file(&ps);
        file.private.call_once(|| ps);
        Ok(())
    }

    fn release(&self, file: &File) -> Result<(), KernelError> {
        if let Ok(ps) = state_of(file) {
            ps.cleanup_on_close();
            ps.node.remove_open_file(&ps);
        }
        Ok(())
    }

    fn read_iter(
        &self,
        file: &File,
        to: &mut IovDest<'_>,
        at: Option<u64>,
        _flags: RwFlags,
    ) -> Result<usize, KernelError> {
        let ps = state_of(file)?;
        if ps.is_disconnected() {
            return Err(KernelError::NoDevice);
        }
        let pos = at.unwrap_or_else(|| file.get_pos());
        let dev_desc = &ps.node.dev.raw_device_desc;
        let cfg_desc = &ps.node.dev.raw_config_desc;
        let total = dev_desc.len() + cfg_desc.len();
        let mut cur = pos as usize;
        if cur >= total || to.is_empty() {
            return Ok(0);
        }
        let mut copied = 0usize;
        if cur < dev_desc.len() {
            let take = (dev_desc.len() - cur).min(to.len());
            let n = to.copy_to(&dev_desc[cur..cur + take])?;
            copied += n;
            cur += n;
        }
        if cur >= dev_desc.len() && !to.is_empty() {
            let off = cur - dev_desc.len();
            if off < cfg_desc.len() {
                let take = (cfg_desc.len() - off).min(to.len());
                let n = to.copy_to(&cfg_desc[off..off + take])?;
                copied += n;
            }
        }
        if at.is_none() && copied > 0 {
            file.set_pos(pos + copied as u64);
        }
        Ok(copied)
    }

    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        let ps = state_of(file)?;
        let size = (ps.node.dev.raw_device_desc.len() + ps.node.dev.raw_config_desc.len()) as u64;
        generic_llseek(file, size, offset, whence)
    }

    fn ioctl(&self, file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
        let ps = state_of(file)?;
        match cmd {
            ioc::USBDEVFS_CONTROL => proc_control(&ps, arg),
            ioc::USBDEVFS_BULK => proc_bulk(&ps, arg),
            ioc::USBDEVFS_RESETEP => proc_resetep(&ps, arg),
            ioc::USBDEVFS_CLEAR_HALT => proc_clear_halt(&ps, arg),
            ioc::USBDEVFS_SETINTERFACE => proc_setinterface(&ps, arg),
            ioc::USBDEVFS_SETCONFIGURATION => proc_setconfiguration(&ps, arg),
            ioc::USBDEVFS_GETDRIVER => proc_getdriver(&ps, arg),
            ioc::USBDEVFS_CLAIMINTERFACE => proc_claiminterface(&ps, arg),
            ioc::USBDEVFS_RELEASEINTERFACE => proc_releaseinterface(&ps, arg),
            ioc::USBDEVFS_DISCONNECT_CLAIM => proc_disconnect_claim(&ps, arg),
            ioc::USBDEVFS_IOCTL => proc_ioctl(&ps, arg),
            ioc::USBDEVFS_SUBMITURB => proc_submiturb(&ps, arg),
            ioc::USBDEVFS_DISCARDURB => proc_discardurb(&ps, arg),
            ioc::USBDEVFS_REAPURB => proc_reapurb(&ps, arg, false),
            ioc::USBDEVFS_REAPURBNDELAY => proc_reapurb(&ps, arg, true),
            ioc::USBDEVFS_CONNECTINFO => {
                if ps.is_disconnected() {
                    return Err(KernelError::NoDevice);
                }
                ioctl_read(arg, || {
                    Ok(UsbdevfsConnectInfo {
                        devnum: u32::from(ps.node.devnum),
                        slow: u8::from(ps.node.dev.speed == UsbSpeed::Low),
                        _pad: [0; 3],
                    })
                })
            }
            ioc::USBDEVFS_GET_CAPABILITIES => ioctl_read(arg, || {
                Ok(USBDEVFS_CAP_REAP_AFTER_DISCONNECT | USBDEVFS_CAP_NO_PACKET_SIZE_LIM)
            }),
            ioc::USBDEVFS_GET_SPEED => {
                if ps.is_disconnected() {
                    return Err(KernelError::NoDevice);
                }
                Ok(linux_usb_speed(ps.node.dev.speed))
            }
            ioc::USBDEVFS_RESET => {
                if ps.is_disconnected() {
                    return Err(KernelError::NoDevice);
                }
                Ok(0)
            }
            _ => Err(KernelError::NotTty),
        }
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        let Ok(ps) = state_of(file) else {
            return POLLERR | POLLHUP;
        };
        if let Some(t) = pt {
            t.poll_wait(&ps.wait);
        }
        let mut mask = 0u16;
        if !ps.async_state.lock().completed.is_empty() {
            mask |= POLLOUT | POLLWRNORM;
        }
        if ps.is_disconnected() {
            mask |= POLLERR | POLLHUP;
        }
        mask
    }

    fn can_poll(&self, _file: &File) -> bool {
        true
    }
}

/// Live `UsbDevNode` lookup table by char `DevId` (189:minor) for `open()`.
static USB_NODES: RwSem<BTreeMap<DevId, Arc<UsbDevNode>>> = RwSem::new(BTreeMap::new());

/// Character device registry entry for one `usb_device` (major 189).
struct UsbDevCharDev {
    name: String,
}

impl CharDevice for UsbDevCharDev {
    fn name(&self) -> &str {
        &self.name
    }

    fn fops(&self) -> Option<&'static dyn FileOps> {
        Some(&USBDEV_FOPS)
    }

    fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        Err(KernelError::InvalidArgument)
    }

    fn write(&self, _file: &File, _from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Err(KernelError::InvalidArgument)
    }
}

// ============================================================================
// Device node helpers called by `usbcore.rs`
// ============================================================================

/// Compute Linux char `DevId` (major 189, minor `(busnum - 1) * 128 + (devnum - 1)`).
pub fn usb_devt(busnum: u8, devnum: u8) -> DevId {
    let minor = u16::from(busnum.saturating_sub(1)) * 128 + u16::from(devnum.saturating_sub(1));
    DevId::new(chr_major::USB_DEVICE, minor)
}

/// Devnode callback installed on every `usb_device` (`bus/usb/BBB/DDD`, mode `0o664`).
pub fn usb_devnode(dev: &Device) -> Option<DevNode> {
    let n = dev.data::<UsbDevNode>()?;
    Some(DevNode {
        name: format!("bus/usb/{:03}/{:03}", n.busnum, n.devnum),
        mode: 0o664,
    })
}

/// Register the `usbfs` char device (major 189) for a newly created `UsbDevNode`.
pub fn register_usb_chardev(node: &Arc<UsbDevNode>) -> Result<DevId, KernelError> {
    let devt = usb_devt(node.busnum, node.devnum);
    let cdev = try_arc(UsbDevCharDev {
        name: format!("usbdev{}.{}", node.busnum, node.devnum),
    })?;
    USB_NODES.write().insert(devt, node.clone());
    if let Err(e) = register_chardev(devt, cdev) {
        USB_NODES.write().remove(&devt);
        return Err(e);
    }
    Ok(devt)
}

/// Unregister the `usbfs` char device and notify all open fds on disconnect.
pub fn unregister_usb_chardev(node: &UsbDevNode) {
    let devt = usb_devt(node.busnum, node.devnum);
    USB_NODES.write().remove(&devt);
    unregister_chardev(devt);
    node.disconnect_open_files();
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

    /// Verify exact 64-bit Linux `usbdevice_fs.h` struct sizes, offsets, and
    /// ioctl numbers.
    #[test]
    fn usbfs_abi_layouts_and_ioctls() {
        assert_eq!(size_of::<UsbdevfsCtrlTransfer>(), 24);
        assert_eq!(offset_of!(UsbdevfsCtrlTransfer, data), 16);
        assert_eq!(size_of::<UsbdevfsBulkTransfer>(), 24);
        assert_eq!(offset_of!(UsbdevfsBulkTransfer, data), 16);
        assert_eq!(size_of::<UsbdevfsSetInterface>(), 8);
        assert_eq!(size_of::<UsbdevfsGetDriver>(), 260);
        assert_eq!(size_of::<UsbdevfsConnectInfo>(), 8);
        assert_eq!(size_of::<UsbdevfsUrb>(), 56);
        assert_eq!(offset_of!(UsbdevfsUrb, status), 4);
        assert_eq!(offset_of!(UsbdevfsUrb, buffer), 16);
        assert_eq!(offset_of!(UsbdevfsUrb, buffer_length), 24);
        assert_eq!(offset_of!(UsbdevfsUrb, actual_length), 28);
        assert_eq!(offset_of!(UsbdevfsUrb, usercontext), 48);
        assert_eq!(size_of::<UsbdevfsIoctl>(), 16);
        assert_eq!(size_of::<UsbdevfsDisconnectClaim>(), 264);

        // Verify ioctl size encoding matches actual struct sizes
        assert_eq!((ioc::USBDEVFS_CONTROL >> 16) & 0x3FFF, 24);
        assert_eq!((ioc::USBDEVFS_BULK >> 16) & 0x3FFF, 24);
        assert_eq!((ioc::USBDEVFS_GETDRIVER >> 16) & 0x3FFF, 260);
        assert_eq!((ioc::USBDEVFS_SUBMITURB >> 16) & 0x3FFF, 56);
        assert_eq!((ioc::USBDEVFS_CONNECTINFO >> 16) & 0x3FFF, 8);
        assert_eq!((ioc::USBDEVFS_IOCTL >> 16) & 0x3FFF, 16);
        assert_eq!((ioc::USBDEVFS_DISCONNECT_CLAIM >> 16) & 0x3FFF, 264);

        // Verify devt minor calculation
        let d1 = usb_devt(1, 1);
        assert_eq!((d1.major, d1.minor), (189, 0));
        let d2 = usb_devt(2, 3);
        assert_eq!((d2.major, d2.minor), (189, 130));
    }
}
