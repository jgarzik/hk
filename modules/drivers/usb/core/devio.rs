//! Userspace USB Device I/O (`usbfs`, Linux `drivers/usb/core/devio.c`) inside `usbcore.ko`.

use hk_mod::uaccess::Pod;

pub const USBDEVFS_MAXDRIVERNAME: usize = 255;

pub const USBDEVFS_URB_TYPE_ISO: u8 = 0;
pub const USBDEVFS_URB_TYPE_INTERRUPT: u8 = 1;
pub const USBDEVFS_URB_TYPE_CONTROL: u8 = 2;
pub const USBDEVFS_URB_TYPE_BULK: u8 = 3;

pub const USBDEVFS_CAP_NO_PACKET_SIZE_LIM: u32 = 0x04;
pub const USBDEVFS_CAP_REAP_AFTER_DISCONNECT: u32 = 0x10;

pub const USBDEVFS_DISCONNECT_CLAIM_IF_DRIVER: u32 = 0x01;
pub const USBDEVFS_DISCONNECT_CLAIM_EXCEPT_DRIVER: u32 = 0x02;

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

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbdevfsBulkTransfer {
    pub ep: u32,
    pub len: u32,
    pub timeout: u32,
    pub _pad: u32,
    pub data: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbdevfsSetInterface {
    pub interface: u32,
    pub altsetting: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UsbdevfsGetDriver {
    pub interface: u32,
    pub driver: [u8; USBDEVFS_MAXDRIVERNAME + 1],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbdevfsConnectInfo {
    pub devnum: u32,
    pub slow: u8,
    pub _pad: [u8; 3],
}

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

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbdevfsIoctl {
    pub ifno: i32,
    pub ioctl_code: i32,
    pub data: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct UsbdevfsDisconnectClaim {
    pub interface: u32,
    pub flags: u32,
    pub driver: [u8; USBDEVFS_MAXDRIVERNAME + 1],
}

// SAFETY: `#[repr(C)]` plain-old-data structs with explicit padding fields.
unsafe impl Pod for UsbdevfsCtrlTransfer {}
// SAFETY: same as above.
unsafe impl Pod for UsbdevfsBulkTransfer {}
// SAFETY: same as above.
unsafe impl Pod for UsbdevfsSetInterface {}
// SAFETY: same as above.
unsafe impl Pod for UsbdevfsGetDriver {}
// SAFETY: same as above.
unsafe impl Pod for UsbdevfsConnectInfo {}
// SAFETY: same as above.
unsafe impl Pod for UsbdevfsUrb {}
// SAFETY: same as above.
unsafe impl Pod for UsbdevfsIoctl {}
// SAFETY: same as above.
unsafe impl Pod for UsbdevfsDisconnectClaim {}

/// Compute char `(major, minor)` for `/dev/bus/usb/BBB/DDD` (major 189).
pub fn usb_devt(busnum: u8, devnum: u8) -> (u16, u16) {
    let minor = u16::from(busnum.saturating_sub(1)) * 128 + u16::from(devnum.saturating_sub(1));
    (189, minor)
}

#[cfg(not(test))]
pub mod imp {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::cell::UnsafeCell;
    use core::ffi::c_void;
    use core::mem::ManuallyDrop;
    use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

    use hk_mod::abi::HkFile;
    use hk_mod::chardev::{
        CharDevRegistration, FileRef, IovDestRef, POLLERR, POLLHUP, POLLOUT, POLLWRNORM,
        PollTableRef, major as chr_major,
    };
    use hk_mod::dev::{DeviceRef, driver_name_raw, driver_probe_device_raw};
    use hk_mod::drv_abi::{HkCharDevOps, HkDevice, HkDriverOps, HkIovDest, HkPollTable};
    use hk_mod::err::{
        EAGAIN, EBUSY, ECONNRESET, EFAULT, EINVAL, EIO, ENODATA, ENODEV, ENOENT, ENOMEM, ENOTTY,
        EOVERFLOW, EPIPE, ESHUTDOWN, ETIMEDOUT, ModResult,
    };
    use hk_mod::sync::{IrqSpinlock, SleepMutex, SpinLock, WaitQueue};
    use hk_mod::uaccess::{
        copy_from_user, copy_to_user, copy_val_from_user, copy_val_to_user, ioctl_read, ioctl_write,
    };
    use hk_mod::{try_arc, try_box, try_vec};
    use hk_usb_abi::{Pipe, SetupPacket, UsbError, UsbSpeed, descriptor_type};

    use super::*;
    use crate::ko::{UsbDevNode, globals, usb_devnode_of_raw};
    use crate::message::{clear_halt, usb_bulk_msg_len, usb_control_msg};
    use crate::urb::{Urb, usb_kill_urb, usb_poison_urb, usb_submit_urb, usb_unlink_urb};

    const USBFS_MAX_XFER_LEN: usize = 256 * 1024;

    fn linux_usb_speed(s: UsbSpeed) -> i64 {
        match s {
            UsbSpeed::Low => 1,
            UsbSpeed::Full => 2,
            UsbSpeed::High => 3,
            UsbSpeed::Super => 5,
            UsbSpeed::SuperPlus => 6,
        }
    }

    fn usb_err_to_errno(e: UsbError) -> i32 {
        match e {
            UsbError::Stall => EPIPE,
            UsbError::Timeout => ETIMEDOUT,
            UsbError::Killed => ENOENT,
            UsbError::Unlinked => ECONNRESET,
            UsbError::Shutdown => ESHUTDOWN,
            UsbError::NoDevice => ENODEV,
            UsbError::InvalidParam => EINVAL,
            UsbError::NoResources => ENOMEM,
            UsbError::Overflow => EOVERFLOW,
            UsbError::Busy => EBUSY,
            _ => EIO,
        }
    }

    // ========================================================================
    // `"usbfs"` pseudo-driver for claimed interfaces
    // ========================================================================

    struct BoundUsbfs {
        idev_key: usize,
    }

    /// # Safety
    /// Invoked by driver core when `usbfs` explicitly claims an interface.
    unsafe extern "C" fn usbfs_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        match try_box(BoundUsbfs {
            idev_key: dev as usize,
        }) {
            Ok(b) => {
                // SAFETY: `bound_out` is writable.
                unsafe { *bound_out = Box::into_raw(b).cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked when a `usbfs`-claimed interface unbinds.
    unsafe extern "C" fn usbfs_remove(bound: *mut c_void) {
        if bound.is_null() {
            return;
        }
        // SAFETY: `bound` is a live `BoundUsbfs`.
        let b = unsafe { &*bound.cast::<BoundUsbfs>() };
        let prev = globals().and_then(|g| g.usbfs_claims.lock().remove(&b.idev_key));
        if let Some((weak, ifno)) = prev
            && ifno < 64
            && let Some(ps) = weak.upgrade()
        {
            *ps.ifclaimed.lock() &= !(1u64 << ifno);
        }
    }

    /// # Safety
    /// Invoked once when `BoundUsbfs` drops.
    unsafe extern "C" fn usbfs_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` came from `Box::into_raw`.
            unsafe { drop(Box::from_raw(bound.cast::<BoundUsbfs>())) };
        }
    }

    pub fn usbfs_driver_ops() -> HkDriverOps {
        HkDriverOps {
            ctx: core::ptr::null_mut(),
            probe: usbfs_probe,
            remove: Some(usbfs_remove),
            shutdown: None,
            drop_bound: Some(usbfs_drop_bound),
            drop_ctx: None,
        }
    }

    fn is_usbfs_owned_by(idev: &DeviceRef, ps: &Arc<UsbDevState>) -> bool {
        let Some(g) = globals() else {
            return false;
        };
        if idev.driver_ptr() != g.usbfs_driver.as_ptr() {
            return false;
        }
        let key = idev.as_ptr() as usize;
        g.usbfs_claims
            .lock()
            .get(&key)
            .and_then(|(w, _)| w.upgrade())
            .is_some_and(|owner| Arc::ptr_eq(&owner, ps))
    }

    fn set_usbfs_owner(idev: &DeviceRef, ps: &Arc<UsbDevState>, ifno: u8) {
        if let Some(g) = globals() {
            g.usbfs_claims
                .lock()
                .insert(idev.as_ptr() as usize, (Arc::downgrade(ps), ifno));
        }
    }

    // ========================================================================
    // Root hub control emulation
    // ========================================================================

    fn root_hub_control(
        node: &UsbDevNode,
        setup: &SetupPacket,
        data: &mut [u8],
    ) -> Result<usize, UsbError> {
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
        if setup.request_type == 0x80 && setup.request == 0x00 && data.len() >= 2 {
            data[0] = 0x01;
            data[1] = 0x00;
            return Ok(2);
        }
        if setup.request_type == 0x80 && setup.request == 0x08 && !data.is_empty() {
            data[0] = node.dev.config.value;
            return Ok(1);
        }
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

    // ========================================================================
    // Intrusive zero-alloc async URB lists under `IrqSpinlock`
    // ========================================================================

    struct AsyncLinks {
        prev: *const AsyncUrb,
        next: *const AsyncUrb,
        in_list: u8, // 0 = none, 1 = pending, 2 = completed
    }

    struct AsyncUrb {
        links: UnsafeCell<AsyncLinks>,
        user_urb_ptr: u64,
        user_buf_ptr: u64,
        is_in: bool,
        urb: IrqSpinlock<Option<Arc<Urb>>>,
        rh_data: SpinLock<Option<Vec<u8>>>,
        status: AtomicI32,
        actual_length: AtomicU32,
    }

    // SAFETY: `links` is accessed solely under `UsbDevState::async_state` `IrqSpinlock`.
    unsafe impl Send for AsyncUrb {}
    // SAFETY: same as Send.
    unsafe impl Sync for AsyncUrb {}

    struct AsyncList {
        tag: u8,
        head: *const AsyncUrb,
        tail: *const AsyncUrb,
    }

    // SAFETY: protected by `UsbDevState::async_state` `IrqSpinlock`.
    unsafe impl Send for AsyncList {}

    impl AsyncList {
        const fn new(tag: u8) -> Self {
            Self {
                tag,
                head: core::ptr::null(),
                tail: core::ptr::null(),
            }
        }

        fn is_empty(&self) -> bool {
            self.head.is_null()
        }

        fn push_back(&mut self, item: Arc<AsyncUrb>) {
            let ptr = Arc::into_raw(item);
            // SAFETY: caller holds `async_state` lock; `item` is unlinked.
            unsafe {
                let l = &mut *(*ptr).links.get();
                l.prev = self.tail;
                l.next = core::ptr::null();
                l.in_list = self.tag;
                if self.tail.is_null() {
                    self.head = ptr;
                } else {
                    (*(*self.tail).links.get()).next = ptr;
                }
                self.tail = ptr;
            }
        }

        fn pop_front(&mut self) -> Option<Arc<AsyncUrb>> {
            let ptr = self.head;
            if ptr.is_null() {
                return None;
            }
            // SAFETY: `ptr` is the head of `self` under `async_state` lock.
            unsafe { Some(self.remove_ptr(ptr)) }
        }

        /// # Safety
        /// `ptr` must currently be linked in `self`.
        unsafe fn remove_ptr(&mut self, ptr: *const AsyncUrb) -> Arc<AsyncUrb> {
            // SAFETY: caller contract; `async_state` lock is held.
            unsafe {
                let l = &mut *(*ptr).links.get();
                let prev = l.prev;
                let next = l.next;
                if prev.is_null() {
                    self.head = next;
                } else {
                    (*(*prev).links.get()).next = next;
                }
                if next.is_null() {
                    self.tail = prev;
                } else {
                    (*(*next).links.get()).prev = prev;
                }
                l.prev = core::ptr::null();
                l.next = core::ptr::null();
                l.in_list = 0;
                Arc::from_raw(ptr)
            }
        }

        fn remove_if_member(&mut self, item: &Arc<AsyncUrb>) -> Option<Arc<AsyncUrb>> {
            let ptr = Arc::as_ptr(item);
            // SAFETY: `async_state` lock is held.
            let in_list = unsafe { (*(*ptr).links.get()).in_list };
            if in_list != self.tag {
                return None;
            }
            // SAFETY: verified membership above.
            Some(unsafe { self.remove_ptr(ptr) })
        }

        fn front_urb(&self) -> Option<Arc<Urb>> {
            if self.head.is_null() {
                return None;
            }
            // SAFETY: `self.head` is live while linked in `self`.
            unsafe { (*self.head).urb.lock().clone() }
        }

        fn find_urb_by_user_ptr(&self, user_urb_ptr: u64) -> Option<Arc<Urb>> {
            let mut cur = self.head;
            while !cur.is_null() {
                // SAFETY: every node in `self` is live.
                let node = unsafe { &*cur };
                if node.user_urb_ptr == user_urb_ptr {
                    return node.urb.lock().clone();
                }
                // SAFETY: `links` protected by `async_state` lock.
                cur = unsafe { (*node.links.get()).next };
            }
            None
        }

        fn find_next_uncancelled(&self, done: &[Arc<Urb>]) -> Option<Arc<Urb>> {
            let mut cur = self.head;
            while !cur.is_null() {
                // SAFETY: every node in `self` is live.
                let node = unsafe { &*cur };
                if let Some(u) = node.urb.lock().clone()
                    && !done.iter().any(|c| Arc::ptr_eq(c, &u))
                {
                    return Some(u);
                }
                // SAFETY: `links` protected by `async_state` lock.
                cur = unsafe { (*node.links.get()).next };
            }
            None
        }
    }

    impl Drop for AsyncList {
        fn drop(&mut self) {
            while self.pop_front().is_some() {}
        }
    }

    struct AsyncState {
        pending: AsyncList,
        completed: AsyncList,
        disconnected: bool,
    }

    pub struct UsbDevState {
        node: Arc<UsbDevNode>,
        async_state: IrqSpinlock<AsyncState>,
        wait: WaitQueue,
        ifclaimed: SleepMutex<u64>,
    }

    impl UsbDevState {
        fn is_disconnected(&self) -> bool {
            self.node.is_disconnected()
        }

        pub fn notify_disconnect(&self) {
            self.async_state.lock().disconnected = true;
            let mut to_cancel: Vec<Arc<Urb>> = Vec::new();
            loop {
                let next_urb = self
                    .async_state
                    .lock()
                    .pending
                    .find_next_uncancelled(&to_cancel);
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
                if let Some(item) = st.pending.remove_if_member(as_urb) {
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
                    idev.release_driver();
                }
            }
        }

        fn cleanup_on_close(self: &Arc<Self>) {
            loop {
                let next = self.async_state.lock().pending.front_urb();
                let Some(u) = next else {
                    break;
                };
                usb_kill_urb(&u);
            }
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

    // ========================================================================
    // Ioctl implementations
    // ========================================================================

    fn proc_control(ps: &UsbDevState, arg: u64) -> ModResult<i64> {
        if ps.is_disconnected() {
            return Err(ENODEV);
        }
        let ctrl: UsbdevfsCtrlTransfer = copy_val_from_user(arg)?;
        let len = usize::from(ctrl.w_length);
        if len > USBFS_MAX_XFER_LEN {
            return Err(EINVAL);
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
                return Err(EFAULT);
            }
            try_vec(len, 0u8)?
        } else {
            Vec::new()
        };
        if !setup.is_in() && len > 0 {
            copy_from_user(&mut kbuf, ctrl.data)?;
        }
        let timeout_ms = if ctrl.timeout == 0 {
            5000
        } else {
            u64::from(ctrl.timeout)
        };
        let n = if ps.node.dev.slot_id == 0 {
            root_hub_control(&ps.node, &setup, &mut kbuf).map_err(usb_err_to_errno)?
        } else {
            usb_control_msg(&ps.node.dev, &setup, &mut kbuf, timeout_ms)
                .map_err(usb_err_to_errno)?
        };
        if setup.is_in() && n > 0 {
            copy_to_user(ctrl.data, &kbuf[..n.min(len)])?;
        }
        Ok(n as i64)
    }

    fn claim_interface_num(ps: &Arc<UsbDevState>, ifno: u32) -> ModResult<()> {
        let g = globals().ok_or(ENODEV)?;
        if ifno >= 64 {
            return Err(EINVAL);
        }
        let idev = ps.node.find_interface(ifno as u8).ok_or(ENOENT)?;
        if (*ps.ifclaimed.lock() & (1u64 << ifno)) != 0 && is_usbfs_owned_by(&idev, ps) {
            return Ok(());
        }
        if !idev.driver_ptr().is_null() {
            return Err(EBUSY);
        }
        // SAFETY: `g.usbfs_driver` and `idev` are live.
        unsafe { driver_probe_device_raw(g.usbfs_driver.as_ptr(), idev.as_ptr()) }?;
        set_usbfs_owner(&idev, ps, ifno as u8);
        *ps.ifclaimed.lock() |= 1u64 << ifno;
        Ok(())
    }

    fn claim_ep_interface(ps: &Arc<UsbDevState>, ep: u8) -> ModResult<()> {
        if (ep & 0x0f) == 0 {
            return Err(EINVAL);
        }
        let ifno = ps
            .node
            .dev
            .interfaces
            .iter()
            .find(|f| f.endpoints.iter().any(|e| e.address == ep))
            .map(|f| u32::from(f.number))
            .ok_or(ENOENT)?;
        claim_interface_num(ps, ifno)
    }

    fn proc_bulk(ps: &Arc<UsbDevState>, arg: u64) -> ModResult<i64> {
        if ps.is_disconnected() || ps.node.dev.slot_id == 0 {
            return Err(ENODEV);
        }
        let bulk: UsbdevfsBulkTransfer = copy_val_from_user(arg)?;
        let len = bulk.len as usize;
        if len > USBFS_MAX_XFER_LEN {
            return Err(EINVAL);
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
                return Err(EFAULT);
            }
            try_vec(len, 0u8)?
        } else {
            Vec::new()
        };
        if !is_in && len > 0 {
            copy_from_user(&mut kbuf, bulk.data)?;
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
        res.map_err(usb_err_to_errno)?;
        Ok(n as i64)
    }

    fn proc_clear_halt(ps: &Arc<UsbDevState>, arg: u64) -> ModResult<i64> {
        if ps.is_disconnected() || ps.node.dev.slot_id == 0 {
            return Err(ENODEV);
        }
        ioctl_write::<u32>(arg, |ep| {
            let ep = ep as u8;
            claim_ep_interface(ps, ep)?;
            let pipe = if (ep & 0x80) != 0 {
                Pipe::bulk_in(ep)
            } else {
                Pipe::bulk_out(ep)
            };
            clear_halt(&ps.node.dev, pipe, 3000).map_err(usb_err_to_errno)
        })
    }

    fn proc_resetep(ps: &Arc<UsbDevState>, arg: u64) -> ModResult<i64> {
        if ps.is_disconnected() || ps.node.dev.slot_id == 0 {
            return Err(ENODEV);
        }
        ioctl_write::<u32>(arg, |ep| {
            let ep = ep as u8;
            claim_ep_interface(ps, ep)?;
            if let Some(ref hcd) = ps.node.dev.bus {
                hcd.endpoint_reset(ps.node.dev.slot_id, ep);
            }
            Ok(())
        })
    }

    fn proc_setinterface(ps: &Arc<UsbDevState>, arg: u64) -> ModResult<i64> {
        if ps.is_disconnected() || ps.node.dev.slot_id == 0 {
            return Err(ENODEV);
        }
        let si: UsbdevfsSetInterface = copy_val_from_user(arg)?;
        claim_interface_num(ps, si.interface)?;
        let alt = ps
            .node
            .dev
            .interfaces
            .iter()
            .find(|f| {
                u32::from(f.number) == si.interface
                    && u32::from(f.alternate_setting) == si.altsetting
            })
            .ok_or(EINVAL)?;
        if let Some(ref hcd) = ps.node.dev.bus {
            hcd.configure_eps(ps.node.dev.slot_id, &alt.endpoints)
                .map_err(usb_err_to_errno)?;
        }
        let setup = SetupPacket {
            request_type: 0x01,
            request: 0x0B,
            value: si.altsetting as u16,
            index: si.interface as u16,
            length: 0,
        };
        usb_control_msg(&ps.node.dev, &setup, &mut [], 5000).map_err(usb_err_to_errno)?;
        Ok(0)
    }

    fn proc_setconfiguration(ps: &UsbDevState, arg: u64) -> ModResult<i64> {
        if ps.is_disconnected() || ps.node.dev.slot_id == 0 {
            return Err(ENODEV);
        }
        ioctl_write::<u32>(arg, |cfg| {
            if cfg > 255 || (cfg != 0 && cfg != u32::from(ps.node.dev.config.value)) {
                return Err(EINVAL);
            }
            if ps.node.has_bound_interface() {
                return Err(EBUSY);
            }
            let hcd = ps.node.dev.bus.as_ref().ok_or(ENODEV)?;
            hcd.set_configuration(&ps.node.dev, cfg as u8, &ps.node.dev.interfaces)
                .map_err(usb_err_to_errno)
        })
    }

    fn proc_getdriver(ps: &UsbDevState, arg: u64) -> ModResult<i64> {
        if ps.is_disconnected() {
            return Err(ENODEV);
        }
        let mut gd: UsbdevfsGetDriver = copy_val_from_user(arg)?;
        if gd.interface > u32::from(u8::MAX) {
            return Err(ENODATA);
        }
        let idev = ps.node.find_interface(gd.interface as u8).ok_or(ENODATA)?;
        let drv_ptr = idev.driver_ptr();
        if drv_ptr.is_null() {
            return Err(ENODATA);
        }
        // SAFETY: `drv_ptr` is non-null from `idev.driver_ptr()`.
        let dname = unsafe { driver_name_raw(drv_ptr) };
        gd.driver.fill(0);
        let bytes = dname.as_bytes();
        let n = bytes.len().min(USBDEVFS_MAXDRIVERNAME);
        gd.driver[..n].copy_from_slice(&bytes[..n]);
        copy_val_to_user(arg, &gd)?;
        Ok(0)
    }

    fn proc_releaseinterface(ps: &Arc<UsbDevState>, arg: u64) -> ModResult<i64> {
        if ps.is_disconnected() {
            return Err(ENODEV);
        }
        ioctl_write::<u32>(arg, |ifno| {
            if ifno >= 64 {
                return Err(EINVAL);
            }
            let bit = 1u64 << ifno;
            {
                let mut c = ps.ifclaimed.lock();
                if *c & bit == 0 {
                    return Err(EINVAL);
                }
                *c &= !bit;
            }
            if let Some(idev) = ps.node.find_interface(ifno as u8)
                && is_usbfs_owned_by(&idev, ps)
            {
                idev.release_driver();
            }
            Ok(())
        })
    }

    fn proc_disconnect_claim(ps: &Arc<UsbDevState>, arg: u64) -> ModResult<i64> {
        let g = globals().ok_or(ENODEV)?;
        if ps.is_disconnected() {
            return Err(ENODEV);
        }
        let dc: UsbdevfsDisconnectClaim = copy_val_from_user(arg)?;
        if dc.interface >= 64 {
            return Err(EINVAL);
        }
        let idev = ps.node.find_interface(dc.interface as u8).ok_or(ENOENT)?;
        let end = dc
            .driver
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(dc.driver.len());
        let req_name = core::str::from_utf8(&dc.driver[..end]).unwrap_or("");
        let drv_ptr = idev.driver_ptr();
        if !drv_ptr.is_null() {
            if drv_ptr == g.usbfs_driver.as_ptr() {
                if (*ps.ifclaimed.lock() & (1u64 << dc.interface)) != 0
                    && is_usbfs_owned_by(&idev, ps)
                {
                    return Ok(0);
                }
                return Err(EBUSY);
            }
            // SAFETY: `drv_ptr` is valid while bound.
            let drv_name = unsafe { driver_name_raw(drv_ptr) };
            let should_unbind = if dc.flags & USBDEVFS_DISCONNECT_CLAIM_IF_DRIVER != 0 {
                drv_name == req_name
            } else if dc.flags & USBDEVFS_DISCONNECT_CLAIM_EXCEPT_DRIVER != 0 {
                drv_name != req_name
            } else {
                true
            };
            if !should_unbind {
                return Err(EBUSY);
            }
            idev.release_driver();
        }
        claim_interface_num(ps, dc.interface)?;
        Ok(0)
    }

    fn proc_ioctl(ps: &UsbDevState, arg: u64) -> ModResult<i64> {
        if ps.is_disconnected() {
            return Err(ENODEV);
        }
        let ci: UsbdevfsIoctl = copy_val_from_user(arg)?;
        if ci.ifno < 0 || ci.ifno >= 64 {
            return Err(EINVAL);
        }
        let idev = ps.node.find_interface(ci.ifno as u8).ok_or(ENOENT)?;
        match ci.ioctl_code as u32 {
            ioc::USBDEVFS_DISCONNECT => {
                if !idev.driver_ptr().is_null() {
                    idev.release_driver();
                }
                Ok(0)
            }
            ioc::USBDEVFS_CONNECT => {
                let _ = idev.attach();
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }

    fn new_async_urb(
        user_urb_ptr: u64,
        user_buf_ptr: u64,
        is_in: bool,
    ) -> ModResult<Arc<AsyncUrb>> {
        try_arc(AsyncUrb {
            links: UnsafeCell::new(AsyncLinks {
                prev: core::ptr::null(),
                next: core::ptr::null(),
                in_list: 0,
            }),
            user_urb_ptr,
            user_buf_ptr,
            is_in,
            urb: IrqSpinlock::try_new(None, 7)?,
            rh_data: SpinLock::try_new(None, 2)?,
            status: AtomicI32::new(0),
            actual_length: AtomicU32::new(0),
        })
    }

    fn proc_submiturb(ps: &Arc<UsbDevState>, arg: u64) -> ModResult<i64> {
        if ps.is_disconnected() {
            return Err(ENODEV);
        }
        let uurb: UsbdevfsUrb = copy_val_from_user(arg)?;
        if uurb.buffer_length < 0 || (uurb.buffer_length as usize) > USBFS_MAX_XFER_LEN {
            return Err(EINVAL);
        }
        let blen = uurb.buffer_length as usize;

        match uurb.urb_type {
            USBDEVFS_URB_TYPE_CONTROL => {
                if (uurb.endpoint & 0x0f) != 0 || blen < 8 {
                    return Err(EINVAL);
                }
                if uurb.buffer == 0 {
                    return Err(EFAULT);
                }
                let mut raw_setup = [0u8; 8];
                copy_from_user(&mut raw_setup, uurb.buffer)?;
                let setup = SetupPacket::from_bytes(raw_setup);
                if blen - 8 < usize::from(setup.length) {
                    return Err(EINVAL);
                }
                let data_len = usize::from(setup.length);
                let user_buf_ptr = uurb.buffer.checked_add(8).ok_or(EFAULT)?;
                let is_in = setup.is_in();

                let as_urb = new_async_urb(arg, user_buf_ptr, is_in)?;
                if ps.node.dev.slot_id == 0 {
                    let mut kbuf = try_vec(data_len, 0u8)?;
                    if !is_in && data_len > 0 {
                        copy_from_user(&mut kbuf, user_buf_ptr)?;
                    }
                    match root_hub_control(&ps.node, &setup, &mut kbuf) {
                        Ok(n) => {
                            kbuf.truncate(n);
                            *as_urb.rh_data.lock() = Some(kbuf);
                            as_urb.status.store(0, Ordering::Release);
                            as_urb.actual_length.store(n as u32, Ordering::Release);
                        }
                        Err(e) => {
                            as_urb.status.store(usb_err_to_errno(e), Ordering::Release);
                        }
                    }
                    ps.async_state.lock().completed.push_back(as_urb);
                    ps.wait.wake_all();
                    return Ok(0);
                }

                let mut out_data = if !is_in && data_len > 0 {
                    let mut v = try_vec(data_len, 0u8)?;
                    copy_from_user(&mut v, user_buf_ptr)?;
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
                            Err(e) => usb_err_to_errno(e),
                        };
                        p.complete_async(&a, st, u.actual_length());
                    }
                })?;
                let urb = Urb::new(&ps.node.dev, Pipe::ctrl(), Some(setup), data_len, cb)
                    .ok_or(ENOMEM)?;
                urb.fill(out_data.as_deref(), data_len)
                    .map_err(usb_err_to_errno)?;
                drop(out_data.take());
                *as_urb.urb.lock() = Some(urb.clone());
                {
                    let mut st = ps.async_state.lock();
                    if st.disconnected {
                        return Err(ENODEV);
                    }
                    st.pending.push_back(as_urb.clone());
                }
                if let Err(e) = usb_submit_urb(&urb) {
                    let gone = ps.async_state.lock().pending.remove_if_member(&as_urb);
                    drop(gone);
                    return Err(usb_err_to_errno(e));
                }
                Ok(0)
            }
            USBDEVFS_URB_TYPE_BULK | USBDEVFS_URB_TYPE_INTERRUPT => {
                if ps.node.dev.slot_id == 0 {
                    return Err(ENODEV);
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
                    return Err(EFAULT);
                }
                let mut out_data = if !is_in && blen > 0 {
                    let mut v = try_vec(blen, 0u8)?;
                    copy_from_user(&mut v, uurb.buffer)?;
                    Some(v)
                } else {
                    None
                };
                let as_urb = new_async_urb(arg, uurb.buffer, is_in)?;
                let ps_w = Arc::downgrade(ps);
                let as_w = Arc::downgrade(&as_urb);
                let cb = try_box(move |u: &Arc<Urb>| {
                    if let (Some(p), Some(a)) = (ps_w.upgrade(), as_w.upgrade()) {
                        let st = match u.status() {
                            Ok(()) => 0,
                            Err(e) => usb_err_to_errno(e),
                        };
                        p.complete_async(&a, st, u.actual_length());
                    }
                })?;
                let urb = Urb::new(&ps.node.dev, pipe, None, blen, cb).ok_or(ENOMEM)?;
                urb.fill(out_data.as_deref(), blen)
                    .map_err(usb_err_to_errno)?;
                drop(out_data.take());
                *as_urb.urb.lock() = Some(urb.clone());
                {
                    let mut st = ps.async_state.lock();
                    if st.disconnected {
                        return Err(ENODEV);
                    }
                    st.pending.push_back(as_urb.clone());
                }
                if let Err(e) = usb_submit_urb(&urb) {
                    let gone = ps.async_state.lock().pending.remove_if_member(&as_urb);
                    drop(gone);
                    return Err(usb_err_to_errno(e));
                }
                Ok(0)
            }
            USBDEVFS_URB_TYPE_ISO => Err(EINVAL),
            _ => Err(EINVAL),
        }
    }

    fn finish_reap(as_urb: &AsyncUrb, arg: u64) -> ModResult<i64> {
        let status = as_urb.status.load(Ordering::Acquire);
        let actual_len = as_urb.actual_length.load(Ordering::Acquire) as usize;
        if as_urb.is_in && actual_len > 0 && as_urb.user_buf_ptr != 0 {
            let rh = as_urb.rh_data.lock().take();
            if let Some(rh) = rh {
                let n = rh.len().min(actual_len);
                copy_to_user(as_urb.user_buf_ptr, &rh[..n])?;
            } else {
                let urb = as_urb.urb.lock().clone();
                if let Some(urb) = urb {
                    let mut tmp = try_vec(actual_len, 0u8)?;
                    let n = urb.copy_out(&mut tmp).map_err(usb_err_to_errno)?;
                    copy_to_user(as_urb.user_buf_ptr, &tmp[..n.min(actual_len)])?;
                }
            }
        }
        let st_addr = as_urb
            .user_urb_ptr
            .checked_add(core::mem::offset_of!(UsbdevfsUrb, status) as u64)
            .ok_or(EFAULT)?;
        let al_addr = as_urb
            .user_urb_ptr
            .checked_add(core::mem::offset_of!(UsbdevfsUrb, actual_length) as u64)
            .ok_or(EFAULT)?;
        copy_val_to_user(st_addr, &status)?;
        copy_val_to_user(al_addr, &(actual_len as i32))?;
        copy_val_to_user(arg, &as_urb.user_urb_ptr)?;
        Ok(0)
    }

    fn proc_reapurb(ps: &UsbDevState, arg: u64, nonblock: bool) -> ModResult<i64> {
        loop {
            let next = ps.async_state.lock().completed.pop_front();
            if let Some(as_urb) = next {
                return finish_reap(&as_urb, arg);
            }
            if ps.is_disconnected() {
                return Err(ENODEV);
            }
            if nonblock {
                return Err(EAGAIN);
            }
            ps.wait.wait_event_interruptible(|| {
                !ps.async_state.lock().completed.is_empty() || ps.is_disconnected()
            })?;
        }
    }

    fn proc_discardurb(ps: &UsbDevState, arg: u64) -> ModResult<i64> {
        let urb = ps.async_state.lock().pending.find_urb_by_user_ptr(arg);
        let Some(urb) = urb else {
            return Err(EINVAL);
        };
        let _ = usb_unlink_urb(&urb);
        Ok(0)
    }

    // ========================================================================
    // Character device callbacks (`/dev/bus/usb/BBB/DDD`, major 189)
    // ========================================================================

    fn state_of(file: FileRef) -> ModResult<Arc<UsbDevState>> {
        let p = file.get_private();
        if p.is_null() {
            return Err(ENODEV);
        }
        // SAFETY: `p` was stored via `Arc::into_raw` in `usbfs_open` and stays live until `usbfs_release`.
        let borrowed = ManuallyDrop::new(unsafe { Arc::from_raw(p.cast::<UsbDevState>()) });
        Ok(Arc::clone(&borrowed))
    }

    /// # Safety
    /// Invoked on `open(/dev/bus/usb/BBB/DDD)`.
    unsafe extern "C" fn usbfs_open(ctx: *mut c_void, file: *const HkFile) -> i32 {
        if ctx.is_null() || file.is_null() {
            return ENODEV;
        }
        // SAFETY: `ctx` is `Arc<UsbDevNode>` owned by the `ModCharDev`.
        let node = ManuallyDrop::new(unsafe { Arc::from_raw(ctx.cast::<UsbDevNode>()) });
        if node.is_disconnected() {
            return ENODEV;
        }
        let build = || -> ModResult<Arc<UsbDevState>> {
            try_arc(UsbDevState {
                node: Arc::clone(&node),
                async_state: IrqSpinlock::try_new(
                    AsyncState {
                        pending: AsyncList::new(1),
                        completed: AsyncList::new(2),
                        disconnected: false,
                    },
                    6,
                )?,
                wait: WaitQueue::try_new()?,
                ifclaimed: SleepMutex::try_new(0, 2)?,
            })
        };
        let ps = match build() {
            Ok(p) => p,
            Err(e) => return e,
        };
        node.add_open_file(&ps);
        // SAFETY: `file` is live; ownership transfers to `file` until `usbfs_release`.
        let f = unsafe { FileRef::from_raw(file) };
        // SAFETY: paired with `Arc::from_raw` in `usbfs_release`.
        unsafe { f.set_private(Arc::into_raw(ps).cast_mut().cast::<c_void>()) };
        0
    }

    /// # Safety
    /// Invoked on final `close` of a `/dev/bus/usb/BBB/DDD` fd.
    unsafe extern "C" fn usbfs_release(_ctx: *mut c_void, file: *const HkFile) {
        if file.is_null() {
            return;
        }
        // SAFETY: `file` is live.
        let f = unsafe { FileRef::from_raw(file) };
        let p = f.get_private();
        if !p.is_null() {
            // SAFETY: clear private before dropping.
            unsafe { f.set_private(core::ptr::null_mut()) };
            // SAFETY: reclaims the `Arc<UsbDevState>` stored in `usbfs_open`.
            let ps = unsafe { Arc::from_raw(p.cast::<UsbDevState>()) };
            ps.cleanup_on_close();
            ps.node.remove_open_file(&ps);
        }
    }

    /// # Safety
    /// Invoked on `read(/dev/bus/usb/BBB/DDD)`.
    unsafe extern "C" fn usbfs_read(
        _ctx: *mut c_void,
        file: *const HkFile,
        dst: *mut HkIovDest,
        has_pos: bool,
        pos_arg: u64,
        read_out: *mut usize,
    ) -> i32 {
        let work = || -> ModResult<usize> {
            // SAFETY: `file` and `dst` are live for this call.
            let f = unsafe { FileRef::from_raw(file) };
            // SAFETY: `dst` is live for this call.
            let mut to = unsafe { IovDestRef::from_raw(dst) };
            let ps = state_of(f)?;
            if ps.is_disconnected() {
                return Err(ENODEV);
            }
            let pos = if has_pos { pos_arg } else { f.pos() };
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
            if !has_pos && copied > 0 {
                f.set_pos(pos + copied as u64);
            }
            Ok(copied)
        };
        match work() {
            Ok(n) => {
                // SAFETY: `read_out` is writable.
                unsafe { *read_out = n };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked on `llseek(/dev/bus/usb/BBB/DDD)`.
    unsafe extern "C" fn usbfs_llseek(
        _ctx: *mut c_void,
        file: *const HkFile,
        offset: i64,
        whence: i32,
        new_pos_out: *mut u64,
    ) -> i32 {
        let work = || -> ModResult<u64> {
            // SAFETY: `file` is live.
            let f = unsafe { FileRef::from_raw(file) };
            let ps = state_of(f)?;
            let size =
                (ps.node.dev.raw_device_desc.len() + ps.node.dev.raw_config_desc.len()) as u64;
            f.generic_llseek(size, offset, whence)
        };
        match work() {
            Ok(p) => {
                // SAFETY: `new_pos_out` is writable.
                unsafe { *new_pos_out = p };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked on `ioctl(/dev/bus/usb/BBB/DDD, cmd, arg)`.
    unsafe extern "C" fn usbfs_ioctl(
        _ctx: *mut c_void,
        file: *const HkFile,
        cmd: u32,
        arg: u64,
        ret_out: *mut i64,
    ) -> i32 {
        let work = || -> ModResult<i64> {
            // SAFETY: `file` is live.
            let f = unsafe { FileRef::from_raw(file) };
            let ps = state_of(f)?;
            match cmd {
                ioc::USBDEVFS_CONTROL => proc_control(&ps, arg),
                ioc::USBDEVFS_BULK => proc_bulk(&ps, arg),
                ioc::USBDEVFS_RESETEP => proc_resetep(&ps, arg),
                ioc::USBDEVFS_CLEAR_HALT => proc_clear_halt(&ps, arg),
                ioc::USBDEVFS_SETINTERFACE => proc_setinterface(&ps, arg),
                ioc::USBDEVFS_SETCONFIGURATION => proc_setconfiguration(&ps, arg),
                ioc::USBDEVFS_GETDRIVER => proc_getdriver(&ps, arg),
                ioc::USBDEVFS_CLAIMINTERFACE => {
                    if ps.is_disconnected() {
                        return Err(ENODEV);
                    }
                    ioctl_write::<u32>(arg, |ifno| claim_interface_num(&ps, ifno))
                }
                ioc::USBDEVFS_RELEASEINTERFACE => proc_releaseinterface(&ps, arg),
                ioc::USBDEVFS_DISCONNECT_CLAIM => proc_disconnect_claim(&ps, arg),
                ioc::USBDEVFS_IOCTL => proc_ioctl(&ps, arg),
                ioc::USBDEVFS_SUBMITURB => proc_submiturb(&ps, arg),
                ioc::USBDEVFS_DISCARDURB => proc_discardurb(&ps, arg),
                ioc::USBDEVFS_REAPURB => proc_reapurb(&ps, arg, false),
                ioc::USBDEVFS_REAPURBNDELAY => proc_reapurb(&ps, arg, true),
                ioc::USBDEVFS_CONNECTINFO => {
                    if ps.is_disconnected() {
                        return Err(ENODEV);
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
                        return Err(ENODEV);
                    }
                    Ok(linux_usb_speed(ps.node.dev.speed))
                }
                ioc::USBDEVFS_RESET => {
                    if ps.is_disconnected() {
                        return Err(ENODEV);
                    }
                    Ok(0)
                }
                _ => Err(ENOTTY),
            }
        };
        match work() {
            Ok(v) => {
                // SAFETY: `ret_out` is writable.
                unsafe { *ret_out = v };
                0
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked on `poll(/dev/bus/usb/BBB/DDD)`.
    unsafe extern "C" fn usbfs_poll(
        _ctx: *mut c_void,
        file: *const HkFile,
        pt: *mut HkPollTable,
    ) -> u16 {
        // SAFETY: `file` is live.
        let f = unsafe { FileRef::from_raw(file) };
        let Ok(ps) = state_of(f) else {
            return POLLERR | POLLHUP;
        };
        // SAFETY: `pt` is null or live.
        let mut table = unsafe { PollTableRef::from_raw(pt) };
        table.poll_wait(&ps.wait);
        let mut mask = 0u16;
        if !ps.async_state.lock().completed.is_empty() {
            mask |= POLLOUT | POLLWRNORM;
        }
        if ps.is_disconnected() {
            mask |= POLLERR | POLLHUP;
        }
        mask
    }

    /// # Safety
    /// Invoked once when the `ModCharDev` for `/dev/bus/usb/BBB/DDD` drops.
    unsafe extern "C" fn usbfs_drop_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Arc::into_raw(node.clone())` in `register_usb_chardev`.
            unsafe { drop(Arc::from_raw(ctx.cast::<UsbDevNode>())) };
        }
    }

    /// Devnode callback (`bus/usb/BBB/DDD`, mode `0o664`).
    ///
    /// # Safety
    /// Invoked by kernel devtmpfs when creating/removing a `usb_device` node.
    pub unsafe extern "C" fn usb_devnode_cb(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        buf: *mut u8,
        cap: usize,
        len_out: *mut usize,
        mode_out: *mut u16,
    ) -> bool {
        let Some(n) = usb_devnode_of_raw(dev) else {
            return false;
        };
        let path = format!("bus/usb/{:03}/{:03}", n.busnum, n.devnum);
        let bytes = path.as_bytes();
        let copy = bytes.len().min(cap);
        if copy > 0 && !buf.is_null() {
            // SAFETY: `buf` is writable for `cap` bytes.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, copy) };
        }
        if !len_out.is_null() {
            // SAFETY: `len_out` is writable.
            unsafe { *len_out = bytes.len() };
        }
        if !mode_out.is_null() {
            // SAFETY: `mode_out` is writable.
            unsafe { *mode_out = 0o664 };
        }
        true
    }

    pub fn register_usb_chardev(
        node: &Arc<UsbDevNode>,
    ) -> ModResult<((u16, u16), CharDevRegistration)> {
        let g = globals().ok_or(ENODEV)?;
        let (maj, min) = usb_devt(node.busnum, node.devnum);
        let name = format!("usbdev{}.{}", node.busnum, node.devnum);
        let ctx_raw = Arc::into_raw(node.clone()).cast_mut().cast::<c_void>();
        let ops = HkCharDevOps {
            ctx: ctx_raw,
            open: Some(usbfs_open),
            release: Some(usbfs_release),
            read: Some(usbfs_read),
            write: None,
            llseek: Some(usbfs_llseek),
            ioctl: Some(usbfs_ioctl),
            poll: Some(usbfs_poll),
            drop_ctx: Some(usbfs_drop_ctx),
            can_poll: true,
            positional: true,
            _pad: [0; 6],
        };
        // SAFETY: callbacks live until `usbfs_drop_ctx`; `g.owner` pins `usbcore.ko`
        // while any `/dev/bus/usb/BBB/DDD` fd is open.
        let reg = unsafe {
            CharDevRegistration::register_raw(
                chr_major::USB_DEVICE,
                min,
                &name,
                Some(&g.owner),
                ops,
            )
        }?;
        Ok(((maj, min), reg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};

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

        assert_eq!((ioc::USBDEVFS_CONTROL >> 16) & 0x3FFF, 24);
        assert_eq!((ioc::USBDEVFS_BULK >> 16) & 0x3FFF, 24);
        assert_eq!((ioc::USBDEVFS_GETDRIVER >> 16) & 0x3FFF, 260);
        assert_eq!((ioc::USBDEVFS_SUBMITURB >> 16) & 0x3FFF, 56);
        assert_eq!((ioc::USBDEVFS_CONNECTINFO >> 16) & 0x3FFF, 8);
        assert_eq!((ioc::USBDEVFS_IOCTL >> 16) & 0x3FFF, 16);
        assert_eq!((ioc::USBDEVFS_DISCONNECT_CLAIM >> 16) & 0x3FFF, 264);

        assert_eq!(usb_devt(1, 1), (189, 0));
        assert_eq!(usb_devt(2, 3), (189, 130));
    }
}
