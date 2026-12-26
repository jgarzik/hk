//! Host Controller abstraction (`UsbHcd`) inside `usbcore.ko` wrapping a
//! loadable HCD module's `HkUsbHcdOps` (e.g. `xhci_hcd.ko`).

#![cfg(not(test))]

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use hk_mod::abi::PAGE_SIZE;
use hk_mod::dma::DmaBox;
use hk_mod::err::ModResult;
use hk_mod::sync::cond_resched;
use hk_mod::try_box;
use hk_usb_abi::{
    HkUsbHcdOps, HkUsbUrb, HkUsbUrbReq, SetupPacket, SlotTopology, USB_CTRL_GET_TIMEOUT,
    USB_CTRL_SET_TIMEOUT, USB_DT_CONFIG_SIZE, USB_DT_DEVICE_SIZE, UsbEndpoint, UsbError,
    UsbInterface, UsbSpeed, config_total_length, cur_altsettings, descriptor_type, parse_config,
    parse_device_desc,
};

use crate::ko::UsbDevice;
use crate::message::usb_control_msg;
use crate::urb::GivebackBh;

/// A registered USB host controller (`HkUsbHcd`).
pub struct UsbHcd {
    ops: HkUsbHcdOps,
    ctx_owned: AtomicBool,
    detached: AtomicBool,
    active_calls: AtomicU32,
    bh: GivebackBh,
}

// SAFETY: HCD module warrants `ops.ctx` is `Send + Sync` and synchronized internally.
unsafe impl Send for UsbHcd {}
// SAFETY: same as Send.
unsafe impl Sync for UsbHcd {}

struct HcdOpsGuard<'a>(&'a UsbHcd);

impl Drop for HcdOpsGuard<'_> {
    fn drop(&mut self) {
        self.0.active_calls.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for UsbHcd {
    fn drop(&mut self) {
        if self.ctx_owned.swap(false, Ordering::AcqRel)
            && let Some(f) = self.ops.drop_ctx
        {
            // SAFETY: `ops.ctx` is now unshared and `remove()` did not run.
            unsafe { f(self.ops.ctx) };
        }
    }
}

impl UsbHcd {
    pub fn try_new(ops: HkUsbHcdOps) -> ModResult<Self> {
        let bh = match GivebackBh::try_new() {
            Ok(b) => b,
            Err(e) => {
                if let Some(f) = ops.drop_ctx {
                    // SAFETY: `ops.ctx` ownership transferred to `UsbHcd::try_new`; drop on failure.
                    unsafe { f(ops.ctx) };
                }
                return Err(e);
            }
        };
        Ok(Self {
            ops,
            ctx_owned: AtomicBool::new(true),
            detached: AtomicBool::new(false),
            active_calls: AtomicU32::new(0),
            bh,
        })
    }

    fn acquire_ops(&self) -> Option<HcdOpsGuard<'_>> {
        self.active_calls.fetch_add(1, Ordering::SeqCst);
        if self.detached.load(Ordering::SeqCst) {
            self.active_calls.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(HcdOpsGuard(self))
    }

    /// Synchronously detach the HCD module's callbacks and drop `ops.ctx` before
    /// the HCD module unloads, so orphaned `Arc<UsbDevNode>` / `Arc<UsbHcd>` refs
    /// (e.g., an open `/dev/bus/usb/BBB/DDD` fd) never invoke `drop_ctx` after the
    /// HCD `.ko` is unmapped.
    pub fn remove(&self) {
        self.detached.store(true, Ordering::SeqCst);
        while self.active_calls.load(Ordering::SeqCst) != 0 {
            cond_resched();
        }
        if self.ctx_owned.swap(false, Ordering::AcqRel)
            && let Some(f) = self.ops.drop_ctx
        {
            // SAFETY: `detached == true`, `active_calls == 0`, single-drop via `ctx_owned`.
            unsafe { f(self.ops.ctx) };
        }
    }

    pub fn bh(&self) -> &GivebackBh {
        &self.bh
    }

    /// Coherent transfer buffer aligned so the first 64 KiB never crosses a
    /// 64 KiB boundary (matching `xhci.rs` `buffer_alloc`).
    pub fn buffer_alloc(&self, size: usize) -> Option<DmaBox> {
        let align = size.next_power_of_two().clamp(PAGE_SIZE, 1 << 16);
        DmaBox::alloc_aligned(self.ops.dma_mask, size, align, false)
    }

    pub(crate) fn urb_enqueue(
        &self,
        urb: *const HkUsbUrb,
        req: &HkUsbUrbReq,
    ) -> Result<(), UsbError> {
        let Some(_g) = self.acquire_ops() else {
            return Err(UsbError::NoDevice);
        };
        // SAFETY: `self.ops.ctx`, `urb`, and `req` are valid while `_g` is held.
        let rc = unsafe { (self.ops.urb_enqueue)(self.ops.ctx, urb, req) };
        UsbError::from_code(rc)
    }

    pub(crate) fn urb_dequeue(
        &self,
        urb: *const HkUsbUrb,
        status: UsbError,
    ) -> Result<(), UsbError> {
        let Some(_g) = self.acquire_ops() else {
            return Err(UsbError::NoDevice);
        };
        // SAFETY: `self.ops.ctx` and `urb` are valid while `_g` is held.
        let rc = unsafe { (self.ops.urb_dequeue)(self.ops.ctx, urb, status.to_code()) };
        UsbError::from_code(rc)
    }

    pub fn endpoint_reset(&self, slot_id: u8, ep: u8) {
        let Some(_g) = self.acquire_ops() else {
            return;
        };
        // SAFETY: `self.ops.ctx` is valid while `_g` is held.
        unsafe { (self.ops.endpoint_reset)(self.ops.ctx, slot_id, ep) };
    }

    pub fn root_port_status(&self, hw_port: u8) -> u32 {
        let Some(_g) = self.acquire_ops() else {
            return 0;
        };
        // SAFETY: `self.ops.ctx` is valid while `_g` is held.
        unsafe { (self.ops.root_port_status)(self.ops.ctx, hw_port) }
    }

    pub fn root_port_reset(&self, hw_port: u8) -> Result<UsbSpeed, UsbError> {
        let Some(_g) = self.acquire_ops() else {
            return Err(UsbError::NoDevice);
        };
        // SAFETY: `self.ops.ctx` is valid while `_g` is held.
        let rc = unsafe { (self.ops.root_port_reset)(self.ops.ctx, hw_port) };
        if rc < 0 {
            UsbError::from_code(rc)?;
            return Err(UsbError::BusError);
        }
        UsbSpeed::from_xhci_speed(rc as u8).ok_or(UsbError::BusError)
    }

    pub fn root_port_clear_changes(&self, hw_port: u8) {
        let Some(_g) = self.acquire_ops() else {
            return;
        };
        // SAFETY: `self.ops.ctx` is valid while `_g` is held.
        unsafe { (self.ops.root_port_clear_changes)(self.ops.ctx, hw_port) };
    }

    pub fn root_port_power(&self, hw_port: u8, on: bool) {
        let Some(_g) = self.acquire_ops() else {
            return;
        };
        // SAFETY: `self.ops.ctx` is valid while `_g` is held.
        unsafe { (self.ops.root_port_power)(self.ops.ctx, hw_port, on) };
    }

    pub fn register_rh_notify<F: Fn() + Send + Sync + 'static>(
        &self,
        super_speed: bool,
        f: F,
    ) -> ModResult<()> {
        let Some(_g) = self.acquire_ops() else {
            return Err(hk_mod::err::ENODEV);
        };
        /// # Safety
        /// Invoked by HCD interrupt/event handler with `ctx` from `Box::into_raw`.
        unsafe extern "C" fn run<F: Fn() + Send + Sync + 'static>(ctx: *mut c_void) {
            // SAFETY: `ctx` is live `Box<F>` owned by HCD until `drop_fn`.
            unsafe { (&*ctx.cast::<F>())() };
        }
        /// # Safety
        /// Invoked once when HCD unregisters/replaces the notify callback.
        unsafe extern "C" fn drop_fn<F>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: `ctx` came from `Box::into_raw`.
                unsafe { drop(Box::from_raw(ctx.cast::<F>())) };
            }
        }
        let ctx = Box::into_raw(try_box(f)?).cast::<c_void>();
        // SAFETY: `self.ops.ctx` is valid while `_g` is held; HCD takes ownership of `ctx`.
        unsafe {
            (self.ops.register_rh_notify)(
                self.ops.ctx,
                super_speed,
                run::<F>,
                ctx,
                Some(drop_fn::<F>),
            );
        }
        Ok(())
    }

    pub fn unregister_rh_notify(&self, super_speed: bool) {
        let Some(_g) = self.acquire_ops() else {
            return;
        };
        // SAFETY: `self.ops.ctx` is valid while `_g` is held.
        unsafe { (self.ops.unregister_rh_notify)(self.ops.ctx, super_speed) };
    }

    pub fn free_device(&self, slot_id: u8) {
        if slot_id != 0
            && let Some(_g) = self.acquire_ops()
        {
            // SAFETY: `self.ops.ctx` is valid while `_g` is held.
            unsafe { (self.ops.free_device)(self.ops.ctx, slot_id) };
        }
    }

    pub fn update_hub_device(
        &self,
        slot_id: u8,
        speed: UsbSpeed,
        num_ports: u8,
        ttt: u8,
        mtt: bool,
    ) -> Result<(), UsbError> {
        let Some(_g) = self.acquire_ops() else {
            return Err(UsbError::NoDevice);
        };
        // SAFETY: `self.ops.ctx` is valid while `_g` is held.
        let rc = unsafe {
            (self.ops.update_hub_device)(self.ops.ctx, slot_id, speed as u8, num_ports, ttt, mtt)
        };
        UsbError::from_code(rc)
    }

    pub fn configure_eps(&self, slot_id: u8, eps: &[UsbEndpoint]) -> Result<(), UsbError> {
        let Some(_g) = self.acquire_ops() else {
            return Err(UsbError::NoDevice);
        };
        // SAFETY: `self.ops.ctx` and `eps` are valid while `_g` is held.
        let rc =
            unsafe { (self.ops.configure_eps)(self.ops.ctx, slot_id, eps.as_ptr(), eps.len()) };
        UsbError::from_code(rc)
    }

    fn enable_address_device(&self, topo: &SlotTopology, speed: UsbSpeed) -> Result<u8, UsbError> {
        let Some(_g) = self.acquire_ops() else {
            return Err(UsbError::NoDevice);
        };
        let mut slot_id = 0u8;
        // SAFETY: `self.ops.ctx`, `topo`, and `slot_id` are valid while `_g` is held.
        let rc = unsafe {
            (self.ops.enable_address_device)(self.ops.ctx, topo, speed as u8, &raw mut slot_id)
        };
        UsbError::from_code(rc)?;
        Ok(slot_id)
    }

    fn evaluate_ep0(&self, slot_id: u8, mps: u16) -> Result<(), UsbError> {
        let Some(_g) = self.acquire_ops() else {
            return Err(UsbError::NoDevice);
        };
        // SAFETY: `self.ops.ctx` is valid while `_g` is held.
        let rc = unsafe { (self.ops.evaluate_ep0)(self.ops.ctx, slot_id, mps) };
        UsbError::from_code(rc)
    }

    fn get_descriptor(&self, dev: &UsbDevice, ty: u8, len: usize) -> Result<Vec<u8>, UsbError> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(len)
            .map_err(|_| UsbError::NoResources)?;
        buf.resize(len, 0);
        let setup = SetupPacket::get_descriptor(ty, 0, len as u16);
        let n = usb_control_msg(dev, &setup, &mut buf, USB_CTRL_GET_TIMEOUT)?;
        buf.truncate(n);
        Ok(buf)
    }

    fn ep0_maxpacket(&self, dev: &UsbDevice) -> Result<(), UsbError> {
        let speed = dev.speed;
        if speed.is_super() {
            return Ok(());
        }
        let d = self.get_descriptor(dev, descriptor_type::DEVICE, 8)?;
        let mps = u16::from(*d.get(7).ok_or(UsbError::BufferError)?);
        if mps == speed.default_max_packet_size() {
            return Ok(());
        }
        if speed == UsbSpeed::Low || !matches!(mps, 8 | 16 | 32 | 64) {
            hk_mod::printkln!(
                "usbcore: slot {}: invalid ep0 maxpacket {}",
                dev.slot_id,
                mps
            );
            return Err(UsbError::InvalidParam);
        }
        self.evaluate_ep0(dev.slot_id, mps)
    }

    pub fn set_configuration(
        &self,
        dev: &UsbDevice,
        value: u8,
        intfs: &[UsbInterface],
    ) -> Result<(), UsbError> {
        let eps: Vec<UsbEndpoint> = cur_altsettings(intfs)
            .iter()
            .flat_map(|f| f.endpoints.iter().copied())
            .collect();
        self.configure_eps(dev.slot_id, &eps)?;
        let setup = SetupPacket::set_configuration(value);
        usb_control_msg(dev, &setup, &mut [], USB_CTRL_SET_TIMEOUT).map(|_| ())
    }

    fn describe(&self, dev: &mut UsbDevice) -> Result<(), UsbError> {
        self.ep0_maxpacket(dev)?;
        let d = self.get_descriptor(dev, descriptor_type::DEVICE, USB_DT_DEVICE_SIZE)?;
        let parsed = parse_device_desc(&d).ok_or(UsbError::BufferError)?;
        dev.bcd_usb = parsed.bcd_usb;
        dev.device_class = parsed.device_class;
        dev.device_subclass = parsed.device_subclass;
        dev.device_protocol = parsed.device_protocol;
        dev.max_packet_size0 = parsed.max_packet_size0;
        dev.vendor_id = parsed.vendor_id;
        dev.product_id = parsed.product_id;
        dev.bcd_device = parsed.bcd_device;
        dev.num_configurations = parsed.num_configurations;
        if d.len() >= 18 {
            dev.raw_device_desc.copy_from_slice(&d[..18]);
        }
        if dev.num_configurations == 0 {
            return Ok(());
        }
        let c = self.get_descriptor(dev, descriptor_type::CONFIGURATION, USB_DT_CONFIG_SIZE)?;
        let total = config_total_length(&c).ok_or(UsbError::BufferError)? as usize;
        let c = self.get_descriptor(
            dev,
            descriptor_type::CONFIGURATION,
            total.max(USB_DT_CONFIG_SIZE),
        )?;
        let (cfg, intfs) = parse_config(&c).ok_or(UsbError::BufferError)?;
        dev.raw_config_desc = c;
        if let Err(e) = self.set_configuration(dev, cfg.value, &intfs) {
            hk_mod::printkln!(
                "usbcore: slot {}: set configuration failed: {:?}",
                dev.slot_id,
                e
            );
            return Ok(());
        }
        dev.config = cfg;
        dev.interfaces = intfs;
        Ok(())
    }

    /// Enable slot, address device, read descriptors, and select active configuration.
    #[inline(never)]
    pub fn enumerate_device(
        self: &Arc<Self>,
        topo: &SlotTopology,
        speed: UsbSpeed,
    ) -> Result<UsbDevice, UsbError> {
        let slot_id = self.enable_address_device(topo, speed)?;
        let mut device = UsbDevice::new(slot_id, topo.root_hub_port, speed);
        device.bus = Some(self.clone());
        if let Err(e) = self.describe(&mut device) {
            self.free_device(slot_id);
            return Err(e);
        }
        hk_mod::printkln!(
            "usbcore: rh_port {} route {:#x} slot {} {:?}: {:04x}:{:04x} class {:02x}, cfg {}, {} intfs",
            topo.root_hub_port,
            topo.route_string,
            slot_id,
            speed,
            device.vendor_id,
            device.product_id,
            device.device_class,
            device.config.value,
            device.interfaces.len()
        );
        Ok(device)
    }
}
