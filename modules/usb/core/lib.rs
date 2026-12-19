//! Loadable USB Core (`usbcore.ko`, Linux `drivers/usb/core/`).
//!
//! Owns `/sys/bus/usb` (`USB_BUS`, `new_id`/`remove_id`), the `"usb"` generic
//! device driver, the `"hub"` root/external hub driver, the `"usbfs"` character
//! device interface (`/dev/bus/usb/BBB/DDD`, major 189), `usb_bh` and
//! `usb_hub_wq` workqueues, URB lifecycle, and all `hk_usb_*` `__ksymtab`
//! exports for `xhci_hcd.ko`, `usb_storage.ko`, and `ftdi_sio.ko`.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod devio;
pub mod driver;
pub mod hcd;
pub mod hub;
pub mod message;
pub mod urb;

/// Linux `bin2bcd`.
pub fn bcd(x: u8) -> u16 {
    u16::from(((x / 10) << 4) | (x % 10))
}

#[cfg(not(test))]
pub mod ko {
    use alloc::boxed::Box;
    use alloc::collections::{BTreeMap, VecDeque};
    use alloc::format;
    use alloc::string::String;
    use alloc::sync::{Arc, Weak};
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::fmt::Write as _;
    use core::mem::ManuallyDrop;
    use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, Ordering};

    use hk_mod::chardev::CharDevRegistration;
    use hk_mod::dev::{
        Bus, DeviceRef, Driver, UeventEnv, bus_hex_fields, dev_create_file_show, device_args_named,
        device_create_raw, driver_attach_raw, driver_ctx_raw, driver_name_raw,
        knode_create_file_wo,
    };
    use hk_mod::drv_abi::{
        HkBus, HkBusOps, HkDevice, HkDriver, HkDriverOps, HkKNode, HkUeventEnv, hk_device_data,
        hk_device_parent, hk_device_put, hk_driver_register, hk_driver_unregister,
    };
    use hk_mod::err::{EINVAL, ENODEV, ENOMEM, ENOSPC, ModResult};
    use hk_mod::sync::{Ida, ModuleOwner, SleepMutex, SpinLock, WaitQueue};
    use hk_mod::work::{HK_WQ_HIGHPRI, Workqueue};
    use hk_mod::{try_arc, try_box};
    use hk_usb_abi::{
        EndpointType, HkUsbHcd, HkUsbHcdOps, HkUsbIntf, HkUsbIntfInfo, HkUsbRootHub, HkUsbUrb,
        Pipe, SetupPacket, SlotTopology, UsbConfig, UsbDeviceId, UsbEndpoint, UsbError,
        UsbInterface, UsbSpeed, class, cur_altsettings, descriptor_type, id_match,
    };

    use super::bcd;
    use crate::devio::imp::{UsbDevState, register_usb_chardev, usb_devnode_cb, usbfs_driver_ops};
    use crate::driver::{
        UsbDeviceMatchInfo, id_matches, modalias, product_env_strings, usb_match_id,
    };
    use crate::hcd::UsbHcd;
    use crate::hub::imp::{HUB_IDS, PendingHubScan, hub_driver_ops};
    use crate::message::{clear_halt, usb_bulk_msg_len, usb_control_msg};
    use crate::urb::{
        Urb, UrbComplete, usb_hcd_giveback_urb, usb_kill_urb, usb_poison_urb, usb_submit_urb,
        usb_unlink_urb,
    };

    /// Represents a connected USB device inside `usbcore.ko`.
    #[derive(Clone)]
    pub struct UsbDevice {
        pub bus: Option<Arc<UsbHcd>>,
        pub slot_id: u8,
        pub speed: UsbSpeed,
        pub port: u8,
        pub bcd_usb: u16,
        pub vendor_id: u16,
        pub product_id: u16,
        pub bcd_device: u16,
        pub device_class: u8,
        pub device_subclass: u8,
        pub device_protocol: u8,
        pub max_packet_size0: u8,
        pub num_configurations: u8,
        pub config: UsbConfig,
        pub interfaces: Vec<UsbInterface>,
        pub raw_device_desc: [u8; 18],
        pub raw_config_desc: Vec<u8>,
    }

    impl UsbDevice {
        pub fn new(slot_id: u8, port: u8, speed: UsbSpeed) -> Self {
            Self {
                bus: None,
                slot_id,
                speed,
                port,
                bcd_usb: 0,
                vendor_id: 0,
                product_id: 0,
                bcd_device: 0,
                device_class: 0,
                device_subclass: 0,
                device_protocol: 0,
                max_packet_size0: 0,
                num_configurations: 0,
                config: UsbConfig::default(),
                interfaces: Vec::new(),
                raw_device_desc: [0u8; 18],
                raw_config_desc: Vec::new(),
            }
        }

        pub fn match_info(&self) -> UsbDeviceMatchInfo {
            UsbDeviceMatchInfo {
                vendor_id: self.vendor_id,
                product_id: self.product_id,
                bcd_device: self.bcd_device,
                device_class: self.device_class,
                device_subclass: self.device_subclass,
                device_protocol: self.device_protocol,
            }
        }
    }

    // ========================================================================
    // Global state (field order defines `mod_exit` teardown order!)
    // ========================================================================

    struct DynIdEntry {
        drv: String,
        id: UsbDeviceId,
    }

    pub struct UsbCoreGlobals {
        // 1. Drivers unregistered first
        pub usbfs_driver: Driver,
        pub hub_driver: Driver,
        pub generic_driver: Driver,
        // 2. Workqueues drained & stopped next
        pub hub_wq: Workqueue,
        pub bh_wq: Workqueue,
        // 3. Bus unregistered after all its drivers
        pub bus: Bus,
        // 4. Support state
        pub bus_ida: Arc<Ida>,
        dynids: SleepMutex<Vec<DynIdEntry>>,
        pub usbfs_claims: SleepMutex<BTreeMap<usize, (Weak<UsbDevState>, u8)>>,
        pub kill_urb_wq: WaitQueue,
        pub pending_hub_scans: SleepMutex<Option<VecDeque<PendingHubScan>>>,
        pub owner: ModuleOwner,
    }

    static GLOBALS: AtomicPtr<UsbCoreGlobals> = AtomicPtr::new(core::ptr::null_mut());

    pub fn globals() -> Option<&'static UsbCoreGlobals> {
        let p = GLOBALS.load(Ordering::Acquire);
        if p.is_null() {
            None
        } else {
            // SAFETY: initialized in `usbcore_init` before publishing and freed in `usbcore_exit`.
            Some(unsafe { &*p })
        }
    }

    // ========================================================================
    // Per-bus devnum & busnum allocators
    // ========================================================================

    const USB_MAXBUS: u32 = 64;

    pub struct UsbDevnumAlloc {
        ida: Ida,
    }

    impl UsbDevnumAlloc {
        fn try_new() -> ModResult<Self> {
            Ok(Self {
                ida: Ida::try_new()?,
            })
        }

        fn alloc(&self) -> ModResult<u8> {
            let raw = self.ida.alloc();
            let devnum = raw.saturating_add(2);
            if devnum > 127 {
                self.ida.free(raw);
                return Err(ENOSPC);
            }
            Ok(devnum as u8)
        }

        fn free(&self, devnum: u8) {
            if devnum >= 2 {
                self.ida.free(u32::from(devnum - 2));
            }
        }
    }

    struct UsbDevnumGuard {
        alloc: Arc<UsbDevnumAlloc>,
        devnum: u8,
    }

    impl Drop for UsbDevnumGuard {
        fn drop(&mut self) {
            self.alloc.free(self.devnum);
        }
    }

    struct UsbBusnum {
        ida: Arc<Ida>,
        busnum: u8,
    }

    impl UsbBusnum {
        fn alloc(ida: &Arc<Ida>) -> ModResult<Self> {
            let raw = ida.alloc();
            let busnum = raw.saturating_add(1);
            if busnum >= USB_MAXBUS {
                ida.free(raw);
                hk_mod::printkln!("usbcore: failed to get bus number");
                return Err(ENOSPC);
            }
            Ok(Self {
                ida: ida.clone(),
                busnum: busnum as u8,
            })
        }
    }

    impl Drop for UsbBusnum {
        fn drop(&mut self) {
            if self.busnum >= 1 {
                self.ida.free(u32::from(self.busnum - 1));
            }
        }
    }

    // ========================================================================
    // Device & interface nodes stored in `Device::data`
    // ========================================================================

    pub struct UsbDevNode {
        pub dev: UsbDevice,
        pub busnum: u8,
        pub devnum: u8,
        pub devpath: String,
        pub maxchild: AtomicU8,
        pub rh_ports: Vec<u8>,
        pub topo: SlotTopology,
        pub devnum_alloc: Arc<UsbDevnumAlloc>,
        // `chardev` MUST precede `_devnum_guard` so chardev unregisters before devnum is freed.
        chardev: SpinLock<Option<CharDevRegistration>>,
        _devnum_guard: Option<UsbDevnumGuard>,
        disconnected: AtomicBool,
        intfs: SleepMutex<Vec<(u8, DeviceRef)>>,
        open_files: SleepMutex<Vec<Weak<UsbDevState>>>,
    }

    impl UsbDevNode {
        pub fn is_disconnected(&self) -> bool {
            self.disconnected.load(Ordering::Acquire)
        }

        pub fn find_interface(&self, ifno: u8) -> Option<DeviceRef> {
            self.intfs
                .lock()
                .iter()
                .find(|(n, _)| *n == ifno)
                .map(|(_, d)| d.clone())
        }

        pub fn has_bound_interface(&self) -> bool {
            let intfs = self.intfs.lock().clone();
            intfs.iter().any(|(_, d)| !d.driver_ptr().is_null())
        }

        pub fn add_open_file(&self, ps: &Arc<UsbDevState>) {
            let mut files = self.open_files.lock();
            files.retain(|w| w.strong_count() > 0);
            files.push(Arc::downgrade(ps));
        }

        pub fn remove_open_file(&self, ps: &Arc<UsbDevState>) {
            let mut files = self.open_files.lock();
            files.retain(|w| w.upgrade().is_some_and(|p| !Arc::ptr_eq(&p, ps)));
        }

        pub fn disconnect_open_files(&self) {
            self.disconnected.store(true, Ordering::Release);
            let live: Vec<Arc<UsbDevState>> = {
                let mut files = self.open_files.lock();
                let v = files.iter().filter_map(Weak::upgrade).collect();
                files.clear();
                v
            };
            for ps in live {
                ps.notify_disconnect();
            }
        }
    }

    pub struct UsbIntfNode {
        pub intf: UsbInterface,
    }

    /// Tagged wrapper stored in `Device::data` for every device on `USB_BUS`.
    enum UsbBusData {
        Device(Arc<UsbDevNode>),
        Interface(Arc<UsbIntfNode>),
    }

    /// # Safety
    /// Invoked once when a `USB_BUS` device drops.
    unsafe extern "C" fn drop_usb_bus_data(p: *mut c_void) {
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw(try_box(UsbBusData))`.
            unsafe { drop(Box::from_raw(p.cast::<UsbBusData>())) };
        }
    }

    pub(crate) fn usb_devnode_of_raw(dev: *const HkDevice) -> Option<Arc<UsbDevNode>> {
        if dev.is_null() {
            return None;
        }
        // SAFETY: `dev` is live; `data` is either null or a `Box<UsbBusData>`.
        let p = unsafe { hk_device_data(dev) };
        if p.is_null() {
            return None;
        }
        // SAFETY: all devices on `USB_BUS` with non-null `data` store `UsbBusData`.
        match unsafe { &*p.cast::<UsbBusData>() } {
            UsbBusData::Device(n) => Some(n.clone()),
            UsbBusData::Interface(_) => None,
        }
    }

    pub(crate) fn usb_intf_of_raw(dev: *const HkDevice) -> Option<(Arc<UsbDevNode>, UsbInterface)> {
        if dev.is_null() {
            return None;
        }
        // SAFETY: `dev` is live.
        let p = unsafe { hk_device_data(dev) };
        if p.is_null() {
            return None;
        }
        // SAFETY: all devices on `USB_BUS` with non-null `data` store `UsbBusData`.
        let intf = match unsafe { &*p.cast::<UsbBusData>() } {
            UsbBusData::Interface(f) => f.intf.clone(),
            UsbBusData::Device(_) => return None,
        };
        // SAFETY: `dev` is live; `hk_device_parent` returns an owned parent ref.
        let parent = unsafe { hk_device_parent(dev) };
        if parent.is_null() {
            return None;
        }
        let node = usb_devnode_of_raw(parent);
        // SAFETY: release owned parent ref.
        unsafe { hk_device_put(parent) };
        Some((node?, intf))
    }

    /// Handle exposed to USB class drivers (`HkUsbIntf`).
    pub struct UsbIntfHandle {
        pub node: Arc<UsbDevNode>,
        pub intf: UsbInterface,
    }

    // ========================================================================
    // Driver wrapper, `USB_BUS` match, uevent, and `new_id`/`remove_id`
    // ========================================================================

    struct UsbDrvCtx {
        drv_name: String,
        is_device_driver: bool,
        ids: Vec<UsbDeviceId>,
        inner: HkDriverOps,
    }

    /// # Safety
    /// Invoked by kernel driver core when a USB driver binds a device/interface.
    unsafe extern "C" fn usb_drv_probe(
        ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        // SAFETY: `ctx` is a live `UsbDrvCtx`.
        let c = unsafe { &*ctx.cast::<UsbDrvCtx>() };
        // SAFETY: delegate to inner driver `probe`.
        unsafe { (c.inner.probe)(c.inner.ctx, dev, bound_out) }
    }

    /// # Safety
    /// Invoked once when a USB driver unregisters.
    unsafe extern "C" fn usb_drv_drop_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Box::into_raw(try_box(UsbDrvCtx))`.
            let c = unsafe { Box::from_raw(ctx.cast::<UsbDrvCtx>()) };
            if let Some(g) = globals() {
                g.dynids.lock().retain(|e| e.drv != c.drv_name);
            }
            if let Some(f) = c.inner.drop_ctx {
                // SAFETY: inner `drop_ctx` matches `inner.ctx`.
                unsafe { f(c.inner.ctx) };
            }
        }
    }

    /// # Safety
    /// Invoked by kernel driver core on `USB_BUS`.
    unsafe extern "C" fn usb_bus_match(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        drv: *const HkDriver,
    ) -> bool {
        // SAFETY: `drv` is live.
        let dctx = unsafe { driver_ctx_raw(drv) };
        if dctx.is_null() {
            return false;
        }
        // SAFETY: every driver registered on `USB_BUS` stores `UsbDrvCtx`.
        let c = unsafe { &*dctx.cast::<UsbDrvCtx>() };
        if c.is_device_driver {
            usb_devnode_of_raw(dev).is_some()
        } else if let Some((node, intf)) = usb_intf_of_raw(dev) {
            let mi = node.dev.match_info();
            let dynamic = globals().is_some_and(|g| {
                g.dynids
                    .lock()
                    .iter()
                    .any(|e| e.drv == c.drv_name && id_matches(&e.id, &mi, &intf))
            });
            dynamic || usb_match_id(&c.ids, &mi, &intf).is_some()
        } else {
            false
        }
    }

    /// # Safety
    /// Invoked by kernel driver core for `USB_BUS` uevents.
    unsafe extern "C" fn usb_bus_uevent(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        env_raw: *mut HkUeventEnv,
    ) {
        // SAFETY: `env_raw` is live for this callback.
        let mut env = unsafe { UeventEnv::from_raw(env_raw) };
        if let Some(n) = usb_devnode_of_raw(dev) {
            let (prod, ty) = product_env_strings(&n.dev.match_info());
            env.add(&prod);
            env.add(&ty);
            env.add(&format!("BUSNUM={:03}", n.busnum));
            env.add(&format!("DEVNUM={:03}", n.devnum));
        } else if let Some((n, f)) = usb_intf_of_raw(dev) {
            let mi = n.dev.match_info();
            let (prod, ty) = product_env_strings(&mi);
            env.add(&prod);
            env.add(&ty);
            env.add(&format!(
                "INTERFACE={}/{}/{}",
                f.class, f.subclass, f.protocol
            ));
            env.add(&format!("MODALIAS={}", modalias(&mi, &f)));
        }
    }

    /// # Safety
    /// Invoked by kernel driver core when creating a `USB_BUS` driver's sysfs directory.
    unsafe extern "C" fn usb_bus_drv_attrs(
        _ctx: *mut c_void,
        drv: *const HkDriver,
        dir: *const HkKNode,
    ) {
        // SAFETY: `drv` is live.
        let dctx = unsafe { driver_ctx_raw(drv) };
        if dctx.is_null() {
            return;
        }
        // SAFETY: `dctx` is `UsbDrvCtx`.
        let c = unsafe { &*dctx.cast::<UsbDrvCtx>() };
        if c.is_device_driver {
            return;
        }
        // SAFETY: `drv` is live.
        let drv_name = unsafe { driver_name_raw(drv) };
        let drv_addr = drv as usize;
        let name_new = drv_name.clone();
        let new_id_store = move |data: &[u8]| {
            let g = globals().ok_or(ENODEV)?;
            let f = bus_hex_fields(data, 5);
            if f.len() < 2 {
                return Err(EINVAL);
            }
            let mut id = UsbDeviceId::device(f[0] as u16, f[1] as u16);
            if f.len() > 2 && f[2] != 0 {
                if f[2] > 255 {
                    return Err(EINVAL);
                }
                id.b_interface_class = f[2] as u8;
                id.match_flags |= id_match::INT_CLASS;
            }
            let entry = DynIdEntry {
                drv: name_new.clone(),
                id,
            };
            {
                let mut list = g.dynids.lock();
                list.push(entry);
            }
            // SAFETY: attribute active ref keeps `drv` alive while `store` runs.
            unsafe { driver_attach_raw(drv_addr as *const HkDriver) };
            Ok(data.len())
        };
        // SAFETY: `dir` is live; attribute is removed before `drv` unregisters.
        let _ = unsafe { knode_create_file_wo(dir, "new_id", 0o200, new_id_store) };
        let name_rem = drv_name;
        // SAFETY: `dir` is live.
        let _ = unsafe {
            knode_create_file_wo(dir, "remove_id", 0o200, move |data| {
                let g = globals().ok_or(ENODEV)?;
                let f = bus_hex_fields(data, 2);
                if f.len() < 2 {
                    return Err(EINVAL);
                }
                let (v, p) = (f[0] as u16, f[1] as u16);
                let mut list = g.dynids.lock();
                if let Some(pos) = list
                    .iter()
                    .position(|e| e.drv == name_rem && e.id.id_vendor == v && e.id.id_product == p)
                {
                    list.remove(pos);
                }
                Ok(data.len())
            })
        };
    }

    // ========================================================================
    // Sysfs attributes (`usb_dev_attrs`, `usb_intf_attrs`)
    // ========================================================================

    fn speed_mbps(s: UsbSpeed) -> &'static str {
        match s {
            UsbSpeed::Low => "1.5",
            UsbSpeed::Full => "12",
            UsbSpeed::High => "480",
            UsbSpeed::Super => "5000",
            UsbSpeed::SuperPlus => "10000",
        }
    }

    fn max_power_ma(d: &UsbDevice) -> u32 {
        u32::from(d.config.max_power) * if d.speed.is_super() { 8 } else { 2 }
    }

    /// # Safety
    /// `dev` must be a live `*const HkDevice` during its `attrs` callback.
    #[inline(never)]
    unsafe fn add_str_attr(dev: *const HkDevice, name: &str, v: String) -> ModResult<()> {
        // SAFETY: `dev` is live during `attrs` callback.
        unsafe { dev_create_file_show(dev, name, 0o444, move |o| o.bytes(v.as_bytes())) }
    }

    /// # Safety
    /// Invoked by `hk_device_create` for `DEVTYPE=usb_device`.
    unsafe extern "C" fn usb_dev_attrs_cb(_ctx: *mut c_void, dev: *const HkDevice) -> i32 {
        let create = || -> ModResult<()> {
            let Some(n) = usb_devnode_of_raw(dev) else {
                return Ok(());
            };
            let d = &n.dev;
            let cfg = |s: String| {
                if d.config.value != 0 {
                    s
                } else {
                    String::new()
                }
            };
            // SAFETY: `dev` is live during `attrs` callback.
            unsafe {
                add_str_attr(dev, "idVendor", format!("{:04x}\n", d.vendor_id))?;
                add_str_attr(dev, "idProduct", format!("{:04x}\n", d.product_id))?;
                add_str_attr(dev, "bcdDevice", format!("{:04x}\n", d.bcd_device))?;
                add_str_attr(dev, "bDeviceClass", format!("{:02x}\n", d.device_class))?;
                add_str_attr(
                    dev,
                    "bDeviceSubClass",
                    format!("{:02x}\n", d.device_subclass),
                )?;
                add_str_attr(
                    dev,
                    "bDeviceProtocol",
                    format!("{:02x}\n", d.device_protocol),
                )?;
                add_str_attr(
                    dev,
                    "bNumConfigurations",
                    format!("{}\n", d.num_configurations),
                )?;
                add_str_attr(dev, "bMaxPacketSize0", format!("{}\n", d.max_packet_size0))?;
                add_str_attr(
                    dev,
                    "bConfigurationValue",
                    cfg(format!("{}\n", d.config.value)),
                )?;
                add_str_attr(
                    dev,
                    "bNumInterfaces",
                    cfg(format!("{:2}\n", d.config.num_interfaces)),
                )?;
                add_str_attr(
                    dev,
                    "bmAttributes",
                    cfg(format!("{:2x}\n", d.config.attributes)),
                )?;
                add_str_attr(dev, "bMaxPower", cfg(format!("{}mA\n", max_power_ma(d))))?;
                add_str_attr(dev, "speed", format!("{}\n", speed_mbps(d.speed)))?;
                add_str_attr(dev, "busnum", format!("{}\n", n.busnum))?;
                add_str_attr(dev, "devnum", format!("{}\n", n.devnum))?;
                add_str_attr(dev, "devpath", format!("{}\n", n.devpath))?;
                add_str_attr(
                    dev,
                    "version",
                    format!("{:2x}.{:02x}\n", d.bcd_usb >> 8, d.bcd_usb & 0xff),
                )?;
                let node = n.clone();
                dev_create_file_show(dev, "maxchild", 0o444, move |o| {
                    let _ = writeln!(o, "{}", node.maxchild.load(Ordering::Acquire));
                })?;
            }
            Ok(())
        };
        match create() {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked by `hk_device_create` for `DEVTYPE=usb_interface`.
    unsafe extern "C" fn usb_intf_attrs_cb(_ctx: *mut c_void, dev: *const HkDevice) -> i32 {
        let create = || -> ModResult<()> {
            let Some((n, f)) = usb_intf_of_raw(dev) else {
                return Ok(());
            };
            let mi = n.dev.match_info();
            // SAFETY: `dev` is live during `attrs` callback.
            unsafe {
                add_str_attr(dev, "bInterfaceNumber", format!("{:02x}\n", f.number))?;
                add_str_attr(
                    dev,
                    "bAlternateSetting",
                    format!("{:2}\n", f.alternate_setting),
                )?;
                add_str_attr(dev, "bNumEndpoints", format!("{:02x}\n", f.num_endpoints))?;
                add_str_attr(dev, "bInterfaceClass", format!("{:02x}\n", f.class))?;
                add_str_attr(dev, "bInterfaceSubClass", format!("{:02x}\n", f.subclass))?;
                add_str_attr(dev, "bInterfaceProtocol", format!("{:02x}\n", f.protocol))?;
                add_str_attr(dev, "modalias", format!("{}\n", modalias(&mi, &f)))?;
            }
            Ok(())
        };
        match create() {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    // ========================================================================
    // Root hub descriptors, device registration & `"usb"` generic driver
    // ========================================================================

    fn root_hub_desc(super_speed: bool) -> UsbDevice {
        let ver = |s: &str| s.parse::<u8>().unwrap_or(0);
        let bcd_dev = bcd(ver(env!("CARGO_PKG_VERSION_MAJOR"))) << 8
            | bcd(ver(env!("CARGO_PKG_VERSION_MINOR")));
        let mut d = UsbDevice::new(
            0,
            0,
            if super_speed {
                UsbSpeed::Super
            } else {
                UsbSpeed::High
            },
        );
        d.bcd_usb = if super_speed { 0x0300 } else { 0x0200 };
        d.vendor_id = 0x1d6b;
        d.product_id = if super_speed { 0x0003 } else { 0x0002 };
        d.bcd_device = bcd_dev;
        d.device_class = class::HUB;
        d.device_protocol = if super_speed { 0x03 } else { 0x01 };
        d.max_packet_size0 = if super_speed { 9 } else { 64 };
        d.num_configurations = 1;
        d.config = UsbConfig {
            value: 1,
            num_interfaces: 1,
            attributes: 0xc0,
            max_power: 0,
        };
        let [bu0, bu1] = d.bcd_usb.to_le_bytes();
        let [vid0, vid1] = d.vendor_id.to_le_bytes();
        let [pid0, pid1] = d.product_id.to_le_bytes();
        let [bd0, bd1] = d.bcd_device.to_le_bytes();
        d.raw_device_desc = [
            18,
            descriptor_type::DEVICE,
            bu0,
            bu1,
            d.device_class,
            d.device_subclass,
            d.device_protocol,
            d.max_packet_size0,
            vid0,
            vid1,
            pid0,
            pid1,
            bd0,
            bd1,
            0,
            0,
            0,
            d.num_configurations,
        ];
        d.raw_config_desc = alloc::vec![
            9,
            descriptor_type::CONFIGURATION,
            25,
            0,
            1,
            1,
            0,
            0xc0,
            0,
            9,
            descriptor_type::INTERFACE,
            0,
            0,
            1,
            class::HUB,
            0,
            0,
            0,
            7,
            descriptor_type::ENDPOINT,
            0x81,
            0x03,
            4,
            0,
            0x0c,
        ];
        d.interfaces.push(UsbInterface {
            num_endpoints: 1,
            class: class::HUB,
            endpoints: alloc::vec![UsbEndpoint {
                address: 0x81,
                ep_type: EndpointType::Interrupt,
                max_packet_size: 4,
                interval: 0x0c,
                max_burst: 0,
                bytes_per_interval: 0,
            }],
            ..Default::default()
        });
        d
    }

    #[inline(never)]
    pub fn usb_new_device(
        parent: &DeviceRef,
        name: &str,
        node: Arc<UsbDevNode>,
    ) -> ModResult<DeviceRef> {
        let g = globals().ok_or(ENODEV)?;
        let ((maj, min), cdev) = register_usb_chardev(&node)?;
        *node.chardev.lock() = Some(cdev);

        let data_ptr = Box::into_raw(try_box(UsbBusData::Device(node.clone()))?).cast::<c_void>();
        let mut args = device_args_named(name);
        args.parent = parent.as_ptr();
        args.bus = g.bus.as_ptr();
        args.devtype = b"usb_device".as_ptr();
        args.devtype_len = b"usb_device".len();
        args.data = data_ptr;
        args.drop_data = Some(drop_usb_bus_data);
        args.devnode = Some(usb_devnode_cb);
        args.attrs = Some(usb_dev_attrs_cb);
        args.major = maj;
        args.minor = min;
        args.has_devt = true;
        // SAFETY: all pointers in `args` are valid; kernel takes ownership of `data_ptr`.
        match unsafe { device_create_raw(args) } {
            Ok(d) => Ok(d),
            Err(e) => {
                let old = node.chardev.lock().take();
                drop(old);
                Err(e)
            }
        }
    }

    #[inline(never)]
    pub fn alloc_child_node(
        parent_hub_node: &UsbDevNode,
        devpath: String,
        topo: SlotTopology,
        dev: UsbDevice,
    ) -> ModResult<Arc<UsbDevNode>> {
        let devnum = parent_hub_node.devnum_alloc.alloc()?;
        let guard = UsbDevnumGuard {
            alloc: parent_hub_node.devnum_alloc.clone(),
            devnum,
        };
        try_arc(UsbDevNode {
            dev,
            busnum: parent_hub_node.busnum,
            devnum,
            devpath,
            maxchild: AtomicU8::new(0),
            rh_ports: Vec::new(),
            topo,
            devnum_alloc: parent_hub_node.devnum_alloc.clone(),
            _devnum_guard: Some(guard),
            disconnected: AtomicBool::new(false),
            chardev: SpinLock::try_new(None, 2)?,
            intfs: SleepMutex::try_new(Vec::new(), 1)?,
            open_files: SleepMutex::try_new(Vec::new(), 1)?,
        })
    }

    pub fn usb_disconnect_device(dev: &DeviceRef) {
        if let Some(node) = usb_devnode_of_raw(dev.as_ptr()) {
            let old = node.chardev.lock().take();
            drop(old);
            node.disconnect_open_files();
        }
        dev.del();
    }

    struct UsbRootHub {
        _busnum: UsbBusnum,
        root: DeviceRef,
    }

    struct UsbGeneric {
        node: Arc<UsbDevNode>,
        intfs: Vec<DeviceRef>,
    }

    /// # Safety
    /// Invoked by driver core when `"usb"` generic driver binds a `usb_device`.
    unsafe extern "C" fn generic_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        match generic_probe_inner(dev) {
            Ok(b) => {
                // SAFETY: `bound_out` is writable.
                unsafe { *bound_out = Box::into_raw(b).cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    #[inline(never)]
    fn create_one_intf(
        g: &UsbCoreGlobals,
        dev: *const HkDevice,
        n: &Arc<UsbDevNode>,
        f: &UsbInterface,
    ) -> Option<(u8, DeviceRef)> {
        let name = format!(
            "{}-{}:{}.{}",
            n.busnum, n.devpath, n.dev.config.value, f.number
        );
        let ifno = f.number;
        let inode = match try_arc(UsbIntfNode { intf: f.clone() }) {
            Ok(v) => v,
            Err(e) => {
                hk_mod::printkln!("usb {}: interface alloc failed: {e}", name);
                return None;
            }
        };
        let data_ptr = match try_box(UsbBusData::Interface(inode)) {
            Ok(b) => Box::into_raw(b).cast::<c_void>(),
            Err(e) => {
                hk_mod::printkln!("usb {}: interface box failed: {e}", name);
                return None;
            }
        };
        let mut iargs = device_args_named(&name);
        iargs.parent = dev;
        iargs.bus = g.bus.as_ptr();
        iargs.devtype = b"usb_interface".as_ptr();
        iargs.devtype_len = b"usb_interface".len();
        iargs.data = data_ptr;
        iargs.drop_data = Some(drop_usb_bus_data);
        iargs.attrs = Some(usb_intf_attrs_cb);
        // SAFETY: all pointers in `iargs` are valid.
        match unsafe { device_create_raw(iargs) } {
            Ok(i) => Some((ifno, i)),
            Err(e) => {
                hk_mod::printkln!("usb {}: interface add failed: {e}", name);
                None
            }
        }
    }

    #[inline(never)]
    fn generic_probe_inner(dev: *const HkDevice) -> ModResult<Box<UsbGeneric>> {
        let g = globals().ok_or(ENODEV)?;
        let n = usb_devnode_of_raw(dev).ok_or(ENODEV)?;
        let mut bound = try_box(UsbGeneric {
            node: n.clone(),
            intfs: Vec::new(),
        })?;
        if n.dev.config.value != 0 {
            for f in cur_altsettings(&n.dev.interfaces) {
                if let Some((ifno, i)) = create_one_intf(g, dev, &n, f) {
                    n.intfs.lock().push((ifno, i.clone()));
                    bound.intfs.push(i);
                }
            }
        }
        Ok(bound)
    }

    /// # Safety
    /// Invoked on unbind of `"usb"` generic driver.
    unsafe extern "C" fn generic_remove(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` is a live `UsbGeneric`.
            let b = unsafe { &*bound.cast::<UsbGeneric>() };
            b.node.intfs.lock().clear();
            for f in b.intfs.iter().rev() {
                f.del();
            }
        }
    }

    /// # Safety
    /// Invoked once on `UsbGeneric` drop.
    unsafe extern "C" fn generic_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` came from `Box::into_raw`.
            unsafe { drop(Box::from_raw(bound.cast::<UsbGeneric>())) };
        }
    }

    fn register_internal_driver(
        bus: *const HkBus,
        name: &str,
        is_device_driver: bool,
        ids: &[UsbDeviceId],
        inner: HkDriverOps,
    ) -> ModResult<Driver> {
        let mut id_vec = Vec::new();
        id_vec.try_reserve_exact(ids.len()).map_err(|_| ENOMEM)?;
        id_vec.extend_from_slice(ids);
        let ctx_box = try_box(UsbDrvCtx {
            drv_name: String::from(name),
            is_device_driver,
            ids: id_vec,
            inner,
        })?;
        let wrapped = HkDriverOps {
            ctx: Box::into_raw(ctx_box).cast::<c_void>(),
            probe: usb_drv_probe,
            remove: inner.remove,
            shutdown: inner.shutdown,
            drop_bound: inner.drop_bound,
            drop_ctx: Some(usb_drv_drop_ctx),
        };
        // SAFETY: `bus` is live; `wrapped.ctx` is owned by `Driver`.
        unsafe { Driver::register_raw(name, bus, None, wrapped) }
    }

    // ========================================================================
    // Exported C-ABI (`hk_usb_*`)
    // ========================================================================

    #[unsafe(no_mangle)]
    pub extern "C" fn hk_usb_bus() -> *const HkBus {
        globals().map_or(core::ptr::null(), |g| g.bus.as_ptr())
    }
    hk_mod::export_symbol!(hk_usb_bus);

    /// Allocate a `UsbHcd` wrapping an HCD module's `HkUsbHcdOps`.
    ///
    /// # Safety
    /// `ops` must be valid; when `ops` is non-null, ownership of `ops.ctx` is
    /// unconditionally transferred and `ops.drop_ctx` is invoked on failure.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_hcd_alloc(
        ops: *const HkUsbHcdOps,
        err_out: *mut i32,
    ) -> *mut HkUsbHcd {
        let set_err = |e: i32| {
            if !err_out.is_null() {
                // SAFETY: caller contract.
                unsafe { *err_out = e };
            }
        };
        if ops.is_null() {
            set_err(EINVAL);
            return core::ptr::null_mut();
        }
        // SAFETY: caller contract.
        let ops_val = unsafe { *ops };
        match UsbHcd::try_new(ops_val).and_then(try_arc) {
            Ok(h) => Arc::into_raw(h).cast_mut().cast::<HkUsbHcd>(),
            Err(e) => {
                set_err(e);
                core::ptr::null_mut()
            }
        }
    }
    hk_mod::export_symbol!(hk_usb_hcd_alloc);

    /// Synchronously detach the HCD module's callbacks and drop its `ops.ctx`
    /// while the HCD module is still live (must be called before `hk_usb_hcd_put`).
    ///
    /// # Safety
    /// `hcd` must be null or a live pointer from `hk_usb_hcd_alloc`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_hcd_remove(hcd: *mut HkUsbHcd) {
        if !hcd.is_null() {
            // SAFETY: borrow `Arc<UsbHcd>`.
            let h = ManuallyDrop::new(unsafe { Arc::from_raw(hcd.cast::<UsbHcd>()) });
            h.remove();
        }
    }
    hk_mod::export_symbol!(hk_usb_hcd_remove);

    /// Release an owned `HkUsbHcd` reference.
    ///
    /// # Safety
    /// `hcd` must be null or an owned pointer from `hk_usb_hcd_alloc`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_hcd_put(hcd: *mut HkUsbHcd) {
        if !hcd.is_null() {
            // SAFETY: caller contract.
            unsafe { drop(Arc::from_raw(hcd.cast::<UsbHcd>())) };
        }
    }
    hk_mod::export_symbol!(hk_usb_hcd_put);

    /// Register a USB 2.0 (`false`) or USB 3.0 (`true`) root hub under `hcd_dev`.
    ///
    /// # Safety
    /// `hcd`, `hcd_dev`, and `rh_ports[..rh_ports_len]` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_register_root_hub(
        hcd: *mut HkUsbHcd,
        hcd_dev: *const HkDevice,
        super_speed: bool,
        rh_ports: *const u8,
        rh_ports_len: usize,
        err_out: *mut i32,
    ) -> *mut HkUsbRootHub {
        let set_err = |e: i32| {
            if !err_out.is_null() {
                // SAFETY: caller contract.
                unsafe { *err_out = e };
            }
        };
        let Some(g) = globals() else {
            set_err(ENODEV);
            return core::ptr::null_mut();
        };
        if hcd.is_null() || hcd_dev.is_null() || (rh_ports_len > 0 && rh_ports.is_null()) {
            set_err(EINVAL);
            return core::ptr::null_mut();
        }
        // SAFETY: borrow `Arc<UsbHcd>` and clone.
        let hcd_arc = Arc::clone(&ManuallyDrop::new(unsafe {
            Arc::from_raw(hcd.cast::<UsbHcd>())
        }));
        // SAFETY: `hcd_dev` is live.
        let Some(parent) = (unsafe { DeviceRef::from_borrowed_raw(hcd_dev) }) else {
            set_err(ENODEV);
            return core::ptr::null_mut();
        };
        let mut ports = Vec::new();
        if ports.try_reserve_exact(rh_ports_len).is_err() {
            set_err(ENOMEM);
            return core::ptr::null_mut();
        }
        if rh_ports_len > 0 {
            // SAFETY: caller contract.
            ports.extend_from_slice(unsafe { core::slice::from_raw_parts(rh_ports, rh_ports_len) });
        }

        #[inline(never)]
        fn build_root_hub_node(
            g: &UsbCoreGlobals,
            hcd_arc: Arc<UsbHcd>,
            super_speed: bool,
            ports: Vec<u8>,
        ) -> ModResult<(UsbBusnum, String, Arc<UsbDevNode>)> {
            let num = UsbBusnum::alloc(&g.bus_ida)?;
            let busnum = num.busnum;
            let mut rh_dev = root_hub_desc(super_speed);
            rh_dev.bus = Some(hcd_arc);
            let devnum_alloc = try_arc(UsbDevnumAlloc::try_new()?)?;
            let node = try_arc(UsbDevNode {
                dev: rh_dev,
                busnum,
                devnum: 1,
                devpath: String::from("0"),
                maxchild: AtomicU8::new(0),
                rh_ports: ports,
                topo: SlotTopology::default(),
                devnum_alloc,
                _devnum_guard: None,
                disconnected: AtomicBool::new(false),
                chardev: SpinLock::try_new(None, 2)?,
                intfs: SleepMutex::try_new(Vec::new(), 1)?,
                open_files: SleepMutex::try_new(Vec::new(), 1)?,
            })?;
            Ok((num, format!("usb{busnum}"), node))
        }

        let build = || -> ModResult<Box<UsbRootHub>> {
            let (num, name, node) = build_root_hub_node(g, hcd_arc, super_speed, ports)?;
            let root = usb_new_device(&parent, &name, node)?;
            let root_rollback = root.clone();
            match try_box(UsbRootHub { _busnum: num, root }) {
                Ok(b) => Ok(b),
                Err(e) => {
                    usb_disconnect_device(&root_rollback);
                    Err(e)
                }
            }
        };

        match build() {
            Ok(rh) => Box::into_raw(rh).cast::<HkUsbRootHub>(),
            Err(e) => {
                hk_mod::printkln!("usbcore: root hub registration failed: {e}");
                set_err(e);
                core::ptr::null_mut()
            }
        }
    }
    hk_mod::export_symbol!(hk_usb_register_root_hub);

    /// Unregister and free a root hub created by `hk_usb_register_root_hub`.
    ///
    /// # Safety
    /// `rh` must be null or an owned pointer from `hk_usb_register_root_hub`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_unregister_root_hub(rh: *mut HkUsbRootHub) {
        if !rh.is_null() {
            // SAFETY: caller contract.
            let b = unsafe { Box::from_raw(rh.cast::<UsbRootHub>()) };
            usb_disconnect_device(&b.root);
        }
    }
    hk_mod::export_symbol!(hk_usb_unregister_root_hub);

    /// Increment refcount on `urb`, returning a new owned handle.
    ///
    /// # Safety
    /// `urb` must be a valid `*const HkUsbUrb`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_get(urb: *const HkUsbUrb) -> *mut HkUsbUrb {
        if urb.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: `urb` is allocated inside `Arc<Urb>`.
        unsafe { Arc::increment_strong_count(urb.cast::<Urb>()) };
        urb.cast_mut()
    }
    hk_mod::export_symbol!(hk_usb_urb_get);

    /// Release one owned reference to `urb`.
    ///
    /// # Safety
    /// `urb` must be null or an owned handle from `hk_usb_urb_new` / `hk_usb_urb_get`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_put(urb: *mut HkUsbUrb) {
        if !urb.is_null() {
            // SAFETY: caller contract.
            unsafe { drop(Arc::from_raw(urb.cast::<Urb>())) };
        }
    }
    hk_mod::export_symbol!(hk_usb_urb_put);

    /// Mark an in-flight `urb` as unlinked (called by HCD under its lock).
    ///
    /// # Safety
    /// `urb` must be a valid `*const HkUsbUrb`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_mark_unlinked(
        urb: *const HkUsbUrb,
        status_code: i32,
    ) -> i32 {
        if urb.is_null() {
            return UsbError::InvalidParam.to_code();
        }
        let status = UsbError::from_code(status_code)
            .err()
            .unwrap_or(UsbError::Unlinked);
        // SAFETY: `urb` is live.
        let u = unsafe { &*urb.cast::<Urb>() };
        match u.mark_unlinked(status) {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }
    hk_mod::export_symbol!(hk_usb_urb_mark_unlinked);

    /// Give an owned `HkUsbUrb` back to `usbcore`'s bottom half (`usb_bh`).
    /// Consumes one owned reference to `urb`.
    ///
    /// # Safety
    /// `urb` must be a valid owned pointer from `hk_usb_urb_get`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_hcd_giveback_urb(
        urb: *mut HkUsbUrb,
        status_code: i32,
        actual_length: usize,
    ) {
        if urb.is_null() {
            return;
        }
        // SAFETY: caller transfers one owned `Arc<Urb>` reference.
        let u = unsafe { Arc::from_raw(urb.cast::<Urb>()) };
        let status = UsbError::from_code(status_code);
        usb_hcd_giveback_urb(u, status, actual_length);
    }
    hk_mod::export_symbol!(hk_usb_hcd_giveback_urb);

    /// Register a USB interface driver (`usb-storage`, `ftdi_sio`, etc.) on `USB_BUS`.
    ///
    /// # Safety
    /// `name`, optional `mod_name`, `ids[..id_count]`, and `ops` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_driver_register(
        name: *const u8,
        name_len: usize,
        mod_name: *const u8,
        mod_name_len: usize,
        ids: *const UsbDeviceId,
        id_count: usize,
        ops: *const HkDriverOps,
    ) -> *mut HkDriver {
        let drop_inner = |o: &HkDriverOps| {
            if let Some(f) = o.drop_ctx {
                // SAFETY: registration failed before passing to `hk_driver_register`.
                unsafe { f(o.ctx) };
            }
        };
        if ops.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: caller contract.
        let inner = unsafe { *ops };
        let Some(g) = globals() else {
            drop_inner(&inner);
            return core::ptr::null_mut();
        };
        if name.is_null() || name_len == 0 || (id_count > 0 && ids.is_null()) {
            drop_inner(&inner);
            return core::ptr::null_mut();
        }
        // SAFETY: caller contract.
        let Ok(n_str) =
            core::str::from_utf8(unsafe { core::slice::from_raw_parts(name, name_len) })
        else {
            drop_inner(&inner);
            return core::ptr::null_mut();
        };
        if !mod_name.is_null() && mod_name_len > 0 {
            // SAFETY: caller contract.
            let mslice = unsafe { core::slice::from_raw_parts(mod_name, mod_name_len) };
            if core::str::from_utf8(mslice).is_err() {
                drop_inner(&inner);
                return core::ptr::null_mut();
            }
        }
        let mut id_vec = Vec::new();
        if id_vec.try_reserve_exact(id_count).is_err() {
            drop_inner(&inner);
            return core::ptr::null_mut();
        }
        if id_count > 0 {
            // SAFETY: caller contract.
            id_vec.extend_from_slice(unsafe { core::slice::from_raw_parts(ids, id_count) });
        }
        let Ok(ctx_box) = try_box(UsbDrvCtx {
            drv_name: String::from(n_str),
            is_device_driver: false,
            ids: id_vec,
            inner,
        }) else {
            drop_inner(&inner);
            return core::ptr::null_mut();
        };
        let wrapped = HkDriverOps {
            ctx: Box::into_raw(ctx_box).cast::<c_void>(),
            probe: usb_drv_probe,
            remove: inner.remove,
            shutdown: inner.shutdown,
            drop_bound: inner.drop_bound,
            drop_ctx: Some(usb_drv_drop_ctx),
        };
        // SAFETY: `name`/`mod_name` verified UTF-8, `g.bus` non-null; `hk_driver_register`
        // unconditionally takes ownership of `wrapped.ctx`.
        unsafe {
            hk_driver_register(
                name,
                name_len,
                g.bus.as_ptr(),
                mod_name,
                mod_name_len,
                &raw const wrapped,
            )
        }
    }
    hk_mod::export_symbol!(hk_usb_driver_register);

    /// Unregister a USB interface driver registered by `hk_usb_driver_register`.
    ///
    /// # Safety
    /// `drv` must be null or a pointer returned by `hk_usb_driver_register`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_driver_unregister(drv: *mut HkDriver) {
        if !drv.is_null() {
            // SAFETY: caller contract.
            unsafe { hk_driver_unregister(drv) };
        }
    }
    hk_mod::export_symbol!(hk_usb_driver_unregister);

    /// Extract an owned `HkUsbIntf` handle from a `usb_interface` `HkDevice`.
    ///
    /// # Safety
    /// `dev` must be a valid `*const HkDevice`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_intf_from_device(dev: *const HkDevice) -> *mut HkUsbIntf {
        let Some((node, intf)) = usb_intf_of_raw(dev) else {
            return core::ptr::null_mut();
        };
        match try_arc(UsbIntfHandle { node, intf }) {
            Ok(h) => Arc::into_raw(h).cast_mut().cast::<HkUsbIntf>(),
            Err(_) => core::ptr::null_mut(),
        }
    }
    hk_mod::export_symbol!(hk_usb_intf_from_device);

    /// Increment refcount on `intf`.
    ///
    /// # Safety
    /// `intf` must be a valid `*const HkUsbIntf`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_intf_get(intf: *const HkUsbIntf) -> *mut HkUsbIntf {
        if intf.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: `intf` is allocated inside `Arc<UsbIntfHandle>`.
        unsafe { Arc::increment_strong_count(intf.cast::<UsbIntfHandle>()) };
        intf.cast_mut()
    }
    hk_mod::export_symbol!(hk_usb_intf_get);

    /// Release one owned reference to `intf`.
    ///
    /// # Safety
    /// `intf` must be null or an owned pointer from `hk_usb_intf_from_device` / `hk_usb_intf_get`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_intf_put(intf: *mut HkUsbIntf) {
        if !intf.is_null() {
            // SAFETY: caller contract.
            unsafe { drop(Arc::from_raw(intf.cast::<UsbIntfHandle>())) };
        }
    }
    hk_mod::export_symbol!(hk_usb_intf_put);

    /// Snapshot interface and parent device coordinates/endpoints into `out`.
    ///
    /// # Safety
    /// `intf` and `out` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_intf_info(
        intf: *const HkUsbIntf,
        out: *mut HkUsbIntfInfo,
    ) -> bool {
        if intf.is_null() || out.is_null() {
            return false;
        }
        // SAFETY: caller contract.
        let h = unsafe { &*intf.cast::<UsbIntfHandle>() };
        let (has_bulk, bin, bout) = match h.intf.bulk_eps() {
            Some((i, o)) => (true, i, o),
            None => (false, 0, 0),
        };
        let (has_intr_in, intr_in_ep, intr_in_mps) = match h.intf.intr_in_ep() {
            Some((ep, mps)) => (true, ep, mps),
            None => (false, 0, 0),
        };
        let info = HkUsbIntfInfo {
            slot_id: h.node.dev.slot_id,
            busnum: h.node.busnum,
            devnum: h.node.devnum,
            ifnum: h.intf.number,
            alt_setting: h.intf.alternate_setting,
            class: h.intf.class,
            subclass: h.intf.subclass,
            protocol: h.intf.protocol,
            vendor_id: h.node.dev.vendor_id,
            product_id: h.node.dev.product_id,
            bcd_device: h.node.dev.bcd_device,
            bulk_in_ep: bin,
            bulk_out_ep: bout,
            has_bulk_eps: has_bulk,
            speed: h.node.dev.speed as u8,
            intr_in_mps,
            intr_in_ep,
            has_intr_in_ep: has_intr_in,
            disconnected: h.node.is_disconnected(),
            _pad: 0,
        };
        // SAFETY: caller contract.
        unsafe { *out = info };
        true
    }
    hk_mod::export_symbol!(hk_usb_intf_info);

    /// Synchronous USB control transfer on `intf`'s device.
    ///
    /// # Safety
    /// `intf`, `setup`, and `data[..data_len]` (when `data_len > 0`) must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_control_msg(
        intf: *const HkUsbIntf,
        setup: *const SetupPacket,
        data: *mut u8,
        data_len: usize,
        timeout_ms: u64,
        actual_out: *mut usize,
    ) -> i32 {
        if intf.is_null() || setup.is_null() || (data_len > 0 && data.is_null()) {
            return UsbError::InvalidParam.to_code();
        }
        // SAFETY: caller contract.
        let h = unsafe { &*intf.cast::<UsbIntfHandle>() };
        // SAFETY: caller contract.
        let sp = unsafe { &*setup };
        let buf = if data_len == 0 {
            &mut [][..]
        } else {
            // SAFETY: caller contract.
            unsafe { core::slice::from_raw_parts_mut(data, data_len) }
        };
        match usb_control_msg(&h.node.dev, sp, buf, timeout_ms) {
            Ok(n) => {
                if !actual_out.is_null() {
                    // SAFETY: caller contract.
                    unsafe { *actual_out = n };
                }
                0
            }
            Err(e) => {
                if !actual_out.is_null() {
                    // SAFETY: caller contract.
                    unsafe { *actual_out = 0 };
                }
                e.to_code()
            }
        }
    }
    hk_mod::export_symbol!(hk_usb_control_msg);

    /// Synchronous USB bulk transfer (writes bytes moved to `actual_out` even on error).
    ///
    /// # Safety
    /// `intf` and `data[..data_len]` (when `data_len > 0`) must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_bulk_msg(
        intf: *const HkUsbIntf,
        ep: u8,
        is_in: bool,
        data: *mut u8,
        data_len: usize,
        timeout_ms: u64,
        actual_out: *mut usize,
    ) -> i32 {
        if intf.is_null() || (data_len > 0 && data.is_null()) {
            return UsbError::InvalidParam.to_code();
        }
        // SAFETY: caller contract.
        let h = unsafe { &*intf.cast::<UsbIntfHandle>() };
        let pipe = if is_in {
            Pipe::bulk_in(ep)
        } else {
            Pipe::bulk_out(ep)
        };
        let buf = if data_len == 0 {
            &mut [][..]
        } else {
            // SAFETY: caller contract.
            unsafe { core::slice::from_raw_parts_mut(data, data_len) }
        };
        let (res, n) = usb_bulk_msg_len(&h.node.dev, pipe, buf, timeout_ms);
        if !actual_out.is_null() {
            // SAFETY: caller contract.
            unsafe { *actual_out = n };
        }
        match res {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }
    hk_mod::export_symbol!(hk_usb_bulk_msg);

    /// Clear endpoint halt (`CLEAR_FEATURE(ENDPOINT_HALT)` + HCD toggle reset).
    ///
    /// # Safety
    /// `intf` must be a valid `*const HkUsbIntf`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_clear_halt(
        intf: *const HkUsbIntf,
        ep: u8,
        is_in: bool,
        timeout_ms: u64,
    ) -> i32 {
        if intf.is_null() {
            return UsbError::InvalidParam.to_code();
        }
        // SAFETY: caller contract.
        let h = unsafe { &*intf.cast::<UsbIntfHandle>() };
        let pipe = if is_in {
            Pipe::bulk_in(ep)
        } else {
            Pipe::bulk_out(ep)
        };
        match clear_halt(&h.node.dev, pipe, timeout_ms) {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }
    hk_mod::export_symbol!(hk_usb_clear_halt);

    struct ModUrbCbCtx {
        ctx: *mut c_void,
        drop_ctx: Option<unsafe extern "C" fn(*mut c_void)>,
    }

    // SAFETY: module warrants `complete_ctx` is Send + Sync.
    unsafe impl Send for ModUrbCbCtx {}
    // SAFETY: same as Send.
    unsafe impl Sync for ModUrbCbCtx {}

    impl ModUrbCbCtx {
        fn as_ptr(&self) -> *mut c_void {
            self.ctx
        }
    }

    impl Drop for ModUrbCbCtx {
        fn drop(&mut self) {
            if let Some(f) = self.drop_ctx {
                // SAFETY: matches `ctx`.
                unsafe { f(self.ctx) };
            }
        }
    }

    /// Allocate an asynchronous URB for `intf`'s device.
    ///
    /// # Safety
    /// `intf`, optional `setup`, and `complete`/`complete_ctx`/`drop_ctx` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_new(
        intf: *const HkUsbIntf,
        ep_type: EndpointType,
        ep_addr: u8,
        setup: *const SetupPacket,
        buf_size: usize,
        complete: unsafe extern "C" fn(ctx: *mut c_void, urb: *const HkUsbUrb),
        complete_ctx: *mut c_void,
        drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
    ) -> *mut HkUsbUrb {
        let cb_guard = ModUrbCbCtx {
            ctx: complete_ctx,
            drop_ctx,
        };
        if intf.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: caller contract.
        let h = unsafe { &*intf.cast::<UsbIntfHandle>() };
        let sp = if setup.is_null() {
            None
        } else {
            // SAFETY: caller contract.
            Some(unsafe { *setup })
        };
        let pipe = Pipe {
            ty: ep_type,
            ep: ep_addr,
        };
        let Ok(cb): ModResult<UrbComplete> = try_box(move |u: &Arc<Urb>| {
            // SAFETY: module completion callback contract.
            unsafe { complete(cb_guard.as_ptr(), Arc::as_ptr(u).cast::<HkUsbUrb>()) };
        })
        .map(|b| b as UrbComplete) else {
            return core::ptr::null_mut();
        };
        match Urb::new(&h.node.dev, pipe, sp, buf_size, cb) {
            Some(u) => Arc::into_raw(u).cast_mut().cast::<HkUsbUrb>(),
            None => core::ptr::null_mut(),
        }
    }
    hk_mod::export_symbol!(hk_usb_urb_new);

    /// Fill an URB's transfer buffer (`data` null for IN transfers).
    ///
    /// # Safety
    /// `urb` and optional `data[..len]` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_fill(
        urb: *const HkUsbUrb,
        data: *const u8,
        len: usize,
        filled_out: *mut usize,
    ) -> i32 {
        if urb.is_null() {
            return UsbError::InvalidParam.to_code();
        }
        // SAFETY: caller contract.
        let u = unsafe { &*urb.cast::<Urb>() };
        let slice = if data.is_null() {
            None
        } else {
            // SAFETY: caller contract.
            Some(unsafe { core::slice::from_raw_parts(data, len) })
        };
        match u.fill(slice, len) {
            Ok(n) => {
                if !filled_out.is_null() {
                    // SAFETY: caller contract.
                    unsafe { *filled_out = n };
                }
                0
            }
            Err(e) => e.to_code(),
        }
    }
    hk_mod::export_symbol!(hk_usb_urb_fill);

    /// Copy received bytes out of a completed URB.
    ///
    /// # Safety
    /// `urb` and `dst[..dst_len]` must be valid.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_copy_out(
        urb: *const HkUsbUrb,
        dst: *mut u8,
        dst_len: usize,
        copied_out: *mut usize,
    ) -> i32 {
        if urb.is_null() || (dst_len > 0 && dst.is_null()) {
            return UsbError::InvalidParam.to_code();
        }
        // SAFETY: caller contract.
        let u = unsafe { &*urb.cast::<Urb>() };
        let out = if dst_len == 0 {
            &mut [][..]
        } else {
            // SAFETY: caller contract.
            unsafe { core::slice::from_raw_parts_mut(dst, dst_len) }
        };
        match u.copy_out(out) {
            Ok(n) => {
                if !copied_out.is_null() {
                    // SAFETY: caller contract.
                    unsafe { *copied_out = n };
                }
                0
            }
            Err(e) => e.to_code(),
        }
    }
    hk_mod::export_symbol!(hk_usb_urb_copy_out);

    /// Submit `urb` to its host controller.
    ///
    /// # Safety
    /// `urb` must be a valid `*const HkUsbUrb`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_submit(urb: *const HkUsbUrb) -> i32 {
        if urb.is_null() {
            return UsbError::InvalidParam.to_code();
        }
        // SAFETY: borrow `Arc<Urb>`.
        let u = ManuallyDrop::new(unsafe { Arc::from_raw(urb.cast::<Urb>()) });
        match usb_submit_urb(&u) {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }
    hk_mod::export_symbol!(hk_usb_urb_submit);

    /// Cancel `urb` asynchronously.
    ///
    /// # Safety
    /// `urb` must be a valid `*const HkUsbUrb`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_unlink(urb: *const HkUsbUrb) -> i32 {
        if urb.is_null() {
            return UsbError::InvalidParam.to_code();
        }
        // SAFETY: borrow `Arc<Urb>`.
        let u = ManuallyDrop::new(unsafe { Arc::from_raw(urb.cast::<Urb>()) });
        match usb_unlink_urb(&u) {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }
    hk_mod::export_symbol!(hk_usb_urb_unlink);

    /// Cancel `urb` and wait for giveback completion.
    ///
    /// # Safety
    /// `urb` must be a valid `*const HkUsbUrb` in sleepable thread context.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_kill(urb: *const HkUsbUrb) {
        if !urb.is_null() {
            // SAFETY: borrow `Arc<Urb>`.
            let u = ManuallyDrop::new(unsafe { Arc::from_raw(urb.cast::<Urb>()) });
            usb_kill_urb(&u);
        }
    }
    hk_mod::export_symbol!(hk_usb_urb_kill);

    /// Poison `urb` permanently and wait for giveback completion.
    ///
    /// # Safety
    /// `urb` must be a valid `*const HkUsbUrb` in sleepable thread context.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_poison(urb: *const HkUsbUrb) {
        if !urb.is_null() {
            // SAFETY: borrow `Arc<Urb>`.
            let u = ManuallyDrop::new(unsafe { Arc::from_raw(urb.cast::<Urb>()) });
            usb_poison_urb(&u);
        }
    }
    hk_mod::export_symbol!(hk_usb_urb_poison);

    /// Return `urb`'s last giveback status (`0` = Ok, `< 0` = `UsbError::to_code()`).
    ///
    /// # Safety
    /// `urb` must be a valid `*const HkUsbUrb`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_status(urb: *const HkUsbUrb) -> i32 {
        if urb.is_null() {
            return UsbError::InvalidParam.to_code();
        }
        // SAFETY: caller contract.
        match unsafe { &*urb.cast::<Urb>() }.status() {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }
    hk_mod::export_symbol!(hk_usb_urb_status);

    /// Return `urb`'s last transfer byte count.
    ///
    /// # Safety
    /// `urb` must be a valid `*const HkUsbUrb`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_urb_actual_length(urb: *const HkUsbUrb) -> usize {
        if urb.is_null() {
            return 0;
        }
        // SAFETY: caller contract.
        unsafe { &*urb.cast::<Urb>() }.actual_length()
    }
    hk_mod::export_symbol!(hk_usb_urb_actual_length);

    // ========================================================================
    // Module lifecycle (`mod_init` / `mod_exit`)
    // ========================================================================

    extern "C" fn usbcore_init() -> i32 {
        let init = || -> ModResult<Box<UsbCoreGlobals>> {
            let owner = ModuleOwner::capture();
            let bh_wq = Workqueue::try_new("usb_bh", HK_WQ_HIGHPRI)?;
            let hub_wq = Workqueue::try_new("usb_hub_wq", 0)?;
            let bus_ida = try_arc(Ida::try_new()?)?;
            let dynids = SleepMutex::try_new(Vec::new(), 2)?;
            let usbfs_claims = SleepMutex::try_new(BTreeMap::new(), 2)?;
            let kill_urb_wq = WaitQueue::try_new()?;
            let pending_hub_scans = SleepMutex::try_new(None, 2)?;

            let bus_ops = HkBusOps {
                ctx: core::ptr::null_mut(),
                matches: usb_bus_match,
                uevent: Some(usb_bus_uevent),
                drv_attrs: Some(usb_bus_drv_attrs),
                drop_ctx: None,
            };
            // SAFETY: callbacks live until `usbcore_exit`.
            let bus = unsafe { Bus::register_raw("usb", bus_ops) }?;
            let bus_ptr = bus.as_ptr();

            let gen_ops = HkDriverOps {
                ctx: core::ptr::null_mut(),
                probe: generic_probe,
                remove: Some(generic_remove),
                shutdown: None,
                drop_bound: Some(generic_drop_bound),
                drop_ctx: None,
            };
            let generic_driver = register_internal_driver(bus_ptr, "usb", true, &[], gen_ops)?;
            let hub_driver =
                register_internal_driver(bus_ptr, "hub", false, &HUB_IDS, hub_driver_ops())?;
            let usbfs_driver =
                register_internal_driver(bus_ptr, "usbfs", false, &[], usbfs_driver_ops())?;

            try_box(UsbCoreGlobals {
                usbfs_driver,
                hub_driver,
                generic_driver,
                hub_wq,
                bh_wq,
                bus,
                bus_ida,
                dynids,
                usbfs_claims,
                kill_urb_wq,
                pending_hub_scans,
                owner,
            })
        };
        match init() {
            Ok(g) => {
                GLOBALS.store(Box::into_raw(g), Ordering::Release);
                hk_mod::printkln!("usbcore: USB core subsystem initialized");
                0
            }
            Err(e) => e,
        }
    }

    extern "C" fn usbcore_exit() {
        let p = GLOBALS.load(Ordering::Acquire);
        if !p.is_null() {
            // SAFETY: exclusive teardown in `mod_exit`; all dependent modules
            // (`xhci_hcd`, `usb_storage`, `ftdi_sio`) and open usbfs fds are gone.
            // Keep `GLOBALS` published while `UsbCoreGlobals` drops its fields in
            // declaration order (drivers -> workqueues -> bus -> support state) so
            // teardown hooks (`usb_drv_drop_ctx`, `usbfs_remove`) see live `dynids`
            // and `usbfs_claims`, then clear `GLOBALS`.
            unsafe { drop(Box::from_raw(p)) };
            GLOBALS.store(core::ptr::null_mut(), Ordering::Release);
        }
        hk_mod::printkln!("usbcore: unloaded");
    }

    hk_mod::define_module! {
        name: "usbcore",
        license: "MIT",
        description: "USB core (bus, hub driver, URBs, usbfs)",
        init: usbcore_init,
        exit: Some(usbcore_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcd_conversion() {
        assert_eq!(bcd(0), 0x00);
        assert_eq!(bcd(12), 0x12);
        assert_eq!(bcd(99), 0x99);
    }
}
