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
        Bus, BusOps, DeviceBuilder, DeviceRef, Driver, DriverOps, DriverRef, KNodeRef, UeventEnv,
        bus_hex_fields, driver_attach_raw,
    };
    use hk_mod::drv_abi::{
        HkBus, HkDevice, HkDriver, hk_device_data, hk_device_parent, hk_device_put,
    };
    use hk_mod::err::{EINVAL, ENODEV, ENOMEM, ENOSPC, ModResult};
    use hk_mod::sync::{Ida, ModuleOwner, SleepMutex, SpinLock, WaitQueue};
    use hk_mod::work::{HK_WQ_HIGHPRI, Workqueue};
    use hk_mod::{try_arc, try_box};
    use hk_usb_abi::{
        EndpointType, HkUsbDriverOps, HkUsbDrv, HkUsbHcd, HkUsbHcdOps, HkUsbIntf, HkUsbIntfInfo,
        HkUsbRootHub, HkUsbUrb, Pipe, SetupPacket, SlotTopology, UsbConfig, UsbDeviceId,
        UsbEndpoint, UsbError, UsbInterface, UsbSpeed, class, cur_altsettings, descriptor_type,
        id_match,
    };

    use super::bcd;
    use crate::devio::imp::{
        BoundUsbfs, UsbDevState, register_usb_chardev, usb_devnode, usbfs_probe, usbfs_remove,
    };
    use crate::driver::{
        UsbDeviceMatchInfo, id_matches, modalias, product_env_strings, usb_match_id,
    };
    use crate::hcd::UsbHcd;
    use crate::hub::imp::{BoundHub, HUB_IDS, PendingHubScan, hub_probe, hub_remove};
    use crate::message::{BulkBuf, clear_halt, usb_bulk_msg_len, usb_control_msg};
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

    pub(crate) fn usb_devnode_of(dev: &DeviceRef) -> Option<Arc<UsbDevNode>> {
        // SAFETY: all devices on `USB_BUS` with non-null `data` store `UsbBusData`.
        match unsafe { dev.data_ref::<UsbBusData>() }? {
            UsbBusData::Device(n) => Some(n.clone()),
            UsbBusData::Interface(_) => None,
        }
    }

    pub(crate) fn usb_intf_of(dev: &DeviceRef) -> Option<(Arc<UsbDevNode>, UsbInterface)> {
        // SAFETY: all devices on `USB_BUS` with non-null `data` store `UsbBusData`.
        let intf = match unsafe { dev.data_ref::<UsbBusData>() }? {
            UsbBusData::Interface(f) => f.intf.clone(),
            UsbBusData::Device(_) => return None,
        };
        let parent = dev.parent()?;
        let node = usb_devnode_of(&parent)?;
        Some((node, intf))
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

    enum UsbDriverKind {
        Generic,
        Hub,
        Usbfs,
        External(HkUsbDriverOps),
    }

    // SAFETY: `External` carries module-owned C callbacks warranted Send + Sync.
    unsafe impl Send for UsbDriverKind {}
    // SAFETY: same as Send.
    unsafe impl Sync for UsbDriverKind {}

    enum UsbBound {
        Generic(UsbGeneric),
        Hub(BoundHub),
        Usbfs(BoundUsbfs),
        External {
            inner: *mut c_void,
            ops: HkUsbDriverOps,
        },
    }

    // SAFETY: `External` bound state is synchronized by the kernel device lock.
    unsafe impl Send for UsbBound {}
    // SAFETY: same as Send.
    unsafe impl Sync for UsbBound {}

    impl Drop for UsbBound {
        fn drop(&mut self) {
            if let Self::External { inner, ops } = self
                && let Some(f) = ops.drop_bound
            {
                // SAFETY: `inner` came from external driver `probe`.
                unsafe { f(*inner) };
            }
        }
    }

    struct UsbDriverBridge {
        drv_name: String,
        is_device_driver: bool,
        ids: Vec<UsbDeviceId>,
        kind: UsbDriverKind,
    }

    impl Drop for UsbDriverBridge {
        fn drop(&mut self) {
            if let Some(g) = globals() {
                g.dynids.lock().retain(|e| e.drv != self.drv_name);
            }
            if let UsbDriverKind::External(ops) = self.kind
                && let Some(f) = ops.drop_ctx
            {
                // SAFETY: external `drop_ctx` matches `ops.ctx`.
                unsafe { f(ops.ctx) };
            }
        }
    }

    impl DriverOps for UsbDriverBridge {
        type Bound = UsbBound;

        fn probe(&self, dev: &DeviceRef) -> ModResult<UsbBound> {
            match self.kind {
                UsbDriverKind::Generic => generic_probe(dev).map(UsbBound::Generic),
                UsbDriverKind::Hub => hub_probe(dev).map(UsbBound::Hub),
                UsbDriverKind::Usbfs => usbfs_probe(dev).map(UsbBound::Usbfs),
                UsbDriverKind::External(ops) => {
                    let mut inner: *mut c_void = core::ptr::null_mut();
                    // SAFETY: external USB driver `probe` contract.
                    let rc = unsafe { (ops.probe)(ops.ctx, dev.as_ptr(), &raw mut inner) };
                    if rc != 0 {
                        return Err(rc);
                    }
                    Ok(UsbBound::External { inner, ops })
                }
            }
        }

        fn remove(&self, bound: &UsbBound) {
            match bound {
                UsbBound::Generic(b) => generic_remove(b),
                UsbBound::Hub(b) => hub_remove(b),
                UsbBound::Usbfs(b) => usbfs_remove(b),
                UsbBound::External { inner, ops } => {
                    if let Some(f) = ops.remove {
                        // SAFETY: external USB driver `remove` contract.
                        unsafe { f(*inner) };
                    }
                }
            }
        }

        fn shutdown(&self, bound: &UsbBound) {
            if let UsbBound::External { inner, ops } = bound
                && let Some(f) = ops.shutdown
            {
                // SAFETY: external USB driver `shutdown` contract.
                unsafe { f(*inner) };
            }
        }
    }

    struct UsbBus;

    impl BusOps for UsbBus {
        fn matches(&self, dev: &DeviceRef, drv: &DriverRef) -> bool {
            // SAFETY: every driver registered on `USB_BUS` uses `UsbDriverBridge`.
            let Some(c) = (unsafe { drv.ctx_ref::<UsbDriverBridge>() }) else {
                return false;
            };
            if c.is_device_driver {
                usb_devnode_of(dev).is_some()
            } else if let Some((node, intf)) = usb_intf_of(dev) {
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

        fn uevent(&self, dev: &DeviceRef, env: &mut UeventEnv) {
            if let Some(n) = usb_devnode_of(dev) {
                let (prod, ty) = product_env_strings(&n.dev.match_info());
                env.add(&prod);
                env.add(&ty);
                env.add(&format!("BUSNUM={:03}", n.busnum));
                env.add(&format!("DEVNUM={:03}", n.devnum));
            } else if let Some((n, f)) = usb_intf_of(dev) {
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

        fn drv_attrs(&self, drv: &DriverRef, dir: &KNodeRef) {
            // SAFETY: every driver registered on `USB_BUS` uses `UsbDriverBridge`.
            let Some(c) = (unsafe { drv.ctx_ref::<UsbDriverBridge>() }) else {
                return;
            };
            if c.is_device_driver {
                return;
            }
            let drv_name = drv.name();
            let drv_addr = drv.as_ptr() as usize;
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
            let _ = dir.create_file_wo("new_id", 0o200, new_id_store);
            let name_rem = drv_name;
            let _ = dir.create_file_wo("remove_id", 0o200, move |data| {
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
            });
        }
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

    #[inline(never)]
    fn add_str_attr(dev: &DeviceRef, name: &str, v: String) -> ModResult<()> {
        dev.create_file_show(name, 0o444, move |o| o.bytes(v.as_bytes()))
    }

    fn usb_dev_attrs(dev: &DeviceRef) -> ModResult<()> {
        let Some(n) = usb_devnode_of(dev) else {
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
        dev.create_file_show("maxchild", 0o444, move |o| {
            let _ = writeln!(o, "{}", node.maxchild.load(Ordering::Acquire));
        })?;
        Ok(())
    }

    fn usb_intf_attrs(dev: &DeviceRef) -> ModResult<()> {
        let Some((n, f)) = usb_intf_of(dev) else {
            return Ok(());
        };
        let mi = n.dev.match_info();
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
        Ok(())
    }

    // ========================================================================
    // Root hub descriptors, device registration & `"usb"` generic driver
    // ========================================================================

    fn root_hub_desc(super_speed: bool) -> UsbDevice {
        let ver = |s: &str| {
            hk_mod::kstrtox::kstrtouint(s.as_bytes(), 10)
                .ok()
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(0)
        };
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

        let res = DeviceBuilder::new(name)
            .parent(parent)
            .bus(&g.bus)
            .devtype("usb_device")
            .devt(maj, min)
            .data(UsbBusData::Device(node.clone()))
            .and_then(|b| b.devnode(usb_devnode))
            .and_then(|b| b.create_with_attrs(usb_dev_attrs));
        match res {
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

    #[inline(never)]
    fn create_one_intf(
        g: &UsbCoreGlobals,
        dev: &DeviceRef,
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
        let res = DeviceBuilder::new(&name)
            .parent(dev)
            .bus(&g.bus)
            .devtype("usb_interface")
            .data(UsbBusData::Interface(inode))
            .and_then(|b| b.create_with_attrs(usb_intf_attrs));
        match res {
            Ok(i) => Some((ifno, i)),
            Err(e) => {
                hk_mod::printkln!("usb {}: interface add failed: {e}", name);
                None
            }
        }
    }

    #[inline(never)]
    fn generic_probe(dev: &DeviceRef) -> ModResult<UsbGeneric> {
        let g = globals().ok_or(ENODEV)?;
        let n = usb_devnode_of(dev).ok_or(ENODEV)?;
        let mut bound = UsbGeneric {
            node: n.clone(),
            intfs: Vec::new(),
        };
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

    fn generic_remove(b: &UsbGeneric) {
        b.node.intfs.lock().clear();
        for f in b.intfs.iter().rev() {
            f.del();
        }
    }

    fn register_internal_driver(
        bus: &Bus,
        name: &str,
        is_device_driver: bool,
        ids: &[UsbDeviceId],
        owner: Option<&ModuleOwner>,
        kind: UsbDriverKind,
    ) -> ModResult<Driver> {
        let mut id_vec = Vec::new();
        id_vec.try_reserve_exact(ids.len()).map_err(|_| ENOMEM)?;
        id_vec.extend_from_slice(ids);
        let bridge = UsbDriverBridge {
            drv_name: String::from(name),
            is_device_driver,
            ids: id_vec,
            kind,
        };
        Driver::register(name, bus, None, owner, bridge)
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
        owner: *const hk_mod::drv_abi::HkModWeak,
        ops: *const HkUsbDriverOps,
    ) -> *mut HkUsbDrv {
        let drop_inner = |o: &HkUsbDriverOps| {
            if let Some(f) = o.drop_ctx {
                // SAFETY: registration failed before transferring ownership to `UsbDriverBridge`.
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
        let m_str = if !mod_name.is_null() && mod_name_len > 0 {
            // SAFETY: caller contract.
            let Ok(ms) = core::str::from_utf8(unsafe {
                core::slice::from_raw_parts(mod_name, mod_name_len)
            }) else {
                drop_inner(&inner);
                return core::ptr::null_mut();
            };
            Some(ms)
        } else {
            None
        };
        let mut id_vec = Vec::new();
        if id_vec.try_reserve_exact(id_count).is_err() {
            drop_inner(&inner);
            return core::ptr::null_mut();
        }
        if id_count > 0 {
            // SAFETY: caller contract.
            id_vec.extend_from_slice(unsafe { core::slice::from_raw_parts(ids, id_count) });
        }
        let bridge = UsbDriverBridge {
            drv_name: String::from(n_str),
            is_device_driver: false,
            ids: id_vec,
            kind: UsbDriverKind::External(inner),
        };
        // SAFETY: caller passes null or a valid live `HkModWeak` for the driver module.
        let Ok(drv) = (unsafe { Driver::register_raw_owner(n_str, &g.bus, m_str, owner, bridge) })
        else {
            return core::ptr::null_mut();
        };
        match try_box(drv) {
            Ok(b) => Box::into_raw(b).cast::<HkUsbDrv>(),
            Err(_) => core::ptr::null_mut(),
        }
    }
    hk_mod::export_symbol!(hk_usb_driver_register);

    /// Unregister a USB interface driver registered by `hk_usb_driver_register`.
    ///
    /// # Safety
    /// `drv` must be null or a pointer returned by `hk_usb_driver_register`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn hk_usb_driver_unregister(drv: *mut HkUsbDrv) {
        if !drv.is_null() {
            // SAFETY: `drv` came from `Box::into_raw(Driver)` above.
            unsafe { drop(Box::from_raw(drv.cast::<Driver>())) };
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
    /// `intf` must be valid. When `data_len > 0`, `data[..data_len]` must be
    /// valid for writes if `is_in` is true, or valid for reads if `is_in` is
    /// false.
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
        let (pipe, buf) = if is_in {
            let slice = if data_len == 0 {
                &mut [][..]
            } else {
                // SAFETY: caller guarantees `data[..data_len]` is writable for IN transfers.
                unsafe { core::slice::from_raw_parts_mut(data, data_len) }
            };
            (Pipe::bulk_in(ep), BulkBuf::In(slice))
        } else {
            let slice = if data_len == 0 {
                &[][..]
            } else {
                // SAFETY: caller guarantees `data[..data_len]` is readable for OUT transfers.
                unsafe { core::slice::from_raw_parts(data.cast_const(), data_len) }
            };
            (Pipe::bulk_out(ep), BulkBuf::Out(slice))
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

    hk_usb_abi::usb_syms!(@verify_exports(self));

    // ========================================================================
    // Module lifecycle (`mod_init` / `mod_exit`)
    // ========================================================================

    struct UsbCoreMod {
        state: Option<Box<UsbCoreGlobals>>,
    }

    impl Drop for UsbCoreMod {
        fn drop(&mut self) {
            // Keep `GLOBALS` published while `UsbCoreGlobals` drops its fields in
            // declaration order (drivers -> workqueues -> bus -> support state) so
            // teardown hooks (`UsbDriverBridge::drop`, `usbfs_remove`) see live
            // `dynids` and `usbfs_claims`, then clear `GLOBALS`.
            drop(self.state.take());
            GLOBALS.store(core::ptr::null_mut(), Ordering::Release);
            hk_mod::printkln!("usbcore: unloaded");
        }
    }

    fn usbcore_init() -> ModResult<UsbCoreMod> {
        let owner = ModuleOwner::capture()?;
        let bh_wq = Workqueue::try_new("usb_bh", HK_WQ_HIGHPRI)?;
        let hub_wq = Workqueue::try_new("usb_hub_wq", 0)?;
        let bus_ida = try_arc(Ida::try_new()?)?;
        let dynids = SleepMutex::try_new(Vec::new(), 2)?;
        let usbfs_claims = SleepMutex::try_new(BTreeMap::new(), 2)?;
        let kill_urb_wq = WaitQueue::try_new()?;
        let pending_hub_scans = SleepMutex::try_new(None, 2)?;

        let bus = Bus::register("usb", Some(&owner), UsbBus)?;

        let generic_driver =
            register_internal_driver(&bus, "usb", true, &[], Some(&owner), UsbDriverKind::Generic)?;
        let hub_driver = register_internal_driver(
            &bus,
            "hub",
            false,
            &HUB_IDS,
            Some(&owner),
            UsbDriverKind::Hub,
        )?;
        let usbfs_driver = register_internal_driver(
            &bus,
            "usbfs",
            false,
            &[],
            Some(&owner),
            UsbDriverKind::Usbfs,
        )?;

        let g = try_box(UsbCoreGlobals {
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
        })?;
        GLOBALS.store(core::ptr::from_ref(&*g).cast_mut(), Ordering::Release);
        hk_mod::printkln!("usbcore: USB core subsystem initialized");
        Ok(UsbCoreMod { state: Some(g) })
    }

    hk_mod::define_module! {
        name: "usbcore",
        license: "MIT",
        description: "USB core (bus, hub driver, URBs, usbfs)",
        state: UsbCoreMod,
        init: usbcore_init,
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
