//! USB on the device core (Linux drivers/usb/core/usb.c, hub.c,
//! generic.c, message.c, sysfs.c): the bus, root hub `usbN` and the
//! devices `N-<port>` below it (DEVTYPE=usb_device), the generic
//! usb_device driver "usb", whose probe adds the active
//! configuration's interfaces `N-<port>:C.I` (DEVTYPE=usb_interface;
//! Linux usb_set_configuration), and their attributes.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use super::context::SlotTopology;
use super::devio::{self, UsbDevState};
use super::driver::{UsbDeviceId, UsbIds, modalias, product_env, usb_match_id};
use super::hcd::{Hcd, HcdRef};
use super::{EndpointType, UsbConfig, UsbDevice, UsbEndpoint, UsbInterface, UsbSpeed, class};
use crate::base::bus::BusType;
use crate::base::{Bound, Device, DeviceInfo, Driver, device_create};
use crate::fs::kernfs;
use crate::printkln;
use crate::sync::Mutex;
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc, try_box};

pub static USB_BUS: BusType =
    BusType::with_drv_attrs("usb", usb_match, Some(usb_uevent), Some(usb_drv_attrs));

/// Ids added through interface drivers' new_id files, by driver name
/// (Linux usb_driver.dynids under dynids.lock; spin leaf, nothing
/// allocated under it)
static DYNIDS: crate::sync::spin::Mutex<crate::util::list::BoxList<DynIdLink>> =
    crate::sync::spin::Mutex::new(crate::util::list::BoxList::new());

/// An id added through a driver's new_id file (Linux struct
/// usb_dynid), allocated before `DYNIDS` is taken
struct DynId {
    link: crate::util::list::Link,
    drv: &'static str,
    id: UsbDeviceId,
}

crate::adapter!(DynIdLink, DynId, link);

/// new_id (Linux usb_store_new_id): "idVendor idProduct
/// [bInterfaceClass [refVendor refProduct]]"; the id is added and
/// unbound interfaces probed
struct NewId(&'static Driver);

impl crate::fs::kernfs::Attr for NewId {
    fn show(&self, _out: &mut crate::fs::kernfs::SysBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let f = crate::base::bus::hex_fields(data, 5);
        if f.len() < 2 {
            return Err(KernelError::InvalidArgument);
        }
        let mut id = UsbDeviceId::device(f[0] as u16, f[1] as u16);
        if f.len() > 2 && f[2] != 0 {
            if f[2] > 255 {
                return Err(KernelError::InvalidArgument);
            }
            id.b_interface_class = f[2] as u8;
            id.match_flags |= super::driver::id_match::INT_CLASS;
        }
        let e = try_box(DynId {
            link: crate::util::list::Link::new(),
            drv: self.0.name,
            id,
        })?;
        DYNIDS.lock().push_back(e);
        crate::base::dd::driver_attach(self.0);
        Ok(data.len())
    }
}

/// remove_id (Linux usb_remove_newid_store): the first dynamic id of
/// "idVendor idProduct" goes
struct RemoveId(&'static Driver);

impl crate::fs::kernfs::Attr for RemoveId {
    fn show(&self, _out: &mut crate::fs::kernfs::SysBuf) -> Result<(), KernelError> {
        Err(KernelError::Io)
    }

    fn store(&self, data: &[u8]) -> Result<usize, KernelError> {
        let f = crate::base::bus::hex_fields(data, 2);
        if f.len() < 2 {
            return Err(KernelError::InvalidArgument);
        }
        // The first such id (Linux usb_remove_newid_store)
        let (v, p) = (f[0] as u16, f[1] as u16);
        // Freed after the unlock
        let gone = DYNIDS
            .lock()
            .remove_first(|e| e.drv == self.0.name && e.id.id_vendor == v && e.id.id_product == p);
        drop(gone);
        Ok(data.len())
    }
}

/// An interface driver's new_id and remove_id (Linux
/// usb_create_newid_files)
fn usb_drv_attrs(drv: &'static Driver, dir: &Arc<crate::fs::kernfs::KNode>) {
    if matches!(drv.ids.downcast_ref::<UsbIds>(), Some(UsbIds::Interface(_))) {
        let _ = dir.create_file(b"new_id", 0o200, arc_nofail(NewId(drv)));
        let _ = dir.create_file(b"remove_id", 0o200, arc_nofail(RemoveId(drv)));
    }
}

/// The generic usb_device driver (Linux usb_generic_driver)
pub static USB_GENERIC_DRIVER: Driver =
    Driver::new("usb", &USB_BUS, None, &UsbIds::Device, generic_probe);

/// Linux usb_init: the giveback bottom half's worker, hub workqueue, bus,
/// generic device driver, hub interface driver, and usbfs driver
pub fn usb_init() {
    super::hcd::usb_bh_init();
    USB_BUS.register();
    USB_GENERIC_DRIVER.register();
    super::hub::USB_HUB_DRIVER.register();
    devio::USBFS_DRIVER.register();
}

/// Per-bus USB device address allocator (2..=127; devnum 1 is the root hub).
pub struct UsbDevnumAlloc {
    ida: crate::util::ida::Ida,
}

impl UsbDevnumAlloc {
    fn new() -> Self {
        Self {
            ida: crate::util::ida::Ida::new(),
        }
    }

    fn alloc(&self) -> Result<u8, KernelError> {
        let n = self.ida.try_alloc_min(2)?;
        if n > 127 {
            self.ida.free(n);
            return Err(KernelError::NoSpace);
        }
        Ok(n as u8)
    }

    fn free(&self, devnum: u8) {
        if devnum >= 2 {
            self.ida.free(u32::from(devnum));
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

/// A usb_device's data (Linux struct usb_device)
pub struct UsbDevNode {
    pub dev: UsbDevice,
    pub busnum: u8,
    pub devnum: u8,
    /// Port path below the root hub ("0" for the root hub itself)
    pub devpath: String,
    /// Number of downstream ports (0 for non-hubs; set by `hub_probe`)
    pub maxchild: AtomicU8,
    /// Non-empty only for root hubs: maps 1-based root hub port index to
    /// 1-based xHCI hardware port number
    pub rh_ports: Vec<u8>,
    /// xHCI Slot Context topology coordinates (`tier == 0` for root hubs)
    pub topo: SlotTopology,
    /// Shared per-bus devnum allocator
    pub devnum_alloc: Arc<UsbDevnumAlloc>,
    /// Frees `devnum` when the device is dropped (None for root hub devnum 1)
    _devnum_guard: Option<UsbDevnumGuard>,
    /// Set once when this USB device is being disconnected/removed
    disconnected: AtomicBool,
    /// Active child `usb_interface` devices indexed by `bInterfaceNumber`
    intfs: Mutex<Vec<(u8, Arc<Device>)>>,
    /// Live open `/dev/bus/usb/BBB/DDD` file states for disconnect wakeup
    open_files: Mutex<Vec<Weak<UsbDevState>>>,
}

impl UsbDevNode {
    pub(super) fn is_disconnected(&self) -> bool {
        self.disconnected.load(Ordering::Acquire)
    }

    pub(super) fn find_interface(&self, ifno: u8) -> Option<Arc<Device>> {
        self.intfs
            .lock()
            .iter()
            .find(|(n, _)| *n == ifno)
            .map(|(_, d)| d.clone())
    }

    pub(super) fn has_bound_interface(&self) -> bool {
        let intfs = self.intfs.lock().clone();
        intfs.iter().any(|(_, d)| d.driver().is_some())
    }

    pub(super) fn add_open_file(&self, ps: &Arc<UsbDevState>) {
        let mut files = self.open_files.lock();
        files.retain(|w| w.strong_count() > 0);
        files.push(Arc::downgrade(ps));
    }

    pub(super) fn remove_open_file(&self, ps: &Arc<UsbDevState>) {
        let mut files = self.open_files.lock();
        files.retain(|w| w.upgrade().is_some_and(|p| !Arc::ptr_eq(&p, ps)));
    }

    pub(super) fn disconnect_open_files(&self) {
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

/// An interface's data (Linux struct usb_interface): its current
/// setting; the device is its parent's
pub struct UsbIntfNode {
    pub intf: UsbInterface,
}

/// The USB device behind a usb_device `dev`
pub fn usb_dev(dev: &Device) -> Option<&UsbDevice> {
    dev.data::<UsbDevNode>().map(|n| &n.dev)
}

/// The device and interface setting behind an interface `dev`
pub fn usb_intf(dev: &Device) -> Option<(&UsbDevice, &UsbInterface)> {
    let f = dev.data::<UsbIntfNode>()?;
    Some((usb_dev(dev.parent()?)?, &f.intf))
}

/// Linux usb_device_match: usb_device drivers take devices, interface
/// drivers interfaces their table matches
fn usb_match(dev: &Device, drv: &'static Driver) -> bool {
    match drv.ids.downcast_ref::<UsbIds>() {
        Some(UsbIds::Device) => usb_dev(dev).is_some(),
        Some(UsbIds::Interface(ids)) => usb_intf(dev).is_some_and(|(d, f)| {
            let dynamic = DYNIDS
                .lock()
                .iter()
                .any(|e| e.drv == drv.name && e.id.matches(d, f));
            dynamic || usb_match_id(ids, d, f).is_some()
        }),
        None => false,
    }
}

/// Linux usb_uevent, then usb_dev_uevent or usb_if_uevent
fn usb_uevent(dev: &Device, env: &mut Vec<Vec<u8>>) {
    if let Some(n) = dev.data::<UsbDevNode>() {
        product_env(&n.dev, env);
        env.push(format!("BUSNUM={:03}", n.busnum).into_bytes());
        env.push(format!("DEVNUM={:03}", n.devnum).into_bytes());
    } else if let Some((d, f)) = usb_intf(dev) {
        product_env(d, env);
        env.push(format!("INTERFACE={}/{}/{}", f.class, f.subclass, f.protocol).into_bytes());
        env.push(format!("MODALIAS={}", modalias(d, f)).into_bytes());
    }
}

/// Linux speed_show: Mbit/s
fn speed_mbps(s: UsbSpeed) -> &'static str {
    match s {
        UsbSpeed::Low => "1.5",
        UsbSpeed::Full => "12",
        UsbSpeed::High => "480",
        UsbSpeed::Super => "5000",
        UsbSpeed::SuperPlus => "10000",
    }
}

/// Linux usb_get_max_power: mA
fn max_power_ma(d: &UsbDevice) -> u32 {
    u32::from(d.config.max_power) * if d.speed.is_super() { 8 } else { 2 }
}

/// Read-only attributes `files` of `dev`
fn add_files(dev: &Arc<Device>, files: Vec<(&'static [u8], String)>) -> Result<(), KernelError> {
    for (name, v) in files {
        dev.create_file(name, 0o444, kernfs::show(move |o| o.bytes(v.as_bytes())))?;
    }
    Ok(())
}

/// A usb_device's attributes (Linux usb_dev_attrs subset; the
/// configuration ones empty while unconfigured, as Linux's)
fn usb_dev_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    let Some(n) = dev.data::<UsbDevNode>() else {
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
    add_files(
        dev,
        alloc::vec![
            (b"idVendor", format!("{:04x}\n", d.vendor_id)),
            (b"idProduct", format!("{:04x}\n", d.product_id)),
            (b"bcdDevice", format!("{:04x}\n", d.bcd_device)),
            (b"bDeviceClass", format!("{:02x}\n", d.device_class)),
            (b"bDeviceSubClass", format!("{:02x}\n", d.device_subclass)),
            (b"bDeviceProtocol", format!("{:02x}\n", d.device_protocol)),
            (b"bNumConfigurations", format!("{}\n", d.num_configurations)),
            (b"bMaxPacketSize0", format!("{}\n", d.max_packet_size0)),
            (b"bConfigurationValue", cfg(format!("{}\n", d.config.value))),
            (
                b"bNumInterfaces",
                cfg(format!("{:2}\n", d.config.num_interfaces))
            ),
            (
                b"bmAttributes",
                cfg(format!("{:2x}\n", d.config.attributes))
            ),
            (b"bMaxPower", cfg(format!("{}mA\n", max_power_ma(d)))),
            (b"speed", format!("{}\n", speed_mbps(d.speed))),
            (b"busnum", format!("{}\n", n.busnum)),
            (b"devnum", format!("{}\n", n.devnum)),
            (b"devpath", format!("{}\n", n.devpath)),
            (
                b"version",
                format!("{:2x}.{:02x}\n", d.bcd_usb >> 8, d.bcd_usb & 0xff)
            ),
        ],
    )?;
    let node = dev.data_arc::<UsbDevNode>().ok_or(KernelError::NoDevice)?;
    dev.create_file(
        b"maxchild",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{}", node.maxchild.load(Ordering::Acquire));
        }),
    )?;
    Ok(())
}

/// An interface's attributes (Linux intf_attrs subset)
fn usb_intf_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    let Some((d, f)) = usb_intf(dev) else {
        return Ok(());
    };
    add_files(
        dev,
        alloc::vec![
            (b"bInterfaceNumber", format!("{:02x}\n", f.number)),
            (b"bAlternateSetting", format!("{:2}\n", f.alternate_setting)),
            (b"bNumEndpoints", format!("{:02x}\n", f.num_endpoints)),
            (b"bInterfaceClass", format!("{:02x}\n", f.class)),
            (b"bInterfaceSubClass", format!("{:02x}\n", f.subclass)),
            (b"bInterfaceProtocol", format!("{:02x}\n", f.protocol)),
            (b"modalias", format!("{}\n", modalias(d, f))),
        ],
    )
}

/// Linux bin2bcd
fn bcd(x: u8) -> u16 {
    u16::from(((x / 10) << 4) | (x % 10))
}

/// Build a USB 2.0 (`1d6b:0002`, `bcdUSB=0x0200`) or USB 3.0 (`1d6b:0003`,
/// `bcdUSB=0x0300`) root hub descriptor set (Linux `usb2_rh_dev_descriptor`,
/// `usb3_rh_dev_descriptor`, `hs_rh_config_descriptor`, `ss_rh_config_descriptor`).
fn root_hub(super_speed: bool) -> UsbDevice {
    let ver = |s: &str| s.parse::<u8>().unwrap_or(0);
    let bcd_dev =
        bcd(ver(env!("CARGO_PKG_VERSION_MAJOR"))) << 8 | bcd(ver(env!("CARGO_PKG_VERSION_MINOR")));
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
        super::descriptor_type::DEVICE,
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
        // Config descriptor (9 bytes)
        9,
        super::descriptor_type::CONFIGURATION,
        25,
        0,
        1,
        1,
        0,
        0xc0,
        0,
        // Interface descriptor (9 bytes)
        9,
        super::descriptor_type::INTERFACE,
        0,
        0,
        1,
        class::HUB,
        0,
        0,
        0,
        // Endpoint descriptor (7 bytes)
        7,
        super::descriptor_type::ENDPOINT,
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
            // 1 + USB_MAXCHILDREN (31) bits, rounded up to bytes
            max_packet_size: 4,
            interval: 0x0c,
            max_burst: 0,
            bytes_per_interval: 0,
        }],
        ..Default::default()
    });
    d
}

/// Register a usb_device below `parent` (Linux usb_new_device) and expose its
/// `/dev/bus/usb/BBB/DDD` (char major 189) node.
#[inline(never)]
pub(super) fn usb_new_device(
    parent: &Arc<Device>,
    name: &str,
    node: Arc<UsbDevNode>,
) -> Result<Arc<Device>, KernelError> {
    let devt = devio::register_usb_chardev(&node)?;
    match device_create(DeviceInfo {
        parent: Some(parent),
        bus: Some(&USB_BUS),
        devt: Some(devt),
        devnode: Some(devio::usb_devnode),
        devtype: Some("usb_device"),
        data: Some(node.clone()),
        attrs: Some(usb_dev_attrs),
        ..DeviceInfo::named(name)
    }) {
        Ok(d) => Ok(d),
        Err(e) => {
            devio::unregister_usb_chardev(&node);
            Err(e)
        }
    }
}

#[inline(never)]
pub(super) fn alloc_child_node(
    parent_hub_node: &UsbDevNode,
    devpath: String,
    topo: SlotTopology,
    dev: UsbDevice,
) -> Result<Arc<UsbDevNode>, KernelError> {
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
        intfs: Mutex::new(Vec::new()),
        open_files: Mutex::new(Vec::new()),
    })
}

/// Bus numbers end below this (Linux USB_MAXBUS)
const USB_MAXBUS: u32 = 64;

/// Bus numbers in use (Linux usb_bus_idr)
static USB_BUS_IDA: crate::util::ida::Ida = crate::util::ida::Ida::new();

/// A bus number, free again when dropped (Linux usb_deregister_bus)
struct UsbBusnum(u8);

impl UsbBusnum {
    /// The lowest free number from 1 (Linux usb_register_bus); E2BIG
    /// once all are taken
    fn alloc() -> Result<Self, KernelError> {
        let n = USB_BUS_IDA.try_alloc_min(1)?;
        match u8::try_from(n) {
            Ok(b) if n < USB_MAXBUS => Ok(Self(b)),
            _ => {
                USB_BUS_IDA.free(n);
                printkln!("usbcore: failed to get bus number");
                Err(KernelError::ArgListTooLong)
            }
        }
    }
}

impl Drop for UsbBusnum {
    fn drop(&mut self) {
        USB_BUS_IDA.free(u32::from(self.0));
    }
}

/// A registered root hub bus (USB 2.0 primary or USB 3.0 shared HCD): holds
/// its bus number until dropped and its root hub `Device`.
pub struct UsbRootHub {
    _busnum: UsbBusnum,
    root: Arc<Device>,
}

#[inline(never)]
fn alloc_root_node(
    hcd: Arc<dyn Hcd>,
    busnum: u8,
    super_speed: bool,
    rh_ports: Vec<u8>,
) -> Result<Arc<UsbDevNode>, KernelError> {
    let mut rh_dev = root_hub(super_speed);
    rh_dev.bus = HcdRef::new(hcd);
    let devnum_alloc = try_arc(UsbDevnumAlloc::new())?;
    try_arc(UsbDevNode {
        dev: rh_dev,
        busnum,
        devnum: 1,
        devpath: String::from("0"),
        maxchild: AtomicU8::new(0),
        rh_ports,
        topo: SlotTopology::default(),
        devnum_alloc,
        _devnum_guard: None,
        disconnected: AtomicBool::new(false),
        intfs: Mutex::new(Vec::new()),
        open_files: Mutex::new(Vec::new()),
    })
}

/// Register one root hub (`usbN`, USB 2.0 or USB 3.0) below `hcd_dev`
/// (Linux `usb_add_hcd`). Registering `usbN` binds `"usb"` (`generic_probe`),
/// which adds `N-0:1.0`, which binds `"hub"` (`hub_probe`), which creates port
/// devices and enumerates connected devices recursively.
#[inline(never)]
pub fn usb_register_root_hub(
    hcd_dev: &Arc<Device>,
    hcd: Arc<dyn Hcd>,
    super_speed: bool,
    rh_ports: Vec<u8>,
) -> Result<UsbRootHub, KernelError> {
    let num = UsbBusnum::alloc()?;
    let busnum = num.0;
    let node = alloc_root_node(hcd, busnum, super_speed, rh_ports)?;
    let root = usb_new_device(hcd_dev, &format!("usb{}", busnum), node).inspect_err(|e| {
        printkln!("usb: root hub registration failed: {:?}", e);
    })?;
    Ok(UsbRootHub { _busnum: num, root })
}

/// Unregister a `usb_device` and tear down its `/dev/bus/usb/BBB/DDD` chardev
/// (Linux `usb_disconnect`).
pub(super) fn usb_disconnect_device(dev: &Arc<Device>) {
    if let Some(node) = dev.data_arc::<UsbDevNode>() {
        devio::unregister_usb_chardev(&node);
    }
    dev.del();
}

/// Unregister a root hub and recursively disconnect every downstream device
/// (Linux `usb_remove_hcd` -> `usb_disconnect`).
pub fn usb_unregister_root_hub(rh: &UsbRootHub) {
    usb_disconnect_device(&rh.root);
}

/// Each interface's current setting: alternate setting 0, else its
/// first (Linux usb_set_configuration)
pub(super) fn cur_altsettings(intfs: &[UsbInterface]) -> Vec<&UsbInterface> {
    let mut cur: Vec<&UsbInterface> = Vec::new();
    for f in intfs {
        match cur.iter_mut().find(|c| c.number == f.number) {
            Some(c) if f.alternate_setting == 0 => *c = f,
            Some(_) => {}
            None => cur.push(f),
        }
    }
    cur
}

/// The interfaces the generic driver added (removed with it)
struct UsbGeneric {
    node: Arc<UsbDevNode>,
    intfs: Vec<Arc<Device>>,
}

impl Bound for UsbGeneric {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    fn remove(&self) {
        self.node.intfs.lock().clear();
        for f in self.intfs.iter().rev() {
            f.del();
        }
    }
}

/// Linux generic_probe: the active configuration's interfaces become
/// devices (Linux usb_set_configuration's device_add of each; the
/// configuration itself was set at enumeration), each probed in turn
fn generic_probe(dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError> {
    let n = dev.data_arc::<UsbDevNode>().ok_or(KernelError::NoDevice)?;
    // Allocated first, so ENOMEM leaves nothing registered
    let mut g = try_box(UsbGeneric {
        node: n.clone(),
        intfs: Vec::new(),
    })?;
    if n.dev.config.value != 0 {
        for f in cur_altsettings(&n.dev.interfaces) {
            let name = format!(
                "{}-{}:{}.{}",
                n.busnum, n.devpath, n.dev.config.value, f.number
            );
            let ifno = f.number;
            let r = try_arc(UsbIntfNode { intf: f.clone() }).and_then(|data| {
                device_create(DeviceInfo {
                    parent: Some(dev),
                    bus: Some(&USB_BUS),
                    devtype: Some("usb_interface"),
                    data: Some(data),
                    attrs: Some(usb_intf_attrs),
                    ..DeviceInfo::named(&name)
                })
            });
            match r {
                Ok(i) => {
                    n.intfs.lock().push((ifno, i.clone()));
                    g.intfs.push(i);
                }
                Err(e) => printkln!("usb {}: interface add failed: {:?}", name, e),
            }
        }
    }
    Ok(g)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alt(number: u8, alternate_setting: u8) -> UsbInterface {
        UsbInterface {
            number,
            alternate_setting,
            ..Default::default()
        }
    }

    #[test]
    fn altsettings() {
        let v = [alt(0, 1), alt(0, 0), alt(1, 2), alt(1, 3)];
        let cur = cur_altsettings(&v);
        assert_eq!(cur.len(), 2);
        assert_eq!((cur[0].number, cur[0].alternate_setting), (0, 0));
        assert_eq!((cur[1].number, cur[1].alternate_setting), (1, 2));
    }

    #[test]
    fn root_hub_desc() {
        let d2 = root_hub(false);
        assert_eq!(
            (d2.vendor_id, d2.product_id, d2.bcd_usb),
            (0x1d6b, 2, 0x0200)
        );
        let d3 = root_hub(true);
        assert_eq!(
            (d3.vendor_id, d3.product_id, d3.bcd_usb),
            (0x1d6b, 3, 0x0300)
        );
        assert_eq!(bcd(12), 0x12);
        assert_eq!(max_power_ma(&d2), 0);
    }
}
