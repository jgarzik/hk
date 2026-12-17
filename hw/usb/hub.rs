//! USB Hub Driver (`hub`, Linux `drivers/usb/core/hub.c` and `port.c`)
//!
//! Binds to both root hub interfaces (`B-0:1.0`, USB 2.0 and USB 3.0) and
//! external hub interfaces (`USB_CLASS_HUB = 0x09`):
//! - Reads hub descriptors (`0x29` USB 2.0 / `0x2A` USB 3.0), sets `maxchild`
//!   on the hub's `usb_device`, and programs xHCI hub Slot Context fields via
//!   `Hcd::update_hub_device`.
//! - Creates port devices (`usb1-port1..N`, `usb2-port1..N`, `B-P-port1..N`,
//!   `DEVTYPE=usb_port`) under the hub interface with `state` and `disable`
//!   sysfs attributes and `device`/`port` symlinks when attached.
//! - Enumerates devices on connected ports (both synchronously on probe and
//!   asynchronously on `USB_HUB_WQ` via xHCI Port Status Change Events for root
//!   hubs and interrupt IN status-change URBs for external hubs).
//! - Cleanly tears down child subtrees on disconnect or unbind.
//!
//! ## Locking (doc/LOCKING.md 3.10, USB Subsystem)
//!
//! - `UsbHub.state` (sleeping `sync::Mutex`, Linux `hub->lock` / port lock):
//!   serializes initial scan, `hub_event` hotplug work, and `hub_remove` child
//!   teardown. Always acquired parent-before-child; never held across
//!   `usb_kill_urb` or `unregister_rh_notify`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::any::Any;
use core::fmt::Write;
use core::mem::MaybeUninit;
use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::base::{Bound, Device, DeviceInfo, Driver, device_create};
use crate::fs::kernfs;
use crate::printkln;
use crate::sync::{IrqSpinlock, Mutex};
use crate::task::workqueue::Work;
use crate::time::delay::mdelay;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use super::context::SlotTopology;
use super::driver::{UsbDeviceId, UsbIds};
use super::hcd::{Hcd, USB_HUB_WQ};
use super::message::{USB_CTRL_GET_TIMEOUT, USB_CTRL_SET_TIMEOUT, usb_control_msg};
use super::urb::{Pipe, Urb, usb_poison_urb, usb_submit_urb};
use super::usbcore::{
    USB_BUS, UsbDevNode, alloc_child_node, usb_disconnect_device, usb_intf, usb_new_device,
};
use super::{EndpointType, SetupPacket, UsbDevice, UsbError, UsbSpeed, class, descriptor_type};

// ============================================================================
// USB Hub Class Constants (USB 2.0 §11.24.2, USB 3.2 §10.14.2, Linux ch11.h)
// ============================================================================

/// Standard Hub Class port feature selectors (`USB_PORT_FEAT_*`)
mod port_feat {
    pub const RESET: u16 = 4;
    pub const POWER: u16 = 8;
    pub const C_CONNECTION: u16 = 16;
    pub const C_ENABLE: u16 = 17;
    pub const C_SUSPEND: u16 = 18;
    pub const C_OVER_CURRENT: u16 = 19;
    pub const C_RESET: u16 = 20;
    pub const C_BH_PORT_RESET: u16 = 29;
}

/// Standard Hub Class `wPortStatus` bits (`USB_PORT_STAT_*`)
mod port_stat {
    pub const CONNECTION: u16 = 0x0001;
    pub const ENABLE: u16 = 0x0002;
    pub const RESET: u16 = 0x0010;
    pub const LOW_SPEED: u16 = 0x0200;
    pub const HIGH_SPEED: u16 = 0x0400;
}

/// Standard Hub Class `wPortChange` bits (`USB_PORT_STAT_C_*`)
mod port_change {
    pub const CONNECTION: u16 = 0x0001;
    pub const ENABLE: u16 = 0x0002;
    pub const SUSPEND: u16 = 0x0004;
    pub const OVERCURRENT: u16 = 0x0008;
    pub const RESET: u16 = 0x0010;
    pub const BH_RESET: u16 = 0x0020;
}

/// xHCI PORTSC bits used for root hub ports (mirrored from `xhci::portsc`)
mod rh_portsc {
    pub const CCS: u32 = 1 << 0;
    pub const CSC: u32 = 1 << 17;
    pub const PRC: u32 = 1 << 21;
    pub const WRC: u32 = 1 << 19;
}

/// Hub interface match table (`USB_CLASS_HUB = 0x09`)
static HUB_IDS: [UsbDeviceId; 1] = [UsbDeviceId::interface_class(class::HUB)];

/// The USB Hub interface driver (`hub`, Linux `hub_driver`).
pub static USB_HUB_DRIVER: Driver = Driver::new(
    "hub",
    &USB_BUS,
    None,
    &UsbIds::Interface(&HUB_IDS),
    hub_probe,
);

// ============================================================================
// Port devices (`usb1-port1`, `1-2-port1`, Linux `drivers/usb/core/port.c`)
// ============================================================================

/// Per-port sysfs state (`DEVTYPE=usb_port`).
struct UsbPortData {
    /// 0 = not attached, 1 = configured
    connected: AtomicU8,
}

fn port_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    let data = dev.data_arc::<UsbPortData>().ok_or(KernelError::NoDevice)?;
    let d = data.clone();
    dev.create_file(
        b"state",
        0o444,
        kernfs::show(move |o| {
            let s = if d.connected.load(Ordering::Acquire) != 0 {
                "configured"
            } else {
                "not attached"
            };
            let _ = writeln!(o, "{s}");
        }),
    )?;
    dev.create_file(
        b"disable",
        0o444,
        kernfs::show(|o| {
            let _ = writeln!(o, "0");
        }),
    )?;
    Ok(())
}

// ============================================================================
// Hub State & Port Operations
// ============================================================================

struct HubChild {
    dev: Arc<Device>,
    slot_id: u8,
}

struct HubState {
    /// Child attached to each 1-based port (`children[port - 1]`)
    children: Vec<Option<HubChild>>,
}

struct UsbHub {
    hcd: Arc<dyn Hcd>,
    /// Parent `usb_device` of this hub
    hub_dev: Arc<Device>,
    /// Parent `UsbDevNode`
    hub_node: Arc<UsbDevNode>,
    /// Root hub (`true`) vs external hub (`false`)
    is_root: bool,
    /// SuperSpeed root/external hub
    super_speed: bool,
    /// Number of downstream ports (`1..=31`)
    num_ports: u8,
    /// Port devices (`ports[port - 1]`)
    ports: spin::Once<Vec<Arc<Device>>>,
    /// Per-port state data (`port_data[port - 1]`)
    port_data: spin::Once<Vec<Arc<UsbPortData>>>,
    /// Set once by `hub_remove` before stopping hotplug notifications
    disconnecting: AtomicBool,
    /// Serializes port scans, `hub_event`, and `hub_remove` child teardown
    state: Mutex<HubState>,
    /// Deferred hotplug work item on `USB_HUB_WQ`
    work: spin::Once<Arc<IrqSpinlock<Work>>>,
    /// Interrupt IN status-change URB for external hubs
    int_urb: spin::Once<Arc<Urb>>,
}

/// Parsed USB 2.0 / 3.0 Hub Descriptor fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubDesc {
    pub num_ports: u8,
    pub characteristics: u16,
    /// TT Think Time (0..=3, xHCI encoding)
    pub ttt: u8,
    /// Power-on to power-good delay in milliseconds (clamped 20..=100 ms)
    pub pwr_on_ms: u32,
}

/// Parse a raw USB 2.0 (`0x29`) or USB 3.0 (`0x2A`) Hub Descriptor.
pub fn parse_hub_descriptor(buf: &[u8]) -> Option<HubDesc> {
    if buf.len() < 7 {
        return None;
    }
    let desc_type = buf[1];
    if desc_type != descriptor_type::HUB && desc_type != descriptor_type::SS_HUB {
        return None;
    }
    let num_ports = buf[2];
    if num_ports == 0 || num_ports > 31 {
        return None;
    }
    let characteristics = u16::from_le_bytes([buf[3], buf[4]]);
    let ttt = ((characteristics >> 5) & 0x03) as u8;
    let pwr_on_ms = (u32::from(buf[5]) * 2).clamp(20, 100);
    Some(HubDesc {
        num_ports,
        characteristics,
        ttt,
        pwr_on_ms,
    })
}

fn ext_get_hub_descriptor(dev: &UsbDevice) -> Result<HubDesc, UsbError> {
    let dt = if dev.speed.is_super() {
        descriptor_type::SS_HUB
    } else {
        descriptor_type::HUB
    };
    let setup = SetupPacket {
        request_type: 0xA0, // IN | Class | Device
        request: 0x06,      // GET_DESCRIPTOR
        value: u16::from(dt) << 8,
        index: 0,
        length: 15,
    };
    let mut buf = [0u8; 15];
    let n = usb_control_msg(dev, &setup, &mut buf, USB_CTRL_GET_TIMEOUT)?;
    parse_hub_descriptor(&buf[..n]).ok_or(UsbError::BufferError)
}

fn ext_set_hub_depth(dev: &UsbDevice, depth: u16) -> Result<(), UsbError> {
    let setup = SetupPacket {
        request_type: 0x20, // OUT | Class | Device
        request: 12,        // SET_HUB_DEPTH
        value: depth,
        index: 0,
        length: 0,
    };
    usb_control_msg(dev, &setup, &mut [], USB_CTRL_SET_TIMEOUT).map(|_| ())
}

fn ext_get_port_status(dev: &UsbDevice, port: u8) -> Result<(u16, u16), UsbError> {
    let setup = SetupPacket {
        request_type: 0xA3, // IN | Class | Other (Port)
        request: 0x00,      // GET_STATUS
        value: 0,
        index: u16::from(port),
        length: 4,
    };
    let mut buf = [0u8; 4];
    let n = usb_control_msg(dev, &setup, &mut buf, USB_CTRL_GET_TIMEOUT)?;
    if n < 4 {
        return Err(UsbError::BufferError);
    }
    Ok((
        u16::from_le_bytes([buf[0], buf[1]]),
        u16::from_le_bytes([buf[2], buf[3]]),
    ))
}

fn ext_set_port_feature(dev: &UsbDevice, port: u8, feature: u16) -> Result<(), UsbError> {
    let setup = SetupPacket {
        request_type: 0x23, // OUT | Class | Other (Port)
        request: 0x03,      // SET_FEATURE
        value: feature,
        index: u16::from(port),
        length: 0,
    };
    usb_control_msg(dev, &setup, &mut [], USB_CTRL_SET_TIMEOUT).map(|_| ())
}

fn ext_clear_port_feature(dev: &UsbDevice, port: u8, feature: u16) -> Result<(), UsbError> {
    let setup = SetupPacket {
        request_type: 0x23, // OUT | Class | Other (Port)
        request: 0x01,      // CLEAR_FEATURE
        value: feature,
        index: u16::from(port),
        length: 0,
    };
    usb_control_msg(dev, &setup, &mut [], USB_CTRL_SET_TIMEOUT).map(|_| ())
}

impl UsbHub {
    /// Return `(connected, changed)` for 1-based port `port`.
    fn port_status(&self, port: u8) -> Result<(bool, bool), UsbError> {
        if self.is_root {
            let hw = *self
                .hub_node
                .rh_ports
                .get(usize::from(port - 1))
                .ok_or(UsbError::InvalidParam)?;
            let ps = self.hcd.root_port_status(hw);
            let connected = (ps & rh_portsc::CCS) != 0;
            let changed = (ps & (rh_portsc::CSC | rh_portsc::PRC | rh_portsc::WRC)) != 0;
            Ok((connected, changed))
        } else {
            let (st, ch) = ext_get_port_status(&self.hub_node.dev, port)?;
            let connected = (st & port_stat::CONNECTION) != 0;
            let changed = (ch
                & (port_change::CONNECTION
                    | port_change::ENABLE
                    | port_change::RESET
                    | port_change::BH_RESET))
                != 0;
            Ok((connected, changed))
        }
    }

    fn clear_port_changes(&self, port: u8) {
        if self.is_root {
            if let Some(&hw) = self.hub_node.rh_ports.get(usize::from(port - 1)) {
                self.hcd.root_port_clear_changes(hw);
            }
        } else if let Ok((_, ch)) = ext_get_port_status(&self.hub_node.dev, port) {
            for (bit, feat) in [
                (port_change::CONNECTION, port_feat::C_CONNECTION),
                (port_change::ENABLE, port_feat::C_ENABLE),
                (port_change::SUSPEND, port_feat::C_SUSPEND),
                (port_change::OVERCURRENT, port_feat::C_OVER_CURRENT),
                (port_change::RESET, port_feat::C_RESET),
                (port_change::BH_RESET, port_feat::C_BH_PORT_RESET),
            ] {
                if ch & bit != 0 {
                    let _ = ext_clear_port_feature(&self.hub_node.dev, port, feat);
                }
            }
        }
    }

    /// Reset 1-based `port` and return the negotiated [`UsbSpeed`].
    fn reset_port(&self, port: u8) -> Result<UsbSpeed, UsbError> {
        if self.is_root {
            let hw = *self
                .hub_node
                .rh_ports
                .get(usize::from(port - 1))
                .ok_or(UsbError::InvalidParam)?;
            return self.hcd.root_port_reset(hw);
        }

        let dev = &self.hub_node.dev;
        let _ = ext_clear_port_feature(dev, port, port_feat::C_CONNECTION);
        ext_set_port_feature(dev, port, port_feat::RESET)?;

        // Poll GET_PORT_STATUS until RESET clears (up to 500 ms)
        let mut status = 0u16;
        let mut done = false;
        for _ in 0..50 {
            mdelay(10);
            let (st, ch) = ext_get_port_status(dev, port)?;
            status = st;
            if (st & port_stat::RESET) == 0
                && ((st & port_stat::ENABLE) != 0 || (ch & port_change::RESET) != 0)
            {
                done = true;
                break;
            }
            if (st & port_stat::CONNECTION) == 0 {
                return Err(UsbError::NoDevice);
            }
        }
        if !done {
            return Err(UsbError::Timeout);
        }
        let _ = ext_clear_port_feature(dev, port, port_feat::C_RESET);
        let _ = ext_clear_port_feature(dev, port, port_feat::C_ENABLE);
        let _ = ext_clear_port_feature(dev, port, port_feat::C_CONNECTION);

        // Re-read status after reset to determine speed
        if let Ok((st, _)) = ext_get_port_status(dev, port) {
            status = st;
        }
        if (status & port_stat::CONNECTION) == 0 {
            return Err(UsbError::NoDevice);
        }
        let speed = if self.super_speed {
            UsbSpeed::Super
        } else if (status & port_stat::LOW_SPEED) != 0 {
            UsbSpeed::Low
        } else if (status & port_stat::HIGH_SPEED) != 0 {
            UsbSpeed::High
        } else {
            UsbSpeed::Full
        };
        Ok(speed)
    }

    fn disconnect_port(&self, state: &mut HubState, port: u8) {
        let idx = usize::from(port - 1);
        let Some(child) = state.children.get_mut(idx).and_then(Option::take) else {
            return;
        };
        if let Some(pd) = self.port_data.get().and_then(|v| v.get(idx)) {
            pd.connected.store(0, Ordering::Release);
        }
        if let Some(pdev) = self.ports.get().and_then(|v| v.get(idx)) {
            pdev.kobj().remove_child(b"device");
        }
        child.dev.kobj().remove_child(b"port");
        usb_disconnect_device(&child.dev);
        self.hcd.free_device(child.slot_id);
    }

    /// Enumerate a newly connected child on `port` and box its `UsbDevNode`
    /// (`#[inline(never)]` keeps `UsbDevice` off `connect_port`'s stack during
    /// recursive `usb_new_device` -> `device_create` -> driver probes).
    #[inline(never)]
    fn enumerate_port_node(&self, port: u8) -> Option<(u8, String, Arc<UsbDevNode>)> {
        let idx = usize::from(port - 1);
        let speed = match self.reset_port(port) {
            Ok(s) => s,
            Err(e) => {
                printkln!(
                    "usb {}: port {} reset failed: {:?}",
                    self.hub_dev.name(),
                    port,
                    e
                );
                return None;
            }
        };

        let topo = if self.is_root {
            let hw = *self.hub_node.rh_ports.get(idx)?;
            SlotTopology::root_child(hw)
        } else {
            let Some(t) = self.hub_node.topo.hub_child(
                port,
                self.hub_node.dev.slot_id,
                self.hub_node.dev.speed,
                speed,
            ) else {
                printkln!(
                    "usb {}: port {} exceeds max USB hub tier",
                    self.hub_dev.name(),
                    port
                );
                return None;
            };
            t
        };

        let mut usb_dev = match self.hcd.clone().enumerate_device(&topo, speed) {
            Ok(d) => d,
            Err(e) => {
                printkln!(
                    "usb {}: port {} unable to enumerate: {:?}",
                    self.hub_dev.name(),
                    port,
                    e
                );
                return None;
            }
        };
        usb_dev.port = port;
        let slot_id = usb_dev.slot_id;

        let devpath = if self.is_root {
            format!("{port}")
        } else {
            format!("{}.{port}", self.hub_node.devpath)
        };
        let name = format!("{}-{devpath}", self.hub_node.busnum);
        match alloc_child_node(&self.hub_node, devpath, topo, usb_dev) {
            Ok(node) => Some((slot_id, name, node)),
            Err(e) => {
                printkln!("usb {name}: node allocation failed: {:?}", e);
                self.hcd.free_device(slot_id);
                None
            }
        }
    }

    #[inline(never)]
    fn connect_port(&self, state: &mut HubState, port: u8) {
        let idx = usize::from(port - 1);
        let Some((slot_id, name, node)) = self.enumerate_port_node(port) else {
            return;
        };

        let child_dev = match usb_new_device(&self.hub_dev, &name, node) {
            Ok(d) => d,
            Err(e) => {
                printkln!("usb {name}: registration failed: {:?}", e);
                self.hcd.free_device(slot_id);
                return;
            }
        };

        if let Some(pdev) = self.ports.get().and_then(|v| v.get(idx)) {
            let _ = pdev.kobj().create_link(b"device", child_dev.kobj());
            let _ = child_dev.kobj().create_link(b"port", pdev.kobj());
        }
        if let Some(pd) = self.port_data.get().and_then(|v| v.get(idx)) {
            pd.connected.store(1, Ordering::Release);
        }
        if let Some(slot) = state.children.get_mut(idx) {
            *slot = Some(HubChild {
                dev: child_dev,
                slot_id,
            });
        }
    }

    /// Synchronous initial scan executed during `hub_probe`.
    fn scan_initial(&self) {
        let mut st = self.state.lock();
        if self.disconnecting.load(Ordering::Acquire) {
            return;
        }
        for port in 1..=self.num_ports {
            match self.port_status(port) {
                Ok((true, _)) => {
                    self.connect_port(&mut st, port);
                }
                Ok((false, true)) => {
                    self.clear_port_changes(port);
                }
                _ => {}
            }
        }
    }

    /// Deferred hotplug event handler running on `USB_HUB_WQ` (Linux `hub_event`).
    fn handle_event(&self) {
        let mut st = self.state.lock();
        if self.disconnecting.load(Ordering::Acquire) {
            return;
        }
        for port in 1..=self.num_ports {
            let Ok((connected, changed)) = self.port_status(port) else {
                continue;
            };
            let has_child = st
                .children
                .get(usize::from(port - 1))
                .is_some_and(Option::is_some);
            if !changed && connected == has_child {
                continue;
            }
            self.clear_port_changes(port);
            if has_child && (!connected || changed) {
                self.disconnect_port(&mut st, port);
            }
            if connected {
                let still_has = st
                    .children
                    .get(usize::from(port - 1))
                    .is_some_and(Option::is_some);
                if !still_has {
                    self.connect_port(&mut st, port);
                }
            }
        }
        drop(st);

        // Re-arm external hub status-change interrupt URB if still active
        if !self.is_root
            && !self.disconnecting.load(Ordering::Acquire)
            && let Some(urb) = self.int_urb.get()
            && !urb.in_flight()
        {
            let _ = usb_submit_urb(urb);
        }
    }

    /// Stop hotplug notifications and recursively tear down all downstream
    /// devices and port nodes (Linux `hub_disconnect`).
    fn teardown(&self) {
        self.disconnecting.store(true, Ordering::Release);
        if self.is_root {
            self.hcd.unregister_rh_notify(self.super_speed);
        } else if let Some(urb) = self.int_urb.get() {
            usb_poison_urb(urb);
        }

        let children: Vec<(usize, HubChild)> = {
            let mut st = self.state.lock();
            st.children
                .iter_mut()
                .enumerate()
                .filter_map(|(i, c)| c.take().map(|ch| (i, ch)))
                .collect()
        };

        for (idx, child) in children.into_iter().rev() {
            if let Some(pd) = self.port_data.get().and_then(|v| v.get(idx)) {
                pd.connected.store(0, Ordering::Release);
            }
            if let Some(pdev) = self.ports.get().and_then(|v| v.get(idx)) {
                pdev.kobj().remove_child(b"device");
            }
            child.dev.kobj().remove_child(b"port");
            usb_disconnect_device(&child.dev);
            self.hcd.free_device(child.slot_id);
        }

        if let Some(ports) = self.ports.get() {
            for pdev in ports.iter().rev() {
                pdev.del();
            }
        }
    }
}

struct BoundHub {
    hub: Arc<UsbHub>,
}

impl Bound for BoundHub {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn remove(&self) {
        self.hub.teardown();
    }
}

struct HubSetup {
    hub: Arc<UsbHub>,
    int_ep: Option<(u8, u16)>,
}

/// Setup hub hardware, port devices, workqueue item, and root-hub notify
/// (`#[inline(never)]` keeps setup locals off `hub_probe`'s stack during
/// synchronous `scan_initial` -> downstream driver probes).
#[inline(never)]
fn setup_hub(intf_dev: &Arc<Device>) -> Result<HubSetup, KernelError> {
    let hub_dev = intf_dev.parent().ok_or(KernelError::NoDevice)?.clone();
    let hub_node = hub_dev
        .data_arc::<UsbDevNode>()
        .ok_or(KernelError::NoDevice)?;
    let (_, intf) = usb_intf(intf_dev).ok_or(KernelError::NoDevice)?;
    let hcd = hub_node.dev.bus.get().ok_or(KernelError::NoDevice)?.clone();

    let is_root = !hub_node.rh_ports.is_empty();
    let super_speed = hub_node.dev.speed.is_super();

    let (num_ports, int_ep) = if is_root {
        let n = hub_node.rh_ports.len().min(31) as u8;
        hub_node.maxchild.store(n, Ordering::Release);
        for &hw in &hub_node.rh_ports {
            hcd.root_port_power(hw, true);
        }
        (n, None)
    } else {
        let desc = ext_get_hub_descriptor(&hub_node.dev).map_err(|e| {
            printkln!(
                "hub {}: failed to read hub descriptor: {:?}",
                hub_dev.name(),
                e
            );
            KernelError::Io
        })?;
        if super_speed {
            let depth = u16::from(hub_node.topo.tier.saturating_sub(1));
            let _ = ext_set_hub_depth(&hub_node.dev, depth);
        }
        let mtt = hub_node.dev.speed == UsbSpeed::High && hub_node.dev.device_protocol == 2;
        if let Err(e) = hcd.update_hub_device(
            hub_node.dev.slot_id,
            hub_node.dev.speed,
            desc.num_ports,
            desc.ttt,
            mtt,
        ) {
            printkln!(
                "hub {}: xhci_update_hub_device failed: {:?}",
                hub_dev.name(),
                e
            );
            return Err(KernelError::Io);
        }
        hub_node.maxchild.store(desc.num_ports, Ordering::Release);
        for port in 1..=desc.num_ports {
            let _ = ext_set_port_feature(&hub_node.dev, port, port_feat::POWER);
        }
        mdelay(u64::from(desc.pwr_on_ms));
        let int_ep = intf
            .endpoints
            .iter()
            .find(|e| e.ep_type == EndpointType::Interrupt && e.is_in())
            .map(|e| (e.address, e.maxp()));
        (desc.num_ports, int_ep)
    };

    printkln!(
        "hub {}: {} port{} ({})",
        intf_dev.name(),
        num_ports,
        if num_ports == 1 { "" } else { "s" },
        if is_root { "root hub" } else { "external hub" }
    );

    // Pre-allocate all hub state before creating sysfs port devices so OOM
    // leaves nothing behind in sysfs.
    let mut children = Vec::new();
    children
        .try_reserve_exact(usize::from(num_ports))
        .map_err(|_| KernelError::OutOfMemory)?;
    children.resize_with(usize::from(num_ports), || None);

    let hub_name = hub_dev.name();
    let hub = try_arc(UsbHub {
        hcd: hcd.clone(),
        hub_dev,
        hub_node: hub_node.clone(),
        is_root,
        super_speed,
        num_ports,
        ports: spin::Once::new(),
        port_data: spin::Once::new(),
        disconnecting: AtomicBool::new(false),
        state: Mutex::new(HubState { children }),
        work: spin::Once::new(),
        int_urb: spin::Once::new(),
    })?;

    let weak: Weak<UsbHub> = Arc::downgrade(&hub);
    let work = try_arc(IrqSpinlock::new(Work::new(move || {
        if let Some(h) = weak.upgrade() {
            h.handle_event();
        }
    })))?;
    hub.work.call_once(|| work.clone());

    let rh_notify: Option<Arc<dyn Fn() + Send + Sync>> = if is_root {
        let w = work.clone();
        Some(try_arc(move || {
            USB_HUB_WQ.queue_work(w.clone());
        })?)
    } else {
        None
    };

    // Create port devices `<hub>-port1..N` under the hub interface
    let mut ports: Vec<Arc<Device>> = Vec::new();
    let mut port_data: Vec<Arc<UsbPortData>> = Vec::new();
    ports
        .try_reserve_exact(usize::from(num_ports))
        .map_err(|_| KernelError::OutOfMemory)?;
    port_data
        .try_reserve_exact(usize::from(num_ports))
        .map_err(|_| KernelError::OutOfMemory)?;
    for port in 1..=num_ports {
        let pname = format!("{hub_name}-port{port}");
        let pd = match try_arc(UsbPortData {
            connected: AtomicU8::new(0),
        }) {
            Ok(pd) => pd,
            Err(e) => {
                for p in ports.into_iter().rev() {
                    p.del();
                }
                return Err(e);
            }
        };
        match device_create(DeviceInfo {
            name: pname,
            parent: Some(intf_dev),
            devtype: Some("usb_port"),
            data: Some(pd.clone()),
            attrs: Some(port_attrs),
            ..Default::default()
        }) {
            Ok(pdev) => {
                ports.push(pdev);
                port_data.push(pd);
            }
            Err(e) => {
                for p in ports.into_iter().rev() {
                    p.del();
                }
                return Err(e);
            }
        }
    }
    hub.ports.call_once(|| ports);
    hub.port_data.call_once(|| port_data);

    if let Some(notify) = rh_notify {
        hcd.register_rh_notify(super_speed, notify);
    }

    Ok(HubSetup { hub, int_ep })
}

#[inline(never)]
fn arm_hub_int_urb(hub: &Arc<UsbHub>, ep_addr: u8, maxp: u16) {
    let Some(work) = hub.work.get().cloned() else {
        return;
    };
    let len = ((usize::from(hub.num_ports) + 8) / 8).clamp(1, usize::from(maxp.max(1)));
    let weak_cb = Arc::downgrade(hub);
    if let Ok(cb) = try_box(move |u: &Arc<Urb>| {
        if u.status().is_ok()
            && let Some(h) = weak_cb.upgrade()
            && !h.disconnecting.load(Ordering::Acquire)
        {
            USB_HUB_WQ.queue_work(work.clone());
        }
    }) && let Some(urb) = Urb::new(
        &hub.hub_node.dev,
        Pipe::interrupt_in(ep_addr),
        None,
        len,
        cb,
    ) && urb.fill(None, len).is_ok()
    {
        hub.int_urb.call_once(|| urb.clone());
        let _ = usb_submit_urb(&urb);
    }
}

fn hub_probe(intf_dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError> {
    let slot = try_box(MaybeUninit::<BoundHub>::uninit())?;
    let HubSetup { hub, int_ep } = setup_hub(intf_dev)?;

    // Enumerate everything already connected at probe time
    hub.scan_initial();

    // Arm interrupt IN status-change URB for external hub runtime hotplug
    if let Some((ep_addr, maxp)) = int_ep {
        arm_hub_int_urb(&hub, ep_addr, maxp);
    }

    Ok(Box::write(slot, BoundHub { hub }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_usb2_and_usb3_hub_descriptors() {
        // QEMU 8-port USB 1.1 hub descriptor
        let usb2 = [0x09, 0x29, 0x08, 0x09, 0x00, 0x32, 0x00, 0x00, 0xff];
        let d = parse_hub_descriptor(&usb2).unwrap();
        assert_eq!(d.num_ports, 8);
        assert_eq!(d.ttt, 0);
        assert_eq!(d.pwr_on_ms, 100);

        // USB 3.0 SS hub descriptor (type 0x2A, 4 ports, TTT=2, pwr=10ms -> clamped 20)
        let usb3 = [
            0x0c, 0x2a, 0x04, 0x40, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let d = parse_hub_descriptor(&usb3).unwrap();
        assert_eq!(d.num_ports, 4);
        assert_eq!(d.ttt, 2);
        assert_eq!(d.pwr_on_ms, 20);

        // Reject invalid descriptor type / zero ports
        assert!(parse_hub_descriptor(&[0x09, 0x02, 0x04, 0, 0, 0, 0]).is_none());
        assert!(parse_hub_descriptor(&[0x09, 0x29, 0x00, 0, 0, 0, 0]).is_none());
    }
}
