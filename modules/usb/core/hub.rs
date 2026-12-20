//! USB Hub Driver (`hub`, Linux `drivers/usb/core/hub.c` & `port.c`) inside `usbcore.ko`.

use hk_usb_abi::descriptor_type;

/// Parsed USB 2.0 / 3.0 Hub Descriptor fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HubDesc {
    pub num_ports: u8,
    pub characteristics: u16,
    pub ttt: u8,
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

#[cfg(not(test))]
pub mod imp {
    use alloc::boxed::Box;
    use alloc::collections::VecDeque;
    use alloc::format;
    use alloc::string::String;
    use alloc::sync::{Arc, Weak};
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};

    use hk_mod::dev::{
        DeviceRef, dev_create_file_show, device_args_named, device_create_raw, device_name_raw,
    };
    use hk_mod::drv_abi::{HkDevice, HkDriverOps};
    use hk_mod::err::{EIO, ENODEV, ENOMEM, ModResult};
    use hk_mod::sync::{Completion, SleepMutex, SpinLock, mdelay};
    use hk_mod::work::Work;
    use hk_mod::{try_arc, try_box};
    use hk_usb_abi::{
        EndpointType, Pipe, SetupPacket, SlotTopology, USB_CTRL_GET_TIMEOUT, USB_CTRL_SET_TIMEOUT,
        UsbDeviceId, UsbError, UsbSpeed, class, descriptor_type,
    };

    use super::{HubDesc, parse_hub_descriptor};
    use crate::hcd::UsbHcd;
    use crate::ko::{
        UsbDevNode, UsbDevice, alloc_child_node, globals, usb_disconnect_device, usb_intf_of_raw,
        usb_new_device,
    };
    use crate::message::usb_control_msg;
    use crate::urb::{Urb, usb_poison_urb, usb_submit_urb};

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

    mod port_stat {
        pub const CONNECTION: u16 = 0x0001;
        pub const ENABLE: u16 = 0x0002;
        pub const RESET: u16 = 0x0010;
        pub const LOW_SPEED: u16 = 0x0200;
        pub const HIGH_SPEED: u16 = 0x0400;
    }

    mod port_change {
        pub const CONNECTION: u16 = 0x0001;
        pub const ENABLE: u16 = 0x0002;
        pub const SUSPEND: u16 = 0x0004;
        pub const OVERCURRENT: u16 = 0x0008;
        pub const RESET: u16 = 0x0010;
        pub const BH_RESET: u16 = 0x0020;
    }

    mod rh_portsc {
        pub const CCS: u32 = 1 << 0;
        pub const CSC: u32 = 1 << 17;
        pub const PRC: u32 = 1 << 21;
        pub const WRC: u32 = 1 << 19;
    }

    pub static HUB_IDS: [UsbDeviceId; 1] = [UsbDeviceId::interface_class(class::HUB)];

    struct UsbPortData {
        connected: AtomicU8,
    }

    /// # Safety
    /// Invoked once when a port `Device` drops.
    unsafe extern "C" fn drop_port_data(p: *mut c_void) {
        if !p.is_null() {
            // SAFETY: `p` came from `Arc::into_raw` in `setup_hub`.
            unsafe { drop(Arc::from_raw(p.cast::<UsbPortData>())) };
        }
    }

    /// # Safety
    /// Invoked by `hk_device_create` for `DEVTYPE=usb_port`.
    unsafe extern "C" fn port_attrs_cb(_ctx: *mut c_void, dev: *const HkDevice) -> i32 {
        let create = || -> ModResult<()> {
            // SAFETY: `dev` is live and carries `Arc<UsbPortData>` in `data`.
            let p = unsafe { hk_mod::drv_abi::hk_device_data(dev) };
            if p.is_null() {
                return Err(ENODEV);
            }
            // SAFETY: borrow `Arc<UsbPortData>` and clone it for the attribute closure.
            let data =
                core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(p.cast::<UsbPortData>()) });
            let d = Arc::clone(&data);
            // SAFETY: `dev` is live during `attrs` callback.
            unsafe {
                dev_create_file_show(dev, "state", 0o444, move |o| {
                    let s = if d.connected.load(Ordering::Acquire) != 0 {
                        "configured"
                    } else {
                        "not attached"
                    };
                    let _ = writeln!(o, "{s}");
                })?;
                dev_create_file_show(dev, "disable", 0o444, |o| {
                    let _ = writeln!(o, "0");
                })?;
            }
            Ok(())
        };
        match create() {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    struct HubChild {
        dev: DeviceRef,
        slot_id: u8,
    }

    struct HubState {
        children: Vec<Option<HubChild>>,
    }

    struct UsbHub {
        hcd: Arc<UsbHcd>,
        hub_dev: DeviceRef,
        hub_node: Arc<UsbDevNode>,
        is_root: bool,
        super_speed: bool,
        num_ports: u8,
        ports: SpinLock<Vec<DeviceRef>>,
        port_data: SpinLock<Vec<Arc<UsbPortData>>>,
        disconnecting: AtomicBool,
        state: SleepMutex<HubState>,
        work: SpinLock<Option<Arc<Work>>>,
        int_urb: SpinLock<Option<Arc<Urb>>>,
    }

    fn ext_get_hub_descriptor(dev: &UsbDevice) -> Result<HubDesc, UsbError> {
        let dt = if dev.speed.is_super() {
            descriptor_type::SS_HUB
        } else {
            descriptor_type::HUB
        };
        let setup = SetupPacket {
            request_type: 0xA0,
            request: 0x06,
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
            request_type: 0x20,
            request: 12,
            value: depth,
            index: 0,
            length: 0,
        };
        usb_control_msg(dev, &setup, &mut [], USB_CTRL_SET_TIMEOUT).map(|_| ())
    }

    fn ext_get_port_status(dev: &UsbDevice, port: u8) -> Result<(u16, u16), UsbError> {
        let setup = SetupPacket {
            request_type: 0xA3,
            request: 0x00,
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
            request_type: 0x23,
            request: 0x03,
            value: feature,
            index: u16::from(port),
            length: 0,
        };
        usb_control_msg(dev, &setup, &mut [], USB_CTRL_SET_TIMEOUT).map(|_| ())
    }

    fn ext_clear_port_feature(dev: &UsbDevice, port: u8, feature: u16) -> Result<(), UsbError> {
        let setup = SetupPacket {
            request_type: 0x23,
            request: 0x01,
            value: feature,
            index: u16::from(port),
            length: 0,
        };
        usb_control_msg(dev, &setup, &mut [], USB_CTRL_SET_TIMEOUT).map(|_| ())
    }

    impl UsbHub {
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

        fn port_dev(&self, idx: usize) -> Option<DeviceRef> {
            self.ports.lock().get(idx).cloned()
        }

        fn port_state(&self, idx: usize) -> Option<Arc<UsbPortData>> {
            self.port_data.lock().get(idx).cloned()
        }

        fn disconnect_port(&self, state: &mut HubState, port: u8) {
            let idx = usize::from(port - 1);
            let Some(child) = state.children.get_mut(idx).and_then(Option::take) else {
                return;
            };
            if let Some(pd) = self.port_state(idx) {
                pd.connected.store(0, Ordering::Release);
            }
            if let Some(pdev) = self.port_dev(idx) {
                pdev.remove_child("device");
            }
            child.dev.remove_child("port");
            usb_disconnect_device(&child.dev);
            self.hcd.free_device(child.slot_id);
        }

        #[inline(never)]
        fn enumerate_port_node(&self, port: u8) -> Option<(u8, String, Arc<UsbDevNode>)> {
            let idx = usize::from(port - 1);
            let speed = match self.reset_port(port) {
                Ok(s) => s,
                Err(e) => {
                    hk_mod::printkln!(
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
                    hk_mod::printkln!(
                        "usb {}: port {} exceeds max USB hub tier",
                        self.hub_dev.name(),
                        port
                    );
                    return None;
                };
                t
            };

            let mut usb_dev = match self.hcd.enumerate_device(&topo, speed) {
                Ok(d) => d,
                Err(e) => {
                    hk_mod::printkln!(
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
                    hk_mod::printkln!("usb {name}: node allocation failed: {e}");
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
                    hk_mod::printkln!("usb {name}: registration failed: {e}");
                    self.hcd.free_device(slot_id);
                    return;
                }
            };

            if let Some(pdev) = self.port_dev(idx) {
                let _ = pdev.create_link("device", &child_dev);
                let _ = child_dev.create_link("port", &pdev);
            }
            if let Some(pd) = self.port_state(idx) {
                pd.connected.store(1, Ordering::Release);
            }
            if let Some(slot) = state.children.get_mut(idx) {
                *slot = Some(HubChild {
                    dev: child_dev,
                    slot_id,
                });
            }
        }

        fn scan_initial(&self) {
            let mut st = self.state.lock();
            if self.disconnecting.load(Ordering::Acquire) {
                return;
            }
            for port in 1..=self.num_ports {
                match self.port_status(port) {
                    Ok((true, _)) => self.connect_port(&mut st, port),
                    Ok((false, true)) => self.clear_port_changes(port),
                    _ => {}
                }
            }
        }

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

            if !self.is_root && !self.disconnecting.load(Ordering::Acquire) {
                let urb = self.int_urb.lock().clone();
                if let Some(urb) = urb
                    && !urb.in_flight()
                {
                    let _ = usb_submit_urb(&urb);
                }
            }
        }

        fn teardown(&self) {
            self.disconnecting.store(true, Ordering::Release);
            if self.is_root {
                self.hcd.unregister_rh_notify(self.super_speed);
            } else {
                let urb = self.int_urb.lock().take();
                if let Some(urb) = urb {
                    usb_poison_urb(&urb);
                }
            }
            let w = self.work.lock().clone();
            if let Some(w) = w {
                w.flush();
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
                if let Some(pd) = self.port_state(idx) {
                    pd.connected.store(0, Ordering::Release);
                }
                if let Some(pdev) = self.port_dev(idx) {
                    pdev.remove_child("device");
                }
                child.dev.remove_child("port");
                usb_disconnect_device(&child.dev);
                self.hcd.free_device(child.slot_id);
            }

            let ports: Vec<DeviceRef> = core::mem::take(&mut *self.ports.lock());
            for pdev in ports.into_iter().rev() {
                pdev.del();
            }
            let w = self.work.lock().take();
            drop(w);
        }
    }

    /// External hub queued for iterative top-of-stack scanning on `usb_hub_wq`.
    pub struct PendingHubScan {
        hub: Arc<UsbHub>,
        int_ep: Option<(u8, u16)>,
    }

    struct HubScanScope;

    impl HubScanScope {
        fn enter() -> Self {
            if let Some(g) = globals() {
                *g.pending_hub_scans.lock() = Some(VecDeque::new());
            }
            Self
        }
    }

    impl Drop for HubScanScope {
        fn drop(&mut self) {
            if let Some(g) = globals() {
                let leftovers = g.pending_hub_scans.lock().take();
                drop(leftovers);
            }
        }
    }

    fn pop_pending_hub_scan() -> Option<PendingHubScan> {
        let g = globals()?;
        let mut guard = g.pending_hub_scans.lock();
        guard.as_mut()?.pop_front()
    }

    /// Drain all external hubs discovered during `scan_initial()` or
    /// `handle_event()` iteratively at top-of-stack on `usb_hub_wq`, keeping
    /// stack depth O(1) regardless of USB hub nesting depth.
    #[inline(never)]
    fn drain_pending_hub_scans() {
        while let Some(PendingHubScan { hub, int_ep }) = pop_pending_hub_scan() {
            if !hub.disconnecting.load(Ordering::Acquire) {
                hub.scan_initial();
                if let Some((ep_addr, maxp)) = int_ep
                    && !hub.disconnecting.load(Ordering::Acquire)
                {
                    arm_hub_int_urb(&hub, ep_addr, maxp);
                }
            }
        }
    }

    #[inline(never)]
    fn run_hub_scan_work(hub: &Arc<UsbHub>, int_ep: Option<(u8, u16)>) {
        let _scope = HubScanScope::enter();
        if !hub.disconnecting.load(Ordering::Acquire) {
            hub.scan_initial();
            if let Some((ep_addr, maxp)) = int_ep
                && !hub.disconnecting.load(Ordering::Acquire)
            {
                arm_hub_int_urb(hub, ep_addr, maxp);
            }
        }
        drain_pending_hub_scans();
    }

    #[inline(never)]
    fn run_hub_event_work(hub: Arc<UsbHub>) {
        let _scope = HubScanScope::enter();
        hub.handle_event();
        drain_pending_hub_scans();
    }

    struct HubSetup {
        hub: Arc<UsbHub>,
        int_ep: Option<(u8, u16)>,
    }

    #[inline(never)]
    fn setup_hub(intf_dev: *const HkDevice) -> ModResult<HubSetup> {
        let (hub_node, intf) = usb_intf_of_raw(intf_dev).ok_or(ENODEV)?;
        // SAFETY: `intf_dev` is live during `probe`.
        let intf_ref = unsafe { DeviceRef::from_borrowed_raw(intf_dev) }.ok_or(ENODEV)?;
        let hub_dev = intf_ref.parent().ok_or(ENODEV)?;
        let hcd = hub_node.dev.bus.clone().ok_or(ENODEV)?;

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
                hk_mod::printkln!(
                    "hub {}: failed to read hub descriptor: {:?}",
                    hub_dev.name(),
                    e
                );
                EIO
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
                hk_mod::printkln!("hub {}: update_hub_device failed: {:?}", hub_dev.name(), e);
                return Err(EIO);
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

        // SAFETY: `intf_dev` is live.
        let intf_name = unsafe { device_name_raw(intf_dev) };
        hk_mod::printkln!(
            "hub {}: {} port{} ({})",
            intf_name,
            num_ports,
            if num_ports == 1 { "" } else { "s" },
            if is_root { "root hub" } else { "external hub" }
        );

        let mut children = Vec::new();
        children
            .try_reserve_exact(usize::from(num_ports))
            .map_err(|_| ENOMEM)?;
        children.resize_with(usize::from(num_ports), || None);

        let hub_name = hub_dev.name();
        let hub = try_arc(UsbHub {
            hcd: hcd.clone(),
            hub_dev,
            hub_node: hub_node.clone(),
            is_root,
            super_speed,
            num_ports,
            ports: SpinLock::try_new(Vec::new(), 1)?,
            port_data: SpinLock::try_new(Vec::new(), 1)?,
            disconnecting: AtomicBool::new(false),
            // Key each hub's state mutex by USB topology tier (0 = root hub,
            // 1+ = external hubs) so parent-hub scan probing a child hub does
            // not alias with child-hub teardown under its interface device lock.
            state: SleepMutex::try_new(HubState { children }, u32::from(hub_node.topo.tier))?,
            work: SpinLock::try_new(None, 1)?,
            int_urb: SpinLock::try_new(None, 1)?,
        })?;

        let weak: Weak<UsbHub> = Arc::downgrade(&hub);
        let work = try_arc(Work::try_new(move || {
            if let Some(h) = weak.upgrade() {
                run_hub_event_work(h);
            }
        })?)?;
        *hub.work.lock() = Some(work.clone());

        let mut ports: Vec<DeviceRef> = Vec::new();
        let mut port_data: Vec<Arc<UsbPortData>> = Vec::new();
        ports
            .try_reserve_exact(usize::from(num_ports))
            .map_err(|_| ENOMEM)?;
        port_data
            .try_reserve_exact(usize::from(num_ports))
            .map_err(|_| ENOMEM)?;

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
            let mut pargs = device_args_named(&pname);
            pargs.parent = intf_ref.as_ptr();
            pargs.devtype = b"usb_port".as_ptr();
            pargs.devtype_len = b"usb_port".len();
            pargs.data = Arc::into_raw(pd.clone()).cast_mut().cast::<c_void>();
            pargs.drop_data = Some(drop_port_data);
            pargs.attrs = Some(port_attrs_cb);
            // SAFETY: all pointers in `pargs` are valid.
            match unsafe { device_create_raw(pargs) } {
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
        *hub.ports.lock() = ports;
        *hub.port_data.lock() = port_data;

        if is_root {
            let w = work.clone();
            if let Err(e) = hcd.register_rh_notify(super_speed, move || {
                if let Some(g) = globals() {
                    g.hub_wq.queue(&w);
                }
            }) {
                let ps: Vec<DeviceRef> = core::mem::take(&mut *hub.ports.lock());
                for p in ps.into_iter().rev() {
                    p.del();
                }
                let old_w = hub.work.lock().take();
                drop(old_w);
                return Err(e);
            }
        }

        Ok(HubSetup { hub, int_ep })
    }

    #[inline(never)]
    fn arm_hub_int_urb(hub: &Arc<UsbHub>, ep_addr: u8, maxp: u16) {
        let Some(work) = hub.work.lock().clone() else {
            return;
        };
        let len = ((usize::from(hub.num_ports) + 8) / 8).clamp(1, usize::from(maxp.max(1)));
        let weak_cb = Arc::downgrade(hub);
        if let Ok(cb) = try_box(move |u: &Arc<Urb>| {
            if u.status().is_ok()
                && let Some(h) = weak_cb.upgrade()
                && !h.disconnecting.load(Ordering::Acquire)
                && let Some(g) = globals()
            {
                g.hub_wq.queue(&work);
            }
        }) && let Some(urb) = Urb::new(
            &hub.hub_node.dev,
            Pipe::interrupt_in(ep_addr),
            None,
            len,
            cb,
        ) && urb.fill(None, len).is_ok()
        {
            *hub.int_urb.lock() = Some(urb.clone());
            let _ = usb_submit_urb(&urb);
        }
    }

    struct BoundHub {
        hub: Arc<UsbHub>,
    }

    /// # Safety
    /// Invoked by driver core when a hub interface binds.
    unsafe extern "C" fn hub_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        match hub_probe_inner(dev) {
            Ok(b) => {
                // SAFETY: `bound_out` is writable.
                unsafe { *bound_out = Box::into_raw(b).cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    #[inline(never)]
    fn hub_probe_inner(intf_dev: *const HkDevice) -> ModResult<Box<BoundHub>> {
        let HubSetup { hub, int_ep } = setup_hub(intf_dev)?;
        let bound = match try_box(BoundHub { hub: hub.clone() }) {
            Ok(b) => b,
            Err(e) => {
                hub.teardown();
                return Err(e);
            }
        };
        // If we are discovering an external hub from inside an active
        // `usb_hub_wq` scan/event loop, queue it for iterative top-of-stack
        // scanning instead of recursing on the 16 KiB `usb_hub_wq` stack.
        let deferred = if !hub.is_root
            && let Some(g) = globals()
        {
            let mut q = g.pending_hub_scans.lock();
            if let Some(ref mut queue) = *q {
                if queue.try_reserve(1).is_ok() {
                    queue.push_back(PendingHubScan {
                        hub: hub.clone(),
                        int_ep,
                    });
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if !deferred {
            if let Some(g) = globals()
                && let Ok(done) = try_arc(Completion::try_new()?)
            {
                // Offload initial port enumeration onto `usb_hub_wq` (fresh
                // 16 KiB kernel stack) and wait synchronously so caller stack
                // depth (`finit_module` / sysfs `bind`) stays shallow while
                // the devices are there when the controller's probe returns
                // (`add@/usbN -> bind@`). No probe below may wait long: the
                // ports after it wait too.
                let h = hub.clone();
                let d = done.clone();
                if let Ok(scan_work) = Work::try_new(move || {
                    run_hub_scan_work(&h, int_ep);
                    d.complete_all();
                }) {
                    g.hub_wq.queue(&scan_work);
                    done.wait();
                } else {
                    hub.scan_initial();
                    if let Some((ep_addr, maxp)) = int_ep {
                        arm_hub_int_urb(&hub, ep_addr, maxp);
                    }
                }
            } else {
                hub.scan_initial();
                if let Some((ep_addr, maxp)) = int_ep {
                    arm_hub_int_urb(&hub, ep_addr, maxp);
                }
            }
        }
        Ok(bound)
    }

    /// # Safety
    /// Invoked on hub unbind/remove.
    unsafe extern "C" fn hub_remove(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` is a live `BoundHub`.
            let b = unsafe { &*bound.cast::<BoundHub>() };
            b.hub.teardown();
        }
    }

    /// # Safety
    /// Invoked once on `BoundHub` drop.
    unsafe extern "C" fn hub_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` came from `Box::into_raw`.
            unsafe { drop(Box::from_raw(bound.cast::<BoundHub>())) };
        }
    }

    pub fn hub_driver_ops() -> HkDriverOps {
        HkDriverOps {
            ctx: core::ptr::null_mut(),
            probe: hub_probe,
            remove: Some(hub_remove),
            shutdown: None,
            drop_bound: Some(hub_drop_bound),
            drop_ctx: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_usb2_and_usb3_hub_descriptors() {
        let usb2 = [0x09, 0x29, 0x08, 0x09, 0x00, 0x32, 0x00, 0x00, 0xff];
        let d = parse_hub_descriptor(&usb2).unwrap();
        assert_eq!((d.num_ports, d.ttt, d.pwr_on_ms), (8, 0, 100));

        let usb3 = [
            0x0c, 0x2a, 0x04, 0x40, 0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let d = parse_hub_descriptor(&usb3).unwrap();
        assert_eq!((d.num_ports, d.ttt, d.pwr_on_ms), (4, 2, 20));

        assert!(parse_hub_descriptor(&[0x09, 0x02, 0x04, 0, 0, 0, 0]).is_none());
        assert!(parse_hub_descriptor(&[0x09, 0x29, 0x00, 0, 0, 0, 0]).is_none());
    }
}
