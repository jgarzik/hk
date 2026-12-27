//! Shared `#[repr(C)]` USB core C-ABI types, protocol constants, descriptor
//! parsers, and `extern "C"` imports for symbols exported by `usbcore.ko`.
//!
//! Pure types + declarations only (not a `.ko` itself). Every `.ko` importing
//! `hk_usb_*` (`xhci_hcd.ko`, `usb_storage.ko`, `ftdi_sio.ko`) resolves them
//! via `__ksymtab` with build-time DWARF CRCs (`tools/genmodcrc.py`) and
//! standard `depmod(8)` module dependencies.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(not(test))]
use alloc::boxed::Box;
#[cfg(not(test))]
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
#[cfg(not(test))]
use core::mem::MaybeUninit;

#[cfg(not(test))]
use hk_mod::dev::DeviceRef;
use hk_mod::drv_abi::HkDevice;
#[cfg(not(test))]
use hk_mod::err::{EINVAL, ENODEV, ENOMEM, ModResult};
#[cfg(not(test))]
use hk_mod::{try_arc, try_box};

// ============================================================================
// USB protocol constants & types
// ============================================================================

/// `bmRequestType` direction: device to host.
pub const USB_DIR_IN: u8 = 0x80;

/// Device descriptor length.
pub const USB_DT_DEVICE_SIZE: usize = 18;
/// Configuration descriptor header length.
pub const USB_DT_CONFIG_SIZE: usize = 9;

/// Control transfer timeouts (ms).
pub const USB_CTRL_GET_TIMEOUT: u64 = 5000;
pub const USB_CTRL_SET_TIMEOUT: u64 = 5000;

/// USB descriptor types.
pub mod descriptor_type {
    pub const DEVICE: u8 = 0x01;
    pub const CONFIGURATION: u8 = 0x02;
    pub const STRING: u8 = 0x03;
    pub const INTERFACE: u8 = 0x04;
    pub const ENDPOINT: u8 = 0x05;
    pub const HUB: u8 = 0x29;
    pub const SS_HUB: u8 = 0x2A;
    pub const SS_ENDPOINT_COMP: u8 = 0x30;
}

/// USB class codes.
pub mod class {
    pub const PER_INTERFACE: u8 = 0x00;
    pub const HID: u8 = 0x03;
    pub const MASS_STORAGE: u8 = 0x08;
    pub const HUB: u8 = 0x09;
    pub const VENDOR_SPEC: u8 = 0xFF;
}

/// USB speed classification (matches xHCI Port Speed IDs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UsbSpeed {
    Full = 1,
    Low = 2,
    High = 3,
    Super = 4,
    SuperPlus = 5,
}

impl UsbSpeed {
    pub fn from_xhci_speed(speed: u8) -> Option<Self> {
        match speed {
            1 => Some(Self::Full),
            2 => Some(Self::Low),
            3 => Some(Self::High),
            4 => Some(Self::Super),
            5 => Some(Self::SuperPlus),
            _ => None,
        }
    }

    pub fn default_max_packet_size(&self) -> u16 {
        match self {
            Self::Low => 8,
            Self::Full | Self::High => 64,
            Self::Super | Self::SuperPlus => 512,
        }
    }

    pub fn is_super(&self) -> bool {
        matches!(self, Self::Super | Self::SuperPlus)
    }
}

/// USB setup packet (8 bytes on the wire).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SetupPacket {
    pub request_type: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
}

impl SetupPacket {
    pub fn get_descriptor(desc_type: u8, desc_index: u8, length: u16) -> Self {
        Self {
            request_type: USB_DIR_IN,
            request: 0x06,
            value: (u16::from(desc_type) << 8) | u16::from(desc_index),
            index: 0,
            length,
        }
    }

    pub fn set_configuration(config: u8) -> Self {
        Self {
            request_type: 0x00,
            request: 0x09,
            value: u16::from(config),
            index: 0,
            length: 0,
        }
    }

    pub fn clear_halt(ep: u8) -> Self {
        Self {
            request_type: 0x02,
            request: 0x01,
            value: 0,
            index: u16::from(ep),
            length: 0,
        }
    }

    pub fn class_intf(request: u8, ifnum: u8) -> Self {
        Self {
            request_type: 0x21,
            request,
            value: 0,
            index: u16::from(ifnum),
            length: 0,
        }
    }

    pub fn is_in(&self) -> bool {
        self.request_type & USB_DIR_IN != 0
    }

    pub fn bytes(&self) -> [u8; 8] {
        let [v0, v1] = self.value.to_le_bytes();
        let [i0, i1] = self.index.to_le_bytes();
        let [l0, l1] = self.length.to_le_bytes();
        [self.request_type, self.request, v0, v1, i0, i1, l0, l1]
    }

    pub fn from_bytes(b: [u8; 8]) -> Self {
        Self {
            request_type: b[0],
            request: b[1],
            value: u16::from_le_bytes([b[2], b[3]]),
            index: u16::from_le_bytes([b[4], b[5]]),
            length: u16::from_le_bytes([b[6], b[7]]),
        }
    }
}

/// Endpoint transfer type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EndpointType {
    Control = 0,
    Isochronous = 1,
    Bulk = 2,
    Interrupt = 3,
}

impl EndpointType {
    pub fn from_attributes(a: u8) -> Self {
        match a & 3 {
            0 => Self::Control,
            1 => Self::Isochronous,
            2 => Self::Bulk,
            _ => Self::Interrupt,
        }
    }
}

/// Pipe (endpoint type + address with direction bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pipe {
    pub ty: EndpointType,
    pub ep: u8,
}

impl Pipe {
    pub const fn ctrl() -> Self {
        Self {
            ty: EndpointType::Control,
            ep: 0,
        }
    }

    pub const fn bulk_in(ep: u8) -> Self {
        Self {
            ty: EndpointType::Bulk,
            ep: ep | 0x80,
        }
    }

    pub const fn bulk_out(ep: u8) -> Self {
        Self {
            ty: EndpointType::Bulk,
            ep: ep & 0x0f,
        }
    }

    pub const fn interrupt_in(ep: u8) -> Self {
        Self {
            ty: EndpointType::Interrupt,
            ep: ep | 0x80,
        }
    }

    pub const fn interrupt_out(ep: u8) -> Self {
        Self {
            ty: EndpointType::Interrupt,
            ep: ep & 0x0f,
        }
    }

    pub fn is_in(&self) -> bool {
        self.ep & 0x80 != 0
    }
}

/// Endpoint descriptor (plus SuperSpeed companion fields).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbEndpoint {
    pub address: u8,
    pub ep_type: EndpointType,
    pub max_packet_size: u16,
    pub interval: u8,
    pub max_burst: u8,
    pub bytes_per_interval: u16,
}

impl UsbEndpoint {
    pub fn is_in(&self) -> bool {
        self.address & 0x80 != 0
    }

    pub fn maxp(&self) -> u16 {
        self.max_packet_size & 0x7ff
    }

    pub fn mult(&self) -> u8 {
        ((self.max_packet_size >> 11) & 3) as u8
    }
}

/// Parsed interface setting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsbInterface {
    pub number: u8,
    pub alternate_setting: u8,
    pub num_endpoints: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub endpoints: Vec<UsbEndpoint>,
}

impl UsbInterface {
    pub fn bulk_eps(&self) -> Option<(u8, u8)> {
        let bulk = |want_in: bool| {
            self.endpoints
                .iter()
                .find(|e| e.ep_type == EndpointType::Bulk && e.is_in() == want_in)
                .map(|e| e.address)
        };
        Some((bulk(true)?, bulk(false)?))
    }

    /// First interrupt-IN endpoint `(address, max_packet_size)`.
    pub fn intr_in_ep(&self) -> Option<(u8, u16)> {
        self.endpoints
            .iter()
            .find(|e| e.ep_type == EndpointType::Interrupt && e.is_in())
            .map(|e| (e.address, e.maxp()))
    }
}

/// Active configuration fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsbConfig {
    pub value: u8,
    pub num_interfaces: u8,
    pub attributes: u8,
    pub max_power: u8,
}

/// Parsed device descriptor fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ParsedDeviceDesc {
    pub bcd_usb: u16,
    pub device_class: u8,
    pub device_subclass: u8,
    pub device_protocol: u8,
    pub max_packet_size0: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub num_configurations: u8,
}

fn le16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}

pub fn parse_device_desc(b: &[u8]) -> Option<ParsedDeviceDesc> {
    if b.len() < USB_DT_DEVICE_SIZE || b[1] != descriptor_type::DEVICE {
        return None;
    }
    Some(ParsedDeviceDesc {
        bcd_usb: le16(b, 2),
        device_class: b[4],
        device_subclass: b[5],
        device_protocol: b[6],
        max_packet_size0: b[7],
        vendor_id: le16(b, 8),
        product_id: le16(b, 10),
        bcd_device: le16(b, 12),
        num_configurations: b[17],
    })
}

pub fn config_total_length(b: &[u8]) -> Option<u16> {
    if b.len() < USB_DT_CONFIG_SIZE || b[1] != descriptor_type::CONFIGURATION {
        return None;
    }
    Some(le16(b, 2))
}

pub fn parse_config(b: &[u8]) -> Option<(UsbConfig, Vec<UsbInterface>)> {
    config_total_length(b)?;
    let cfg = UsbConfig {
        value: b[5],
        num_interfaces: b[4],
        attributes: b[7],
        max_power: b[8],
    };
    let mut intfs: Vec<UsbInterface> = Vec::new();
    let mut skipped = false;
    let mut i = b[0] as usize;
    while i + 2 <= b.len() {
        let len = b[i] as usize;
        if len < 2 || i + len > b.len() {
            break;
        }
        let d = &b[i..i + len];
        match d[1] {
            descriptor_type::INTERFACE if len >= 9 => intfs.push(UsbInterface {
                number: d[2],
                alternate_setting: d[3],
                num_endpoints: d[4],
                class: d[5],
                subclass: d[6],
                protocol: d[7],
                endpoints: Vec::new(),
            }),
            descriptor_type::ENDPOINT if len >= 7 => {
                let num = d[2] & !0x80;
                if let Some(intf) = intfs.last_mut()
                    && num != 0
                    && num < 16
                    && !intf.endpoints.iter().any(|e| e.address == d[2])
                {
                    skipped = false;
                    intf.endpoints.push(UsbEndpoint {
                        address: d[2],
                        ep_type: EndpointType::from_attributes(d[3]),
                        max_packet_size: le16(d, 4),
                        interval: d[6],
                        max_burst: 0,
                        bytes_per_interval: 0,
                    });
                } else {
                    skipped = true;
                }
            }
            descriptor_type::SS_ENDPOINT_COMP if len >= 6 && !skipped => {
                if let Some(ep) = intfs.last_mut().and_then(|f| f.endpoints.last_mut()) {
                    ep.max_burst = d[2].min(15);
                    ep.bytes_per_interval = le16(d, 4);
                }
            }
            _ => {}
        }
        i += len;
    }
    Some((cfg, intfs))
}

/// Each interface's current setting: alternate setting 0, else its first.
pub fn cur_altsettings(intfs: &[UsbInterface]) -> Vec<&UsbInterface> {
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

/// USB topology coordinates for xHCI Slot Context programming (xHCI 1.2 §6.2.2).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlotTopology {
    pub root_hub_port: u8,
    pub tier: u8,
    pub tt_hub_slot: u8,
    pub tt_port: u8,
    pub route_string: u32,
}

impl SlotTopology {
    pub const MAX_TIER: u8 = 6;

    pub const fn root_child(hw_port: u8) -> Self {
        Self {
            root_hub_port: hw_port,
            tier: 1,
            tt_hub_slot: 0,
            tt_port: 0,
            route_string: 0,
        }
    }

    pub fn hub_child(
        &self,
        port: u8,
        hub_slot_id: u8,
        hub_speed: UsbSpeed,
        child_speed: UsbSpeed,
    ) -> Option<Self> {
        let next_tier = self.tier.checked_add(1)?;
        if !(2..=Self::MAX_TIER).contains(&next_tier) || port == 0 {
            return None;
        }
        let shift = 4 * u32::from(next_tier - 2);
        let nibble = u32::from(port.min(15)) << shift;
        let route_string = (self.route_string | nibble) & 0xFFFFF;

        let (tt_hub_slot, tt_port) = if matches!(child_speed, UsbSpeed::Low | UsbSpeed::Full) {
            if hub_speed == UsbSpeed::High {
                (hub_slot_id, port)
            } else {
                (self.tt_hub_slot, self.tt_port)
            }
        } else {
            (0, 0)
        };

        Some(Self {
            root_hub_port: self.root_hub_port,
            tier: next_tier,
            tt_hub_slot,
            tt_port,
            route_string,
        })
    }
}

/// USB request errors (Linux `Documentation/driver-api/usb/error-codes.rst`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbError {
    InProgress,
    Timeout,
    Killed,
    Unlinked,
    Shutdown,
    Stall,
    Overflow,
    BufferError,
    BusError,
    NoDevice,
    NoResources,
    InvalidParam,
    Busy,
    Idle,
    Rejected,
    TransferError(u8),
}

const USB_XFER_ERR_BASE: i32 = 0x1000;

impl UsbError {
    /// Lossless negative status code for the `hk_usb_*` C-ABI.
    pub fn to_code(self) -> i32 {
        match self {
            Self::InProgress => -115, // -EINPROGRESS
            Self::Timeout => -110,    // -ETIMEDOUT
            Self::Killed => -2,       // -ENOENT
            Self::Unlinked => -104,   // -ECONNRESET
            Self::Shutdown => -108,   // -ESHUTDOWN
            Self::Stall => -32,       // -EPIPE
            Self::Overflow => -75,    // -EOVERFLOW
            Self::BufferError => -63, // -ENOSR
            Self::BusError => -71,    // -EPROTO
            Self::NoDevice => -19,    // -ENODEV
            Self::NoResources => -12, // -ENOMEM
            Self::InvalidParam => -22,
            Self::Busy => -16,    // -EBUSY
            Self::Idle => -43,    // -EIDRM
            Self::Rejected => -1, // -EPERM
            Self::TransferError(cc) => -(USB_XFER_ERR_BASE | i32::from(cc)),
        }
    }

    pub fn from_code(code: i32) -> Result<(), Self> {
        if code == 0 {
            return Ok(());
        }
        Err(match code {
            -115 => Self::InProgress,
            -110 => Self::Timeout,
            -2 => Self::Killed,
            -104 => Self::Unlinked,
            -108 => Self::Shutdown,
            -32 => Self::Stall,
            -75 => Self::Overflow,
            -63 => Self::BufferError,
            -71 => Self::BusError,
            -19 => Self::NoDevice,
            -12 => Self::NoResources,
            -22 => Self::InvalidParam,
            -16 => Self::Busy,
            -43 => Self::Idle,
            -1 => Self::Rejected,
            c if c <= -USB_XFER_ERR_BASE && c > -(USB_XFER_ERR_BASE + 256) => {
                Self::TransferError(((-c) & 0xff) as u8)
            }
            _ => Self::BusError,
        })
    }

    /// Standard Linux errno for userspace (`usbfs` / syscalls).
    pub fn to_errno(self) -> i32 {
        match self {
            Self::TransferError(_) => -5, // -EIO
            other => other.to_code(),
        }
    }
}

/// `UsbDeviceId::match_flags` bits (Linux `USB_DEVICE_ID_MATCH_*`).
pub mod id_match {
    pub const VENDOR: u16 = 0x0001;
    pub const PRODUCT: u16 = 0x0002;
    pub const DEV_LO: u16 = 0x0004;
    pub const DEV_HI: u16 = 0x0008;
    pub const DEV_CLASS: u16 = 0x0010;
    pub const DEV_SUBCLASS: u16 = 0x0020;
    pub const DEV_PROTOCOL: u16 = 0x0040;
    pub const INT_CLASS: u16 = 0x0080;
    pub const INT_SUBCLASS: u16 = 0x0100;
    pub const INT_PROTOCOL: u16 = 0x0200;
    pub const INT_NUMBER: u16 = 0x0400;
    pub const INT_INFO: u16 = INT_CLASS | INT_SUBCLASS | INT_PROTOCOL;
}

/// `#[repr(C)]` USB driver match table entry (Linux `struct usb_device_id`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct UsbDeviceId {
    pub match_flags: u16,
    pub id_vendor: u16,
    pub id_product: u16,
    pub bcd_device_lo: u16,
    pub bcd_device_hi: u16,
    pub b_device_class: u8,
    pub b_device_sub_class: u8,
    pub b_device_protocol: u8,
    pub b_interface_class: u8,
    pub b_interface_sub_class: u8,
    pub b_interface_protocol: u8,
    pub b_interface_number: u8,
    pub _pad: u8,
}

impl UsbDeviceId {
    pub const NONE: Self = Self {
        match_flags: 0,
        id_vendor: 0,
        id_product: 0,
        bcd_device_lo: 0,
        bcd_device_hi: 0,
        b_device_class: 0,
        b_device_sub_class: 0,
        b_device_protocol: 0,
        b_interface_class: 0,
        b_interface_sub_class: 0,
        b_interface_protocol: 0,
        b_interface_number: 0,
        _pad: 0,
    };

    pub const fn device(vendor: u16, product: u16) -> Self {
        Self {
            match_flags: id_match::VENDOR | id_match::PRODUCT,
            id_vendor: vendor,
            id_product: product,
            ..Self::NONE
        }
    }

    pub const fn interface_info(cl: u8, sc: u8, pr: u8) -> Self {
        Self {
            match_flags: id_match::INT_INFO,
            b_interface_class: cl,
            b_interface_sub_class: sc,
            b_interface_protocol: pr,
            ..Self::NONE
        }
    }

    pub const fn interface_class(cl: u8) -> Self {
        Self {
            match_flags: id_match::INT_CLASS,
            b_interface_class: cl,
            ..Self::NONE
        }
    }
}

// ============================================================================
// Inter-module C-ABI handles and ops (`usbcore.ko` <-> HCD & class drivers)
// ============================================================================

/// Opaque USB host controller handle (`Arc<UsbHcd>` inside `usbcore.ko`).
#[repr(C)]
pub struct HkUsbHcd {
    _opaque: [u8; 0],
}

/// Opaque registered root hub handle (`Box<UsbRootHub>` inside `usbcore.ko`).
#[repr(C)]
pub struct HkUsbRootHub {
    _opaque: [u8; 0],
}

/// Opaque bound USB interface + device handle (`Arc<UsbIntfHandle>` inside `usbcore.ko`).
#[repr(C)]
pub struct HkUsbIntf {
    _opaque: [u8; 0],
}

/// Opaque registered USB driver handle (`Box<Driver>` inside `usbcore.ko`).
#[repr(C)]
pub struct HkUsbDrv {
    _opaque: [u8; 0],
}

/// Driver operations registered with `usbcore.ko` by USB class drivers
/// (`usb_storage.ko`, `ftdi_sio.ko`, `usbhid.ko`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkUsbDriverOps {
    pub ctx: *mut c_void,
    pub probe: unsafe extern "C" fn(
        ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32,
    pub remove: Option<unsafe extern "C" fn(bound: *mut c_void)>,
    pub shutdown: Option<unsafe extern "C" fn(bound: *mut c_void)>,
    pub drop_bound: Option<unsafe extern "C" fn(bound: *mut c_void)>,
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// Opaque USB Request Block handle (`Arc<Urb>` inside `usbcore.ko`).
#[repr(C)]
pub struct HkUsbUrb {
    _opaque: [u8; 0],
}

/// Wire parameters of a queued URB passed from `usbcore.ko` to an HCD's `urb_enqueue`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkUsbUrbReq {
    pub slot_id: u8,
    pub ep_addr: u8,
    pub ep_type: EndpointType,
    pub has_setup: bool,
    pub setup: [u8; 8],
    pub _pad: [u8; 4],
    pub dma_addr: u64,
    pub len: usize,
}

/// Host controller driver ops table passed to `hk_usb_hcd_alloc`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HkUsbHcdOps {
    pub ctx: *mut c_void,
    pub dma_mask: u64,
    pub urb_enqueue: unsafe extern "C" fn(
        ctx: *mut c_void,
        urb: *const HkUsbUrb,
        req: *const HkUsbUrbReq,
    ) -> i32,
    pub urb_dequeue:
        unsafe extern "C" fn(ctx: *mut c_void, urb: *const HkUsbUrb, status_code: i32) -> i32,
    pub endpoint_reset: unsafe extern "C" fn(ctx: *mut c_void, slot_id: u8, ep: u8),
    pub enable_address_device: unsafe extern "C" fn(
        ctx: *mut c_void,
        topo: *const SlotTopology,
        speed: u8,
        slot_out: *mut u8,
    ) -> i32,
    pub evaluate_ep0:
        unsafe extern "C" fn(ctx: *mut c_void, slot_id: u8, max_packet_size: u16) -> i32,
    pub configure_eps: unsafe extern "C" fn(
        ctx: *mut c_void,
        slot_id: u8,
        eps: *const UsbEndpoint,
        ep_count: usize,
    ) -> i32,
    pub free_device: unsafe extern "C" fn(ctx: *mut c_void, slot_id: u8),
    pub update_hub_device: unsafe extern "C" fn(
        ctx: *mut c_void,
        slot_id: u8,
        speed: u8,
        num_ports: u8,
        ttt: u8,
        mtt: bool,
    ) -> i32,
    pub root_port_status: unsafe extern "C" fn(ctx: *mut c_void, hw_port: u8) -> u32,
    /// Returns positive `UsbSpeed as i32` on success, or negative `UsbError::to_code()`.
    pub root_port_reset: unsafe extern "C" fn(ctx: *mut c_void, hw_port: u8) -> i32,
    pub root_port_clear_changes: unsafe extern "C" fn(ctx: *mut c_void, hw_port: u8),
    pub root_port_power: unsafe extern "C" fn(ctx: *mut c_void, hw_port: u8, on: bool),
    pub register_rh_notify: unsafe extern "C" fn(
        ctx: *mut c_void,
        super_speed: bool,
        cb: unsafe extern "C" fn(*mut c_void),
        cb_ctx: *mut c_void,
        drop_cb: Option<unsafe extern "C" fn(*mut c_void)>,
    ),
    pub unregister_rh_notify: unsafe extern "C" fn(ctx: *mut c_void, super_speed: bool),
    pub drop_ctx: Option<unsafe extern "C" fn(ctx: *mut c_void)>,
}

/// Snapshot metadata of a USB interface + parent device returned by `hk_usb_intf_info`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HkUsbIntfInfo {
    pub slot_id: u8,
    pub busnum: u8,
    pub devnum: u8,
    pub ifnum: u8,
    pub alt_setting: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub vendor_id: u16,
    pub product_id: u16,
    pub bcd_device: u16,
    pub bulk_in_ep: u8,
    pub bulk_out_ep: u8,
    pub has_bulk_eps: bool,
    pub speed: u8,
    pub intr_in_mps: u16,
    pub intr_in_ep: u8,
    pub has_intr_in_ep: bool,
    /// The device is unplugged, or its controller going away (Linux
    /// USB_STATE_NOTATTACHED)
    pub disconnected: bool,
    pub _pad: u8,
}

// ============================================================================
// Symbols exported by `usbcore.ko` (`__ksymtab`)
// ============================================================================

#[doc(hidden)]
pub use hk_mod as __hk_mod;

/// Single-source C-ABI symbol table exported by `usbcore.ko` (`__ksymtab`).
#[macro_export]
macro_rules! usb_syms {
    ($($mode:tt)+) => {
        $crate::__hk_mod::__hk_abi::__hk_syms_expand! {
            $($mode)+;
            safe fn hk_usb_bus() -> *const $crate::__hk_mod::drv_abi::HkBus;

            // HCD side (`xhci_hcd.ko`)
            unsafe fn hk_usb_hcd_alloc(
                ops: *const $crate::HkUsbHcdOps,
                err_out: *mut i32,
            ) -> *mut $crate::HkUsbHcd;
            unsafe fn hk_usb_hcd_remove(hcd: *mut $crate::HkUsbHcd);
            unsafe fn hk_usb_hcd_put(hcd: *mut $crate::HkUsbHcd);
            unsafe fn hk_usb_register_root_hub(
                hcd: *mut $crate::HkUsbHcd,
                hcd_dev: *const $crate::__hk_mod::drv_abi::HkDevice,
                super_speed: bool,
                rh_ports: *const u8,
                rh_ports_len: usize,
                err_out: *mut i32,
            ) -> *mut $crate::HkUsbRootHub;
            unsafe fn hk_usb_unregister_root_hub(rh: *mut $crate::HkUsbRootHub);
            unsafe fn hk_usb_urb_get(urb: *const $crate::HkUsbUrb) -> *mut $crate::HkUsbUrb;
            unsafe fn hk_usb_urb_put(urb: *mut $crate::HkUsbUrb);
            unsafe fn hk_usb_urb_mark_unlinked(
                urb: *const $crate::HkUsbUrb,
                status_code: i32,
            ) -> i32;
            unsafe fn hk_usb_hcd_giveback_urb(
                urb: *mut $crate::HkUsbUrb,
                status_code: i32,
                actual_length: usize,
            );

            // Driver & interface side (`usb_storage.ko`, `ftdi_sio.ko`, `usbhid.ko`)
            unsafe fn hk_usb_driver_register(
                name: *const u8,
                name_len: usize,
                mod_name: *const u8,
                mod_name_len: usize,
                ids: *const $crate::UsbDeviceId,
                id_count: usize,
                owner: *const $crate::__hk_mod::drv_abi::HkModWeak,
                ops: *const $crate::HkUsbDriverOps,
            ) -> *mut $crate::HkUsbDrv;
            unsafe fn hk_usb_driver_unregister(drv: *mut $crate::HkUsbDrv);
            unsafe fn hk_usb_intf_from_device(
                dev: *const $crate::__hk_mod::drv_abi::HkDevice,
            ) -> *mut $crate::HkUsbIntf;
            unsafe fn hk_usb_intf_get(intf: *const $crate::HkUsbIntf) -> *mut $crate::HkUsbIntf;
            unsafe fn hk_usb_intf_put(intf: *mut $crate::HkUsbIntf);
            unsafe fn hk_usb_intf_info(
                intf: *const $crate::HkUsbIntf,
                out: *mut $crate::HkUsbIntfInfo,
            ) -> bool;

            // Synchronous & async transfers
            unsafe fn hk_usb_control_msg(
                intf: *const $crate::HkUsbIntf,
                setup: *const $crate::SetupPacket,
                data: *mut u8,
                data_len: usize,
                timeout_ms: u64,
                actual_out: *mut usize,
            ) -> i32;
            unsafe fn hk_usb_bulk_msg(
                intf: *const $crate::HkUsbIntf,
                ep: u8,
                is_in: bool,
                data: *mut u8,
                data_len: usize,
                timeout_ms: u64,
                actual_out: *mut usize,
            ) -> i32;
            unsafe fn hk_usb_clear_halt(
                intf: *const $crate::HkUsbIntf,
                ep: u8,
                is_in: bool,
                timeout_ms: u64,
            ) -> i32;
            unsafe fn hk_usb_urb_new(
                intf: *const $crate::HkUsbIntf,
                ep_type: $crate::EndpointType,
                ep_addr: u8,
                setup: *const $crate::SetupPacket,
                buf_size: usize,
                complete: unsafe extern "C" fn(ctx: *mut core::ffi::c_void, urb: *const $crate::HkUsbUrb),
                complete_ctx: *mut core::ffi::c_void,
                drop_ctx: Option<unsafe extern "C" fn(ctx: *mut core::ffi::c_void)>,
            ) -> *mut $crate::HkUsbUrb;
            unsafe fn hk_usb_urb_fill(
                urb: *const $crate::HkUsbUrb,
                data: *const u8,
                len: usize,
                filled_out: *mut usize,
            ) -> i32;
            unsafe fn hk_usb_urb_copy_out(
                urb: *const $crate::HkUsbUrb,
                dst: *mut u8,
                dst_len: usize,
                copied_out: *mut usize,
            ) -> i32;
            unsafe fn hk_usb_urb_submit(urb: *const $crate::HkUsbUrb) -> i32;
            unsafe fn hk_usb_urb_unlink(urb: *const $crate::HkUsbUrb) -> i32;
            unsafe fn hk_usb_urb_kill(urb: *const $crate::HkUsbUrb);
            unsafe fn hk_usb_urb_poison(urb: *const $crate::HkUsbUrb);
            unsafe fn hk_usb_urb_status(urb: *const $crate::HkUsbUrb) -> i32;
            unsafe fn hk_usb_urb_actual_length(urb: *const $crate::HkUsbUrb) -> usize;
        }
    };
}

usb_syms!(@extern_imports);

// ============================================================================
// Safe Rust driver registration wrapper for USB interface drivers
// ============================================================================

#[cfg(not(test))]
/// Safe USB interface driver callbacks implemented by loadable USB `.ko`
/// drivers (`usbhid`, `usb_storage`, `ftdi_sio`).
pub trait UsbDriverOps: Send + Sync + 'static {
    /// Per-interface bound state returned by [`probe`](Self::probe).
    type Bound: Send + Sync + 'static;

    /// Probe a matching USB interface and return its bound state.
    fn probe(&self, dev: &DeviceRef) -> ModResult<Self::Bound>;

    /// Unbind / disconnect a bound USB interface (called before `Self::Bound` drops).
    fn remove(&self, _bound: &Self::Bound) {}

    /// Quiesce a bound USB interface prior to system power-off or reboot.
    fn shutdown(&self, _bound: &Self::Bound) {}
}

#[cfg(not(test))]
/// Registered USB interface driver handle; unregisters and unbinds on `Drop`.
pub struct UsbDriverReg {
    raw: *mut HkUsbDrv,
}

#[cfg(not(test))]
// SAFETY: `HkUsbDrv` points to a kernel-registered USB `Driver`.
unsafe impl Send for UsbDriverReg {}
#[cfg(not(test))]
// SAFETY: same as Send.
unsafe impl Sync for UsbDriverReg {}

#[cfg(not(test))]
impl UsbDriverReg {
    /// Register a USB interface driver on `usbcore.ko`'s `"usb"` bus backed by
    /// safe [`UsbDriverOps`].
    pub fn register<D: UsbDriverOps>(
        name: &str,
        mod_name: Option<&str>,
        ids: &[UsbDeviceId],
        owner: Option<&hk_mod::sync::ModuleOwner>,
        driver: D,
    ) -> ModResult<Self> {
        struct BoundWrap<D: UsbDriverOps> {
            drv: Arc<D>,
            bound: D::Bound,
        }

        /// # Safety
        /// Invoked by `usbcore.ko` with `ctx` from `Arc::into_raw(D)`, live `dev`,
        /// and writable `bound_out`.
        unsafe extern "C" fn tramp_probe<D: UsbDriverOps>(
            ctx: *mut c_void,
            dev: *const HkDevice,
            bound_out: *mut *mut c_void,
        ) -> i32 {
            if ctx.is_null() || dev.is_null() || bound_out.is_null() {
                return EINVAL;
            }
            let slot = match try_box(MaybeUninit::<BoundWrap<D>>::uninit()) {
                Ok(s) => s,
                Err(e) => return e,
            };
            // SAFETY: `dev` is a live `Arc<Device>` for the duration of `probe`.
            let Some(dev_ref) = (unsafe { DeviceRef::from_borrowed_raw(dev) }) else {
                return ENODEV;
            };
            // SAFETY: `ctx` is an `Arc<D>` owned by `usbcore.ko`; borrow without altering refcount.
            let drv = core::mem::ManuallyDrop::new(unsafe { Arc::from_raw(ctx.cast::<D>()) });
            match drv.probe(&dev_ref) {
                Ok(bound) => {
                    let boxed = Box::write(
                        slot,
                        BoundWrap {
                            drv: Arc::clone(&drv),
                            bound,
                        },
                    );
                    // SAFETY: `bound_out` is writable per caller contract.
                    unsafe { *bound_out = Box::into_raw(boxed).cast::<c_void>() };
                    0
                }
                Err(e) => e,
            }
        }

        /// # Safety
        /// `bound` is null or a live `Box<BoundWrap<D>>` from `tramp_probe`.
        unsafe extern "C" fn tramp_remove<D: UsbDriverOps>(bound: *mut c_void) {
            if !bound.is_null() {
                // SAFETY: `bound` points to live `BoundWrap<D>`.
                let w = unsafe { &*bound.cast::<BoundWrap<D>>() };
                w.drv.remove(&w.bound);
            }
        }

        /// # Safety
        /// `bound` is null or a live `Box<BoundWrap<D>>` from `tramp_probe`.
        unsafe extern "C" fn tramp_shutdown<D: UsbDriverOps>(bound: *mut c_void) {
            if !bound.is_null() {
                // SAFETY: `bound` points to live `BoundWrap<D>`.
                let w = unsafe { &*bound.cast::<BoundWrap<D>>() };
                w.drv.shutdown(&w.bound);
            }
        }

        /// # Safety
        /// `bound` is null or an owned `Box<BoundWrap<D>>` from `tramp_probe`; called once.
        unsafe extern "C" fn tramp_drop_bound<D: UsbDriverOps>(bound: *mut c_void) {
            if !bound.is_null() {
                // SAFETY: matches `Box::into_raw` in `tramp_probe`.
                unsafe { drop(Box::from_raw(bound.cast::<BoundWrap<D>>())) };
            }
        }

        /// # Safety
        /// `ctx` is null or an owned `Arc<D>` from `Arc::into_raw`; called once.
        unsafe extern "C" fn tramp_drop_ctx<D: UsbDriverOps>(ctx: *mut c_void) {
            if !ctx.is_null() {
                // SAFETY: matches `Arc::into_raw` below.
                unsafe { drop(Arc::from_raw(ctx.cast::<D>())) };
            }
        }

        let drv_arc = try_arc(driver)?;
        let ops = HkUsbDriverOps {
            ctx: Arc::into_raw(drv_arc).cast_mut().cast::<c_void>(),
            probe: tramp_probe::<D>,
            remove: Some(tramp_remove::<D>),
            shutdown: Some(tramp_shutdown::<D>),
            drop_bound: Some(tramp_drop_bound::<D>),
            drop_ctx: Some(tramp_drop_ctx::<D>),
        };
        let (mptr, mlen) = match mod_name {
            Some(m) => (m.as_ptr(), m.len()),
            None => (core::ptr::null(), 0),
        };
        let owner_ptr = owner.map_or(core::ptr::null(), hk_mod::sync::ModuleOwner::as_ptr);
        // SAFETY: `ops` callbacks match `D` and `BoundWrap<D>`; `owner_ptr` is
        // null or live; `usbcore.ko` invokes `drop_ctx` unconditionally on error.
        let raw = unsafe {
            hk_usb_driver_register(
                name.as_ptr(),
                name.len(),
                mptr,
                mlen,
                ids.as_ptr(),
                ids.len(),
                owner_ptr,
                &raw const ops,
            )
        };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        Ok(Self { raw })
    }
}

#[cfg(not(test))]
impl Drop for UsbDriverReg {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_usb_driver_register`.
            unsafe { hk_usb_driver_unregister(self.raw) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    const STORAGE_SS: [u8; 44] = [
        9, 2, 44, 0, 1, 1, 0, 0xc0, 0, // config
        9, 4, 0, 0, 2, 8, 6, 0x50, 0, // interface
        7, 5, 0x81, 2, 0, 4, 0, // bulk in, 1024
        6, 0x30, 15, 0, 0, 0, // companion
        7, 5, 0x02, 2, 0, 4, 0, // bulk out
        6, 0x30, 15, 0, 0, 0,
    ];

    #[test]
    fn usb_abi_layouts_and_roundtrips() {
        assert_eq!(size_of::<SetupPacket>(), 8);
        assert_eq!(size_of::<UsbEndpoint>(), 8);
        assert_eq!(size_of::<SlotTopology>(), 8);
        assert_eq!(size_of::<UsbDeviceId>(), 18);
        assert_eq!(size_of::<HkUsbUrbReq>(), 32);
        assert_eq!(size_of::<HkUsbIntfInfo>(), 24);

        for err in [
            UsbError::InProgress,
            UsbError::Timeout,
            UsbError::Killed,
            UsbError::Unlinked,
            UsbError::Shutdown,
            UsbError::Stall,
            UsbError::Overflow,
            UsbError::BufferError,
            UsbError::BusError,
            UsbError::NoDevice,
            UsbError::NoResources,
            UsbError::InvalidParam,
            UsbError::Busy,
            UsbError::Idle,
            UsbError::Rejected,
            UsbError::TransferError(6),
            UsbError::TransferError(13),
        ] {
            assert_eq!(UsbError::from_code(err.to_code()), Err(err));
        }
        assert_eq!(UsbError::from_code(0), Ok(()));
    }

    #[test]
    fn usb_descriptor_parsing() {
        let (cfg, intfs) = parse_config(&STORAGE_SS).unwrap();
        assert_eq!(
            (cfg.value, cfg.num_interfaces, cfg.attributes),
            (1, 1, 0xc0)
        );
        assert_eq!(intfs.len(), 1);
        assert_eq!(intfs[0].bulk_eps(), Some((0x81, 0x02)));
        assert_eq!(intfs[0].endpoints[0].maxp(), 1024);
        assert_eq!(intfs[0].endpoints[0].max_burst, 15);

        let d = [
            18, 1, 0x00, 0x02, 0, 0, 0, 8, 0x03, 0x04, 0x01, 0x60, 0x00, 0x04, 1, 2, 3, 1,
        ];
        let parsed = parse_device_desc(&d).unwrap();
        assert_eq!((parsed.vendor_id, parsed.product_id), (0x0403, 0x6001));
        assert_eq!((parsed.bcd_usb, parsed.bcd_device), (0x0200, 0x0400));
        assert!(parse_device_desc(&d[..17]).is_none());

        let t1 = SlotTopology::root_child(2);
        let t2 = t1.hub_child(3, 1, UsbSpeed::High, UsbSpeed::Full).unwrap();
        assert_eq!((t2.root_hub_port, t2.tier, t2.route_string), (2, 2, 3));
        assert_eq!((t2.tt_hub_slot, t2.tt_port), (1, 3));
    }
}
