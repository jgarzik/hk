//! USB Subsystem
//!
//! The host controller (xHCI), the USB core on the device core
//! (`usbcore`: devices, interfaces, the generic driver; `driver`: id
//! matching and uevents; `config`: descriptor parsing; `urb`, `hcd`,
//! `message`: requests to the host controller) and the device drivers
//! (usb-storage, ftdi_sio).

pub mod config;
pub mod context;
pub mod devio;
pub mod driver;
pub mod ext_caps;
pub mod hcd;
pub mod hub;
pub mod message;
pub mod msc;
pub mod pci_quirks;
pub mod serial;
pub mod transfer;
pub mod urb;
pub mod usbcore;
pub mod xhci;
mod xhci_ring;

pub use hcd::{Hcd, HcdRef};
pub use message::{usb_bulk_msg, usb_control_msg};
pub use urb::{Pipe, Urb, usb_kill_urb, usb_poison_urb, usb_submit_urb, usb_unlink_urb};

// Re-export USB serial driver for registration
pub use serial::{USB_SERIAL_DRIVER, UsbSerial};

pub use driver::{UsbDeviceId, UsbIds};
pub use usbcore::{USB_BUS, usb_dev, usb_init, usb_intf};

use alloc::vec::Vec;

/// USB speed classification
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UsbSpeed {
    /// Full speed (12 Mbps) - USB 1.1
    Full = 1,
    /// Low speed (1.5 Mbps) - USB 1.0
    Low = 2,
    /// High speed (480 Mbps) - USB 2.0
    High = 3,
    /// Super speed (5 Gbps) - USB 3.0
    Super = 4,
    /// Super speed+ (10 Gbps) - USB 3.1
    SuperPlus = 5,
}

impl UsbSpeed {
    /// Get speed from xHCI port speed ID
    pub fn from_xhci_speed(speed: u8) -> Option<Self> {
        match speed {
            1 => Some(UsbSpeed::Full),
            2 => Some(UsbSpeed::Low),
            3 => Some(UsbSpeed::High),
            4 => Some(UsbSpeed::Super),
            5 => Some(UsbSpeed::SuperPlus),
            _ => None,
        }
    }

    /// EP0's max packet size before the device descriptor is read
    /// (Linux xhci_setup_addressable_virt_dev)
    pub fn default_max_packet_size(&self) -> u16 {
        match self {
            UsbSpeed::Low => 8,
            UsbSpeed::Full | UsbSpeed::High => 64,
            UsbSpeed::Super | UsbSpeed::SuperPlus => 512,
        }
    }

    /// SuperSpeed or faster
    pub fn is_super(&self) -> bool {
        matches!(self, UsbSpeed::Super | UsbSpeed::SuperPlus)
    }
}

/// USB setup packet (for control transfers)
#[derive(Debug, Clone, Copy)]
pub struct SetupPacket {
    pub request_type: u8,
    pub request: u8,
    pub value: u16,
    pub index: u16,
    pub length: u16,
}

/// bmRequestType direction: device to host
pub const USB_DIR_IN: u8 = 0x80;

impl SetupPacket {
    /// A GET_DESCRIPTOR request (Linux usb_get_descriptor)
    pub fn get_descriptor(desc_type: u8, desc_index: u8, length: u16) -> Self {
        Self {
            request_type: USB_DIR_IN,
            request: 0x06,
            value: (u16::from(desc_type) << 8) | u16::from(desc_index),
            index: 0,
            length,
        }
    }

    /// A SET_CONFIGURATION request
    pub fn set_configuration(config: u8) -> Self {
        Self {
            request_type: 0x00,
            request: 0x09,
            value: u16::from(config),
            index: 0,
            length: 0,
        }
    }

    /// CLEAR_FEATURE(ENDPOINT_HALT) for endpoint address `ep` (Linux
    /// usb_clear_halt)
    pub fn clear_halt(ep: u8) -> Self {
        Self {
            request_type: 0x02, // USB_RECIP_ENDPOINT
            request: 0x01,      // USB_REQ_CLEAR_FEATURE
            value: 0,           // USB_ENDPOINT_HALT
            index: u16::from(ep),
            length: 0,
        }
    }

    /// A class request with no data to interface `ifnum` (Linux
    /// USB_TYPE_CLASS | USB_RECIP_INTERFACE)
    pub fn class_intf(request: u8, ifnum: u8) -> Self {
        Self {
            request_type: 0x21,
            request,
            value: 0,
            index: u16::from(ifnum),
            length: 0,
        }
    }

    /// Device to host
    pub fn is_in(&self) -> bool {
        self.request_type & USB_DIR_IN != 0
    }

    /// The 8 bytes on the wire (little endian)
    pub fn bytes(&self) -> [u8; 8] {
        let [v0, v1] = self.value.to_le_bytes();
        let [i0, i1] = self.index.to_le_bytes();
        let [l0, l1] = self.length.to_le_bytes();
        [self.request_type, self.request, v0, v1, i0, i1, l0, l1]
    }
}

/// USB descriptor types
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

/// USB class codes
pub mod class {
    pub const PER_INTERFACE: u8 = 0x00;
    pub const MASS_STORAGE: u8 = 0x08;
    pub const HUB: u8 = 0x09;
    pub const VENDOR_SPEC: u8 = 0xFF;
}

/// Endpoint transfer type
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointType {
    Control,
    Isochronous,
    Bulk,
    Interrupt,
}

impl EndpointType {
    /// From bmAttributes bits 1:0
    pub fn from_attributes(a: u8) -> Self {
        match a & 3 {
            0 => Self::Control,
            1 => Self::Isochronous,
            2 => Self::Bulk,
            _ => Self::Interrupt,
        }
    }
}

/// An endpoint of an interface (its endpoint descriptor and, at
/// SuperSpeed, its companion)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsbEndpoint {
    /// bEndpointAddress (bit 7: IN)
    pub address: u8,
    pub ep_type: EndpointType,
    /// wMaxPacketSize as sent (bits 12:11: high-bandwidth mult)
    pub max_packet_size: u16,
    /// bInterval
    pub interval: u8,
    /// bMaxBurst of the SuperSpeed companion (0 without one)
    pub max_burst: u8,
    /// wBytesPerInterval of the SuperSpeed companion
    pub bytes_per_interval: u16,
}

impl UsbEndpoint {
    pub fn is_in(&self) -> bool {
        self.address & 0x80 != 0
    }

    /// Max packet size (Linux usb_endpoint_maxp)
    pub fn maxp(&self) -> u16 {
        self.max_packet_size & 0x7ff
    }

    /// Extra transactions per microframe (Linux usb_endpoint_maxp_mult - 1)
    pub fn mult(&self) -> u8 {
        ((self.max_packet_size >> 11) & 3) as u8
    }
}

/// An interface setting (its interface descriptor and endpoints)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsbInterface {
    pub number: u8,
    pub alternate_setting: u8,
    /// bNumEndpoints
    pub num_endpoints: u8,
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
    pub endpoints: Vec<UsbEndpoint>,
}

impl UsbInterface {
    /// The first bulk IN and bulk OUT endpoint addresses
    pub fn bulk_eps(&self) -> Option<(u8, u8)> {
        let bulk = |want_in: bool| {
            self.endpoints
                .iter()
                .find(|e| e.ep_type == EndpointType::Bulk && e.is_in() == want_in)
                .map(|e| e.address)
        };
        Some((bulk(true)?, bulk(false)?))
    }
}

/// The active configuration's descriptor fields
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UsbConfig {
    /// bConfigurationValue (0: unconfigured)
    pub value: u8,
    pub num_interfaces: u8,
    /// bmAttributes
    pub attributes: u8,
    /// bMaxPower (2 mA units, 8 mA at SuperSpeed)
    pub max_power: u8,
}

/// Represents a connected USB device
#[derive(Debug, Clone)]
pub struct UsbDevice {
    /// Its host controller (Linux usb_device.bus; none for the root
    /// hub, which has no host-side endpoints yet)
    pub bus: HcdRef,
    /// Device slot ID assigned by xHCI
    pub slot_id: u8,
    /// Device speed
    pub speed: UsbSpeed,
    /// Root hub port number
    pub port: u8,
    /// bcdUSB
    pub bcd_usb: u16,
    pub vendor_id: u16,
    pub product_id: u16,
    /// bcdDevice
    pub bcd_device: u16,
    pub device_class: u8,
    pub device_subclass: u8,
    pub device_protocol: u8,
    /// bMaxPacketSize0 as sent (an exponent at SuperSpeed)
    pub max_packet_size0: u8,
    pub num_configurations: u8,
    /// The active configuration
    pub config: UsbConfig,
    /// The active configuration's interface settings
    pub interfaces: Vec<UsbInterface>,
    /// Raw 18-byte USB device descriptor (used by `usbfs` `read()`)
    pub raw_device_desc: [u8; 18],
    /// Raw active configuration descriptor bytes (used by `usbfs` `read()`)
    pub raw_config_desc: Vec<u8>,
}

impl UsbDevice {
    /// A device not yet described (descriptors unread)
    pub fn new(slot_id: u8, port: u8, speed: UsbSpeed) -> Self {
        Self {
            bus: HcdRef::default(),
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
}

/// USB request errors (Linux URB status and usb_submit_urb errnos,
/// Documentation/driver-api/usb/error-codes.rst)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsbError {
    /// Queued, not yet given back (-EINPROGRESS)
    InProgress,
    /// A synchronous request did not complete in time (-ETIMEDOUT)
    Timeout,
    /// Killed by usb_kill_urb (-ENOENT)
    Killed,
    /// Unlinked by usb_unlink_urb (-ECONNRESET)
    Unlinked,
    /// The host controller went away (-ESHUTDOWN)
    Shutdown,
    /// The endpoint stalled (-EPIPE)
    Stall,
    /// More data than the buffer holds (-EOVERFLOW)
    Overflow,
    /// The controller could not reach the buffer in time (-ENOSR)
    BufferError,
    /// Protocol or transaction error (-EPROTO; -EILSEQ for a TRB error)
    BusError,
    /// No such device or endpoint (-ENODEV)
    NoDevice,
    /// Out of resources: memory, slots, ring space (-ENOMEM)
    NoResources,
    /// Invalid parameter (-EINVAL)
    InvalidParam,
    /// Submitted already, or being given back (-EBUSY)
    Busy,
    /// Not queued: nothing to unlink (-EIDRM)
    Idle,
    /// Refused: being killed (-EPERM)
    Rejected,
    /// Failed with this xHCI completion code
    TransferError(u8),
}
