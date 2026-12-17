//! xHCI Device and Endpoint Context Structures
//!
//! These structures are used by the xHCI controller to track device state
//! and endpoint configuration.
//!
//! Key structures:
//! - SlotContext: Per-device state (speed, route string, ports)
//! - EndpointContext: Per-endpoint configuration (type, max packet, ring)
//! - InputContext: Used for Address Device and Configure Endpoint commands
//! - OutputDeviceContext: Where xHCI writes device state
#![expect(clippy::undocumented_unsafe_blocks)] // TODO(unsafe): SAFETY comments (doc/UNSAFE.md)

use crate::hw::dma::{DmaBox, DmaDevice};

use super::UsbSpeed;

/// USB topology coordinates for xHCI Slot Context programming (xHCI 1.2 §6.2.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SlotTopology {
    /// 1-based xHCI hardware root hub port number
    pub root_hub_port: u8,
    /// 20-bit xHCI Route String (0 for tier-1 devices directly on a root hub)
    pub route_string: u32,
    /// Topology tier (0 = root hub, 1 = root-port device, 2..=6 = behind hub(s))
    pub tier: u8,
    /// Parent High-Speed hub slot ID (for LS/FS devices behind a HS hub)
    pub tt_hub_slot: u8,
    /// 1-based port number on the parent HS hub (for LS/FS devices behind a HS hub)
    pub tt_port: u8,
}

impl SlotTopology {
    /// Maximum USB topology tier allowed by USB 2.0 / 3.0 (root hub is tier 0,
    /// up to 5 external hubs + 1 leaf = tier 6).
    pub const MAX_TIER: u8 = 6;

    /// Topology of a tier-1 device directly attached to xHCI hardware port `hw_port`.
    pub const fn root_child(hw_port: u8) -> Self {
        Self {
            root_hub_port: hw_port,
            route_string: 0,
            tier: 1,
            tt_hub_slot: 0,
            tt_port: 0,
        }
    }

    /// Derive the topology of a device on 1-based `port` of an external hub
    /// whose own topology is `self` (`tier >= 1`). Returns `None` past
    /// [`Self::MAX_TIER`].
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

        // xHCI §6.2.2: TT fields are set ONLY for LS/FS devices behind a HS hub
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
            route_string,
            tier: next_tier,
            tt_hub_slot,
            tt_port,
        })
    }
}

/// Slot Context (32 bytes)
///
/// Contains device-level information like speed, route string, and port number.
#[derive(Debug, Clone, Copy, Default)]
#[repr(C, align(32))]
pub struct SlotContext {
    /// Route String (bits 19:0), Speed (bits 23:20), MTT (bit 25),
    /// Hub (bit 26), Context Entries (bits 31:27)
    pub dword0: u32,
    /// Max Exit Latency (bits 15:0), Root Hub Port Number (bits 23:16),
    /// Number of Ports (bits 31:24)
    pub dword1: u32,
    /// TT Hub Slot ID (bits 7:0), TT Port Number (bits 15:8),
    /// TT Think Time (bits 17:16), Interrupter Target (bits 31:22)
    pub dword2: u32,
    /// USB Device Address (bits 7:0), Slot State (bits 31:27)
    pub dword3: u32,
    /// Reserved
    pub _reserved: [u32; 4],
}

impl SlotContext {
    /// Create a new zeroed slot context
    pub const fn new() -> Self {
        Self {
            dword0: 0,
            dword1: 0,
            dword2: 0,
            dword3: 0,
            _reserved: [0; 4],
        }
    }

    /// Set Route String (20 bits)
    pub fn set_route_string(&mut self, route: u32) {
        self.dword0 = (self.dword0 & !0xFFFFF) | (route & 0xFFFFF);
    }

    /// Set Speed (4 bits: 1=Full, 2=Low, 3=High, 4=Super, 5=SuperPlus)
    pub fn set_speed(&mut self, speed: u8) {
        self.dword0 = (self.dword0 & !(0xF << 20)) | ((u32::from(speed) & 0xF) << 20);
    }

    /// Set Multi-TT (bit 25)
    pub fn set_mtt(&mut self, mtt: bool) {
        if mtt {
            self.dword0 |= 1 << 25;
        } else {
            self.dword0 &= !(1 << 25);
        }
    }

    /// Set Hub flag (bit 26)
    pub fn set_hub(&mut self, hub: bool) {
        if hub {
            self.dword0 |= 1 << 26;
        } else {
            self.dword0 &= !(1 << 26);
        }
    }

    /// Set Context Entries (5 bits) - indicates highest valid endpoint context
    pub fn set_context_entries(&mut self, entries: u8) {
        self.dword0 = (self.dword0 & !(0x1F << 27)) | ((u32::from(entries) & 0x1F) << 27);
    }

    /// Set Root Hub Port Number (8 bits)
    pub fn set_root_hub_port(&mut self, port: u8) {
        self.dword1 = (self.dword1 & !(0xFF << 16)) | ((u32::from(port) & 0xFF) << 16);
    }

    /// Set Number of Ports (8 bits, hubs only)
    pub fn set_num_ports(&mut self, num_ports: u8) {
        self.dword1 = (self.dword1 & !(0xFF << 24)) | ((u32::from(num_ports) & 0xFF) << 24);
    }

    /// Set TT Hub Slot ID (bits 7:0)
    pub fn set_tt_hub_slot_id(&mut self, slot: u8) {
        self.dword2 = (self.dword2 & !0xFF) | u32::from(slot);
    }

    /// Set TT Port Number (bits 15:8)
    pub fn set_tt_port_number(&mut self, port: u8) {
        self.dword2 = (self.dword2 & !(0xFF << 8)) | (u32::from(port) << 8);
    }

    /// Set TT Think Time (bits 17:16; 0=8, 1=16, 2=24, 3=32 FS bit times)
    pub fn set_tt_think_time(&mut self, ttt: u8) {
        self.dword2 = (self.dword2 & !(0x3 << 16)) | ((u32::from(ttt) & 0x3) << 16);
    }

    /// Set Max Exit Latency (16 bits)
    pub fn set_max_exit_latency(&mut self, latency: u16) {
        self.dword1 = (self.dword1 & !0xFFFF) | u32::from(latency);
    }

    /// Set Interrupter Target (10 bits)
    pub fn set_interrupter_target(&mut self, target: u16) {
        self.dword2 = (self.dword2 & !(0x3FF << 22)) | ((u32::from(target) & 0x3FF) << 22);
    }

    /// Get USB Device Address
    pub fn get_device_address(&self) -> u8 {
        (self.dword3 & 0xFF) as u8
    }

    /// Get Slot State (bits 31:27)
    pub fn get_slot_state(&self) -> u8 {
        ((self.dword3 >> 27) & 0x1F) as u8
    }
}

/// Endpoint State values
#[expect(non_snake_case)]
pub mod EndpointState {
    pub const DISABLED: u8 = 0;
    pub const RUNNING: u8 = 1;
    pub const HALTED: u8 = 2;
    pub const STOPPED: u8 = 3;
    pub const ERROR: u8 = 4;
}

/// Endpoint Type values (for EP Context)
#[expect(non_snake_case)]
pub mod EndpointType {
    pub const NOT_VALID: u8 = 0;
    pub const ISOCH_OUT: u8 = 1;
    pub const BULK_OUT: u8 = 2;
    pub const INTERRUPT_OUT: u8 = 3;
    pub const CONTROL: u8 = 4;
    pub const ISOCH_IN: u8 = 5;
    pub const BULK_IN: u8 = 6;
    pub const INTERRUPT_IN: u8 = 7;
}

/// Endpoint Context (32 bytes)
///
/// Contains endpoint-level configuration like transfer type, max packet size,
/// and transfer ring pointer.
#[derive(Debug, Clone, Copy, Default)]
#[repr(C, align(32))]
pub struct EndpointContext {
    /// EP State (bits 2:0), Mult (bits 9:8), MaxPStreams (bits 14:10),
    /// LSA (bit 15), Interval (bits 23:16), Max ESIT Payload Hi (bits 31:24)
    pub dword0: u32,
    /// CErr (bits 2:1), EP Type (bits 5:3), HID (bit 7),
    /// Max Burst Size (bits 15:8), Max Packet Size (bits 31:16)
    pub dword1: u32,
    /// TR Dequeue Pointer Lo (bits 31:4), DCS (bit 0)
    pub tr_dequeue_lo: u32,
    /// TR Dequeue Pointer Hi
    pub tr_dequeue_hi: u32,
    /// Average TRB Length (bits 15:0), Max ESIT Payload Lo (bits 31:16)
    pub dword4: u32,
    /// Reserved
    pub _reserved: [u32; 3],
}

impl EndpointContext {
    /// Create a new zeroed endpoint context
    pub const fn new() -> Self {
        Self {
            dword0: 0,
            dword1: 0,
            tr_dequeue_lo: 0,
            tr_dequeue_hi: 0,
            dword4: 0,
            _reserved: [0; 3],
        }
    }

    /// Set Endpoint Type (3 bits)
    pub fn set_ep_type(&mut self, ep_type: u8) {
        self.dword1 = (self.dword1 & !(0x7 << 3)) | ((u32::from(ep_type) & 0x7) << 3);
    }

    /// Get Endpoint Type
    pub fn get_ep_type(&self) -> u8 {
        ((self.dword1 >> 3) & 0x7) as u8
    }

    /// Set Max Packet Size (16 bits)
    pub fn set_max_packet_size(&mut self, size: u16) {
        self.dword1 = (self.dword1 & !0xFFFF0000) | (u32::from(size) << 16);
    }

    /// Get Max Packet Size
    pub fn get_max_packet_size(&self) -> u16 {
        ((self.dword1 >> 16) & 0xFFFF) as u16
    }

    /// Set Max Burst Size (8 bits) - for USB 3.0 SuperSpeed
    pub fn set_max_burst_size(&mut self, burst: u8) {
        self.dword1 = (self.dword1 & !(0xFF << 8)) | ((u32::from(burst) & 0xFF) << 8);
    }

    /// Set CErr (Error Count, 2 bits) - usually 3 for bulk/control
    pub fn set_cerr(&mut self, cerr: u8) {
        self.dword1 = (self.dword1 & !(0x3 << 1)) | ((u32::from(cerr) & 0x3) << 1);
    }

    /// Set Interval (8 bits) - for interrupt/isoch endpoints
    pub fn set_interval(&mut self, interval: u8) {
        self.dword0 = (self.dword0 & !(0xFF << 16)) | ((u32::from(interval) & 0xFF) << 16);
    }

    /// Set Transfer Ring Dequeue Pointer (64-bit, 16-byte aligned)
    /// The DCS (Dequeue Cycle State) is in bit 0
    pub fn set_tr_dequeue_ptr(&mut self, ptr: u64, dcs: bool) {
        // Low 32 bits (bits 3:0 are reserved/DCS, pointer is 16-byte aligned)
        self.tr_dequeue_lo = (ptr as u32 & !0xF) | if dcs { 1 } else { 0 };
        // High 32 bits
        self.tr_dequeue_hi = (ptr >> 32) as u32;
    }

    /// Get Transfer Ring Dequeue Pointer
    pub fn get_tr_dequeue_ptr(&self) -> u64 {
        (u64::from(self.tr_dequeue_hi) << 32) | (u64::from(self.tr_dequeue_lo) & !0xF)
    }

    /// Get Dequeue Cycle State
    pub fn get_dcs(&self) -> bool {
        (self.tr_dequeue_lo & 1) != 0
    }

    /// Set Average TRB Length (16 bits) - used for bandwidth calculations
    pub fn set_average_trb_length(&mut self, len: u16) {
        self.dword4 = (self.dword4 & !0xFFFF) | u32::from(len);
    }

    /// Get Endpoint State
    pub fn get_ep_state(&self) -> u8 {
        (self.dword0 & 0x7) as u8
    }

    /// Configure for Control endpoint (EP0)
    pub fn configure_control(&mut self, max_packet: u16, tr_dequeue: u64) {
        self.set_ep_type(EndpointType::CONTROL);
        self.set_max_packet_size(max_packet);
        self.set_cerr(3); // 3 retries
        self.set_average_trb_length(8); // Control transfers average 8 bytes
        self.set_tr_dequeue_ptr(tr_dequeue, true); // DCS=1 initially
    }

    /// Configure a bulk or interrupt endpoint (Linux xhci_endpoint_init):
    /// `esit` is the payload per service interval (interrupt; 0 for
    /// bulk), also the average TRB length
    pub fn configure(&mut self, ep_type: u8, ep: &EpParams, tr_dequeue: u64) {
        self.set_ep_type(ep_type);
        self.set_max_packet_size(ep.max_packet);
        self.set_max_burst_size(ep.burst);
        self.set_cerr(3);
        self.set_interval(ep.interval);
        self.dword0 = (self.dword0 & !(0xFF << 24)) | (((ep.esit >> 16) & 0xFF) << 24);
        self.dword4 = (ep.esit & 0xFFFF) << 16 | (ep.esit & 0xFFFF);
        self.set_tr_dequeue_ptr(tr_dequeue, true);
    }
}

/// What an endpoint context needs from the descriptors
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpParams {
    pub max_packet: u16,
    /// Max burst size (packets per burst - 1)
    pub burst: u8,
    /// Service interval exponent (125 us * 2^interval)
    pub interval: u8,
    /// Max ESIT payload
    pub esit: u32,
}

/// Input Control Context (8 bytes, but padded to 32 for alignment)
///
/// Used with Input Context to indicate which contexts are being modified.
#[derive(Debug, Clone, Copy, Default)]
#[repr(C, align(32))]
pub struct InputControlContext {
    /// Drop Context Flags (bits 31:2) - which contexts to drop
    pub drop_flags: u32,
    /// Add Context Flags (bits 31:0) - which contexts to add
    pub add_flags: u32,
    /// Reserved
    pub _reserved: [u32; 6],
}

impl InputControlContext {
    /// Create a new zeroed input control context
    pub const fn new() -> Self {
        Self {
            drop_flags: 0,
            add_flags: 0,
            _reserved: [0; 6],
        }
    }

    /// Add Slot Context (A0)
    pub fn add_slot(&mut self) {
        self.add_flags |= 1 << 0;
    }

    /// Add Endpoint Context (A1-A31)
    /// ep_index is the DCI (Device Context Index): 1 for EP0, 2 for EP1 OUT, etc.
    pub fn add_endpoint(&mut self, dci: u8) {
        if dci < 32 {
            self.add_flags |= 1 << dci;
        }
    }

    /// Drop Endpoint Context (D2-D31)
    pub fn drop_endpoint(&mut self, dci: u8) {
        if (2..32).contains(&dci) {
            self.drop_flags |= 1 << dci;
        }
    }

    /// Clear all flags
    pub fn clear(&mut self) {
        self.drop_flags = 0;
        self.add_flags = 0;
    }
}

/// Calculate Device Context Index (DCI) from endpoint address
///
/// DCI = (Endpoint Number * 2) + Direction
/// Where Direction is 0 for OUT, 1 for IN
/// EP0 (control) has DCI=1
///
/// Examples:
/// - EP0 (control) -> DCI 1
/// - EP1 OUT -> DCI 2
/// - EP1 IN -> DCI 3
/// - EP2 OUT -> DCI 4
/// - EP2 IN -> DCI 5
pub fn endpoint_to_dci(endpoint_addr: u8) -> u8 {
    let ep_num = endpoint_addr & 0x0F;
    let is_in = (endpoint_addr & 0x80) != 0;

    if ep_num == 0 {
        1 // Control endpoint always DCI 1
    } else {
        (ep_num * 2) + if is_in { 1 } else { 0 }
    }
}

/// Convert DCI back to endpoint address
pub fn dci_to_endpoint(dci: u8) -> u8 {
    if dci <= 1 {
        0 // EP0
    } else {
        let ep_num = dci / 2;
        let is_in = (dci % 2) == 1;
        ep_num | if is_in { 0x80 } else { 0 }
    }
}

/// Input Context
///
/// Used for Address Device and Configure Endpoint commands.
/// Contains Input Control Context, Slot Context, and up to 31 Endpoint Contexts.
///
/// Layout (64-byte aligned):
/// - Offset 0x00: Input Control Context (32 bytes)
/// - Offset 0x20: Slot Context (32 bytes)
/// - Offset 0x40: Endpoint Context 0 (EP0, 32 bytes)
/// - Offset 0x60: Endpoint Context 1 (32 bytes)
/// - ...
/// - Offset 0x3E0: Endpoint Context 30 (32 bytes)
pub struct InputContext {
    /// DMA allocation for the context
    dma: DmaBox,
    /// Bytes per context: 32, or 64 (HCCPARAMS1.CSZ)
    ctx_size: usize,
}

impl InputContext {
    /// Size of Input Context in bytes (33 x 32 bytes = 1056 bytes)
    /// We round up to 4096 for page alignment
    pub const SIZE: usize = 4096;

    /// Create a new Input Context with `ctx_size`-byte contexts
    pub fn new<D: DmaDevice>(dev: &D, ctx_size: usize) -> Option<Self> {
        let dma = DmaBox::alloc(dev, Self::SIZE)?;
        Some(Self { dma, ctx_size })
    }

    /// Get DMA address
    pub fn dma_addr(&self) -> u64 {
        self.dma.dma_addr().as_u64()
    }

    /// Get mutable pointer to Input Control Context
    pub fn control_mut(&mut self) -> &mut InputControlContext {
        unsafe { &mut *self.dma.cpu_addr().cast::<InputControlContext>() }
    }

    /// Get mutable pointer to Slot Context
    pub fn slot_mut(&mut self) -> &mut SlotContext {
        unsafe { &mut *((self.dma.cpu_addr() as usize + self.ctx_size) as *mut SlotContext) }
    }

    /// Get mutable pointer to Endpoint Context by DCI (1-31)
    pub fn endpoint_mut(&mut self, dci: u8) -> Option<&mut EndpointContext> {
        if dci == 0 || dci > 31 {
            return None;
        }
        let offset = input_ep_offset(self.ctx_size, dci);
        unsafe { Some(&mut *((self.dma.cpu_addr() as usize + offset) as *mut EndpointContext)) }
    }

    /// Zero all contexts
    pub fn clear(&mut self) {
        unsafe {
            core::ptr::write_bytes(self.dma.cpu_addr(), 0, Self::SIZE);
        }
    }

    /// Write the dword at byte `off` (4-aligned, inside the context)
    fn put_dword(&mut self, off: usize, v: u32) {
        assert!(off + 4 <= Self::SIZE && off.is_multiple_of(4));
        // SAFETY: inside the context's allocation, which `&mut self`
        // holds alone (the controller reads it only during a command)
        unsafe { core::ptr::write_volatile(self.dma.cpu_addr().add(off).cast::<u32>(), v) };
    }
}

/// Offset of endpoint context `dci` in an input context: after the
/// input control and slot contexts (xHCI 6.2.5)
fn input_ep_offset(ctx_size: usize, dci: u8) -> usize {
    ctx_size * (dci as usize + 1)
}

/// Bytes per context from HCCPARAMS1 (Linux CTX_SIZE: CSZ, bit 2)
pub fn ctx_size(hcc_params1: u32) -> usize {
    if hcc_params1 & (1 << 2) != 0 { 64 } else { 32 }
}

/// Output Device Context (also called Device Context)
///
/// Where xHCI writes the current device state.
/// Same layout as Input Context but without Input Control Context.
///
/// Layout (64-byte aligned):
/// - Offset 0x00: Slot Context (32 bytes)
/// - Offset 0x20: Endpoint Context 0 (EP0, 32 bytes)
/// - Offset 0x40: Endpoint Context 1 (32 bytes)
/// - ...
pub struct OutputDeviceContext {
    /// DMA allocation for the context (written by the controller; the
    /// driver never reads it)
    dma: DmaBox,
}

impl OutputDeviceContext {
    /// Size of Output Device Context (32 x 32 bytes = 1024 bytes)
    /// We round up to 4096 for page alignment
    pub const SIZE: usize = 4096;

    /// Create a new Output Device Context
    pub fn new<D: DmaDevice>(dev: &D) -> Option<Self> {
        let dma = DmaBox::alloc(dev, Self::SIZE)?;
        Some(Self { dma })
    }

    /// Get DMA address
    pub fn dma_addr(&self) -> u64 {
        self.dma.dma_addr().as_u64()
    }

    /// Zero all contexts
    pub fn clear(&mut self) {
        unsafe {
            core::ptr::write_bytes(self.dma.cpu_addr(), 0, Self::SIZE);
        }
    }

    /// Dword `i` of endpoint context `dci` (1-31) as the controller
    /// last wrote it, `ctx_size`-byte contexts (0 for a bad DCI)
    fn ep_dword(&self, ctx_size: usize, dci: u8, i: usize) -> u32 {
        if !(1..=31).contains(&dci) {
            return 0;
        }
        self.dword(ctx_size * usize::from(dci) + i * 4)
    }

    /// The dword at byte `off` (< 2048, 4-aligned)
    fn dword(&self, off: usize) -> u32 {
        assert!(off < 2048 && off.is_multiple_of(4));
        // SAFETY: inside the 4 KiB context; the controller's writes are
        // read volatile
        unsafe { core::ptr::read_volatile(self.dma.cpu_addr().add(off).cast::<u32>()) }
    }

    /// Fill `input` for a Configure Endpoint that drops and adds
    /// endpoint `dci` back as the controller has it, which resets its
    /// data toggle or sequence number (Linux
    /// xhci_setup_input_ctx_for_config_ep: xhci_slot_copy,
    /// xhci_endpoint_copy); `input` cleared first
    pub fn copy_for_reset(&self, ctx_size: usize, dci: u8, input: &mut InputContext) {
        input.clear();
        // Slot: dev_info, dev_info2, tt_info, dev_state
        for i in 0..4 {
            input.put_dword(ctx_size + i * 4, self.dword(i * 4));
        }
        // Endpoint: ep_info, ep_info2, deq (2), tx_info
        for i in 0..5 {
            input.put_dword(
                ctx_size * (usize::from(dci) + 1) + i * 4,
                self.ep_dword(ctx_size, dci, i),
            );
        }
        input.control_mut().drop_endpoint(dci);
        input.control_mut().add_endpoint(dci);
        input.control_mut().add_slot();
    }

    /// Copy the controller's current Output Slot Context into `input`'s Slot
    /// Context (clearing `dev_state` in dword 3 as required by xHCI 1.2 §6.2.2
    /// and Linux `xhci_slot_copy` + `slot_ctx->dev_state = 0`).
    pub fn copy_slot_to(&self, ctx_size: usize, input: &mut InputContext) {
        for i in 0..3 {
            input.put_dword(ctx_size + i * 4, self.dword(i * 4));
        }
        input.put_dword(ctx_size + 12, 0);
    }

    /// Endpoint `dci`'s state (Linux GET_EP_CTX_STATE)
    pub fn ep_state(&self, ctx_size: usize, dci: u8) -> u8 {
        (self.ep_dword(ctx_size, dci, 0) & 0x7) as u8
    }

    /// Endpoint `dci`'s TR dequeue pointer with its cycle state in bit 0
    /// (Linux xhci_get_hw_deq)
    pub fn ep_deq(&self, ctx_size: usize, dci: u8) -> u64 {
        let lo = u64::from(self.ep_dword(ctx_size, dci, 2));
        let hi = u64::from(self.ep_dword(ctx_size, dci, 3));
        (hi << 32) | (lo & !0xe)
    }
}

/// Endpoint context states (xHCI 6.2.3, Linux EP_STATE_*)
pub mod ep_ctx_state {
    pub const DISABLED: u8 = 0;
    pub const RUNNING: u8 = 1;
    pub const HALTED: u8 = 2;
    pub const STOPPED: u8 = 3;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_layout() {
        assert_eq!(ctx_size(0), 32);
        assert_eq!(ctx_size(1 << 2), 64);
        // EP0 (DCI 1) follows input control + slot
        assert_eq!(input_ep_offset(32, 1), 0x40);
        assert_eq!(input_ep_offset(64, 1), 0x80);
        // the last endpoint still fits the 4 KiB allocation
        assert!(input_ep_offset(64, 31) + 64 <= InputContext::SIZE);
    }

    #[test]
    fn slot_topology_route_and_tt() {
        let root_hub_port = 2;
        let hub1 = SlotTopology::root_child(root_hub_port);
        assert_eq!(
            (hub1.tier, hub1.route_string, hub1.root_hub_port),
            (1, 0, 2)
        );

        // FS device on port 3 of a HS hub (slot 5) -> sets TT fields
        let fs_dev = hub1
            .hub_child(3, 5, UsbSpeed::High, UsbSpeed::Full)
            .unwrap();
        assert_eq!(fs_dev.tier, 2);
        assert_eq!(fs_dev.route_string, 0x3);
        assert_eq!(fs_dev.root_hub_port, 2);
        assert_eq!((fs_dev.tt_hub_slot, fs_dev.tt_port), (5, 3));

        // Grandchild behind a FS hub behind that HS hub inherits the HS hub TT
        let fs_hub = hub1
            .hub_child(1, 5, UsbSpeed::High, UsbSpeed::Full)
            .unwrap();
        let ls_leaf = fs_hub
            .hub_child(4, 9, UsbSpeed::Full, UsbSpeed::Low)
            .unwrap();
        assert_eq!(ls_leaf.tier, 3);
        assert_eq!(ls_leaf.route_string, 0x41);
        assert_eq!((ls_leaf.tt_hub_slot, ls_leaf.tt_port), (5, 1));

        // HS device behind HS hub does not set TT fields
        let hs_dev = hub1
            .hub_child(2, 5, UsbSpeed::High, UsbSpeed::High)
            .unwrap();
        assert_eq!((hs_dev.tt_hub_slot, hs_dev.tt_port), (0, 0));

        // Tier > 6 rejected
        let mut cur = hub1;
        for p in 1..=5 {
            cur = cur.hub_child(p, p, UsbSpeed::High, UsbSpeed::High).unwrap();
        }
        assert_eq!(cur.tier, 6);
        assert!(
            cur.hub_child(1, 7, UsbSpeed::High, UsbSpeed::High)
                .is_none()
        );
    }
}
