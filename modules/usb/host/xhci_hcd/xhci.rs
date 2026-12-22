//! xHCI USB 3.0 Host Controller Driver (`xhci_hcd.ko`, Linux `drivers/usb/host/xhci.c`).

use crate::context::EpParams;
use hk_usb_abi::{EndpointType, UsbEndpoint, UsbSpeed};

pub const PCI_VENDOR_INTEL: u16 = 0x8086;

/// Typed controller quirk bitflags (Linux `xhci->quirks`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(transparent)]
pub struct XhciQuirks(u32);

impl XhciQuirks {
    pub const EMPTY: Self = Self(0);
    pub const INTEL_HOST: Self = Self(1 << 0);
    pub const SPURIOUS_REBOOT: Self = Self(1 << 1);
    pub const SPURIOUS_WAKEUP: Self = Self(1 << 2);
    pub const NO_SOFT_RETRY: Self = Self(1 << 3);
    pub const SPURIOUS_SUCCESS: Self = Self(1 << 4);
    pub const BROKEN_MSI: Self = Self(1 << 5);

    const ALL: Self = Self(
        Self::INTEL_HOST.0
            | Self::SPURIOUS_REBOOT.0
            | Self::SPURIOUS_WAKEUP.0
            | Self::NO_SOFT_RETRY.0
            | Self::SPURIOUS_SUCCESS.0
            | Self::BROKEN_MSI.0,
    );

    #[inline]
    pub const fn empty() -> Self {
        Self::EMPTY
    }

    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[inline]
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    #[inline]
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }

    pub fn of_ids(vendor: u16, device: u16, hci_version: u16) -> Self {
        let mut q = if hci_version > 0x96 {
            Self::SPURIOUS_SUCCESS
        } else {
            Self::EMPTY
        };
        match (vendor, device) {
            (0x1b6f, 0x7023 | 0x7052) | (0x1022, 0x43b9 | 0x43bb) => {
                q |= Self::NO_SOFT_RETRY;
                return q;
            }
            // Fresco Logic PDK and FL1400 claim MSI but never send one
            (0x1b73, 0x1000 | 0x1400) => {
                q |= Self::BROKEN_MSI;
                return q;
            }
            (0x1b21, 0x1042) => {
                q |= Self::SPURIOUS_SUCCESS;
                return q;
            }
            _ => {}
        }
        if vendor != PCI_VENDOR_INTEL {
            return q;
        }
        q |= Self::INTEL_HOST;
        match device {
            0x1e31 => q |= Self::SPURIOUS_REBOOT,
            0x9c31 | 0x9cb1 => q |= Self::SPURIOUS_REBOOT | Self::SPURIOUS_WAKEUP,
            _ => {}
        }
        q
    }
}

impl core::ops::BitOr for XhciQuirks {
    type Output = Self;
    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for XhciQuirks {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl core::ops::BitAnd for XhciQuirks {
    type Output = Self;
    #[inline]
    fn bitand(self, rhs: Self) -> Self {
        Self(self.0 & rhs.0)
    }
}

impl core::ops::BitAndAssign for XhciQuirks {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl core::ops::Not for XhciQuirks {
    type Output = Self;
    #[inline]
    fn not(self) -> Self {
        Self(!self.0 & Self::ALL.0)
    }
}

pub fn hcs_max_scratchpad(params2: u32) -> u32 {
    (((params2 >> 21) & 0x1f) << 5) | (params2 >> 27)
}

pub fn hcc_dma_mask(params1: u32) -> u64 {
    if params1 & 1 != 0 {
        u64::MAX
    } else {
        u64::from(u32::MAX)
    }
}

fn fls(x: u32) -> i32 {
    32 - x.leading_zeros() as i32
}

pub fn ep_params(ep: &UsbEndpoint, speed: UsbSpeed) -> EpParams {
    let periodic = matches!(
        ep.ep_type,
        EndpointType::Interrupt | EndpointType::Isochronous
    );
    let burst = match speed {
        _ if speed.is_super() => ep.max_burst,
        UsbSpeed::High if periodic => ep.mult(),
        _ => 0,
    };
    let interval = match speed {
        _ if !periodic => 0,
        UsbSpeed::High | UsbSpeed::Super | UsbSpeed::SuperPlus => ep.interval.clamp(1, 16) - 1,
        _ => (fls(u32::from(ep.interval) * 8) - 1).clamp(3, 10) as u8,
    };
    let esit = match speed {
        _ if !periodic => 0,
        _ if speed.is_super() => u32::from(ep.bytes_per_interval),
        _ => u32::from(ep.maxp()) * (u32::from(burst) + 1),
    };
    EpParams {
        max_packet: ep.maxp(),
        burst,
        interval,
        esit,
    }
}

pub mod portsc {
    #[cfg(test)]
    pub const CCS: u32 = 1 << 0;
    pub const PED: u32 = 1 << 1;
    pub const PR: u32 = 1 << 4;
    pub const PP: u32 = 1 << 9;
    pub const CSC: u32 = 1 << 17;
    pub const PEC: u32 = 1 << 18;
    pub const WRC: u32 = 1 << 19;
    pub const OCC: u32 = 1 << 20;
    pub const PRC: u32 = 1 << 21;
    pub const PLC: u32 = 1 << 22;
    pub const CEC: u32 = 1 << 23;
    pub const ALL_CHANGES: u32 = CSC | PEC | WRC | OCC | PRC | PLC | CEC;

    pub fn speed(portsc: u32) -> u8 {
        ((portsc >> 10) & 0xF) as u8
    }

    const RO: u32 = (1 << 0) | (1 << 3) | (0xf << 10) | (1 << 30);
    const RWS: u32 = (0xf << 5) | (1 << 9) | (0x3 << 14) | (0x7 << 25);

    pub fn to_neutral(portsc: u32) -> u32 {
        portsc & (RO | RWS)
    }
}

#[cfg(not(test))]
pub mod imp {
    use alloc::boxed::Box;
    use alloc::collections::VecDeque;
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::ffi::c_void;
    use core::mem::offset_of;
    use core::sync::atomic::{AtomicPtr, AtomicU8, AtomicU64, Ordering, fence};

    use hk_mod::dev::DeviceRef;
    use hk_mod::dma::{DmaAddr, DmaBox, DmaRing, FRAME_SIZE, IoMem, IoRemap};
    use hk_mod::drv_abi::{HkDevice, HkDriverOps};
    use hk_mod::err::{EIO, ENODEV, ENOMEM, ModResult};
    use hk_mod::pci::{PCI_IRQ_LEGACY, PCI_IRQ_MSI, PCI_IRQ_MSIX, PciDev, PciIrq};
    use hk_mod::sync::{Completion, IrqSpinlock, SleepMutex, SpinLock, poll_timeout, udelay};
    use hk_mod::work::DelayedWork;
    use hk_mod::{try_arc, try_box};
    use hk_usb_abi::{
        EndpointType, HkUsbHcd, HkUsbHcdOps, HkUsbRootHub, HkUsbUrb, HkUsbUrbReq, SlotTopology,
        UsbEndpoint, UsbError, UsbSpeed, hk_usb_hcd_alloc, hk_usb_hcd_put, hk_usb_hcd_remove,
        hk_usb_register_root_hub, hk_usb_unregister_root_hub, hk_usb_urb_put,
    };

    use super::{XhciQuirks, ep_params, hcc_dma_mask, hcs_max_scratchpad, portsc};
    use crate::context::{
        EpParams, InputContext, OutputDeviceContext, SlotContext, ctx_size, endpoint_to_dci,
    };
    use crate::ext_caps::{Mmio, parse_supported_protocols};
    use crate::transfer::{CompletionCode, TdSpan, TransferRing, Trb};
    use crate::xhci_ring::imp::kill_ep_tds;

    pub const XHCI_MAX_HALT_US: u64 = 32_000;
    const XHCI_RESET_LONG_US: u64 = 10_000_000;
    pub const XHCI_RESET_SHORT_US: u64 = 250_000;
    const PORT_RESET_US: u64 = 800_000;
    pub const XHCI_IRQS: u32 = (1 << 2) | (1 << 3) | (1 << 10);

    pub(crate) fn poll_until(
        timeout_us: u64,
        step_us: u64,
        mut cond: impl FnMut() -> bool,
    ) -> bool {
        poll_timeout(&mut cond, |&v| v, step_us, timeout_us).is_ok()
    }

    macro_rules! xhci_trace {
        ($idx:expr, $($arg:tt)*) => {
            $crate::ko::emit_trace($idx, format_args!($($arg)*))
        };
    }
    pub(crate) use xhci_trace;

    pub mod usbcmd {
        pub const RUN_STOP: u32 = 1 << 0;
        pub const HCRST: u32 = 1 << 1;
        pub const INTE: u32 = 1 << 2;
    }

    pub mod usbsts {
        pub const HCH: u32 = 1 << 0;
        pub const HSE: u32 = 1 << 2;
        pub const EINT: u32 = 1 << 3;
        pub const CNR: u32 = 1 << 11;
        pub const HCE: u32 = 1 << 12;
    }

    pub mod op {
        pub const USBCMD: usize = 0x00;
        pub const USBSTS: usize = 0x04;
        pub const PAGESIZE: usize = 0x08;
        pub const CRCR: usize = 0x18;
        pub const DCBAAP: usize = 0x30;
        pub const CONFIG: usize = 0x38;
    }

    pub mod ir {
        pub const IMAN: usize = 0x20;
        pub const ERSTSZ: usize = 0x28;
        pub const ERSTBA: usize = 0x30;
        pub const ERDP: usize = 0x38;
        pub const IMAN_IP: u32 = 1 << 0;
        pub const IMAN_IE: u32 = 1 << 1;
        pub const ERDP_EHB: u64 = 1 << 3;
    }

    pub mod trb_type {
        pub const ENABLE_SLOT: u8 = 9;
        pub const DISABLE_SLOT: u8 = 10;
        pub const ADDRESS_DEVICE: u8 = 11;
        pub const CONFIGURE_ENDPOINT: u8 = 12;
        pub const EVALUATE_CONTEXT: u8 = 13;
        pub const RESET_ENDPOINT: u8 = 14;
        pub const STOP_ENDPOINT: u8 = 15;
        pub const SET_TR_DEQUEUE: u8 = 16;
        pub const CMD_NOOP: u8 = 23;
        pub const TRANSFER_EVENT: u8 = 32;
        pub const COMMAND_COMPLETION: u8 = 33;
        pub const PORT_STATUS_CHANGE: u8 = 34;
    }

    pub mod xhc_state {
        pub const DYING: u32 = 1 << 0;
        pub const HALTED: u32 = 1 << 1;
        pub const REMOVING: u32 = 1 << 2;
    }

    pub mod ep_state {
        pub const SET_DEQ_PENDING: u32 = 1 << 0;
        pub const EP_HALTED: u32 = 1 << 1;
        pub const EP_STOP_CMD_PENDING: u32 = 1 << 2;
        pub const EP_HARD_CLEAR_TOGGLE: u32 = 1 << 3;
        pub const EP_SOFT_CLEAR_TOGGLE: u32 = 1 << 4;
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum CmdRingState {
        Running,
        Aborted,
        Stopped,
    }

    pub struct CommandRing {
        ring: DmaRing<Trb>,
        enqueue: usize,
        dequeue: usize,
        cycle: bool,
    }

    impl CommandRing {
        const SIZE: usize = 64;

        fn new(dma_mask: u64) -> Result<Self, UsbError> {
            let ring =
                DmaRing::<Trb>::alloc(dma_mask, Self::SIZE, false).ok_or(UsbError::NoResources)?;
            let mut link = Trb::link(ring.dma_addr().raw(), true);
            link.set_cycle(true);
            ring.write(Self::SIZE - 1, link);
            Ok(Self {
                ring,
                enqueue: 0,
                dequeue: 0,
                cycle: true,
            })
        }

        fn dma_addr(&self) -> DmaAddr {
            self.ring.dma_addr()
        }

        fn dma_of(&self, i: usize) -> u64 {
            self.ring
                .dma_addr_of(i)
                .expect("command ring index in bounds")
                .raw()
        }

        pub fn has_room(&self) -> bool {
            let used = (self.enqueue + Self::SIZE - 1 - self.dequeue) % (Self::SIZE - 1);
            used < Self::SIZE - 2
        }

        pub fn enqueue(&mut self, mut trb: Trb) -> u64 {
            let i = self.enqueue;
            trb.set_cycle(self.cycle);
            // Write parameter and status before control (which carries the cycle bit).
            self.ring
                .write_field(i, offset_of!(Trb, parameter), trb.parameter);
            self.ring
                .write_field(i, offset_of!(Trb, status), trb.status);
            self.ring.sync_for_device();
            self.ring
                .write_field(i, offset_of!(Trb, control), trb.control);
            self.ring.sync_for_device();
            self.enqueue += 1;
            if self.enqueue == Self::SIZE - 1 {
                self.enqueue = 0;
                let mut l = self.ring.read(Self::SIZE - 1);
                l.set_cycle(self.cycle);
                self.ring.write(Self::SIZE - 1, l);
                self.cycle = !self.cycle;
            }
            self.dma_of(i)
        }

        pub fn dequeue_trb(&self) -> (Trb, u64) {
            let t = self.ring.read(self.dequeue);
            (t, self.dma_of(self.dequeue))
        }

        pub fn inc_deq(&mut self) {
            self.dequeue = (self.dequeue + 1) % (Self::SIZE - 1);
        }

        pub fn is_empty(&self) -> bool {
            self.enqueue == self.dequeue
        }

        pub fn next_dma(&self) -> u64 {
            self.dma_of((self.dequeue + 1) % (Self::SIZE - 1))
        }

        pub fn noop_at(&mut self, dma: u64) {
            let Some(i) = self.ring.index_of_raw(dma).filter(|&i| i < Self::SIZE - 1) else {
                return;
            };
            let cycle: u32 = self.ring.read_field::<u32>(i, offset_of!(Trb, control)) & 1;
            let mut t = Trb::new();
            t.set_type(trb_type::CMD_NOOP);
            t.control |= cycle;
            self.ring.write(i, t);
        }
    }

    #[derive(Clone, Copy, Default)]
    #[repr(C, align(16))]
    struct ErstEntry {
        ring_segment_base: u64,
        ring_segment_size: u16,
        _reserved: [u8; 6],
    }

    const _: () = assert!(core::mem::size_of::<ErstEntry>() == 16);

    hk_mod::pod!(ErstEntry {
        ring_segment_base,
        ring_segment_size,
        _reserved,
    });

    pub struct EventRing {
        ring: DmaRing<Trb>,
        erst: DmaRing<ErstEntry>,
        dequeue: usize,
        cycle: bool,
    }

    impl EventRing {
        const SIZE: usize = 64;

        fn new(dma_mask: u64) -> Result<Self, UsbError> {
            let ring =
                DmaRing::<Trb>::alloc(dma_mask, Self::SIZE, false).ok_or(UsbError::NoResources)?;
            let erst =
                DmaRing::<ErstEntry>::alloc(dma_mask, 1, false).ok_or(UsbError::NoResources)?;
            erst.write(
                0,
                ErstEntry {
                    ring_segment_base: ring.dma_addr().raw(),
                    ring_segment_size: Self::SIZE as u16,
                    _reserved: [0; 6],
                },
            );
            Ok(Self {
                ring,
                erst,
                dequeue: 0,
                cycle: true,
            })
        }

        fn dma_addr(&self) -> DmaAddr {
            self.ring.dma_addr()
        }

        fn erst_dma(&self) -> DmaAddr {
            self.erst.dma_addr()
        }

        pub fn dequeue(&mut self) -> Option<Trb> {
            let control: u32 = self.ring.read_field(self.dequeue, offset_of!(Trb, control));
            if (control & 1 != 0) != self.cycle {
                return None;
            }
            self.ring.sync_for_cpu();
            let trb = self.ring.read(self.dequeue);
            self.dequeue += 1;
            if self.dequeue >= Self::SIZE {
                self.dequeue = 0;
                self.cycle = !self.cycle;
            }
            Some(trb)
        }

        pub fn dequeue_dma(&self) -> DmaAddr {
            self.ring
                .dma_addr_of(self.dequeue)
                .expect("event ring dequeue index in bounds")
        }
    }

    const OP_PORTS: usize = 0x400;
    const PORT_STRIDE: usize = 0x10;
    const RT_IR0_END: usize = 0x40;

    #[derive(Clone, Copy)]
    pub struct Regs {
        cap: IoMem,
        pub op: IoMem,
        port: IoMem,
        db: IoMem,
        pub rt: IoMem,
    }

    impl Regs {
        fn map(bar: IoMem) -> Option<Self> {
            let caplen = (bar.try_read32(0)? & 0xff) as usize;
            if caplen < 0x20 || !caplen.is_multiple_of(4) {
                return None;
            }
            let cap = bar.sub(0, caplen)?;
            let hcs1 = cap.read32(0x04);
            let slots = (hcs1 & 0xff) as usize;
            let ports = (hcs1 >> 24) as usize;
            let op = bar.sub(caplen, OP_PORTS + ports * PORT_STRIDE)?;
            let port = op.sub(OP_PORTS, ports * PORT_STRIDE)?;
            let db = bar.sub((cap.read32(0x14) & !0x3) as usize, (slots + 1) * 4)?;
            let rt = bar.sub((cap.read32(0x18) & !0x1f) as usize, RT_IR0_END)?;
            Some(Self {
                cap,
                op,
                port,
                db,
                rt,
            })
        }
    }

    struct XhciMem {
        _mmio: IoRemap,
        _scratchpad_array: Option<DmaRing<u64>>,
        _scratchpad_bufs: Vec<DmaBox>,
    }

    pub struct XhciCommand {
        pub trb: Trb,
        pub trb_dma: AtomicU64,
        pub status: AtomicU8,
        pub slot_id: AtomicU8,
        pub deadline: AtomicU64,
        pub completion: Option<Completion>,
    }

    impl XhciCommand {
        pub fn try_new_wait(trb: Trb) -> Result<Self, UsbError> {
            let comp = Completion::try_new().map_err(|_| UsbError::NoResources)?;
            Ok(Self {
                trb,
                trb_dma: AtomicU64::new(0),
                status: AtomicU8::new(0),
                slot_id: AtomicU8::new(0),
                deadline: AtomicU64::new(0),
                completion: Some(comp),
            })
        }

        pub fn new_nowait(trb: Trb) -> Self {
            Self {
                trb,
                trb_dma: AtomicU64::new(0),
                status: AtomicU8::new(0),
                slot_id: AtomicU8::new(0),
                deadline: AtomicU64::new(0),
                completion: None,
            }
        }

        pub fn ty(&self) -> u8 {
            self.trb.get_type()
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum TdCancel {
        None,
        Dirty,
        Halted,
        ClearingCache,
        Cleared,
    }

    pub struct Td {
        pub urb: *mut HkUsbUrb,
        pub slot_id: u8,
        pub ep_addr: u8,
        pub ep_type: EndpointType,
        pub requested: usize,
        pub actual_length: usize,
        pub span: TdSpan,
        pub cancel: TdCancel,
        pub status: Result<(), UsbError>,
        pub urb_length_set: bool,
    }

    // SAFETY: `urb` is an owned `*mut HkUsbUrb` (`Arc<Urb>`) synchronized under `Xhci.lock`.
    unsafe impl Send for Td {}

    impl Drop for Td {
        fn drop(&mut self) {
            if !self.urb.is_null() {
                // SAFETY: failsafe release if `td_cleanup` wasn't called.
                unsafe { hk_usb_urb_put(self.urb) };
            }
        }
    }

    impl Td {
        pub fn on_ring(&self) -> bool {
            matches!(
                self.cancel,
                TdCancel::None | TdCancel::Dirty | TdCancel::Halted
            )
        }
    }

    const MAX_TDS: usize = TransferRing::SEG_TRBS;

    pub struct VirtEp {
        pub ring: Option<TransferRing>,
        pub tds: VecDeque<Td>,
        pub ep_state: u32,
        pub queued_deq: Option<usize>,
        pub maxp: u16,
        pub stop_time: u64,
        pub err_count: u32,
        pub old_cc: u8,
    }

    impl VirtEp {
        const fn new() -> Self {
            Self {
                ring: None,
                tds: VecDeque::new(),
                ep_state: 0,
                queued_deq: None,
                maxp: 0,
                stop_time: 0,
                err_count: 0,
                old_cc: 0,
            }
        }

        fn with_ring(ring: TransferRing, maxp: u16) -> Result<Self, UsbError> {
            let mut tds = VecDeque::new();
            tds.try_reserve_exact(MAX_TDS)
                .map_err(|_| UsbError::NoResources)?;
            Ok(Self {
                ring: Some(ring),
                tds,
                ep_state: 0,
                queued_deq: None,
                maxp,
                stop_time: 0,
                err_count: 0,
                old_cc: 0,
            })
        }
    }

    pub struct VirtDev {
        pub out_ctx: OutputDeviceContext,
        in_ctx: InputContext,
        pub eps: Vec<VirtEp>,
        speed: UsbSpeed,
        topo: SlotTopology,
        hub_info: Option<(u8, u8, bool)>,
    }

    pub struct RhNotify {
        cb: unsafe extern "C" fn(*mut c_void),
        ctx: *mut c_void,
        drop_cb: Option<unsafe extern "C" fn(*mut c_void)>,
    }

    // SAFETY: `usbcore` warrants callback + `ctx` are IRQ-safe (`Send + Sync`).
    unsafe impl Send for RhNotify {}
    // SAFETY: same as Send.
    unsafe impl Sync for RhNotify {}

    impl RhNotify {
        pub fn call(&self) {
            // SAFETY: registered by `usbcore` until `unregister_rh_notify`.
            unsafe { (self.cb)(self.ctx) };
        }
    }

    impl Drop for RhNotify {
        fn drop(&mut self) {
            if let Some(f) = self.drop_cb {
                // SAFETY: matches `ctx`.
                unsafe { f(self.ctx) };
            }
        }
    }

    pub struct XhciState {
        pub xhc_state: u32,
        pub cmd_ring: CommandRing,
        pub cmd_ring_state: CmdRingState,
        pub cmd_list: VecDeque<Arc<XhciCommand>>,
        pub event_ring: EventRing,
        pub devs: Vec<Option<Box<VirtDev>>>,
        pub rh_notify: [Option<RhNotify>; 2],
    }

    impl XhciState {
        pub fn dev(&mut self, slot: u8) -> Option<&mut VirtDev> {
            self.devs.get_mut(usize::from(slot))?.as_deref_mut()
        }

        pub fn ep(&mut self, slot: u8, dci: u8) -> Option<&mut VirtEp> {
            let i = usize::from(dci).checked_sub(1)?;
            self.dev(slot)?.eps.get_mut(i)
        }
    }

    pub struct Xhci {
        pci_dev_ref: DeviceRef,
        pub dma_mask: u64,
        pub regs: Regs,
        pub quirks: XhciQuirks,
        pub hci_version: u16,
        max_slots: u8,
        pub usb2_ports: Vec<u8>,
        pub usb3_ports: Vec<u8>,
        pub ctx_size: usize,
        dcbaa: DmaRing<u64>,
        #[expect(
            dead_code,
            reason = "owns MMIO mapping and scratchpad DMA allocations, freed on drop"
        )]
        mem: XhciMem,
        /// Lock class 0: taken in IRQ handler, URB submission, and command queueing.
        pub lock: IrqSpinlock<Box<XhciState>>,
        /// Serializes slot/context commands (`mutex` -> `lock`).
        mutex: SleepMutex<()>,
        cmd_timer: AtomicPtr<DelayedWork>,
        pub cmd_ring_stop: Completion,
    }

    impl Drop for Xhci {
        fn drop(&mut self) {
            let p = self.cmd_timer.swap(core::ptr::null_mut(), Ordering::AcqRel);
            if !p.is_null() {
                // SAFETY: `p` came from `Box::into_raw` in `start`.
                unsafe { drop(Box::from_raw(p)) };
            }
        }
    }

    impl Xhci {
        pub fn pci_dev(&self) -> PciDev {
            // SAFETY: `self.pci_dev_ref` keeps the PCI `Device` alive.
            unsafe { PciDev::from_raw(self.pci_dev_ref.as_ptr()) }
        }

        pub fn cmd_timer_ref(&self) -> Option<&DelayedWork> {
            let p = self.cmd_timer.load(Ordering::Acquire);
            if p.is_null() {
                None
            } else {
                // SAFETY: stays allocated until `Xhci::drop`.
                Some(unsafe { &*p })
            }
        }

        #[inline(never)]
        fn setup(pci_dev_ref: DeviceRef, mmio_base: u64) -> Result<Arc<Self>, UsbError> {
            // SAFETY: `pci_dev_ref` is live.
            let pci_dev = unsafe { PciDev::from_raw(pci_dev_ref.as_ptr()) };
            let bar_size = pci_dev.bar_size(0) as usize;
            // SAFETY: BAR0 of this xHCI PCI device.
            let mmio = unsafe { IoRemap::new(mmio_base, bar_size) }.ok_or_else(|| {
                hk_mod::printkln!("xHCI: Failed to ioremap MMIO region");
                UsbError::NoResources
            })?;
            let bar = mmio.as_iomem();
            let Some(hcsparams1) = bar.try_read32(0x04) else {
                return Err(UsbError::NoResources);
            };
            let max_ports = ((hcsparams1 >> 24) & 0xFF) as u8;
            let (usb2_ports, usb3_ports) = {
                struct BarMmio<'a>(&'a IoMem);
                impl Mmio for BarMmio<'_> {
                    fn read32(&self, off: u32) -> u32 {
                        self.0.try_read32(off as usize).unwrap_or(!0)
                    }
                    fn write32(&self, off: u32, val: u32) {
                        self.0.try_write32(off as usize, val);
                    }
                    fn len(&self) -> u32 {
                        self.0.len().min(u32::MAX as usize) as u32
                    }
                }
                parse_supported_protocols(&BarMmio(&bar), max_ports)
            };
            let Some(regs) = Regs::map(bar) else {
                hk_mod::printkln!(
                    "xHCI: register offsets outside the {:#x}-byte BAR0",
                    bar_size
                );
                return Err(UsbError::NoResources);
            };
            let hciversion = (regs.cap.read32(0) >> 16) as u16;
            let hcsparams1 = regs.cap.read32(0x04);
            let hccparams1 = regs.cap.read32(0x10);
            let max_slots = (hcsparams1 & 0xFF) as u8;
            let csz = ctx_size(hccparams1);
            let dma_mask = hcc_dma_mask(hccparams1);
            hk_mod::printkln!(
                "xHCI: version={:x}.{:x}, max_slots={}, max_ports={}, context={} bytes",
                (hciversion >> 8) & 0xFF,
                hciversion & 0xFF,
                max_slots,
                max_ports,
                csz
            );

            let mut devs = Vec::new();
            devs.try_reserve_exact(usize::from(max_slots) + 1)
                .map_err(|_| UsbError::NoResources)?;
            devs.resize_with(usize::from(max_slots) + 1, || None);
            let mut cmd_list = VecDeque::new();
            cmd_list
                .try_reserve_exact(CommandRing::SIZE)
                .map_err(|_| UsbError::NoResources)?;
            let quirks = XhciQuirks::of_ids(pci_dev.vendor_id(), pci_dev.device_id(), hciversion);
            halt_regs(&regs)?;
            reset_regs(&regs, quirks, XHCI_RESET_LONG_US)?;
            let dcbaa = DmaRing::<u64>::alloc(dma_mask, usize::from(max_slots) + 1, false)
                .ok_or(UsbError::NoResources)?;
            let (scratchpad_array, scratchpad_bufs) = alloc_scratchpads(&regs, dma_mask, &dcbaa)?;
            let cmd_ring = CommandRing::new(dma_mask)?;
            let event_ring = EventRing::new(dma_mask)?;
            let mem = XhciMem {
                _mmio: mmio,
                _scratchpad_array: scratchpad_array,
                _scratchpad_bufs: scratchpad_bufs,
            };

            let state = try_box(XhciState {
                xhc_state: 0,
                cmd_ring,
                cmd_ring_state: CmdRingState::Running,
                cmd_list,
                event_ring,
                devs,
                rh_notify: [None, None],
            })
            .map_err(|_| UsbError::NoResources)?;
            let lock = IrqSpinlock::try_new(state, 0).map_err(|_| UsbError::NoResources)?;
            let mutex = SleepMutex::try_new((), 0).map_err(|_| UsbError::NoResources)?;
            let cmd_ring_stop = Completion::try_new().map_err(|_| UsbError::NoResources)?;

            let x = try_arc(Self {
                pci_dev_ref,
                dma_mask,
                regs,
                quirks,
                hci_version: hciversion,
                max_slots,
                usb2_ports,
                usb3_ports,
                ctx_size: csz,
                dcbaa,
                mem,
                lock,
                mutex,
                cmd_timer: AtomicPtr::new(core::ptr::null_mut()),
                cmd_ring_stop,
            })
            .map_err(|_| UsbError::NoResources)?;
            x.configure();
            Ok(x)
        }

        pub fn read_op(&self, offset: usize) -> u32 {
            self.regs.op.read32(offset)
        }

        pub fn write_op(&self, offset: usize, value: u32) {
            self.regs.op.write32(offset, value);
        }

        fn port_off(port: u8, offset: usize) -> Option<usize> {
            Some(usize::from(port).checked_sub(1)? * PORT_STRIDE + offset)
        }

        pub fn read_port(&self, port: u8, offset: usize) -> u32 {
            Self::port_off(port, offset)
                .and_then(|o| self.regs.port.try_read32(o))
                .unwrap_or(!0)
        }

        pub fn write_port(&self, port: u8, offset: usize, value: u32) {
            if let Some(o) = Self::port_off(port, offset) {
                self.regs.port.try_write32(o, value);
            }
        }

        pub fn ring_doorbell(&self, slot: u8, target: u8) {
            fence(Ordering::Release);
            self.regs
                .db
                .try_write32(usize::from(slot) * 4, u32::from(target));
        }

        fn configure(&self) {
            self.write_op(op::CONFIG, u32::from(self.max_slots));
            let dcbaa_dma = self.dcbaa.dma_addr().raw();
            self.write_op(op::DCBAAP, (dcbaa_dma & 0xFFFF_FFFF) as u32);
            self.write_op(op::DCBAAP + 4, (dcbaa_dma >> 32) as u32);
            let st = self.lock.lock();
            let crcr = st.cmd_ring.dma_addr().raw() | 1;
            self.write_op(op::CRCR, (crcr & 0xFFFF_FFFF) as u32);
            self.write_op(op::CRCR + 4, (crcr >> 32) as u32);
            self.regs.rt.write32(ir::ERSTSZ, 1);
            self.regs
                .rt
                .write64(ir::ERDP, st.event_ring.dma_addr().raw());
            self.regs
                .rt
                .write64(ir::ERSTBA, st.event_ring.erst_dma().raw());
        }

        fn start(self: &Arc<Self>) -> Result<PciIrq, UsbError> {
            let weak = Arc::downgrade(self);
            let dw = DelayedWork::try_new(move || {
                if let Some(x) = weak.upgrade() {
                    x.handle_command_timeout();
                }
            })
            .map_err(|_| UsbError::NoResources)?;
            let dw_raw = Box::into_raw(try_box(dw).map_err(|_| UsbError::NoResources)?);
            self.cmd_timer.store(dw_raw, Ordering::Release);

            let x_irq = self.clone();
            // Linux xhci_try_enable_msi
            let tries: &[u32] = if self.quirks.contains(XhciQuirks::BROKEN_MSI) {
                &[PCI_IRQ_LEGACY]
            } else {
                &[PCI_IRQ_MSIX | PCI_IRQ_MSI, PCI_IRQ_LEGACY]
            };
            let irq = self
                .pci_dev()
                .request_one_irq(tries, move |_irq| x_irq.xhci_irq())
                .map_err(|e| {
                    hk_mod::printkln!("xHCI: no IRQ ({e})");
                    UsbError::NoDevice
                })?;
            hk_mod::printkln!(
                "xHCI: {} IRQ {} ({:?})",
                self.pci_dev().bus_id(),
                irq.irq().unwrap_or(0),
                irq.mode()
            );

            let iman = self.regs.rt.read32(ir::IMAN);
            self.regs.rt.write32(ir::IMAN, iman | ir::IMAN_IE);
            let cmd = self.read_op(op::USBCMD);
            self.write_op(op::USBCMD, cmd | usbcmd::INTE | usbcmd::RUN_STOP);
            let running = || self.read_op(op::USBSTS) & usbsts::HCH == 0;
            if !poll_until(XHCI_MAX_HALT_US, 10, running) {
                hk_mod::printkln!("xHCI: Timeout waiting for start");
                return Err(UsbError::Timeout);
            }
            Ok(irq)
        }

        pub fn halt(&self) -> Result<(), UsbError> {
            halt_regs(&self.regs)
        }

        pub fn stop(&self) {
            let nslots = self.lock.lock().devs.len();
            for slot in 1..nslots {
                if self.lock.lock().devs[slot].is_some() {
                    self.free_dev(slot as u8);
                }
            }
            let mut st = self.lock.lock();
            st.xhc_state |= xhc_state::HALTED | xhc_state::REMOVING;
            st.cmd_ring_state = CmdRingState::Stopped;
            let _ = self.halt();
            let _ = reset_regs(&self.regs, self.quirks, XHCI_RESET_SHORT_US);
            self.hc_died(&mut st);
            let old_notify = core::mem::take(&mut st.rh_notify);
            drop(st);
            drop(old_notify);
            if let Some(t) = self.cmd_timer_ref() {
                t.cancel_system();
            }
        }

        fn shutdown_hc(&self) {
            let spurious_wakeup = self.quirks.contains(XhciQuirks::SPURIOUS_WAKEUP);
            if self.quirks.contains(XhciQuirks::SPURIOUS_REBOOT) {
                // Intel Panther/Lynx Point quirk (Linux `usb_disable_xhci_ports`):
                // route switchable SuperSpeed/USB2 ports back to EHCI on shutdown.
                const USB_INTEL_XUSB2PR: u8 = 0xD0;
                const USB_INTEL_USB3_PSSEN: u8 = 0xD8;
                let pci = self.pci_dev();
                pci.cfg_write32(USB_INTEL_USB3_PSSEN, 0);
                pci.cfg_write32(USB_INTEL_XUSB2PR, 0);
            }
            let mut st = self.lock.lock();
            st.xhc_state |= xhc_state::HALTED;
            let _ = self.halt();
            if spurious_wakeup {
                let _ = reset_regs(&self.regs, self.quirks, XHCI_RESET_SHORT_US);
            }
            drop(st);
            if spurious_wakeup {
                self.pci_dev().set_power_d3hot();
            }
        }

        fn command(&self, trb: Trb, what: &str) -> Result<Arc<XhciCommand>, UsbError> {
            let cmd =
                try_arc(XhciCommand::try_new_wait(trb)?).map_err(|_| UsbError::NoResources)?;
            {
                let mut st = self.lock.lock();
                self.queue_command(&mut st, cmd.clone())?;
            }
            if let Some(ref c) = cmd.completion {
                c.wait();
            }
            let cc = cmd.status.load(Ordering::Acquire);
            if cc != CompletionCode::SUCCESS {
                hk_mod::printkln!("xHCI: {} failed with code {}", what, cc);
                return Err(UsbError::TransferError(cc));
            }
            Ok(cmd)
        }

        fn enable_slot(&self) -> Result<u8, UsbError> {
            let cmd = self.command(slot_trb(trb_type::ENABLE_SLOT, 0, 0, 0), "Enable Slot")?;
            let slot_id = cmd.slot_id.load(Ordering::Acquire);
            if slot_id == 0 || slot_id > self.max_slots {
                return Err(UsbError::NoResources);
            }
            hk_mod::printkln!("xHCI: Enabled slot {}", slot_id);
            Ok(slot_id)
        }

        pub fn reset_port(&self, port: u8) -> Result<UsbSpeed, UsbError> {
            {
                let _st = self.lock.lock();
                let ps = self.read_port(port, 0);
                self.write_port(port, 0, portsc::to_neutral(ps) | portsc::PR);
            }
            let mut ps = 0;
            let done = || {
                ps = self.read_port(port, 0);
                ps & portsc::PR == 0 && ps & portsc::PED != 0
            };
            if !poll_until(PORT_RESET_US, 100, done) {
                return Err(UsbError::Timeout);
            }
            let speed_val = {
                let _st = self.lock.lock();
                let ps = self.read_port(port, 0);
                self.write_port(
                    port,
                    0,
                    portsc::to_neutral(ps) | portsc::CSC | portsc::PRC | portsc::WRC,
                );
                portsc::speed(ps)
            };
            UsbSpeed::from_xhci_speed(speed_val).ok_or(UsbError::NoDevice)
        }

        fn address_device(
            &self,
            slot_id: u8,
            topo: &SlotTopology,
            speed: UsbSpeed,
        ) -> Result<(), UsbError> {
            let out_ctx = OutputDeviceContext::new(self.dma_mask).ok_or(UsbError::NoResources)?;
            let mut in_ctx =
                InputContext::new(self.dma_mask, self.ctx_size).ok_or(UsbError::NoResources)?;
            let ep0_ring = TransferRing::new(self.dma_mask).ok_or(UsbError::NoResources)?;
            in_ctx.clear();
            in_ctx.with_control(|ctrl| {
                ctrl.add_slot();
                ctrl.add_endpoint(1);
            });
            in_ctx.with_slot(|slot| fill_slot(slot, speed, topo, None, 1));
            let max_packet = speed.default_max_packet_size();
            let ep0_dma = ep0_ring.dma_addr();
            in_ctx
                .with_endpoint(1, |ep| ep.configure_control(max_packet, ep0_dma))
                .ok_or(UsbError::NoResources)?;
            let in_addr = in_ctx.dma_addr();
            let out_addr = out_ctx.dma_addr();
            let mut eps = Vec::new();
            eps.try_reserve_exact(31)
                .map_err(|_| UsbError::NoResources)?;
            eps.push(VirtEp::with_ring(ep0_ring, max_packet)?);
            eps.resize_with(31, VirtEp::new);
            let dev = try_box(VirtDev {
                out_ctx,
                in_ctx,
                eps,
                speed,
                topo: *topo,
                hub_info: None,
            })
            .map_err(|_| UsbError::NoResources)?;
            {
                let mut st = self.lock.lock();
                let s = st
                    .devs
                    .get_mut(usize::from(slot_id))
                    .ok_or(UsbError::NoDevice)?;
                *s = Some(dev);
                self.dcbaa.write(usize::from(slot_id), out_addr);
            }
            fence(Ordering::SeqCst);
            self.command(
                slot_trb(trb_type::ADDRESS_DEVICE, slot_id, 0, in_addr),
                "Address Device",
            )?;
            hk_mod::printkln!("xHCI: Device slot {} addressed", slot_id);
            Ok(())
        }

        fn fill_input_ctx(
            &self,
            slot_id: u8,
            f: impl FnOnce(&mut VirtDev) -> Result<(), UsbError>,
        ) -> Result<u64, UsbError> {
            let mut st = self.lock.lock();
            let dev = st.dev(slot_id).ok_or(UsbError::NoDevice)?;
            dev.in_ctx.clear();
            f(dev)?;
            Ok(dev.in_ctx.dma_addr())
        }

        pub fn enable_address_device(
            &self,
            topo: &SlotTopology,
            speed: UsbSpeed,
        ) -> Result<u8, UsbError> {
            let _m = self.mutex.lock();
            let slot = self.enable_slot()?;
            if let Err(e) = self.address_device(slot, topo, speed) {
                drop(_m);
                self.free_dev(slot);
                return Err(e);
            }
            Ok(slot)
        }

        pub fn evaluate_ep0(&self, slot_id: u8, mps: u16) -> Result<(), UsbError> {
            let _m = self.mutex.lock();
            let addr = self.fill_input_ctx(slot_id, |dev| {
                let ring = dev.eps[0]
                    .ring
                    .as_ref()
                    .ok_or(UsbError::NoDevice)?
                    .dma_addr();
                dev.eps[0].maxp = mps;
                dev.in_ctx.with_control(|ctrl| ctrl.add_endpoint(1));
                dev.in_ctx
                    .with_endpoint(1, |ep| ep.configure_control(mps, ring))
                    .ok_or(UsbError::NoResources)?;
                Ok(())
            })?;
            self.command(
                slot_trb(trb_type::EVALUATE_CONTEXT, slot_id, 0, addr),
                "Evaluate Context",
            )
            .map(|_| ())
        }

        pub fn configure_endpoints(
            &self,
            slot_id: u8,
            eps: &[UsbEndpoint],
        ) -> Result<(), UsbError> {
            let _m = self.mutex.lock();
            let speed = self
                .lock
                .lock()
                .dev(slot_id)
                .ok_or(UsbError::NoDevice)?
                .speed;
            let mut add = Vec::new();
            for ep in eps {
                let Some(ty) = ep_ctx_type(ep) else {
                    hk_mod::printkln!(
                        "xHCI: slot {} endpoint {:#04x}: {:?} unsupported",
                        slot_id,
                        ep.address,
                        ep.ep_type
                    );
                    continue;
                };
                let dci = endpoint_to_dci(ep.address);
                let taken = self
                    .lock
                    .lock()
                    .ep(slot_id, dci)
                    .is_some_and(|e| e.ring.is_some());
                if dci <= 1 || taken || add.iter().any(|a: &(u8, u8, EpParams, VirtEp)| a.0 == dci)
                {
                    continue;
                }
                let ring = TransferRing::new(self.dma_mask).ok_or(UsbError::NoResources)?;
                add.push((
                    dci,
                    ty,
                    ep_params(ep, speed),
                    VirtEp::with_ring(ring, ep.maxp())?,
                ));
            }
            if add.is_empty() {
                return Ok(());
            }
            let addr = self.fill_input_ctx(slot_id, |dev| {
                let ctx = &mut dev.in_ctx;
                ctx.with_control(|ctrl| ctrl.add_slot());
                let mut last = 1;
                for (dci, ty, p, vep) in &add {
                    let ring = vep.ring.as_ref().ok_or(UsbError::NoResources)?.dma_addr();
                    ctx.with_control(|ctrl| ctrl.add_endpoint(*dci));
                    ctx.with_endpoint(*dci, |ep| ep.configure(*ty, p, ring))
                        .ok_or(UsbError::NoResources)?;
                    last = last.max(*dci);
                }
                ctx.with_slot(|slot| fill_slot(slot, dev.speed, &dev.topo, dev.hub_info, last));
                Ok(())
            })?;
            self.command(
                slot_trb(trb_type::CONFIGURE_ENDPOINT, slot_id, 0, addr),
                "Configure Endpoint",
            )?;
            let mut st = self.lock.lock();
            for (dci, _, _, vep) in add {
                if let Some(e) = st.ep(slot_id, dci) {
                    *e = vep;
                }
            }
            Ok(())
        }

        pub fn endpoint_reset(&self, slot: u8, ep: u8) {
            let dci = endpoint_to_dci(ep);
            if dci <= 1 {
                return;
            }
            {
                let mut st = self.lock.lock();
                let Some(e) = st.ep(slot, dci) else {
                    return;
                };
                if e.ep_state & ep_state::EP_HARD_CLEAR_TOGGLE != 0 {
                    e.ep_state &= !ep_state::EP_HARD_CLEAR_TOGGLE;
                    return;
                }
                if e.ring.is_none() {
                    return;
                }
                if !e.tds.is_empty() {
                    hk_mod::printkln!(
                        "xHCI: slot {} ep {:#04x}: EP not empty, refuse reset",
                        slot,
                        ep
                    );
                    return;
                }
                e.ep_state |= ep_state::EP_SOFT_CLEAR_TOGGLE;
            }
            let csz = self.ctx_size;
            {
                let _m = self.mutex.lock();
                let stop = self.command(
                    slot_trb(trb_type::STOP_ENDPOINT, slot, dci, 0),
                    "Stop Endpoint",
                );
                if matches!(stop, Ok(_) | Err(UsbError::TransferError(_))) {
                    let _ = self
                        .fill_input_ctx(slot, |dev| {
                            dev.out_ctx.copy_for_reset(csz, dci, &mut dev.in_ctx);
                            Ok(())
                        })
                        .and_then(|addr| {
                            self.command(
                                slot_trb(trb_type::CONFIGURE_ENDPOINT, slot, 0, addr),
                                "Configure Endpoint",
                            )
                        });
                }
            }
            if let Some(e) = self.lock.lock().ep(slot, dci) {
                e.ep_state &= !ep_state::EP_SOFT_CLEAR_TOGGLE;
            }
        }

        pub fn free_dev(&self, slot_id: u8) {
            let _m = self.mutex.lock();
            hk_mod::printkln!("xHCI: Disabling slot {}", slot_id);
            let _ = self.command(
                slot_trb(trb_type::DISABLE_SLOT, slot_id, 0, 0),
                "Disable Slot",
            );
            let dev = {
                let mut st = self.lock.lock();
                if let Some(d) = st.dev(slot_id) {
                    for ep in d.eps.iter_mut() {
                        kill_ep_tds(ep, Err(UsbError::Shutdown));
                    }
                }
                self.dcbaa.write(usize::from(slot_id), 0);
                st.devs.get_mut(usize::from(slot_id)).and_then(Option::take)
            };
            drop(dev);
        }

        pub fn update_hub_device(
            &self,
            slot_id: u8,
            speed: UsbSpeed,
            num_ports: u8,
            ttt: u8,
            mtt: bool,
        ) -> Result<(), UsbError> {
            let _m = self.mutex.lock();
            let csz = self.ctx_size;
            let ver = self.hci_version;
            let addr = self.fill_input_ctx(slot_id, |dev| {
                dev.hub_info = Some((num_ports, ttt, mtt));
                dev.out_ctx.copy_slot_to(csz, &mut dev.in_ctx);
                dev.in_ctx.with_control(|ctrl| ctrl.add_slot());
                dev.in_ctx.with_slot(|slot| {
                    slot.set_hub(true);
                    if mtt {
                        slot.set_mtt(true);
                    } else if speed == UsbSpeed::Full {
                        slot.set_mtt(false);
                    }
                    if ver > 0x95 {
                        slot.set_num_ports(num_ports);
                        if ver < 0x100 || speed == UsbSpeed::High {
                            slot.set_tt_think_time(ttt);
                        }
                    }
                });
                Ok(())
            })?;
            let trb_ty = if ver > 0x95 {
                trb_type::CONFIGURE_ENDPOINT
            } else {
                trb_type::EVALUATE_CONTEXT
            };
            self.command(slot_trb(trb_ty, slot_id, 0, addr), "Update Hub Device")
                .map(|_| ())
        }
    }

    // ========================================================================
    // `HkUsbHcdOps` trampolines exported to `usbcore.ko`
    // ========================================================================

    /// # Safety
    /// Invoked by `usbcore.ko` with `ctx` pointing to live `Arc<Xhci>`.
    unsafe extern "C" fn hcd_urb_enqueue(
        ctx: *mut c_void,
        urb: *const HkUsbUrb,
        req: *const HkUsbUrbReq,
    ) -> i32 {
        // SAFETY: `ctx` is live `Arc<Xhci>`; `req` is valid.
        let x = unsafe { &*ctx.cast::<Xhci>() };
        // SAFETY: `req` is valid.
        let r = unsafe { &*req };
        match x.xhci_urb_enqueue(urb, r) {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with `ctx` pointing to live `Arc<Xhci>`.
    unsafe extern "C" fn hcd_urb_dequeue(
        ctx: *mut c_void,
        urb: *const HkUsbUrb,
        status_code: i32,
    ) -> i32 {
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        let x = unsafe { &*ctx.cast::<Xhci>() };
        match x.xhci_urb_dequeue(urb, status_code) {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with `ctx` pointing to live `Arc<Xhci>`.
    unsafe extern "C" fn hcd_endpoint_reset(ctx: *mut c_void, slot_id: u8, ep: u8) {
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        unsafe { &*ctx.cast::<Xhci>() }.endpoint_reset(slot_id, ep);
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx`, `topo`, and `slot_out`.
    unsafe extern "C" fn hcd_enable_address_device(
        ctx: *mut c_void,
        topo: *const SlotTopology,
        speed: u8,
        slot_out: *mut u8,
    ) -> i32 {
        let Some(sp) = UsbSpeed::from_xhci_speed(speed) else {
            return UsbError::InvalidParam.to_code();
        };
        // SAFETY: `ctx` and `topo` are valid.
        let x = unsafe { &*ctx.cast::<Xhci>() };
        // SAFETY: `topo` is valid.
        let t = unsafe { &*topo };
        match x.enable_address_device(t, sp) {
            Ok(slot) => {
                // SAFETY: `slot_out` is writable.
                unsafe { *slot_out = slot };
                0
            }
            Err(e) => e.to_code(),
        }
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx`.
    unsafe extern "C" fn hcd_evaluate_ep0(ctx: *mut c_void, slot_id: u8, mps: u16) -> i32 {
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        match unsafe { &*ctx.cast::<Xhci>() }.evaluate_ep0(slot_id, mps) {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx` and `eps[..ep_count]`.
    unsafe extern "C" fn hcd_configure_eps(
        ctx: *mut c_void,
        slot_id: u8,
        eps: *const UsbEndpoint,
        ep_count: usize,
    ) -> i32 {
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        let x = unsafe { &*ctx.cast::<Xhci>() };
        let slice = if ep_count == 0 {
            &[][..]
        } else {
            // SAFETY: `eps[..ep_count]` is readable.
            unsafe { core::slice::from_raw_parts(eps, ep_count) }
        };
        match x.configure_endpoints(slot_id, slice) {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx`.
    unsafe extern "C" fn hcd_free_device(ctx: *mut c_void, slot_id: u8) {
        if slot_id != 0 {
            // SAFETY: `ctx` is live `Arc<Xhci>`.
            unsafe { &*ctx.cast::<Xhci>() }.free_dev(slot_id);
        }
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx`.
    unsafe extern "C" fn hcd_update_hub_device(
        ctx: *mut c_void,
        slot_id: u8,
        speed: u8,
        num_ports: u8,
        ttt: u8,
        mtt: bool,
    ) -> i32 {
        let Some(sp) = UsbSpeed::from_xhci_speed(speed) else {
            return UsbError::InvalidParam.to_code();
        };
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        match unsafe { &*ctx.cast::<Xhci>() }.update_hub_device(slot_id, sp, num_ports, ttt, mtt) {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        }
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx`.
    unsafe extern "C" fn hcd_root_port_status(ctx: *mut c_void, hw_port: u8) -> u32 {
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        unsafe { &*ctx.cast::<Xhci>() }.read_port(hw_port, 0)
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx`.
    unsafe extern "C" fn hcd_root_port_reset(ctx: *mut c_void, hw_port: u8) -> i32 {
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        match unsafe { &*ctx.cast::<Xhci>() }.reset_port(hw_port) {
            Ok(sp) => i32::from(sp as u8),
            Err(e) => e.to_code(),
        }
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx`.
    unsafe extern "C" fn hcd_root_port_clear_changes(ctx: *mut c_void, hw_port: u8) {
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        let x = unsafe { &*ctx.cast::<Xhci>() };
        let _st = x.lock.lock();
        let ps = x.read_port(hw_port, 0);
        x.write_port(hw_port, 0, portsc::to_neutral(ps) | portsc::ALL_CHANGES);
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx`.
    unsafe extern "C" fn hcd_root_port_power(ctx: *mut c_void, hw_port: u8, on: bool) {
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        let x = unsafe { &*ctx.cast::<Xhci>() };
        let _st = x.lock.lock();
        let ps = x.read_port(hw_port, 0);
        let neutral = portsc::to_neutral(ps);
        let next = if on {
            neutral | portsc::PP
        } else {
            neutral & !portsc::PP
        };
        if next != neutral {
            x.write_port(hw_port, 0, next);
        }
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx` and callback pointers.
    unsafe extern "C" fn hcd_register_rh_notify(
        ctx: *mut c_void,
        super_speed: bool,
        cb: unsafe extern "C" fn(*mut c_void),
        cb_ctx: *mut c_void,
        drop_cb: Option<unsafe extern "C" fn(*mut c_void)>,
    ) {
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        let x = unsafe { &*ctx.cast::<Xhci>() };
        let old = x.lock.lock().rh_notify[usize::from(super_speed)].replace(RhNotify {
            cb,
            ctx: cb_ctx,
            drop_cb,
        });
        drop(old);
    }

    /// # Safety
    /// Invoked by `usbcore.ko` with valid `ctx`.
    unsafe extern "C" fn hcd_unregister_rh_notify(ctx: *mut c_void, super_speed: bool) {
        // SAFETY: `ctx` is live `Arc<Xhci>`.
        let x = unsafe { &*ctx.cast::<Xhci>() };
        let old = x.lock.lock().rh_notify[usize::from(super_speed)].take();
        drop(old);
    }

    /// # Safety
    /// Invoked once when `usbcore`'s `Arc<UsbHcd>` drops.
    unsafe extern "C" fn hcd_drop_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Arc::into_raw(xhci.clone())`.
            unsafe { drop(Arc::from_raw(ctx.cast::<Xhci>())) };
        }
    }

    // ========================================================================
    // PCI probe / remove / shutdown
    // ========================================================================

    struct XhciDeviceHandle {
        xhci: Arc<Xhci>,
        hcd: *mut HkUsbHcd,
        irq: SpinLock<Option<PciIrq>>,
        usb2: *mut HkUsbRootHub,
        usb3: *mut HkUsbRootHub,
    }

    // SAFETY: `XhciDeviceHandle` owns the root hubs and HCD handle exclusively.
    unsafe impl Send for XhciDeviceHandle {}
    // SAFETY: `remove` / `shutdown` run serialized by driver core.
    unsafe impl Sync for XhciDeviceHandle {}

    /// # Safety
    /// Invoked by PCI bus driver core when an xHCI controller binds.
    unsafe extern "C" fn xhci_probe(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        match xhci_probe_inner(dev) {
            Ok(b) => {
                // SAFETY: `bound_out` is writable.
                unsafe { *bound_out = Box::into_raw(b).cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    #[inline(never)]
    fn alloc_xhci_hcd(xhci: &Arc<Xhci>) -> ModResult<*mut HkUsbHcd> {
        let hcd_ctx = Arc::into_raw(xhci.clone()).cast_mut().cast::<c_void>();
        let ops = HkUsbHcdOps {
            ctx: hcd_ctx,
            dma_mask: xhci.dma_mask,
            urb_enqueue: hcd_urb_enqueue,
            urb_dequeue: hcd_urb_dequeue,
            endpoint_reset: hcd_endpoint_reset,
            enable_address_device: hcd_enable_address_device,
            evaluate_ep0: hcd_evaluate_ep0,
            configure_eps: hcd_configure_eps,
            free_device: hcd_free_device,
            update_hub_device: hcd_update_hub_device,
            root_port_status: hcd_root_port_status,
            root_port_reset: hcd_root_port_reset,
            root_port_clear_changes: hcd_root_port_clear_changes,
            root_port_power: hcd_root_port_power,
            register_rh_notify: hcd_register_rh_notify,
            unregister_rh_notify: hcd_unregister_rh_notify,
            drop_ctx: Some(hcd_drop_ctx),
        };
        let mut err = ENOMEM;
        // SAFETY: `ops` is valid; `hk_usb_hcd_alloc` unconditionally takes ownership of `hcd_ctx`.
        let hcd = unsafe { hk_usb_hcd_alloc(&raw const ops, &raw mut err) };
        if hcd.is_null() { Err(err) } else { Ok(hcd) }
    }

    #[inline(never)]
    fn xhci_probe_inner(dev: *const HkDevice) -> ModResult<Box<XhciDeviceHandle>> {
        // SAFETY: `dev` is live during `probe`.
        let dev_ref = unsafe { DeviceRef::from_borrowed_raw(dev) }.ok_or(ENODEV)?;
        // SAFETY: `dev` is a live PCI device.
        let pci_dev = unsafe { PciDev::from_raw(dev) };
        let mmio_base = pci_dev.bar_addr(0).ok_or(ENODEV)?;

        pci_dev.enable_memory_space();
        pci_dev.enable_bus_master();
        hk_mod::printkln!(
            "xHCI: Probing PCI device at {}, BAR0=0x{:x}",
            pci_dev.bus_id(),
            mmio_base
        );

        let xhci = match Xhci::setup(dev_ref.clone(), mmio_base) {
            Ok(x) => x,
            Err(e) => {
                hk_mod::printkln!("xHCI: Failed to initialize controller: {:?}", e);
                pci_dev.disable_device();
                return Err(EIO);
            }
        };
        let irq = match xhci.start() {
            Ok(irq) => irq,
            Err(e) => {
                hk_mod::printkln!("xHCI: Failed to start controller: {:?}", e);
                xhci.stop();
                pci_dev.disable_device();
                return Err(EIO);
            }
        };
        hk_mod::printkln!(
            "xHCI: Controller initialized and running (USB2 ports: {}, USB3 ports: {})",
            xhci.usb2_ports.len(),
            xhci.usb3_ports.len()
        );

        let hcd = match alloc_xhci_hcd(&xhci) {
            Ok(h) => h,
            Err(err) => {
                xhci.stop();
                drop(irq);
                pci_dev.disable_device();
                return Err(err);
            }
        };

        let mut rh_err = ENOMEM;
        // SAFETY: `hcd`, `dev`, and `usb2_ports` are valid.
        let usb2 = unsafe {
            hk_usb_register_root_hub(
                hcd,
                dev,
                false,
                xhci.usb2_ports.as_ptr(),
                xhci.usb2_ports.len(),
                &raw mut rh_err,
            )
        };
        if usb2.is_null() {
            xhci.stop();
            drop(irq);
            // SAFETY: detach HCD callbacks before releasing owned `hcd`.
            unsafe {
                hk_usb_hcd_remove(hcd);
                hk_usb_hcd_put(hcd);
            }
            pci_dev.disable_device();
            return Err(rh_err);
        }

        let usb3 = if !xhci.usb3_ports.is_empty() {
            let mut rh3_err = ENOMEM;
            // SAFETY: `hcd`, `dev`, and `usb3_ports` are valid.
            let u3 = unsafe {
                hk_usb_register_root_hub(
                    hcd,
                    dev,
                    true,
                    xhci.usb3_ports.as_ptr(),
                    xhci.usb3_ports.len(),
                    &raw mut rh3_err,
                )
            };
            if u3.is_null() {
                // SAFETY: tear down `usb2` on failure.
                unsafe { hk_usb_unregister_root_hub(usb2) };
                xhci.stop();
                drop(irq);
                // SAFETY: detach HCD callbacks before releasing owned `hcd`.
                unsafe {
                    hk_usb_hcd_remove(hcd);
                    hk_usb_hcd_put(hcd);
                }
                pci_dev.disable_device();
                return Err(rh3_err);
            }
            u3
        } else {
            core::ptr::null_mut()
        };

        let irq_lock = match SpinLock::try_new(Some(irq), 1) {
            Ok(l) => l,
            Err(e) => {
                // SAFETY: tear down root hubs and HCD on OOM.
                unsafe {
                    hk_usb_unregister_root_hub(usb3);
                    hk_usb_unregister_root_hub(usb2);
                }
                xhci.stop();
                // SAFETY: detach HCD callbacks before releasing owned `hcd`.
                unsafe {
                    hk_usb_hcd_remove(hcd);
                    hk_usb_hcd_put(hcd);
                }
                pci_dev.disable_device();
                return Err(e);
            }
        };

        match try_box(XhciDeviceHandle {
            xhci: xhci.clone(),
            hcd,
            irq: irq_lock,
            usb2,
            usb3,
        }) {
            Ok(b) => Ok(b),
            Err(e) => {
                // SAFETY: tear down root hubs and HCD on OOM (`irq_lock` dropped with `XhciDeviceHandle`).
                unsafe {
                    hk_usb_unregister_root_hub(usb3);
                    hk_usb_unregister_root_hub(usb2);
                }
                xhci.stop();
                // SAFETY: detach HCD callbacks before releasing owned `hcd`.
                unsafe {
                    hk_usb_hcd_remove(hcd);
                    hk_usb_hcd_put(hcd);
                }
                pci_dev.disable_device();
                Err(e)
            }
        }
    }

    /// # Safety
    /// Invoked on PCI driver unbind/remove.
    unsafe extern "C" fn xhci_remove(bound: *mut c_void) {
        if bound.is_null() {
            return;
        }
        // SAFETY: `bound` is a live `XhciDeviceHandle` exclusively unbinding.
        let b = unsafe { &mut *bound.cast::<XhciDeviceHandle>() };
        let u3 = core::mem::replace(&mut b.usb3, core::ptr::null_mut());
        let u2 = core::mem::replace(&mut b.usb2, core::ptr::null_mut());
        // SAFETY: unregister USB 3.0 shared root hub first, then USB 2.0 primary.
        unsafe {
            hk_usb_unregister_root_hub(u3);
            hk_usb_unregister_root_hub(u2);
        }
        b.xhci.stop();
        let irq = b.irq.lock().take();
        drop(irq);
        let hcd = core::mem::replace(&mut b.hcd, core::ptr::null_mut());
        // SAFETY: detach HCD callbacks synchronously while `xhci_hcd.ko` is still live,
        // then release owned HCD reference.
        unsafe {
            hk_usb_hcd_remove(hcd);
            hk_usb_hcd_put(hcd);
        }
        let pdev = b.xhci.pci_dev();
        pdev.disable_device();
        hk_mod::printkln!("xHCI: {} stopped", pdev.bus_id());
    }

    /// # Safety
    /// Invoked on system power-off/reboot.
    unsafe extern "C" fn xhci_shutdown(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` is a live `XhciDeviceHandle`.
            unsafe { &*bound.cast::<XhciDeviceHandle>() }
                .xhci
                .shutdown_hc();
        }
    }

    /// # Safety
    /// Invoked once when `XhciDeviceHandle` drops.
    unsafe extern "C" fn xhci_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` came from `Box::into_raw`.
            unsafe { drop(Box::from_raw(bound.cast::<XhciDeviceHandle>())) };
        }
    }

    pub fn xhci_driver_ops() -> HkDriverOps {
        HkDriverOps {
            ctx: core::ptr::null_mut(),
            probe: xhci_probe,
            remove: Some(xhci_remove),
            shutdown: Some(xhci_shutdown),
            drop_bound: Some(xhci_drop_bound),
            drop_ctx: None,
        }
    }

    // ========================================================================
    // Helpers
    // ========================================================================

    fn halt_regs(regs: &Regs) -> Result<(), UsbError> {
        let cmd = regs.op.read32(op::USBCMD);
        regs.op
            .write32(op::USBCMD, cmd & !(usbcmd::RUN_STOP | XHCI_IRQS));
        let halted = || regs.op.read32(op::USBSTS) & usbsts::HCH != 0;
        if !poll_until(XHCI_MAX_HALT_US, 125, halted) {
            hk_mod::printkln!("xHCI: Timeout waiting for halt");
            return Err(UsbError::Timeout);
        }
        Ok(())
    }

    fn reset_regs(regs: &Regs, quirks: XhciQuirks, timeout_us: u64) -> Result<(), UsbError> {
        let sts = regs.op.read32(op::USBSTS);
        if sts == !0 {
            hk_mod::printkln!("xHCI: Host not accessible, reset failed.");
            return Err(UsbError::NoDevice);
        }
        if sts & usbsts::HCH == 0 {
            hk_mod::printkln!("xHCI: Host controller not halted, aborting reset.");
            return Err(UsbError::Timeout);
        }
        let cmd = regs.op.read32(op::USBCMD);
        regs.op.write32(op::USBCMD, cmd | usbcmd::HCRST);
        if quirks.contains(XhciQuirks::INTEL_HOST) {
            udelay(1000);
        }
        let reset_done = || regs.op.read32(op::USBCMD) & usbcmd::HCRST == 0;
        let ready = || regs.op.read32(op::USBSTS) & usbsts::CNR == 0;
        if !poll_until(timeout_us, 10, reset_done) || !poll_until(timeout_us, 10, ready) {
            hk_mod::printkln!("xHCI: Timeout waiting for reset");
            return Err(UsbError::Timeout);
        }
        Ok(())
    }

    fn alloc_scratchpads(
        regs: &Regs,
        dma_mask: u64,
        dcbaa: &DmaRing<u64>,
    ) -> Result<(Option<DmaRing<u64>>, Vec<DmaBox>), UsbError> {
        let n = hcs_max_scratchpad(regs.cap.read32(0x08));
        if n == 0 {
            return Ok((None, Vec::new()));
        }
        let pagesize = regs.op.read32(op::PAGESIZE);
        if pagesize & 1 == 0 || n > 512 {
            hk_mod::printkln!(
                "xHCI: unsupported scratchpad layout: {} buffers, PAGESIZE {:#x}",
                n,
                pagesize
            );
            return Err(UsbError::NoResources);
        }
        let array =
            DmaRing::<u64>::alloc(dma_mask, n as usize, false).ok_or(UsbError::NoResources)?;
        let mut bufs = Vec::new();
        bufs.try_reserve_exact(n as usize)
            .map_err(|_| UsbError::NoResources)?;
        for i in 0..n as usize {
            let buf = DmaBox::alloc(dma_mask, FRAME_SIZE, false).ok_or(UsbError::NoResources)?;
            array.write(i, buf.dma_addr().raw());
            bufs.push(buf);
        }
        dcbaa.write(0, array.dma_addr().raw());
        hk_mod::printkln!("xHCI: {} scratchpad buffers", n);
        Ok((Some(array), bufs))
    }

    pub fn slot_trb(ty: u8, slot: u8, dci: u8, parameter: u64) -> Trb {
        let mut trb = Trb::new();
        trb.parameter = parameter;
        trb.set_type(ty);
        trb.control |= (u32::from(slot) << 24) | (u32::from(dci) << 16);
        trb
    }

    fn fill_slot(
        slot: &mut SlotContext,
        speed: UsbSpeed,
        topo: &SlotTopology,
        hub_info: Option<(u8, u8, bool)>,
        entries: u8,
    ) {
        slot.set_route_string(topo.route_string);
        slot.set_speed(speed as u8);
        slot.set_context_entries(entries);
        slot.set_root_hub_port(topo.root_hub_port);
        if topo.tt_hub_slot != 0 {
            slot.set_tt_hub_slot_id(topo.tt_hub_slot);
            slot.set_tt_port_number(topo.tt_port);
        }
        if let Some((num_ports, ttt, mtt)) = hub_info {
            slot.set_hub(true);
            slot.set_mtt(mtt);
            slot.set_num_ports(num_ports);
            if speed == UsbSpeed::High {
                slot.set_tt_think_time(ttt);
            }
        }
    }

    fn ep_ctx_type(ep: &UsbEndpoint) -> Option<u8> {
        use crate::context::EndpointType as T;
        Some(match (ep.ep_type, ep.is_in()) {
            (EndpointType::Bulk, true) => T::BULK_IN,
            (EndpointType::Bulk, false) => T::BULK_OUT,
            (EndpointType::Interrupt, true) => T::INTERRUPT_IN,
            (EndpointType::Interrupt, false) => T::INTERRUPT_OUT,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xhci_helpers() {
        let live = 0x0002_1203 | portsc::PRC | (1 << 9);
        let n = portsc::to_neutral(live);
        assert_eq!(n & (1 << 9), 1 << 9);
        assert_eq!(n & portsc::CCS, portsc::CCS);
        assert_eq!(
            n & (portsc::PED | portsc::PR | portsc::CSC | portsc::PRC),
            0
        );

        assert_eq!(hcs_max_scratchpad(0), 0);
        assert_eq!(hcs_max_scratchpad(4 << 27), 4);
        assert_eq!(hcs_max_scratchpad(1 << 21), 32);
        assert_eq!(hcc_dma_mask(0), 0xffff_ffff);
        assert_eq!(hcc_dma_mask(0x0008_0001), u64::MAX);

        let ep = UsbEndpoint {
            address: 0x81,
            ep_type: EndpointType::Interrupt,
            max_packet_size: 1024 | (2 << 11),
            interval: 4,
            max_burst: 0,
            bytes_per_interval: 0,
        };
        let p = ep_params(&ep, UsbSpeed::High);
        assert_eq!(
            (p.max_packet, p.burst, p.interval, p.esit),
            (1024, 2, 3, 3072)
        );
    }

    #[test]
    fn xhci_quirks_bitflags() {
        assert!(XhciQuirks::empty().is_empty());
        assert_eq!(XhciQuirks::from_bits_truncate(u32::MAX), !XhciQuirks::EMPTY);

        let mut q = XhciQuirks::INTEL_HOST | XhciQuirks::SPURIOUS_REBOOT;
        assert!(q.contains(XhciQuirks::INTEL_HOST));
        assert!(q.intersects(XhciQuirks::SPURIOUS_REBOOT | XhciQuirks::SPURIOUS_WAKEUP));
        assert!(!q.contains(XhciQuirks::SPURIOUS_WAKEUP));
        q.insert(XhciQuirks::SPURIOUS_WAKEUP);
        assert!(q.contains(XhciQuirks::SPURIOUS_WAKEUP));
        q.remove(XhciQuirks::SPURIOUS_REBOOT);
        assert!(!q.contains(XhciQuirks::SPURIOUS_REBOOT));

        // Intel Lynx Point / Panther Point / Wildcat Point
        let pt = XhciQuirks::of_ids(PCI_VENDOR_INTEL, 0x1e31, 0x100);
        assert!(pt.contains(
            XhciQuirks::INTEL_HOST | XhciQuirks::SPURIOUS_REBOOT | XhciQuirks::SPURIOUS_SUCCESS
        ));
        let lpt_lp = XhciQuirks::of_ids(PCI_VENDOR_INTEL, 0x9c31, 0x100);
        assert!(lpt_lp.contains(
            XhciQuirks::INTEL_HOST | XhciQuirks::SPURIOUS_REBOOT | XhciQuirks::SPURIOUS_WAKEUP
        ));

        // Etron / AMD NO_SOFT_RETRY and ASMedia SPURIOUS_SUCCESS
        let fresco = XhciQuirks::of_ids(0x1b73, 0x1000, 0x96);
        assert_eq!(fresco, XhciQuirks::BROKEN_MSI);
        let etron = XhciQuirks::of_ids(0x1b6f, 0x7023, 0x96);
        assert_eq!(etron, XhciQuirks::NO_SOFT_RETRY);
        let asm = XhciQuirks::of_ids(0x1b21, 0x1042, 0x96);
        assert_eq!(asm, XhciQuirks::SPURIOUS_SUCCESS);
        let generic = XhciQuirks::of_ids(0x1234, 0x5678, 0x96);
        assert!(generic.is_empty());
    }
}
