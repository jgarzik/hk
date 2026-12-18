//! xHCI Device and Endpoint Context Structures.

use hk_mod::dma::DmaBox;

#[derive(Debug, Clone, Copy, Default)]
#[repr(C, align(32))]
pub struct SlotContext {
    pub dword0: u32,
    pub dword1: u32,
    pub dword2: u32,
    pub dword3: u32,
    pub _reserved: [u32; 4],
}

impl SlotContext {
    pub fn set_route_string(&mut self, route: u32) {
        self.dword0 = (self.dword0 & !0xFFFFF) | (route & 0xFFFFF);
    }

    pub fn set_speed(&mut self, speed: u8) {
        self.dword0 = (self.dword0 & !(0xF << 20)) | ((u32::from(speed) & 0xF) << 20);
    }

    pub fn set_mtt(&mut self, mtt: bool) {
        if mtt {
            self.dword0 |= 1 << 25;
        } else {
            self.dword0 &= !(1 << 25);
        }
    }

    pub fn set_hub(&mut self, hub: bool) {
        if hub {
            self.dword0 |= 1 << 26;
        } else {
            self.dword0 &= !(1 << 26);
        }
    }

    pub fn set_context_entries(&mut self, entries: u8) {
        self.dword0 = (self.dword0 & !(0x1F << 27)) | ((u32::from(entries) & 0x1F) << 27);
    }

    pub fn set_root_hub_port(&mut self, port: u8) {
        self.dword1 = (self.dword1 & !(0xFF << 16)) | ((u32::from(port) & 0xFF) << 16);
    }

    pub fn set_num_ports(&mut self, num_ports: u8) {
        self.dword1 = (self.dword1 & !(0xFF << 24)) | ((u32::from(num_ports) & 0xFF) << 24);
    }

    pub fn set_tt_hub_slot_id(&mut self, slot: u8) {
        self.dword2 = (self.dword2 & !0xFF) | u32::from(slot);
    }

    pub fn set_tt_port_number(&mut self, port: u8) {
        self.dword2 = (self.dword2 & !(0xFF << 8)) | (u32::from(port) << 8);
    }

    pub fn set_tt_think_time(&mut self, ttt: u8) {
        self.dword2 = (self.dword2 & !(0x3 << 16)) | ((u32::from(ttt) & 0x3) << 16);
    }
}

#[expect(non_snake_case)]
pub mod EndpointType {
    pub const BULK_OUT: u8 = 2;
    pub const INTERRUPT_OUT: u8 = 3;
    pub const CONTROL: u8 = 4;
    pub const BULK_IN: u8 = 6;
    pub const INTERRUPT_IN: u8 = 7;
}

pub mod ep_ctx_state {
    pub const DISABLED: u8 = 0;
    pub const RUNNING: u8 = 1;
    pub const HALTED: u8 = 2;
    pub const STOPPED: u8 = 3;
}

#[derive(Debug, Clone, Copy, Default)]
#[repr(C, align(32))]
pub struct EndpointContext {
    pub dword0: u32,
    pub dword1: u32,
    pub tr_dequeue_lo: u32,
    pub tr_dequeue_hi: u32,
    pub dword4: u32,
    pub _reserved: [u32; 3],
}

impl EndpointContext {
    pub fn set_ep_type(&mut self, ep_type: u8) {
        self.dword1 = (self.dword1 & !(0x7 << 3)) | ((u32::from(ep_type) & 0x7) << 3);
    }

    pub fn set_max_packet_size(&mut self, size: u16) {
        self.dword1 = (self.dword1 & !0xFFFF0000) | (u32::from(size) << 16);
    }

    pub fn set_max_burst_size(&mut self, burst: u8) {
        self.dword1 = (self.dword1 & !(0xFF << 8)) | ((u32::from(burst) & 0xFF) << 8);
    }

    pub fn set_cerr(&mut self, cerr: u8) {
        self.dword1 = (self.dword1 & !(0x3 << 1)) | ((u32::from(cerr) & 0x3) << 1);
    }

    pub fn set_interval(&mut self, interval: u8) {
        self.dword0 = (self.dword0 & !(0xFF << 16)) | ((u32::from(interval) & 0xFF) << 16);
    }

    pub fn set_tr_dequeue_ptr(&mut self, ptr: u64, dcs: bool) {
        self.tr_dequeue_lo = (ptr as u32 & !0xF) | u32::from(dcs);
        self.tr_dequeue_hi = (ptr >> 32) as u32;
    }

    pub fn set_average_trb_length(&mut self, len: u16) {
        self.dword4 = (self.dword4 & !0xFFFF) | u32::from(len);
    }

    pub fn configure_control(&mut self, max_packet: u16, tr_dequeue: u64) {
        self.set_ep_type(EndpointType::CONTROL);
        self.set_max_packet_size(max_packet);
        self.set_cerr(3);
        self.set_average_trb_length(8);
        self.set_tr_dequeue_ptr(tr_dequeue, true);
    }

    pub fn configure(&mut self, ep_type: u8, ep: &EpParams, tr_dequeue: u64) {
        self.set_ep_type(ep_type);
        self.set_max_packet_size(ep.max_packet);
        self.set_max_burst_size(ep.burst);
        self.set_cerr(3);
        self.set_interval(ep.interval);
        self.dword0 = (self.dword0 & !(0xFF << 24)) | (((ep.esit >> 16) & 0xFF) << 24);
        self.dword4 = ((ep.esit & 0xFFFF) << 16) | (ep.esit & 0xFFFF);
        self.set_tr_dequeue_ptr(tr_dequeue, true);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpParams {
    pub max_packet: u16,
    pub burst: u8,
    pub interval: u8,
    pub esit: u32,
}

#[derive(Debug, Clone, Copy, Default)]
#[repr(C, align(32))]
pub struct InputControlContext {
    pub drop_flags: u32,
    pub add_flags: u32,
    pub _reserved: [u32; 6],
}

impl InputControlContext {
    pub fn add_slot(&mut self) {
        self.add_flags |= 1 << 0;
    }

    pub fn add_endpoint(&mut self, dci: u8) {
        if dci < 32 {
            self.add_flags |= 1 << dci;
        }
    }

    pub fn drop_endpoint(&mut self, dci: u8) {
        if (2..32).contains(&dci) {
            self.drop_flags |= 1 << dci;
        }
    }
}

pub fn endpoint_to_dci(endpoint_addr: u8) -> u8 {
    let ep_num = endpoint_addr & 0x0F;
    let is_in = (endpoint_addr & 0x80) != 0;
    if ep_num == 0 {
        1
    } else {
        (ep_num * 2) + u8::from(is_in)
    }
}

pub fn ctx_size(hcc_params1: u32) -> usize {
    if hcc_params1 & (1 << 2) != 0 { 64 } else { 32 }
}

fn input_ep_offset(ctx_size: usize, dci: u8) -> usize {
    ctx_size * (usize::from(dci) + 1)
}

pub struct InputContext {
    dma: DmaBox,
    ctx_size: usize,
}

impl InputContext {
    pub const SIZE: usize = 4096;

    pub fn new(dma_mask: u64, ctx_size: usize) -> Option<Self> {
        let dma = DmaBox::alloc(dma_mask, Self::SIZE, false)?;
        Some(Self { dma, ctx_size })
    }

    pub fn dma_addr(&self) -> u64 {
        self.dma.dma_addr().as_u64()
    }

    pub fn control_mut(&mut self) -> &mut InputControlContext {
        // SAFETY: 4 KiB page-aligned DMA buffer exclusively owned by `&mut self`.
        unsafe { &mut *self.dma.cpu_addr().cast::<InputControlContext>() }
    }

    pub fn slot_mut(&mut self) -> &mut SlotContext {
        // SAFETY: `ctx_size` is 32 or 64, well within the 4 KiB page-aligned buffer.
        unsafe { &mut *self.dma.cpu_addr().add(self.ctx_size).cast::<SlotContext>() }
    }

    pub fn endpoint_mut(&mut self, dci: u8) -> Option<&mut EndpointContext> {
        if dci == 0 || dci > 31 {
            return None;
        }
        let offset = input_ep_offset(self.ctx_size, dci);
        // SAFETY: `offset + 64 <= 4096` for `ctx_size <= 64`, `dci <= 31`.
        unsafe { Some(&mut *self.dma.cpu_addr().add(offset).cast::<EndpointContext>()) }
    }

    pub fn clear(&mut self) {
        // SAFETY: `self.dma` owns `Self::SIZE` writable bytes.
        unsafe { core::ptr::write_bytes(self.dma.cpu_addr(), 0, Self::SIZE) };
    }

    fn put_dword(&mut self, off: usize, v: u32) {
        assert!(off + 4 <= Self::SIZE && off.is_multiple_of(4));
        // SAFETY: bounds and alignment verified above.
        unsafe { core::ptr::write_volatile(self.dma.cpu_addr().add(off).cast::<u32>(), v) };
    }
}

pub struct OutputDeviceContext {
    dma: DmaBox,
}

impl OutputDeviceContext {
    pub const SIZE: usize = 4096;

    pub fn new(dma_mask: u64) -> Option<Self> {
        let dma = DmaBox::alloc(dma_mask, Self::SIZE, false)?;
        Some(Self { dma })
    }

    pub fn dma_addr(&self) -> u64 {
        self.dma.dma_addr().as_u64()
    }

    fn ep_dword(&self, ctx_size: usize, dci: u8, i: usize) -> u32 {
        if !(1..=31).contains(&dci) {
            return 0;
        }
        self.dword(ctx_size * usize::from(dci) + i * 4)
    }

    fn dword(&self, off: usize) -> u32 {
        assert!(off < 2048 && off.is_multiple_of(4));
        // SAFETY: inside the 4 KiB output context buffer; volatile read for DMA writes.
        unsafe { core::ptr::read_volatile(self.dma.cpu_addr().add(off).cast::<u32>()) }
    }

    pub fn copy_for_reset(&self, ctx_size: usize, dci: u8, input: &mut InputContext) {
        input.clear();
        for i in 0..4 {
            input.put_dword(ctx_size + i * 4, self.dword(i * 4));
        }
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

    pub fn copy_slot_to(&self, ctx_size: usize, input: &mut InputContext) {
        for i in 0..3 {
            input.put_dword(ctx_size + i * 4, self.dword(i * 4));
        }
        input.put_dword(ctx_size + 12, 0);
    }

    pub fn ep_state(&self, ctx_size: usize, dci: u8) -> u8 {
        (self.ep_dword(ctx_size, dci, 0) & 0x7) as u8
    }

    pub fn ep_deq(&self, ctx_size: usize, dci: u8) -> u64 {
        let lo = u64::from(self.ep_dword(ctx_size, dci, 2));
        let hi = u64::from(self.ep_dword(ctx_size, dci, 3));
        (hi << 32) | (lo & !0xe)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_layout_and_dci() {
        assert_eq!(ctx_size(0), 32);
        assert_eq!(ctx_size(1 << 2), 64);
        assert_eq!(input_ep_offset(32, 1), 0x40);
        assert_eq!(input_ep_offset(64, 1), 0x80);
        assert!(input_ep_offset(64, 31) + 64 <= InputContext::SIZE);
        assert_eq!(endpoint_to_dci(0), 1);
        assert_eq!(endpoint_to_dci(0x01), 2);
        assert_eq!(endpoint_to_dci(0x81), 3);
    }
}
