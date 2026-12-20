//! Realtek RTL8169/8168 coherent DMA RX/TX descriptor definitions and ring
//! state helpers (`struct RxDesc` / `struct TxDesc` in Linux `r8169_main.c`).

use alloc::vec::Vec;
use core::mem::offset_of;

use hk_mod::dma::{DmaBox, DmaRing};
use hk_mod::err::{EMSGSIZE, ENOBUFS, ENOMEM, ModResult};
use hk_mod::net::Sent;
use hk_mod::pod::Pod;

/// Default descriptor ring depth (matches Linux `NUM_RX_DESC` / `NUM_TX_DESC`).
pub const RING_SIZE: usize = 256;

/// Coherent bounce buffer size per descriptor slot (fits MTU 1500 + VLAN + FCS).
pub const BUF_SIZE: usize = 2048;

/// Minimum valid Ethernet frame on the wire (excluding 4-byte FCS).
pub const ETH_MIN_FRAME: usize = 60;

/// Minimum Ethernet header length (dst + src + ethertype).
pub const ETH_HLEN: usize = 14;

/// Ethernet Frame Check Sequence length appended by hardware on RX.
pub const ETH_FCS_LEN: usize = 4;

/// Maximum Ethernet frame payload accepted from hardware (excluding FCS).
pub const MAX_RX_FRAME: usize = 1522;

/// Common `opts1` bits shared by both `RxDesc` and `TxDesc`.
pub mod desc_bit {
    pub const OWN: u32 = 1 << 31;
    pub const EOR: u32 = 1 << 30;
    pub const FS: u32 = 1 << 29;
    pub const LS: u32 = 1 << 28;
    pub const LEN_MASK: u32 = 0x3FFF;
}

/// RX descriptor `opts1` / `opts2` status flags.
pub mod rx_bit {
    /// Multicast Address Received (MAR, bit 27).
    pub const MCAST: u32 = 1 << 27;
    /// Physical Address Matched (PAM, bit 26).
    pub const PAM: u32 = 1 << 26;
    /// Broadcast Address Received (BAR, bit 25).
    pub const BCAST: u32 = 1 << 25;
    pub const RWT: u32 = 1 << 22;
    pub const RES: u32 = 1 << 21;
    pub const RUNT: u32 = 1 << 20;
    pub const CRC: u32 = 1 << 19;
    pub const PID1: u32 = 1 << 18;
    pub const PID0: u32 = 1 << 17;
    pub const PROTO_UDP: u32 = PID1;
    pub const PROTO_TCP: u32 = PID0;
    pub const PROTO_IP: u32 = PID1 | PID0;
    pub const PROTO_MASK: u32 = PROTO_IP;
    pub const IP_FAIL: u32 = 1 << 16;
    pub const UDP_FAIL: u32 = 1 << 15;
    pub const TCP_FAIL: u32 = 1 << 14;
    pub const CS_FAIL_MASK: u32 = IP_FAIL | UDP_FAIL | TCP_FAIL;

    /// `opts2` VLAN tag present flag; TCI is in the low 16 bits (byte-swapped).
    pub const VLAN_TAG: u32 = 1 << 16;
}

/// TX descriptor `opts1` / `opts2` offload flags.
pub mod tx_bit {
    /// `opts1`: Large Send Offload (TSO) enable.
    pub const LGSEN: u32 = 1 << 27;
    /// Legacy csum v1 (`opts1`, RTL8169 / RTL8168b).
    pub const V1_TCP_CS: u32 = 1 << 16;
    pub const V1_UDP_CS: u32 = 1 << 17;
    pub const V1_IP_CS: u32 = 1 << 18;
    /// Modern csum v2 (`opts2`, RTL8102e / RTL8168c+).
    pub const V2_VLAN_TAG: u32 = 1 << 17;
    pub const V2_IPV6_CS: u32 = 1 << 28;
    pub const V2_IPV4_CS: u32 = 1 << 29;
    pub const V2_TCP_CS: u32 = 1 << 30;
    pub const V2_UDP_CS: u32 = 1 << 31;
}

/// Realtek 16-byte RX DMA descriptor (`struct RxDesc`, little-endian fields).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxDesc {
    pub opts1: u32,
    pub opts2: u32,
    pub addr: u64,
}

/// Realtek 16-byte TX DMA descriptor (`struct TxDesc`, little-endian fields).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxDesc {
    pub opts1: u32,
    pub opts2: u32,
    pub addr: u64,
}

const _: () = assert!(core::mem::size_of::<RxDesc>() == 16);
const _: () = assert!(core::mem::align_of::<RxDesc>() == 16);
const _: () = assert!(core::mem::size_of::<TxDesc>() == 16);
const _: () = assert!(core::mem::align_of::<TxDesc>() == 16);

hk_mod::pod!(
    RxDesc { opts1, opts2, addr };
    TxDesc { opts1, opts2, addr };
);

impl RxDesc {
    /// Construct a fresh hardware-owned RX descriptor for `buf_dma`.
    #[inline]
    pub const fn owned(buf_dma: u64, buf_len: usize, is_last: bool) -> Self {
        let eor = if is_last { desc_bit::EOR } else { 0 };
        let opts1 = desc_bit::OWN | eor | ((buf_len as u32) & desc_bit::LEN_MASK);
        Self {
            opts1: opts1.to_le(),
            opts2: 0,
            addr: buf_dma.to_le(),
        }
    }

    /// Return the CPU-endian `opts1` status word.
    #[inline]
    pub const fn status(self) -> u32 {
        u32::from_le(self.opts1)
    }

    /// Return the CPU-endian `opts2` word.
    #[inline]
    pub const fn vlan_opts(self) -> u32 {
        u32::from_le(self.opts2)
    }
}

impl TxDesc {
    /// Construct a single-segment hardware-owned TX descriptor.
    #[inline]
    pub const fn single_segment(
        buf_dma: u64,
        len: usize,
        opts1_extra: u32,
        opts2: u32,
        is_last: bool,
    ) -> Self {
        let eor = if is_last { desc_bit::EOR } else { 0 };
        let opts1 = desc_bit::OWN
            | eor
            | desc_bit::FS
            | desc_bit::LS
            | opts1_extra
            | ((len as u32) & desc_bit::LEN_MASK);
        Self {
            opts1: opts1.to_le(),
            opts2: opts2.to_le(),
            addr: buf_dma.to_le(),
        }
    }
}

/// Decoded outcome of one completed RX descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxOutcome {
    /// Descriptor is still owned by the NIC.
    Pending,
    /// Valid single-segment Ethernet frame of `frame_len` bytes (FCS stripped).
    Packet {
        frame_len: usize,
        multicast: bool,
        broadcast: bool,
        csum_ok: bool,
        vlan_tci: Option<u16>,
    },
    /// Hardware error (CRC, runt, watchdog timeout, or error summary).
    Error { status: u32 },
    /// Fragmented or out-of-range length frame (dropped).
    Dropped { status: u32 },
}

/// Decode a completed RX descriptor's `opts1` and `opts2` words.
pub fn decode_rx_status(opts1: u32, opts2: u32, max_buf: usize) -> RxOutcome {
    if opts1 & desc_bit::OWN != 0 {
        return RxOutcome::Pending;
    }
    if opts1 & rx_bit::RES != 0 {
        return RxOutcome::Error { status: opts1 };
    }
    let raw_len = (opts1 & desc_bit::LEN_MASK) as usize;
    if raw_len < ETH_HLEN + ETH_FCS_LEN || raw_len > max_buf {
        return RxOutcome::Dropped { status: opts1 };
    }
    if (opts1 & (desc_bit::FS | desc_bit::LS)) != (desc_bit::FS | desc_bit::LS) {
        return RxOutcome::Dropped { status: opts1 };
    }
    let frame_len = raw_len - ETH_FCS_LEN;
    if frame_len > MAX_RX_FRAME {
        return RxOutcome::Dropped { status: opts1 };
    }
    let proto_csum = opts1 & (rx_bit::PROTO_MASK | rx_bit::CS_FAIL_MASK);
    let csum_ok = proto_csum == rx_bit::PROTO_TCP || proto_csum == rx_bit::PROTO_UDP;
    let vlan_tci = (opts2 & rx_bit::VLAN_TAG != 0).then(|| (opts2 as u16).swap_bytes());
    RxOutcome::Packet {
        frame_len,
        multicast: opts1 & rx_bit::MCAST != 0,
        broadcast: opts1 & rx_bit::BCAST != 0,
        csum_ok,
        vlan_tci,
    }
}

/// Abstraction over a coherent descriptor ring (implemented directly by
/// `hk_mod::dma::DmaRing<T>` and by host test rings).
pub trait DescRing<T: Pod> {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn dma_addr_raw(&self) -> u64;
    fn read(&self, idx: usize) -> T;
    fn write(&self, idx: usize, val: T);
    fn read_field<F: Pod>(&self, idx: usize, byte_off: usize) -> F;
    fn write_field<F: Pod>(&self, idx: usize, byte_off: usize, val: F);
    fn sync_for_device(&self);
    fn sync_for_cpu(&self);
}

/// Abstraction over a coherent packet bounce buffer (implemented directly by
/// `hk_mod::dma::DmaBox` and by host test buffers).
pub trait DescBuf {
    fn dma_addr_raw(&self) -> u64;
    fn copy_from_slice(&self, off: usize, src: &[u8]);
    fn copy_to_slice(&self, off: usize, dst: &mut [u8]);
    fn zero_range(&self, off: usize, len: usize);
}

impl<T: Pod> DescRing<T> for DmaRing<T> {
    #[inline]
    fn len(&self) -> usize {
        DmaRing::len(self)
    }

    #[inline]
    fn dma_addr_raw(&self) -> u64 {
        DmaRing::dma_addr(self).raw()
    }

    #[inline]
    fn read(&self, idx: usize) -> T {
        DmaRing::read(self, idx)
    }

    #[inline]
    fn write(&self, idx: usize, val: T) {
        DmaRing::write(self, idx, val);
    }

    #[inline]
    fn read_field<F: Pod>(&self, idx: usize, byte_off: usize) -> F {
        DmaRing::read_field(self, idx, byte_off)
    }

    #[inline]
    fn write_field<F: Pod>(&self, idx: usize, byte_off: usize, val: F) {
        DmaRing::write_field(self, idx, byte_off, val);
    }

    #[inline]
    fn sync_for_device(&self) {
        DmaRing::sync_for_device(self);
    }

    #[inline]
    fn sync_for_cpu(&self) {
        DmaRing::sync_for_cpu(self);
    }
}

impl DescBuf for DmaBox {
    #[inline]
    fn dma_addr_raw(&self) -> u64 {
        self.dma_addr().raw()
    }

    #[inline]
    fn copy_from_slice(&self, off: usize, src: &[u8]) {
        (**self).copy_from_slice(off, src);
    }

    #[inline]
    fn copy_to_slice(&self, off: usize, dst: &mut [u8]) {
        (**self).copy_to_slice(off, dst);
    }

    #[inline]
    fn zero_range(&self, off: usize, len: usize) {
        (**self).zero_range(off, len);
    }
}

/// Coherent DMA RX descriptor ring with preallocated 2 KiB bounce buffers.
pub struct RxRing<R: DescRing<RxDesc> = DmaRing<RxDesc>, B: DescBuf = DmaBox> {
    pub desc: R,
    pub bufs: Vec<B>,
    pub next: usize,
    pub napi_off: bool,
}

impl RxRing<DmaRing<RxDesc>, DmaBox> {
    /// Allocate a coherent RX ring of `count` descriptors and `BUF_SIZE` buffers.
    pub fn alloc(dma_mask: u64, count: usize) -> ModResult<Self> {
        let desc = DmaRing::<RxDesc>::alloc(dma_mask, count, false).ok_or(ENOMEM)?;
        let bufs = alloc_bounce_bufs(dma_mask, count)?;
        Ok(Self::from_parts(desc, bufs))
    }
}

impl<R: DescRing<RxDesc>, B: DescBuf> RxRing<R, B> {
    /// Build an RX ring over `desc` and `bufs` and initialize all slots to NIC-owned.
    pub fn from_parts(desc: R, bufs: Vec<B>) -> Self {
        assert_eq!(desc.len(), bufs.len());
        let mut ring = Self {
            desc,
            bufs,
            next: 0,
            napi_off: true,
        };
        ring.reset_descriptors();
        ring
    }

    /// Number of slots in this ring.
    #[inline]
    pub fn len(&self) -> usize {
        self.desc.len()
    }

    /// Whether the ring has zero slots.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.desc.is_empty()
    }

    /// Base DMA address of slot 0.
    #[inline]
    pub fn dma_addr_raw(&self) -> u64 {
        self.desc.dma_addr_raw()
    }

    /// Initialize all RX descriptors as hardware-owned, setting `EOR` on the last.
    pub fn reset_descriptors(&mut self) {
        let n = self.desc.len();
        for i in 0..n {
            let d = RxDesc::owned(self.bufs[i].dma_addr_raw(), BUF_SIZE, i + 1 == n);
            self.desc.write(i, d);
        }
        self.desc.sync_for_device();
        self.next = 0;
    }

    /// Repost slot `idx` back to the NIC while preserving its `EOR` bit.
    pub fn repost(&self, idx: usize) {
        let is_last = idx + 1 == self.desc.len();
        let eor = if is_last { desc_bit::EOR } else { 0 };
        let opts1 = (desc_bit::OWN | eor | ((BUF_SIZE as u32) & desc_bit::LEN_MASK)).to_le();
        self.desc.write_field(idx, offset_of!(RxDesc, opts2), 0u32);
        self.desc.sync_for_device();
        self.desc.write_field(idx, offset_of!(RxDesc, opts1), opts1);
    }

    /// Inspect the next RX slot without advancing `self.next`.
    pub fn peek(&self) -> RxOutcome {
        let idx = self.next;
        let opts1 = u32::from_le(self.desc.read_field::<u32>(idx, offset_of!(RxDesc, opts1)));
        if opts1 & desc_bit::OWN != 0 {
            return RxOutcome::Pending;
        }
        self.desc.sync_for_cpu();
        let opts2 = u32::from_le(self.desc.read_field::<u32>(idx, offset_of!(RxDesc, opts2)));
        decode_rx_status(opts1, opts2, BUF_SIZE)
    }

    /// Advance `self.next` by one slot (wrapping at `self.len()`) and repost `idx`.
    pub fn advance_and_repost(&mut self) {
        let idx = self.next;
        self.repost(idx);
        self.next = (idx + 1) % self.desc.len();
    }
}

/// Coherent DMA TX descriptor ring with preallocated 2 KiB bounce buffers.
pub struct TxRing<R: DescRing<TxDesc> = DmaRing<TxDesc>, B: DescBuf = DmaBox> {
    pub desc: R,
    pub bufs: Vec<B>,
    /// The length of the frame in each slot, as it was given
    lens: Vec<u32>,
    /// Sent, and not yet in the device's statistics
    sent: Sent,
    pub cur: usize,
    pub dirty: usize,
}

impl TxRing<DmaRing<TxDesc>, DmaBox> {
    /// Allocate a coherent TX ring of `count` descriptors and `BUF_SIZE` buffers.
    pub fn alloc(dma_mask: u64, count: usize) -> ModResult<Self> {
        let desc = DmaRing::<TxDesc>::alloc(dma_mask, count, false).ok_or(ENOMEM)?;
        let bufs = alloc_bounce_bufs(dma_mask, count)?;
        let mut lens = Vec::new();
        lens.try_reserve_exact(count).map_err(|_| ENOMEM)?;
        lens.resize(count, 0);
        Ok(Self::from_parts(desc, bufs, lens))
    }
}

impl<R: DescRing<TxDesc>, B: DescBuf> TxRing<R, B> {
    /// Build a TX ring over `desc`, `bufs` and `lens` and clear all slots.
    pub fn from_parts(desc: R, bufs: Vec<B>, lens: Vec<u32>) -> Self {
        assert_eq!(desc.len(), bufs.len());
        assert_eq!(desc.len(), lens.len());
        let mut ring = Self {
            desc,
            bufs,
            lens,
            sent: Sent::default(),
            cur: 0,
            dirty: 0,
        };
        ring.reset_descriptors();
        ring
    }

    /// Number of slots in this ring.
    #[inline]
    pub fn len(&self) -> usize {
        self.desc.len()
    }

    /// Whether the ring has zero slots.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.desc.is_empty()
    }

    /// Base DMA address of slot 0.
    #[inline]
    pub fn dma_addr_raw(&self) -> u64 {
        self.desc.dma_addr_raw()
    }

    /// Clear all TX descriptors (CPU-owned) and bind each slot to its buffer DMA.
    pub fn reset_descriptors(&mut self) {
        let n = self.desc.len();
        for i in 0..n {
            let eor = if i + 1 == n { desc_bit::EOR } else { 0 };
            self.desc.write(
                i,
                TxDesc {
                    opts1: eor.to_le(),
                    opts2: 0,
                    addr: self.bufs[i].dma_addr_raw().to_le(),
                },
            );
        }
        self.desc.sync_for_device();
        self.cur = 0;
        self.dirty = 0;
    }

    /// Number of in-flight TX descriptors awaiting completion.
    #[inline]
    pub fn pending(&self) -> usize {
        let n = self.desc.len();
        (self.cur + n - self.dirty) % n
    }

    /// Number of free TX slots available (one sentinel slot distinguishes full/empty).
    #[inline]
    pub fn available(&self) -> usize {
        self.desc.len() - 1 - self.pending()
    }

    /// Reclaim completed TX descriptors (`OWN == 0`) and return how many freed.
    pub fn reclaim(&mut self) -> usize {
        let n = self.desc.len();
        let mut freed = 0;
        while self.dirty != self.cur {
            let opts1 = u32::from_le(
                self.desc
                    .read_field::<u32>(self.dirty, offset_of!(TxDesc, opts1)),
            );
            if opts1 & desc_bit::OWN != 0 {
                break;
            }
            self.sent += Sent::one(u64::from(self.lens[self.dirty]));
            self.dirty = (self.dirty + 1) % n;
            freed += 1;
        }
        freed
    }

    /// What was sent since the last call, for the device's statistics
    pub fn take_sent(&mut self) -> Sent {
        core::mem::take(&mut self.sent)
    }

    /// Enqueue one Ethernet frame into the next free TX slot.
    ///
    /// Frames shorter than `ETH_MIN_FRAME` (60 B) are zero-padded in the bounce
    /// buffer so every Realtek revision transmits a valid Ethernet frame.
    pub fn submit(&mut self, frame: &[u8]) -> ModResult<usize> {
        let len = frame.len();
        if len == 0 || len > BUF_SIZE {
            return Err(EMSGSIZE);
        }
        self.reclaim();
        let n = self.desc.len();
        let next = (self.cur + 1) % n;
        if next == self.dirty {
            return Err(ENOBUFS);
        }
        let idx = self.cur;
        self.bufs[idx].copy_from_slice(0, frame);
        self.lens[idx] = len as u32;
        let wire_len = if len < ETH_MIN_FRAME {
            self.bufs[idx].zero_range(len, ETH_MIN_FRAME - len);
            ETH_MIN_FRAME
        } else {
            len
        };
        let is_last = idx + 1 == n;
        let eor = if is_last { desc_bit::EOR } else { 0 };
        let opts1 = (desc_bit::OWN
            | eor
            | desc_bit::FS
            | desc_bit::LS
            | ((wire_len as u32) & desc_bit::LEN_MASK))
            .to_le();
        self.desc.write_field(
            idx,
            offset_of!(TxDesc, addr),
            self.bufs[idx].dma_addr_raw().to_le(),
        );
        self.desc.write_field(idx, offset_of!(TxDesc, opts2), 0u32);
        // Publish payload and address/opts2 before setting OWN.
        self.desc.sync_for_device();
        self.desc.write_field(idx, offset_of!(TxDesc, opts1), opts1);
        self.cur = next;
        Ok(idx)
    }
}

fn alloc_bounce_bufs(dma_mask: u64, count: usize) -> ModResult<Vec<DmaBox>> {
    let mut v = Vec::new();
    v.try_reserve_exact(count).map_err(|_| ENOMEM)?;
    for _ in 0..count {
        v.push(DmaBox::alloc(dma_mask, BUF_SIZE, false).ok_or(ENOMEM)?);
    }
    Ok(v)
}

#[cfg(test)]
pub(crate) mod test_mem {
    use super::*;
    use alloc::boxed::Box;
    use core::cell::RefCell;
    use core::ptr::NonNull;
    use hk_mod::dma::DmaRingView;

    pub struct HostRing<T: Pod> {
        backing: Box<[T]>,
        dma_base: u64,
    }

    impl<T: Pod> HostRing<T> {
        pub fn new(count: usize, dma_base: u64) -> Self {
            let backing = alloc::vec![T::zeroed(); count].into_boxed_slice();
            Self { backing, dma_base }
        }

        fn view(&self) -> DmaRingView<T> {
            let ptr = NonNull::new(self.backing.as_ptr().cast_mut()).unwrap();
            // SAFETY: `self.backing` is aligned, live, and covers `self.backing.len()` slots.
            unsafe { DmaRingView::from_raw_parts(ptr, self.backing.len()) }
        }
    }

    impl<T: Pod> DescRing<T> for HostRing<T> {
        fn len(&self) -> usize {
            self.backing.len()
        }

        fn dma_addr_raw(&self) -> u64 {
            self.dma_base
        }

        fn read(&self, idx: usize) -> T {
            self.view().read(idx)
        }

        fn write(&self, idx: usize, val: T) {
            self.view().write(idx, val);
        }

        fn read_field<F: Pod>(&self, idx: usize, byte_off: usize) -> F {
            self.view().read_field(idx, byte_off)
        }

        fn write_field<F: Pod>(&self, idx: usize, byte_off: usize, val: F) {
            self.view().write_field(idx, byte_off, val);
        }

        fn sync_for_device(&self) {
            hk_mod::dma::dma_wmb();
        }

        fn sync_for_cpu(&self) {
            hk_mod::dma::dma_rmb();
        }
    }

    pub struct HostBuf {
        pub data: RefCell<Vec<u8>>,
        dma_addr: u64,
    }

    impl HostBuf {
        pub fn new(size: usize, dma_addr: u64) -> Self {
            Self {
                data: RefCell::new(alloc::vec![0u8; size]),
                dma_addr,
            }
        }
    }

    impl DescBuf for HostBuf {
        fn dma_addr_raw(&self) -> u64 {
            self.dma_addr
        }

        fn copy_from_slice(&self, off: usize, src: &[u8]) {
            self.data.borrow_mut()[off..off + src.len()].copy_from_slice(src);
        }

        fn copy_to_slice(&self, off: usize, dst: &mut [u8]) {
            dst.copy_from_slice(&self.data.borrow()[off..off + dst.len()]);
        }

        fn zero_range(&self, off: usize, len: usize) {
            self.data.borrow_mut()[off..off + len].fill(0);
        }
    }

    pub fn host_rx_ring(count: usize, dma_base: u64) -> RxRing<HostRing<RxDesc>, HostBuf> {
        let desc = HostRing::new(count, dma_base);
        let bufs = (0..count)
            .map(|i| HostBuf::new(BUF_SIZE, dma_base + 0x10_0000 + (i * BUF_SIZE) as u64))
            .collect();
        RxRing::from_parts(desc, bufs)
    }

    pub fn host_tx_ring(count: usize, dma_base: u64) -> TxRing<HostRing<TxDesc>, HostBuf> {
        let desc = HostRing::new(count, dma_base);
        let bufs = (0..count)
            .map(|i| HostBuf::new(BUF_SIZE, dma_base + 0x20_0000 + (i * BUF_SIZE) as u64))
            .collect();
        TxRing::from_parts(desc, bufs, alloc::vec![0; count])
    }
}

#[cfg(test)]
mod tests {
    use super::test_mem::*;
    use super::*;

    #[test]
    fn rx_desc_layout_and_decode() {
        let ring = host_rx_ring(8, 0x1_0000_0000);
        for i in 0..8 {
            let d = ring.desc.read(i);
            let st = d.status();
            assert_ne!(st & desc_bit::OWN, 0);
            assert_eq!(st & desc_bit::LEN_MASK, BUF_SIZE as u32);
            assert_eq!(st & desc_bit::EOR != 0, i == 7);
            assert_eq!(u64::from_le(d.addr), ring.bufs[i].dma_addr_raw());
        }

        // Still owned by NIC.
        assert_eq!(
            decode_rx_status(desc_bit::OWN | 64, 0, BUF_SIZE),
            RxOutcome::Pending
        );

        // Valid TCP/IP multicast frame with VLAN tag 0x0064 (swapped on wire = 0x6400).
        let opts1 = desc_bit::FS
            | desc_bit::LS
            | rx_bit::MCAST
            | rx_bit::PROTO_TCP
            | (64 + ETH_FCS_LEN as u32);
        let opts2 = rx_bit::VLAN_TAG | u32::from(0x0064u16.swap_bytes());
        assert_eq!(
            decode_rx_status(opts1, opts2, BUF_SIZE),
            RxOutcome::Packet {
                frame_len: 64,
                multicast: true,
                broadcast: false,
                csum_ok: true,
                vlan_tci: Some(0x0064),
            }
        );

        // Checksum failure clears csum_ok.
        assert_eq!(
            decode_rx_status(opts1 | rx_bit::TCP_FAIL, 0, BUF_SIZE),
            RxOutcome::Packet {
                frame_len: 64,
                multicast: true,
                broadcast: false,
                csum_ok: false,
                vlan_tci: None,
            }
        );

        // CRC / error summary.
        let err_st = desc_bit::FS | desc_bit::LS | rx_bit::RES | rx_bit::CRC | 64;
        assert_eq!(
            decode_rx_status(err_st, 0, BUF_SIZE),
            RxOutcome::Error { status: err_st }
        );

        // Fragmented frame (missing LS) or short frame (< 18 B).
        let frag_st = desc_bit::FS | 100;
        assert_eq!(
            decode_rx_status(frag_st, 0, BUF_SIZE),
            RxOutcome::Dropped { status: frag_st }
        );
        let short_st = desc_bit::FS | desc_bit::LS | 17;
        assert_eq!(
            decode_rx_status(short_st, 0, BUF_SIZE),
            RxOutcome::Dropped { status: short_st }
        );
    }

    #[test]
    fn tx_ring_submit_full_reclaim_and_eor_wrap() {
        let mut tx = host_tx_ring(4, 0x2_0000_0000);
        assert_eq!(tx.available(), 3);
        assert_eq!(tx.pending(), 0);

        // Short frame padded to 60 B.
        let short = [0xABu8; 20];
        let idx0 = tx.submit(&short).unwrap();
        assert_eq!(idx0, 0);
        let d0 = tx.desc.read(0);
        assert_eq!(
            u32::from_le(d0.opts1) & desc_bit::LEN_MASK,
            ETH_MIN_FRAME as u32
        );
        assert_eq!(u32::from_le(d0.opts1) & desc_bit::EOR, 0);
        let mut wire = [0u8; ETH_MIN_FRAME];
        tx.bufs[0].copy_to_slice(0, &mut wire);
        assert_eq!(&wire[..20], &short);
        assert!(wire[20..].iter().all(|&b| b == 0));

        // Fill remaining 2 slots (sentinel keeps 1 slot empty).
        let pkt = [0x55u8; 100];
        assert_eq!(tx.submit(&pkt).unwrap(), 1);
        assert_eq!(tx.submit(&pkt).unwrap(), 2);
        assert_eq!(tx.available(), 0);
        assert_eq!(tx.submit(&pkt), Err(ENOBUFS));

        // Simulate hardware completing slots 0 and 1.
        for i in 0..2 {
            let st = u32::from_le(tx.desc.read_field::<u32>(i, offset_of!(TxDesc, opts1)));
            tx.desc
                .write_field(i, offset_of!(TxDesc, opts1), (st & !desc_bit::OWN).to_le());
        }
        assert_eq!(tx.reclaim(), 2);
        assert_eq!(tx.available(), 2);

        // Submit slot 3 (last slot) -> must carry EOR bit!
        assert_eq!(tx.submit(&pkt).unwrap(), 3);
        let d3 = tx.desc.read(3);
        assert_ne!(u32::from_le(d3.opts1) & desc_bit::EOR, 0);
        assert_ne!(u32::from_le(d3.opts1) & desc_bit::OWN, 0);
        // Next submit wraps to slot 0 without EOR.
        assert_eq!(tx.submit(&pkt).unwrap(), 0);
        let d0_wrap = tx.desc.read(0);
        assert_eq!(u32::from_le(d0_wrap.opts1) & desc_bit::EOR, 0);

        // Reject 0-byte or oversized frames.
        assert_eq!(tx.submit(&[]), Err(EMSGSIZE));
        let huge = alloc::vec![0u8; BUF_SIZE + 1];
        assert_eq!(tx.submit(&huge), Err(EMSGSIZE));
    }
}
