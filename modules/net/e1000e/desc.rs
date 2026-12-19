//! Intel e1000e 16-byte coherent DMA RX/TX descriptor definitions and ring
//! helpers (`struct e1000_tx_desc` / legacy `RxDesc`).

use alloc::vec::Vec;
use core::mem::offset_of;

use hk_mod::dma::{DmaBox, DmaRing};
use hk_mod::err::{EMSGSIZE, ENOBUFS, ENOMEM, ModResult};
use hk_mod::pod::Pod;

/// Default RX/TX descriptor ring depth (matches Linux `E1000_DEFAULT_RXD` / `E1000_DEFAULT_TXD`).
pub const RING_SIZE: usize = 256;

/// Coherent packet bounce buffer size per descriptor slot.
pub const BUF_SIZE: usize = 2048;

/// Minimum Ethernet header length (dst + src + ethertype).
pub const ETH_HLEN: usize = 14;

/// Maximum Ethernet frame payload accepted from hardware (FCS stripped via `RCTL.SECRC`).
pub const MAX_RX_FRAME: usize = 1522;

/// Legacy 16-byte Intel e1000e RX descriptor (`RFCTL.EXTEN = 0`).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub checksum: u16,
    pub status: u8,
    pub errors: u8,
    pub special: u16,
}

/// Legacy 16-byte Intel e1000e TX descriptor (`DEXT = 0`, `struct e1000_tx_desc`).
#[repr(C, align(16))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub cso: u8,
    pub cmd: u8,
    pub status: u8,
    pub css: u8,
    pub special: u16,
}

const _: () = assert!(core::mem::size_of::<RxDesc>() == 16);
const _: () = assert!(core::mem::align_of::<RxDesc>() == 16);
const _: () = assert!(core::mem::size_of::<TxDesc>() == 16);
const _: () = assert!(core::mem::align_of::<TxDesc>() == 16);

hk_mod::pod!(
    RxDesc {
        buffer_addr,
        length,
        checksum,
        status,
        errors,
        special,
    };
    TxDesc {
        buffer_addr,
        length,
        cso,
        cmd,
        status,
        css,
        special,
    };
);

/// RX descriptor `status` bits (`defines.h`).
pub mod rxd_stat {
    pub const DD: u8 = 1 << 0;
    pub const EOP: u8 = 1 << 1;
    pub const IXSM: u8 = 1 << 2;
    pub const VP: u8 = 1 << 3;
    pub const UDPCS: u8 = 1 << 4;
    pub const TCPCS: u8 = 1 << 5;
}

/// RX descriptor `errors` bits (`defines.h`).
pub mod rxd_err {
    pub const CE: u8 = 1 << 0;
    pub const SE: u8 = 1 << 1;
    pub const SEQ: u8 = 1 << 2;
    pub const CXE: u8 = 1 << 4;
    pub const TCPE: u8 = 1 << 5;
    pub const IPE: u8 = 1 << 6;
    pub const RXE: u8 = 1 << 7;

    /// Frame-level errors that invalidate the packet (`E1000_RXD_ERR_FRAME_ERR_MASK`).
    pub const FRAME_ERR_MASK: u8 = CE | SE | SEQ | CXE | RXE;
}

/// TX descriptor `cmd` bits (`defines.h`, byte offset 11).
pub mod txd_cmd {
    pub const EOP: u8 = 1 << 0;
    pub const IFCS: u8 = 1 << 1;
    pub const IC: u8 = 1 << 2;
    pub const RS: u8 = 1 << 3;
    pub const DEXT: u8 = 1 << 5;
    pub const VLE: u8 = 1 << 6;
    pub const IDE: u8 = 1 << 7;

    /// Default command byte for a single-segment Ethernet frame.
    pub const DEFAULT_EOP: u8 = EOP | IFCS | RS;
}

/// TX descriptor `status` bits (`defines.h`, byte offset 12).
pub mod txd_stat {
    pub const DD: u8 = 1 << 0;
    pub const EC: u8 = 1 << 1;
    pub const LC: u8 = 1 << 2;
}

impl RxDesc {
    /// Build a fresh RX descriptor bound to `buf_dma`.
    #[inline]
    pub const fn for_buffer(buf_dma: u64) -> Self {
        Self {
            buffer_addr: buf_dma.to_le(),
            length: 0,
            checksum: 0,
            status: 0,
            errors: 0,
            special: 0,
        }
    }
}

impl TxDesc {
    /// Build a fresh idle TX descriptor bound to `buf_dma`.
    #[inline]
    pub const fn for_buffer(buf_dma: u64) -> Self {
        Self {
            buffer_addr: buf_dma.to_le(),
            length: 0,
            cso: 0,
            cmd: 0,
            status: 0,
            css: 0,
            special: 0,
        }
    }

    /// Build a single-segment TX descriptor ready to transmit `len` bytes.
    #[inline]
    pub const fn single_segment(buf_dma: u64, len: u16) -> Self {
        Self {
            buffer_addr: buf_dma.to_le(),
            length: len.to_le(),
            cso: 0,
            cmd: txd_cmd::DEFAULT_EOP,
            status: 0,
            css: 0,
            special: 0,
        }
    }
}

/// Decoded outcome of one RX descriptor slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxOutcome {
    /// Hardware has not yet written back `DD`.
    Pending,
    /// Valid single-segment Ethernet frame of `frame_len` bytes.
    Packet { frame_len: usize },
    /// Hardware reported a frame-level RX error (`CE`/`SE`/`SEQ`/`CXE`/`RXE`).
    Error { errors: u8 },
    /// Fragmented (`!EOP`) or out-of-range length frame.
    Dropped { status: u8, length: usize },
}

/// Decode an RX descriptor's completion fields (`status`, `errors`, CPU-endian `length`).
pub const fn decode_rx_desc(status: u8, errors: u8, length: u16) -> RxOutcome {
    if status & rxd_stat::DD == 0 {
        return RxOutcome::Pending;
    }
    if errors & rxd_err::FRAME_ERR_MASK != 0 {
        return RxOutcome::Error { errors };
    }
    let len = length as usize;
    if status & rxd_stat::EOP == 0 || len < ETH_HLEN || len > MAX_RX_FRAME {
        return RxOutcome::Dropped {
            status,
            length: len,
        };
    }
    RxOutcome::Packet { frame_len: len }
}

/// Abstraction over a coherent descriptor ring (`DmaRing<T>` in production, host memory in tests).
pub trait DescRing<T: Pod> {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn byte_len(&self) -> usize {
        self.len() * core::mem::size_of::<T>()
    }
    fn dma_addr_raw(&self) -> u64;
    fn read(&self, idx: usize) -> T;
    fn write(&self, idx: usize, val: T);
    fn read_field<F: Pod>(&self, idx: usize, byte_off: usize) -> F;
    fn write_field<F: Pod>(&self, idx: usize, byte_off: usize, val: F);
    fn sync_for_device(&self);
    fn sync_for_cpu(&self);
}

/// Abstraction over a coherent packet bounce buffer (`DmaBox` in production, host memory in tests).
pub trait DescBuf {
    fn dma_addr_raw(&self) -> u64;
    fn copy_from_slice(&self, off: usize, src: &[u8]);
    fn copy_to_slice(&self, off: usize, dst: &mut [u8]);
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
}

/// Coherent DMA RX descriptor ring with preallocated 2 KiB bounce buffers.
pub struct RxRing<R: DescRing<RxDesc> = DmaRing<RxDesc>, B: DescBuf = DmaBox> {
    pub desc: R,
    pub bufs: Vec<B>,
    pub next: usize,
    pub napi_off: bool,
}

impl RxRing<DmaRing<RxDesc>, DmaBox> {
    /// Allocate a coherent RX ring of `count` descriptors and `BUF_SIZE` bounce buffers.
    pub fn alloc(dma_mask: u64, count: usize) -> ModResult<Self> {
        let desc = DmaRing::<RxDesc>::alloc(dma_mask, count, false).ok_or(ENOMEM)?;
        let bufs = alloc_bounce_bufs(dma_mask, count)?;
        Ok(Self::from_parts(desc, bufs))
    }
}

impl<R: DescRing<RxDesc>, B: DescBuf> RxRing<R, B> {
    /// Construct an RX ring over `desc` and `bufs` and initialize all descriptors.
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

    #[inline]
    pub fn len(&self) -> usize {
        self.desc.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.desc.is_empty()
    }

    #[inline]
    pub fn byte_len(&self) -> usize {
        self.desc.byte_len()
    }

    #[inline]
    pub fn dma_addr_raw(&self) -> u64 {
        self.desc.dma_addr_raw()
    }

    /// Reinitialize every RX slot for hardware reception and reset `next = 0`.
    pub fn reset_descriptors(&mut self) {
        let n = self.desc.len();
        for i in 0..n {
            self.desc
                .write(i, RxDesc::for_buffer(self.bufs[i].dma_addr_raw()));
        }
        self.desc.sync_for_device();
        self.next = 0;
    }

    /// Inspect the next RX descriptor without advancing `self.next`.
    pub fn peek(&self) -> RxOutcome {
        let idx = self.next;
        let st: u8 = self.desc.read_field(idx, offset_of!(RxDesc, status));
        if st & rxd_stat::DD == 0 {
            return RxOutcome::Pending;
        }
        self.desc.sync_for_cpu();
        let len = u16::from_le(self.desc.read_field::<u16>(idx, offset_of!(RxDesc, length)));
        let errors: u8 = self.desc.read_field(idx, offset_of!(RxDesc, errors));
        decode_rx_desc(st, errors, len)
    }

    /// Clear completion fields on `self.next`, advance `self.next`, and return
    /// the reposted slot index (for updating `RDT`).
    pub fn repost_and_advance(&mut self) -> usize {
        let idx = self.next;
        self.desc.write_field(idx, offset_of!(RxDesc, status), 0u8);
        self.desc.write_field(idx, offset_of!(RxDesc, errors), 0u8);
        self.desc.write_field(idx, offset_of!(RxDesc, length), 0u16);
        self.next = (idx + 1) % self.desc.len();
        idx
    }
}

/// Coherent DMA TX descriptor ring with preallocated 2 KiB bounce buffers.
pub struct TxRing<R: DescRing<TxDesc> = DmaRing<TxDesc>, B: DescBuf = DmaBox> {
    pub desc: R,
    pub bufs: Vec<B>,
    pub tail: usize,
    pub clean: usize,
}

impl TxRing<DmaRing<TxDesc>, DmaBox> {
    /// Allocate a coherent TX ring of `count` descriptors and `BUF_SIZE` bounce buffers.
    pub fn alloc(dma_mask: u64, count: usize) -> ModResult<Self> {
        let desc = DmaRing::<TxDesc>::alloc(dma_mask, count, false).ok_or(ENOMEM)?;
        let bufs = alloc_bounce_bufs(dma_mask, count)?;
        Ok(Self::from_parts(desc, bufs))
    }
}

impl<R: DescRing<TxDesc>, B: DescBuf> TxRing<R, B> {
    /// Construct a TX ring over `desc` and `bufs` and initialize all descriptors.
    pub fn from_parts(desc: R, bufs: Vec<B>) -> Self {
        assert_eq!(desc.len(), bufs.len());
        let mut ring = Self {
            desc,
            bufs,
            tail: 0,
            clean: 0,
        };
        ring.reset_descriptors();
        ring
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.desc.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.desc.is_empty()
    }

    #[inline]
    pub fn byte_len(&self) -> usize {
        self.desc.byte_len()
    }

    #[inline]
    pub fn dma_addr_raw(&self) -> u64 {
        self.desc.dma_addr_raw()
    }

    /// Clear all TX descriptors and reset `tail = 0, clean = 0`.
    pub fn reset_descriptors(&mut self) {
        let n = self.desc.len();
        for i in 0..n {
            self.desc
                .write(i, TxDesc::for_buffer(self.bufs[i].dma_addr_raw()));
        }
        self.desc.sync_for_device();
        self.tail = 0;
        self.clean = 0;
    }

    /// Number of in-flight TX descriptors awaiting hardware completion.
    #[inline]
    pub fn pending(&self) -> usize {
        let n = self.desc.len();
        (self.tail + n - self.clean) % n
    }

    /// Number of free TX slots (one sentinel slot distinguishes full vs empty).
    #[inline]
    pub fn available(&self) -> usize {
        self.desc.len() - 1 - self.pending()
    }

    /// Reclaim completed TX descriptors (`DD != 0`) and return how many freed.
    pub fn reclaim(&mut self) -> usize {
        let n = self.desc.len();
        let mut freed = 0;
        while self.clean != self.tail {
            let st: u8 = self.desc.read_field(self.clean, offset_of!(TxDesc, status));
            if st & txd_stat::DD == 0 {
                break;
            }
            self.clean = (self.clean + 1) % n;
            freed += 1;
        }
        freed
    }

    /// Copy `frame` into the next free TX slot, publish the descriptor, advance
    /// `self.tail`, and return the new `TDT` value.
    pub fn submit(&mut self, frame: &[u8]) -> ModResult<usize> {
        let len = frame.len();
        if len == 0 || len > BUF_SIZE {
            return Err(EMSGSIZE);
        }
        self.reclaim();
        let n = self.desc.len();
        let next = (self.tail + 1) % n;
        if next == self.clean {
            return Err(ENOBUFS);
        }
        let i = self.tail;
        self.bufs[i].copy_from_slice(0, frame);
        self.desc
            .write_field(i, offset_of!(TxDesc, length), (len as u16).to_le());
        self.desc.write_field(i, offset_of!(TxDesc, cso), 0u8);
        self.desc.write_field(i, offset_of!(TxDesc, css), 0u8);
        self.desc.write_field(i, offset_of!(TxDesc, special), 0u16);
        self.desc.write_field(i, offset_of!(TxDesc, status), 0u8);
        self.desc.sync_for_device();
        self.desc
            .write_field(i, offset_of!(TxDesc, cmd), txd_cmd::DEFAULT_EOP);
        self.tail = next;
        Ok(next)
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
        TxRing::from_parts(desc, bufs)
    }
}

#[cfg(test)]
mod tests {
    use super::test_mem::*;
    use super::*;

    #[test]
    fn descriptor_offsets_and_encoding() {
        assert_eq!(offset_of!(RxDesc, buffer_addr), 0);
        assert_eq!(offset_of!(RxDesc, length), 8);
        assert_eq!(offset_of!(RxDesc, checksum), 10);
        assert_eq!(offset_of!(RxDesc, status), 12);
        assert_eq!(offset_of!(RxDesc, errors), 13);
        assert_eq!(offset_of!(RxDesc, special), 14);

        assert_eq!(offset_of!(TxDesc, buffer_addr), 0);
        assert_eq!(offset_of!(TxDesc, length), 8);
        assert_eq!(offset_of!(TxDesc, cso), 10);
        assert_eq!(offset_of!(TxDesc, cmd), 11);
        assert_eq!(offset_of!(TxDesc, status), 12);
        assert_eq!(offset_of!(TxDesc, css), 13);
        assert_eq!(offset_of!(TxDesc, special), 14);

        let tx = TxDesc::single_segment(0x1_2345_6780, 1514);
        assert_eq!(u64::from_le(tx.buffer_addr), 0x1_2345_6780);
        assert_eq!(u16::from_le(tx.length), 1514);
        assert_eq!(tx.cmd, txd_cmd::EOP | txd_cmd::IFCS | txd_cmd::RS);
        assert_eq!(tx.status, 0);
    }

    #[test]
    fn rx_desc_decode_and_ring_wrap() {
        assert_eq!(decode_rx_desc(0, 0, 64), RxOutcome::Pending);
        assert_eq!(
            decode_rx_desc(rxd_stat::DD | rxd_stat::EOP, 0, 64),
            RxOutcome::Packet { frame_len: 64 }
        );
        // Checksum-only error bits (IPE/TCPE) are not hard frame errors.
        assert_eq!(
            decode_rx_desc(
                rxd_stat::DD | rxd_stat::EOP,
                rxd_err::IPE | rxd_err::TCPE,
                128
            ),
            RxOutcome::Packet { frame_len: 128 }
        );
        // CRC error is a hard RX error.
        assert_eq!(
            decode_rx_desc(rxd_stat::DD | rxd_stat::EOP, rxd_err::CE, 64),
            RxOutcome::Error {
                errors: rxd_err::CE,
            }
        );
        // Missing EOP or short/oversized length is dropped.
        assert_eq!(
            decode_rx_desc(rxd_stat::DD, 0, 100),
            RxOutcome::Dropped {
                status: rxd_stat::DD,
                length: 100,
            }
        );
        assert_eq!(
            decode_rx_desc(rxd_stat::DD | rxd_stat::EOP, 0, 13),
            RxOutcome::Dropped {
                status: rxd_stat::DD | rxd_stat::EOP,
                length: 13,
            }
        );

        let mut rx = host_rx_ring(4, 0x1_0000_0000);
        assert_eq!(rx.byte_len(), 64);
        assert_eq!(rx.peek(), RxOutcome::Pending);
        for slot in 0..6 {
            let idx = slot % 4;
            rx.desc.write_field(
                idx,
                offset_of!(RxDesc, length),
                (60u16 + idx as u16).to_le(),
            );
            rx.desc.write_field(
                idx,
                offset_of!(RxDesc, status),
                rxd_stat::DD | rxd_stat::EOP,
            );
            assert_eq!(
                rx.peek(),
                RxOutcome::Packet {
                    frame_len: 60 + idx,
                }
            );
            let reposted = rx.repost_and_advance();
            assert_eq!(reposted, idx);
            let d = rx.desc.read(idx);
            assert_eq!(d.status, 0);
            assert_eq!(d.errors, 0);
            assert_eq!(d.length, 0);
            assert_eq!(u64::from_le(d.buffer_addr), rx.bufs[idx].dma_addr_raw());
        }
        assert_eq!(rx.next, 2);
    }

    #[test]
    fn tx_ring_submit_full_reclaim_and_wrap() {
        let mut tx = host_tx_ring(4, 0x2_0000_0000);
        assert_eq!(tx.available(), 3);
        assert_eq!(tx.pending(), 0);

        let pkt = [0x42u8; 64];
        assert_eq!(tx.submit(&pkt), Ok(1));
        assert_eq!(tx.submit(&pkt), Ok(2));
        assert_eq!(tx.submit(&pkt), Ok(3));
        assert_eq!(tx.available(), 0);
        assert_eq!(tx.submit(&pkt), Err(ENOBUFS));

        let d0 = tx.desc.read(0);
        assert_eq!(u16::from_le(d0.length), 64);
        assert_eq!(d0.cmd, txd_cmd::DEFAULT_EOP);

        // Complete slots 0 and 1.
        tx.desc
            .write_field(0, offset_of!(TxDesc, status), txd_stat::DD);
        tx.desc
            .write_field(1, offset_of!(TxDesc, status), txd_stat::DD);
        assert_eq!(tx.reclaim(), 2);
        assert_eq!(tx.available(), 2);

        // Wrap tail around 3 -> 0 -> 1.
        assert_eq!(tx.submit(&pkt), Ok(0));
        assert_eq!(tx.submit(&pkt), Ok(1));
        assert_eq!(tx.available(), 0);

        // Reject empty and oversized frames.
        assert_eq!(tx.submit(&[]), Err(EMSGSIZE));
        let huge = alloc::vec![0u8; BUF_SIZE + 1];
        assert_eq!(tx.submit(&huge), Err(EMSGSIZE));
    }
}
