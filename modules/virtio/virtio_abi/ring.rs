//! Split virtqueue ring logic (virtio 1.2 section 2.7)
//!
//! Linux reference: drivers/virtio/virtio_ring.c (split ring, indirect
//! descriptors, event index).
//!
//! [`Vring`] works through checked volatile [`DmaRingView`] windows over ring
//! memory the caller provides (coherent DMA memory in the kernel, a heap
//! buffer in host unit tests), so the index math, free list and barrier
//! placement are tested on the host with no raw pointers on the data path.
//!
//! Memory layout (one allocation, little-endian fields):
//!
//! ```text
//! 0               descriptor table: num x {addr u64, len u32, flags u16, next u16}
//! avail           avail ring: flags u16, idx u16, ring[num] u16, (used_event u16)
//! used (64-al.)   used ring:  flags u16, idx u16, ring[num] {id u32, len u32}, (avail_event u16)
//! ```
//!
//! The free list and descriptor chains are tracked in a driver-private
//! shadow (`next`, Linux `desc_extra`): the driver never trusts link
//! fields in memory the device can write.
//!
//! Indirect descriptors (VIRTIO_RING_F_INDIRECT_DESC, spec 2.7.5.3): a
//! request's chain is written to a table of its own ([`set_chain`],
//! Linux alloc_indirect_split), which the caller allocates and DMA-maps;
//! one ring descriptor points at it ([`Vring::add_indirect`]), so a big
//! request takes one ring slot instead of one per buffer.
//!
//! Event index (VIRTIO_RING_F_EVENT_IDX, spec 2.7.7, 2.7.10): with it
//! negotiated ([`Vring::set_event_idx`]) the flags are hints the other
//! side ignores. The device publishes `avail_event` (after the used
//! ring): the driver notifies only when its new avail index passes it
//! since the last notification (Linux virtqueue_kick_prepare_split,
//! [`need_event`]). The driver publishes `used_event` (after the avail
//! ring): the device interrupts only when its used index passes it, so
//! the driver moves it to the next entry it will consume whenever it
//! wants interrupts (`get`, `enable_cb`).

use alloc::vec;
use alloc::vec::Vec;
use core::ptr::NonNull;
use core::sync::atomic::{Ordering, fence};

use hk_mod::dma::{DmaAddr, DmaRingView};
#[cfg(not(test))]
use hk_mod::dma::{dma_rmb, dma_wmb};

#[cfg(test)]
fn dma_rmb() {
    fence(Ordering::Acquire);
}
#[cfg(test)]
fn dma_wmb() {
    fence(Ordering::Release);
}

/// Descriptor continues via `next`
const VRING_DESC_F_NEXT: u16 = 1;
/// Buffer is device-writable
const VRING_DESC_F_WRITE: u16 = 2;
/// Buffer is a table of descriptors
const VRING_DESC_F_INDIRECT: u16 = 4;
/// Driver: do not interrupt on used buffers (a hint)
const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;
/// Device: do not notify on available buffers (a hint)
const VRING_USED_F_NO_NOTIFY: u16 = 1;

/// Largest queue we use (also bounds memory per queue)
pub const VRING_MAX: u16 = 256;

/// One scatter-gather element: a typed DMA address and byte length
#[derive(Clone, Copy, Debug)]
pub struct Sg {
    addr: u64,
    pub len: u32,
}

impl Sg {
    /// Create a scatter-gather element from a typed [`DmaAddr`] and byte length
    #[inline]
    pub const fn new(addr: DmaAddr, len: u32) -> Self {
        Self {
            addr: addr.raw(),
            len,
        }
    }

    /// Raw DMA address of this segment
    #[inline]
    pub const fn addr(self) -> u64 {
        self.addr
    }

    #[cfg(test)]
    const fn from_raw_test(addr: u64, len: u32) -> Self {
        Self { addr, len }
    }
}

/// Errors from [`Vring::add`]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VqError {
    /// Not enough free descriptors
    NoSpace,
    /// No buffers given
    Empty,
}

/// One descriptor (struct vring_desc), little-endian: in the ring, or
/// in an indirect table
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

const _: () = assert!(core::mem::size_of::<Desc>() == 16);

hk_mod::pod!(Desc {
    addr,
    len,
    flags,
    next,
});

impl Desc {
    /// Raw little-endian DMA address stored in this descriptor
    #[inline]
    pub const fn addr(&self) -> u64 {
        u64::from_le(self.addr)
    }

    /// Byte length stored in this descriptor
    #[inline]
    pub const fn len(&self) -> u32 {
        u32::from_le(self.len)
    }

    /// Whether this descriptor has zero length
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// One used-ring entry (`struct vring_used_elem`), little-endian
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct UsedElem {
    id: u32,
    len: u32,
}

const _: () = assert!(core::mem::size_of::<UsedElem>() == 8);

hk_mod::pod!(UsedElem { id, len });

/// Flags of descriptor `k` of a chain of `total`: device-writable if
/// `write`, linked to the next unless last
fn chain_flags(write: bool, k: usize, total: usize) -> u16 {
    let mut flags = if write { VRING_DESC_F_WRITE } else { 0 };
    if k + 1 < total {
        flags |= VRING_DESC_F_NEXT;
    }
    flags
}

/// Entry `k` of a chain written to `table`, which holds exactly the
/// chain (Linux alloc_indirect_split + virtqueue_add_desc_split): buffer
/// `sg`, device-writable if `write`, linked to entry k + 1 unless last.
/// The device-readable buffers must come first
pub fn set_chain(table: &mut [Desc], k: usize, sg: Sg, write: bool) {
    let flags = chain_flags(write, k, table.len());
    table[k] = Desc {
        addr: sg.addr.to_le(),
        len: sg.len.to_le(),
        flags: flags.to_le(),
        // Truncation only on the last entry, whose link is unused
        next: ((k + 1) as u16).to_le(),
    };
}

/// Byte offsets of the three parts in one allocation
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub avail: usize,
    pub used: usize,
    pub size: usize,
}

impl Layout {
    /// Layout for `num` entries (a power of two)
    pub fn new(num: u16) -> Self {
        let n = num as usize;
        let avail = 16 * n;
        // used ring: 4-byte alignment required; a cache line keeps the
        // device-written part apart from the driver-written one
        let used = (avail + 6 + 2 * n).next_multiple_of(64);
        Self {
            avail,
            used,
            size: used + 6 + 8 * n,
        }
    }
}

/// Queue size to use for a device maximum `max` (0 = queue absent)
pub fn pick_size(max: u16) -> Option<u16> {
    if max == 0 {
        return None;
    }
    // Split rings may have any size up to 32768 in virtio 1.x, but the
    // index math below wants a power of two (all real devices use one)
    let n = max.min(VRING_MAX);
    Some(if n.is_power_of_two() {
        n
    } else {
        1 << (15 - n.leading_zeros())
    })
}

/// Split ring state (driver side)
pub struct Vring {
    num: u16,
    #[cfg_attr(not(test), expect(dead_code, reason = "inspected by unit tests"))]
    lay: Layout,
    desc: DmaRingView<Desc>,
    /// `[flags, idx, ring[0..num], used_event]` (len `3 + num`)
    avail: DmaRingView<u16>,
    /// `[flags, idx]` (len 2)
    used_hdr: DmaRingView<u16>,
    /// `ring[0..num]` (len `num`)
    used_ring: DmaRingView<UsedElem>,
    /// `[avail_event]` (len 1)
    avail_event: DmaRingView<u16>,
    /// Head of the free descriptor list
    free_head: u16,
    num_free: u16,
    /// Our copy of avail.idx (free-running)
    avail_idx: u16,
    /// Next used-ring entry to consume (free-running)
    last_used: u16,
    /// Shadow links: free list and chains
    next: Vec<u16>,
    /// Descriptors in the chain starting at each head (0 = not a head)
    chain: Vec<u16>,
    /// Caller's token per chain head
    tokens: Vec<usize>,
    /// The device returned an invalid used entry
    broken: bool,
    /// VIRTIO_RING_F_EVENT_IDX was negotiated
    event: bool,
    /// `avail_idx` when the device was last asked about a notification
    kicked: u16,
}

impl Vring {
    /// Set up a ring of `num` (power of two) entries over zeroed memory at
    /// `base` of at least `Layout::new(num).size` bytes, 64-byte aligned
    ///
    /// # Safety
    /// `base` must be non-null, 64-byte aligned, and stay valid and unaliased
    /// (except by the device) for the life of the ring and any [`VringCb`]
    /// cloned from it.
    pub unsafe fn new(base: *mut u8, num: u16) -> Self {
        assert!(num.is_power_of_two() && !base.is_null());
        let n = num as usize;
        let lay = Layout::new(num);

        // SAFETY: `base` covers `lay.size` bytes, 64-byte aligned (caller contract).
        let desc =
            unsafe { DmaRingView::from_raw_parts(NonNull::new_unchecked(base.cast::<Desc>()), n) };
        // SAFETY: avail ring `[lay.avail .. lay.avail + 2*(3 + n))` lies inside `lay.size`.
        let avail = unsafe {
            DmaRingView::from_raw_parts(
                NonNull::new_unchecked(base.add(lay.avail).cast::<u16>()),
                3 + n,
            )
        };
        // SAFETY: used ring header `[lay.used .. lay.used + 4)` lies inside `lay.size`.
        let used_hdr = unsafe {
            DmaRingView::from_raw_parts(NonNull::new_unchecked(base.add(lay.used).cast::<u16>()), 2)
        };
        // SAFETY: used ring elements `[lay.used + 4 .. lay.used + 4 + 8*n)` lie inside `lay.size`.
        let used_ring = unsafe {
            DmaRingView::from_raw_parts(
                NonNull::new_unchecked(base.add(lay.used + 4).cast::<UsedElem>()),
                n,
            )
        };
        // SAFETY: `avail_event` u16 at `lay.used + 4 + 8*n` lies inside `lay.size`.
        let avail_event = unsafe {
            DmaRingView::from_raw_parts(
                NonNull::new_unchecked(base.add(lay.used + 4 + 8 * n).cast::<u16>()),
                1,
            )
        };

        let mut next = vec![0u16; n];
        for (i, l) in next.iter_mut().enumerate() {
            *l = (i + 1) as u16;
        }
        Self {
            num,
            lay,
            desc,
            avail,
            used_hdr,
            used_ring,
            avail_event,
            free_head: 0,
            num_free: num,
            avail_idx: 0,
            last_used: 0,
            next,
            chain: vec![0; n],
            tokens: vec![0; n],
            broken: false,
            event: false,
            kicked: 0,
        }
    }

    /// Use the event index (VIRTIO_RING_F_EVENT_IDX negotiated), before
    /// the first buffer
    pub fn set_event_idx(&mut self) {
        self.event = true;
    }

    pub fn num(&self) -> u16 {
        self.num
    }

    pub fn num_free(&self) -> u16 {
        self.num_free
    }

    pub fn is_broken(&self) -> bool {
        self.broken
    }

    /// Expose a chain of `out` (device-readable) then `inb`
    /// (device-writable) buffers; `token` comes back from [`Vring::get`]
    pub fn add(&mut self, out: &[Sg], inb: &[Sg], token: usize) -> Result<(), VqError> {
        let total = out.len() + inb.len();
        if total == 0 {
            return Err(VqError::Empty);
        }
        if total > self.num_free as usize {
            return Err(VqError::NoSpace);
        }
        let head = self.free_head;
        let mut i = head;
        for (k, sg) in out.iter().chain(inb).enumerate() {
            let flags = chain_flags(k >= out.len(), k, total);
            let next = self.next[i as usize];
            self.desc.write(
                i as usize,
                Desc {
                    addr: sg.addr.to_le(),
                    len: sg.len.to_le(),
                    flags: flags.to_le(),
                    next: next.to_le(),
                },
            );
            i = next;
        }
        self.free_head = i;
        self.publish(head, total as u16, token);
        Ok(())
    }

    /// Expose a chain written by [`set_chain`] as direct ring
    /// descriptors, for a device without indirect descriptors
    pub fn add_chain(&mut self, table: &[Desc], token: usize) -> Result<(), VqError> {
        let total = table.len();
        if total == 0 {
            return Err(VqError::Empty);
        }
        if total > self.num_free as usize {
            return Err(VqError::NoSpace);
        }
        let head = self.free_head;
        let mut i = head;
        for t in table {
            let next = self.next[i as usize];
            self.desc.write(
                i as usize,
                Desc {
                    addr: t.addr,
                    len: t.len,
                    flags: t.flags,
                    next: next.to_le(),
                },
            );
            i = next;
        }
        self.free_head = i;
        self.publish(head, total as u16, token);
        Ok(())
    }

    /// Expose an indirect table of `n` descriptors at DMA address
    /// `table` (written by [`set_chain`], mapped for the device until
    /// `token` comes back from [`Vring::get`]): one ring descriptor
    pub fn add_indirect(&mut self, table: DmaAddr, n: u16, token: usize) -> Result<(), VqError> {
        self.add_indirect_raw(table.raw(), n, token)
    }

    fn add_indirect_raw(&mut self, table: u64, n: u16, token: usize) -> Result<(), VqError> {
        if n == 0 {
            return Err(VqError::Empty);
        }
        if self.num_free == 0 {
            return Err(VqError::NoSpace);
        }
        let head = self.free_head;
        self.desc.write(
            head as usize,
            Desc {
                addr: table.to_le(),
                len: (u32::from(n) * 16).to_le(),
                flags: VRING_DESC_F_INDIRECT.to_le(),
                next: 0,
            },
        );
        self.free_head = self.next[head as usize];
        self.publish(head, 1, token);
        Ok(())
    }

    /// Account the chain of `n` ring descriptors at `head` and make it
    /// available to the device
    fn publish(&mut self, head: u16, n: u16, token: usize) {
        self.num_free -= n;
        self.chain[head as usize] = n;
        self.tokens[head as usize] = token;

        // Publish the head in the avail ring, then the index that covers
        // it: the device must see the descriptors and the entry first
        let slot = (self.avail_idx & (self.num - 1)) as usize;
        self.avail.write(2 + slot, head.to_le());
        self.avail_idx = self.avail_idx.wrapping_add(1);
        dma_wmb();
        self.avail.write(1, self.avail_idx.to_le());
    }

    /// After [`Vring::add`]s: true if the device wants a notification
    /// for the buffers added since the last call (Linux
    /// virtqueue_kick_prepare_split)
    pub fn needs_notify(&mut self) -> bool {
        // The new avail.idx before the used ring's event or flags read
        fence(Ordering::SeqCst);
        let (old, new) = (self.kicked, self.avail_idx);
        self.kicked = new;
        if self.event {
            let ev = u16::from_le(self.avail_event.read(0));
            return need_event(ev, new, old);
        }
        let f = u16::from_le(self.used_hdr.read(0));
        f & VRING_USED_F_NO_NOTIFY == 0
    }

    #[inline]
    fn used_event_idx(&self) -> usize {
        2 + self.num as usize
    }

    /// Callbacks are wanted: the avail flags (our own; with the event
    /// index the device ignores them) lack NO_INTERRUPT
    fn cb_wanted(&self) -> bool {
        u16::from_le(self.avail.read(0)) & VRING_AVAIL_F_NO_INTERRUPT == 0
    }

    fn used_idx(&self) -> u16 {
        u16::from_le(self.used_hdr.read(1))
    }

    /// The device has returned buffers we have not consumed
    pub fn more_used(&self) -> bool {
        self.last_used != self.used_idx()
    }

    /// Next completed chain: (token, bytes the device wrote)
    pub fn get(&mut self) -> Option<(usize, u32)> {
        if self.broken || !self.more_used() {
            return None;
        }
        // used.idx before the entry it covers
        dma_rmb();
        let elem = self
            .used_ring
            .read((self.last_used & (self.num - 1)) as usize);
        let id = u32::from_le(elem.id);
        let len = u32::from_le(elem.len);
        if id >= u32::from(self.num) || self.chain[id as usize] == 0 {
            // Linux BAD_RING: stop using the queue
            self.broken = true;
            return None;
        }
        self.last_used = self.last_used.wrapping_add(1);
        // The next interrupt for the entry after this one, if wanted
        // (Linux virtqueue_get_buf_ctx_split: virtio_store_mb)
        if self.event && self.cb_wanted() {
            self.avail
                .write(self.used_event_idx(), self.last_used.to_le());
            fence(Ordering::SeqCst);
        }
        let token = self.tokens[id as usize];
        self.detach(id as u16);
        Some((token, len))
    }

    /// Return a completed chain's descriptors to the free list
    fn detach(&mut self, head: u16) {
        let n = self.chain[head as usize];
        self.chain[head as usize] = 0;
        let mut tail = head;
        for _ in 1..n {
            tail = self.next[tail as usize];
        }
        self.next[tail as usize] = self.free_head;
        self.free_head = head;
        self.num_free += n;
    }

    /// Ask the device not to interrupt for used buffers (a hint; callable
    /// from IRQ context through [`VringCb`])
    pub fn disable_cb(&self) {
        self.cb().disable();
    }

    /// Re-enable used-buffer interrupts; false if buffers are already
    /// pending (the caller must poll again: Linux virtqueue_enable_cb)
    pub fn enable_cb(&self) -> bool {
        self.avail.write(0, 0);
        if self.event {
            // An interrupt for the next entry consumed (Linux
            // virtqueue_enable_cb_prepare_split)
            self.avail
                .write(self.used_event_idx(), self.last_used.to_le());
        }
        // flags (and used_event) store before the used.idx load
        fence(Ordering::SeqCst);
        !self.more_used()
    }

    /// Like `enable_cb`, but an interrupt only once three quarters of
    /// what the device still holds is done (Linux
    /// virtqueue_enable_cb_delayed); a hint without the event index
    pub fn enable_cb_delayed(&self) -> bool {
        self.avail.write(0, 0);
        let held = self.avail_idx.wrapping_sub(self.last_used);
        let bufs = (u32::from(held) * 3 / 4) as u16;
        if self.event {
            let at = self.last_used.wrapping_add(bufs);
            self.avail.write(self.used_event_idx(), at.to_le());
        }
        // flags (and used_event) store before the used.idx load
        fence(Ordering::SeqCst);
        self.used_idx().wrapping_sub(self.last_used) <= bufs
    }

    /// IRQ-safe handle on the interrupt-suppression flag
    pub fn cb(&self) -> VringCb {
        VringCb {
            avail: self.avail,
            used_event_idx: self.event.then(|| self.used_event_idx()),
        }
    }
}

/// The other side asked for an event at index `event`: true if moving
/// an index from `old` to `new` passes it (spec 2.7.10, Linux
/// vring_need_event)
pub fn need_event(event: u16, new: u16, old: u16) -> bool {
    new.wrapping_sub(event).wrapping_sub(1) < new.wrapping_sub(old)
}

/// Lock-free handle that lets an ISR suppress further used-buffer
/// interrupts without the queue's lock (Linux virtqueue_disable_cb from
/// a vring interrupt)
#[derive(Clone, Copy)]
pub struct VringCb {
    avail: DmaRingView<u16>,
    /// Index of `used_event` inside `avail` when `VIRTIO_RING_F_EVENT_IDX` is active
    used_event_idx: Option<usize>,
}

impl VringCb {
    /// Ask for no used-buffer interrupts (Linux
    /// virtqueue_disable_cb_split): the flag, which also tells `get` not
    /// to move used_event; with the event index, which makes the device
    /// ignore the flag, used_event goes to 0, so the device interrupts
    /// only when its used index wraps past it (Linux writes the same)
    pub fn disable(&self) {
        self.avail.write(0, VRING_AVAIL_F_NO_INTERRUPT.to_le());
        if let Some(ue) = self.used_event_idx {
            self.avail.write(ue, 0);
        }
    }
}

#[cfg(test)]
mod tests;
