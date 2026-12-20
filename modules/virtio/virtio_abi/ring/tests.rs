use super::*;
use core::ptr::{read_volatile, write_volatile};

/// Ring memory plus a minimal device model
struct Fake {
    mem: Vec<u64>,
    ring: Vring,
    /// Device's next avail entry
    dev_avail: u16,
    /// Device's used.idx
    dev_used: u16,
}

impl Fake {
    fn new(num: u16) -> Self {
        let mut mem = vec![0u64; Layout::new(num).size.div_ceil(8)];
        // SAFETY: `mem` stays pinned in `Fake` for the lifetime of `ring`.
        let ring = unsafe { Vring::new(mem.as_mut_ptr().cast::<u8>(), num) };
        Self {
            mem,
            ring,
            dev_avail: 0,
            dev_used: 0,
        }
    }

    fn base(&self) -> *mut u8 {
        self.mem.as_ptr().cast::<u8>().cast_mut()
    }

    fn rd16(&self, off: usize) -> u16 {
        // SAFETY: `off` is within `self.mem` and 2-byte aligned in tests.
        unsafe { read_volatile(self.base().add(off).cast::<u16>()) }
    }

    fn wr16(&self, off: usize, v: u16) {
        // SAFETY: `off` is within `self.mem` and 2-byte aligned in tests.
        unsafe { write_volatile(self.base().add(off).cast::<u16>(), v) }
    }

    /// Device: take the next available chain; (head, descriptors)
    fn pop(&mut self) -> Option<(u16, Vec<(u64, u32, u16)>)> {
        let lay = self.ring.lay;
        let num = self.ring.num;
        if self.rd16(lay.avail + 2) == self.dev_avail {
            return None;
        }
        let slot = (self.dev_avail & (num - 1)) as usize;
        let head = self.rd16(lay.avail + 4 + 2 * slot);
        self.dev_avail = self.dev_avail.wrapping_add(1);
        let mut v = Vec::new();
        let mut i = head;
        loop {
            // SAFETY: `i < num` within descriptor table in `self.mem`.
            let d = unsafe { read_volatile(self.base().cast::<Desc>().add(i as usize)) };
            v.push((d.addr, d.len, d.flags));
            assert!(v.len() <= num as usize, "descriptor loop");
            if d.flags & VRING_DESC_F_NEXT == 0 {
                break;
            }
            i = d.next;
        }
        Some((head, v))
    }

    /// Device: complete chain `head` having written `len` bytes
    fn push(&mut self, head: u16, len: u32) {
        let lay = self.ring.lay;
        let slot = (self.dev_used & (self.ring.num - 1)) as usize;
        // SAFETY: `slot < num` within used ring in `self.mem`.
        let e = unsafe { self.base().add(lay.used + 4).cast::<u32>().add(2 * slot) };
        // SAFETY: `e` and `e.add(1)` point to the used ring entry's `(id, len)`.
        unsafe {
            write_volatile(e, u32::from(head));
            write_volatile(e.add(1), len);
        }
        self.dev_used = self.dev_used.wrapping_add(1);
        self.wr16(lay.used + 2, self.dev_used);
    }
}

fn sg(addr: u64, len: u32) -> Sg {
    Sg::from_raw_test(addr, len)
}

#[test]
fn layout_and_size() {
    let l = Layout::new(256);
    assert_eq!(l.avail, 4096);
    assert_eq!(l.used % 64, 0);
    assert!(l.used >= l.avail + 6 + 512);
    assert_eq!(l.size, l.used + 6 + 8 * 256);
    assert_eq!(pick_size(0), None);
    assert_eq!(pick_size(1024), Some(256));
    assert_eq!(pick_size(128), Some(128));
    assert_eq!(pick_size(200), Some(128));
}

#[test]
fn add_get_roundtrip_and_flags() {
    let mut f = Fake::new(8);
    f.ring
        .add(&[sg(0x1000, 12), sg(0x2000, 100)], &[sg(0x3000, 64)], 42)
        .unwrap();
    assert_eq!(f.ring.num_free(), 5);
    let (head, chain) = f.pop().unwrap();
    assert_eq!(
        chain,
        [
            (0x1000, 12, VRING_DESC_F_NEXT),
            (0x2000, 100, VRING_DESC_F_NEXT),
            (0x3000, 64, VRING_DESC_F_WRITE)
        ]
    );
    assert!(f.ring.get().is_none());
    f.push(head, 64);
    assert_eq!(f.ring.get(), Some((42, 64)));
    assert_eq!(f.ring.num_free(), 8);
    assert!(f.ring.get().is_none());
    assert_eq!(f.ring.add(&[], &[], 0), Err(VqError::Empty));
}

#[test]
fn full_ring_and_free_list_reuse() {
    let mut f = Fake::new(4);
    for t in 0..4 {
        f.ring.add(&[sg(t as u64, 1)], &[], t).unwrap();
    }
    assert_eq!(f.ring.add(&[sg(9, 1)], &[], 9), Err(VqError::NoSpace));
    // Complete out of order: 2, 0
    let heads: Vec<u16> = (0..4).map(|_| f.pop().unwrap().0).collect();
    f.push(heads[2], 0);
    f.push(heads[0], 0);
    assert_eq!(f.ring.get().map(|g| g.0), Some(2));
    assert_eq!(f.ring.get().map(|g| g.0), Some(0));
    assert_eq!(f.ring.num_free(), 2);
    // A 2-descriptor chain fits in the two freed slots; a third does not
    f.ring.add(&[sg(1, 1)], &[sg(2, 2)], 7).unwrap();
    assert_eq!(f.ring.add(&[sg(1, 1)], &[], 8), Err(VqError::NoSpace));
    let (h, chain) = f.pop().unwrap();
    assert_eq!(chain.len(), 2);
    assert!(h == heads[2] || h == heads[0]);
}

#[test]
fn index_wraparound() {
    // Far more than 2^16 operations: avail/used indices wrap
    let mut f = Fake::new(8);
    let mut want = 0usize;
    for round in 0..70_000usize {
        let n = 1 + round % 3;
        for k in 0..n {
            let t = round * 4 + k;
            f.ring.add(&[sg(t as u64, 1)], &[sg(0, 2)], t).unwrap();
        }
        for _ in 0..n {
            let (h, c) = f.pop().unwrap();
            assert_eq!(c.len(), 2);
            f.push(h, 2);
        }
        for _ in 0..n {
            let (t, len) = f.ring.get().unwrap();
            assert_eq!((t / 4, len), (round, 2));
            want += 1;
        }
        assert_eq!(f.ring.num_free(), 8);
    }
    assert!(want > 0x1_0000);
    assert_eq!(f.ring.avail_idx, f.dev_avail);
    assert_eq!(f.ring.last_used, f.dev_used);
}

/// The next interrupt comes once three quarters of what is out came
/// back, and false says that they already have
#[test]
fn delayed_callback() {
    let mut f = Fake::new(16);
    f.ring.set_event_idx();
    for k in 0..8 {
        f.ring.add(&[sg(k, 1)], &[], k as usize).unwrap();
    }
    assert!(f.ring.enable_cb_delayed());
    let at = f.ring.avail.read(f.ring.used_event_idx());
    assert_eq!(u16::from_le(at), 6);
    for n in 1..=8 {
        let (h, _) = f.pop().unwrap();
        f.push(h, 0);
        assert_eq!(f.ring.enable_cb_delayed(), n <= 6, "{n}");
    }
    // An empty ring waits for the next
    while f.ring.get().is_some() {}
    assert!(f.ring.enable_cb_delayed());
    assert_eq!(f.ring.avail.read(f.ring.used_event_idx()).to_le(), 8);
}

/// A request's table: header out, data and status in
fn table3() -> [Desc; 3] {
    let mut t = [Desc::default(); 3];
    set_chain(&mut t, 0, sg(0x10, 16), false);
    set_chain(&mut t, 1, sg(0x20, 512), true);
    set_chain(&mut t, 2, sg(0x30, 1), true);
    t
}

#[test]
fn indirect_takes_one_slot() {
    let mut f = Fake::new(4);
    let t = table3();
    let e: Vec<(u64, u32, u16, u16)> = t.iter().map(|d| (d.addr, d.len, d.flags, d.next)).collect();
    let (n, w) = (VRING_DESC_F_NEXT, VRING_DESC_F_WRITE);
    assert_eq!(
        e,
        [(0x10, 16, n, 1), (0x20, 512, n | w, 2), (0x30, 1, w, 3)]
    );
    assert_eq!(t[2].addr(), 0x30);
    for k in 0..4 {
        f.ring.add_indirect_raw(0x9000 + k, 3, k as usize).unwrap();
    }
    assert_eq!(f.ring.add_indirect_raw(0x9000, 3, 9), Err(VqError::NoSpace));
    assert_eq!(f.ring.num_free(), 0);
    let (h, c) = f.pop().unwrap();
    assert_eq!(c, [(0x9000, 48, VRING_DESC_F_INDIRECT)]);
    f.push(h, 0);
    assert_eq!(f.ring.get(), Some((0, 0)));
    assert_eq!(f.ring.num_free(), 1);
    // The freed slot takes a direct chain of one
    f.ring.add(&[sg(5, 5)], &[], 5).unwrap();
    assert_eq!(f.ring.add_indirect_raw(1, 0, 0), Err(VqError::Empty));
}

#[test]
fn table_as_direct_chain() {
    let mut f = Fake::new(4);
    let t = table3();
    assert_eq!(f.ring.add_chain(&t[..0], 0), Err(VqError::Empty));
    f.ring.add_chain(&t, 7).unwrap();
    assert_eq!(f.ring.add_chain(&t, 8), Err(VqError::NoSpace));
    let (h, c) = f.pop().unwrap();
    let (n, w) = (VRING_DESC_F_NEXT, VRING_DESC_F_WRITE);
    assert_eq!(c, [(0x10, 16, n), (0x20, 512, n | w), (0x30, 1, w)]);
    f.push(h, 513);
    assert_eq!(f.ring.get(), Some((7, 513)));
    assert_eq!(f.ring.num_free(), 4);
}

#[test]
fn need_event_window() {
    // Passing the event index from old to new (exclusive of old)
    assert!(need_event(5, 6, 5));
    assert!(need_event(5, 8, 2));
    assert!(!need_event(5, 5, 2));
    assert!(!need_event(5, 9, 6));
    assert!(!need_event(5, 5, 5));
    // Across the 16-bit wrap
    assert!(need_event(0xffff, 0x0001, 0xfffe));
    assert!(need_event(0, 1, 0xffff));
    assert!(!need_event(2, 1, 0xffff));
}

#[test]
fn event_idx_suppression() {
    let mut f = Fake::new(8);
    f.ring.set_event_idx();
    let lay = f.ring.lay;
    let avail_event = lay.used + 4 + 8 * 8;
    let used_event = lay.avail + 4 + 2 * 8;
    // The device wants a kick once avail passes 0: the first add
    f.wr16(avail_event, 0);
    f.ring.add(&[sg(1, 1)], &[], 1).unwrap();
    assert!(f.ring.needs_notify());
    // Nothing new: no kick
    assert!(!f.ring.needs_notify());
    // The device asks again at 3: adds 2 and 3 cover only index 2
    f.wr16(avail_event, 3);
    f.ring.add(&[sg(2, 1)], &[], 2).unwrap();
    assert!(!f.ring.needs_notify());
    f.ring.add(&[sg(3, 1)], &[], 3).unwrap();
    f.ring.add(&[sg(4, 1)], &[], 4).unwrap();
    assert!(f.ring.needs_notify());
    // The flags no longer count
    f.wr16(lay.used, VRING_USED_F_NO_NOTIFY);
    f.wr16(avail_event, 4);
    f.ring.add(&[sg(5, 1)], &[], 5).unwrap();
    assert!(f.ring.needs_notify());
    // Consuming moves used_event to the next entry while callbacks
    // are on; disabled, it is out of the way and stays there
    for _ in 0..5 {
        let (h, _) = f.pop().unwrap();
        f.push(h, 0);
    }
    assert!(f.ring.get().is_some());
    assert_eq!(f.rd16(used_event), 1);
    f.ring.disable_cb();
    assert!(f.ring.get().is_some());
    assert_eq!(f.rd16(used_event), 0);
    // Enabling asks for the next entry and reports what is pending
    assert!(!f.ring.enable_cb());
    assert_eq!(f.rd16(used_event), 2);
    while f.ring.get().is_some() {}
    assert_eq!(f.rd16(used_event), 5);
    assert!(f.ring.enable_cb());
}

/// With the event index, turning callbacks off moves used_event out
/// of the way (Linux virtqueue_disable_cb_split writes 0), from the
/// ring or the ISR's lock-free handle; consuming leaves it there and
/// enabling brings it back to the next entry
#[test]
fn event_idx_disable() {
    let mut f = Fake::new(8);
    f.ring.set_event_idx();
    let used_event = f.ring.lay.avail + 4 + 2 * 8;
    for t in 0..3 {
        f.ring.add(&[sg(t, 1)], &[], t as usize).unwrap();
        let (h, _) = f.pop().unwrap();
        f.push(h, 0);
    }
    assert!(f.ring.get().is_some());
    assert_eq!(f.rd16(used_event), 1);
    f.ring.disable_cb();
    assert_eq!(f.rd16(used_event), 0);
    assert!(f.ring.get().is_some());
    assert_eq!(f.rd16(used_event), 0);
    assert!(!f.ring.enable_cb());
    assert_eq!(f.rd16(used_event), 2);
    f.ring.cb().disable();
    assert_eq!(f.rd16(used_event), 0);
}

#[test]
fn bad_used_id_breaks_ring() {
    let mut f = Fake::new(4);
    f.ring.add(&[sg(1, 1)], &[], 1).unwrap();
    // Device returns a descriptor that is not a chain head
    f.push(3, 0);
    assert!(f.ring.get().is_none());
    assert!(f.ring.is_broken());
}

#[test]
fn callbacks_and_notify_hints() {
    let mut f = Fake::new(4);
    let lay = f.ring.lay;
    f.ring.disable_cb();
    assert_eq!(f.rd16(lay.avail), VRING_AVAIL_F_NO_INTERRUPT);
    assert!(f.ring.enable_cb());
    assert_eq!(f.rd16(lay.avail), 0);
    f.ring.add(&[sg(1, 1)], &[], 1).unwrap();
    assert!(f.ring.needs_notify());
    f.wr16(lay.used, VRING_USED_F_NO_NOTIFY);
    assert!(!f.ring.needs_notify());
    let (h, _) = f.pop().unwrap();
    f.push(h, 0);
    // Pending used buffer: enabling reports it
    assert!(!f.ring.enable_cb());
    assert_eq!(f.ring.get(), Some((1, 0)));
    assert!(f.ring.enable_cb());
}
