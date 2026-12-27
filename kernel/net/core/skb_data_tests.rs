use super::*;
use crate::mm::alloc::page_frag::PageFrag;

const GFP: Gfp = Gfp::KERNEL;

/// A small generator (xorshift): the same run every time
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) as usize % n.max(1)
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.below(256) as u8).collect()
    }
}

fn frag(p: &mut PageFrag, b: &[u8]) -> Option<Frag> {
    p.refill(GFP)?;
    let r: Result<_, ()> = p.fill(b.len(), |d| {
        d.copy_from_slice(&b[..d.len()]);
        Ok(d.len())
    });
    r.unwrap()
}

/// Invariants, and the bytes are `m`
fn check(d: &SkbData, m: &[u8]) {
    assert!(d.data <= d.tail && d.tail <= d.head.len());
    assert_eq!(d.len(), m.len());
    assert_eq!(d.data_len, d.frags().map(Frag::len).sum::<usize>());
    assert_eq!(d.frags.is_none(), d.data_len == 0);
    assert!(d.nr_frags() <= MAX_SKB_FRAGS && d.frags().all(|f| !f.is_empty()));
    let mut v = alloc::vec![0; m.len()];
    assert_eq!(d.view().len(), m.len());
    assert!(d.view().copy_bits(0, &mut v));
    assert_eq!(v, m);
    assert_eq!(d.head(), &m[..d.headlen()]);
}

/// A new one of random shape with its model
fn make(r: &mut Rng, p: &mut PageFrag) -> Option<(SkbData, Vec<u8>)> {
    let (hr, n, room) = (r.below(80), r.below(120), r.below(150));
    let mut m = r.bytes(n);
    let mut d = if r.below(4) == 0 {
        SkbData::from_vec(m.clone())
    } else {
        let mut d = SkbData::alloc(hr, n + room, GFP)?;
        d.put(n)?.copy_from_slice(&m);
        d
    };
    for _ in 0..r.below(6) {
        let n = 1 + r.below(300);
        let b = r.bytes(n);
        let f = frag(p, &b)?;
        let k = f.len();
        if d.add_frag(f, GFP).is_ok() {
            m.extend_from_slice(&b[..k]);
        }
    }
    Some((d, m))
}

/// One random operation on `d` and its model; whether it was done.
/// Refused, nothing may have changed (the caller checks)
fn step(r: &mut Rng, p: &mut PageFrag, d: &mut SkbData, m: &mut Vec<u8>) -> bool {
    let n = r.below(m.len() + 2);
    match r.below(13) {
        0 => {
            let ok = d.may_pull(n);
            assert!(!ok || d.headlen() >= n);
            ok
        }
        1 => {
            let ok = d.trim_to(n, GFP);
            if ok {
                m.truncate(n);
            }
            ok
        }
        2 => {
            let ok = d.eat(n, GFP);
            if ok {
                m.drain(..n);
            }
            ok
        }
        3 => {
            let n = r.below(40);
            let b = r.bytes(n);
            let Some(to) = d.push(n) else {
                return false;
            };
            to.copy_from_slice(&b);
            m.splice(0..0, b);
            true
        }
        4 => {
            let n = r.below(60);
            let b = r.bytes(n);
            let Some(to) = d.put(n) else {
                return false;
            };
            to.copy_from_slice(&b);
            m.extend(b);
            true
        }
        5 => {
            let Some(h) = d.pull(n) else {
                return false;
            };
            assert_eq!(h, &m[..n]);
            m.drain(..n);
            true
        }
        6 => {
            let n = 1 + r.below(500);
            let b = r.bytes(n);
            let Some(f) = frag(p, &b) else {
                return false;
            };
            let k = f.len();
            let ok = d.add_frag(f, GFP).is_ok();
            if ok {
                m.extend_from_slice(&b[..k]);
            }
            ok
        }
        7 => d.cow_head(r.below(200), GFP),
        8 => {
            let Some(mut to) = SkbData::alloc(0, r.below(300), GFP) else {
                return false;
            };
            let ok = d.split(&mut to, n, GFP);
            let rest = if ok { m.split_off(n) } else { Vec::new() };
            check(&to, &rest);
            ok
        }
        9 => {
            let Some((mut o, mut om)) = make(r, p) else {
                return false;
            };
            let hl = o.headlen();
            if r.below(4) != 0 && o.eat(hl, GFP) {
                om.drain(..hl);
            }
            let k = r.below(om.len() + 2);
            let ok = d.shift(&mut o, k, GFP);
            if ok {
                m.extend(om.drain(..k));
            }
            check(&o, &om);
            ok
        }
        10 => {
            let Some((o, om)) = make(r, p) else {
                return false;
            };
            let held = (r.below(3) == 0).then(|| o.share(GFP)).flatten();
            let ok = match d.try_coalesce(o, GFP) {
                Ok(_) => {
                    m.extend_from_slice(&om);
                    true
                }
                Err(o) => {
                    check(&o, &om);
                    false
                }
            };
            if let Some(h) = held {
                check(&h, &om);
            }
            ok
        }
        11 => {
            let Some(c) = d.share_frags(r.below(100), GFP) else {
                return false;
            };
            check(&c, m);
            *d = c;
            true
        }
        _ => {
            let Some(h) = d.head_mut() else {
                return false;
            };
            for (a, b) in h.iter_mut().zip(m.iter_mut()) {
                *a ^= 0x5a;
                *b ^= 0x5a;
            }
            true
        }
    }
}

/// Every operation against a byte vector, with clones held: no
/// operation shows in a clone, and a refused one changes nothing
#[test]
fn random_operations_match_a_vector() {
    let mut done = 0;
    for seed in 1..300 {
        let mut r = Rng(0x9e37_79b9_7f4a_7c15u64.wrapping_mul(seed));
        let mut p = PageFrag::new();
        let Some((mut d, mut m)) = make(&mut r, &mut p) else {
            continue;
        };
        let mut clones: Vec<(SkbData, Vec<u8>)> = Vec::new();
        for _ in 0..80 {
            done += usize::from(step(&mut r, &mut p, &mut d, &mut m));
            check(&d, &m);
            match r.below(6) {
                0 => clones.extend(d.share(GFP).map(|c| (c, m.clone()))),
                1 | 2 => drop(clones.pop()),
                3 => {
                    // Work on the clone, hold the original
                    if let Some((c, cm)) = clones.last_mut() {
                        core::mem::swap(c, &mut d);
                        core::mem::swap(cm, &mut m);
                    }
                }
                _ => {}
            }
            for (c, cm) in &clones {
                check(c, cm);
            }
        }
        let (off, n) = (r.below(m.len() + 1), r.below(m.len() + 1));
        let v: Vec<u8> = d
            .view()
            .skip(off)
            .first(n)
            .pieces()
            .flatten()
            .copied()
            .collect();
        let want = &m[off..(off + n).min(m.len())];
        assert_eq!(v, want);
        let r = d.view().skip(off).first(n);
        assert_eq!((r.len(), r.head()), (want.len(), &want[..r.head().len()]));
        assert_eq!(
            r.bytes::<4>(1),
            want.get(1..5).map(|b| [b[0], b[1], b[2], b[3]])
        );
    }
    assert!(done > 5000, "{done} operations done");
}

/// Marks follow the headers they point at into a new head, and go
/// with the bytes they point at
#[test]
fn marks_follow_the_head() {
    let make = || {
        let mut d = SkbData::alloc(10, 40, GFP).unwrap();
        let p: Vec<u8> = (0..40).collect();
        d.put(40).unwrap().copy_from_slice(&p);
        d.mark_mac();
        d.pull(14).unwrap();
        d.mark_network();
        d.pull(20).unwrap();
        d
    };
    let d = make();
    assert_eq!(d.network_offset(), Some(20));
    let whole: Vec<u8> = d.mac_view().unwrap().pieces().flatten().copied().collect();
    assert_eq!(whole, (0..40).collect::<Vec<u8>>());
    // More room, enough, only the network header's, none
    for (room, mac, nh) in [
        (99, true, true),
        (34, true, true),
        (20, false, true),
        (3, false, false),
    ] {
        let mut d = make();
        assert!(d.expand_head(room, 5, GFP));
        assert_eq!(d.head(), [34, 35, 36, 37, 38, 39]);
        assert_eq!(d.mac_view().map(|v| v.head()[0]), mac.then_some(0));
        assert_eq!(d.network_view().map(|v| v.head()[0]), nh.then_some(14));
        assert_eq!(d.network_offset(), nh.then_some(20));
    }
    // A cut below a mark drops it
    let mut d = make();
    d.unpull(34).unwrap();
    assert!(d.trim_to(10, GFP));
    assert!(d.mac_view().is_some() && d.network_view().is_none());
    assert_eq!(d.network_offset(), None);
}

/// A push on a clone shows in no other holder; going back over a
/// pulled header copies nothing
#[test]
fn push_unshares_unpull_does_not() {
    let mut d = SkbData::alloc(0, 8, GFP).unwrap();
    d.put(8).unwrap().copy_from_slice(b"hdrsdata");
    d.pull(4).unwrap();
    let mut c = d.share(GFP).unwrap();
    c.unpull(4).unwrap();
    assert!(c.head_shared());
    assert_eq!(c.head(), b"hdrsdata");
    d.push(4).unwrap().copy_from_slice(b"HDRS");
    assert_eq!(d.head(), b"HDRSdata");
    assert_eq!(c.head(), b"hdrsdata");
    assert!(!c.head_shared() && d.push(1).is_none() && c.unpull(1).is_none());
}

/// The list stops at MAX_SKB_FRAGS, the fragment handed back
#[test]
fn full_list_refuses() {
    let mut d = SkbData::alloc(0, 0, GFP).unwrap();
    let (mut p, mut q) = (PageFrag::new(), PageFrag::new());
    for i in 0..MAX_SKB_FRAGS {
        // Two writers in turn: no two neighbours join
        let w = if i % 2 == 0 { &mut p } else { &mut q };
        assert!(d.add_frag(frag(w, b"ab").unwrap(), GFP).is_ok());
    }
    assert_eq!(d.nr_frags(), MAX_SKB_FRAGS);
    let mut far = PageFrag::new();
    assert_eq!(
        d.add_frag(frag(&mut far, b"xyz").unwrap(), GFP)
            .err()
            .map(|f| f.len()),
        Some(3)
    );
}
