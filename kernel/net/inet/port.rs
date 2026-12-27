//! Local port rules shared by UDP and TCP (Linux inet_hashtables.c,
//! inet_connection_sock.c, udp.c): bind conflicts with SO_REUSEADDR /
//! SO_REUSEPORT, and ephemeral port selection over
//! `ip_local_port_range` with a keyed-hash offset (RFC 6056 algorithm
//! 4: SipHash of the flow plus a perturbation table), so port numbers
//! are not predictable across flows.
//!
//! Pure functions plus atomics: no locks (callers hold their table's
//! write lock while choosing and inserting).

use core::sync::atomic::{AtomicU32, Ordering};

use crate::net::IpAddr;
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet6::ipv6::Ipv6Addr;

/// Linux net.ipv4.ip_local_port_range default
pub const PORT_LO: u16 = 32768;
pub const PORT_HI: u16 = 60999;

/// A namespace's `ip_local_port_range` (writable via `/proc/sys/net/ipv4/`).
pub struct PortRange {
    /// `lo << 16 | hi`: one word, so a reader never pairs the low end
    /// of one setting with the high end of another
    r: AtomicU32,
}

impl Default for PortRange {
    fn default() -> Self {
        Self {
            r: AtomicU32::new((u32::from(PORT_LO) << 16) | u32::from(PORT_HI)),
        }
    }
}

impl PortRange {
    pub fn get(&self) -> (u16, u16) {
        let r = self.r.load(Ordering::Relaxed);
        ((r >> 16) as u16, r as u16)
    }

    pub fn set(&self, lo: u16, hi: u16) {
        self.r
            .store((u32::from(lo) << 16) | u32::from(hi), Ordering::Relaxed);
    }
}

/// What a bound socket looks like to the dual-stack conflict rules
#[derive(Clone, Copy, Debug, Default)]
pub struct BindInfo {
    /// Bound (receive) address; `0.0.0.0`, `::`, or `::ffff:0.0.0.0` = wildcard
    pub addr: IpAddr,
    /// `IPV6_V6ONLY` (only meaningful for `IpAddr::V6`; false for IPv4)
    pub v6only: bool,
    /// SO_BINDTODEVICE ifindex (0 = any)
    pub dev: u32,
    pub reuse: bool,
    pub reuseport: bool,
    pub uid: u32,
    /// TCP: in LISTEN (SO_REUSEADDR does not share with a listener)
    pub listen: bool,
    /// TCP: a TIME_WAIT entry (SO_REUSEPORT shares it with any owner)
    pub tw: bool,
}

impl BindInfo {
    /// True if this bind covers a wildcard address (`0.0.0.0`, `::`, or
    /// `::ffff:0.0.0.0`), which cannot use the two-bucket `hash2` shortcut.
    pub fn is_wildcard(&self) -> bool {
        match self.addr {
            IpAddr::V4(v4) => v4.is_unspecified(),
            IpAddr::V6(v6) => {
                v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(Ipv4Addr::is_unspecified)
            }
        }
    }
}

/// Overlap between an `AF_INET` socket bound to `v4` and an `AF_INET6` socket
/// bound to `v6` with `v6only`.
fn v4_v6_overlap(v4: Ipv4Addr, v6: Ipv6Addr, v6only: bool) -> bool {
    if v6only {
        return false;
    }
    if v6.is_unspecified() {
        return true;
    }
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return mapped == v4 || mapped.is_unspecified() || v4.is_unspecified();
    }
    false
}

/// Linux dual-stack address overlap (`ipv6_rcv_saddr_equal` /
/// `inet_rcv_saddr_equal` with `match_wildcard = true`).
fn addr_overlap(a: &BindInfo, b: &BindInfo) -> bool {
    match (a.addr, b.addr) {
        (IpAddr::V4(a4), IpAddr::V4(b4)) => a4 == b4 || a4.is_unspecified() || b4.is_unspecified(),
        (IpAddr::V6(a6), IpAddr::V6(b6)) => {
            if a6 == b6 {
                return true;
            }
            if let (Some(a4), Some(b4)) = (a6.to_ipv4_mapped(), b6.to_ipv4_mapped()) {
                return a4 == b4 || a4.is_unspecified() || b4.is_unspecified();
            }
            if a6.is_unspecified() {
                return if b6.is_ipv4_mapped() { !a.v6only } else { true };
            }
            if b6.is_unspecified() {
                return if a6.is_ipv4_mapped() { !b.v6only } else { true };
            }
            false
        }
        (IpAddr::V4(v4), IpAddr::V6(v6)) => v4_v6_overlap(v4, v6, b.v6only),
        (IpAddr::V6(v6), IpAddr::V4(v4)) => v4_v6_overlap(v4, v6, a.v6only),
    }
}

fn dev_overlap(a: u32, b: u32) -> bool {
    a == 0 || b == 0 || a == b
}

/// Would `new` binding the port of `old` conflict? UDP (Linux
/// udp_lib_lport_inuse): shared when both set SO_REUSEADDR, or both set
/// SO_REUSEPORT with the same owner. TCP (inet_bind_conflict with
/// relax): shared when both set SO_REUSEADDR and `old` is not
/// listening, or both SO_REUSEPORT with the same owner (any owner for a
/// TIME_WAIT entry: Linux inet_bind_conflict).
pub fn conflict(new: &BindInfo, old: &BindInfo, tcp: bool) -> bool {
    if !dev_overlap(new.dev, old.dev) || !addr_overlap(new, old) {
        return false;
    }
    let reuse = new.reuse && old.reuse && !(tcp && old.listen);
    let reuseport = new.reuseport && old.reuseport && (old.tw || new.uid == old.uid);
    !(reuse || reuseport)
}

pub use crate::util::siphash::siphash;

/// Boot-time SipHash secret, lazily drawn once from the RNG.
#[cfg(not(test))]
static SECRET: spin::Once<[u64; 2]> = spin::Once::new();

#[cfg(test)]
fn secret() -> [u64; 2] {
    [1, 2]
}

#[cfg(not(test))]
fn secret() -> [u64; 2] {
    *SECRET.call_once(|| {
        let r = || {
            (u64::from(crate::random::get_random_u32()) << 32)
                | u64::from(crate::random::get_random_u32())
                | 1
        };
        [r(), r()]
    })
}

/// SipHash of `words` under the boot secret, separated by `domain`
/// (RFC 6528 initial sequence numbers and similar keyed hashes; at most
/// 7 words, hashed from the stack: callers hold spin locks)
pub fn secure_hash(domain: u64, words: &[u64]) -> u64 {
    let k = secret();
    let mut w = [0u64; 8];
    assert!(words.len() < w.len(), "secure_hash: too many words");
    w[0] = domain;
    w[1..=words.len()].copy_from_slice(words);
    siphash([k[0] ^ domain, k[1]], &w[..=words.len()])
}

/// RFC 6056 algorithm 4 perturbation table
const TABLE: usize = 256;
static PERTURB: [AtomicU32; TABLE] = [const { AtomicU32::new(0) }; TABLE];

/// A flow for port selection: protocol, local and remote address and
/// remote port (0 when unknown, e.g. bind(port 0) or UDP autobind)
#[derive(Clone, Copy, Debug, Default)]
pub struct Flow {
    pub proto: u8,
    pub saddr: Ipv4Addr,
    pub daddr: Ipv4Addr,
    pub dport: u16,
}

/// Which ports [`ephemeral`] tries first (Linux): bind(0) odd offsets
/// from the range's low end, connect even ones, then the other half,
/// so a listener's port and a connection's source port rarely meet
/// (no self-connect to a just-closed listener); UDP any
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Parity {
    Any,
    Bind,
    Connect,
}

/// First port of `range` for which `free(port)` holds, starting at the
/// flow's keyed offset, `parity`'s ports first (Linux
/// inet_csk_find_open_port / __inet_hash_connect: by twos, an odd-sized
/// range losing its top port); None if every port is taken (EADDRINUSE)
pub fn ephemeral(
    range: (u16, u16),
    f: Flow,
    parity: Parity,
    mut free: impl FnMut(u16) -> bool,
) -> Option<u16> {
    let (lo, hi) = range;
    if hi < lo {
        return None;
    }
    let mut n = u32::from(hi - lo) + 1;
    let step = if parity == Parity::Any || n == 1 {
        1
    } else {
        2
    };
    n &= !(step - 1);
    let words = [
        u64::from(f.proto),
        (u64::from(f.saddr.0) << 32) | u64::from(f.daddr.0),
        u64::from(f.dport),
    ];
    let k = secret();
    let offset = siphash(k, &words) as u32;
    let idx = (siphash([k[1], k[0]], &words) as usize) % TABLE;
    let start = offset.wrapping_add(PERTURB[idx].load(Ordering::Relaxed)) % n;
    let first = match parity {
        Parity::Bind if step == 2 => start | 1,
        Parity::Connect => start & !1,
        _ => start,
    };
    let mut tried = 0;
    for pass in 0..step {
        let base = first ^ pass;
        for i in 0..n / step {
            let port = lo + ((base + i * step) % n) as u16;
            tried += 1;
            if free(port) {
                // Next selection for this flow starts further on, by
                // whole steps (Linux table_perturb += i + step): a
                // parity scan must not land on the same port again
                PERTURB[idx].fetch_add(tried * step, Ordering::Relaxed);
                return Some(port);
            }
        }
    }
    None
}

/// bind(0)'s range: with SO_REUSEADDR the lower half first, then the
/// upper (Linux attempt_half: those ports can be shared, so leave the
/// upper half to connect); else all of it
pub fn bind_halves(range: (u16, u16), reuse: bool) -> [(u16, u16); 2] {
    let (lo, hi) = range;
    if !reuse || hi < lo || hi - lo < 3 {
        return [range, (1, 0)];
    }
    let half = lo + (((hi - lo + 1) >> 2) << 1);
    [(lo, half - 1), (half, hi)]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(addr: u32, reuse: bool, reuseport: bool, uid: u32) -> BindInfo {
        BindInfo {
            addr: IpAddr::V4(Ipv4Addr(addr)),
            reuse,
            reuseport,
            uid,
            ..Default::default()
        }
    }

    fn b6(addr: Ipv6Addr, v6only: bool, reuse: bool, reuseport: bool, uid: u32) -> BindInfo {
        BindInfo {
            addr: IpAddr::V6(addr),
            v6only,
            reuse,
            reuseport,
            uid,
            ..Default::default()
        }
    }

    #[test]
    fn udp_rules() {
        let any = 0;
        let lo = 0x7f00_0001;
        let other = 0x0a00_020f;
        assert!(conflict(
            &b(any, false, false, 0),
            &b(lo, false, false, 0),
            false
        ));
        assert!(!conflict(
            &b(lo, false, false, 0),
            &b(other, false, false, 0),
            false
        ));
        assert!(!conflict(
            &b(lo, true, false, 0),
            &b(lo, true, false, 0),
            false
        ));
        assert!(conflict(
            &b(lo, true, false, 0),
            &b(lo, false, false, 0),
            false
        ));
        assert!(!conflict(
            &b(lo, false, true, 5),
            &b(lo, false, true, 5),
            false
        ));
        assert!(conflict(
            &b(lo, false, true, 5),
            &b(lo, false, true, 6),
            false
        ));
        let mut d = b(lo, false, false, 0);
        d.dev = 2;
        let mut e = d;
        e.dev = 3;
        assert!(!conflict(&d, &e, false));
    }

    #[test]
    fn tcp_listen_rule() {
        let lo = 0x7f00_0001;
        let mut l = b(lo, true, false, 0);
        l.listen = true;
        assert!(conflict(&b(lo, true, false, 0), &l, true));
        assert!(!conflict(
            &b(lo, true, false, 0),
            &b(lo, true, false, 0),
            true
        ));
        let mut lp = b(lo, false, true, 0);
        lp.listen = true;
        assert!(!conflict(&b(lo, false, true, 0), &lp, true));
    }

    #[test]
    fn dual_stack_conflict_rules() {
        let lo4 = Ipv4Addr(0x7f00_0001);
        let other4 = Ipv4Addr(0x0a00_0001);
        let v4_any = b(0, false, false, 0);
        let v4_lo = b(lo4.0, false, false, 0);
        let v6_any_dual = b6(Ipv6Addr::UNSPECIFIED, false, false, false, 0);
        let v6_any_only = b6(Ipv6Addr::UNSPECIFIED, true, false, false, 0);
        let v6_lo = b6(Ipv6Addr::LOOPBACK, false, false, false, 0);
        let v6_mapped_lo = b6(Ipv6Addr::from_ipv4_mapped(lo4), false, false, false, 0);
        let v6_mapped_other = b6(Ipv6Addr::from_ipv4_mapped(other4), false, false, false, 0);

        // Dual-stack `::` conflicts with IPv4 wildcard and specific IPv4,
        // while `IPV6_V6ONLY` `::` does not.
        assert!(conflict(&v4_any, &v6_any_dual, true));
        assert!(conflict(&v4_lo, &v6_any_dual, true));
        assert!(!conflict(&v4_any, &v6_any_only, true));
        assert!(!conflict(&v4_lo, &v6_any_only, true));

        // Pure IPv6 `::1` never conflicts with IPv4, but conflicts with `::`.
        assert!(!conflict(&v4_any, &v6_lo, true));
        assert!(!conflict(&v4_lo, &v6_lo, true));
        assert!(conflict(&v6_lo, &v6_any_only, true));
        assert!(conflict(&v6_lo, &v6_any_dual, true));

        // `::ffff:127.0.0.1` conflicts with IPv4 127.0.0.1, 0.0.0.0, and dual `::`,
        // but not with IPv4 10.0.0.1, pure `::1`, or `IPV6_V6ONLY` `::`.
        assert!(conflict(&v4_lo, &v6_mapped_lo, true));
        assert!(conflict(&v4_any, &v6_mapped_lo, true));
        assert!(conflict(&v6_any_dual, &v6_mapped_lo, true));
        assert!(!conflict(&v4_lo, &v6_mapped_other, true));
        assert!(!conflict(&v6_lo, &v6_mapped_lo, true));
        assert!(!conflict(&v6_any_only, &v6_mapped_lo, true));
    }

    #[test]
    fn ephemeral_in_range_and_skips_busy() {
        let f = Flow::default();
        let p = ephemeral((40000, 40009), f, Parity::Any, |p| p != 40000 && p % 2 == 1).unwrap();
        assert!((40000..=40009).contains(&p) && p % 2 == 1);
        assert!(ephemeral((40000, 40009), f, Parity::Any, |_| false).is_none());
        assert_eq!(ephemeral((5, 5), f, Parity::Any, |_| true), Some(5));
        assert_eq!(ephemeral((5, 5), f, Parity::Bind, |_| true), Some(5));
    }

    #[test]
    fn ephemeral_parity() {
        for dport in 0..64 {
            let f = Flow {
                dport,
                ..Default::default()
            };
            let b = ephemeral((32768, 60999), f, Parity::Bind, |_| true).unwrap();
            let c = ephemeral((32768, 60999), f, Parity::Connect, |_| true).unwrap();
            assert!(b % 2 == 1 && c % 2 == 0 && (32768..=60999).contains(&b));
        }
        // The other parity once one is used up; every port of an even
        // range is reachable
        let f = Flow::default();
        let p = ephemeral((100, 109), f, Parity::Connect, |p| p % 2 == 1).unwrap();
        assert!(p % 2 == 1);
        let mut seen = [false; 10];
        assert!(
            ephemeral((100, 109), f, Parity::Bind, |p| {
                seen[(p - 100) as usize] = true;
                false
            })
            .is_none()
        );
        assert!(seen.iter().all(|&s| s));
        // Back-to-back picks for one flow differ (a port just given up
        // is not handed out again at once)
        for parity in [Parity::Any, Parity::Bind, Parity::Connect] {
            let mut pick = || ephemeral((32768, 60999), f, parity, |_| true);
            let (a, b, c) = (pick(), pick(), pick());
            assert!(a != b && b != c);
        }
    }

    #[test]
    fn bind_halves_split() {
        assert_eq!(bind_halves((32768, 60999), false)[0], (32768, 60999));
        let [a, b] = bind_halves((32768, 60999), true);
        assert_eq!((a.0, a.1 + 1, b.1), (32768, b.0, 60999));
        assert_eq!(b.0, 32768 + ((28232 >> 2) << 1));
    }
}
