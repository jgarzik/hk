//! SYN cookies (Linux v6.8 net/ipv4/syncookies.c, the tcp.h helpers)
//!
//! A listener whose SYN queue is full answers a SYN with a SYN-ACK
//! whose ISN encodes the peer's MSS (an index into `MSSTAB`) and a
//! minute counter under two keyed hashes, keeping no state; the
//! completing ACK (ack - 1 the cookie) rebuilds the request. With
//! timestamps the SYN-ACK's TSval also carries the SYN's window scale,
//! SACK and ECN bits in its low `TSBITS`, read back from the ACK's echo.
//!
//! The secrets (Linux syncookie_secret, net_get_random_once) are global,
//! drawn once; a listener's last SYN queue overflow time (Linux
//! rx_opt.ts_recent_stamp of the listener) is an atomic of its socket.

use core::sync::atomic::{AtomicU32, Ordering};

use super::cb::{Cfg, SegIn, Seq};
use super::output::Tuple;
use super::req::ReqOpts;
use crate::net::IpAddr;
use crate::net::uapi::Family;

/// Upper bits store the count (Linux COOKIEBITS)
const COOKIEBITS: u32 = 24;
const COOKIEMASK: u32 = (1 << COOKIEBITS) - 1;

/// The low TSval bits of a cookie SYN-ACK: the SYN's window scale
/// (0xf: none), SACK, ECN (Linux TS_OPT_*)
const TS_OPT_WSCALE_MASK: u32 = 0xf;
const TS_OPT_SACK: u32 = 1 << 4;
const TS_OPT_ECN: u32 = 1 << 5;
const TSBITS: u32 = 6;

/// A cookie is valid for at most this many counter periods (Linux
/// MAX_SYNCOOKIE_AGE, TCP_SYNCOOKIE_PERIOD, TCP_SYNCOOKIE_VALID; ms)
const MAX_SYNCOOKIE_AGE: u32 = 2;
const SYNCOOKIE_PERIOD: u64 = 60 * HZ;
const SYNCOOKIE_VALID: u32 = MAX_SYNCOOKIE_AGE * SYNCOOKIE_PERIOD as u32;

/// hk's jiffies are its ms clock
const HZ: u64 = 1000;

/// Linux INITIAL_JIFFIES (-300 s): a listener's overflow stamp starts
/// at 0, far from the clock, as Linux's
const INITIAL_JIFFIES: u32 = (-300 * HZ as i32) as u32;

/// The MSS values a cookie encodes, sorted (Linux IPv4 msstab)
pub const MSSTAB: [u16; 4] = [536, 1300, 1440, 1460];
/// The MSS values an IPv6 cookie encodes, sorted (Linux IPv6 msstab)
pub const MSSTAB6: [u16; 4] = [1220, 1420, 1440, 8940];

fn msstab_for(t: &Tuple) -> &'static [u16; 4] {
    match t.canonical().family() {
        Family::Inet6 => &MSSTAB6,
        Family::Inet | Family::Unspec => &MSSTAB,
    }
}

/// The two keys (Linux syncookie_secret[2])
#[cfg(not(test))]
fn secret(c: usize) -> [u64; 2] {
    static SECRET: spin::Once<[[u64; 2]; 2]> = spin::Once::new();
    let r = || {
        (u64::from(crate::random::get_random_u32()) << 32)
            | u64::from(crate::random::get_random_u32())
    };
    SECRET.call_once(|| [[r(), r()], [r(), r()]])[c]
}

#[cfg(test)]
fn secret(c: usize) -> [u64; 2] {
    [[1, 2], [3, 4]][c]
}

/// Linux jiffies (32 bits)
fn jiffies32(now: u64) -> u32 {
    (now as u32).wrapping_add(INITIAL_JIFFIES)
}

/// Linux time_between32
fn time_between32(t: u32, l: u32, h: u32) -> bool {
    h.wrapping_sub(l) >= t.wrapping_sub(l)
}

/// Linux cookie_hash / cookie_v6_hash: siphash of the SYN's addresses, its
/// ports, `count`, under key `c` (the wire's byte order, as Linux hashes
/// __be values)
fn cookie_hash(t: &Tuple, count: u32, c: usize) -> u32 {
    let t = t.canonical();
    let ports = (u32::from(t.rport.to_be()) << 16) | u32::from(t.lport.to_be());
    match (t.raddr, t.laddr) {
        (IpAddr::V4(r), IpAddr::V4(l)) => {
            let saddr = r.0.to_be();
            let daddr = l.0.to_be();
            let w = [
                (u64::from(daddr) << 32) | u64::from(saddr),
                (u64::from(count) << 32) | u64::from(ports),
            ];
            crate::util::siphash::siphash(secret(c), &w) as u32
        }
        (IpAddr::V6(r), IpAddr::V6(l)) => {
            let mut b = [0u8; 40];
            b[0..16].copy_from_slice(&r.octets());
            b[16..32].copy_from_slice(&l.octets());
            b[32..36].copy_from_slice(&ports.to_ne_bytes());
            b[36..40].copy_from_slice(&count.to_ne_bytes());
            crate::util::siphash::siphash_bytes(secret(c), &b) as u32
        }
        _ => 0,
    }
}

/// Linux tcp_cookie_time: the counter, one per period
pub fn cookie_time(now: u64) -> u32 {
    ((now + u64::from(INITIAL_JIFFIES)) / SYNCOOKIE_PERIOD) as u32
}

/// Linux secure_tcp_syn_cookie
fn secure_syn_cookie(t: &Tuple, sseq: u32, data: u32, count: u32) -> u32 {
    cookie_hash(t, 0, 0)
        .wrapping_add(sseq)
        .wrapping_add(count << COOKIEBITS)
        .wrapping_add(cookie_hash(t, count, 1).wrapping_add(data) & COOKIEMASK)
}

/// Linux check_tcp_syn_cookie: the data, or out of range (u32::MAX)
/// for a cookie older than MAX_SYNCOOKIE_AGE periods
fn check_syn_cookie(cookie: u32, t: &Tuple, sseq: u32, count: u32) -> u32 {
    let cookie = cookie.wrapping_sub(cookie_hash(t, 0, 0).wrapping_add(sseq));
    let diff = count.wrapping_sub(cookie >> COOKIEBITS) & (u32::MAX >> COOKIEBITS);
    if diff >= MAX_SYNCOOKIE_AGE {
        return u32::MAX;
    }
    cookie.wrapping_sub(cookie_hash(t, count.wrapping_sub(diff), 1)) & COOKIEMASK
}

/// Linux __cookie_v4_init_sequence / __cookie_v6_init_sequence: the ISN for
/// the SYN `seq` on `t` (local, remote) and the MSS, rounded down to the
/// family's table
pub fn init_sequence(t: &Tuple, seq: Seq, mss: u16, now: u64) -> (Seq, u16) {
    let tab = msstab_for(t);
    let i = (1..tab.len()).rev().find(|&i| mss >= tab[i]).unwrap_or(0);
    let isn = secure_syn_cookie(t, seq.raw(), i as u32, cookie_time(now));
    (Seq::new(isn), tab[i])
}

/// Linux __cookie_v4_check / __cookie_v6_check: the MSS of a valid cookie in
/// the ACK (`seq`, `ack`) on `t`, else 0
pub fn check(t: &Tuple, seq: Seq, ack: Seq, now: u64) -> u16 {
    let tab = msstab_for(t);
    let cookie = (ack - 1).raw();
    let i = check_syn_cookie(cookie, t, (seq - 1).raw(), cookie_time(now));
    tab.get(i as usize).copied().unwrap_or(0)
}

/// Linux cookie_init_timestamp in ms: the clock with its low `TSBITS`
/// replaced by the request's options, never past `now`
pub fn init_timestamp(r: &ReqOpts, now: u64) -> u32 {
    let mut o = r.wscale.map_or(TS_OPT_WSCALE_MASK, u32::from);
    if r.sack {
        o |= TS_OPT_SACK;
    }
    if r.ecn {
        o |= TS_OPT_ECN;
    }
    let mut ts = ((now >> TSBITS) << TSBITS) | u64::from(o);
    if ts > now {
        ts -= 1 << TSBITS;
    }
    ts as u32
}

/// Linux cookie_timestamp_decode: the request's options from the ACK's
/// timestamp `ts` (TSval, TSecr less our offset); None when they name
/// an option the sysctls `c` disable
pub fn timestamp_decode(ts: Option<(u32, u32)>, c: &Cfg) -> Option<ReqOpts> {
    let Some((_, o)) = ts else {
        return Some(ReqOpts::default());
    };
    if c.ts == 0 {
        return None;
    }
    let mut r = ReqOpts {
        ts: true,
        sack: o & TS_OPT_SACK != 0,
        ecn: o & TS_OPT_ECN != 0,
        wscale: None,
    };
    if r.sack && !c.sack {
        return None;
    }
    if o & TS_OPT_WSCALE_MASK == TS_OPT_WSCALE_MASK {
        return Some(r);
    }
    r.wscale = Some((o & TS_OPT_WSCALE_MASK) as u8);
    c.wscale.then_some(r)
}

/// Linux tcp_synq_overflow: note a SYN queue overflow on the listener
/// whose stamp is `last` (at most once a second; racy, as Linux's)
pub fn synq_overflow(last: &AtomicU32, now: u64) {
    let now = jiffies32(now);
    let l = last.load(Ordering::Relaxed);
    if !time_between32(now, l, l.wrapping_add(HZ as u32)) {
        last.store(now, Ordering::Relaxed);
    }
}

/// Linux tcp_synq_no_recent_overflow: no overflow within a cookie's
/// lifetime (a second of slack below, for a racing stamp)
pub fn synq_no_recent_overflow(last: &AtomicU32, now: u64) -> bool {
    let l = last.load(Ordering::Relaxed);
    !time_between32(
        jiffies32(now),
        l.wrapping_sub(HZ as u32),
        l.wrapping_add(SYNCOOKIE_VALID),
    )
}

/// The request a cookie SYN-ACK answers (Linux tcp_conn_request with
/// want_cookie: tcp_parse_options under the sysctls, all options
/// cleared without a timestamp, mss_clamp as TCP_MAXSEG allows, else
/// TCP_MSS_DEFAULT)
pub fn request(syn: &SegIn, c: &Cfg, user_mss: u32) -> (ReqOpts, u16) {
    let mut mss = super::cb::MSS_DEFAULT as u16;
    if let Some(m) = syn.mss {
        mss = if user_mss != 0 && user_mss < u32::from(m) {
            user_mss as u16
        } else {
            m
        };
    }
    let r = ReqOpts::of(syn, c);
    (if r.ts { r } else { ReqOpts::default() }, mss)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::inet::ipv4::Ipv4Addr;

    fn tuple() -> Tuple {
        Tuple::v4(Ipv4Addr(0x7f00_0001), 80, Ipv4Addr(0xc000_024e), 7781)
    }

    /// A cookie names its MSS rounded down to the table, and only for
    /// its own tuple; it ages out after two counter periods
    #[test]
    fn cookie_round_trip() {
        let t = tuple();
        let now = 1_000_000;
        for (mss, want) in [
            (1460, 1460),
            (1452, 1440),
            (1300, 1300),
            (1000, 536),
            (100, 536),
        ] {
            let (isn, m) = init_sequence(&t, Seq::new(5000), mss, now);
            assert_eq!(m, want);
            assert_eq!(check(&t, Seq::new(5001), isn + 1, now), want);
            // Another tuple's ACK: no
            let mut o = t;
            o.rport += 1;
            assert_eq!(check(&o, Seq::new(5001), isn + 1, now), 0);
        }
        let (isn, _) = init_sequence(&t, Seq::new(5000), 1460, now);
        // The next period still accepts it; two periods later not
        let p = SYNCOOKIE_PERIOD;
        assert_eq!(check(&t, Seq::new(5001), isn + 1, now + p), 1460);
        assert_eq!(check(&t, Seq::new(5001), isn + 1, now + 2 * p + p), 0);
    }

    /// The SYN-ACK's TSval carries the options in its low six bits and
    /// is never ahead of the clock
    #[test]
    fn cookie_timestamp_options() {
        let c = Cfg::default();
        let r = ReqOpts {
            ts: true,
            wscale: Some(7),
            sack: true,
            ecn: false,
        };
        for now in [64 * 1000, 64 * 1000 + 3, 64 * 1000 + 63] {
            let ts = init_timestamp(&r, now);
            assert!(u64::from(ts) <= now && now - u64::from(ts) < 64);
            assert_eq!(timestamp_decode(Some((9, ts)), &c), Some(r));
        }
        let none = ReqOpts {
            ts: true,
            ..ReqOpts::default()
        };
        let ts = init_timestamp(&none, 6400);
        assert_eq!(timestamp_decode(Some((9, ts)), &c), Some(none));
        // No timestamp: no options
        assert_eq!(timestamp_decode(None, &c), Some(ReqOpts::default()));
        // An option the sysctls disable: not a cookie of ours
        let nosack = Cfg {
            sack: false,
            ..Cfg::default()
        };
        let ts = init_timestamp(&r, 6400);
        assert_eq!(timestamp_decode(Some((9, ts)), &nosack), None);
        let nows = Cfg {
            wscale: false,
            ..Cfg::default()
        };
        assert_eq!(timestamp_decode(Some((9, ts)), &nows), None);
    }

    /// A listener counts as flooded for a cookie's lifetime after its
    /// last overflow, and not before any
    #[test]
    fn synq_overflow_window() {
        let last = AtomicU32::new(0);
        let now = 10_000;
        assert!(synq_no_recent_overflow(&last, now));
        synq_overflow(&last, now);
        assert!(!synq_no_recent_overflow(&last, now));
        assert!(!synq_no_recent_overflow(
            &last,
            now + u64::from(SYNCOOKIE_VALID)
        ));
        assert!(synq_no_recent_overflow(
            &last,
            now + u64::from(SYNCOOKIE_VALID) + 1
        ));
        // Stamped at most once a second
        let s = last.load(Ordering::Relaxed);
        synq_overflow(&last, now + 500);
        assert_eq!(last.load(Ordering::Relaxed), s);
        synq_overflow(&last, now + 1001);
        assert_ne!(last.load(Ordering::Relaxed), s);
    }
}
