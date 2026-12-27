//! Deterministic tests of the control block: two control
//! blocks over a simulated network with a virtual clock, where a filter
//! may drop, duplicate or reorder segments.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use super::cb::{
    Cfg, MSS_DEFAULT, Open, Out, RCV_SHUTDOWN, RTO_MAX, Seq, TIMEWAIT_LEN, TcpCb, TcpState, flags,
    wake,
};
use super::output::HEAD_TRUESIZE;
use super::req::ReqState;
use super::sack::Sacks;
use super::timewait::{TwCb, TwStatus};
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::core::skb::SkBuff;
use crate::util::error::KernelError;

/// Buffers and memory (`buf.rs`)
mod buf;
mod close;
mod compress;
mod congestion;
mod connect;
mod drop;
/// Passive Fast Open children (`fastopen.rs`)
mod fastopen;
mod mtup;
mod options;
mod reordering;
mod req;
mod retransmit;
mod stats;
mod timeout;
mod transfer;
mod tsorted;
mod tsq;
mod window;

/// A segment as the wire sees it: header fields and payload
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Seg {
    seq: u32,
    ack: u32,
    flags: u8,
    wnd: u16,
    mss: Option<u16>,
    ws: Option<u8>,
    ts: Option<(u32, u32)>,
    sack_perm: bool,
    sack: Sacks,
    data: Vec<u8>,
}

impl Seg {
    fn has(&self, f: u8) -> bool {
        self.flags & f != 0
    }
}

/// A segment to feed a control block
#[derive(Clone, Copy, Debug, Default)]
struct SegIn<'a> {
    seq: u32,
    ack: u32,
    flags: u8,
    wnd: u16,
    mss: Option<u16>,
    ws: Option<u8>,
    ts: Option<(u32, u32)>,
    sack_perm: bool,
    sack: Sacks,
    data: &'a [u8],
}

impl SegIn<'_> {
    /// An skb holding its payload, its control block filled (Linux
    /// tcp_v4_fill_cb)
    fn skb(&self) -> Box<SkBuff> {
        let h = self.hdr();
        let mut skb = SkBuff::alloc_tx(self.data.len(), Gfp::KERNEL).unwrap();
        skb.put_slice(self.data).unwrap();
        let t = skb.tcp_mut();
        t.seq = h.seq;
        t.end_seq = h.end_seq;
        t.ack_seq = h.ack;
        t.flags = h.flags;
        t.doff = (super::output::hdr_len(&h) / 4) as u8;
        skb
    }

    /// Its header as parsed
    fn hdr(&self) -> super::cb::Seg {
        let mut h = super::cb::Seg {
            seq: Seq::new(self.seq),
            ack: Seq::new(self.ack),
            flags: self.flags,
            wnd: self.wnd,
            mss: self.mss,
            ws: self.ws,
            ts: self.ts,
            sack_perm: self.sack_perm,
            sack: self.sack,
            ..Default::default()
        };
        h.set_len(self.data.len() as u32);
        h
    }
}

/// Feeding segments given as header + payload slice
trait Feed {
    fn feed(&mut self, s: &SegIn<'_>, now: u64, out: &mut Out);
    fn passive_in(&mut self, s: &SegIn<'_>, o: Open, now: u64, out: &mut Out);
}

impl Feed for TcpCb {
    fn feed(&mut self, s: &SegIn<'_>, now: u64, out: &mut Out) {
        self.input(&s.hdr(), s.skb(), now, out);
    }

    /// A listener's child for the SYN `s`, its SYN-ACK sent, waiting for
    /// the ACK (the socket layer makes it from the request when that
    /// comes: `req` tests the request itself)
    fn passive_in(&mut self, s: &SegIn<'_>, o: Open, now: u64, out: &mut Out) {
        let h = s.hdr();
        let r = self.request(&h, &o);
        let mut st = ReqState::default();
        let ts = st.stamp(&r, now * 1000);
        out.ctl(r.synack(ts, None)).unwrap();
        self.child_open(&r, &st, o, &h, now);
    }
}

/// The segments `out` holds, as the wire sees them
fn wire(out: &Out) -> Vec<Seg> {
    out.segs
        .iter()
        .map(|skb| {
            let all: Vec<u8> = skb.view().pieces().flatten().copied().collect();
            let (h, doff) = super::output::parse(&all).unwrap();
            let n = all.len() - doff;
            if skb.gso.is_gso() {
                let (size, segs) = (usize::from(skb.gso.size), usize::from(skb.gso.segs));
                assert!(segs > 1 && n.div_ceil(size) == segs);
            }
            Seg {
                seq: h.seq.raw(),
                ack: h.ack.raw(),
                flags: h.flags,
                wnd: h.wnd,
                mss: h.mss,
                ws: h.ws,
                ts: h.ts,
                sack_perm: h.sack_perm,
                sack: h.sack,
                data: all[doff..].to_vec(),
            }
        })
        .collect()
}

fn seg_in(s: &Seg) -> SegIn<'_> {
    SegIn {
        seq: s.seq,
        ack: s.ack,
        flags: s.flags,
        wnd: s.wnd,
        mss: s.mss,
        ws: s.ws,
        ts: s.ts,
        sack_perm: s.sack_perm,
        sack: s.sack,
        data: &s.data,
    }
}

/// Opening values: ISS `iss`, our MSS `mss`
fn open(iss: u32, mss: u32) -> Open {
    Open {
        iss: Seq::new(iss),
        ts_off: iss.wrapping_mul(7919),
        mss,
        ..Open::default()
    }
}

/// A passive open for `syn` with receive buffer `cap`
fn passive(syn: &Seg, iss: u32, mss: u32, cap: usize, now: u64, out: &mut Out) -> TcpCb {
    let mut b = TcpCb::new(cfg(), Default::default(), Default::default());
    b.rcvbuf = cap as u32;
    b.passive_in(&seg_in(syn), open(iss, mss), now, out);
    b
}

/// What the filter does with a segment
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fate {
    Pass,
    Drop,
    Dup,
    /// Deliver after the next segment in the same direction
    Delay,
}

/// Two endpoints and the wire between them
struct Pair {
    a: TcpCb,
    b: TcpCb,
    now: u64,
    /// (to b?, segment)
    wire: VecDeque<(bool, Seg)>,
    held: Option<(bool, Seg)>,
    filter: fn(&Pair, bool, &Seg, usize) -> Fate,
    /// Segments seen per direction (a->b, b->a)
    count: [usize; 2],
    /// Everything that went over the wire, with the time
    log: Vec<(u64, bool, Seg)>,
    a_out: Out,
    b_out: Out,
}

const BUFS: (usize, usize) = (64 * 1024, 64 * 1024);

fn pass(_: &Pair, _: bool, _: &Seg, _: usize) -> Fate {
    Fate::Pass
}

fn cfg() -> Cfg {
    Cfg {
        syn_retries: 2,
        syn_linear_timeouts: 0,
        synack_retries: 2,
        retries2: 15,
        fin_timeout: 60_000,
        ..Cfg::default()
    }
}

impl Pair {
    /// A connected pair (a active, b passive); `mss` both ways
    fn new(mss: u32) -> Self {
        Self::with_cap(mss, 64 * 1024)
    }

    /// Same, b's receive buffer `cap` bytes
    fn with_cap(mss: u32, cap: usize) -> Self {
        Self::with_cfgs(mss, cap, cfg(), cfg())
    }

    /// Same, with a's and b's knobs
    fn with_cfgs(mss: u32, cap: usize, ca: Cfg, cb: Cfg) -> Self {
        let mut p = Self::bare();
        p.a = TcpCb::new(ca, Default::default(), Default::default());
        let mut out = Out::default();
        p.a.connect(open(1000, mss), p.now, &mut out);
        p.take(true, out);
        let (_, syn) = p.wire.pop_front().unwrap();
        let mut out = Out::default();
        p.b = TcpCb::new(cb, Default::default(), Default::default());
        p.b.rcvbuf = cap as u32;
        p.b.passive_in(&seg_in(&syn), open(5000, mss), p.now, &mut out);
        p.take(false, out);
        p.run();
        assert_eq!(p.a.state, TcpState::Established);
        assert_eq!(p.b.state, TcpState::Established);
        p
    }

    fn bare() -> Self {
        Self {
            a: TcpCb::new(cfg(), Default::default(), Default::default()),
            b: TcpCb::new(cfg(), Default::default(), Default::default()),
            now: 0,
            wire: VecDeque::new(),
            held: None,
            filter: pass,
            count: [0, 0],
            log: Vec::new(),
            a_out: Out::default(),
            b_out: Out::default(),
        }
    }

    /// Put `out`'s segments on the wire (from a if `from_a`)
    fn take(&mut self, from_a: bool, out: Out) {
        tsorted::check(if from_a { &mut self.a } else { &mut self.b });
        for s in wire(&out) {
            let to_b = from_a;
            let i = self.count[!to_b as usize];
            self.count[!to_b as usize] += 1;
            self.log.push((self.now, to_b, s.clone()));
            match (self.filter)(self, to_b, &s, i) {
                Fate::Pass => self.wire.push_back((to_b, s)),
                Fate::Drop => {}
                Fate::Dup => {
                    self.wire.push_back((to_b, s.clone()));
                    self.wire.push_back((to_b, s));
                }
                Fate::Delay => {
                    if let Some(h) = self.held.take() {
                        self.wire.push_back(h);
                    }
                    self.held = Some((to_b, s));
                }
            }
        }
        let rest = out;
        let acc = if from_a {
            &mut self.a_out
        } else {
            &mut self.b_out
        };
        acc.shut |= rest.shut;
        acc.wake |= rest.wake;
        acc.done |= rest.done;
        acc.timewait |= rest.timewait;
        acc.established |= rest.established;
        if rest.err.is_some() {
            acc.err = rest.err;
        }
    }

    /// Deliver one segment; false if the wire is empty
    fn step(&mut self) -> bool {
        let Some((to_b, s)) = self.wire.pop_front().or_else(|| self.held.take()) else {
            return false;
        };
        let mut out = Out::default();
        if to_b {
            self.b.feed(&seg_in(&s), self.now, &mut out);
        } else {
            self.a.feed(&seg_in(&s), self.now, &mut out);
        }
        self.take(!to_b, out);
        true
    }

    /// Deliver until the wire is empty
    fn run(&mut self) {
        let mut n = 0;
        while self.step() {
            n += 1;
            assert!(n < 1_000_000, "segment storm");
        }
    }

    /// `run`, the delayed ACKs sent too (a FIN's, Linux tcp_fin)
    fn run_acks(&mut self) {
        self.run();
        while let Some(at) = self.a.dack.at.into_iter().chain(self.b.dack.at).min() {
            self.now = self.now.max(at);
            let mut out = Out::default();
            self.a.on_timer(self.now, &mut out);
            self.take(true, out);
            let mut out = Out::default();
            self.b.on_timer(self.now, &mut out);
            self.take(false, out);
            self.run();
        }
    }

    /// Advance the clock to the next timer and fire it; false if none
    fn tick(&mut self) -> bool {
        let next = match (self.a.next_timer(), self.b.next_timer()) {
            (Some(x), Some(y)) => x.min(y),
            (x, y) => match x.or(y) {
                Some(t) => t,
                None => return false,
            },
        };
        self.now = self.now.max(next);
        let mut out = Out::default();
        self.a.on_timer(self.now, &mut out);
        self.take(true, out);
        let mut out = Out::default();
        self.b.on_timer(self.now, &mut out);
        self.take(false, out);
        true
    }

    /// Run the network and timers until `done` or no progress is possible
    fn until(&mut self, mut done: impl FnMut(&mut Pair) -> bool, limit: usize) -> bool {
        for _ in 0..limit {
            self.run();
            if done(self) {
                return true;
            }
            if !self.tick() {
                return done(self);
            }
        }
        false
    }

    fn send_a(&mut self, data: &[u8]) -> usize {
        let n = self.a.send(data);
        let mut out = Out::default();
        self.a.output(self.now, &mut out);
        self.take(true, out);
        n
    }

    fn read_b(&mut self, max: usize) -> Vec<u8> {
        let mut buf = alloc::vec![0u8; max];
        let mut out = Out::default();
        let n = self.b.recv(&mut buf, 0, true, &mut out);
        self.take(false, out);
        buf.truncate(n);
        buf
    }
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + i / 251) as u8).collect()
}

/// Push `data` from a to b, b reading everything; returns what b got
fn transfer(p: &mut Pair, data: &[u8], limit: usize) -> Vec<u8> {
    let mut sent = 0;
    let mut got = Vec::new();
    for _ in 0..limit {
        if sent < data.len() {
            sent += p.send_a(&data[sent..]);
        }
        p.run();
        assert_eq!(p.a.wmem_queued, queued_truesize(&p.a));
        got.extend(p.read_b(1 << 20));
        p.run();
        if got.len() >= data.len() {
            break;
        }
        let idle = sent == data.len() && p.b.rcvq_len() == 0;
        if p.wire.is_empty() && !p.tick() && idle {
            break;
        }
    }
    got
}

fn lossy(_: &Pair, to_b: bool, s: &Seg, i: usize) -> Fate {
    if to_b && !s.data.is_empty() && i % 7 == 3 {
        Fate::Drop
    } else if !to_b && i % 11 == 5 {
        Fate::Drop
    } else {
        Fate::Pass
    }
}

/// The send queues' truesize (Linux sk_wmem_queued); each skb's is its
/// head and its payload, however it was split, merged or trimmed, and
/// it holds no head of its own
fn queued_truesize(c: &TcpCb) -> usize {
    tight(c);
    for s in c.wq.iter().chain(c.rtx.iter()) {
        assert_eq!(s.truesize(), HEAD_TRUESIZE + s.len());
    }
    c.wq.iter().map(|s| s.truesize()).sum::<usize>()
        + c.rtx.iter().map(|s| s.truesize()).sum::<usize>()
}

/// Every queued send skb holds its payload in fragments only, its own
/// memory within the head it is charged
fn tight(c: &TcpCb) {
    for s in c.wq.iter().chain(c.rtx.iter()) {
        assert_eq!(s.headlen(), 0);
        assert!(s.mem_size() <= HEAD_TRUESIZE);
    }
}

fn messy(_: &Pair, to_b: bool, _: &Seg, i: usize) -> Fate {
    match (to_b, i % 9) {
        (true, 2) => Fate::Dup,
        (true, 4) => Fate::Delay,
        (true, 7) => Fate::Drop,
        (false, 3) => Fate::Dup,
        _ => Fate::Pass,
    }
}

fn drop_all(_: &Pair, _: bool, _: &Seg, _: usize) -> Fate {
    Fate::Drop
}

fn drop_window_updates(p: &Pair, to_b: bool, s: &Seg, _: usize) -> Fate {
    // Lose b's pure ACKs while its queue holds data: only probes help
    if !to_b && s.data.is_empty() && s.wnd > 0 && p.b.rcvq_len() > 0 && p.now < 50_000 {
        Fate::Drop
    } else {
        Fate::Pass
    }
}

/// a's control block taken to TIME_WAIT by an orderly close (a closes
/// first): its entry's fields and b's FIN
fn tw_pair() -> (Pair, TwCb, Seg) {
    let mut p = Pair::new(1460);
    let (tw, fin) = tw_close(&mut p);
    (p, tw, fin)
}

/// `tw_pair` on an established `p`
fn tw_close(p: &mut Pair) -> (TwCb, Seg) {
    let mut out = Out::default();
    p.a.close(false, p.now, &mut out);
    p.take(true, out);
    p.run();
    let mut out = Out::default();
    p.b.close(false, p.now, &mut out);
    p.take(false, out);
    // Keep b's FIN to replay it
    let fin = p.wire.back().unwrap().1.clone();
    p.run();
    assert_eq!(p.a.state, TcpState::TimeWait);
    let tw = TwCb::from_cb(&p.a);
    assert!(tw.expires() <= p.now + TIMEWAIT_LEN);
    (tw, fin)
}

/// A bare TIME_WAIT header
fn tw_seg(seq: u32, fl: u8, ts: Option<(u32, u32)>) -> super::cb::Seg {
    SegIn {
        seq,
        flags: fl,
        ts,
        ..Default::default()
    }
    .hdr()
}

/// An skb of `len` bytes of `v` at `seq`
fn piece(seq: u32, len: usize, v: u8) -> Box<SkBuff> {
    SegIn {
        seq,
        data: &alloc::vec![v; len],
        ..Default::default()
    }
    .skb()
}

/// A pure segment to b from outside the window's ordinary flow
fn to_b<'a>(p: &Pair, seq: u32, fl: u8, data: &'a [u8]) -> SegIn<'a> {
    SegIn {
        seq,
        ack: p.b.snd_una.raw(),
        flags: fl,
        wnd: 1000,
        ts: Some((p.a.tsval(), p.b.tsval())),
        data,
        ..Default::default()
    }
}

/// A simultaneous open with both ends in SYN_RECEIVED, each one's
/// SYN-ACK on the wire
fn crossed_syns() -> Pair {
    let mut p = Pair::bare();
    let mut o1 = Out::default();
    p.a.connect(open(100, 1460), 0, &mut o1);
    let mut o2 = Out::default();
    p.b.connect(open(900, 1460), 0, &mut o2);
    p.take(true, o1);
    p.take(false, o2);
    p.step();
    p.step();
    assert_eq!(p.a.state, TcpState::SynReceived);
    assert_eq!(p.b.state, TcpState::SynReceived);
    p
}

fn no_opts() -> Cfg {
    Cfg {
        wscale: false,
        ts: 0,
        ..cfg()
    }
}

/// A pair counting in one namespace's MIBs (as over loopback)
fn mib_pair() -> (Pair, alloc::sync::Arc<crate::net::mib::NetMib>) {
    let m = crate::net::mib::NetMib::new().unwrap();
    let mut p = Pair::bare();
    p.a.mib = Some(m.clone());
    let mut out = Out::default();
    p.a.connect(open(1000, 1460), p.now, &mut out);
    p.take(true, out);
    let (_, syn) = p.wire.pop_front().unwrap();
    let mut out = Out::default();
    p.b.mib = Some(m.clone());
    p.b.passive_in(&seg_in(&syn), open(5000, 1460), p.now, &mut out);
    p.take(false, out);
    p.run();
    assert_eq!(p.b.state, TcpState::Established);
    (p, m)
}

/// Segments queued for b, taken off the wire undelivered
fn take_to_b(p: &mut Pair) -> Vec<Seg> {
    let mut v = Vec::new();
    while let Some((to_b, s)) = p.wire.pop_front() {
        assert!(to_b);
        v.push(s);
    }
    v
}

/// Feed `s` to b; what b sends back
fn feed_b(p: &mut Pair, s: &Seg) -> Vec<Seg> {
    let mut out = Out::default();
    p.b.feed(&seg_in(s), p.now, &mut out);
    wire(&out)
}

/// A pair without SACK, a's MIBs counted
fn reno_pair(mss: u32) -> (Pair, alloc::sync::Arc<crate::net::mib::NetMib>) {
    let off = Cfg {
        sack: false,
        ..cfg()
    };
    let mut p = Pair::with_cfgs(mss, 64 * 1024, off, off);
    let m = crate::net::mib::NetMib::new().unwrap();
    p.a.mib = Some(m.clone());
    (p, m)
}

/// Data segments a sent, by seq: how often each went out
fn sends(p: &Pair) -> alloc::collections::BTreeMap<u32, usize> {
    let mut m = alloc::collections::BTreeMap::new();
    for (_, to_b, s) in &p.log {
        if *to_b && !s.data.is_empty() {
            *m.entry(s.seq).or_insert(0) += 1;
        }
    }
    m
}

/// A pair with SACK, a's MIBs counted
fn sack_pair(mss: u32) -> (Pair, alloc::sync::Arc<crate::net::mib::NetMib>) {
    let mut p = Pair::new(mss);
    let m = crate::net::mib::NetMib::new().unwrap();
    p.a.mib = Some(m.clone());
    (p, m)
}

/// Drop the first transmission of data at the seqs listed in `DROP`
/// (a filter's state lives in a static: filters are fn pointers; one
/// test uses it)
fn drop_listed(_: &Pair, to_b: bool, s: &Seg, _: usize) -> Fate {
    use core::sync::atomic::Ordering::Relaxed;
    if !to_b || s.data.is_empty() {
        return Fate::Pass;
    }
    for d in DROP.iter() {
        if d.load(Relaxed) == s.seq {
            d.store(0, Relaxed);
            return Fate::Drop;
        }
    }
    Fate::Pass
}

static DROP: [core::sync::atomic::AtomicU32; 3] =
    [const { core::sync::atomic::AtomicU32::new(0) }; 3];

/// A pair without SACK (RACK needs a real RTT, which the simulated
/// wire lacks), timestamps off (`ts` 0) or on, MIBs counted at a
fn frto_pair(ts: u8) -> (Pair, alloc::sync::Arc<crate::net::mib::NetMib>) {
    let c = Cfg {
        ts,
        sack: false,
        ..cfg()
    };
    let mut p = Pair::with_cfgs(1000, 64 * 1024, c, c);
    let m = crate::net::mib::NetMib::new().unwrap();
    p.a.mib = Some(m.clone());
    (p, m)
}

/// A spurious timeout: b's ACKs for a window are held past the RTO,
/// then arrive after the resend of the head
fn spurious_rto(p: &mut Pair) {
    for s in held_acks(p) {
        let mut out = Out::default();
        p.a.feed(&seg_in(&s), p.now, &mut out);
        p.take(true, out);
    }
}

/// `spurious_rto` up to the ACKs it holds back
fn held_acks(p: &mut Pair) -> Vec<Seg> {
    p.filter = |_, to_b, _, _| if to_b { Fate::Pass } else { Fate::Drop };
    let n = p.log.len();
    p.send_a(&pattern(20 * 988));
    p.run();
    let held: Vec<Seg> = p.log[n..]
        .iter()
        .filter(|(_, to_b, _)| !*to_b)
        .map(|(_, _, s)| s.clone())
        .collect();
    assert!(!held.is_empty());
    // The loss probe, then the RTO resends the head only (cwnd 1,
    // CA_Loss)
    p.filter = |_, to_b, _, _| if to_b { Fate::Drop } else { Fate::Pass };
    for _ in 0..3 {
        if p.a.ca_state == super::recovery::CaState::Loss {
            break;
        }
        assert!(p.tick());
    }
    assert_eq!(p.a.ca_state, super::recovery::CaState::Loss);
    assert_eq!(p.a.cong.snd_cwnd(), 1);
    p.filter = pass;
    held
}

/// An active open whose SYN timed out `n` times, then answered
fn syn_timeouts(n: usize) -> TcpCb {
    let mut p = Pair::bare();
    p.filter = drop_all;
    let mut out = Out::default();
    p.a.connect(open(1, 1460), 0, &mut out);
    p.take(true, out);
    for _ in 0..n {
        assert!(p.tick());
    }
    let synack = SegIn {
        seq: 5000,
        ack: 2,
        flags: flags::SYN | flags::ACK,
        wnd: 65535,
        mss: Some(1460),
        ..Default::default()
    };
    let mut out = Out::default();
    p.a.feed(&synack, p.now, &mut out);
    assert_eq!(p.a.state, TcpState::Established);
    p.a
}

/// Segments of every queued skb, against the packet counts
fn counts(c: &TcpCb) {
    let n: u32 = c.rtx.iter().map(|s| s.tcp().pcount()).sum();
    assert_eq!(c.packets_out, n, "packets_out");
    for s in c.rtx.iter() {
        let t = s.tcp();
        let (len, size) = (s.len() as u32, t.gso_size());
        if t.pcount() > 1 {
            assert!(size != 0 && len.div_ceil(size) == t.pcount());
        }
    }
}

/// A pair whose sender `a` has a device that takes `size` bytes at once
fn gso_pair(mss: u32, size: u32) -> Pair {
    let mut p = Pair::with_cap(mss, 1 << 20);
    p.a.gso = super::cb::GsoMax { size, segs: 65535 };
    p.a.sndbuf = 1 << 20;
    p
}
