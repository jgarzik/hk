//! Requests of a listener (`Request`, Linux tcp_check_req and
//! reqsk_timer_handler's arithmetic)

use super::super::cb::flags;
use super::super::req::{Limits, ReqState, Request, Verdict, max_retries};
use super::*;
use crate::net::mib::*;

type Hdr = super::super::cb::SegIn;

/// A request of the SYN (ISN 10, TSval 1000), ours 99, its SYN-ACK sent
/// at 5000 ms
fn request(ts: bool) -> (Hdr, Request, ReqState) {
    let mut syn = Hdr {
        seq: Seq::new(10),
        flags: flags::SYN,
        wnd: 4000,
        mss: Some(1400),
        ws: Some(7),
        ts: ts.then_some((1000, 0)),
        sack_perm: true,
        ..Hdr::default()
    };
    syn.set_len(0);
    let l = Limits {
        rcvbuf: 128 * 1024,
        ..Limits::default()
    };
    let r = Request::new(&syn, &open(99, 1460), &cfg(), &l);
    let mut st = ReqState::default();
    st.stamp(&r, 5_000_000);
    (syn, r, st)
}

/// What `s` asks for at `now`, and the events it counted
fn check(r: &Request, st: &mut ReqState, s: &Hdr, defer: u32, now: u64) -> (Verdict, Vec<usize>) {
    let mut mibs = Vec::new();
    let v = r.check(st, s, defer, now, &mut |m| mibs.push(m));
    (v, mibs)
}

/// A segment from the peer with `len` bytes
fn seg(seq: u32, ack: u32, fl: u8, len: u32) -> Hdr {
    let mut h = Hdr {
        seq: Seq::new(seq),
        ack: Seq::new(ack),
        flags: fl,
        wnd: 100,
        ..Hdr::default()
    };
    h.set_len(len);
    h
}

#[test]
fn synack_answers_syn() {
    let (_, r, mut st) = request(true);
    let ts = st.stamp(&r, 6_000_000);
    let sa = r.synack(ts, None);
    assert_eq!((sa.seq, sa.ack), (Seq::new(99), Seq::new(11)));
    assert_eq!(sa.flags, flags::SYN | flags::ACK);
    assert_eq!(sa.mss, Some(1460));
    assert!(sa.ws.is_some() && sa.sack_perm);
    assert_eq!(sa.ts, Some((r.tsval(6000), 1000)));
    assert_eq!(st.snt_synack, 5_000_000);
    // Without the option on either side, none
    let (_, r, mut st) = request(false);
    let ts = st.stamp(&r, 6_000_000);
    assert_eq!(r.synack(ts, None).ts, None);
    assert_eq!(r.ts_recent, 0);
}

/// The SYN again resends the SYN-ACK, at most twice a second
#[test]
fn syn_again() {
    let (syn, r, mut st) = request(true);
    assert_eq!(check(&r, &mut st, &syn, 0, 5100).0, Verdict::SynAck);
    let (v, m) = check(&r, &mut st, &syn, 0, 5200);
    assert_eq!(v, Verdict::Drop);
    assert_eq!(m, [LINUX_MIB_TCPACKSKIPPEDSYNRECV]);
    assert_eq!(check(&r, &mut st, &syn, 0, 5600).0, Verdict::SynAck);
}

#[test]
fn ack_makes_child() {
    let (_, r, mut st) = request(false);
    let bare = seg(11, 100, flags::ACK, 0);
    assert_eq!(check(&r, &mut st, &bare, 0, 5100).0, Verdict::Child);
    let data = seg(11, 100, flags::ACK | flags::PSH, 7);
    assert_eq!(check(&r, &mut st, &data, 0, 5100).0, Verdict::Child);
    // An ACK of anything else is the listener's to answer
    let bad = seg(11, 101, flags::ACK, 0);
    assert_eq!(check(&r, &mut st, &bad, 0, 5100).0, Verdict::Listener);
    // No ACK at all
    assert_eq!(
        check(&r, &mut st, &seg(11, 0, 0, 3), 0, 5100).0,
        Verdict::Drop
    );
}

#[test]
fn out_of_window() {
    let (_, r, mut st) = request(false);
    let end = 11 + r.window();
    let far = seg(end + 1, 100, flags::ACK, 0);
    assert_eq!(check(&r, &mut st, &far, 0, 5100).0, Verdict::Ack);
    // A pure one is rate limited, data is not
    let (v, m) = check(&r, &mut st, &far, 0, 5200);
    assert_eq!(v, Verdict::Drop);
    assert_eq!(m, [LINUX_MIB_TCPACKSKIPPEDSYNRECV]);
    let data = seg(end + 1, 100, flags::ACK, 5);
    assert_eq!(check(&r, &mut st, &data, 0, 5200).0, Verdict::Ack);
    let a = r.ack(5200);
    assert_eq!(
        (a.seq, a.ack, a.flags),
        (Seq::new(100), Seq::new(11), flags::ACK)
    );
    assert_eq!(u32::from(a.wnd), r.window() >> r.rcv_wscale);
    assert_eq!(a.ts, None);
    // A RST there is ignored
    let rst = seg(end + 1, 0, flags::RST, 0);
    assert_eq!(check(&r, &mut st, &rst, 0, 9000).0, Verdict::Drop);
}

/// A RST ends the request only at RCV.NXT (RFC 5961 3.2)
#[test]
fn rst_exact() {
    let (_, r, mut st) = request(false);
    let near = seg(12, 0, flags::RST, 0);
    assert_eq!(check(&r, &mut st, &near, 0, 5100).0, Verdict::Challenge);
    let (v, m) = check(&r, &mut st, &near, 0, 5200);
    assert_eq!(v, Verdict::Drop);
    assert_eq!(m, [LINUX_MIB_TCPACKSKIPPEDCHALLENGE]);
    let rst = seg(11, 0, flags::RST, 0);
    assert_eq!(check(&r, &mut st, &rst, 0, 5300).0, Verdict::Reset);
}

/// Another SYN in the window resets the request
#[test]
fn new_syn_resets() {
    let (_, r, mut st) = request(false);
    let syn2 = seg(11, 0, flags::SYN, 0);
    assert_eq!(check(&r, &mut st, &syn2, 0, 5100).0, Verdict::Reset);
}

#[test]
fn timestamps_checked() {
    let (_, r, mut st) = request(true);
    let ours = r.tsval(5000);
    let with = |v, e| Hdr {
        ts: Some((v, e)),
        ..seg(11, 100, flags::ACK, 0)
    };
    // PAWS: older than the SYN's
    let (v, m) = check(&r, &mut st, &with(999, ours), 0, 5100);
    assert_eq!(
        (v, m),
        (Verdict::Ack, [LINUX_MIB_PAWSESTABREJECTED].to_vec())
    );
    // An echo of no SYN-ACK of ours
    let (v, m) = check(&r, &mut st, &with(1001, ours + 1), 0, 9100);
    assert_eq!((v, m), (Verdict::Ack, [LINUX_MIB_TSECRREJECTED].to_vec()));
    assert_eq!(
        check(&r, &mut st, &with(1001, ours), 0, 9100).0,
        Verdict::Child
    );
    assert!(st.spurious(ours));
    // A second SYN-ACK's echo is as good
    let again = st.stamp(&r, 6_000_000);
    assert_eq!(
        check(&r, &mut st, &with(1001, again), 0, 9100).0,
        Verdict::Child
    );
    assert!(!st.spurious(again));
}

/// TCP_DEFER_ACCEPT: the bare ACK is dropped and remembered, data
/// completes the request; without data no SYN-ACK is resent while
/// deferring, one last chance comes at the end of the period, and the
/// ACK of that one completes it
#[test]
fn defer_accept() {
    let defer = u32::from(super::super::info::secs_to_retrans(5));
    assert_eq!(defer, 3);
    let (_, r, mut st) = request(false);
    let bare = seg(11, 100, flags::ACK, 0);
    let (v, m) = check(&r, &mut st, &bare, defer, 5100);
    assert_eq!(
        (v, m),
        (Verdict::Drop, [LINUX_MIB_TCPDEFERACCEPTDROP].to_vec())
    );
    assert!(st.acked);
    let data = seg(11, 100, flags::ACK, 5);
    assert_eq!(check(&r, &mut st, &data, defer, 5100).0, Verdict::Child);
    for (n, resend) in [(0, false), (1, false), (2, true)] {
        st.num_timeout = n;
        assert_eq!(st.recalc(2, defer), (false, resend));
    }
    st.num_timeout = 3;
    assert_eq!(check(&r, &mut st, &bare, defer, 9000).0, Verdict::Child);
    assert_eq!(st.recalc(2, defer), (true, true));
    // Not acked: as without the option, but for its resends
    st.acked = false;
    st.num_timeout = 2;
    assert_eq!(st.recalc(2, defer), (true, true));
    assert_eq!(st.recalc(3, defer), (false, true));
}

/// The timer doubles from 1 s to TCP_RTO_MAX and never overflows
#[test]
fn timeout_backs_off() {
    let mut st = ReqState::default();
    let at = |st: &mut ReqState, n| {
        st.num_timeout = n;
        st.timeout()
    };
    assert_eq!([0, 1, 2].map(|n| at(&mut st, n)), [1000, 2000, 4000]);
    assert_eq!(at(&mut st, 7), 120_000);
    assert_eq!(at(&mut st, u32::MAX), 120_000);
}

/// Old requests past half of the backlog lose retransmissions; young
/// ones keep theirs (Linux reqsk_timer_handler)
#[test]
fn retries_cut_under_load() {
    // Up to half of the backlog, or 4: all of them
    assert_eq!(max_retries(5, 4, 0, 1), 5);
    assert_eq!(max_retries(5, 64, 0, 128), 5);
    // All old: down to two
    assert_eq!(max_retries(5, 65, 0, 128), 2);
    // Mostly young: none lost
    assert_eq!(max_retries(5, 65, 60, 128), 5);
    // A quarter of them young: 100 < 25 * 2^3
    assert_eq!(max_retries(5, 100, 25, 128), 3);
    assert_eq!(max_retries(1, 100, 0, 128), 1);
    assert_eq!(max_retries(127, i32::MAX, 1, 1), 127 - 30);
}
