//! The sent skbs by send time (Linux tsorted_sent_queue). `Pair` checks
//! the list after every step of every test ([`check`])

use super::super::recovery::tag;
use super::*;

/// The list, by its links
fn order(c: &mut TcpCb) -> Vec<u32> {
    let mut v = Vec::new();
    let mut cur = c.sent_first();
    while let Some(seq) = cur {
        v.push(seq);
        assert!(v.len() <= c.rtx.len(), "a loop");
        cur = c.rtx_with(seq, |s| s.sent).flatten().and_then(|l| l.next);
    }
    v
}

/// Its links agree both ways, the send times ascend, and it has every
/// skb that is neither SACKed nor marked lost
pub(super) fn check(c: &mut TcpCb) {
    let v = order(c);
    let mut last = (None, 0);
    for &seq in &v {
        let (t, at, l) = c
            .rtx_with(seq, |s| (s.tcp(), s.tstamp, s.sent))
            .expect("queued");
        assert_eq!(l.expect("linked").prev, last.0, "prev");
        assert!(at >= last.1, "send time");
        assert_eq!(t.sacked & tag::SACKED_ACKED, 0, "SACKed");
        last = (Some(seq), at);
    }
    let on = c.rtx.iter().filter(|s| s.sent.is_some()).count();
    assert_eq!(on, v.len(), "linked but not reached");
    for s in c.rtx.iter() {
        let t = s.tcp();
        assert!(
            s.sent.is_some() || t.sacked & (tag::SACKED_ACKED | tag::LOST) != 0,
            "missing"
        );
    }
}

/// A retransmission goes last, a piece next to what it was cut from, and
/// a trimmed head keeps its place
#[test]
fn order_kept() {
    // 1000 bytes of data beside the timestamps
    let mut p = Pair::new(1012);
    p.a.cong.set_cwnd(10);
    let mut out = Out::default();
    p.a.send(&pattern(4000));
    p.a.output(p.now, &mut out);
    let s = p.a.snd_una;
    assert_eq!(order(&mut p.a), [s, s + 1000, s + 2000, s + 3000]);
    p.a.sent_move_tail(s + 1000);
    assert_eq!(order(&mut p.a), [s, s + 2000, s + 3000, s + 1000]);
    assert!(p.a.rtx_fragment(s + 2000, 400, 1000));
    assert_eq!(order(&mut p.a), [s, s + 2000, s + 2400, s + 3000, s + 1000]);
    p.a.rtx_trim_head(s + 3000, 100).unwrap();
    p.a.rtx_trim_head(s, 100).unwrap();
    p.a.rtx_trim_head(s + 1000, 100).unwrap();
    assert_eq!(
        order(&mut p.a),
        [s + 100, s + 2000, s + 2400, s + 3100, s + 1100]
    );
    for q in [s + 2400, s + 100, s + 1100] {
        p.a.sent_del(q);
    }
    assert_eq!(order(&mut p.a), [s + 2000, s + 3100]);
}
