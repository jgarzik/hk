use super::*;

const P: Parms = Parms::DEFAULT;
const MAC: Lladdr = [0x52, 0x55, 10, 0, 2, 2];

fn fresh() -> NState {
    NState::new(100_000, 30_000)
}

/// An update: its action and whether it is announced, or its error
fn up(
    s: &mut NState,
    ll: Option<Lladdr>,
    new: u8,
    flags: u32,
    now: u64,
) -> Result<(Act, bool), KernelError> {
    let (r, notify) = s.update(&P, ll, new, flags, now);
    r.map(|a| (a, notify))
}

/// Run the timer at its deadlines until it stops; returns the actions
fn run(s: &mut NState, until: u64) -> Vec<(u64, Act)> {
    let mut out = Vec::new();
    while let Some(t) = s.timer {
        if t > until {
            break;
        }
        out.push((t, s.timer(&P, t).0));
    }
    out
}

#[test]
fn unanswered_fails_after_three_broadcasts() {
    let mut s = fresh();
    let (v, a) = s.event_send(&P, 100_000);
    assert_eq!(v, Send::Queue);
    assert_eq!(a, Act::Solicit(None));
    assert_eq!(s.state, nud::INCOMPLETE);
    let acts = run(&mut s, 200_000);
    assert_eq!(
        acts,
        [
            (101_000, Act::Solicit(None)),
            (102_000, Act::Solicit(None)),
            (103_000, Act::Fail)
        ]
    );
    assert_eq!(s.state, nud::FAILED);
    assert_eq!(s.timer, None);
    // A new packet restarts resolution
    assert_eq!(s.event_send(&P, 200_000).0, Send::Queue);
    assert_eq!(s.state, nud::INCOMPLETE);
}

#[test]
fn reply_flushes_queue() {
    let mut s = fresh();
    s.event_send(&P, 100_000);
    assert_eq!(
        up(&mut s, Some(MAC), nud::REACHABLE, 0, 100_200),
        Ok((Act::Flush(MAC), true))
    );
    assert_eq!(s.state, nud::REACHABLE);
    assert_eq!(s.event_send(&P, 100_300).0, Send::Now(MAC));
}

#[test]
fn reachable_ages_to_stale_then_probes() {
    let mut s = fresh();
    up(&mut s, Some(MAC), nud::REACHABLE, upd::OVERRIDE, 100_000).unwrap();
    // Unused: REACHABLE -> STALE after the reachable time
    let acts = run(&mut s, 200_000);
    assert!(acts.iter().all(|&(t, a)| a == Act::None && t >= 130_000));
    assert_eq!(s.state, nud::STALE);
    assert_eq!(s.timer, None);
    // Use: STALE -> DELAY (sends now) -> PROBE (3 unicast) -> FAILED
    assert_eq!(s.event_send(&P, 140_000).0, Send::Now(MAC));
    assert_eq!(s.state, nud::DELAY);
    let acts = run(&mut s, 300_000);
    assert_eq!(
        acts,
        [
            (145_000, Act::Solicit(Some(MAC))),
            (146_000, Act::Solicit(Some(MAC))),
            (147_000, Act::Solicit(Some(MAC))),
            (148_000, Act::Fail)
        ]
    );
    assert_eq!(s.state, nud::FAILED);
}

/// Just after boot too a new entry is not confirmed: it is probed
#[test]
fn first_minute_is_unconfirmed() {
    for boot in [0, 3_000, 29_000, 60_000] {
        let mut s = NState::new(boot, 30_000);
        s.update(&P, Some(MAC), nud::STALE, 0, boot).0.unwrap();
        assert_eq!(s.event_send(&P, boot).0, Send::Now(MAC));
        assert_eq!(s.state, nud::DELAY);
        let t = s.timer.unwrap();
        assert_eq!(s.timer(&P, t).0, Act::Solicit(Some(MAC)), "{boot}");
        assert_eq!(s.state, nud::PROBE);
    }
}

#[test]
fn delay_confirmed_returns_to_reachable() {
    let mut s = fresh();
    up(&mut s, Some(MAC), nud::STALE, upd::OVERRIDE, 100_000).unwrap();
    s.event_send(&P, 100_000);
    assert_eq!(s.state, nud::DELAY);
    // A reply confirms within the delay window
    up(&mut s, Some(MAC), nud::REACHABLE, 0, 102_000).unwrap();
    assert_eq!(s.state, nud::REACHABLE);
    assert!(s.timer.is_some());
}

#[test]
fn address_change_needs_override() {
    let mut s = fresh();
    up(&mut s, Some(MAC), nud::REACHABLE, upd::OVERRIDE, 100_000).unwrap();
    let other = [2, 0, 0, 0, 0, 9];
    assert_eq!(
        up(&mut s, Some(other), nud::REACHABLE, 0, 100_100),
        Ok((Act::None, false))
    );
    assert_eq!(s.ha, MAC);
    up(&mut s, Some(other), nud::REACHABLE, upd::OVERRIDE, 100_200).unwrap();
    assert_eq!(s.ha, other);
}

#[test]
fn permanent_is_sticky() {
    let mut s = fresh();
    up(
        &mut s,
        Some(MAC),
        nud::PERMANENT,
        upd::ADMIN | upd::OVERRIDE,
        1,
    )
    .unwrap();
    assert_eq!(
        up(&mut s, Some([1; 6]), nud::REACHABLE, upd::OVERRIDE, 2),
        Err(KernelError::NotPermitted)
    );
    assert_eq!(s.state, nud::PERMANENT);
    assert!(!s.stale_gc(&P, u64::MAX / 2));
    assert!(!s.forced_gc(u64::MAX / 2));
    assert_eq!(s.event_send(&P, 3).0, Send::Now(MAC));
}

/// What Linux announces (__neigh_update, neigh_timer_handler): a
/// new state or address, an invalidation of a valid entry, a
/// failure; not a no-op or REACHABLE -> DELAY
#[test]
fn notify_rules() {
    let mut s = fresh();
    assert_eq!(
        up(&mut s, None, nud::REACHABLE, 0, 1),
        Err(KernelError::InvalidArgument)
    );
    let f = upd::ADMIN | upd::OVERRIDE;
    assert_eq!(
        up(&mut s, Some(MAC), nud::PERMANENT, f, 1),
        Ok((Act::Flush(MAC), true))
    );
    assert_eq!(
        up(&mut s, Some(MAC), nud::PERMANENT, f, 2),
        Ok((Act::None, false))
    );
    assert_eq!(
        up(&mut s, Some([1; 6]), nud::PERMANENT, f, 3),
        Ok((Act::None, true))
    );
    assert_eq!(up(&mut s, None, nud::FAILED, f, 4), Ok((Act::None, true)));
    assert_eq!(up(&mut s, None, nud::FAILED, f, 5), Ok((Act::None, false)));
    // NTF_USE: PERMANENT dropped, nothing announced
    up(&mut s, Some(MAC), nud::PERMANENT, f, 6).unwrap();
    assert_eq!(
        up(&mut s, None, 0, upd::ADMIN | upd::USE, 7),
        Ok((Act::None, false))
    );
    assert_eq!(s.state, nud::NONE);
    // Timer: REACHABLE -> DELAY quietly, DELAY -> PROBE announced
    let mut s = fresh();
    up(&mut s, Some(MAC), nud::REACHABLE, upd::OVERRIDE, 100_000).unwrap();
    s.used = 130_000;
    let t = s.timer.unwrap();
    assert_eq!(s.timer(&P, t + 1), (Act::None, false));
    assert_eq!(s.state, nud::DELAY);
    let t = s.timer.unwrap();
    assert_eq!(s.timer(&P, t).1, true);
    assert_eq!(s.state, nud::PROBE);
}

/// An administrative change sets the NTF_* bits, even one refused
/// for want of an address; others leave them
#[test]
fn flag_rules() {
    let f = upd::ADMIN | upd::OVERRIDE;
    let mut s = fresh();
    let r = s.update(&P, None, nud::STALE, f | upd::EXT_LEARNED, 1);
    assert_eq!(r, (Err(KernelError::InvalidArgument), true));
    assert_eq!(s.flags, ntf::EXT_LEARNED);
    assert!(s.gc_exempt() && !s.stale_gc(&P, u64::MAX / 2));
    // Not NTF_ROUTER without OVERRIDE_ISROUTER
    up(&mut s, Some(MAC), nud::STALE, f | upd::ISROUTER, 2).unwrap();
    assert_eq!(s.flags, 0);
    let r = f | upd::OVERRIDE_ISROUTER | upd::ISROUTER;
    assert_eq!(
        up(&mut s, Some(MAC), nud::STALE, r, 3),
        Ok((Act::None, true))
    );
    assert_eq!(s.flags, ntf::ROUTER);
    // What is learned from the network keeps them
    up(&mut s, Some(MAC), nud::REACHABLE, upd::OVERRIDE, 4).unwrap();
    assert_eq!(s.flags, ntf::ROUTER);
    // MANAGED leaves the state, but for PERMANENT
    up(&mut s, Some(MAC), nud::PERMANENT, f, 5).unwrap();
    assert_eq!(
        up(&mut s, None, nud::NONE, f | upd::MANAGED, 6),
        Ok((Act::None, true))
    );
    assert_eq!(s.flags & ntf::MANAGED, ntf::MANAGED);
    assert_eq!(s.state, nud::NONE);
}

/// A validated entry nobody answers for is STALE, not FAILED
#[test]
fn validated_outlives_probes() {
    for (flag, end) in [(0, nud::FAILED), (upd::EXT_VALIDATED, nud::STALE)] {
        let mut s = fresh();
        let f = upd::ADMIN | upd::OVERRIDE | flag;
        up(&mut s, Some(MAC), nud::PROBE, f, 100_000).unwrap();
        run(&mut s, 200_000);
        assert_eq!((s.state, s.timer), (end, None));
    }
}

#[test]
fn gc_rules() {
    let mut s = fresh();
    up(&mut s, Some(MAC), nud::STALE, upd::OVERRIDE, 100_000).unwrap();
    assert!(!s.stale_gc(&P, 120_000));
    assert!(s.stale_gc(&P, 100_000 + P.gc_stale));
    assert!(!s.forced_gc(101_000));
    assert!(s.forced_gc(106_000));
}

fn skb(n: usize) -> Box<SkBuff> {
    let mut s = SkBuff::alloc(0, n, Gfp::KERNEL).unwrap();
    s.put(n).unwrap();
    s
}

/// The queue keeps the newest packets within its byte limit (Linux
/// QUEUE_LEN_BYTES), dropping from the front
#[test]
fn arp_queue_is_byte_bounded() {
    let mut i = Inner {
        st: fresh(),
        arp_queue: SkbHead::new(),
        arp_queue_len_bytes: 0,
        dead: false,
        protocol: 0,
    };
    let size = skb(100).truesize();
    let limit = 3 * size + size / 2;
    for n in 0..10 {
        let d = i.enqueue(skb(100), limit);
        assert_eq!(d.len(), usize::from(n >= 3));
    }
    assert_eq!(i.arp_queue.len(), 3);
    assert_eq!(i.arp_queue_len_bytes, 3 * size);
    // A packet larger than the limit still goes in, alone
    let big = skb(4000);
    let bs = big.truesize();
    assert_eq!(i.enqueue(big, bs - 1).len(), 3);
    assert_eq!(i.arp_queue_len_bytes, bs);
    assert_eq!(i.take_queue().len(), 1);
    assert_eq!(i.arp_queue_len_bytes, 0);
}
