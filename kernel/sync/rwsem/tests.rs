extern crate std;
use super::*;
use std::boxed::Box;
use std::vec::Vec;

type Sem = RwSem<()>;

const T0: u64 = 100;
const LATE: u64 = T0 + RWSEM_WAIT_TIMEOUT + 1;

/// A waiter whose task is the tag `n`, as wakeups record it
fn waiter(kind: Kind, n: usize) -> Waiter {
    Waiter::with(kind, T0, core::ptr::without_provenance(n), false)
}

fn tag(n: usize) -> *const Task {
    core::ptr::without_provenance(n)
}

/// Queue `w` last, as the slow paths do
fn queue(s: &Sem, w: &Pin<&mut Waiter>) {
    let mut l = s.wait.lock();
    if l.is_empty() {
        s.count.fetch_or(WAITERS, Ordering::Relaxed);
    }
    Sem::add_waiter(&mut l, w.as_ref());
}

fn count(s: &Sem) -> i64 {
    s.count.load(Ordering::Relaxed)
}

/// Run `mark_wake`; whom it woke
fn mark_wake(s: &Sem, kind: Wake, now: u64) -> Vec<*const Task> {
    let mut q = WakeQ::new();
    s.mark_wake(&mut s.wait.lock(), kind, now, &mut q);
    core::mem::take(&mut q.woken)
}

fn try_write_lock(s: &Sem, w: &Pin<&mut Waiter>, now: u64) -> bool {
    s.try_write_lock(&mut s.wait.lock(), w, now)
}

fn is_first_w(s: &Sem, w: &Pin<&mut Waiter>) -> bool {
    is_first(&s.wait.lock(), w)
}

/// Uncontended holds and releases only touch the count
#[test]
fn uncontended() {
    let s = Sem::new(());
    assert!(s.write_trylock());
    assert_eq!(count(&s), WRITER_LOCKED);
    assert!(!s.read_trylock() && !s.write_trylock());
    // SAFETY: held
    unsafe { s.up_write() };
    assert!(s.read_trylock());
    assert!(s.lock_read(SleepState::Uninterruptible).is_ok());
    assert_eq!(count(&s), 2 * READER_BIAS);
    assert!(!s.write_trylock());
    // SAFETY: held twice
    unsafe {
        s.up_read();
        s.up_read();
    }
    assert_eq!(count(&s), 0);
    assert!(s.wait.lock().is_empty());
}

/// A queued writer stops new readers (fast path and stealing while
/// readers hold the lock); the last reader's release wakes it and
/// it takes the lock
#[test]
fn writer_blocks_new_readers() {
    let s = Sem::new(());
    assert!(s.read_trylock());
    let w = pin!(waiter(Kind::Write, 1));
    assert!(!s.write_trylock());
    queue(&s, &w);
    assert!(!s.read_trylock());
    let c = s.add(READER_BIAS, Ordering::Relaxed);
    assert!(!s.read_steal(c), "stole a reader-held lock");
    s.count.fetch_sub(READER_BIAS, Ordering::Relaxed);
    assert!(!try_write_lock(&s, &w, T0));
    s.count.fetch_sub(READER_BIAS, Ordering::Relaxed);
    assert_eq!(mark_wake(&s, Wake::Any, T0), [tag(1)]);
    assert!(try_write_lock(&s, &w, T0));
    assert_eq!(count(&s), WRITER_LOCKED);
    assert!(s.wait.lock().is_empty());
}

/// A writer's release grants every queued reader at once, writers
/// skipped (phase-fair), and the next writer gets the lock after
/// them: a writer relocking at once queues behind the readers
#[test]
fn release_grants_readers_fifo() {
    let s = Sem::new(());
    assert!(s.write_trylock());
    let r1 = pin!(waiter(Kind::Read, 1));
    let w1 = pin!(waiter(Kind::Write, 2));
    let r2 = pin!(waiter(Kind::Read, 3));
    queue(&s, &r1);
    queue(&s, &w1);
    queue(&s, &r2);
    s.count.fetch_sub(WRITER_LOCKED, Ordering::Relaxed);
    assert_eq!(mark_wake(&s, Wake::Any, T0), [tag(1), tag(3)]);
    assert!(r1.granted() && r2.granted() && !w1.granted());
    assert_eq!(count(&s), 2 * READER_BIAS | WAITERS);
    // The old writer comes back: it cannot barge past the queue
    assert!(!s.write_trylock());
    let w0 = pin!(waiter(Kind::Write, 4));
    queue(&s, &w0);
    s.count.fetch_sub(2 * READER_BIAS, Ordering::Relaxed);
    assert_eq!(mark_wake(&s, Wake::Any, T0), [tag(2)]);
    assert!(try_write_lock(&s, &w1, T0));
    assert!(is_first_w(&s, &w0));
    assert_eq!(count(&s), WRITER_LOCKED | WAITERS);
}

/// A front writer that waited past the timeout sets the handoff:
/// readers then neither steal nor take the fast path, and other
/// queued writers keep off; the front writer gets the lock
#[test]
fn writer_handoff() {
    let s = Sem::new(());
    assert!(s.read_trylock());
    let w = pin!(waiter(Kind::Write, 1));
    let w2 = pin!(waiter(Kind::Write, 2));
    queue(&s, &w);
    queue(&s, &w2);
    assert!(!try_write_lock(&s, &w, T0 + RWSEM_WAIT_TIMEOUT));
    assert_eq!(count(&s) & HANDOFF, 0, "handoff before the timeout");
    assert!(!try_write_lock(&s, &w, LATE));
    assert!(count(&s) & HANDOFF != 0 && w.handoff_set.get());
    s.count.fetch_sub(READER_BIAS, Ordering::Relaxed);
    let c = s.add(READER_BIAS, Ordering::Relaxed);
    assert!(!s.read_steal(c), "stole past a handoff");
    s.count.fetch_sub(READER_BIAS, Ordering::Relaxed);
    assert!(!s.read_trylock());
    assert!(!s.write_unqueued());
    assert!(!try_write_lock(&s, &w2, LATE), "took a handed-off lock");
    assert!(try_write_lock(&s, &w, LATE));
    assert_eq!(count(&s), WRITER_LOCKED | WAITERS);
    assert!(is_first_w(&s, &w2));
}

/// Without a handoff a reader may steal a free lock past a woken
/// writer; behind a front reader it grants the queued readers too
#[test]
fn reader_steal() {
    let s = Sem::new(());
    let w = pin!(waiter(Kind::Write, 1));
    let r = pin!(waiter(Kind::Read, 2));
    queue(&s, &w);
    queue(&s, &r);
    let c = s.add(READER_BIAS, Ordering::Acquire);
    assert!(s.read_steal(c));
    assert!(!r.granted(), "readers granted past a writer");
    assert_eq!(count(&s), READER_BIAS | WAITERS);

    let s = Sem::new(());
    let r1 = pin!(waiter(Kind::Read, 3));
    let w1 = pin!(waiter(Kind::Write, 4));
    queue(&s, &r1);
    queue(&s, &w1);
    let c = s.add(READER_BIAS, Ordering::Acquire);
    assert!(s.read_steal(c));
    assert!(r1.granted());
    assert_eq!(count(&s), 2 * READER_BIAS | WAITERS);
    assert!(is_first_w(&s, &w1));
}

/// A front reader that a writer has kept off past the timeout sets
/// the handoff; the writer's release grants it the lock and ends the
/// handoff
#[test]
fn reader_handoff() {
    let s = Sem::new(());
    assert!(s.write_trylock());
    let r = pin!(waiter(Kind::Read, 1));
    let w = pin!(waiter(Kind::Write, 2));
    queue(&s, &r);
    queue(&s, &w);
    assert!(mark_wake(&s, Wake::Any, T0).is_empty());
    assert_eq!(count(&s), WRITER_LOCKED | WAITERS);
    assert!(mark_wake(&s, Wake::Any, LATE).is_empty());
    assert_eq!(count(&s), WRITER_LOCKED | WAITERS | HANDOFF);
    assert!(r.handoff_set.get());
    // The writer waiter may not take it although it is next
    s.count.fetch_sub(WRITER_LOCKED, Ordering::Relaxed);
    assert!(!try_write_lock(&s, &w, LATE));
    assert_eq!(mark_wake(&s, Wake::Any, LATE), [tag(1)]);
    assert_eq!(count(&s), READER_BIAS | WAITERS);
}

/// A front writer that gives up lets the readers behind it go;
/// the last waiter leaving ends a handoff
#[test]
fn front_waiter_leaves() {
    let s = Sem::new(());
    assert!(s.read_trylock());
    let w = pin!(waiter(Kind::Write, 1));
    let r = pin!(waiter(Kind::Read, 2));
    queue(&s, &w);
    queue(&s, &r);
    assert!(!try_write_lock(&s, &w, LATE));
    assert!(count(&s) & HANDOFF != 0);
    let mut q = WakeQ::new();
    s.del_wake_waiter(&mut s.wait.lock(), &w, LATE, &mut q);
    assert_eq!(q.woken, [tag(2)]);
    assert_eq!(count(&s), 2 * READER_BIAS);
    assert!(s.wait.lock().is_empty());
}

/// One wakeup grants at most `MAX_READERS_WAKEUP` readers; the rest
/// stay queued
#[test]
fn reader_batch() {
    let s = Sem::new(());
    assert!(s.write_trylock());
    let n = MAX_READERS_WAKEUP as usize + 3;
    let ws: Vec<_> = (0..n)
        .map(|i| Box::pin(waiter(Kind::Read, i + 1)))
        .collect();
    {
        let mut l = s.wait.lock();
        s.count.fetch_or(WAITERS, Ordering::Relaxed);
        for w in &ws {
            Sem::add_waiter(&mut l, w.as_ref());
        }
    }
    s.count.fetch_sub(WRITER_LOCKED, Ordering::Relaxed);
    assert_eq!(mark_wake(&s, Wake::Any, T0).len(), n - 3);
    assert_eq!(count(&s), (n as i64 - 3) * READER_BIAS | WAITERS);
    assert_eq!(s.wait.lock().len(), 3);
    assert!(ws[n - 4].granted() && !ws[n - 3].granted());
    let mut l = s.wait.lock();
    for w in &ws[n - 3..] {
        s.del_waiter(&mut l, w);
    }
    assert_eq!(count(&s), (n as i64 - 3) * READER_BIAS);
}

/// A failed `try_read` or `try_write` leaves the holders' lock alone
#[test]
fn failed_try_keeps_lock() {
    let l = RwSem::new(());
    let w = l.write();
    assert!(l.try_read().is_none() && l.try_write().is_none());
    assert_eq!(l.count.load(Ordering::Relaxed), WRITER_LOCKED);
    drop(w);
    let r = l.read();
    assert!(l.try_write().is_none());
    assert_eq!(l.count.load(Ordering::Relaxed), READER_BIAS);
    drop(r);
}

/// Threads (polling waiters on the host: `schedule` yields) keep
/// readers and writers apart through the queue and the fast paths,
/// and leave the lock free with nobody queued
#[test]
fn exclusion() {
    let l = std::sync::Arc::new(RwSem::new((0u64, 0u64)));
    let ts: Vec<_> = (0..8)
        .map(|i| {
            let l = l.clone();
            std::thread::spawn(move || {
                for j in 0..5_000u32 {
                    match (i % 4, j % 3) {
                        (0 | 1, _) => {
                            let mut g = l.write();
                            g.0 += 1;
                            g.1 += 1;
                        }
                        (2, 0) => {
                            if let Some(mut g) = l.try_write() {
                                g.0 += 1;
                                g.1 += 1;
                            }
                        }
                        (2, _) => {
                            if let Some(g) = l.try_read() {
                                assert_eq!(g.0, g.1);
                            }
                        }
                        _ => {
                            let g = l.read();
                            assert_eq!(g.0, g.1);
                        }
                    }
                }
            })
        })
        .collect();
    for t in ts {
        t.join().unwrap();
    }
    let g = l.read();
    assert!(g.0 >= 20_000 && g.0 == g.1);
    drop(g);
    assert_eq!(l.count.load(Ordering::Relaxed), 0);
    assert!(l.wait.lock().is_empty());
}

/// A queued RT writer that is NOT at the front of the wait list must not
/// set `HANDOFF` or flip `front.handoff_set`.
#[test]
fn non_first_rt_writer_does_not_set_handoff() {
    let s = RwSem::new(());
    let _held = s.write();
    let w1 = core::pin::pin!(Waiter::with(Kind::Read, 0, core::ptr::null(), false));
    let w2 = core::pin::pin!(Waiter::with(Kind::Write, 0, core::ptr::null(), true));
    let mut l = s.wait.lock();
    // SAFETY: pinned on the stack and removed before drop below.
    unsafe {
        l.push_back(&raw const *w1);
        l.push_back(&raw const *w2);
    }
    assert!(!s.try_write_lock(&mut l, &w2, 0));
    assert_eq!(s.count.load(Ordering::Relaxed) & HANDOFF, 0);
    assert!(!w1.handoff_set.get());
    assert!(!w2.handoff_set.get());
    // SAFETY: both waiters are linked on `l`.
    unsafe {
        l.remove(&raw const *w2);
        l.remove(&raw const *w1);
    }
}
