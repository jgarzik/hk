//! Futex keys (Linux get_futex_key): a shared futex is the backing
//! object and offset, a private one the mm and address.
//!
//! - FUTEX_SHARED_ALIAS: one file page mapped at two addresses; a waiter
//!   on the first is woken through the second.
//! - FUTEX_SHARED_MOVED: a shared anonymous page mremap'd to another
//!   address in a child; a wake at the parent's address finds it.
//! - FUTEX_WAKE_ZERO: a wake of zero waiters still wakes one (Linux
//!   futex_wake counts after it wakes).
//! - FUTEX_PRIVATE_SPLIT: after fork, the same address in private memory
//!   is a different futex in each process.
//! - FUTEX_CTID_SHARED: clear_child_tid wakes a shared (non-PRIVATE)
//!   waiter on the tid word.
//! - FUTEX_ROBUST_PENDING: a thread exiting with a robust pending op on
//!   a free futex word wakes a waiter there (Linux handle_futex_death).
//! - ROBUST_DEATH_WAKE: likewise for a word with waiters but no owner
//!   (FUTEX_WAITERS alone): Linux wakes on the owner bits being 0.
//! - ROBUST_DEATH_OTHER_OWNER: likewise for a word another thread
//!   owns without FUTEX_WAITERS (Linux 7.2+; skipped on older hosts).
//! - ROBUST_DEATH_WAITERS: a thread dies holding a robust lock while a
//!   waiter sets FUTEX_WAITERS and sleeps: the death's update is a
//!   cmpxchg, so the bit is never lost and the waiter always wakes
//!   (200 rounds).

use crate::helpers::cas;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use hk_syscall::Map;
use hk_syscall::Space;

use crate::helpers::sleep_ms;
use crate::thread::{Slot, Thread};
use hk_syscall::{
    FUTEX_OP_ADD, FUTEX_OP_CMP_EQ, FUTEX_OP_OPARG_SHIFT, FUTEX_OP_OR, FUTEX_PRIVATE_FLAG,
    FUTEX_WAIT, FUTEX_WAKE, FUTEX_WAKE_OP, MAP_ANONYMOUS, MAP_PRIVATE, MAP_SHARED, MREMAP_FIXED,
    MREMAP_MAYMOVE, O_CREAT, O_RDWR, PROT_READ, PROT_WRITE, RobustListHead, Timespec,
    futex_wake_op_arg, sys_close, sys_exit, sys_fork, sys_ftruncate, sys_futex, sys_futex_requeue,
    sys_get_robust_list, sys_open, sys_pipe2, sys_read, sys_set_robust_list, sys_unlink, sys_wait4,
    sys_write,
};

use crate::helpers::PAGE;
const EAGAIN: i64 = -11;
const ETIMEDOUT: i64 = -110;

pub fn run_tests() {
    shared_alias();
    shared_moved();
    wake_zero();
    private_split();
    ctid_shared();
    robust_pending();
    robust_death_wake();
    robust_death_other_owner();
    robust_death_waiters();
    wake_op_test();
    get_robust_list_other();
    map_private_file_key();
}

use crate::harness::verdict;

/// Shared FUTEX_WAIT on `w` while it is 0, for at most `ms`
fn wait_shared(w: &AtomicU32, ms: i64) -> i64 {
    let ts = Timespec {
        tv_sec: ms / 1000,
        tv_nsec: (ms % 1000) * 1_000_000,
    };
    sys_futex(w, FUTEX_WAIT, 0, Some(&ts), None, 0)
}

/// Shared FUTEX_WAKE of one waiter on `w`, retried for up to 2 s while
/// the waiter may not be asleep yet; the last result
fn wake_shared(w: &AtomicU32) -> i64 {
    let mut r = 0;
    for _ in 0..200 {
        r = sys_futex(w, FUTEX_WAKE, 1, None, None, 0);
        if r != 0 {
            break;
        }
        sleep_ms(10);
    }
    r
}

fn map(flags: u32, fd: i32) -> Result<Map, i64> {
    Map::new(PAGE, PROT_READ | PROT_WRITE, flags, fd, 0)
}

static ALIAS_RES: AtomicU32 = AtomicU32::new(u32::MAX);

static THREAD: Thread = Thread::new();

/// The mapping the waiter waits in
static ALIAS: Slot<Map> = Slot::new();

extern "C" fn alias_waiter(_: u64) -> ! {
    let r = wait_shared(ALIAS.get().word(0), 3000);
    ALIAS_RES.store(r as u32, Ordering::SeqCst);
    sys_exit(0)
}

/// Wait (up to 3 s) for the helper thread to have exited
fn join() -> bool {
    for _ in 0..300 {
        if !THREAD.running() {
            return true;
        }
        sleep_ms(10);
    }
    false
}

fn spawn(f: extern "C" fn(u64) -> !, arg: u64) -> bool {
    THREAD.start(f, arg) > 0
}

fn shared_alias() {
    const NAME: &[u8] = b"FUTEX_SHARED_ALIAS";
    let path = c"/tmp/futex_alias";
    let fd = sys_open(path, O_CREAT | O_RDWR, 0o600);
    if fd < 0 || sys_ftruncate(fd as i32, PAGE as i64) != 0 {
        return verdict(NAME, false, fd);
    }
    let a = map(MAP_SHARED, fd as i32);
    let b = map(MAP_SHARED, fd as i32);
    sys_close(fd as u64);
    sys_unlink(path);
    let (a, b) = match (a, b) {
        (Ok(a), Ok(b)) if a.addr() != b.addr() => (a, b),
        (Err(e), _) | (_, Err(e)) => return verdict(NAME, false, e),
        (_, Ok(b)) => return verdict(NAME, false, b.addr() as i64),
    };
    ALIAS_RES.store(u32::MAX, Ordering::SeqCst);
    ALIAS.set(a);
    if !spawn(alias_waiter, 0) {
        return verdict(NAME, false, -1);
    }
    let woke = wake_shared(b.word(0));
    let joined = join();
    let res = i64::from(ALIAS_RES.load(Ordering::SeqCst) as i32);
    // A waiter that did not end still uses it
    if joined {
        // SAFETY: the waiter is over
        drop(unsafe { ALIAS.take() });
    }
    verdict(
        NAME,
        woke == 1 && joined && res == 0,
        if woke != 1 { woke } else { res },
    );
}

fn shared_moved() {
    let mut vm = Space::new();
    const NAME: &[u8] = b"FUTEX_SHARED_MOVED";
    let w = map(MAP_SHARED | MAP_ANONYMOUS, -1);
    // Destination for the child's move, unmapped again (free range)
    let dst = map(MAP_PRIVATE | MAP_ANONYMOUS, -1);
    let (w, dst) = match (w, dst) {
        (Ok(w), Ok(d)) => (w, d),
        (Err(e), _) | (_, Err(e)) => return verdict(NAME, false, e),
    };
    let to = dst.addr();
    dst.unmap();
    let pid = sys_fork();
    if pid == 0 {
        let flags = MREMAP_MAYMOVE | MREMAP_FIXED;
        let from = vm.take(w);
        let moved = vm.mremap(from, PAGE, PAGE, flags, to);
        if moved as u64 != to {
            sys_exit(2)
        }
        // SAFETY: the page is there now, and stays
        let moved = unsafe { AtomicU32::from_ptr(to as *mut u32) };
        let r = wait_shared(moved, 3000);
        sys_exit(if r == 0 { 0 } else { 1 })
    }
    if pid < 0 {
        return verdict(NAME, false, pid);
    }
    let woke = wake_shared(w.word(0));
    let mut st = 0i32;
    let waited = sys_wait4(pid, Some(&mut st), 0, None);
    w.unmap();
    let code = (st >> 8) & 0xff;
    verdict(
        NAME,
        woke == 1 && waited == pid && st & 0x7f == 0 && code == 0,
        if woke != 1 { woke } else { i64::from(code) },
    );
}

fn wake_zero() {
    const NAME: &[u8] = b"FUTEX_WAKE_ZERO";
    let w = match map(MAP_SHARED | MAP_ANONYMOUS, -1) {
        Ok(w) => w,
        Err(e) => return verdict(NAME, false, e),
    };
    let pid = sys_fork();
    if pid == 0 {
        let r = wait_shared(w.word(0), 3000);
        sys_exit(if r == 0 { 0 } else { 1 })
    }
    if pid < 0 {
        return verdict(NAME, false, pid);
    }
    // Retried for up to 2 s while the waiter may not be asleep yet
    let mut woke = 0;
    for _ in 0..200 {
        woke = sys_futex(w.word(0), FUTEX_WAKE, 0, None, None, 0);
        if woke != 0 {
            break;
        }
        sleep_ms(10);
    }
    // A waiter the zero count left asleep goes now
    if woke == 0 {
        sys_futex(w.word(0), FUTEX_WAKE, 1, None, None, 0);
    }
    let mut st = 0i32;
    let waited = sys_wait4(pid, Some(&mut st), 0, None);
    w.unmap();
    verdict(NAME, woke == 1 && waited == pid && st == 0, woke);
}

fn private_split() {
    const NAME: &[u8] = b"FUTEX_PRIVATE_SPLIT";
    let w = match map(MAP_PRIVATE | MAP_ANONYMOUS, -1) {
        Ok(w) => w,
        Err(e) => return verdict(NAME, false, e),
    };
    let word = w.word(0);
    // The child waits on its copy; a wake at the same address in the
    // parent must not reach it (it times out)
    let pid = sys_fork();
    if pid == 0 {
        let r = wait_shared(word, 500);
        sys_exit(if r == ETIMEDOUT { 0 } else { 1 })
    }
    if pid < 0 {
        return verdict(NAME, false, pid);
    }
    let mut woke = 0;
    for _ in 0..20 {
        woke = sys_futex(word, FUTEX_WAKE, 1, None, None, 0);
        if woke != 0 {
            break;
        }
        sleep_ms(10);
    }
    let mut st = 0i32;
    let waited = sys_wait4(pid, Some(&mut st), 0, None);
    w.unmap();
    let code = (st >> 8) & 0xff;
    verdict(
        NAME,
        woke == 0 && waited == pid && st & 0x7f == 0 && code == 0,
        if woke != 0 { woke } else { i64::from(code) },
    );
}

extern "C" fn ctid_sleeper(_: u64) -> ! {
    sleep_ms(100);
    sys_exit(0)
}

fn ctid_shared() {
    const NAME: &[u8] = b"FUTEX_CTID_SHARED";
    if !spawn(ctid_sleeper, 0) {
        return verdict(NAME, false, -1);
    }
    // The tid word is non-zero until the thread exits; wait on it shared
    let mut r = 0;
    for _ in 0..10 {
        let tid = THREAD.word().load(Ordering::Acquire);
        if tid == 0 {
            break;
        }
        let ts = Timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        r = sys_futex(THREAD.word(), FUTEX_WAIT, tid, Some(&ts), None, 0);
        if r != EAGAIN {
            break;
        }
    }
    let cleared = !THREAD.running();
    verdict(NAME, r != ETIMEDOUT && cleared, r);
}

/// A robust list entry: the link, then the futex word
#[repr(C)]
struct Robust {
    next: AtomicU64,
    word: AtomicU32,
}

static ROBUST_HEAD: RobustListHead = RobustListHead::new(8);
static ROBUST_ENTRY: Robust = Robust {
    next: AtomicU64::new(0),
    word: AtomicU32::new(0),
};

/// Make [`ROBUST_HEAD`] this thread's list
fn set_robust(list: u64, pending: u64) {
    ROBUST_HEAD.list.store(list, Ordering::Relaxed);
    ROBUST_HEAD
        .list_op_pending
        .store(pending, Ordering::Relaxed);
    // SAFETY: the head and the one entry its addresses lead to are static,
    // and the entry's word atomic
    unsafe { sys_set_robust_list(&raw const ROBUST_HEAD, RobustListHead::SIZE) };
}

fn head_at() -> u64 {
    &raw const ROBUST_HEAD as u64
}

fn entry_at() -> u64 {
    &raw const ROBUST_ENTRY as u64
}

extern "C" fn robust_dier(_: u64) -> ! {
    set_robust(head_at(), entry_at());
    sleep_ms(100);
    sys_exit(0)
}

fn robust_pending() {
    const NAME: &[u8] = b"FUTEX_ROBUST_PENDING";
    ROBUST_ENTRY.word.store(0, Ordering::SeqCst);
    if !spawn(robust_dier, 0) {
        return verdict(NAME, false, -1);
    }
    let r = wait_shared(&ROBUST_ENTRY.word, 3000);
    let joined = join();
    verdict(NAME, r == 0 && joined, r);
}

const FUTEX_WAITERS: u32 = 0x8000_0000;
const FUTEX_OWNER_DIED: u32 = 0x4000_0000;
const FUTEX_TID_MASK: u32 = 0x3fff_ffff;

fn robust_death_wake() {
    const NAME: &[u8] = b"ROBUST_DEATH_WAKE";
    let w = &ROBUST_ENTRY.word;
    w.store(FUTEX_WAITERS, Ordering::SeqCst);
    if !spawn(robust_dier, 0) {
        return verdict(NAME, false, -1);
    }
    let ts = Timespec {
        tv_sec: 3,
        tv_nsec: 0,
    };
    let r = sys_futex(w, FUTEX_WAIT, FUTEX_WAITERS, Some(&ts), None, 0);
    let joined = join();
    let left = w.load(Ordering::SeqCst);
    // Woken, the word untouched
    verdict(NAME, r == 0 && joined && left == FUTEX_WAITERS, r);
}

fn robust_death_other_owner() {
    const NAME: &[u8] = b"ROBUST_DEATH_OTHER_OWNER";
    if !crate::helpers::linux_at_least(7, 2) {
        return crate::helpers::skip(NAME, b"Linux 7.2 wake rule");
    }
    // Owned by this thread (never the dying one), no waiters marked
    let other = hk_syscall::sys_gettid() as u32;
    let w = &ROBUST_ENTRY.word;
    w.store(other, Ordering::SeqCst);
    if !spawn(robust_dier, 0) {
        return verdict(NAME, false, -1);
    }
    let ts = Timespec {
        tv_sec: 3,
        tv_nsec: 0,
    };
    let r = sys_futex(w, FUTEX_WAIT, other, Some(&ts), None, 0);
    let joined = join();
    let left = w.load(Ordering::SeqCst);
    verdict(NAME, r == 0 && joined && left == other, r);
}

/// The holder is ready: its TID is in the word
static HOLDER_READY: AtomicU32 = AtomicU32::new(0);

/// Takes `ROBUST_ENTRY` (its TID in the word, the entry on its robust
/// list), then exits after `spins` yields
extern "C" fn robust_holder(spins: u64) -> ! {
    ROBUST_ENTRY.next.store(head_at(), Ordering::Relaxed);
    let tid = hk_syscall::sys_gettid() as u32;
    ROBUST_ENTRY.word.store(tid, Ordering::Relaxed);
    set_robust(entry_at(), 0);
    HOLDER_READY.store(1, Ordering::Release);
    for _ in 0..spins {
        hk_syscall::sys_sched_yield();
    }
    sys_exit(0)
}

/// One round: 0, or ETIMEDOUT if the waiter was never woken
fn robust_round(spins: u64) -> i64 {
    let w = &ROBUST_ENTRY.word;
    HOLDER_READY.store(0, Ordering::Relaxed);
    if !spawn(robust_holder, spins) {
        return -1;
    }
    while HOLDER_READY.load(Ordering::Acquire) == 0 {
        hk_syscall::sys_sched_yield();
    }
    let mut r = 0;
    loop {
        let v = w.load(Ordering::SeqCst);
        if v & FUTEX_OWNER_DIED != 0 || v & FUTEX_TID_MASK == 0 {
            break;
        }
        let want = v | FUTEX_WAITERS;
        if v != want && cas(w, v, want) != v {
            continue;
        }
        let ts = Timespec {
            tv_sec: 2,
            tv_nsec: 0,
        };
        r = sys_futex(w, FUTEX_WAIT, want, Some(&ts), None, 0);
        if r == ETIMEDOUT {
            break;
        }
    }
    if !join() {
        return -2;
    }
    if r == ETIMEDOUT { r } else { 0 }
}

fn robust_death_waiters() {
    const NAME: &[u8] = b"ROBUST_DEATH_WAITERS";
    for round in 0..200u64 {
        let r = robust_round(round % 8);
        if r != 0 {
            return verdict(NAME, false, r);
        }
    }
    verdict(NAME, true, 0);
}

static WOP_U1: AtomicU32 = AtomicU32::new(0);
static WOP_U2: AtomicU32 = AtomicU32::new(5);
static WOP_W1_DONE: AtomicU32 = AtomicU32::new(0);
static WOP_W2_DONE: AtomicU32 = AtomicU32::new(0);
static WOP_T2: Thread = Thread::new();

extern "C" fn wop_waiter1(_: u64) -> ! {
    let ts = Timespec {
        tv_sec: 3,
        tv_nsec: 0,
    };
    let r = sys_futex(
        &WOP_U1,
        FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
        0,
        Some(&ts),
        None,
        0,
    );
    WOP_W1_DONE.store(if r == 0 { 1 } else { 2 }, Ordering::SeqCst);
    sys_exit(0)
}

extern "C" fn wop_waiter2(_: u64) -> ! {
    let ts = Timespec {
        tv_sec: 3,
        tv_nsec: 0,
    };
    let r = sys_futex(
        &WOP_U2,
        FUTEX_WAIT | FUTEX_PRIVATE_FLAG,
        5,
        Some(&ts),
        None,
        0,
    );
    WOP_W2_DONE.store(if r == 0 { 1 } else { 2 }, Ordering::SeqCst);
    sys_exit(0)
}

fn wake_op_test() {
    const NAME: &[u8] = b"FUTEX_WAKE_OP";
    const ENOSYS: i64 = -38;
    const EFAULT: i64 = -14;

    WOP_U1.store(0, Ordering::SeqCst);
    WOP_U2.store(5, Ordering::SeqCst);
    WOP_W1_DONE.store(0, Ordering::SeqCst);
    WOP_W2_DONE.store(0, Ordering::SeqCst);

    if !spawn(wop_waiter1, 0) || WOP_T2.start(wop_waiter2, 0) <= 0 {
        return verdict(NAME, false, -1);
    }
    sleep_ms(30);

    // 1. Add 2 to u2 (5 -> 7), compare old==99 (false): wakes u1 only.
    let op1 = futex_wake_op_arg(FUTEX_OP_ADD, 2, FUTEX_OP_CMP_EQ, 99);
    let mut r1 = 0;
    for _ in 0..100 {
        if WOP_U2.load(Ordering::SeqCst) == 5 {
            r1 = sys_futex_requeue(
                &WOP_U1,
                FUTEX_WAKE_OP | FUTEX_PRIVATE_FLAG,
                1,
                1,
                &WOP_U2,
                op1,
            );
            if r1 == 1 {
                break;
            }
            // Retry if waiter1 hadn't slept yet; restore u2 to 5 first.
            WOP_U2.store(5, Ordering::SeqCst);
            sleep_ms(10);
        } else {
            break;
        }
    }
    let v_mid = WOP_U2.load(Ordering::SeqCst);
    sleep_ms(20);
    let w2_still_sleeping = WOP_W2_DONE.load(Ordering::SeqCst) == 0;

    // 2. OR (1 << 4) into u2 (7 -> 23), compare old==7 (true): wakes u2.
    let op2 = futex_wake_op_arg(FUTEX_OP_OR | FUTEX_OP_OPARG_SHIFT, 4, FUTEX_OP_CMP_EQ, 7);
    let r2 = sys_futex_requeue(
        &WOP_U1,
        FUTEX_WAKE_OP | FUTEX_PRIVATE_FLAG,
        1,
        1,
        &WOP_U2,
        op2,
    );
    let v_end = WOP_U2.load(Ordering::SeqCst);

    let j1 = join();
    let mut j2 = false;
    for _ in 0..300 {
        if !WOP_T2.running() {
            j2 = true;
            break;
        }
        sleep_ms(10);
    }

    // 3. Error & edge cases: unknown op/cmp -> ENOSYS, out-of-range shift
    //    masks to 5 bits (Linux `oparg &= 31`), RO uaddr2 -> EFAULT.
    let r_nosys = sys_futex_requeue(
        &WOP_U1,
        FUTEX_WAKE_OP | FUTEX_PRIVATE_FLAG,
        1,
        1,
        &WOP_U2,
        futex_wake_op_arg(7, 0, FUTEX_OP_CMP_EQ, 0),
    );
    let r_nosys_cmp = sys_futex_requeue(
        &WOP_U1,
        FUTEX_WAKE_OP | FUTEX_PRIVATE_FLAG,
        1,
        1,
        &WOP_U2,
        futex_wake_op_arg(FUTEX_OP_ADD, 0, 6, 0),
    );
    WOP_U2.store(0, Ordering::SeqCst);
    let r_shift = sys_futex_requeue(
        &WOP_U1,
        FUTEX_WAKE_OP | FUTEX_PRIVATE_FLAG,
        1,
        1,
        &WOP_U2,
        futex_wake_op_arg(FUTEX_OP_OR | FUTEX_OP_OPARG_SHIFT, 32, FUTEX_OP_CMP_EQ, 0),
    );
    let v_shift = WOP_U2.load(Ordering::SeqCst);
    let ro = Map::new(PAGE, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    let r_ro = match &ro {
        Ok(m) => sys_futex_requeue(
            &WOP_U1,
            FUTEX_WAKE_OP | FUTEX_PRIVATE_FLAG,
            1,
            1,
            m.word(0),
            futex_wake_op_arg(FUTEX_OP_ADD, 1, FUTEX_OP_CMP_EQ, 0),
        ),
        Err(e) => *e,
    };

    let ok = j1
        && j2
        && r1 == 1
        && v_mid == 7
        && w2_still_sleeping
        && r2 == 1
        && v_end == 23
        && WOP_W1_DONE.load(Ordering::SeqCst) == 1
        && WOP_W2_DONE.load(Ordering::SeqCst) == 1
        && r_nosys == ENOSYS
        && r_nosys_cmp == ENOSYS
        && r_shift == 0
        && v_shift == 1
        && r_ro == EFAULT;
    verdict(
        NAME,
        ok,
        r1 * 1000 + r2 * 100 + i64::from(v_end) + (if r_ro == EFAULT { 0 } else { r_ro }),
    );
}

fn get_robust_list_other() {
    const NAME: &[u8] = b"FUTEX_GET_ROBUST_LIST_OTHER";
    const ESRCH: i64 = -3;
    let mut ready = [0i32; 2];
    let mut done = [0i32; 2];
    if sys_pipe2(&mut ready, 0) != 0 || sys_pipe2(&mut done, 0) != 0 {
        return verdict(NAME, false, -1);
    }
    let pid = sys_fork();
    if pid < 0 {
        return verdict(NAME, false, pid);
    }
    if pid == 0 {
        sys_close(ready[0] as u64);
        sys_close(done[1] as u64);
        let head = RobustListHead {
            list: AtomicU64::new(0),
            futex_offset: 0,
            list_op_pending: AtomicU64::new(0),
        };
        let addr = &raw const head as u64;
        head.list.store(addr, Ordering::Relaxed);
        // SAFETY: `head` stays live until child exits below after parent reads it.
        let r =
            unsafe { sys_set_robust_list(&raw const head, core::mem::size_of::<RobustListHead>()) };
        let payload = if r == 0 { addr } else { 0u64 };
        let _ = sys_write(ready[1] as u64, &payload.to_ne_bytes());
        let mut ack = [0u8; 1];
        let _ = sys_read(done[0] as u64, &mut ack);
        sys_exit(0);
    }
    sys_close(ready[1] as u64);
    sys_close(done[0] as u64);
    let mut buf = [0u8; 8];
    let n = sys_read(ready[0] as u64, &mut buf);
    let expected_head = u64::from_ne_bytes(buf);

    let mut got_head = 0u64;
    let mut got_len = 0usize;
    let r_other = sys_get_robust_list(pid as i32, &mut got_head, &mut got_len);

    let _ = sys_write(done[1] as u64, &[1u8]);
    sys_close(ready[0] as u64);
    sys_close(done[1] as u64);
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);

    let r_dead = sys_get_robust_list(999_999, &mut got_head, &mut got_len);
    let ok = n == 8
        && expected_head != 0
        && r_other == 0
        && got_head == expected_head
        && got_len == core::mem::size_of::<RobustListHead>()
        && r_dead == ESRCH;
    verdict(NAME, ok, r_other);
}

static PRIV_KEY_RES: AtomicU32 = AtomicU32::new(u32::MAX);
static PRIV_KEY_EXP: AtomicU32 = AtomicU32::new(0);

extern "C" fn priv_key_waiter(_: u64) -> ! {
    let ts = Timespec {
        tv_sec: 3,
        tv_nsec: 0,
    };
    let exp = PRIV_KEY_EXP.load(Ordering::SeqCst);
    let r = sys_futex(ALIAS.get().word(0), FUTEX_WAIT, exp, Some(&ts), None, 0);
    PRIV_KEY_RES.store(r as u32, Ordering::SeqCst);
    sys_exit(0)
}

/// Read-only `MAP_PRIVATE` file-backed shared futex is keyed by
/// `(inode, offset)` (woken by `MAP_SHARED` of the same file), while a
/// writable/CoW'd `MAP_PRIVATE` mapping switches to `(mm, addr)` (no longer
/// woken by `MAP_SHARED`; Linux `get_futex_key` tries `FOLL_WRITE` first).
fn map_private_file_key() {
    const NAME: &[u8] = b"FUTEX_MAP_PRIVATE_FILE";
    let path = c"/tmp/futex_priv_file";
    let fd = sys_open(path, O_CREAT | O_RDWR, 0o600);
    if fd < 0 || sys_ftruncate(fd as i32, PAGE as i64) != 0 {
        return verdict(NAME, false, fd);
    }
    let priv_ro = Map::new(PAGE, PROT_READ, MAP_PRIVATE, fd as i32, 0);
    let priv_rw = map(MAP_PRIVATE, fd as i32);
    let shared_map = map(MAP_SHARED, fd as i32);
    sys_close(fd as u64);
    sys_unlink(path);
    let (Ok(priv_ro), Ok(priv_rw), Ok(shared_map)) = (priv_ro, priv_rw, shared_map) else {
        return verdict(NAME, false, -1);
    };

    // Populate the file's page-cache page before MAP_PRIVATE faults it in:
    // on tmpfs, reading a sparse ftruncate hole maps ZERO_PAGE rather than a
    // page-cache page, which Linux keys by mm instead of inode.
    shared_map.word(0).store(0, Ordering::SeqCst);
    ALIAS.set(priv_ro);
    // 1. RO MAP_PRIVATE (un-CoW'd): MAP_SHARED wake wakes MAP_PRIVATE waiter.
    PRIV_KEY_EXP.store(0, Ordering::SeqCst);
    PRIV_KEY_RES.store(u32::MAX, Ordering::SeqCst);
    let spawned1 = spawn(priv_key_waiter, 0);
    let w1 = if spawned1 {
        wake_shared(shared_map.word(0))
    } else {
        0
    };
    if spawned1 && w1 != 1 {
        // Ensure the waiter wakes before joining so THREAD is never left live.
        let _ = sys_futex(ALIAS.get().word(0), FUTEX_WAKE, 1, None, None, 0);
    }
    let j1 = spawned1 && join();
    let ok1 = spawned1 && w1 == 1 && j1 && PRIV_KEY_RES.load(Ordering::SeqCst) == 0;
    if j1 {
        // SAFETY: helper thread 1 has exited.
        drop(unsafe { ALIAS.take() });
    }

    // 2. Writable/CoW'd MAP_PRIVATE: MAP_SHARED must no longer wake it.
    let (w_shared, w_priv, ok2, j2) = if j1 {
        priv_rw.word(0).store(1, Ordering::SeqCst);
        ALIAS.set(priv_rw);
        PRIV_KEY_EXP.store(1, Ordering::SeqCst);
        PRIV_KEY_RES.store(u32::MAX, Ordering::SeqCst);
        let spawned2 = spawn(priv_key_waiter, 0);
        sleep_ms(30);
        let ws = sys_futex(shared_map.word(0), FUTEX_WAKE, 1, None, None, 0);
        let wp = wake_shared(ALIAS.get().word(0));
        let j2 = spawned2 && join();
        let ok2 = spawned2 && ws == 0 && wp == 1 && j2 && PRIV_KEY_RES.load(Ordering::SeqCst) == 0;
        (ws, wp, ok2, j2)
    } else {
        (-1, -1, false, false)
    };

    if j1 && j2 {
        // SAFETY: helper thread 2 has exited.
        drop(unsafe { ALIAS.take() });
    }
    verdict(NAME, ok1 && ok2, w_shared * 10 + w_priv);
}
