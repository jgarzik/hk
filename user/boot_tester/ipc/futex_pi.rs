//! Priority-Inheritance (PI) futex differential tests (Linux & hk):
//!
//! - FUTEX_PI_BASIC: uncontended LOCK_PI / LOCK_PI2 / TRYLOCK_PI / UNLOCK_PI,
//!   contended TRYLOCK_PI (-EAGAIN), self-relock (-EDEADLK), foreign/unlocked
//!   UNLOCK_PI (-EPERM), and FUTEX_LOCK_PI | FUTEX_CLOCK_REALTIME (-ENOSYS).
//! - FUTEX_PI_CONTENTION: contended LOCK_PI handoff across threads,
//!   FUTEX_LOCK_PI2 CLOCK_MONOTONIC timeout (-ETIMEDOUT), and FUTEX_LOCK_PI
//!   CLOCK_REALTIME timeout (-ETIMEDOUT).
//! - FUTEX_PI_DEADLOCK: transitive 2-thread cycle deadlock detection (-EDEADLK).
//! - FUTEX_PI_OWNER_DIED: owner exits holding contended PI futex without
//!   unlocking; waiter wakes owning the futex with FUTEX_OWNER_DIED set.
//! - FUTEX_PI_BOOST: priority inversion test (SCHED_FIFO low owner preempts
//!   medium spinner when boosted by high waiter).

use core::sync::atomic::{AtomicU32, Ordering};

use crate::harness::verdict;
use crate::helpers::sleep_ms;
use crate::thread::Thread;
use hk_syscall::{
    CLOCK_MONOTONIC, CLOCK_REALTIME, FUTEX_CLOCK_REALTIME, FUTEX_LOCK_PI, FUTEX_LOCK_PI2,
    FUTEX_OWNER_DIED, FUTEX_PRIVATE_FLAG, FUTEX_TID_MASK, FUTEX_TRYLOCK_PI, FUTEX_UNLOCK_PI,
    MAP_ANONYMOUS, MAP_SHARED, Map, PROT_READ, PROT_WRITE, SCHED_FIFO, SIGUSR1, SchedParam,
    SigAction, Timespec, sys_clock_gettime, sys_close, sys_execve, sys_exit, sys_fork, sys_futex,
    sys_getpid, sys_gettid, sys_kill, sys_pipe2, sys_read, sys_rt_sigaction, sys_sched_setaffinity,
    sys_sched_setscheduler, sys_tgkill, sys_wait4, sys_write,
};

const FUTEX_WAITERS: u32 = 0x8000_0000;
const EPERM: i64 = -1;
const EAGAIN: i64 = -11;
const EDEADLK: i64 = -35;
const ENOSYS: i64 = -38;
const ETIMEDOUT: i64 = -110;

pub fn run_tests() {
    pi_basic();
    pi_contention();
    pi_deadlock();
    pi_owner_died();
    pi_boost();
    pi_signal_restart();
    pi_exec_release();
    pi_soak();
}

fn wait_thread(t: &Thread) -> bool {
    for _ in 0..500 {
        if !t.running() {
            return true;
        }
        sleep_ms(10);
    }
    false
}

fn abs_deadline(clockid: i32, add_ms: i64) -> Timespec {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    sys_clock_gettime(clockid, &mut ts);
    let ns = ts.tv_nsec + add_ms * 1_000_000;
    Timespec {
        tv_sec: ts.tv_sec + ns / 1_000_000_000,
        tv_nsec: ns % 1_000_000_000,
    }
}

fn pi_basic() {
    const NAME: &[u8] = b"FUTEX_PI_BASIC";
    let w = AtomicU32::new(0);
    let my_tid = sys_gettid() as u32;

    // 1. Uncontended LOCK_PI -> word holds our TID; self-relock -> EDEADLK; UNLOCK_PI -> 0.
    let r_lock = sys_futex(&w, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0);
    let v_locked = w.load(Ordering::SeqCst);
    let r_dead = sys_futex(&w, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0);
    let r_try_dead = sys_futex(&w, FUTEX_TRYLOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0);
    let r_unlock = sys_futex(&w, FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0);
    let v_unlocked = w.load(Ordering::SeqCst);

    // 2. Unlocking an unowned futex -> EPERM.
    let r_perm = sys_futex(&w, FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0);

    // 3. TRYLOCK_PI on unowned futex -> 0; UNLOCK_PI -> 0.
    let r_try = sys_futex(&w, FUTEX_TRYLOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0);
    let v_try = w.load(Ordering::SeqCst);
    let r_u2 = sys_futex(&w, FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0);

    // 4. LOCK_PI2 uncontended -> 0; UNLOCK_PI -> 0.
    let r_pi2 = sys_futex(&w, FUTEX_LOCK_PI2 | FUTEX_PRIVATE_FLAG, 0, None, None, 0);
    let r_u3 = sys_futex(&w, FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0);

    // 5. FUTEX_LOCK_PI | FUTEX_CLOCK_REALTIME -> ENOSYS.
    let r_rt_flag = sys_futex(
        &w,
        FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME,
        0,
        None,
        None,
        0,
    );

    let ok = r_lock == 0
        && (v_locked & FUTEX_TID_MASK) == my_tid
        && r_dead == EDEADLK
        && r_try_dead == EDEADLK
        && r_unlock == 0
        && v_unlocked == 0
        && r_perm == EPERM
        && r_try == 0
        && (v_try & FUTEX_TID_MASK) == my_tid
        && r_u2 == 0
        && r_pi2 == 0
        && r_u3 == 0
        && r_rt_flag == ENOSYS;
    verdict(
        NAME,
        ok,
        r_lock * 1000 + r_dead * 10 + r_perm + (if r_rt_flag == ENOSYS { 0 } else { r_rt_flag }),
    );
}

static CONT_LOCK: AtomicU32 = AtomicU32::new(0);
static CONT_TRY: AtomicU32 = AtomicU32::new(0);
static CONT_TO_MONO: AtomicU32 = AtomicU32::new(0);
static CONT_TO_REAL: AtomicU32 = AtomicU32::new(0);
static CONT_ACQ: AtomicU32 = AtomicU32::new(0);
static CONT_T: Thread = Thread::new();

extern "C" fn contention_worker(_: u64) -> ! {
    // 1. Contended TRYLOCK_PI -> EAGAIN.
    let rt = sys_futex(
        &CONT_LOCK,
        FUTEX_TRYLOCK_PI | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    );
    CONT_TRY.store(rt as u32, Ordering::SeqCst);

    // 2. Short FUTEX_LOCK_PI2 CLOCK_MONOTONIC timeout -> ETIMEDOUT.
    let dl_mono = abs_deadline(CLOCK_MONOTONIC, 40);
    let r_tm = sys_futex(
        &CONT_LOCK,
        FUTEX_LOCK_PI2 | FUTEX_PRIVATE_FLAG,
        0,
        Some(&dl_mono),
        None,
        0,
    );
    CONT_TO_MONO.store(r_tm as u32, Ordering::SeqCst);

    // 3. Short FUTEX_LOCK_PI CLOCK_REALTIME timeout -> ETIMEDOUT.
    let dl_real = abs_deadline(CLOCK_REALTIME, 40);
    let r_tr = sys_futex(
        &CONT_LOCK,
        FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG,
        0,
        Some(&dl_real),
        None,
        0,
    );
    CONT_TO_REAL.store(r_tr as u32, Ordering::SeqCst);

    // 4. Blocking LOCK_PI: waits for main thread to unlock, then unlocks cleanly.
    let r_acq = sys_futex(
        &CONT_LOCK,
        FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    );
    if r_acq == 0 {
        let my_tid = sys_gettid() as u32;
        let holds = (CONT_LOCK.load(Ordering::SeqCst) & FUTEX_TID_MASK) == my_tid;
        let r_un = sys_futex(
            &CONT_LOCK,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            None,
            None,
            0,
        );
        CONT_ACQ.store(if holds && r_un == 0 { 1 } else { 2 }, Ordering::SeqCst);
    } else {
        CONT_ACQ.store(3, Ordering::SeqCst);
    }
    sys_exit(0)
}

fn pi_contention() {
    const NAME: &[u8] = b"FUTEX_PI_CONTENTION";
    CONT_LOCK.store(0, Ordering::SeqCst);
    CONT_TRY.store(0, Ordering::SeqCst);
    CONT_TO_MONO.store(0, Ordering::SeqCst);
    CONT_TO_REAL.store(0, Ordering::SeqCst);
    CONT_ACQ.store(0, Ordering::SeqCst);

    if sys_futex(
        &CONT_LOCK,
        FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    ) != 0
    {
        return verdict(NAME, false, -1);
    }
    if CONT_T.start(contention_worker, 0) <= 0 {
        let _ = sys_futex(
            &CONT_LOCK,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            None,
            None,
            0,
        );
        return verdict(NAME, false, -2);
    }
    // Wait until the worker finishes both 40ms timeouts and enters blocking LOCK_PI.
    for _ in 0..200 {
        if CONT_TO_REAL.load(Ordering::SeqCst) != 0 {
            break;
        }
        sleep_ms(10);
    }
    sleep_ms(20);
    let r_un = sys_futex(
        &CONT_LOCK,
        FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    );
    let joined = wait_thread(&CONT_T);

    let r_try = i64::from(CONT_TRY.load(Ordering::SeqCst) as i32);
    let r_tm = i64::from(CONT_TO_MONO.load(Ordering::SeqCst) as i32);
    let r_tr = i64::from(CONT_TO_REAL.load(Ordering::SeqCst) as i32);
    let ok = joined
        && r_un == 0
        && r_try == EAGAIN
        && r_tm == ETIMEDOUT
        && r_tr == ETIMEDOUT
        && CONT_ACQ.load(Ordering::SeqCst) == 1
        && CONT_LOCK.load(Ordering::SeqCst) == 0;
    verdict(
        NAME,
        ok,
        i64::from(CONT_ACQ.load(Ordering::SeqCst)) * 1000 + r_tm,
    );
}

static DL_A: AtomicU32 = AtomicU32::new(0);
static DL_B: AtomicU32 = AtomicU32::new(0);
static DL_STEP: AtomicU32 = AtomicU32::new(0);
static DL_RES: AtomicU32 = AtomicU32::new(0);
static DL_T: Thread = Thread::new();

extern "C" fn deadlock_worker(_: u64) -> ! {
    // Acquire B, signal ready, then block on A (which main owns).
    if sys_futex(&DL_B, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0) != 0 {
        DL_STEP.store(99, Ordering::SeqCst);
        sys_exit(0);
    }
    DL_STEP.store(1, Ordering::SeqCst);
    let r = sys_futex(&DL_A, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0);
    DL_RES.store(r as u32, Ordering::SeqCst);
    if r == 0 {
        let _ = sys_futex(
            &DL_A,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            None,
            None,
            0,
        );
    }
    let _ = sys_futex(
        &DL_B,
        FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    );
    sys_exit(0)
}

fn pi_deadlock() {
    const NAME: &[u8] = b"FUTEX_PI_DEADLOCK";
    DL_A.store(0, Ordering::SeqCst);
    DL_B.store(0, Ordering::SeqCst);
    DL_STEP.store(0, Ordering::SeqCst);
    DL_RES.store(0, Ordering::SeqCst);

    if sys_futex(&DL_A, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0) != 0 {
        return verdict(NAME, false, -1);
    }
    if DL_T.start(deadlock_worker, 0) <= 0 {
        let _ = sys_futex(
            &DL_A,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            None,
            None,
            0,
        );
        return verdict(NAME, false, -2);
    }
    for _ in 0..200 {
        if DL_STEP.load(Ordering::SeqCst) != 0 {
            break;
        }
        sleep_ms(10);
    }
    // Wait briefly so worker is blocked on DL_A (forming cycle if main locks DL_B).
    sleep_ms(30);
    let r_cycle = sys_futex(&DL_B, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, None, None, 0);
    let _ = sys_futex(
        &DL_A,
        FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    );
    let joined = wait_thread(&DL_T);
    let worker_r = i64::from(DL_RES.load(Ordering::SeqCst) as i32);
    let ok = joined && r_cycle == EDEADLK && worker_r == 0;
    verdict(NAME, ok, r_cycle * 100 + worker_r);
}

static DIED_LOCK: AtomicU32 = AtomicU32::new(0);
static DIED_HOLDING: AtomicU32 = AtomicU32::new(0);
static DIED_T: Thread = Thread::new();

extern "C" fn dying_owner(_: u64) -> ! {
    if sys_futex(
        &DIED_LOCK,
        FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    ) == 0
    {
        DIED_HOLDING.store(1, Ordering::SeqCst);
        // Wait until the contender actually enters FUTEX_LOCK_PI2 and sets
        // FUTEX_WAITERS on DIED_LOCK so we cannot exit before contention exists.
        for _ in 0..600 {
            if (DIED_LOCK.load(Ordering::SeqCst) & FUTEX_WAITERS) != 0 {
                break;
            }
            sleep_ms(5);
        }
    }
    // Exit WITHOUT unlocking! Kernel exit_pi_state_list must hand off with OWNER_DIED.
    sys_exit(0)
}

fn pi_owner_died() {
    const NAME: &[u8] = b"FUTEX_PI_OWNER_DIED";
    DIED_LOCK.store(0, Ordering::SeqCst);
    DIED_HOLDING.store(0, Ordering::SeqCst);

    if DIED_T.start(dying_owner, 0) <= 0 {
        return verdict(NAME, false, -1);
    }
    for _ in 0..200 {
        if DIED_HOLDING.load(Ordering::SeqCst) != 0 {
            break;
        }
        sleep_ms(5);
    }
    let dl = abs_deadline(CLOCK_MONOTONIC, 3000);
    let r = sys_futex(
        &DIED_LOCK,
        FUTEX_LOCK_PI2 | FUTEX_PRIVATE_FLAG,
        0,
        Some(&dl),
        None,
        0,
    );
    let word = DIED_LOCK.load(Ordering::SeqCst);
    let my_tid = sys_gettid() as u32;
    let r_un = if r == 0 {
        sys_futex(
            &DIED_LOCK,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            None,
            None,
            0,
        )
    } else {
        -1
    };
    let joined = wait_thread(&DIED_T);
    let ok = joined
        && r == 0
        && (word & FUTEX_OWNER_DIED) != 0
        && (word & FUTEX_TID_MASK) == my_tid
        && r_un == 0;
    verdict(NAME, ok, if r != 0 { r } else { i64::from(word) });
}

static BOOST_LOCK: AtomicU32 = AtomicU32::new(0);
static BOOST_LOW_READY: AtomicU32 = AtomicU32::new(0);
static BOOST_MED_STOP: AtomicU32 = AtomicU32::new(0);
static BOOST_HIGH_DONE: AtomicU32 = AtomicU32::new(0);
static BOOST_LOW_T: Thread = Thread::new();
static BOOST_MED_T: Thread = Thread::new();
static BOOST_HIGH_T: Thread = Thread::new();

fn pin_cpu0_fifo(prio: i32) -> bool {
    let mask: [u64; 1] = [1];
    let _ = sys_sched_setaffinity(0, &mask[..]);
    let p = SchedParam {
        sched_priority: prio,
    };
    sys_sched_setscheduler(0, SCHED_FIFO, &p) == 0
}

extern "C" fn boost_low(_: u64) -> ! {
    let _ = pin_cpu0_fifo(10);
    if sys_futex(
        &BOOST_LOCK,
        FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    ) == 0
    {
        BOOST_LOW_READY.store(1, Ordering::SeqCst);
        // Short critical section; medium FIFO-20 spinner would starve us on
        // CPU 0 unless high FIFO-30 boosts our priority above 20.
        sleep_ms(20);
        for _ in 0..100_000u32 {
            core::hint::spin_loop();
        }
        let _ = sys_futex(
            &BOOST_LOCK,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            None,
            None,
            0,
        );
    }
    sys_exit(0)
}

extern "C" fn boost_med(_: u64) -> ! {
    let _ = pin_cpu0_fifo(20);
    let deadline = abs_deadline(CLOCK_MONOTONIC, 1500);
    while BOOST_MED_STOP.load(Ordering::Acquire) == 0 {
        let mut now = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        sys_clock_gettime(CLOCK_MONOTONIC, &mut now);
        if now.tv_sec > deadline.tv_sec
            || (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)
        {
            break;
        }
        for _ in 0..1000u32 {
            core::hint::spin_loop();
        }
    }
    sys_exit(0)
}

extern "C" fn boost_high(_: u64) -> ! {
    let _ = pin_cpu0_fifo(30);
    let dl = abs_deadline(CLOCK_MONOTONIC, 1000);
    let r = sys_futex(
        &BOOST_LOCK,
        FUTEX_LOCK_PI2 | FUTEX_PRIVATE_FLAG,
        0,
        Some(&dl),
        None,
        0,
    );
    if r == 0 {
        let _ = sys_futex(
            &BOOST_LOCK,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            None,
            None,
            0,
        );
        BOOST_HIGH_DONE.store(1, Ordering::SeqCst);
    } else {
        BOOST_HIGH_DONE.store(2, Ordering::SeqCst);
    }
    sys_exit(0)
}

/// Priority-inversion test: FIFO-10 holds PI futex on CPU 0, FIFO-20 spins
/// on CPU 0, FIFO-30 blocks on PI futex -> FIFO-10 is boosted to 30, preempts
/// FIFO-20, and unlocks so FIFO-30 finishes well before the 1s timeout.
fn pi_boost() {
    const NAME: &[u8] = b"FUTEX_PI_BOOST";
    BOOST_LOCK.store(0, Ordering::SeqCst);
    BOOST_LOW_READY.store(0, Ordering::SeqCst);
    BOOST_MED_STOP.store(0, Ordering::SeqCst);
    BOOST_HIGH_DONE.store(0, Ordering::SeqCst);

    if BOOST_LOW_T.start(boost_low, 0) <= 0 {
        return verdict(NAME, false, -1);
    }
    for _ in 0..200 {
        if BOOST_LOW_READY.load(Ordering::SeqCst) != 0 {
            break;
        }
        sleep_ms(5);
    }
    if BOOST_MED_T.start(boost_med, 0) <= 0 || BOOST_HIGH_T.start(boost_high, 0) <= 0 {
        BOOST_MED_STOP.store(1, Ordering::Release);
        return verdict(NAME, false, -2);
    }
    let j_high = wait_thread(&BOOST_HIGH_T);
    BOOST_MED_STOP.store(1, Ordering::Release);
    let j_low = wait_thread(&BOOST_LOW_T);
    let j_med = wait_thread(&BOOST_MED_T);

    let ok = j_high && j_low && j_med && BOOST_HIGH_DONE.load(Ordering::SeqCst) == 1;
    verdict(NAME, ok, i64::from(BOOST_HIGH_DONE.load(Ordering::SeqCst)));
}

const SOAK_THREADS: usize = 4;
const SOAK_ITERS: u32 = 80;
const SOAK_DIED_ROUNDS: u32 = 6;

static SOAK_LOCK: AtomicU32 = AtomicU32::new(0);
static SOAK_COUNT: AtomicU32 = AtomicU32::new(0);
static SOAK_ERR: AtomicU32 = AtomicU32::new(0);
static SOAK_T: [Thread; SOAK_THREADS] = [const { Thread::new() }; SOAK_THREADS];

static DIED_SOAK_LOCK: AtomicU32 = AtomicU32::new(0);
static DIED_SOAK_READY: AtomicU32 = AtomicU32::new(0);
static DIED_SOAK_T: Thread = Thread::new();

extern "C" fn pi_soak_worker(_: u64) -> ! {
    for _ in 0..SOAK_ITERS {
        let dl = abs_deadline(CLOCK_MONOTONIC, 5000);
        let r = sys_futex(
            &SOAK_LOCK,
            FUTEX_LOCK_PI2 | FUTEX_PRIVATE_FLAG,
            0,
            Some(&dl),
            None,
            0,
        );
        if r != 0 {
            // Store rather than fetch_add: RMW atomics on aarch64 need getauxval.
            SOAK_ERR.store(1, Ordering::SeqCst);
            break;
        }
        // Non-atomic read-modify-write inside the PI lock proves mutual exclusion.
        let v = SOAK_COUNT.load(Ordering::Relaxed);
        SOAK_COUNT.store(v + 1, Ordering::Relaxed);
        let u = sys_futex(
            &SOAK_LOCK,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            None,
            None,
            0,
        );
        if u != 0 {
            SOAK_ERR.store(2, Ordering::SeqCst);
            break;
        }
    }
    sys_exit(0)
}

extern "C" fn pi_soak_dier(_: u64) -> ! {
    let r = sys_futex(
        &DIED_SOAK_LOCK,
        FUTEX_LOCK_PI2 | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    );
    DIED_SOAK_READY.store(if r == 0 { 1 } else { 2 }, Ordering::Release);
    sleep_ms(10);
    // Exit while still holding the PI futex so the blocked waiter gets OWNER_DIED.
    sys_exit(0)
}

/// Multi-thread PI futex contention + repeated OWNER_DIED handoff soak.
fn pi_soak() {
    const NAME: &[u8] = b"R1_FUTEX_PI_SOAK";
    SOAK_LOCK.store(0, Ordering::SeqCst);
    SOAK_COUNT.store(0, Ordering::SeqCst);
    SOAK_ERR.store(0, Ordering::SeqCst);

    let mut started = true;
    for t in &SOAK_T {
        if t.start(pi_soak_worker, 0) <= 0 {
            started = false;
        }
    }
    let mut joined = true;
    for t in &SOAK_T {
        if !wait_thread(t) {
            joined = false;
        }
    }
    let want = (SOAK_THREADS as u32) * SOAK_ITERS;
    let part1 = started
        && joined
        && SOAK_ERR.load(Ordering::SeqCst) == 0
        && SOAK_COUNT.load(Ordering::SeqCst) == want
        && SOAK_LOCK.load(Ordering::SeqCst) == 0;

    let mut died_ok = true;
    for _ in 0..SOAK_DIED_ROUNDS {
        DIED_SOAK_LOCK.store(0, Ordering::SeqCst);
        DIED_SOAK_READY.store(0, Ordering::SeqCst);
        if DIED_SOAK_T.start(pi_soak_dier, 0) <= 0 {
            died_ok = false;
            break;
        }
        for _ in 0..200 {
            if DIED_SOAK_READY.load(Ordering::Acquire) != 0 {
                break;
            }
            sleep_ms(2);
        }
        if DIED_SOAK_READY.load(Ordering::Acquire) != 1 {
            died_ok = false;
            let _ = wait_thread(&DIED_SOAK_T);
            break;
        }
        let dl = abs_deadline(CLOCK_MONOTONIC, 3000);
        let r = sys_futex(
            &DIED_SOAK_LOCK,
            FUTEX_LOCK_PI2 | FUTEX_PRIVATE_FLAG,
            0,
            Some(&dl),
            None,
            0,
        );
        let j = wait_thread(&DIED_SOAK_T);
        let word = DIED_SOAK_LOCK.load(Ordering::SeqCst);
        let u = sys_futex(
            &DIED_SOAK_LOCK,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            None,
            None,
            0,
        );
        if r != 0 || !j || (word & FUTEX_OWNER_DIED) == 0 || u != 0 {
            died_ok = false;
            break;
        }
    }

    verdict(
        NAME,
        part1 && died_ok,
        i64::from(SOAK_COUNT.load(Ordering::SeqCst)),
    );
}

static SIG_PI_LOCK: AtomicU32 = AtomicU32::new(0);
static SIG_PI_TID: AtomicU32 = AtomicU32::new(0);
static SIG_PI_GOT_SIG: AtomicU32 = AtomicU32::new(0);
static SIG_PI_RES: AtomicU32 = AtomicU32::new(u32::MAX);
static SIG_PI_T: Thread = Thread::new();

extern "C" fn pi_usr1_handler(_sig: i32) {
    SIG_PI_GOT_SIG.store(1, Ordering::SeqCst);
}

extern "C" fn pi_sig_waiter(_: u64) -> ! {
    SIG_PI_TID.store(sys_gettid() as u32, Ordering::Release);
    let dl = abs_deadline(CLOCK_MONOTONIC, 3000);
    let r = sys_futex(
        &SIG_PI_LOCK,
        FUTEX_LOCK_PI2 | FUTEX_PRIVATE_FLAG,
        0,
        Some(&dl),
        None,
        0,
    );
    SIG_PI_RES.store(r as u32, Ordering::SeqCst);
    if r == 0 {
        let _ = sys_futex(
            &SIG_PI_LOCK,
            FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
            0,
            None,
            None,
            0,
        );
    }
    sys_exit(0)
}

/// Signal arriving while blocked in `FUTEX_LOCK_PI2` must run the handler and
/// transparently restart (`ERESTARTNOINTR`) without ever returning `EINTR`
/// even when `SA_RESTART` is NOT set on the signal handler.
fn pi_signal_restart() {
    const NAME: &[u8] = b"FUTEX_PI_SIGNAL_RESTART";
    SIG_PI_LOCK.store(0, Ordering::SeqCst);
    SIG_PI_TID.store(0, Ordering::SeqCst);
    SIG_PI_GOT_SIG.store(0, Ordering::SeqCst);
    SIG_PI_RES.store(u32::MAX, Ordering::SeqCst);

    let act = SigAction::new(pi_usr1_handler, 0);
    // SAFETY: 0 is SIG_DFL; overwritten immediately by `sys_rt_sigaction`.
    let mut old = unsafe { SigAction::at(0) };
    if sys_rt_sigaction(SIGUSR1, Some(&act), Some(&mut old)) != 0 {
        return verdict(NAME, false, -1);
    }

    let r_lock = sys_futex(
        &SIG_PI_LOCK,
        FUTEX_LOCK_PI2 | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    );
    if r_lock != 0 || SIG_PI_T.start(pi_sig_waiter, 0) <= 0 {
        let _ = sys_rt_sigaction(SIGUSR1, Some(&old), None);
        return verdict(NAME, false, r_lock);
    }
    for _ in 0..200 {
        if SIG_PI_TID.load(Ordering::Acquire) != 0 {
            break;
        }
        sleep_ms(5);
    }
    let wtid = SIG_PI_TID.load(Ordering::Acquire);
    sleep_ms(20);
    // Send SIGUSR1 to the blocked waiter: handler must run, yet waiter must
    // remain blocked in FUTEX_LOCK_PI2 (not return EINTR).
    let _ = sys_tgkill(sys_getpid(), i64::from(wtid), SIGUSR1);
    for _ in 0..100 {
        if SIG_PI_GOT_SIG.load(Ordering::SeqCst) != 0 {
            break;
        }
        sleep_ms(5);
    }
    sleep_ms(20);
    let still_blocked = SIG_PI_RES.load(Ordering::SeqCst) == u32::MAX;

    let r_unlock = sys_futex(
        &SIG_PI_LOCK,
        FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG,
        0,
        None,
        None,
        0,
    );
    let joined = wait_thread(&SIG_PI_T);
    let _ = sys_rt_sigaction(SIGUSR1, Some(&old), None);

    let res = SIG_PI_RES.load(Ordering::SeqCst) as i32;
    let ok = SIG_PI_GOT_SIG.load(Ordering::SeqCst) == 1
        && still_blocked
        && r_unlock == 0
        && joined
        && res == 0;
    verdict(NAME, ok, i64::from(res));
}

/// A process holding a shared PI futex that calls `execve` must release the
/// PI futex during exec (`futex_exec_release`) so a blocked waiter wakes with
/// `FUTEX_OWNER_DIED` while the exec'd program is still running.
fn pi_exec_release() {
    const NAME: &[u8] = b"FUTEX_PI_EXEC_RELEASE";
    const SIGKILL: u32 = 9;
    let Ok(m) = Map::new(
        4096,
        PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS,
        -1,
        0,
    ) else {
        return verdict(NAME, false, -1);
    };
    let word = m.word(0);
    word.store(0, Ordering::SeqCst);

    let mut locked_p = [0i32; 2];
    let mut go_p = [0i32; 2];
    if sys_pipe2(&mut locked_p, 0) != 0 || sys_pipe2(&mut go_p, 0) != 0 {
        return verdict(NAME, false, -2);
    }

    let pid = sys_fork();
    if pid < 0 {
        return verdict(NAME, false, pid);
    }
    if pid == 0 {
        sys_close(locked_p[0] as u64);
        sys_close(go_p[1] as u64);
        if sys_futex(word, FUTEX_LOCK_PI2, 0, None, None, 0) != 0 {
            sys_exit(10);
        }
        let _ = sys_write(locked_p[1] as u64, &[1u8]);
        sys_close(locked_p[1] as u64);
        // Wait until parent is about to block on FUTEX_LOCK_PI2, then exec
        // a long-running sleep so release MUST come from execve, not exit.
        let mut b = [0u8; 1];
        let _ = sys_read(go_p[0] as u64, &mut b);
        sys_close(go_p[0] as u64);
        sleep_ms(30);
        let argv = [c"sleep", c"3"];
        let envp: [&core::ffi::CStr; 0] = [];
        let _ = sys_execve(c"/bin/busybox", &argv, &envp);
        sys_exit(11);
    }

    sys_close(locked_p[1] as u64);
    sys_close(go_p[0] as u64);
    let mut b = [0u8; 1];
    let ready = sys_read(locked_p[0] as u64, &mut b) == 1;
    sys_close(locked_p[0] as u64);
    let _ = sys_write(go_p[1] as u64, &[1u8]);
    sys_close(go_p[1] as u64);

    // Timeout 1500ms < 3000ms sleep: only passes if execve releases the lock!
    let dl = abs_deadline(CLOCK_MONOTONIC, 1500);
    let r = if ready {
        sys_futex(word, FUTEX_LOCK_PI2, 0, Some(&dl), None, 0)
    } else {
        -3
    };
    let after = word.load(Ordering::SeqCst);
    let u = if r == 0 {
        sys_futex(word, FUTEX_UNLOCK_PI, 0, None, None, 0)
    } else {
        -4
    };

    sys_kill(pid, SIGKILL);
    let mut st = 0i32;
    let _ = sys_wait4(pid, Some(&mut st), 0, None);

    let ok = ready && r == 0 && (after & FUTEX_OWNER_DIED) != 0 && u == 0;
    verdict(NAME, ok, if r != 0 { r } else { i64::from(after) });
}
