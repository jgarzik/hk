//! Linux-compatible futex (Fast Userspace Mutex) implementation
//!
//! Futexes are the building blocks for userspace synchronization primitives
//! like mutexes, condition variables, and semaphores. They provide efficient
//! blocking when contention occurs.
//!
//! ## Supported Operations
//!
//! - FUTEX_WAIT / FUTEX_WAIT_BITSET: Block until woken or value changes
//! - FUTEX_WAKE / FUTEX_WAKE_BITSET: Wake waiting tasks
//! - FUTEX_REQUEUE / FUTEX_CMP_REQUEUE: Requeue waiters to another futex
//!
//! ## Robust Futexes
//!
//! Tasks can register a robust list of held futexes. On task exit, the kernel
//! walks this list and marks futexes with FUTEX_OWNER_DIED, then wakes waiters.
//!
//! ## Race Prevention
//!
//! The critical race between FUTEX_WAIT and FUTEX_WAKE is prevented using
//! memory barriers following Linux's pattern:
//!
//! ```text
//! Waiter (CPU 0)              Waker (CPU 1)
//! --------------              --------------
//! waiter_count++              *futex = new_value
//! smp_mb()                    smp_mb()
//! lock(bucket)                if (waiter_count > 0)
//! val = *futex                  lock(bucket)
//! if val == expected            find & wake waiters
//!   enqueue                     unlock(bucket)
//! unlock(bucket)
//! sleep
//! ```

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::marker::PhantomPinned;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

use crate::signal::restart::{RestartBlock, set_restart};
use crate::sync::Spinlock;
use crate::sync::rtmutex::{RtMutex, RtMutexWaiter, UnlockResult};
use crate::task::Task;
use crate::task::Tid;
use crate::task::sched::SleepState;
use crate::task::sched::wake_q::WakeQ;
use crate::task::tasklist::TaskRef;
use crate::time::ClockId;
use crate::time::hrtimer::{HrClock, WakeReason, sleep_until_woken};
use crate::time::uapi::LinuxTimespec;
use crate::uaccess::{UserPtr, get_user};
use crate::util::error::{KernelError, KernelResult};
use crate::util::jhash::jhash2;
use crate::util::kalloc::try_arc;
use crate::util::list::{CursorMut, Link, List, PtrList};

// Futex Operation Constants (Linux ABI compatible)

/// Futex operation codes and flags (matches Linux uapi/linux/futex.h)
pub mod futex_op {
    /// Wait if *uaddr == val
    pub const FUTEX_WAIT: u32 = 0;
    /// Wake up to val waiters
    pub const FUTEX_WAKE: u32 = 1;
    /// Requeue waiters from uaddr to uaddr2
    pub const FUTEX_REQUEUE: u32 = 3;
    /// Requeue if *uaddr == val3
    pub const FUTEX_CMP_REQUEUE: u32 = 4;
    /// Atomically modify *uaddr2, wake uaddr, conditionally wake uaddr2
    pub const FUTEX_WAKE_OP: u32 = 5;
    /// Lock a PI futex (absolute CLOCK_REALTIME timeout)
    pub const FUTEX_LOCK_PI: u32 = 6;
    /// Unlock a PI futex
    pub const FUTEX_UNLOCK_PI: u32 = 7;
    /// Try to lock a PI futex without blocking
    pub const FUTEX_TRYLOCK_PI: u32 = 8;
    /// Wait with bitset matching
    pub const FUTEX_WAIT_BITSET: u32 = 9;
    /// Wake with bitset matching
    pub const FUTEX_WAKE_BITSET: u32 = 10;
    /// Lock a PI futex (CLOCK_MONOTONIC unless FUTEX_CLOCK_REALTIME)
    pub const FUTEX_LOCK_PI2: u32 = 13;

    // FUTEX_WAKE_OP operation and comparison codes (Linux uapi/linux/futex.h)
    pub const FUTEX_OP_SET: u32 = 0;
    pub const FUTEX_OP_ADD: u32 = 1;
    pub const FUTEX_OP_OR: u32 = 2;
    pub const FUTEX_OP_ANDN: u32 = 3;
    pub const FUTEX_OP_XOR: u32 = 4;
    pub const FUTEX_OP_OPARG_SHIFT: u32 = 8;

    pub const FUTEX_OP_CMP_EQ: u32 = 0;
    pub const FUTEX_OP_CMP_NE: u32 = 1;
    pub const FUTEX_OP_CMP_LT: u32 = 2;
    pub const FUTEX_OP_CMP_LE: u32 = 3;
    pub const FUTEX_OP_CMP_GT: u32 = 4;
    pub const FUTEX_OP_CMP_GE: u32 = 5;

    /// Private futex (no shared memory)
    pub const FUTEX_PRIVATE_FLAG: u32 = 128;
    /// Use CLOCK_REALTIME for timeout
    pub const FUTEX_CLOCK_REALTIME: u32 = 256;
    /// Mask to extract operation
    pub const FUTEX_CMD_MASK: u32 = !(FUTEX_PRIVATE_FLAG | FUTEX_CLOCK_REALTIME);

    /// Match any bit in bitset operations
    pub const FUTEX_BITSET_MATCH_ANY: u32 = 0xffffffff;

    // Robust futex constants
    /// There are waiters on this futex
    pub const FUTEX_WAITERS: u32 = 0x80000000;
    /// Owner died without unlocking
    pub const FUTEX_OWNER_DIED: u32 = 0x40000000;
    /// Mask for TID in futex value
    pub const FUTEX_TID_MASK: u32 = 0x3fffffff;
}

/// Limit on robust list entries to prevent DoS
const ROBUST_LIST_LIMIT: usize = 2048;

// Futex Key

/// What a futex key names (Linux futex_key's union and offset flags)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum KeyKind {
    /// A FUTEX_PRIVATE_FLAG futex: (mm, address)
    Private,
    /// A shared futex in private memory: (mm, address) (Linux
    /// FUT_OFF_MMSHARED), never equal to a private key
    Mm,
    /// A shared futex in a shared mapping: (object, byte offset), the
    /// same in every mapping of the object
    Object,
}

/// Futex key uniquely identifying a futex location (Linux futex_key)
///
/// `id` is the mm's address (alive while a task waits in it) or the
/// object's [`KeySeq`]; `off` is the user address or the byte offset.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FutexKey {
    kind: KeyKind,
    id: u64,
    off: u64,
}

/// Identity of a futex-backing object (Linux inode i_sequence): unique
/// for the boot, unlike an address an object may reuse once freed.
/// Assigned on first use.
pub struct KeySeq(AtomicU64);

/// The last `KeySeq` handed out (global: taken once per object)
static KEY_SEQ: AtomicU64 = AtomicU64::new(0);

impl KeySeq {
    /// Not yet assigned
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// The object's number, assigned now if it has none (Linux
    /// get_inode_sequence_number)
    fn get(&self) -> u64 {
        let s = self.0.load(Ordering::Relaxed);
        if s != 0 {
            return s;
        }
        let new = KEY_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
        match self
            .0
            .compare_exchange(0, new, Ordering::Relaxed, Ordering::Relaxed)
        {
            Ok(_) => new,
            Err(cur) => cur,
        }
    }
}

// Futex Queue Entry

/// A task waiting on a futex (Linux futex_q), pinned on the waiter's
/// stack and linked into its key's hash bucket
///
/// `lock_ptr` names the bucket the entry is on: set under that bucket's
/// lock (a requeue moves it under both buckets' locks), cleared by the
/// waker that dequeues it, as its last touch of the entry (Release), so
/// a waiter that sees it null (Acquire) was woken and may return. A
/// waiter that gives up (signal, timeout) dequeues itself wherever a
/// requeue put it (`unqueue`, Linux futex_unqueue); dropping the entry
/// does the same.
struct FutexQ {
    link: Link,
    /// Key of the futex it waits on (a requeue changes it, under the
    /// bucket locks; read under the lock of the bucket it is on)
    key: UnsafeCell<FutexKey>,
    /// The waiting task (alive while the entry is queued)
    task: *const Task,
    /// Bitset for selective wake (FUTEX_WAIT_BITSET/FUTEX_WAKE_BITSET)
    bitset: u32,
    /// The bucket it is on; null once dequeued
    lock_ptr: AtomicPtr<FutexHashBucket>,
    _pin: PhantomPinned,
}

// SAFETY: the fields shared with wakers are used under the bucket lock
// or through atomics (see above)
unsafe impl Sync for FutexQ {}
// SAFETY: an unlinked `FutexQ` is never dereferenced by another thread,
// and once linked it is pinned on the waiter's stack until unlinked.
unsafe impl Send for FutexQ {}

crate::adapter!(QAdapter, FutexQ, link);

impl FutexQ {
    /// An entry for the current task (not queued)
    pub fn new(key: FutexKey, bitset: u32) -> Self {
        Self {
            link: Link::new(),
            key: UnsafeCell::new(key),
            task: &raw const *crate::task::current::current(),
            bitset,
            lock_ptr: AtomicPtr::new(core::ptr::null_mut()),
            _pin: PhantomPinned,
        }
    }

    /// Its key (under the lock of the bucket it is on)
    fn key(&self) -> FutexKey {
        // SAFETY: changed only under that lock (requeue)
        unsafe { *self.key.get() }
    }

    /// Still on a bucket (no waker dequeued it)
    fn queued(&self) -> bool {
        !self.lock_ptr.load(Ordering::Acquire).is_null()
    }

    /// Link it on `b` (its lock held: `list`; Linux futex_queue)
    fn queue(self: Pin<&Self>, b: &FutexHashBucket, list: &mut List<QAdapter>) {
        // SAFETY: pinned until it is unlinked (unqueue or a waker,
        // and Drop)
        unsafe { list.push_back(&raw const *self) };
        self.lock_ptr.store(
            core::ptr::from_ref::<FutexHashBucket>(b).cast_mut(),
            Ordering::Relaxed,
        );
    }

    /// Take it off its bucket unless a waker did (Linux futex_unqueue):
    /// true if it was still queued. A requeue may move it meanwhile:
    /// the bucket is re-read under its lock.
    fn unqueue(&self) -> bool {
        loop {
            let b = self.lock_ptr.load(Ordering::Acquire);
            // SAFETY: buckets are static
            let Some(bucket) = (unsafe { b.as_ref() }) else {
                return false;
            };
            let mut bucket_inner = bucket.waiters.lock();
            if self.lock_ptr.load(Ordering::Relaxed) != b {
                continue;
            }
            // SAFETY: on this bucket (lock_ptr, under its lock)
            unsafe { bucket_inner.waiters.remove(self) };
            bucket.dec_waiters();
            self.lock_ptr
                .store(core::ptr::null_mut(), Ordering::Relaxed);
            return true;
        }
    }
}

impl Drop for FutexQ {
    fn drop(&mut self) {
        self.unqueue();
    }
}

/// Dequeue the cursor's current entry from `b` for a wakeup (Linux
/// futex_wake_mark): a reference to its task first (the waiter may return once
/// `lock_ptr` clears), the entry off the list, `lock_ptr` cleared (the last
/// touch of `q`), then the task on `wq`.
fn wake_mark_current(b: &FutexHashBucket, cur: &mut CursorMut<'_, QAdapter>, wq: &mut WakeQ) {
    let Some(q) = cur.current() else {
        return;
    };
    // SAFETY: the waiter is alive while its entry is queued on `b`
    let t = crate::task::tasklist::task_ref(unsafe { &*q.task });
    let Some(p) = cur.remove_current() else {
        return;
    };
    b.dec_waiters();
    // SAFETY: `p` stays alive until `lock_ptr` clears below (the last touch)
    unsafe {
        (*p).lock_ptr
            .store(core::ptr::null_mut(), Ordering::Release)
    };
    wq.add_safe(t);
}

// Futex Hash Bucket

/// Contended PI futex state (Linux `struct futex_pi_state`), linked on its
/// hash bucket's `pi_states` (under `hb.lock`) and on its current owner's
/// `TaskPiState::pi_state_list` (under `owner.pi_lock`).
pub struct FutexPiState {
    hb_link: Link,
    owner_link: Link,
    pi_mutex: Arc<RtMutex>,
    key: FutexKey,
    /// Set by `exit_pi_state_list` on owner death handoff so the woken new
    /// owner updates `*uaddr` with `FUTEX_OWNER_DIED` in its own address space
    /// under `hb.lock` (never touching another process's VA from exit).
    owner_died_fixup: AtomicBool,
}

// SAFETY: `hb_link` is guarded by `hb.lock`, `owner_link` by `owner.pi_lock`,
// `pi_mutex` is `Sync`, and remaining fields are immutable or atomic.
unsafe impl Sync for FutexPiState {}
// SAFETY: all fields are `Send` or lock-protected as above.
unsafe impl Send for FutexPiState {}

crate::adapter!(PiHbAdapter, FutexPiState, hb_link);
crate::adapter!(pub(crate) PiOwnerAdapter, FutexPiState, owner_link);

impl FutexPiState {
    fn try_new(key: FutexKey, owner: TaskRef) -> KernelResult<Arc<Self>> {
        let pi_mutex = RtMutex::try_new_proxy_locked(owner)?;
        try_arc(Self {
            hb_link: Link::new(),
            owner_link: Link::new(),
            pi_mutex,
            key,
            owner_died_fixup: AtomicBool::new(false),
        })
    }
}

struct BucketInner {
    waiters: List<QAdapter>,
    pi_states: PtrList<PiHbAdapter, Arc<FutexPiState>>,
}

/// Hash bucket containing futex waiters and PI states (Linux futex_hash_bucket)
///
/// Protected by a plain spin lock (futexes are used from syscalls only; Linux
/// `hb->lock`); wakeups go through a `WakeQ` after it is dropped.
struct FutexHashBucket {
    /// Queued entries (FIFO) and active PI states
    waiters: Spinlock<BucketInner>,
    /// Waiter count for fast-path optimization
    waiter_count: AtomicU32,
}

impl FutexHashBucket {
    /// Create a new empty hash bucket
    pub const fn new() -> Self {
        Self {
            waiters: Spinlock::new(BucketInner {
                waiters: List::new(),
                pi_states: PtrList::new(),
            }),
            waiter_count: AtomicU32::new(0),
        }
    }

    /// Increment waiter count (called before enqueueing)
    fn inc_waiters(&self) {
        self.waiter_count.fetch_add(1, Ordering::Release);
    }

    /// Decrement waiter count (called after dequeueing)
    fn dec_waiters(&self) {
        self.waiter_count.fetch_sub(1, Ordering::Release);
    }

    /// Check if any waiters pending (fast path for wake)
    fn has_waiters(&self) -> bool {
        self.waiter_count.load(Ordering::Acquire) > 0
    }
}

// Futex Hash Table

/// Number of buckets in the futex hash table
const FUTEX_HASH_SIZE: usize = 256;

/// Global futex hash table
static FUTEX_HASH_TABLE: [FutexHashBucket; FUTEX_HASH_SIZE] =
    [const { FutexHashBucket::new() }; FUTEX_HASH_SIZE];

/// A futex key's bucket index (Linux futex_hash: jhash2 of the key's
/// words)
fn futex_hash(key: &FutexKey) -> usize {
    // Truncations intended: each u64 as its two words
    let w = [
        key.kind as u32,
        key.id as u32,
        (key.id >> 32) as u32,
        key.off as u32,
        (key.off >> 32) as u32,
    ];
    jhash2(&w, 0) as usize & (FUTEX_HASH_SIZE - 1)
}

/// Get the hash bucket for a futex key
fn futex_bucket(key: &FutexKey) -> &'static FutexHashBucket {
    &FUTEX_HASH_TABLE[futex_hash(key)]
}

// Robust Futex Support - lock-free atomic Task.robust_list

/// Robust list head structure (matches Linux ABI)
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RobustListHead {
    /// The head of the list. Points back to itself if empty.
    pub list: u64,
    /// Relative offset from list entry to the futex field
    pub futex_offset: i64,
    /// Address of lock being acquired (for race with exit)
    pub list_op_pending: u64,
}

crate::pod!(RobustListHead {
    list,
    futex_offset,
    list_op_pending
});

impl RobustListHead {
    /// Size of the robust list head structure
    pub const SIZE: usize = core::mem::size_of::<Self>();
}

// User Memory Access Helpers

/// Read a u32 from user memory
///
/// Uses proper uaccess infrastructure which:
/// - Validates address is in user space range
/// - Handles SMAP protection on x86_64
fn read_user_u32(addr: u64) -> KernelResult<u32> {
    Ok(get_user::<u32>(addr)?)
}

/// Read a futex word under a bucket lock (Linux
/// futex_get_value_locked): page faults are disabled, so a page that is
/// not present fails instead of sleeping. Callers fault the word in
/// with `read_user_u32` before locking; if it is gone again by the time
/// it is read under the lock they report EAGAIN (userspace re-checks
/// and retries, as after a value change) instead of retrying in the
/// kernel like Linux.
fn get_value_locked(addr: u64) -> KernelResult<u32> {
    crate::uaccess::pagefault_disable();
    let r = get_user::<u32>(addr);
    crate::uaccess::pagefault_enable();
    r.map_err(|_| KernelError::WouldBlock)
}

/// Read a u64 from user memory
///
/// Uses proper uaccess infrastructure which:
/// - Validates address is in user space range
/// - Handles SMAP protection on x86_64
fn read_user_u64(addr: u64) -> KernelResult<u64> {
    Ok(get_user::<u64>(addr)?)
}

/// Validate and convert a futex `LinuxTimespec` timeout into an absolute
/// nanosecond deadline (relative for `FUTEX_WAIT`, absolute for
/// `FUTEX_WAIT_BITSET` / `futex_waitv`).
///
/// Rejects negative `tv_sec`, negative `tv_nsec`, or `tv_nsec >= 1_000_000_000`
/// with `EINVAL` in both modes (Linux `timespec64_valid`).
fn parse_futex_timeout(ts: LinuxTimespec, absolute: bool, realtime: bool) -> KernelResult<u64> {
    if absolute {
        ts.to_abs_deadline()
    } else {
        let clock = if realtime {
            ClockId::Realtime
        } else {
            ClockId::Monotonic
        };
        ts.to_rel_deadline(clock)
    }
}

/// Read an optional timespec timeout from user memory and convert it to a
/// validated deadline in nanoseconds.
fn read_user_timeout(
    timeout_ptr: UserPtr<LinuxTimespec>,
    absolute: bool,
    realtime: bool,
) -> KernelResult<Option<u64>> {
    LinuxTimespec::read_user_opt(timeout_ptr)?
        .map(|ts| parse_futex_timeout(ts, absolute, realtime))
        .transpose()
}

// Core Futex Operations

/// The futex key of `uaddr` in the current address space (Linux
/// get_futex_key): a private futex is (mm, address); a shared one is
/// the backing object and offset in a shared mapping, else (mm,
/// address) apart from private keys. EINVAL unless 4-byte aligned
/// (checked first, as Linux), EFAULT without a mapping. Takes the
/// mmap_lock (read) for a shared key, before any bucket lock.
fn make_key(uaddr: u64, private: bool) -> KernelResult<FutexKey> {
    if !uaddr.is_multiple_of(4) {
        return Err(KernelError::InvalidArgument);
    }
    let efault = KernelError::BadAddress;
    let mm = crate::mm::current_mm().ok_or(efault)?;
    let id = alloc::sync::Arc::as_ptr(&mm) as u64;
    let mm_key = |kind| FutexKey {
        kind,
        id,
        off: uaddr,
    };
    if private {
        return Ok(mm_key(KeyKind::Private));
    }
    let map = mm.mmap_read();
    let vma = map.find_vma(uaddr).ok_or(efault)?;
    Ok(object_key(&mm, &map, vma, uaddr).unwrap_or_else(|| mm_key(KeyKind::Mm)))
}

/// The object key of `uaddr` in `vma`, if backed by a file's page cache
/// (Linux `get_futex_key`: `i_sequence`, `pgoff`):
/// - `MAP_SHARED` file mappings (including shared anonymous / SysV shm)
///   always use `KeyKind::Object`.
/// - Writable `MAP_PRIVATE` file mappings always use `KeyKind::Mm` (Linux
///   `get_futex_key` runs `get_user_pages_fast(..., FOLL_WRITE)` first,
///   which triggers CoW to an anonymous page on any writable private VMA).
/// - Read-only `MAP_PRIVATE` file mappings fall back to read-only GUP in
///   Linux, so they use `KeyKind::Object` while still backed by the inode's
///   page-cache frame and `KeyKind::Mm` once CoW'd or swapped out.
fn object_key(
    mm: &crate::mm::Mm,
    map: &crate::mm::VmaMap,
    vma: &crate::mm::vma::Vma,
    uaddr: u64,
) -> Option<FutexKey> {
    let inode = vma.file()?.mapping_inode()?;
    if !vma.is_shared() {
        if vma.prot().contains(crate::mm::vma::Prot::WRITE) || !inode.i_op().maps_cache() {
            return None;
        }
        let tables = crate::mm::pgtable::PgTables::new(mm, map);
        let pte = tables.pte(uaddr).map(|ptep| ptep.lock().get(uaddr));
        if let Some(pte) = pte {
            if crate::arch::paging::pte_present(pte) {
                let pa = crate::arch::paging::pte_addr(pte);
                let page_off = vma.offset() + (crate::mm::page_align_down(uaddr) - vma.start());
                let page_index = page_off / crate::mm::PAGE_SIZE;
                if !crate::mm::cache::filemap::is_cached_frame(inode.i_mapping(), page_index, pa) {
                    return None;
                }
            } else if pte != 0 {
                // Non-present non-zero PTE (swap entry): already CoW'd to anon.
                return None;
            }
        }
    }
    Some(FutexKey {
        kind: KeyKind::Object,
        id: inode.i_sequence.get(),
        off: vma.offset() + (uaddr - vma.start()),
    })
}

/// Wait on a futex
///
/// Blocks the current task until woken or until `deadline_ns` (on
/// CLOCK_REALTIME if `realtime`, else CLOCK_MONOTONIC) passes:
/// ETIMEDOUT. EAGAIN at once if the word at `uaddr` (4-byte aligned) is
/// not `expected`; EINVAL for a zero `bitset` or a bad address. A waiter
/// requeued to another futex keeps sleeping there.
pub fn futex_wait(
    uaddr: u64,
    expected: u32,
    deadline_ns: Option<u64>,
    realtime: bool,
    bitset: u32,
    is_private: bool,
) -> KernelResult<()> {
    // Validate bitset (0 is invalid per Linux ABI)
    if bitset == 0 {
        return Err(KernelError::InvalidArgument);
    }

    let key = make_key(uaddr, is_private)?;
    let bucket = futex_bucket(&key);

    // Fault the word in (a real EFAULT is reported here); it is read
    // again under the bucket lock with faults disabled
    read_user_u32(uaddr)?;

    let q = core::pin::pin!(FutexQ::new(key, bitset));
    queue_if(bucket, q.as_ref(), uaddr, expected)?;

    let why = sleep_until_woken(
        || !q.queued(),
        deadline_ns,
        HrClock::from_realtime(realtime),
        SleepState::Interruptible,
    );

    // Dequeue ourselves unless a waker already did
    if !q.unqueue() {
        return Ok(()); // woken by futex_wake (possibly racing a signal/timeout)
    }
    match why {
        WakeReason::Woken => Ok(()),
        WakeReason::Timeout => Err(KernelError::TimedOut),
        // With a timeout, taken up again with the same deadline
        WakeReason::Signal => Err(deadline_ns.map_or(KernelError::RestartSys, |deadline| {
            set_restart(RestartBlock::Futex {
                uaddr,
                val: expected,
                deadline,
                realtime,
                bitset,
                private: is_private,
            })
        })),
    }
}

/// Queue `q` on `bucket` if the futex word still holds `expected`
/// (Linux futex_wait_setup): the waiter count is raised before the
/// word is read, pairing with the waker's barrier (no lost wakeup)
fn queue_if(
    bucket: &FutexHashBucket,
    q: Pin<&FutexQ>,
    uaddr: u64,
    expected: u32,
) -> KernelResult<()> {
    bucket.inc_waiters();
    core::sync::atomic::fence(Ordering::SeqCst);
    let mut inner = bucket.waiters.lock();
    let r = match get_value_locked(uaddr) {
        Ok(v) if v == expected => Ok(()),
        Ok(_) => Err(KernelError::WouldBlock),
        Err(e) => Err(e),
    };
    match r {
        Ok(()) => q.queue(bucket, &mut inner.waiters),
        Err(_) => bucket.dec_waiters(),
    }
    r
}

/// Wake tasks waiting on the futex at `uaddr` whose bitset shares a bit
/// with `bitset` (zero: EINVAL), until `num_wake` are woken: at least
/// one, whatever the count (Linux futex_wake counts after each wake).
/// Returns how many were woken.
pub fn futex_wake(uaddr: u64, num_wake: i32, bitset: u32, is_private: bool) -> KernelResult<i32> {
    if bitset == 0 {
        return Err(KernelError::InvalidArgument);
    }

    let key = make_key(uaddr, is_private)?;
    let bucket = futex_bucket(&key);

    // Memory barrier paired with futex_wait's barrier
    core::sync::atomic::fence(Ordering::SeqCst);

    // Fast path: no waiters
    if !bucket.has_waiters() {
        return Ok(0);
    }

    let mut woken = 0i32;
    let mut to_wake = WakeQ::new();
    {
        let mut inner = bucket.waiters.lock();
        let mut cur = inner.waiters.cursor_front_mut();
        while let Some(q) = cur.current() {
            if q.key() == key && q.bitset & bitset != 0 {
                wake_mark_current(bucket, &mut cur, &mut to_wake);
                woken += 1;
                if woken >= num_wake {
                    break;
                }
            } else {
                cur.move_next();
            }
        }
    }

    // Wake tasks outside the bucket lock
    to_wake.wake();

    Ok(woken)
}

/// Requeue waiters from one futex to another
///
/// Wakes up to nr_wake waiters on uaddr, then moves up to nr_requeue
/// waiters from uaddr to uaddr2 (they keep sleeping, now on uaddr2).
/// With `cmpval` (FUTEX_CMP_REQUEUE) the word at uaddr must hold it.
/// Returns the number woken plus the number requeued.
fn futex_requeue(
    uaddr: u64,
    uaddr2: u64,
    nr_wake: i32,
    nr_requeue: i32,
    cmpval: Option<u32>,
    is_private: bool,
) -> KernelResult<i32> {
    if nr_wake < 0 || nr_requeue < 0 {
        return Err(KernelError::InvalidArgument);
    }

    let key1 = make_key(uaddr, is_private)?;
    let key2 = make_key(uaddr2, is_private)?;
    let b1 = futex_bucket(&key1);
    let b2 = futex_bucket(&key2);

    // CMP_REQUEUE: fault the word in before locking
    if cmpval.is_some() {
        read_user_u32(uaddr)?;
    }

    // Both buckets locked, in address order (Linux double_lock_hb), so a
    // requeued entry is always on the bucket its lock_ptr names
    let mut to_wake = WakeQ::new();
    let r = if core::ptr::eq(b1, b2) {
        let mut l = b1.waiters.lock();
        let op = Requeue {
            key1,
            key2,
            nr_wake,
            nr_requeue,
            cmp: cmpval.map(|v| (uaddr, v)),
        };
        op.run(b1, &mut l.waiters, b2, None, &mut to_wake)
    } else {
        let (first, second) =
            if core::ptr::from_ref::<FutexHashBucket>(b1) < core::ptr::from_ref(b2) {
                (b1, b2)
            } else {
                (b2, b1)
            };
        let mut g1 = first.waiters.lock();
        let mut g2 = second.waiters.lock();
        let (l1, l2) = if core::ptr::eq(first, b1) {
            (&mut g1.waiters, &mut g2.waiters)
        } else {
            (&mut g2.waiters, &mut g1.waiters)
        };
        let op = Requeue {
            key1,
            key2,
            nr_wake,
            nr_requeue,
            cmp: cmpval.map(|v| (uaddr, v)),
        };
        op.run(b1, l1, b2, Some(l2), &mut to_wake)
    };

    // Wake collected tasks (bucket locks dropped)
    to_wake.wake();
    r
}

/// One requeue under the bucket locks (Linux futex_requeue's loop)
struct Requeue {
    key1: FutexKey,
    key2: FutexKey,
    nr_wake: i32,
    nr_requeue: i32,
    /// CMP_REQUEUE: (uaddr, expected value)
    cmp: Option<(u64, u32)>,
}

impl Requeue {
    /// `l2` is None when both keys hash to `b1`
    fn run(
        &self,
        b1: &FutexHashBucket,
        l1: &mut List<QAdapter>,
        b2: &FutexHashBucket,
        mut l2: Option<&mut List<QAdapter>>,
        wq: &mut WakeQ,
    ) -> KernelResult<i32> {
        if let Some((uaddr, expected)) = self.cmp
            && get_value_locked(uaddr)? != expected
        {
            return Err(KernelError::WouldBlock);
        }
        let (mut woken, mut requeued) = (0i32, 0i32);
        let mut cur = l1.cursor_front_mut();
        while let Some(q) = cur.current() {
            if q.key() != self.key1 {
                cur.move_next();
                continue;
            }
            if woken < self.nr_wake {
                wake_mark_current(b1, &mut cur, wq);
                woken += 1;
            } else if requeued < self.nr_requeue {
                // SAFETY: both buckets are locked (Linux requeue_futex)
                unsafe { *q.key.get() = self.key2 };
                if let Some(l2) = l2.as_deref_mut() {
                    let Some(p) = cur.remove_current() else {
                        break;
                    };
                    // SAFETY: just unlinked from b1; moved to b2, both locked
                    unsafe { l2.push_back(p) };
                    b1.dec_waiters();
                    b2.inc_waiters();
                    // SAFETY: `p` is queued on locked b2
                    unsafe {
                        (*p).lock_ptr.store(
                            core::ptr::from_ref::<FutexHashBucket>(b2).cast_mut(),
                            Ordering::Release,
                        );
                    }
                } else {
                    cur.move_next();
                }
                requeued += 1;
            } else {
                break;
            }
        }
        Ok(woken + requeued)
    }
}

/// Decoded `FUTEX_WAKE_OP` operation and comparison (Linux `futex_wake_op`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct WakeOp {
    cmd: u32,
    cmp: u32,
    oparg: u32,
    cmparg: i32,
}

impl WakeOp {
    fn decode(encoded: u32) -> KernelResult<Self> {
        use futex_op::*;
        let op_raw = (encoded >> 28) & 0x0f;
        let cmp = (encoded >> 24) & 0x0f;
        let mut oparg = ((encoded as i32) << 8) >> 20;
        let cmparg = ((encoded as i32) << 20) >> 20;
        let shift = op_raw & FUTEX_OP_OPARG_SHIFT != 0;
        let cmd = op_raw & !FUTEX_OP_OPARG_SHIFT;
        if shift {
            // Linux masks out-of-range shift counts to 5 bits (`oparg &= 31`)
            // rather than returning EINVAL for historical userspace compat.
            oparg = 1i32.wrapping_shl((oparg & 31) as u32);
        }
        if cmd > FUTEX_OP_XOR || cmp > FUTEX_OP_CMP_GE {
            return Err(KernelError::NotImplemented);
        }
        Ok(Self {
            cmd,
            cmp,
            oparg: oparg as u32,
            cmparg,
        })
    }

    fn apply(self, old: u32) -> u32 {
        use futex_op::*;
        match self.cmd {
            FUTEX_OP_SET => self.oparg,
            FUTEX_OP_ADD => old.wrapping_add(self.oparg),
            FUTEX_OP_OR => old | self.oparg,
            FUTEX_OP_ANDN => old & !self.oparg,
            FUTEX_OP_XOR => old ^ self.oparg,
            _ => unreachable!(),
        }
    }

    fn matches(self, old: u32) -> bool {
        use futex_op::*;
        let old = old as i32;
        match self.cmp {
            FUTEX_OP_CMP_EQ => old == self.cmparg,
            FUTEX_OP_CMP_NE => old != self.cmparg,
            FUTEX_OP_CMP_LT => old < self.cmparg,
            FUTEX_OP_CMP_LE => old <= self.cmparg,
            FUTEX_OP_CMP_GT => old > self.cmparg,
            FUTEX_OP_CMP_GE => old >= self.cmparg,
            _ => unreachable!(),
        }
    }
}

/// Apply `op` atomically to `*uaddr2` with page faults disabled (called under
/// bucket locks).
fn atomic_op_locked(uaddr2: u64, op: WakeOp) -> crate::uaccess::UaccessResult<u32> {
    crate::uaccess::pagefault_disable();
    let res = (|| {
        let mut old = get_user::<u32>(uaddr2)?;
        loop {
            let new = op.apply(old);
            match crate::uaccess::cmpxchg_user_u32(uaddr2, old, new) {
                Ok(cur) if cur == old => return Ok(old),
                Ok(cur) => old = cur,
                Err(e) => return Err(e),
            }
        }
    })();
    crate::uaccess::pagefault_enable();
    res
}

/// Fault in `uaddr` for writing (resolving demand paging or CoW) outside
/// any bucket lock (Linux `fault_in_user_writeable`).
fn fault_in_user_writeable(uaddr: u64) -> KernelResult<()> {
    loop {
        let cur = read_user_u32(uaddr)?;
        match crate::uaccess::cmpxchg_user_u32(uaddr, cur, cur) {
            Ok(_) => return Ok(()),
            Err(crate::uaccess::UaccessError::Again) => {
                if crate::signal::fatal_signal_pending() {
                    return Err(KernelError::Interrupted);
                }
                crate::task::sched::cond_resched();
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// Wake up to `nr_wake` waiters matching `key` on locked bucket `b`.
fn wake_bucket_locked(
    b: &FutexHashBucket,
    list: &mut List<QAdapter>,
    key: FutexKey,
    nr_wake: i32,
    wq: &mut WakeQ,
) -> i32 {
    let mut woken = 0i32;
    let mut cur = list.cursor_front_mut();
    while let Some(q) = cur.current() {
        if q.key() == key {
            wake_mark_current(b, &mut cur, wq);
            woken += 1;
            if woken >= nr_wake {
                break;
            }
        } else {
            cur.move_next();
        }
    }
    woken
}

/// Atomically apply `encoded_op` to `*uaddr2`, wake up to `nr_wake` waiters
/// on `uaddr`, and if the old value satisfies the comparison wake up to
/// `nr_wake2` waiters on `uaddr2` (Linux `futex_wake_op`).
fn futex_wake_op(
    uaddr: u64,
    uaddr2: u64,
    nr_wake: i32,
    nr_wake2: i32,
    encoded_op: u32,
    is_private: bool,
) -> KernelResult<i32> {
    let op = WakeOp::decode(encoded_op)?;
    let key1 = make_key(uaddr, is_private)?;
    let mut key2 = make_key(uaddr2, is_private)?;
    let b1 = futex_bucket(&key1);

    loop {
        let b2 = futex_bucket(&key2);
        let mut to_wake = WakeQ::new();
        let attempt = if core::ptr::eq(b1, b2) {
            let mut l = b1.waiters.lock();
            atomic_op_locked(uaddr2, op).map(|old| {
                let mut n = wake_bucket_locked(b1, &mut l.waiters, key1, nr_wake, &mut to_wake);
                if op.matches(old) {
                    n += wake_bucket_locked(b1, &mut l.waiters, key2, nr_wake2, &mut to_wake);
                }
                n
            })
        } else {
            let (first, second) =
                if core::ptr::from_ref::<FutexHashBucket>(b1) < core::ptr::from_ref(b2) {
                    (b1, b2)
                } else {
                    (b2, b1)
                };
            let mut g1 = first.waiters.lock();
            let mut g2 = second.waiters.lock();
            let (l1, l2) = if core::ptr::eq(first, b1) {
                (&mut g1.waiters, &mut g2.waiters)
            } else {
                (&mut g2.waiters, &mut g1.waiters)
            };
            atomic_op_locked(uaddr2, op).map(|old| {
                let mut n = wake_bucket_locked(b1, l1, key1, nr_wake, &mut to_wake);
                if op.matches(old) {
                    n += wake_bucket_locked(b2, l2, key2, nr_wake2, &mut to_wake);
                }
                n
            })
        };
        match attempt {
            Ok(woken) => {
                to_wake.wake();
                return Ok(woken);
            }
            Err(crate::uaccess::UaccessError::Fault | crate::uaccess::UaccessError::Again) => {
                if crate::signal::fatal_signal_pending() {
                    return Err(KernelError::Interrupted);
                }
                // Fault in `uaddr2` writable outside bucket locks, then
                // refresh `key2` in case a MAP_PRIVATE file page CoW'd.
                fault_in_user_writeable(uaddr2)?;
                key2 = make_key(uaddr2, is_private)?;
                crate::task::sched::cond_resched();
            }
            Err(e) => return Err(e.into()),
        }
    }
}

// Priority-Inheritance (PI) Futex Operations

/// Wait queue for PI futex callers waiting for a dying owner to finish
/// `exit_pi_state_list`/`exit_robust_list` (`pf::EXITPIDONE`) or for a woken
/// new owner to apply `owner_died_fixup` (never waited on under `hb.lock`).
static PI_WAIT_WQ: crate::sync::waitqueue::WaitQueue = crate::sync::waitqueue::WaitQueue::new();

/// Wake PI futex waiters sleeping on an exiting owner after `pf::EXITPIDONE`
/// is set in `exit_current`.
pub fn wake_pi_exit_waiters() {
    PI_WAIT_WQ.wake_all();
}

/// Release all held PI futexes and robust-list entries before `execve`
/// replaces the task's address space (Linux `futex_exec_release`), then
/// re-enable PI state attachment for the new program image.
pub fn futex_exec_release(me: &Task) {
    exit_pi_state_list(me);
    exit_robust_list(me);
    me.set_robust_list(0);
    me.pi_lock.lock().exited = false;
    PI_WAIT_WQ.wake_all();
}

/// Atomic compare-exchange on a user futex word with page faults disabled
/// (safe to call under `hb.lock` / `RtMutex.wait_lock`).
fn cmpxchg_user_u32_locked(uaddr: u64, old: u32, new: u32) -> crate::uaccess::UaccessResult<u32> {
    crate::uaccess::pagefault_disable();
    let r = crate::uaccess::cmpxchg_user_u32(uaddr, old, new);
    crate::uaccess::pagefault_enable();
    r
}

/// Attach `ps` to `owner`'s `pi_state_list` under `owner.pi_lock`.
/// Returns `false` if `owner` is already exiting or has completed
/// `exit_pi_state_list`, closing the attach-vs-exit race.
fn attach_pi_owner(owner: &Task, ps: &Arc<FutexPiState>) -> bool {
    let mut pi = owner.pi_lock.lock();
    if pi.exited || owner.has_flag(crate::task::pf::EXITING) {
        return false;
    }
    pi.pi_state_list.push_back(ps.clone());
    true
}

/// Sleep interruptibly until `owner` finishes `exit_pi_state_list` and
/// `exit_robust_list` (`pf::EXITPIDONE` on exit, or `pi.exited` cleared on
/// `futex_exec_release`), avoiding RT priority-inversion spin.
fn wait_for_owner_exiting(owner: &Task) -> KernelResult<()> {
    PI_WAIT_WQ
        .wait_event_interruptible(|| {
            owner.has_flag(crate::task::pf::EXITPIDONE)
                || (!owner.has_flag(crate::task::pf::EXITING) && !owner.pi_lock.lock().exited)
        })
        .map_err(|_| KernelError::RestartNoIntr)
}

/// Sleep interruptibly until the woken new owner of `ps` writes
/// `FUTEX_OWNER_DIED` to `*uaddr` and clears `owner_died_fixup`.
fn wait_for_owner_died_fixup(ps: &FutexPiState) -> KernelResult<()> {
    PI_WAIT_WQ
        .wait_event_interruptible(|| !ps.owner_died_fixup.load(Ordering::Acquire))
        .map_err(|_| KernelError::RestartNoIntr)
}

/// Apply the deferred `FUTEX_OWNER_DIED` userspace update in the new owner's
/// own address space after `exit_pi_state_list` handed off ownership. Keeps
/// `owner_died_fixup` set until `*uaddr` is updated under `hb.lock`, then
/// clears it, detaches `ps` if no waiters remain, and wakes `PI_WAIT_WQ`.
fn finish_owner_died_fixup(
    me: &Task,
    ps: &Arc<FutexPiState>,
    hb: &FutexHashBucket,
    uaddr: u64,
    my_vpid: u32,
) {
    use futex_op::*;
    if !ps.owner_died_fixup.load(Ordering::Acquire) {
        return;
    }
    let _ = fault_in_user_writeable(uaddr);
    loop {
        let (done, need_fault, drop1, drop2) = {
            let mut inner = hb.waiters.lock();
            if !ps.owner_died_fixup.load(Ordering::Acquire) {
                (true, false, None, None)
            } else {
                let has_waiters = ps.pi_mutex.has_waiters();
                let Ok(cur) = get_value_locked(uaddr) else {
                    drop(inner);
                    if crate::signal::fatal_signal_pending()
                        || fault_in_user_writeable(uaddr).is_err()
                    {
                        let mut inner = hb.waiters.lock();
                        ps.owner_died_fixup.store(false, Ordering::Release);
                        let (d1, d2) = if !ps.pi_mutex.has_waiters() {
                            (detach_pi_hb(&mut inner, ps), detach_pi_owner(me, ps))
                        } else {
                            (None, None)
                        };
                        drop(inner);
                        drop(d1);
                        drop(d2);
                        PI_WAIT_WQ.wake_all();
                        return;
                    }
                    continue;
                };
                let want = my_vpid | FUTEX_OWNER_DIED | if has_waiters { FUTEX_WAITERS } else { 0 };
                match cmpxchg_user_u32_locked(uaddr, cur, want) {
                    Ok(v) if v == cur => {
                        ps.owner_died_fixup.store(false, Ordering::Release);
                        let (d1, d2) = if !has_waiters {
                            (detach_pi_hb(&mut inner, ps), detach_pi_owner(me, ps))
                        } else {
                            (None, None)
                        };
                        (true, false, d1, d2)
                    }
                    Ok(_) => (false, false, None, None),
                    Err(
                        crate::uaccess::UaccessError::Fault | crate::uaccess::UaccessError::Again,
                    ) => (false, true, None, None),
                    Err(_) => {
                        ps.owner_died_fixup.store(false, Ordering::Release);
                        let (d1, d2) = if !has_waiters {
                            (detach_pi_hb(&mut inner, ps), detach_pi_owner(me, ps))
                        } else {
                            (None, None)
                        };
                        (true, false, d1, d2)
                    }
                }
            }
        };
        drop(drop1);
        drop(drop2);
        if done {
            PI_WAIT_WQ.wake_all();
            return;
        }
        if crate::signal::fatal_signal_pending()
            || (need_fault && fault_in_user_writeable(uaddr).is_err())
        {
            let (d1, d2) = {
                let mut inner = hb.waiters.lock();
                ps.owner_died_fixup.store(false, Ordering::Release);
                if !ps.pi_mutex.has_waiters() {
                    (detach_pi_hb(&mut inner, ps), detach_pi_owner(me, ps))
                } else {
                    (None, None)
                }
            };
            drop(d1);
            drop(d2);
            PI_WAIT_WQ.wake_all();
            return;
        }
        crate::task::sched::cond_resched();
    }
}

/// Detach `ps` from `owner`'s `pi_state_list` under `owner.pi_lock`, returning
/// the removed reference to drop outside spinlocks.
fn detach_pi_owner(owner: &Task, ps: &Arc<FutexPiState>) -> Option<Arc<FutexPiState>> {
    let mut pi = owner.pi_lock.lock();
    pi.pi_state_list
        .remove_first(|item| core::ptr::eq(item, &raw const **ps))
}

/// Detach `ps` from its hash bucket's `pi_states` list under `hb.lock`.
fn detach_pi_hb(inner: &mut BucketInner, ps: &Arc<FutexPiState>) -> Option<Arc<FutexPiState>> {
    inner
        .pi_states
        .remove_first(|item| core::ptr::eq(item, &raw const **ps))
}

/// Clean up a `FutexPiState` that has no remaining waiters on `hb.lock`
/// (clearing `FUTEX_WAITERS` on `*uaddr` if owned by `owner`). Returns removed
/// `Arc` references to drop after releasing `hb.lock`.
fn cleanup_empty_pi_state(
    inner: &mut BucketInner,
    ps: &Arc<FutexPiState>,
    uaddr: u64,
    owner: Option<&Task>,
) -> (Option<Arc<FutexPiState>>, Option<Arc<FutexPiState>>) {
    if ps.pi_mutex.has_waiters() {
        return (None, None);
    }
    if let Some(o) = owner {
        let ovpid = crate::task::pid::vnr(o.tid());
        if let Ok(uval) = get_value_locked(uaddr)
            && (uval & futex_op::FUTEX_TID_MASK) == ovpid
            && (uval & futex_op::FUTEX_WAITERS) != 0
        {
            let _ = cmpxchg_user_u32_locked(uaddr, uval, uval & !futex_op::FUTEX_WAITERS);
        }
    }
    let hb_ref = detach_pi_hb(inner, ps);
    let owner_ref = owner.and_then(|o| detach_pi_owner(o, ps));
    (hb_ref, owner_ref)
}

/// Outcome of one atomic `hb.lock` attempt in [`futex_lock_pi`].
enum PiLockStep {
    Acquired,
    Retry,
    NeedFault,
    NeedWaiter,
    NeedAllocPi(u32, TaskRef),
    WaitExiting(TaskRef),
    WaitFixup(Arc<FutexPiState>),
    Enqueued {
        ps: Arc<FutexPiState>,
        waiter: Arc<RtMutexWaiter>,
        chain: Option<(TaskRef, Arc<RtMutexWaiter>)>,
    },
}

/// Deferred drops collected while holding `hb.lock` so neither `TaskRef`
/// (`Task::drop`) nor the last `Arc<FutexPiState>` is ever dropped under the
/// hash-bucket spinlock.
#[derive(Default)]
struct PiDropTrash {
    stale: Option<(u32, TaskRef, Arc<FutexPiState>)>,
    owner: Option<TaskRef>,
    ps: Option<Arc<FutexPiState>>,
    d1: Option<Arc<FutexPiState>>,
    d2: Option<Arc<FutexPiState>>,
}

/// Ensure `FUTEX_WAITERS` is set on `*uaddr` under `hb.lock`.
fn set_waiters_bit_locked(uaddr: u64, uval: u32) -> KernelResult<Option<PiLockStep>> {
    use futex_op::FUTEX_WAITERS;
    if uval & FUTEX_WAITERS != 0 {
        return Ok(None);
    }
    match cmpxchg_user_u32_locked(uaddr, uval, uval | FUTEX_WAITERS) {
        Ok(cur) if cur == uval => Ok(None),
        Ok(_) => Ok(Some(PiLockStep::Retry)),
        Err(crate::uaccess::UaccessError::Fault | crate::uaccess::UaccessError::Again) => {
            Ok(Some(PiLockStep::NeedFault))
        }
        Err(e) => Err(e.into()),
    }
}

/// Before returning `ESRCH` for a missing or `EXITPIDONE` owner, re-read
/// `*uaddr` under `hb.lock` (Linux `handle_exit_race`): `exit_robust_list`
/// updates `*uaddr` without `hb.lock`, so a changed word means we must retry.
fn handle_exit_race(uaddr: u64, old_uval: u32) -> KernelResult<PiLockStep> {
    match get_value_locked(uaddr) {
        Ok(cur) if cur != old_uval => Ok(PiLockStep::Retry),
        Ok(_) => Err(KernelError::NoProcess),
        Err(_) => Ok(PiLockStep::NeedFault),
    }
}

/// Attach a waiter to an existing `FutexPiState` under `hb.lock` (Linux
/// `attach_to_pi_state`).
fn attach_to_pi_state(
    ps: Arc<FutexPiState>,
    uaddr: u64,
    uval: u32,
    owner_vpid: u32,
    prealloc_waiter: &mut Option<Arc<RtMutexWaiter>>,
) -> KernelResult<PiLockStep> {
    if !ps
        .pi_mutex
        .owner()
        .is_some_and(|o| crate::task::pid::vnr(o.tid()) == owner_vpid)
    {
        return Err(KernelError::InvalidArgument);
    }
    if let Some(step) = set_waiters_bit_locked(uaddr, uval)? {
        return Ok(step);
    }
    let Some(waiter) = prealloc_waiter.take() else {
        return Ok(PiLockStep::NeedWaiter);
    };
    let chain = ps.pi_mutex.enqueue_locked(&waiter)?;
    Ok(PiLockStep::Enqueued { ps, waiter, chain })
}

/// Resolve an uncontended owner by `owner_vpid` and attach a new
/// `FutexPiState` under `hb.lock` (Linux `attach_to_pi_owner`).
#[allow(clippy::too_many_arguments)]
fn attach_to_pi_owner(
    inner: &mut BucketInner,
    key: FutexKey,
    uaddr: u64,
    uval: u32,
    owner_vpid: u32,
    prealloc_ps: &mut Option<(u32, TaskRef, Arc<FutexPiState>)>,
    prealloc_waiter: &mut Option<Arc<RtMutexWaiter>>,
    trash: &mut PiDropTrash,
) -> KernelResult<PiLockStep> {
    let matches_prealloc = prealloc_ps.as_ref().is_some_and(|(vpid, owner, ps)| {
        *vpid == owner_vpid && ps.key == key && !owner.has_flag(crate::task::pf::EXITING)
    });
    if !matches_prealloc {
        // Move any stale preallocated `(owner, ps)` out to drop after `hb.lock`.
        trash.stale = prealloc_ps.take();
        enum Lookup {
            Missing,
            Kthread,
            ExitPiDone,
            Exiting(TaskRef),
            Live(TaskRef),
        }
        let lookup = {
            let rcu = crate::sync::rcu::read_lock();
            match crate::task::tasklist::vpid_task(u64::from(owner_vpid), &rcu) {
                None => Lookup::Missing,
                Some(o) if o.has_flag(crate::task::pf::KTHREAD) => Lookup::Kthread,
                Some(o) if o.has_flag(crate::task::pf::EXITPIDONE) => Lookup::ExitPiDone,
                Some(o) if o.has_flag(crate::task::pf::EXITING) => {
                    Lookup::Exiting(crate::task::tasklist::task_ref(o))
                }
                Some(o) => Lookup::Live(crate::task::tasklist::task_ref(o)),
            }
        };
        return match lookup {
            Lookup::Missing | Lookup::ExitPiDone => handle_exit_race(uaddr, uval),
            Lookup::Kthread => Err(KernelError::NotPermitted),
            Lookup::Exiting(o) => Ok(PiLockStep::WaitExiting(o)),
            Lookup::Live(o) => Ok(PiLockStep::NeedAllocPi(owner_vpid, o)),
        };
    }

    let Some(waiter) = prealloc_waiter.take() else {
        return Ok(PiLockStep::NeedWaiter);
    };
    let (_, owner, ps) = prealloc_ps
        .take()
        .expect("prealloc_ps verified present above");
    // Attach to owner under `owner.pi_lock` BEFORE setting `FUTEX_WAITERS`
    // in `*uaddr` and publishing `ps` to `inner.pi_states`: because we hold
    // `hb.lock`, any owner observing `FUTEX_WAITERS` and exiting immediately
    // sees `ps` on `owner.pi_state_list` and serializes on `hb.lock`.
    if !attach_pi_owner(&owner, &ps) {
        *prealloc_waiter = Some(waiter);
        trash.ps = Some(ps);
        if owner.has_flag(crate::task::pf::EXITPIDONE) {
            trash.owner = Some(owner);
            return handle_exit_race(uaddr, uval);
        }
        return Ok(PiLockStep::WaitExiting(owner));
    }
    // Never reuse a once-attached `FutexPiState`: if `set_waiters_bit_locked`
    // retries or faults, `owner` may concurrently have peeked `ps` in
    // `exit_pi_state_list`, so discard `ps` after releasing `hb.lock`.
    match set_waiters_bit_locked(uaddr, uval) {
        Ok(None) => {}
        Ok(Some(step)) => {
            trash.d1 = detach_pi_owner(&owner, &ps);
            trash.ps = Some(ps);
            trash.owner = Some(owner);
            *prealloc_waiter = Some(waiter);
            return Ok(step);
        }
        Err(e) => {
            trash.d1 = detach_pi_owner(&owner, &ps);
            trash.ps = Some(ps);
            trash.owner = Some(owner);
            return Err(e);
        }
    }
    inner.pi_states.push_back(ps.clone());
    match ps.pi_mutex.enqueue_locked(&waiter) {
        Ok(chain) => {
            trash.owner = Some(owner);
            Ok(PiLockStep::Enqueued { ps, waiter, chain })
        }
        Err(e) => {
            trash.d1 = detach_pi_hb(inner, &ps);
            trash.d2 = detach_pi_owner(&owner, &ps);
            trash.ps = Some(ps);
            trash.owner = Some(owner);
            Err(e)
        }
    }
}

/// One atomic attempt to acquire or enqueue on a PI futex under `hb.lock`
/// (Linux `futex_lock_pi_atomic`).
#[allow(clippy::too_many_arguments)]
fn futex_lock_pi_atomic(
    hb: &FutexHashBucket,
    key: FutexKey,
    uaddr: u64,
    my_vpid: u32,
    trylock: bool,
    prealloc_ps: &mut Option<(u32, TaskRef, Arc<FutexPiState>)>,
    prealloc_waiter: &mut Option<Arc<RtMutexWaiter>>,
) -> KernelResult<PiLockStep> {
    use futex_op::*;

    // Declared BEFORE `hb.waiters.lock()` so any deferred drops run AFTER
    // `hb.lock` is released.
    let mut trash = PiDropTrash::default();
    let mut inner = hb.waiters.lock();
    let Ok(uval) = get_value_locked(uaddr) else {
        return Ok(PiLockStep::NeedFault);
    };

    // Check for an in-flight `exit_pi_state_list` owner-died handoff BEFORE
    // inspecting `owner_vpid` (which `exit_robust_list` may have cleared to 0
    // or left at the dead owner's TID until the new owner writes `*uaddr`).
    let existing_ps = inner.pi_states.find_arc(|p| p.key == key);
    if let Some(ref ps) = existing_ps
        && ps.owner_died_fixup.load(Ordering::Acquire)
    {
        if trylock {
            return Err(KernelError::WouldBlock);
        }
        return Ok(PiLockStep::WaitFixup(ps.clone()));
    }

    let owner_vpid = uval & FUTEX_TID_MASK;
    if owner_vpid == my_vpid {
        return Err(KernelError::Deadlock);
    }

    if owner_vpid == 0 {
        if existing_ps.is_some() {
            return Err(KernelError::InvalidArgument);
        }
        let newval = (uval & FUTEX_OWNER_DIED) | my_vpid;
        return match cmpxchg_user_u32_locked(uaddr, uval, newval) {
            Ok(cur) if cur == uval => Ok(PiLockStep::Acquired),
            Ok(_) => Ok(PiLockStep::Retry),
            Err(crate::uaccess::UaccessError::Fault | crate::uaccess::UaccessError::Again) => {
                Ok(PiLockStep::NeedFault)
            }
            Err(e) => Err(e.into()),
        };
    }

    if trylock {
        return Err(KernelError::WouldBlock);
    }

    if let Some(ps) = existing_ps {
        attach_to_pi_state(ps, uaddr, uval, owner_vpid, prealloc_waiter)
    } else {
        attach_to_pi_owner(
            &mut inner,
            key,
            uaddr,
            uval,
            owner_vpid,
            prealloc_ps,
            prealloc_waiter,
            &mut trash,
        )
    }
}

/// Complete Stage 2 PI chain boost, sleep, and wake/cancel cleanup for an
/// enqueued PI futex waiter (called with NO `hb.lock` held).
#[allow(clippy::too_many_arguments)]
fn futex_lock_pi_wait(
    me: &Task,
    my_vpid: u32,
    hb: &FutexHashBucket,
    uaddr: u64,
    ps: Arc<FutexPiState>,
    waiter: Arc<RtMutexWaiter>,
    chain: Option<(TaskRef, Arc<RtMutexWaiter>)>,
    deadline_ns: Option<u64>,
    realtime: bool,
) -> KernelResult<()> {
    if let Some((owner, next_lock)) = chain
        && let Err(e) = ps
            .pi_mutex
            .finish_enqueue_chain(owner, next_lock, &waiter, true)
    {
        let (handed, to_walk, drop1, drop2) = {
            let mut inner = hb.waiters.lock();
            match ps.pi_mutex.remove_waiter_locked(&waiter) {
                None => (true, None, None, None),
                Some(to_walk) => {
                    let cur_owner = ps.pi_mutex.owner();
                    let (d1, d2) =
                        cleanup_empty_pi_state(&mut inner, &ps, uaddr, cur_owner.as_deref());
                    (false, to_walk, d1, d2)
                }
            }
        };
        drop(drop1);
        drop(drop2);
        if let Some((o, nl)) = to_walk {
            RtMutex::finish_deboost_chain(o, nl);
        }
        if handed {
            finish_owner_died_fixup(me, &ps, hb, uaddr, my_vpid);
            return Ok(());
        }
        return Err(e);
    }

    let why = RtMutex::sleep_waiter(&waiter, deadline_ns, realtime, SleepState::Interruptible);

    let (removed, to_walk, drop1, drop2) = {
        let mut inner = hb.waiters.lock();
        match ps.pi_mutex.remove_waiter_locked(&waiter) {
            None => (false, None, None, None),
            Some(to_walk) => {
                let cur_owner = ps.pi_mutex.owner();
                let (d1, d2) = cleanup_empty_pi_state(&mut inner, &ps, uaddr, cur_owner.as_deref());
                (true, to_walk, d1, d2)
            }
        }
    };
    drop(drop1);
    drop(drop2);
    if let Some((o, nl)) = to_walk {
        RtMutex::finish_deboost_chain(o, nl);
    }

    if !removed {
        finish_owner_died_fixup(me, &ps, hb, uaddr, my_vpid);
        return Ok(());
    }

    // Linux `futex_lock_pi` converts signal interruption to `ERESTARTNOINTR`
    // so userspace never observes `EINTR` (absolute deadline makes restart safe).
    match why {
        WakeReason::Woken => Ok(()),
        WakeReason::Timeout => Err(KernelError::TimedOut),
        WakeReason::Signal => Err(KernelError::RestartNoIntr),
    }
}

/// Acquire a PI futex (`FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`, `FUTEX_TRYLOCK_PI`).
fn futex_lock_pi(
    uaddr: u64,
    deadline_ns: Option<u64>,
    realtime: bool,
    trylock: bool,
    is_private: bool,
) -> KernelResult<()> {
    if !uaddr.is_multiple_of(4) {
        return Err(KernelError::InvalidArgument);
    }
    // Pre-fault `uaddr` writable BEFORE computing the key so any MAP_PRIVATE
    // file CoW happens first and `key` matches the final page mapping.
    fault_in_user_writeable(uaddr)?;
    let mut key = make_key(uaddr, is_private)?;

    let me = crate::task::current::current();
    let me_ref = crate::task::tasklist::task_ref(&me);
    let my_vpid = crate::task::pid::vnr(me.tid());

    let mut prealloc_waiter: Option<Arc<RtMutexWaiter>> = None;
    let mut prealloc_ps: Option<(u32, TaskRef, Arc<FutexPiState>)> = None;

    loop {
        let hb = futex_bucket(&key);
        let step = futex_lock_pi_atomic(
            hb,
            key,
            uaddr,
            my_vpid,
            trylock,
            &mut prealloc_ps,
            &mut prealloc_waiter,
        )?;

        match step {
            PiLockStep::Acquired => return Ok(()),
            PiLockStep::Retry => continue,
            PiLockStep::NeedFault => {
                fault_in_user_writeable(uaddr)?;
                key = make_key(uaddr, is_private)?;
            }
            PiLockStep::NeedWaiter => {
                prealloc_waiter = Some(RtMutexWaiter::try_new_unbound(me_ref.clone())?);
            }
            PiLockStep::NeedAllocPi(vpid, owner) => {
                let ps = FutexPiState::try_new(key, owner.clone())?;
                prealloc_ps = Some((vpid, owner, ps));
                if prealloc_waiter.is_none() {
                    prealloc_waiter = Some(RtMutexWaiter::try_new_unbound(me_ref.clone())?);
                }
            }
            PiLockStep::WaitExiting(owner) => wait_for_owner_exiting(&owner)?,
            PiLockStep::WaitFixup(ps) => wait_for_owner_died_fixup(&ps)?,
            PiLockStep::Enqueued { ps, waiter, chain } => {
                return futex_lock_pi_wait(
                    &me,
                    my_vpid,
                    hb,
                    uaddr,
                    ps,
                    waiter,
                    chain,
                    deadline_ns,
                    realtime,
                );
            }
        }
    }
}

/// Unlock a PI futex (`FUTEX_UNLOCK_PI`): verifies ownership, updates `*uaddr`
/// while holding `RtMutex.wait_lock` continuously through `hand_off_locked`
/// (matching Linux `wake_futex_pi`), and wakes the new highest-priority owner.
fn futex_unlock_pi(uaddr: u64, is_private: bool) -> KernelResult<()> {
    use futex_op::*;

    enum UnlockAbort {
        CasRace,
        Fault,
        Error(KernelError),
    }

    if !uaddr.is_multiple_of(4) {
        return Err(KernelError::InvalidArgument);
    }
    fault_in_user_writeable(uaddr)?;
    let mut key = make_key(uaddr, is_private)?;

    let me = crate::task::current::current();
    let my_vpid = crate::task::pid::vnr(me.tid());

    loop {
        let hb = futex_bucket(&key);
        let (done, wake_task, drop1, drop2, retry_fault) = {
            let mut inner = hb.waiters.lock();
            let Ok(uval) = get_value_locked(uaddr) else {
                drop(inner);
                fault_in_user_writeable(uaddr)?;
                key = make_key(uaddr, is_private)?;
                continue;
            };
            if (uval & FUTEX_TID_MASK) != my_vpid {
                return Err(KernelError::NotPermitted);
            }

            if let Some(ps) = inner.pi_states.find_arc(|p| p.key == key) {
                let res = ps.pi_mutex.unlock_with(&me, |next| {
                    let newval = match next {
                        Some((t, has_more)) => {
                            crate::task::pid::vnr(t.tid())
                                | if has_more { FUTEX_WAITERS } else { 0 }
                        }
                        None => 0,
                    };
                    match cmpxchg_user_u32_locked(uaddr, uval, newval) {
                        Ok(cur) if cur == uval => Ok(()),
                        Ok(_) => Err(UnlockAbort::CasRace),
                        Err(
                            crate::uaccess::UaccessError::Fault
                            | crate::uaccess::UaccessError::Again,
                        ) => Err(UnlockAbort::Fault),
                        Err(e) => Err(UnlockAbort::Error(e.into())),
                    }
                });
                match res {
                    Ok(UnlockResult::NotOwner) => return Err(KernelError::NotPermitted),
                    Ok(UnlockResult::HandedTo {
                        new_owner,
                        has_more_waiters,
                    }) => {
                        let old_ref = detach_pi_owner(&me, &ps);
                        let hb_ref = if has_more_waiters {
                            let _ = attach_pi_owner(&new_owner, &ps);
                            None
                        } else {
                            detach_pi_hb(&mut inner, &ps)
                        };
                        (true, Some(new_owner), old_ref, hb_ref, false)
                    }
                    Ok(UnlockResult::Unlocked) => {
                        let old_ref = detach_pi_owner(&me, &ps);
                        let hb_ref = detach_pi_hb(&mut inner, &ps);
                        (true, None, old_ref, hb_ref, false)
                    }
                    Err(UnlockAbort::CasRace) => (false, None, None, None, false),
                    Err(UnlockAbort::Fault) => (false, None, None, None, true),
                    Err(UnlockAbort::Error(e)) => return Err(e),
                }
            } else {
                // No kernel PI state (uncontended unlock via syscall).
                match cmpxchg_user_u32_locked(uaddr, uval, 0) {
                    Ok(cur) if cur == uval => (true, None, None, None, false),
                    Ok(_) => (false, None, None, None, false),
                    Err(
                        crate::uaccess::UaccessError::Fault | crate::uaccess::UaccessError::Again,
                    ) => (false, None, None, None, true),
                    Err(e) => return Err(e.into()),
                }
            }
        };
        drop(drop1);
        drop(drop2);
        if done {
            if let Some(t) = wake_task {
                let _ = crate::task::sched::try_to_wake_up(&t, crate::task::sched::WakeMode::Any);
            }
            return Ok(());
        }
        if retry_fault {
            if crate::signal::fatal_signal_pending() {
                return Err(KernelError::Interrupted);
            }
            fault_in_user_writeable(uaddr)?;
            key = make_key(uaddr, is_private)?;
            continue;
        }
        crate::task::sched::cond_resched();
    }
}

/// Release all contended PI futexes still owned by exiting task `me` (Linux
/// `exit_pi_state_list`), handing each to its highest-priority waiter and
/// marking `owner_died_fixup` so the new owner updates `*uaddr` with
/// `FUTEX_OWNER_DIED` in its own address space (never dereferencing another
/// process's VA).
pub fn exit_pi_state_list(me: &crate::task::Task) {
    loop {
        // Peek one owned `FutexPiState` under `me.pi_lock`; once empty, mark
        // `pi.exited = true` before dropping `me.pi_lock` so no concurrent
        // contender can attach a new `FutexPiState` after exit drains.
        let ps = {
            let mut pi = me.pi_lock.lock();
            match pi.pi_state_list.find_arc(|_| true) {
                Some(ps) => ps,
                None => {
                    pi.exited = true;
                    break;
                }
            }
        };

        let hb = futex_bucket(&ps.key);
        let (wake_task, wake_fixup, drop1, drop2) = {
            let mut inner = hb.waiters.lock();
            match ps.pi_mutex.unlock_on_exit(me) {
                UnlockResult::NotOwner => {
                    let old_ref = detach_pi_owner(me, &ps);
                    (None, false, old_ref, None)
                }
                UnlockResult::HandedTo { new_owner, .. } => {
                    let old_ref = detach_pi_owner(me, &ps);
                    // Keep `ps` on `inner.pi_states` and `new_owner.pi_state_list`
                    // until `new_owner` applies `finish_owner_died_fixup` using
                    // its own `uaddr` under `hb.lock`.
                    let _ = attach_pi_owner(&new_owner, &ps);
                    ps.owner_died_fixup.store(true, Ordering::Release);
                    (Some(new_owner), false, old_ref, None)
                }
                UnlockResult::Unlocked => {
                    let had_fixup = ps.owner_died_fixup.swap(false, Ordering::AcqRel);
                    let old_ref = detach_pi_owner(me, &ps);
                    let hb_ref = detach_pi_hb(&mut inner, &ps);
                    (None, had_fixup, old_ref, hb_ref)
                }
            }
        };
        drop(drop1);
        drop(drop2);
        if wake_fixup {
            PI_WAIT_WQ.wake_all();
        }
        if let Some(t) = wake_task {
            let _ = crate::task::sched::try_to_wake_up(&t, crate::task::sched::WakeMode::Any);
        }
    }
}

// Robust Futex Syscalls

/// Set the robust list head for the current task; EINVAL unless `len`
/// is the size of struct robust_list_head
pub fn sys_set_robust_list(head: UserPtr<RobustListHead>, len: u64) -> KernelResult<()> {
    if len as usize != RobustListHead::SIZE {
        return Err(KernelError::InvalidArgument);
    }

    crate::task::current::current().set_robust_list(head.addr());
    Ok(())
}

/// Get the robust list head of `pid` (0 for caller; another task requires
/// `PTRACE_MODE_READ_REALCREDS` via `ptrace::may_access_task`, matching
/// Linux `sys_get_robust_list`) and store head and length into user space.
pub fn sys_get_robust_list(
    pid: i32,
    head_ptr: UserPtr<u64>,
    len_ptr: UserPtr<u64>,
) -> KernelResult<()> {
    if pid < 0 {
        return Err(KernelError::NoProcess);
    }
    let me = crate::task::current::current();
    let head = if pid == 0 || pid as Tid == u64::from(crate::task::pid::vnr(me.tid())) {
        me.robust_list()
    } else {
        let target = {
            let rcu = crate::sync::rcu::read_lock();
            crate::task::tasklist::vpid_task(pid as u64, &rcu)
                .map(crate::task::tasklist::task_ref)
                .ok_or(KernelError::NoProcess)?
        };
        if !crate::task::ptrace::may_access_task(&target, false) {
            return Err(KernelError::NotPermitted);
        }
        target.robust_list()
    };

    // Write head pointer and length to user memory
    if !head_ptr.is_null() {
        head_ptr.write(&head)?;
    }
    if !len_ptr.is_null() {
        len_ptr.write(&(RobustListHead::SIZE as u64))?;
    }
    Ok(())
}

/// Walk the exiting task `me`'s robust list in user memory: each futex
/// it still holds is marked FUTEX_OWNER_DIED and one waiter woken
pub fn exit_robust_list(me: &crate::task::Task) {
    let tid = me.tid();
    // Atomically get and clear the robust list for this task
    let Some(head_addr) = me.take_robust_list() else {
        // No robust list registered
        return;
    };

    // The robust list head, read whole (Linux fetch_robust_entry and
    // get_user of each field, from one checked struct address)
    let Ok(head) = crate::uaccess::copy_val_from_user::<RobustListHead>(head_addr) else {
        return;
    };
    let (list_ptr, futex_offset, pending_ptr) =
        (head.list, head.futex_offset, head.list_op_pending);

    // Linux exit_robust_list: bit 0 of an entry marks a PI futex; the
    // pending op (a lock being taken or released) is handled last
    let (pending, pending_pi) = (pending_ptr & !1, pending_ptr & 1 != 0);
    let mut uentry = list_ptr;
    let mut count = 0;
    while uentry & !1 != head_addr && count < ROBUST_LIST_LIMIT {
        let entry = uentry & !1;
        let Ok(next) = read_user_u64(entry) else {
            break;
        };
        if entry != pending {
            handle_futex_death(entry, futex_offset, tid, uentry & 1 != 0, false);
        }
        uentry = next;
        count += 1;
    }
    if pending != 0 {
        handle_futex_death(pending, futex_offset, tid, pending_pi, true);
    }
}

/// A robust futex of an exiting task (Linux handle_futex_death).
///
/// - Pending op on a word another task (or none) owns: a non-PI op wakes
///   one waiter, leaving the word alone, if the word has no owner or no
///   FUTEX_WAITERS (Linux 7.2+). The task may have died after unlocking
///   but before waking, or after being woken but before taking the lock
///   while a third task took the word without marking waiters.
/// - Otherwise, if the task owns the word, it is marked
///   OWNER_DIED (WAITERS kept, the TID cleared so a reused TID is not
///   taken for the owner) by a cmpxchg against the value read. A waiter
///   setting WAITERS meanwhile makes it read and try again, so that bit
///   is never lost. Then, for a non-PI futex with waiters, one waiter is
///   woken (contended PI futexes were already handed off by
///   `exit_pi_state_list`).
///
/// The word is in shared memory as often as not: keys are shared. A
/// fault the handler cannot resolve leaves the futex alone (Linux gives
/// up when fault_in_user_writeable fails).
fn handle_futex_death(entry: u64, futex_offset: i64, tid: Tid, pi: bool, pending_op: bool) {
    let futex_addr = entry.wrapping_add_signed(futex_offset);
    if !futex_addr.is_multiple_of(4) {
        return;
    }
    let any = futex_op::FUTEX_BITSET_MATCH_ANY;
    let uval = loop {
        let Ok(uval) = read_user_u32(futex_addr) else {
            return;
        };
        // The word holds the owner's tid as it numbers itself (Linux
        // handle_futex_death: task_pid_vnr(curr))
        let owner = uval & futex_op::FUTEX_TID_MASK;
        if owner != crate::task::pid::vnr(tid) {
            let waiters = uval & futex_op::FUTEX_WAITERS != 0;
            if pending_op && !pi && (owner == 0 || !waiters) {
                let _ = futex_wake(futex_addr, 1, any, false);
            }
            return;
        }
        let mval = (uval & futex_op::FUTEX_WAITERS) | futex_op::FUTEX_OWNER_DIED;
        match crate::uaccess::cmpxchg_user_u32(futex_addr, uval, mval) {
            Ok(nval) if nval == uval => break uval,
            Ok(_) => {}
            Err(crate::uaccess::UaccessError::Again) => crate::task::sched::cond_resched(),
            Err(_) => return,
        }
    };
    if !pi && uval & futex_op::FUTEX_WAITERS != 0 {
        let _ = futex_wake(futex_addr, 1, any, false);
    }
}

// Syscall Entry Point

/// Linux futex syscall entry point
///
/// `futex_op` is the operation with its flags; `val`, `timeout_or_val2`
/// (a timeout pointer, or a second count for the requeue operations),
/// `uaddr2` and `val3` (a bitset or a compare value) mean what the
/// operation says. FUTEX_WAIT returns 0 when woken, FUTEX_WAKE the
/// number of waiters woken, FUTEX_REQUEUE the number woken plus
/// requeued.
pub fn sys_futex(
    uaddr: UserPtr<u32>,
    futex_op: u32,
    val: u32,
    timeout_or_val2: u64,
    uaddr2: UserPtr<u32>,
    val3: u32,
) -> KernelResult<i32> {
    use futex_op::*;

    let op = futex_op & FUTEX_CMD_MASK;
    let is_private = (futex_op & FUTEX_PRIVATE_FLAG) != 0;
    let use_realtime = (futex_op & FUTEX_CLOCK_REALTIME) != 0;
    let (uaddr, uaddr2) = (uaddr.addr(), uaddr2.addr());
    // A timeout pointer for the waits, a count for the requeues
    let timeout = UserPtr::<LinuxTimespec>::new(timeout_or_val2);
    // A wait's timeout is read first (Linux sys_futex): relative and on
    // CLOCK_MONOTONIC for FUTEX_WAIT, absolute for FUTEX_WAIT_BITSET /
    // FUTEX_LOCK_PI (CLOCK_REALTIME) / FUTEX_LOCK_PI2 (CLOCK_MONOTONIC unless
    // FUTEX_CLOCK_REALTIME).
    if use_realtime && !matches!(op, FUTEX_WAIT_BITSET | FUTEX_LOCK_PI2) {
        return Err(KernelError::NotImplemented);
    }
    let deadline = match op {
        FUTEX_WAIT => read_user_timeout(timeout, false, false)?,
        FUTEX_WAIT_BITSET | FUTEX_LOCK_PI2 => read_user_timeout(timeout, true, use_realtime)?,
        FUTEX_LOCK_PI => read_user_timeout(timeout, true, true)?,
        _ => None,
    };

    match op {
        FUTEX_WAIT => {
            futex_wait(
                uaddr,
                val,
                deadline,
                false,
                FUTEX_BITSET_MATCH_ANY,
                is_private,
            )?;
            Ok(0)
        }

        FUTEX_WAKE => futex_wake(uaddr, val as i32, FUTEX_BITSET_MATCH_ANY, is_private),

        FUTEX_WAIT_BITSET => {
            if val3 == 0 {
                return Err(KernelError::InvalidArgument);
            }
            futex_wait(uaddr, val, deadline, use_realtime, val3, is_private)?;
            Ok(0)
        }

        FUTEX_WAKE_BITSET => {
            if val3 == 0 {
                return Err(KernelError::InvalidArgument);
            }
            futex_wake(uaddr, val as i32, val3, is_private)
        }

        FUTEX_REQUEUE => {
            let nr_requeue = timeout_or_val2 as i32;
            futex_requeue(uaddr, uaddr2, val as i32, nr_requeue, None, is_private)
        }

        FUTEX_CMP_REQUEUE => {
            let nr_requeue = timeout_or_val2 as i32;
            futex_requeue(
                uaddr,
                uaddr2,
                val as i32,
                nr_requeue,
                Some(val3),
                is_private,
            )
        }

        FUTEX_WAKE_OP => {
            let nr_wake2 = timeout_or_val2 as i32;
            futex_wake_op(uaddr, uaddr2, val as i32, nr_wake2, val3, is_private)
        }

        FUTEX_LOCK_PI => {
            futex_lock_pi(uaddr, deadline, true, false, is_private)?;
            Ok(0)
        }

        FUTEX_LOCK_PI2 => {
            futex_lock_pi(uaddr, deadline, use_realtime, false, is_private)?;
            Ok(0)
        }

        FUTEX_TRYLOCK_PI => {
            futex_lock_pi(uaddr, None, false, true, is_private)?;
            Ok(0)
        }

        FUTEX_UNLOCK_PI => {
            futex_unlock_pi(uaddr, is_private)?;
            Ok(0)
        }

        _ => Err(KernelError::NotImplemented),
    }
}

// Futex Waitv (Linux 5.16+)

/// Maximum number of futexes in a single futex_waitv call
const FUTEX_WAITV_MAX: usize = 128;

/// FUTEX2 flags
mod futex2 {
    pub const SIZE_U32: u32 = 0x02;
    pub const SIZE_MASK: u32 = 0x03;
    /// The word is followed by a node word
    pub const NUMA: u32 = 0x04;
    /// An unset node word takes the memory policy's node
    pub const MPOL: u32 = 0x08;
    pub const PRIVATE: u32 = 128;
    /// Linux FUTEX2_VALID_MASK
    pub const VALID_MASK: u32 = SIZE_MASK | NUMA | MPOL | PRIVATE;
}

/// FUTEX_NO_NODE: a node word not yet set
const FUTEX_NO_NODE: u32 = u32::MAX;

/// struct futex_waitv from userspace
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UserFutexWaitv {
    val: u64,
    uaddr: u64,
    flags: u32,
    __reserved: u32,
}
crate::pod!(UserFutexWaitv {
    val,
    uaddr,
    flags,
    __reserved
});

/// Kernel-side futex_waitv entry with additional tracking state
struct FutexWaitvEntry {
    /// Expected value
    val: u32,
    /// User address
    uaddr: u64,
    /// FUTEX2_* flags
    flags: u32,
}

/// Linux futex_waitv syscall entry point
///
/// Wait on 1 to 128 futexes at once (`flags` must be 0) until one is
/// woken, the absolute timeout on `clockid` (CLOCK_MONOTONIC or
/// CLOCK_REALTIME) passes (ETIMEDOUT), or a signal arrives. Returns the
/// index of a woken futex (a hint: others may have been woken too);
/// EAGAIN if a word did not hold its expected value at setup.
pub fn sys_futex_waitv(
    waiters: UserPtr<UserFutexWaitv>,
    nr_futexes: u32,
    flags: u32,
    timeout_ptr: UserPtr<LinuxTimespec>,
    clockid: i32,
) -> KernelResult<i32> {
    // Syscall flags must be 0
    if flags != 0 {
        return Err(KernelError::InvalidArgument);
    }

    // Validate nr_futexes is in range [1, 128]
    if nr_futexes == 0 || nr_futexes as usize > FUTEX_WAITV_MAX {
        return Err(KernelError::InvalidArgument);
    }

    // Validate waiters pointer
    if waiters.is_null() {
        return Err(KernelError::InvalidArgument);
    }

    // The clock is read only with a timeout (Linux sys_futex_waitv:
    // futex2_setup_timeout); the timeout is absolute
    use crate::time::uapi::{CLOCK_MONOTONIC, CLOCK_REALTIME};
    let timed = !timeout_ptr.is_null();
    if timed && clockid != CLOCK_REALTIME && clockid != CLOCK_MONOTONIC {
        return Err(KernelError::InvalidArgument);
    }
    let use_realtime = timed && clockid == CLOCK_REALTIME;
    let timeout_ns = read_user_timeout(timeout_ptr, true, use_realtime)?;

    // Copy and validate waiters from userspace
    let mut entries: Vec<FutexWaitvEntry> = Vec::with_capacity(nr_futexes as usize);

    for i in 0..nr_futexes {
        // Each struct futex_waitv read whole; an array running past the
        // top of the address space is EFAULT
        let Some(w) = waiters.offset(i as usize).and_then(|p| p.read().ok()) else {
            return Err(KernelError::BadAddress);
        };
        let (val, uaddr, flags_field, reserved) = (w.val, w.uaddr, w.flags, w.__reserved);

        // Reserved field must be 0
        if reserved != 0 {
            return Err(KernelError::InvalidArgument);
        }

        // Linux futex_flags_valid: only 32-bit futexes
        if (flags_field & !futex2::VALID_MASK) != 0
            || flags_field & futex2::SIZE_MASK != futex2::SIZE_U32
        {
            return Err(KernelError::InvalidArgument);
        }
        // Linux futex_validate_input: the value fits the word
        let Ok(val) = u32::try_from(val) else {
            return Err(KernelError::InvalidArgument);
        };

        entries.push(FutexWaitvEntry {
            val,
            uaddr,
            flags: flags_field,
        });
    }

    // Call the main wait logic
    futex_wait_multiple(&entries, timeout_ns, use_realtime)
}

/// The node word of a FUTEX2_NUMA futex (Linux get_futex_key): the
/// pair is 8-byte aligned, a set node must exist, and an unset one
/// (FUTEX_NO_NODE) is written with the policy's node (FUTEX2_MPOL) or
/// this CPU's. hk hashes futexes in one table, so the node picks no
/// bucket; only the word is observable.
fn futex_node(uaddr: u64, flags: u32) -> KernelResult<()> {
    if flags & futex2::NUMA == 0 {
        return Ok(());
    }
    if !uaddr.is_multiple_of(8) {
        return Err(KernelError::InvalidArgument);
    }
    let naddr = uaddr + 4;
    let mut node = get_user::<u32>(naddr)?;
    if node != FUTEX_NO_NODE {
        return match crate::mm::alloc::numa::node_is_online(node) {
            true => Ok(()),
            false => Err(KernelError::InvalidArgument),
        };
    }
    if flags & futex2::MPOL != 0 {
        node = futex_mpol(uaddr)?;
    }
    if node == FUTEX_NO_NODE {
        node = crate::mm::alloc::numa::current_cpu_node();
    }
    Ok(crate::uaccess::put_user::<u32>(naddr, node)?)
}

/// The node of the VMA policy at `uaddr` (Linux __futex_key_to_node):
/// MPOL_PREFERRED's node; MPOL_BIND and MPOL_PREFERRED_MANY name one
/// only by a home node, which hk does not keep
fn futex_mpol(uaddr: u64) -> KernelResult<u32> {
    use crate::mm::vma::mempolicy::MPOL_PREFERRED;
    let mm = crate::task::current::current()
        .mm()
        .ok_or(KernelError::BadAddress)?;
    let map = mm.mmap_read();
    let pol = map.find_vma(uaddr).and_then(crate::mm::Vma::mempolicy);
    Ok(match pol {
        Some(p) if p.mode == MPOL_PREFERRED && p.nodes != 0 => p.nodes.trailing_zeros(),
        _ => FUTEX_NO_NODE,
    })
}

/// Wait on multiple futexes - returns index of woken futex or error
///
/// Linux futex_wait_multiple: queue an entry on every futex whose word
/// still holds its value, sleep until a waker dequeues one (or a signal
/// or the deadline), then dequeue the rest. The entries live in one
/// boxed slice, never moved while queued (dropping it dequeues them).
fn futex_wait_multiple(
    entries: &[FutexWaitvEntry],
    timeout_ns: Option<u64>,
    use_realtime: bool,
) -> KernelResult<i32> {
    // Linux futex_wait_multiple_setup: every key first, then fault
    // every word in (a real EFAULT is reported here); they are read
    // again under the bucket locks with faults disabled
    let keys: KernelResult<Vec<FutexKey>> = entries
        .iter()
        .map(|e| {
            futex_node(e.uaddr, e.flags)?;
            make_key(e.uaddr, e.flags & futex2::PRIVATE != 0)
        })
        .collect();
    let keys = keys?;
    for entry in entries {
        read_user_u32(entry.uaddr)?;
    }

    loop {
        let qs: alloc::boxed::Box<[FutexQ]> = keys
            .iter()
            .map(|&k| FutexQ::new(k, futex_op::FUTEX_BITSET_MATCH_ANY))
            .collect();
        // SAFETY: the slice is not moved until dropped (Drop dequeues)
        let pinned = |i: usize| unsafe { Pin::new_unchecked(&qs[i]) };

        // Queue on each futex in turn; on a value mismatch or fault, unqueue
        // those already queued and return the index of any already-consumed
        // wakeup instead of discarding it.
        for (i, e) in entries.iter().enumerate() {
            let bucket = futex_bucket(&qs[i].key());
            if let Err(err) = queue_if(bucket, pinned(i), e.uaddr, e.val) {
                let mut woken_index: i32 = -1;
                for (j, q) in qs[..i].iter().enumerate() {
                    if !q.unqueue() && woken_index < 0 {
                        woken_index = j as i32;
                    }
                }
                if woken_index >= 0 {
                    return Ok(woken_index);
                }
                return Err(err);
            }
        }

        let why = sleep_until_woken(
            || qs.iter().any(|q| !q.queued()),
            timeout_ns,
            HrClock::from_realtime(use_realtime),
            SleepState::Interruptible,
        );

        // Dequeue from the futexes nobody woke us from; the first one a
        // waker dequeued is the result
        let mut woken_index: i32 = -1;
        for (i, q) in qs.iter().enumerate() {
            if !q.unqueue() && woken_index < 0 {
                woken_index = i as i32;
            }
        }

        if woken_index >= 0 {
            return Ok(woken_index);
        }
        match why {
            WakeReason::Timeout => return Err(KernelError::TimedOut),
            WakeReason::Signal => return Err(KernelError::RestartSys),
            WakeReason::Woken => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::KTIME_MAX;
    use crate::uaccess::UserMem;
    use crate::util::pod::IntoBytes;

    #[test]
    fn futex_timeout_rejects_negative_tv_sec_and_bad_nsec() {
        for absolute in [false, true] {
            for realtime in [false, true] {
                // Regression test: negative tv_sec MUST return EINVAL (never cast to u64!)
                for bad_sec in [-1, -42, i64::MIN] {
                    let bad = LinuxTimespec {
                        tv_sec: bad_sec,
                        tv_nsec: 0,
                    };
                    assert_eq!(
                        parse_futex_timeout(bad, absolute, realtime),
                        Err(KernelError::InvalidArgument)
                    );
                    let mem = UserMem::with(bad.as_bytes(), 0);
                    assert_eq!(
                        read_user_timeout(UserPtr::new(mem.addr()), absolute, realtime),
                        Err(KernelError::InvalidArgument)
                    );
                }

                // Negative or >= 1e9 tv_nsec MUST return EINVAL
                for bad_nsec in [-1, i64::MIN, crate::time::uapi::NSEC_PER_SEC, i64::MAX] {
                    let bad = LinuxTimespec {
                        tv_sec: 0,
                        tv_nsec: bad_nsec,
                    };
                    assert_eq!(
                        parse_futex_timeout(bad, absolute, realtime),
                        Err(KernelError::InvalidArgument)
                    );
                }
            }
        }
    }

    #[test]
    fn futex_timeout_valid_and_clamping() {
        assert_eq!(read_user_timeout(UserPtr::new(0), false, false), Ok(None));
        assert_eq!(read_user_timeout(UserPtr::new(0), true, true), Ok(None));

        let ts = LinuxTimespec {
            tv_sec: 5,
            tv_nsec: 250_000_000,
        };
        assert_eq!(parse_futex_timeout(ts, true, false), Ok(5_250_000_000));
        let mem = UserMem::with(ts.as_bytes(), 0);
        assert_eq!(
            read_user_timeout(UserPtr::new(mem.addr()), true, false),
            Ok(Some(5_250_000_000))
        );

        let rel = parse_futex_timeout(ts, false, false).expect("valid relative timeout");
        assert!(rel >= 5_250_000_000);

        // Overflow clamps to KTIME_MAX
        let huge = LinuxTimespec {
            tv_sec: i64::MAX,
            tv_nsec: 999_999_999,
        };
        assert_eq!(parse_futex_timeout(huge, true, false), Ok(KTIME_MAX));
        assert_eq!(parse_futex_timeout(huge, false, false), Ok(KTIME_MAX));
    }

    #[test]
    fn wake_op_decode_apply_and_cmp() {
        use futex_op::*;
        let encode = |op: u32, oparg: i32, cmp: u32, cmparg: i32| -> u32 {
            ((op & 0x0f) << 28)
                | ((cmp & 0x0f) << 24)
                | (((oparg as u32) & 0x0fff) << 12)
                | ((cmparg as u32) & 0x0fff)
        };

        let add_neg = WakeOp::decode(encode(FUTEX_OP_ADD, -3, FUTEX_OP_CMP_LT, -1)).unwrap();
        assert_eq!(add_neg.apply(10), 7);
        assert!(add_neg.matches((-2i32) as u32));
        assert!(!add_neg.matches((-1i32) as u32));

        let shifted = WakeOp::decode(encode(
            FUTEX_OP_OR | FUTEX_OP_OPARG_SHIFT,
            5,
            FUTEX_OP_CMP_EQ,
            0,
        ))
        .unwrap();
        assert_eq!(shifted.apply(1), 1 | (1 << 5));
        assert!(shifted.matches(0));
        assert!(!shifted.matches(1));

        // Out-of-range shift oparg masks to 5 bits (Linux `oparg &= 31`);
        // unknown op/cmp returns ENOSYS.
        let shift_wrap = WakeOp::decode(encode(FUTEX_OP_OR | FUTEX_OP_OPARG_SHIFT, 32, 0, 0))
            .expect("shift 32 masks to 0");
        assert_eq!(shift_wrap.apply(0), 1);
        let shift_neg = WakeOp::decode(encode(FUTEX_OP_OR | FUTEX_OP_OPARG_SHIFT, -1, 0, 0))
            .expect("shift -1 masks to 31");
        assert_eq!(shift_neg.apply(0), 1u32 << 31);
        assert_eq!(
            WakeOp::decode(encode(7, 0, FUTEX_OP_CMP_EQ, 0)),
            Err(KernelError::NotImplemented)
        );
        assert_eq!(
            WakeOp::decode(encode(FUTEX_OP_SET, 0, 6, 0)),
            Err(KernelError::NotImplemented)
        );
    }
}
