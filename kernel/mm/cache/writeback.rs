//! Per-device writeback (Linux mm/backing-dev.c, the flusher of
//! fs/fs-writeback.c)
//!
//! Each disk has a [`BdiWriteback`] (Linux bdi_writeback): the dirty
//! inodes of the filesystems on it and of its block devices' caches
//! (`b_dirty`, `b_io`, `b_more_io`: `fs_writeback`), and a delayed work item on
//! `BDI_WORKQUEUE` that writes them back about every 5 seconds (Linux
//! dirty_writeback_centisecs 500): what became dirty over 30 seconds
//! before (dirty_expire_centisecs 3000; everything past the background
//! limit), oldest first; younger data re-arms the work.
//!
//! Locking: `BdiWriteback.list_lock` and the work item are spin leaves;
//! writeback runs in the worker thread with only `BdiWriteback.pass`
//! (sleeping) held.

extern crate alloc;

use crate::util::kalloc::{arc_cyclic_nofail, arc_nofail};
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::block::DevId;
use crate::fs::inode::InodeList;
use crate::fs::pageio::fs_writeback::IoListA;
use crate::mm::PAGE_SIZE;
use crate::sync::Spinlock;
use crate::task::workqueue::{DelayedWork, Workqueue, wq_flags};

/// The periodic writeback's interval in scheduler ticks
/// (vm.dirty_writeback_centisecs); 0 when it is off
fn interval() -> u64 {
    match WRITEBACK_CS.load(Ordering::Relaxed) {
        0 => 0,
        cs => (cs * 10 / crate::task::sched::TICK_MS).max(1),
    }
}

/// Periodic writeback is on (Linux dirty_writeback_interval != 0)
fn periodic() -> bool {
    WRITEBACK_CS.load(Ordering::Relaxed) != 0
}

/// The writeback workqueue (Linux bdi_wq: WQ_MEM_RECLAIM, so writeback
/// proceeds under memory pressure)
pub static BDI_WORKQUEUE: Workqueue =
    Workqueue::new("bdi", wq_flags::WQ_MEM_RECLAIM | wq_flags::WQ_UNBOUND);

/// Start the writeback workqueue's worker (Linux default_bdi_init, a
/// subsys_initcall allocating bdi_wq): before any disk is registered,
/// after the workqueues can run
pub fn default_bdi_init() {
    if let Err(e) = BDI_WORKQUEUE.start(None) {
        crate::printkln!("writeback: no bdi worker ({:?}): no periodic writeback", e);
    }
}

/// One disk's writeback state (Linux bdi_writeback)
pub struct BdiWriteback {
    /// Linux wb->list_lock and the inode lists it guards
    /// (`fs_writeback`): a spin leaf, thread context
    pub(crate) list_lock: Spinlock<WbLists>,
    /// One writeback pass over the lists at a time (sleeping, held
    /// across the pass's I/O; Linux runs them one at a time from the
    /// wb's work list)
    pub(crate) pass: crate::sync::Mutex<()>,
    /// The periodic writeback
    dwork: Arc<crate::sync::IrqSpinlock<DelayedWork>>,
    /// The next pass writes everything, however young (background
    /// writeback past the background limit, Linux WB_REASON_BACKGROUND)
    background: AtomicBool,
}

/// A disk's dirty inodes, linked through `Inode.i_io_list`, holding no
/// reference to them (Linux wb->b_dirty, b_io, b_more_io): an inode's last
/// reference evicts it whether dirty or not, its eviction unlinking it
pub(crate) struct WbLists {
    /// Dirtied and not yet taken by a pass, oldest first (Linux b_dirty,
    /// which keeps them newest first)
    pub b_dirty: InodeList<IoListA>,
    /// Taken by the running pass, to write in order (Linux b_io)
    pub b_io: InodeList<IoListA>,
    /// Taken by a pass while another writer had them (I_SYNC): the next
    /// pass takes them first (Linux b_more_io)
    pub b_more_io: InodeList<IoListA>,
}

impl BdiWriteback {
    fn new(me: &Weak<Self>) -> Self {
        let me = me.clone();
        // `bdi_register`'s: not plumbed
        let dwork = arc_nofail(crate::sync::IrqSpinlock::new(DelayedWork::new(move || {
            if let Some(wb) = me.upgrade() {
                wb_workfn(&wb);
            }
        })));
        Self {
            // SAFETY: an inode's eviction takes it off any list under
            // `list_lock` (`fs_writeback::inode_io_list_del`)
            list_lock: Spinlock::new(unsafe {
                WbLists {
                    b_dirty: InodeList::new(),
                    b_io: InodeList::new(),
                    b_more_io: InodeList::new(),
                }
            }),
            pass: crate::sync::Mutex::new(()),
            dwork,
            background: AtomicBool::new(false),
        }
    }

    /// The lists got their first dirty inode: arm the periodic writeback
    /// (Linux wb_wakeup_delayed; at once with the interval at 0, when
    /// the pass then finds nothing to do)
    pub fn wakeup_delayed(&self) {
        BDI_WORKQUEUE.queue_delayed_work(self.dwork.clone(), interval());
    }

    /// Start writing back now, everything dirty (past the background
    /// limit; Linux wb_start_background_writeback)
    pub fn wakeup(&self) {
        self.background.store(true, Ordering::Release);
        BDI_WORKQUEUE.mod_delayed_work(&self.dwork, 0);
    }
}

/// The periodic writeback of one disk, in the worker thread (Linux
/// wb_workfn). With vm.dirty_writeback_centisecs 0 old data is not
/// flushed (Linux wb_check_old_data_flush) and the work is not armed
/// again; background writeback still runs.
fn wb_workfn(wb: &BdiWriteback) {
    let cutoff = if wb.background.swap(false, Ordering::AcqRel) {
        u64::MAX
    } else if periodic() {
        let expire_ns = EXPIRE_CS.load(Ordering::Relaxed).saturating_mul(10_000_000);
        crate::time::monotonic_ns().saturating_sub(expire_ns)
    } else {
        return;
    };
    // Younger data waits for a later pass (Linux wb_workfn re-arms
    // while the wb has dirty I/O and the interval is not 0)
    if crate::fs::pageio::fs_writeback::wb_do_writeback(wb, cutoff) && periodic() {
        wb.wakeup_delayed();
    }
}

// Dirty limits (Linux mm/page-writeback.c)

/// Bit 63 selects bytes mode (`val = raw & !LIMIT_BYTES_BIT`); clear selects
/// ratio percent (`val = raw`). Packing both into one `AtomicU64` prevents
/// readers from observing a torn `(0, 0)` pair during sysctl updates.
const LIMIT_BYTES_BIT: u64 = 1 << 63;

/// vm.dirty_background_ratio / _bytes, vm.dirty_ratio / _bytes: one of
/// each pair is in effect (writing one clears the other, as on Linux)
static BG_LIMIT: AtomicU64 = AtomicU64::new(10);
static DIRTY_LIMIT: AtomicU64 = AtomicU64::new(20);
/// vm.dirty_expire_centisecs (the periodic writeback takes data older
/// than it) and vm.dirty_writeback_centisecs (its interval)
static EXPIRE_CS: AtomicU64 = AtomicU64::new(3000);
static WRITEBACK_CS: AtomicU64 = AtomicU64::new(500);

/// Pages a packed ratio/bytes limit stands for, of the memory the page
/// allocator manages (Linux: of dirtyable memory)
fn limit(packed: &AtomicU64) -> u64 {
    let raw = packed.load(Ordering::Relaxed);
    if raw & LIMIT_BYTES_BIT != 0 {
        return (raw & !LIMIT_BYTES_BIT) / PAGE_SIZE;
    }
    let total = crate::FRAME_ALLOCATOR.stats().total_bytes / PAGE_SIZE;
    total * raw / 100
}

fn show_ratio(packed: &AtomicU64) -> i64 {
    let raw = packed.load(Ordering::Relaxed);
    if raw & LIMIT_BYTES_BIT == 0 {
        raw as i64
    } else {
        0
    }
}

fn show_bytes(packed: &AtomicU64) -> i64 {
    let raw = packed.load(Ordering::Relaxed);
    if raw & LIMIT_BYTES_BIT != 0 {
        (raw & !LIMIT_BYTES_BIT) as i64
    } else {
        0
    }
}

crate::percpu! {
    /// Pages this CPU dirtied since its last throttle check (Linux
    /// bdp_ratelimits): written by its CPU alone, interrupts off
    static BDP_RATELIMITS: core::sync::atomic::AtomicI64 = core::sync::atomic::AtomicI64::new(0);
}

/// Pages a CPU dirties between checks (Linux ratelimit_pages, set by
/// writeback_set_ratelimit: the dirty threshold over 32 per CPU, at
/// least 16); 0 until first computed
static RATELIMIT_PAGES: AtomicU64 = AtomicU64::new(0);

/// Pages a task dirties between its checks (Linux nr_dirtied_pause's
/// start, 128 KiB; hk does not adapt it)
const DIRTIED_PAUSE: u64 = 32;

/// `n` pages were dirtied by the current task on this CPU (Linux
/// account_page_dirtied: current->nr_dirtied, bdp_ratelimits)
pub fn dirtied(n: i64) {
    crate::sync::Sole::sole_add(&crate::task::current::current().nr_dirtied, n as u64);
    let _irq = crate::sync::local_irq_guard();
    let w = BDP_RATELIMITS.this();
    w.store(w.load(Ordering::Relaxed) + n, Ordering::Relaxed);
}

/// Linux writeback_set_ratelimit: from the dirty limits and the CPUs
fn set_ratelimit() -> u64 {
    let cpus = u64::from(crate::cpu::nr_cpu_ids().max(1));
    let r = (limit(&DIRTY_LIMIT) / (cpus * 32)).max(16);
    RATELIMIT_PAGES.store(r, Ordering::Relaxed);
    r
}

/// The current task, or this CPU, dirtied enough pages since its last
/// check to check again (Linux balance_dirty_pages_ratelimited_flags:
/// current->nr_dirtied against nr_dirtied_pause, else this CPU's
/// bdp_ratelimits against ratelimit_pages); the counts restart then
fn ratelimit_due() -> bool {
    let r = match RATELIMIT_PAGES.load(Ordering::Relaxed) {
        0 => set_ratelimit(),
        r => r,
    };
    let me = crate::task::current::current();
    let task_due = me.nr_dirtied.load(Ordering::Relaxed) >= DIRTIED_PAUSE;
    let due = {
        let _irq = crate::sync::local_irq_guard();
        let w = BDP_RATELIMITS.this();
        let due = task_due || w.load(Ordering::Relaxed) >= r as i64;
        if due {
            w.store(0, Ordering::Relaxed);
        }
        due
    };
    if due {
        // Linux balance_dirty_pages: current->nr_dirtied = 0
        me.nr_dirtied.store(0, Ordering::Relaxed);
    }
    due
}

/// After a write dirtied pages of `inode` (Linux
/// balance_dirty_pages_ratelimited): checked once this CPU dirtied
/// `RATELIMIT_PAGES` since its last check; past the background limit its
/// device's writeback starts now; past the dirty limit the writer
/// writes the inode back itself (Linux throttles it until the flusher
/// catches up). Sleeps; no lock held.
pub fn balance_dirty_pages(inode: &crate::fs::Inode) {
    if !ratelimit_due() {
        return;
    }
    let dirty = crate::mm::cache::filemap::nr_dirty();
    if dirty > limit(&DIRTY_LIMIT) {
        let _ = crate::fs::pageio::fs_writeback::writeback_inode(inode);
    } else if dirty > limit(&BG_LIMIT)
        && let Some(b) = inode.superblock().and_then(|sb| sb.bdev().cloned())
    {
        b.disk.bdi.wakeup();
    }
}

fn set_packed_limit(
    packed: &AtomicU64,
    is_bytes: bool,
    v: i64,
    lo: i64,
    hi: i64,
) -> Result<(), crate::util::error::KernelError> {
    crate::sysctl::range(v, lo, hi)?;
    let raw = if is_bytes {
        (v as u64) | LIMIT_BYTES_BIT
    } else {
        v as u64
    };
    packed.store(raw, Ordering::Relaxed);
    // Linux dirty_*_handler: writeback_set_ratelimit
    set_ratelimit();
    Ok(())
}

/// vm.drop_caches: the last value written
static DROP_CACHES: AtomicU64 = AtomicU64::new(0);

/// /proc/sys/vm dirty limits and drop_caches (Linux vm_table)
pub static WB_CTLS: &[crate::sysctl::Ctl] = &[
    // Linux drop_caches_sysctl_handler: 1 drops clean page cache, 2
    // the reclaimable slab (unused dentries, and the inodes only they
    // held), 3 both; 4 only silences the log
    crate::sysctl::Ctl {
        path: "vm/drop_caches",
        mode: 0o200,
        show: || alloc::vec![DROP_CACHES.load(Ordering::Relaxed) as i64],
        store: |v| {
            crate::sysctl::range(v[0], 1, 4)?;
            DROP_CACHES.store(v[0] as u64, Ordering::Relaxed);
            if v[0] & 1 != 0 {
                crate::mm::cache::filemap::drop_pagecache();
            }
            if v[0] & 2 != 0 {
                crate::fs::dentry::shrink_dcache(usize::MAX);
            }
            Ok(())
        },
        text: None,
    },
    crate::sysctl::Ctl {
        path: "vm/dirty_background_ratio",
        mode: 0o644,
        show: || alloc::vec![show_ratio(&BG_LIMIT)],
        store: |v| set_packed_limit(&BG_LIMIT, false, v[0], 0, 100),
        text: None,
    },
    crate::sysctl::Ctl {
        path: "vm/dirty_background_bytes",
        mode: 0o644,
        show: || alloc::vec![show_bytes(&BG_LIMIT)],
        store: |v| set_packed_limit(&BG_LIMIT, true, v[0], 1, i64::MAX),
        text: None,
    },
    crate::sysctl::Ctl {
        path: "vm/dirty_ratio",
        mode: 0o644,
        show: || alloc::vec![show_ratio(&DIRTY_LIMIT)],
        store: |v| set_packed_limit(&DIRTY_LIMIT, false, v[0], 0, 100),
        text: None,
    },
    crate::sysctl::Ctl {
        path: "vm/dirty_bytes",
        mode: 0o644,
        show: || alloc::vec![show_bytes(&DIRTY_LIMIT)],
        store: |v| set_packed_limit(&DIRTY_LIMIT, true, v[0], 2 * PAGE_SIZE as i64, i64::MAX),
        text: None,
    },
    crate::sysctl::Ctl {
        path: "vm/dirty_expire_centisecs",
        mode: 0o644,
        show: || alloc::vec![EXPIRE_CS.load(Ordering::Relaxed) as i64],
        store: |v| {
            crate::sysctl::range(v[0], 0, i64::from(i32::MAX))?;
            EXPIRE_CS.store(v[0] as u64, Ordering::Relaxed);
            Ok(())
        },
        text: None,
    },
    crate::sysctl::Ctl {
        path: "vm/dirty_writeback_centisecs",
        mode: 0o644,
        show: || alloc::vec![WRITEBACK_CS.load(Ordering::Relaxed) as i64],
        store: |v| {
            crate::sysctl::range(v[0], 0, i64::from(i32::MAX))?;
            let old = WRITEBACK_CS.swap(v[0] as u64, Ordering::Relaxed);
            // A new interval takes effect at once; 0 turns periodic
            // writeback off (Linux dirty_writeback_centisecs_handler)
            if v[0] != 0 && v[0] as u64 != old {
                crate::block::bdev::wakeup_flusher_threads();
            }
            Ok(())
        },
        text: None,
    },
];

/// Write back everything (sync(2), Linux ksys_sync): every
/// filesystem's dirty inodes, then the devices' caches
pub fn sync_all() {
    crate::fs::pageio::fs_writeback::sync_all_sbs();
    crate::block::bdev::sync_bdevs();
}

/// Make a disk's writeback state (Linux bdi_alloc + bdi_register): its
/// periodic work reaches it through a `Weak`
pub fn bdi_register(_dev_id: DevId) -> Arc<BdiWriteback> {
    // Not plumbed: its caller, Disk::new, has no error path
    arc_cyclic_nofail(BdiWriteback::new)
}

/// Stop its periodic writeback when the disk goes (Linux
/// bdi_unregister)
pub fn bdi_unregister(bdi: &BdiWriteback) {
    BDI_WORKQUEUE.cancel_delayed_work(&bdi.dwork);
}
