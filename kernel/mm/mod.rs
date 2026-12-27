//! Memory Management subsystem
//!
//! Handles virtual memory areas (VMAs), mmap/munmap syscalls, and
//! demand paging for user processes.

pub mod addr;
pub mod alloc;
pub mod cache;
#[cfg(feature = "mmcheck")]
pub mod check;
pub mod memcontrol;
pub mod pgtable;
pub mod reclaim;
pub mod vma;

extern crate alloc as alloc_crate;

use crate::sync::Spinlock;
use crate::sync::{RwSem, RwSemReadGuard, RwSemWriteGuard};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::{try_arc, try_arc_cyclic};
use crate::util::refcount;
use alloc_crate::sync::Arc;
use core::sync::atomic::{
    AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

pub use addr::{
    PAGE_MASK, PAGE_SHIFT, PAGE_SIZE, Pfn, PhysAddr, offset_in_page, page_align, page_align_down,
};
pub use reclaim::swap::swap_entry::SwapEntry;
pub use reclaim::swap::swapfile::{sys_swapoff, sys_swapon};

pub use vma::map::{
    MAX_MAP_COUNT, MM_CTLS, MMAP_MIN_ADDR, MmLayout, NewVma, STACK_GUARD_GAP, VmaMap, check_fixed,
    hint_ok, mmap_base,
};
pub use vma::{Prot, VmFlags, Vma};

// User address space layout (doc/MEMORY.md): image at its link address
// (PIE at ELF_ET_DYN_BASE), brk after it, mmap top-down from below the
// stack gap, stack at STACK_TOP

pub use crate::arch::paging::{ELF_ET_DYN_BASE, STACK_TOP, TASK_SIZE};

/// Run `f` with task flag `flag` (PF_MEMALLOC, PF_MEMALLOC_NOIO) set,
/// restoring it after (Linux memalloc_noreclaim_save / memalloc_noio_save)
pub fn memalloc_scope<R>(flag: u32, f: impl FnOnce() -> R) -> R {
    let me = crate::task::current::current();
    let had = me.has_flag(flag);
    me.set_flag(flag);
    let r = f();
    if !had {
        me.clear_flag(flag);
    }
    r
}

// Address-space lifetime (Linux mm_struct: mm_users / mm_count)

/// An address space: its page tables and its VMAs (Linux mm_struct)
///
/// Two counts, as in Linux: `users` (mm_users) counts what uses the
/// address space -- tasks running in it and pinned readers ([`MmRef`]);
/// when it drops to zero the mappings and user page tables are torn
/// down ([`memory::exit_mmap`]). The `Arc` strong count (mm_count) keeps
/// the struct and its top-level table: the table is freed only when the
/// last `Arc` goes ([`Drop`], Linux __mmdrop), after every CPU has left
/// it (an exiting task keeps its `Arc` until it has switched away).
pub struct Mm {
    /// mm_users
    users: AtomicUsize,
    /// Physical address of the top-level table (owned; never changes)
    pgd: u64,
    /// The VMA tree and accounting under the mmap_lock (Linux
    /// mm->mmap_lock, a sleeping rw_semaphore)
    map: RwSem<VmaMap>,
    /// Page-table structure changes (Linux mm->page_table_lock, `ptl`)
    page_table_lock: Spinlock<()>,
    /// Dumpability (Linux mm->flags MMF_DUMPABLE: `task::dumpable`),
    /// shared by every task of the address space
    dumpable: AtomicU8,
    /// TLB state: where it is loaded, flush generation, ASID
    ctx: pgtable::tlb::MmContext,
    /// membarrier registrations (Linux mm->membarrier_state,
    /// MEMBARRIER_STATE_*); a new address space starts with none
    membarrier: AtomicU32,
    /// Where its signal return trampoline page is, 0 for none (arm64:
    /// Linux mm->context.vdso): set by exec before the address space is
    /// used, moved by mremap of that page (Linux vdso_mremap) under the
    /// mmap_lock for writing, copied by fork; read with no lock by the
    /// signal delivery of a task using it, as Linux reads its word. An
    /// unmapped page is not forgotten (Linux neither).
    sigpage: AtomicU64,
    /// Its AIO contexts (Linux mm->ioctx_table): torn down with the
    /// last user (`MmRef`'s drop: exit_aio before exit_mmap)
    ioctx: crate::io::aio::IoctxTable,
    /// Its place on `MMLIST` (Linux mm->mmlist) and that list's mark
    mmlist: crate::util::list::Link,
    mmlist_owner: crate::util::list::Owner,
    /// Resident 4 KiB pages mapped in user page tables (Linux mm->rss_stat)
    rss_pages: AtomicI64,
    /// Swap PTEs in user page tables (Linux MM_SWAPENTS)
    swap_ents: AtomicI64,
    /// Skip this mm in OOM selection (Linux MMF_OOM_SKIP): set once `exit_mmap`
    /// has freed and uncharged all user pages, or the OOM reaper is done
    /// with it
    oom_skip: AtomicBool,
    /// The OOM reaper took its private pages away (Linux MMF_UNSTABLE):
    /// a fault that would map a fresh page where one was is SIGBUS, so
    /// nothing reads zeroes for the data it had. Set before the first
    /// page goes, read under the PTE lock.
    unstable: AtomicBool,
    /// Its place on the OOM reaper's list (`oom_kill::REAP_LIST`), on
    /// which it goes once (Linux MMF_OOM_REAP_QUEUED), the tick from
    /// which the reaper may take it (Linux oom_reaper_timer) and the
    /// victim's pid for its log line; the last two written once, by
    /// whoever queued it, before it is on the list
    oom_reap: crate::util::list::Link,
    oom_reap_queued: AtomicBool,
    oom_reap_at: AtomicU64,
    oom_reap_pid: AtomicU64,
}

crate::owned_adapter!(pub MmlistLink, Mm, mmlist, mmlist_owner);
crate::adapter!(pub(in crate::mm) OomReapLink, Mm, oom_reap);

/// Every address space that may hold swap entries, a reference each
/// (Linux init_mm.mmlist under mmlist_lock): linked when it first gets
/// one (reclaim's unmap, fork's copy of a swap PTE, under the PTE
/// lock), unlinked by its last user after exit_mmap; swapoff walks it.
/// A spin leaf, thread context; nothing allocates under it, and no
/// user reference is dropped under it.
static MMLIST: spin::Once<Spinlock<crate::util::list::OwnedList<MmlistLink>>> = spin::Once::new();

/// The list of address spaces with swap entries (`MMLIST`)
pub fn mmlist() -> &'static Spinlock<crate::util::list::OwnedList<MmlistLink>> {
    MMLIST.call_once(|| Spinlock::new(crate::util::list::OwnedList::new()))
}

/// `mm` may hold swap entries from now on: put it on `MMLIST` unless
/// it is there (Linux mm_prepare_for_swap_entries, from
/// try_to_unmap_one and copy_nonpresent_pte: an unlocked check, then
/// again under mmlist_lock)
pub fn prepare_for_swap_entries(mm: &Arc<Mm>) {
    if mm.mmlist_owner.is_set() {
        return;
    }
    let mut l = mmlist().lock();
    if !l.contains(mm) {
        l.push_back(mm.clone());
    }
}

impl Mm {
    /// Its AIO contexts (Linux mm->ioctx_table)
    pub fn ioctx(&self) -> &crate::io::aio::IoctxTable {
        &self.ioctx
    }

    /// Where its signal return trampoline is (arm64: Linux
    /// mm->context.vdso's sigtramp): its [sigpage] page, wherever mremap
    /// moved it; 0 if there is none (another arch)
    pub fn sigpage(&self) -> u64 {
        self.sigpage.load(Ordering::Relaxed)
    }

    /// Its signal return page is now at `addr` (exec, mremap)
    pub fn set_sigpage(&self, addr: u64) {
        self.sigpage.store(addr, Ordering::Relaxed);
    }

    /// Top-level page table (CR3 / TTBR0 value)
    pub fn pgd(&self) -> u64 {
        self.pgd
    }

    /// The mmap_lock for reading (Linux mmap_read_lock): faults,
    /// mincore, /proc maps, MADV_DONTNEED and other VMA lookups
    #[track_caller]
    pub fn mmap_read(&self) -> RwSemReadGuard<'_, VmaMap> {
        self.map.read()
    }

    /// The mmap_lock for writing (Linux mmap_write_lock): VMA changes
    #[track_caller]
    pub fn mmap_write(&self) -> RwSemWriteGuard<'_, VmaMap> {
        self.map.write()
    }

    /// `mmap_read`, or EINTR once SIGKILL is pending (Linux
    /// mmap_read_lock_killable)
    #[track_caller]
    pub fn mmap_read_killable(&self) -> Result<RwSemReadGuard<'_, VmaMap>, KernelError> {
        self.map.read_killable()
    }

    /// `mmap_write`, or EINTR once SIGKILL is pending (Linux
    /// mmap_write_lock_killable)
    #[track_caller]
    pub fn mmap_write_killable(&self) -> Result<RwSemWriteGuard<'_, VmaMap>, KernelError> {
        self.map.write_killable()
    }

    /// `map` is this address space's VMA tree (the one under its
    /// mmap_lock), so a borrow of it pins this address space's page
    /// tables (`pgtable::PgTables`)
    pub fn holds(&self, map: &VmaMap) -> bool {
        core::ptr::eq(map, self.map.data_ptr())
    }

    /// The page_table_lock (taken through `ptl::pt_lock`)
    pub(crate) fn page_table_lock(&self) -> &Spinlock<()> {
        &self.page_table_lock
    }

    /// Dumpability (Linux get_dumpable): SUID_DUMP_*
    pub fn dumpable(&self) -> u8 {
        self.dumpable.load(Ordering::Relaxed)
    }

    /// Set the dumpability (Linux set_dumpable): PR_SET_DUMPABLE, exec,
    /// a credential change; seen by every task of the address space
    pub fn set_dumpable(&self, v: u8) {
        self.dumpable.store(v, Ordering::Relaxed);
    }

    /// TLB state (Linux mm->context)
    pub fn context(&self) -> &pgtable::tlb::MmContext {
        &self.ctx
    }

    /// membarrier registration state (`membarrier`)
    pub fn membarrier_state(&self) -> &AtomicU32 {
        &self.membarrier
    }

    /// Current mm_users (diagnostics)
    pub fn users(&self) -> usize {
        self.users.load(Ordering::Relaxed)
    }

    /// Adjust mapped resident 4 KiB page count (lock-free, Linux add_mm_counter)
    #[inline]
    pub fn add_rss(&self, delta: i64) {
        self.rss_pages.fetch_add(delta, Ordering::Relaxed);
    }

    /// Adjust swap PTE count (lock-free, Linux add_mm_counter(MM_SWAPENTS))
    #[inline]
    pub fn add_swap(&self, delta: i64) {
        self.swap_ents.fetch_add(delta, Ordering::Relaxed);
    }

    /// Resident 4 KiB pages (clamped >= 0 against cross-CPU races)
    #[inline]
    pub fn rss_pages(&self) -> u64 {
        self.rss_pages.load(Ordering::Relaxed).max(0) as u64
    }

    /// Swap PTE entries (clamped >= 0)
    #[inline]
    pub fn swap_ents(&self) -> u64 {
        self.swap_ents.load(Ordering::Relaxed).max(0) as u64
    }

    /// Total memory footprint in pages for OOM badness scoring
    #[inline]
    pub fn oom_points(&self) -> u64 {
        self.rss_pages().saturating_add(self.swap_ents())
    }

    /// Reset accounting when `exit_mmap` tears down all user tables
    pub(crate) fn clear_rss_counters(&self) {
        self.rss_pages.store(0, Ordering::Relaxed);
        self.swap_ents.store(0, Ordering::Relaxed);
    }

    /// True if `MMF_OOM_SKIP` is set (already OOM-killed or exiting)
    #[inline]
    pub fn oom_skip(&self) -> bool {
        self.oom_skip.load(Ordering::Acquire)
    }

    /// Mark `MMF_OOM_SKIP` so OOM selection skips this address space
    #[inline]
    pub fn set_oom_skip(&self) {
        self.oom_skip.store(true, Ordering::Release);
    }

    /// The OOM reaper has taken pages of it away (Linux
    /// `check_stable_address_space`): read under the PTE lock by a fault
    /// about to map a fresh private page
    #[inline]
    pub fn unstable(&self) -> bool {
        self.unstable.load(Ordering::Acquire)
    }

    /// Mark `MMF_UNSTABLE`, before the reaper's first zap
    pub(in crate::mm) fn set_unstable(&self) {
        self.unstable.store(true, Ordering::Release);
    }

    /// Claim the address space of victim `pid` for the OOM reaper's
    /// list, to be reaped from tick `at` on: false if it was queued
    /// before (Linux MMF_OOM_REAP_QUEUED)
    pub(in crate::mm) fn queue_oom_reap(&self, at: u64, pid: crate::task::Pid) -> bool {
        if self.oom_reap_queued.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.oom_reap_at.store(at, Ordering::Release);
        self.oom_reap_pid.store(pid, Ordering::Release);
        true
    }

    /// The tick from which the OOM reaper may take it
    pub(in crate::mm) fn oom_reap_at(&self) -> u64 {
        self.oom_reap_at.load(Ordering::Acquire)
    }

    /// The victim it was queued for
    pub(in crate::mm) fn oom_reap_pid(&self) -> crate::task::Pid {
        self.oom_reap_pid.load(Ordering::Acquire)
    }

    /// The mmap_lock for reading if it is free (the OOM reaper, which
    /// must not wait behind a victim's own lock holder)
    pub(in crate::mm) fn mmap_read_try(&self) -> Option<RwSemReadGuard<'_, VmaMap>> {
        self.map.try_read()
    }
}

impl Drop for Mm {
    /// __mmdrop: free the top-level table (the user tables are gone)
    fn drop(&mut self) {
        // SAFETY: `self.pgd` is the top-level root table exclusively owned by
        // this `Mm` with all child user tables already torn down.
        drop(unsafe { crate::mm::alloc::page::OwnedFrame::from_raw_u64(self.pgd) });
    }
}

/// One mm_users reference: the holder may use the address space; it is
/// torn down when the last one is dropped (mmput)
pub struct MmRef(Arc<Mm>);

impl MmRef {
    /// A new address space rooted at the fresh table `pgd`, with one
    /// user. It owns `pgd` from here: on ENOMEM (Linux mm_alloc,
    /// dup_mm: allocate_mm) the table is freed.
    pub fn new(pgd: u64, mut map: VmaMap) -> KernelResult<Self> {
        let mm = try_arc_cyclic(|me| {
            // Knowing the address space (for rmap chains)
            map.set_owner(me, pgd);
            Mm {
                users: AtomicUsize::new(1),
                pgd,
                map: RwSem::new(map),
                page_table_lock: Spinlock::new(()),
                dumpable: AtomicU8::new(crate::task::dumpable::SUID_DUMP_USER),
                ctx: pgtable::tlb::MmContext::new(),
                membarrier: AtomicU32::new(0),
                sigpage: AtomicU64::new(0),
                ioctx: crate::io::aio::IoctxTable::new(),
                mmlist: crate::util::list::Link::new(),
                mmlist_owner: crate::util::list::Owner::new(),
                rss_pages: AtomicI64::new(0),
                swap_ents: AtomicI64::new(0),
                oom_skip: AtomicBool::new(false),
                unstable: AtomicBool::new(false),
                oom_reap: crate::util::list::Link::new(),
                oom_reap_queued: AtomicBool::new(false),
                oom_reap_at: AtomicU64::new(0),
                oom_reap_pid: AtomicU64::new(0),
            }
        });
        mm.map(MmRef).inspect_err(|_| {
            // SAFETY: no `Mm` was made, so the fresh table the caller
            // handed over is still referenced by nothing: free it
            drop(unsafe { crate::mm::alloc::page::OwnedFrame::from_raw_u64(pgd) });
        })
    }

    /// The address space, as an mm_count reference (mmgrab)
    pub fn arc(&self) -> &Arc<Mm> {
        &self.0
    }
}

impl core::ops::Deref for MmRef {
    type Target = Mm;
    fn deref(&self) -> &Mm {
        &self.0
    }
}

impl Clone for MmRef {
    /// mmget: another user of a live address space
    fn clone(&self) -> Self {
        refcount::inc(&self.0.users);
        MmRef(self.0.clone())
    }
}

impl Drop for MmRef {
    /// mmput: the last user tears the address space down. Never drop a
    /// user reference under a spinlock: teardown drops file references.
    fn drop(&mut self) {
        if refcount::dec_and_test(&self.0.users) {
            // Its AIO contexts first: their I/O ends before the memory
            // goes (Linux __mmput: exit_aio, then exit_mmap)
            crate::io::aio::exit_aio(&self.0.ioctx);
            vma::memory::exit_mmap(&self.0);
            // Off the swapoff list (Linux __mmput); unlocked check as
            // Linux: an add happens under a PTE lock exit_mmap took after
            if self.0.mmlist_owner.is_set() {
                let gone = mmlist().lock().remove(&self.0);
                drop(gone);
            }
        }
    }
}

/// mmget_not_zero: a user reference, unless the address space is
/// already being torn down
pub fn mmget_not_zero(mm: &Arc<Mm>) -> Option<MmRef> {
    refcount::inc_not_zero(&mm.users).then(|| MmRef(mm.clone()))
}

/// The current task's address space, lock-free (`None` for kernel threads).
#[inline]
pub fn current_mm() -> Option<Arc<Mm>> {
    crate::task::current::current().mm()
}

/// The address space of task `t` (an mm_count reference; the task
/// itself holds the user reference, so it stays mapped while the task
/// uses it). The current task's is [`current_mm`], lock-free.
pub fn get_task_mm(t: &crate::task::Task) -> Option<Arc<Mm>> {
    t.task_lock().mm().map(|m| m.arc().clone())
}

/// A user reference to task `t`'s address space (Linux get_task_mm),
/// None for a task without one or one exiting
pub fn get_task_mm_users(t: &crate::task::Task) -> Option<MmRef> {
    let mm = get_task_mm(t)?;
    mmget_not_zero(&mm)
}

/// Detach task `t` from its address space (Linux exit_mm). The user
/// reference is dropped here (the last one tears the mappings down);
/// the returned mm_count reference keeps the top-level table, still
/// loaded on this CPU, until the task has switched away.
pub fn exit_task_mm(t: &crate::task::Task) -> Option<Arc<Mm>> {
    let mm = t.task_lock().set_mm(None)?;
    let keep = mm.arc().clone();
    drop(mm);
    Some(keep)
}

/// Fork copies the parent's entries of `v` (Linux vma_needs_copy): not
/// for a wipe-on-fork range, nor for a shared mapping whose pages the
/// child faults back in from a shared object or the page cache.
/// Copying those would race a truncate: one that already passed the
/// child's i_mmap entry would miss what fork copies after it. A private
/// mapping is copied (its copy-on-write pages exist only in its
/// entries), and so is a shared mapping of a file without a page cache,
/// whose faults would read a private copy (Linux copies VM_PFNMAP and
/// VM_MIXEDMAP mappings likewise).
fn vma_needs_copy(v: &Vma) -> bool {
    if v.flags().contains(VmFlags::WIPEONFORK) {
        return false;
    }
    let refaults = v.inode().is_some_and(|i| i.i_op().maps_cache());
    !(v.is_shared() && refaults)
}

/// The address space of a fork child, copied from `parent` (Linux
/// dup_mm / dup_mmap) into the fresh table `pgd` (kernel half linked).
///
/// Under the parent's mmap_lock, each VMA is copied with its page tables
/// (`memory::copy_page_range`: shared mappings stay shared, private ones
/// become copy-on-write), except that a VM_DONTCOPY (MADV_DONTFORK) VMA
/// is left out and a VM_WIPEONFORK one starts empty. Memory locks are not
/// inherited (VM_LOCKED cleared, locked_vm and MCL_FUTURE reset). On
/// error the partial copy is torn down with the child mm.
pub fn dup_mm(parent: &MmRef, pgd: u64) -> KernelResult<MmRef> {
    let Ok(guard) = parent.mmap_write_killable() else {
        // SAFETY: the child mm was never built so `pgd` is still exclusively
        // ours to free with no child tables or CPU mappings.
        drop(unsafe { crate::mm::alloc::page::OwnedFrame::from_raw_u64(pgd) });
        return Err(KernelError::Interrupted);
    };
    let header = guard.dup_header();
    let child = MmRef::new(pgd, header)?;
    // The child's mm lock for writing, nested in the parent's (Linux
    // dup_mmap: mmap_write_lock_nested): no one else can reach the
    // child yet, and its page tables are borrowed from this guard
    let mut map = child.mmap_write();
    let mut res = Ok(());
    for vma in guard.iter() {
        if vma.flags().contains(VmFlags::DONTCOPY) {
            map.sub_total_vm(vma.size() / PAGE_SIZE);
            continue;
        }
        // In the chain before its pages are copied (Linux
        // anon_vma_fork before copy_page_range)
        let made =
            vma::map::VmaNode::new().and_then(|n| Ok((n, vma.clone_for_fork().and_then(try_arc)?)));
        let (node, v) = match made.and_then(|(n, v)| map.link(&v).map(|()| (n, v))) {
            Ok(made) => made,
            Err(e) => {
                // Not linked: the child is torn down below
                res = Err(e);
                break;
            }
        };
        let (v_start, v_end) = v.range();
        if vma_needs_copy(&v) {
            let dst = pgtable::PgTables::new(&child, &map);
            let src = pgtable::PgTables::new(parent, &guard);
            res = vma::memory::copy_page_range(dst, child.arc(), src, parent, &v).map(|wp| {
                if wp {
                    pgtable::tlb::flush_tlb_mm_range(
                        parent,
                        v_start,
                        v_end,
                        crate::mm::PAGE_SHIFT,
                        false,
                    );
                }
            });
        }
        map.insert_fork_node(node, v_start, v);
        if res.is_err() {
            break;
        }
    }
    drop(map);
    drop(guard);
    // A fork child's address space holds the same secrets (Linux
    // dup_mmap copies mm->flags)
    child.set_dumpable(parent.dumpable());
    // Linux dup_mm copies the whole mm_struct: membarrier registrations
    // survive fork (exec's new address space starts without them)
    child
        .membarrier
        .store(parent.membarrier.load(Ordering::Relaxed), Ordering::Relaxed);
    child.set_sigpage(parent.sigpage());
    // On error `child` goes with its partial copy (outside the lock)
    res.map(|()| child)
}

/// A fresh, empty address space for exec / the first task, rooted at
/// `pgd`
pub fn mm_alloc(pgd: u64) -> KernelResult<MmRef> {
    MmRef::new(pgd, VmaMap::new(mmap_base()))
}
