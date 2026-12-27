//! Swap devices and swap slots (Linux mm/swapfile.c)
//!
//! A swap area (a partition, or a file whose blocks are mapped to its
//! device at swapon, Linux swap extents) is a
//! [`SwapInfo`]: its slots (one page each; slot 0 holds the mkswap
//! header) are counted in `swap_map` like Linux: the number of swap
//! PTEs referencing a slot, plus [`SWAP_HAS_CACHE`] while a swap-cache
//! page stands for it (`swap_state`). A slot is free when both are
//! gone. Its swap cache (`SwapInfo.cache`) holds those pages by slot.
//!
//! Locking (Linux si->lock, swap_lock, swapon_mutex): `SwapInfo.map`
//! (`Spinlock`, thread context only) guards the counts and the
//! allocation hint; it is a leaf taken under the PTE lock (fork, zap,
//! swap-in), never with the swap cache's lock held. `SWAP_INFO` (a
//! spin `SpinRwLock`, read mostly; Linux swap_lock and swap_info[]) holds
//! the devices and the types in use: swapon reserves a type under it
//! first (alloc_swap_info), sets the area up under its file's i_rwsem
//! and publishes it under it (enable_swap_info); swapoff takes
//! SWP_WRITEOK away under it, empties the device with no swap lock
//! held, and takes it out of the table under it, so swapons and
//! swapoffs of different areas run in parallel.
//!
//! Lifetime (Linux si->users, get_swap_device / put_swap_device): every
//! use of a device by swap entry or type holds a [`SwapDev`], one count
//! of the device's per-CPU `users` reference. swapoff, once its device
//! is empty, kills `users`, waits out a grace period and the last
//! [`SwapDev`], and only then drops the table's and its own `Arc`: the
//! device is released (block device closed, swap file's inode put,
//! which sleep) in swapoff's process context, never in a user's drop
//! under a PTE lock.

extern crate alloc;

use crate::fs::seq_file::SeqBuf;
use crate::util::kalloc::try_arc;
use alloc::sync::Arc;
use alloc::vec::Vec;

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use crate::sync::{SpinRwLock, Spinlock};

use super::swap_entry::{MAX_SWAPFILES, SwapEntry};
use crate::block::BlockDevice;
use crate::block::bdev::bdev_rw_frame;
use crate::block::bio::BioOp;
use crate::fs::{Inode, InodeRef, LookupFlags, kern_path};
use crate::mm::PAGE_SHIFT;
use crate::mm::PAGE_SIZE;
use crate::sync::IrqSpinlock;
use crate::task::{CAP_SYS_ADMIN, capable};
use crate::uaccess::UserPtr;
use crate::util::error::{KernelError, KernelResult};
use crate::util::percpu_ref::PercpuRef;
use crate::util::xarray::XArray;
use core::ptr::NonNull;

/// 512-byte sectors per page
const SECTORS_PER_PAGE: u64 = PAGE_SIZE / 512;

// Swap flags (for swapon syscall)

/// Prefer this swap device (priority set to 32767)
pub const SWAP_FLAG_PREFER: i32 = 0x8000;

/// Extract priority from flags (low 15 bits when SWAP_FLAG_PREFER is set)
pub const SWAP_FLAG_PRIO_MASK: i32 = 0x7FFF;

/// Enable discard (TRIM) for SSD swap
pub const SWAP_FLAG_DISCARD: i32 = 0x10000;

/// Discard the whole area at swapon (Linux SWAP_FLAG_DISCARD_ONCE)
const SWAP_FLAG_DISCARD_ONCE: i32 = 0x20000;

/// Discard freed page clusters (Linux SWAP_FLAG_DISCARD_PAGES)
const SWAP_FLAG_DISCARD_PAGES: i32 = 0x40000;

/// The flags swapon accepts (Linux SWAP_FLAGS_VALID)
const SWAP_FLAGS_VALID: i32 = SWAP_FLAG_PRIO_MASK
    | SWAP_FLAG_PREFER
    | SWAP_FLAG_DISCARD
    | SWAP_FLAG_DISCARD_ONCE
    | SWAP_FLAG_DISCARD_PAGES;

/// The device takes new slots (Linux SWP_WRITEOK)
const SWP_WRITEOK: u32 = 1 << 1;

// Slot counts (Linux swap_map)

/// A swap-cache page stands for the slot (Linux SWAP_HAS_CACHE)
pub const SWAP_HAS_CACHE: u16 = 0x8000;

/// Most swap PTEs one slot can count (Linux continues counts on extra
/// pages past SWAP_MAP_MAX; hk refuses, see `swap_duplicate`)
const SWAP_MAP_MAX: u16 = 0x7ffe;

/// A slot never handed out: the header page, a bad page of the
/// header's list (Linux SWAP_MAP_BAD)
const SWAP_MAP_BAD: u16 = 0x7fff;

// Swap header (mkswap format)

/// Magic string for swap signature (at offset 4086)
const SWAP_MAGIC: &[u8; 10] = b"SWAPSPACE2";

/// Offset of magic string in first page
const SWAP_MAGIC_OFFSET: usize = 4086;

/// Offset of swap header info
const SWAP_HEADER_INFO_OFFSET: usize = 1024;

/// Offset of the header's bad-page list, one u32 slot each, up to the
/// magic (Linux swap_header.info.badpages)
const SWAP_BADPAGES_OFFSET: usize = SWAP_HEADER_INFO_OFFSET + size_of::<SwapHeaderInfo>();

/// Most bad pages a header can list (Linux MAX_SWAP_BADPAGES)
const MAX_SWAP_BADPAGES: usize = (SWAP_MAGIC_OFFSET - SWAP_BADPAGES_OFFSET) / size_of::<u32>();

/// Swap header info structure (at offset 1024)
#[repr(C)]
#[derive(Clone, Copy)]
struct SwapHeaderInfo {
    version: u32,
    last_page: u32,
    nr_badpages: u32,
    uuid: [u8; 16],
    volume_name: [u8; 16],
    _padding: [u32; 117],
}

// Global swap state

/// The swap types (Linux swap_info[] under swap_lock)
pub struct SwapTable {
    /// The enabled device of each type
    pub(super) dev: [Option<Arc<SwapInfo>>; MAX_SWAPFILES],
    /// Types in use, one bit each (Linux SWP_USED): reserved by swapon
    /// before it opens anything, given back by a failed swapon or by
    /// swapoff once the device is released
    used: u32,
    /// Cached priority-sorted list of active writable swap types (Linux
    /// `swap_avail_heads`, rebuilt only on swapon/swapoff)
    avail: [u8; MAX_SWAPFILES],
    /// Valid prefix length of `avail`
    nr_avail: usize,
}

impl SwapTable {
    /// Rebuild `avail` with all `SWP_WRITEOK` devices sorted by descending
    /// priority (tie-break by lower swap type).
    fn rebuild_avail(&mut self) {
        let mut entries: [(i16, u8); MAX_SWAPFILES] = [(0, 0); MAX_SWAPFILES];
        let mut n = 0;
        for (i, slot) in self.dev.iter().enumerate() {
            if let Some(si) = slot
                && si.writeok()
            {
                entries[n] = (si.priority, i as u8);
                n += 1;
            }
        }
        // Insertion sort on <= 32 elements (no allocation, descending priority, ascending type)
        for i in 1..n {
            let key = entries[i];
            let mut j = i;
            while j > 0
                && (entries[j - 1].0 < key.0
                    || (entries[j - 1].0 == key.0 && entries[j - 1].1 > key.1))
            {
                entries[j] = entries[j - 1];
                j -= 1;
            }
            entries[j] = key;
        }
        for i in 0..n {
            self.avail[i] = entries[i].1;
        }
        self.nr_avail = n;
    }
}

const _: () = assert!(MAX_SWAPFILES <= u32::BITS as usize);

/// The swap types and their devices (Linux swap_lock, swap_info[])
pub static SWAP_INFO: SpinRwLock<SwapTable> = SpinRwLock::new(SwapTable {
    dev: [const { None }; MAX_SWAPFILES],
    used: 0,
    avail: [0; MAX_SWAPFILES],
    nr_avail: 0,
});

/// Usable slots of every device taking new ones (Linux
/// total_swap_pages): changed under `SWAP_INFO` with SWP_WRITEOK
pub static TOTAL_SWAP_PAGES: AtomicU64 = AtomicU64::new(0);

/// Slots in use (counted or cached)
pub static TOTAL_SWAP_USED: AtomicU64 = AtomicU64::new(0);

/// A swap type swapon reserved (Linux alloc_swap_info: SWP_USED under
/// swap_lock), given back on drop (Linux bad_swap: flags = 0 under
/// swap_lock, after the area's resources are freed) unless enabled
struct SwapType(u8);

impl SwapType {
    /// The lowest type not in use; EPERM if there is none
    fn alloc() -> KernelResult<Self> {
        let mut t = SWAP_INFO.write();
        let ty = (0..MAX_SWAPFILES)
            .find(|&i| t.used & (1 << i) == 0)
            .ok_or(KernelError::NotPermitted)?;
        t.used |= 1 << ty;
        Ok(Self(ty as u8))
    }

    /// The type stays in use, enabled, until swapoff frees it
    fn keep(self) {
        core::mem::forget(self);
    }
}

impl Drop for SwapType {
    fn drop(&mut self) {
        free_type(self.0);
    }
}

/// Give swap type `t` back (Linux: si->flags = 0 under swap_lock)
fn free_type(t: u8) {
    SWAP_INFO.write().used &= !(1 << t);
}

// SwapInfo - per-device state

/// Slot counts of a device (under `SwapInfo.map`)
struct SwapMap {
    /// Per slot: swap PTE count | SWAP_HAS_CACHE (0: free)
    count: Vec<u16>,
    /// Free-slot bitmap (1 bit per slot, 1 = free): lets `alloc_slot` skip
    /// 64 occupied slots per word instead of linearly scanning `count`
    free_bits: Vec<u64>,
    /// Lowest potentially-free slot (Linux `si->lowest_bit`)
    lowest_bit: u64,
    /// Highest potentially-free slot (inclusive, Linux `si->highest_bit`)
    highest_bit: u64,
    /// Rolling allocation cursor (Linux `si->cluster_next`)
    cluster_next: u64,
}

impl SwapMap {
    fn new(max: u64) -> Result<Self, KernelError> {
        let mut count = Vec::new();
        count
            .try_reserve_exact(max as usize)
            .map_err(|_| KernelError::OutOfMemory)?;
        count.resize(max as usize, 0u16);
        // The header page (slot 0) is never handed out
        count[0] = SWAP_MAP_BAD;

        let nwords = (max as usize).div_ceil(64);
        let mut free_bits = Vec::new();
        free_bits
            .try_reserve_exact(nwords)
            .map_err(|_| KernelError::OutOfMemory)?;
        free_bits.resize(nwords, u64::MAX);
        // Clear slot 0 and any trailing bits >= max
        if nwords > 0 {
            free_bits[0] &= !1u64;
            let rem = (max as usize) & 63;
            if rem != 0 {
                free_bits[nwords - 1] &= (1u64 << rem) - 1;
            }
        }
        let (lowest_bit, highest_bit, cluster_next) = if max > 1 {
            (1, max - 1, 1)
        } else {
            (max, 0, max)
        };
        Ok(Self {
            count,
            free_bits,
            lowest_bit,
            highest_bit,
            cluster_next,
        })
    }

    /// Slot `off` is a bad page of the header's list (Linux
    /// swap_cluster_setup_bad_slot), never handed out. EINVAL for the
    /// header page, a slot past the area, or one listed twice.
    fn set_bad(&mut self, off: u64) -> Result<(), KernelError> {
        let c = usize::try_from(off)
            .ok()
            .filter(|&o| o != 0)
            .and_then(|o| self.count.get_mut(o))
            .filter(|c| **c != SWAP_MAP_BAD)
            .ok_or(KernelError::InvalidArgument)?;
        *c = SWAP_MAP_BAD;
        self.mark_used(off);
        Ok(())
    }

    #[inline]
    fn mark_used(&mut self, off: u64) {
        let w = (off as usize) >> 6;
        let b = (off as usize) & 63;
        self.free_bits[w] &= !(1u64 << b);
    }

    #[inline]
    fn mark_free(&mut self, off: u64) {
        let w = (off as usize) >> 6;
        let b = (off as usize) & 63;
        self.free_bits[w] |= 1u64 << b;
        if off < self.lowest_bit {
            self.lowest_bit = off;
        }
        if off > self.highest_bit {
            self.highest_bit = off;
        }
    }

    /// Find a free slot in `[start..=end]` using `free_bits`.
    fn find_free_in(&self, start: u64, end: u64) -> Option<u64> {
        if start > end || self.free_bits.is_empty() {
            return None;
        }
        let first_w = (start as usize) >> 6;
        let last_w = (end as usize) >> 6;
        for (w, &word) in self
            .free_bits
            .iter()
            .enumerate()
            .take(last_w + 1)
            .skip(first_w)
        {
            let mut bits = word;
            if w == first_w {
                let shift = (start as usize) & 63;
                bits &= !0u64 << shift;
            }
            if w == last_w {
                let end_bit = (end as usize) & 63;
                if end_bit < 63 {
                    bits &= (1u64 << (end_bit + 1)) - 1;
                }
            }
            if bits != 0 {
                let off = ((w as u64) << 6) + u64::from(bits.trailing_zeros());
                return Some(off);
            }
        }
        None
    }
}

/// A run of a swap file's slots on its device (Linux struct
/// swap_extent): slots `start_page..start_page + nr_pages` are the
/// device's pages from `start_block` on
#[derive(Clone, Copy)]
struct SwapExtent {
    start_page: u64,
    nr_pages: u64,
    start_block: u64,
}

/// One swap area (Linux swap_info_struct)
pub struct SwapInfo {
    /// Backing file (a swap file)
    pub inode: Option<InodeRef>,
    /// Backing block device (a swap partition)
    pub bdev: Option<crate::block::bdev::BdevHandle>,
    /// A swap file's device, its filesystem's (Linux si->bdev =
    /// i_sb->s_bdev), and its slots' runs there, mapped at swapon and
    /// in slot order (Linux swap_extent_root)
    file_map: Option<(Arc<BlockDevice>, Vec<SwapExtent>)>,
    /// Device state (SWP_WRITEOK)
    flags: AtomicU32,
    /// Allocation priority (higher first)
    pub priority: i16,
    /// Index in SWAP_INFO
    pub swap_type: u8,
    /// One past the last usable slot (slot 0 is the header)
    pub max: u64,
    /// Usable slots (Linux si->pages): all but the header page and the
    /// header's bad pages
    pub pages: u64,
    /// Slot counts (Linux si->lock + swap_map)
    map: Spinlock<SwapMap>,
    /// Slots in use (counted or cached)
    pub inuse: AtomicU64,
    /// The swap cache: page frame by slot (Linux swapper_spaces
    /// i_pages, an IRQ-safe xarray lock); see `swap_state`
    pub(super) cache: IrqSpinlock<XArray>,
    /// Pages in the swap cache (meminfo SwapCached)
    pub(super) cached: AtomicU64,
    /// Its users, each a [`SwapDev`] (Linux si->users)
    users: PercpuRef,
    /// What swapon opened (Linux si->swap_file's path): its mount stays
    /// busy, so the swap file or device node outlives no mount of its
    /// filesystem (umount is EBUSY meanwhile). Last, so the inode and
    /// device go before it.
    swap_file: Option<crate::fs::Path>,
}

impl Drop for SwapInfo {
    /// Its backing goes (block device release, iput), which may sleep:
    /// only swapoff (or a failed swapon) drops the last `Arc`, after
    /// every user is gone (Linux swapoff: filp_close after the wait)
    fn drop(&mut self) {
        crate::sync::might_sleep();
    }
}

/// A use of a live swap device (Linux a `swap_info_struct *` from
/// get_swap_device): one count of its `users`, put on drop (Linux
/// put_swap_device)
///
/// # Invariants
/// Holds one count of the device's `users`, taken while `SWAP_INFO`
/// held the device; swapoff drops its `Arc`s only after `users` is
/// killed and drained, so the device outlives this.
pub struct SwapDev(NonNull<SwapInfo>);

impl core::ops::Deref for SwapDev {
    type Target = SwapInfo;

    fn deref(&self) -> &SwapInfo {
        // SAFETY: the type invariant keeps the device alive
        unsafe { self.0.as_ref() }
    }
}

impl Drop for SwapDev {
    fn drop(&mut self) {
        self.users.put();
    }
}

impl SwapInfo {
    /// The inode writes to which are ETXTBSY while active (Linux
    /// S_SWAPFILE): the swap file's, or the partition's bdev inode
    pub fn swapfile_inode(&self) -> &Inode {
        match (&self.inode, &self.bdev) {
            (Some(i), _) => i,
            (None, Some(b)) => &b.bd_inode,
            (None, None) => unreachable!("a swap area has a backing"),
        }
    }

    /// An area of `max` slots whose header lists the slots `bad` as
    /// bad pages. EINVAL for a bad page that is the header page, past
    /// the area or listed twice, and for an area they leave no usable
    /// slot (Linux setup_swap_clusters_info, "Empty swap-file").
    fn new(
        backing: (Option<InodeRef>, Option<crate::block::bdev::BdevHandle>),
        file_map: Option<(Arc<BlockDevice>, Vec<SwapExtent>)>,
        swap_type: u8,
        (max, bad): (u64, impl Iterator<Item = u64>),
        priority: i16,
    ) -> Result<Self, KernelError> {
        let mut map = SwapMap::new(max)?;
        let mut pages = max.saturating_sub(1);
        for off in bad {
            map.set_bad(off)?;
            pages -= 1;
        }
        if pages == 0 {
            crate::printkln!("swapon: empty swap-file");
            return Err(KernelError::InvalidArgument);
        }
        Ok(Self {
            inode: backing.0,
            bdev: backing.1,
            file_map,
            flags: AtomicU32::new(SWP_WRITEOK),
            priority,
            swap_type,
            max,
            pages,
            map: Spinlock::new(map),
            inuse: AtomicU64::new(0),
            cache: IrqSpinlock::new(XArray::new()),
            cached: AtomicU64::new(0),
            users: PercpuRef::new()?,
            swap_file: None,
        })
    }

    fn writeok(&self) -> bool {
        self.flags.load(Ordering::Acquire) & SWP_WRITEOK != 0
    }

    /// Set or clear SWP_WRITEOK under `map` (alloc_slot checks it there).
    /// Single writer under `SWAP_INFO.write()` + `self.map` (Rule 10).
    fn set_writeok(&self, on: bool) {
        let _m = self.map.lock();
        let cur = self.flags.load(Ordering::Relaxed);
        let next = if on {
            cur | SWP_WRITEOK
        } else {
            cur & !SWP_WRITEOK
        };
        self.flags.store(next, Ordering::Release);
    }

    /// Take a free slot, its count SWAP_HAS_CACHE (Linux
    /// scan_swap_map_slots). None once swapoff has begun: SWP_WRITEOK
    /// is cleared under `map`, so a slot taken here is counted in
    /// `inuse` before swapoff's scans start
    fn alloc_slot(&self) -> Option<u64> {
        if !self.writeok() || self.inuse.load(Ordering::Relaxed) >= self.pages {
            return None;
        }
        let mut m = self.map.lock();
        if !self.writeok() || m.lowest_bit > m.highest_bit {
            return None;
        }
        let start = m.cluster_next.clamp(m.lowest_bit, m.highest_bit);
        let off = m
            .find_free_in(start, m.highest_bit)
            .or_else(|| m.find_free_in(m.lowest_bit, start.saturating_sub(1)))?;
        m.count[off as usize] = SWAP_HAS_CACHE;
        m.mark_used(off);
        if off == m.lowest_bit {
            m.lowest_bit = off + 1;
        }
        if off == m.highest_bit {
            m.highest_bit = off.saturating_sub(1);
        }
        m.cluster_next = if off < m.highest_bit {
            off + 1
        } else {
            m.lowest_bit
        };
        self.used(1);
        Some(off)
    }

    /// Change the count of slot `off` with `f` (None: refused), freeing
    /// it when it drops to 0: the new count. None for a slot that is
    /// never handed out (the header page, a bad page).
    fn update(&self, off: u64, f: impl FnOnce(u16) -> Option<u16>) -> Option<u16> {
        if off >= self.max {
            return None;
        }
        let mut m = self.map.lock();
        let c = &mut m.count[off as usize];
        if *c == SWAP_MAP_BAD {
            return None;
        }
        let new = f(*c)?;
        let freed = *c != 0 && new == 0;
        *c = new;
        if freed {
            self.used(-1);
            m.mark_free(off);
        }
        Some(new)
    }

    /// Account `n` slots taken (or given back) under `self.map` (Rule 10).
    fn used(&self, n: i64) {
        crate::sync::Sole::sole_add(&self.inuse, n as u64);
        TOTAL_SWAP_USED.fetch_add(n as u64, Ordering::Relaxed);
    }

    /// SWAP_HAS_CACHE is set on slot `off`
    pub fn has_cache(&self, off: u64) -> bool {
        off < self.max && self.map.lock().count[off as usize] & SWAP_HAS_CACHE != 0
    }

    /// Swap PTEs referencing slot `off`
    pub fn count(&self, off: u64) -> u16 {
        if off >= self.max {
            return 0;
        }
        match self.map.lock().count[off as usize] {
            SWAP_MAP_BAD => 0,
            c => c & !SWAP_HAS_CACHE,
        }
    }
}

// Swap device lookup

/// Register `/proc/swaps` (Linux `procswaps_init`).
pub fn proc_init() {
    if let Err(e) =
        crate::fs::filesystems::proc::proc_create_single("swaps", 0o444, None, proc_swaps)
    {
        crate::printkln!("ERR: procfs: swaps: {:?}", e);
    }
}

/// Format `/proc/swaps` (Linux mm/swapfile.c swap_show)
fn proc_swaps(m: &mut SeqBuf) -> Result<(), KernelError> {
    use core::fmt::Write;
    const KB_PER_PAGE: u64 = PAGE_SIZE / 1024;
    let root = crate::fs::namei::nd_root().ok();
    let _ = m.write_str("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");
    for t in 0..MAX_SWAPFILES as u8 {
        let Some(si) = get_device(t) else {
            continue;
        };
        if !si.writeok() {
            continue;
        }
        // The name, escaped (Linux seq_file_path)
        let mut path = Vec::new();
        match (&si.swap_file, &root) {
            (Some(p), Some(r)) => {
                let (bytes, _reached) = crate::fs::dentry::d_path(p, r);
                if bytes.is_empty() {
                    path.extend_from_slice(b"<swap>");
                } else {
                    crate::fs::name::mangle(&mut path, &bytes, b" \t\n\\");
                    if p.dentry.d_unlinked() {
                        path.extend_from_slice(b" (deleted)");
                    }
                }
            }
            _ => path.extend_from_slice(b"<swap>"),
        }
        let _ = m.write_bytes(&path);
        let path_len = path.len();
        let pad = if path_len < 40 { 40 - path_len } else { 1 };
        let kind = if si.bdev.is_some() {
            "partition"
        } else {
            "file\t"
        };
        let size_kb = si.pages * KB_PER_PAGE;
        let used_kb = si.inuse.load(Ordering::Relaxed) * KB_PER_PAGE;
        let size_tab = if size_kb < 10_000_000 { "\t" } else { "" };
        let used_tab = if used_kb < 10_000_000 { "\t" } else { "" };
        let _ = writeln!(
            m,
            "{:pad$}{kind}\t{size_kb}\t{size_tab}{used_kb}\t{used_tab}{}",
            "", si.priority
        );
    }
    Ok(())
}

/// A use of the device of swap type `t`, unless there is none or
/// swapoff is tearing it down (Linux get_swap_device_info)
fn get_device(t: u8) -> Option<SwapDev> {
    let tbl = SWAP_INFO.read();
    let si = tbl.dev.get(t as usize)?.as_ref()?;
    // Counted while the table holds it: swapoff kills `users` before
    // it lets go
    si.users
        .tryget_live()
        .then(|| SwapDev(NonNull::from(&**si)))
}

/// A use of the device of `e`, keeping it from swapoff's teardown
/// until dropped (Linux get_swap_device): None for an invalid entry,
/// no device, a device going away, or an offset past its end
pub fn get_swap_device(e: SwapEntry) -> Option<SwapDev> {
    if !e.is_valid() {
        return None;
    }
    let si = get_device(e.swap_type())?;
    (e.offset() < si.max).then_some(si)
}

/// The inode whose mapping a swap area at `inode` uses (Linux
/// file->f_mapping->host): a block device node's device inode, else
/// the file's own
fn mapping_host(inode: InodeRef) -> KernelResult<InodeRef> {
    if !inode.mode().is_blkdev() {
        return Ok(inode);
    }
    let b = crate::block::get_blkdev(inode.rdev).ok_or(KernelError::NoDeviceOrAddress)?;
    Ok(b.bd_inode.clone())
}

// Slot references (Linux swap_duplicate, swap_free, ...)

/// A free slot for a page entering the swap cache, its count
/// SWAP_HAS_CACHE (Linux folio_alloc_swap): the writable device of
/// highest priority with room
pub fn get_swap_page() -> Option<SwapEntry> {
    // Copy the pre-sorted active swap type list under SWAP_INFO read lock
    // (no heap allocation, no per-call sorting).
    let (avail, nr) = {
        let tbl = SWAP_INFO.read();
        (tbl.avail, tbl.nr_avail)
    };
    for &ty in &avail[..nr] {
        let Some(si) = get_device(ty) else {
            continue;
        };
        if !si.writeok() {
            continue;
        }
        if let Some(off) = si.alloc_slot() {
            return Some(SwapEntry::new(si.swap_type, off));
        }
    }
    None
}

/// One more swap PTE references `e` (Linux swap_duplicate: fork, and
/// reclaim replacing a PTE); false if the slot is free or its count is
/// full (the caller fails with ENOMEM)
pub fn swap_duplicate(e: SwapEntry) -> bool {
    let Some(si) = get_swap_device(e) else {
        return false;
    };
    si.update(e.offset(), |c| {
        let n = c & !SWAP_HAS_CACHE;
        (c != 0 && n < SWAP_MAP_MAX).then_some(c + 1)
    })
    .is_some()
}

/// A swap PTE referencing `e` went (Linux swap_free): the slot is freed
/// with its last reference; the new count (cache bit included)
pub fn swap_free(e: SwapEntry) -> u16 {
    let Some(si) = get_swap_device(e) else {
        return 0;
    };
    si.update(e.offset(), |c| (c & !SWAP_HAS_CACHE != 0).then(|| c - 1))
        .unwrap_or(0)
}

/// Claim the slot for a page about to be read into the swap cache
/// (Linux swapcache_prepare): Err(true) if a cache page already stands
/// for it (another reader), Err(false) if no PTE references it any more
pub fn swapcache_prepare(e: SwapEntry) -> Result<(), bool> {
    let si = get_swap_device(e).ok_or(false)?;
    let mut busy = false;
    si.update(e.offset(), |c| {
        busy = c & SWAP_HAS_CACHE != 0;
        (!busy && c != 0).then_some(c | SWAP_HAS_CACHE)
    })
    .map(|_| ())
    .ok_or(busy)
}

/// The swap-cache page of `e` is gone (Linux put_swap_folio /
/// swapcache_clear): the slot is freed if no PTE references it
pub fn swapcache_clear(e: SwapEntry) {
    if let Some(si) = get_swap_device(e) {
        si.update(e.offset(), |c| Some(c & !SWAP_HAS_CACHE));
    }
    // A reader waiting for the claim to settle looks again
    swap_wait(e).wake_all();
}

/// Another task claimed `e` for the swap cache (SWAP_HAS_CACHE) and
/// has not put its page there yet: `read_swap_page` waits on this
pub fn swap_wait(e: SwapEntry) -> &'static crate::sync::waitqueue::WaitQueue {
    // Hashed like the page wait table (Linux folio_waitqueue)
    crate::mm::alloc::folio::page_wait_queue(e.raw() << PAGE_SHIFT)
}

/// SWAP_HAS_CACHE is set on `e`
pub fn swapcache_busy(e: SwapEntry) -> bool {
    get_swap_device(e).is_some_and(|si| si.has_cache(e.offset()))
}

/// Swap PTEs referencing `e` (Linux swp_swapcount)
pub fn swap_count(e: SwapEntry) -> u16 {
    get_swap_device(e).map_or(0, |si| si.count(e.offset()))
}

/// A swap PTE was zapped (munmap, exit; Linux free_swap_and_cache): its
/// reference goes, and a swap-cache page no PTE needs any more is
/// dropped with the slot
pub fn free_swap_and_cache(e: SwapEntry) {
    if swap_free(e) == SWAP_HAS_CACHE {
        super::swap_state::try_reclaim_swap(e);
    }
}

// Swap I/O

use crate::mm::alloc::vmstat::{Event, count};

/// The device and first sector of slot `off` (Linux swap_page_sector:
/// a swap file's through its extents); None past them
fn swap_page_sector(si: &SwapInfo, off: u64) -> Option<(&BlockDevice, u64)> {
    if let Some(b) = &si.bdev {
        return Some((b, off * SECTORS_PER_PAGE));
    }
    let (bdev, ext) = si.file_map.as_ref()?;
    Some((bdev, extent_block(ext, off)? * SECTORS_PER_PAGE))
}

/// The device page of slot `off` in a swap file's extents (Linux
/// offset_to_swap_extent)
fn extent_block(ext: &[SwapExtent], off: u64) -> Option<u64> {
    let i = ext.partition_point(|e| e.start_page + e.nr_pages <= off);
    let e = ext.get(i).filter(|e| e.start_page <= off)?;
    Some(e.start_block + off - e.start_page)
}

/// Transfer slot `entry` and the frame at `frame_phys` (may sleep):
/// straight to the disk, a swap file's too (Linux swap_read_folio_bdev,
/// __swap_writepage)
fn swap_rw_frame(entry: SwapEntry, op: BioOp, frame_phys: u64) -> KernelResult<()> {
    let si = get_swap_device(entry).ok_or(KernelError::InvalidArgument)?;
    let (bdev, sector) =
        swap_page_sector(&si, entry.offset()).ok_or(KernelError::InvalidArgument)?;
    bdev_rw_frame(bdev, op, sector, frame_phys)
}

/// Read slot `entry` into the frame at `frame_phys` (may sleep)
pub fn swap_read_page(entry: SwapEntry, frame_phys: u64) -> KernelResult<()> {
    count(Event::PswpIn, 1);
    swap_rw_frame(entry, BioOp::Read, frame_phys)
}

/// Write the frame at `frame_phys` to slot `entry` (may sleep)
pub fn swap_write_page(entry: SwapEntry, frame_phys: u64) -> KernelResult<()> {
    count(Event::PswpOut, 1);
    // Allocations on the way to the device (bio, buffers, the file's
    // own) must not reclaim through swap I/O again (Linux: swap_writepage
    // under memalloc_noio / PF_MEMALLOC)
    crate::mm::memalloc_scope(crate::task::pf::MEMALLOC_NOIO, || {
        swap_rw_frame(entry, BioOp::Write, frame_phys)
    })
}

// swapon/swapoff syscalls

/// The path argument of swapon/swapoff
fn user_path(p: UserPtr<u8>) -> KernelResult<alloc::vec::Vec<u8>> {
    crate::fs::namei::getname(p, false)
}

/// The slots of the area whose header page is `hdr` on a file
/// (`regular`) or device of `size` pages: one past the last usable
/// one, and the length of its bad-page list (Linux read_swap_header:
/// last_page is the last usable page; 0, or an area longer than the
/// file or device, is EINVAL, not clamped; so are bad pages on a
/// regular file and more of them than the header holds)
fn parse_header(
    hdr: &[u8; PAGE_SIZE as usize],
    size: u64,
    regular: bool,
) -> Result<(u64, usize), KernelError> {
    if &hdr[SWAP_MAGIC_OFFSET..SWAP_MAGIC_OFFSET + 10] != SWAP_MAGIC {
        return Err(KernelError::InvalidArgument);
    }
    // SAFETY: the header info lies inside the page; read unaligned
    let info = unsafe {
        core::ptr::read_unaligned(
            hdr[SWAP_HEADER_INFO_OFFSET..]
                .as_ptr()
                .cast::<SwapHeaderInfo>(),
        )
    };
    let max = u64::from(info.last_page) + 1;
    if info.version != 1 || info.last_page == 0 || max > size {
        return Err(KernelError::InvalidArgument);
    }
    let bad = info.nr_badpages as usize;
    if (bad != 0 && regular) || bad > MAX_SWAP_BADPAGES {
        return Err(KernelError::InvalidArgument);
    }
    Ok((max, bad))
}

/// The first `nr` slots of the bad-page list of header page `hdr`
fn badpages(hdr: &[u8; PAGE_SIZE as usize], nr: usize) -> impl Iterator<Item = u64> + '_ {
    let (list, _) =
        hdr[SWAP_BADPAGES_OFFSET..SWAP_MAGIC_OFFSET].as_chunks::<{ size_of::<u32>() }>();
    list.iter()
        .take(nr)
        .map(|b| u64::from(u32::from_ne_bytes(*b)))
}

/// A swap area's header page, read through the page cache of its file
/// or device inode (Linux read_mapping_folio); `hdr` is a page long
fn read_header(inode: &Inode, hdr: &mut [u8]) -> Result<(), KernelError> {
    let folio = crate::mm::cache::filemap::read_page(inode, 0)?;
    assert!(hdr.len() <= PAGE_SIZE as usize);
    // SAFETY: a page-cache folio our reference keeps allocated; `hdr`
    // is at most a page
    unsafe { crate::mm::alloc::folio::copy_from_frame_racy(hdr, folio.phys(), 0) };
    Ok(())
}

/// Add slots `start_page..start_page + nr_pages` at device page
/// `start_block` to a swap file's extents (Linux add_swap_extent),
/// merged into the last one if they continue it
fn add_swap_extent(
    ext: &mut Vec<SwapExtent>,
    start_page: u64,
    nr_pages: u64,
    start_block: u64,
) -> Result<(), KernelError> {
    if let Some(l) = ext.last_mut()
        && l.start_page + l.nr_pages == start_page
        && l.start_block + l.nr_pages == start_block
    {
        l.nr_pages += nr_pages;
        return Ok(());
    }
    ext.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
    ext.push(SwapExtent {
        start_page,
        nr_pages,
        start_block,
    });
    Ok(())
}

/// The device block of a swap file's block `block` (Linux bmap): EINVAL
/// for a hole or a file without ->bmap ("swapfile has holes")
fn swap_bmap(inode: &Inode, block: u64) -> Result<u64, KernelError> {
    match inode.i_mapping().aops().bmap(inode, block) {
        Ok(b) if b != 0 => Ok(b),
        _ => {
            crate::printkln!("swapon: swapfile has holes");
            Err(KernelError::InvalidArgument)
        }
    }
}

/// Map a swap file's pages to its device (Linux
/// generic_swapfile_activate, under i_rwsem): every page-sized run of
/// its blocks that is contiguous and page-aligned on the disk is a
/// slot, in file order, up to `max` (a misaligned or broken run is
/// skipped a block at a time). The extents and the slots mapped (at
/// least 1, so an empty file is "Empty swap-file").
fn generic_swapfile_activate(
    inode: &Inode,
    max: u64,
) -> Result<(Vec<SwapExtent>, u64), KernelError> {
    let blkbits = inode.blkbits();
    let blocks_per_page = PAGE_SIZE >> blkbits;
    let last_block = inode.get_size() >> blkbits;
    let mut ext = Vec::new();
    let (mut probe_block, mut page_no) = (0, 0);
    'probe: while probe_block + blocks_per_page <= last_block && page_no < max {
        crate::task::sched::cond_resched();
        let first_block = swap_bmap(inode, probe_block)?;
        // It must be PAGE_SIZE aligned on-disk
        if first_block & (blocks_per_page - 1) != 0 {
            probe_block += 1;
            continue;
        }
        for block_in_page in 1..blocks_per_page {
            if swap_bmap(inode, probe_block + block_in_page)? != first_block + block_in_page {
                // Discontiguity
                probe_block += 1;
                continue 'probe;
            }
        }
        add_swap_extent(&mut ext, page_no, 1, first_block >> (PAGE_SHIFT - blkbits))?;
        page_no += 1;
        probe_block += blocks_per_page;
    }
    Ok((ext, page_no.max(1)))
}

/// swapon(2): activate a swap partition or file (Linux
/// SYSCALL_DEFINE2(swapon)). Under its mapping host's i_rwsem (the
/// file's inode, or a device's bdev inode): an active swap area is
/// EBUSY (IS_SWAPFILE, whatever path reached it), the header is read
/// through the page cache, a file's pages are mapped to its disk, and
/// S_SWAPFILE is set before its writes are drained, so no write or
/// truncate of the file runs from the mapping to the swap's end. The
/// type is reserved first (Linux alloc_swap_info), the area published
/// under `SWAP_INFO` inside the i_rwsem (enable_swap_info). Unknown
/// flags are EINVAL before anything else.
pub fn sys_swapon(path: UserPtr<u8>, swap_flags: i32) -> KernelResult<()> {
    if swap_flags & !SWAP_FLAGS_VALID != 0 {
        return Err(KernelError::InvalidArgument);
    }
    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    // Given back after everything below is released (dropped last)
    let ty = SwapType::alloc()?;
    let swap_type = ty.0;
    let path = user_path(path)?;
    // The walk's own error (Linux file_open_name's)
    let swap_file =
        crate::fs::namei::path_lookup(crate::fs::namei::Start::Cwd, &path, LookupFlags::open())?;
    let node = swap_file.dentry.get_inode().ok_or(KernelError::NotFound)?;
    // claim_swapfile: a block device opened and claimed for the swap's
    // life (Linux file_open_name O_EXCL: holder the swap area, EBUSY if
    // another holder has it); the holder is the type's slot, unique
    // while the area exists. A file swaps to its filesystem's device.
    let bdev = if node.mode().is_blkdev() {
        let b = crate::block::get_blkdev(node.rdev).ok_or(KernelError::NoDeviceOrAddress)?;
        let slot = core::ptr::from_ref(&SWAP_INFO) as usize + usize::from(swap_type);
        Some(b.open_handle(Some(slot))?)
    } else {
        None
    };
    let inode = match &bdev {
        Some(b) => b.bd_inode.clone(),
        None => node,
    };
    let lock = inode.lock();
    if swap_file.dentry.d_unlinked() {
        return Err(KernelError::NotFound);
    }
    if inode.is_swapfile() {
        return Err(KernelError::Busy);
    }
    // Read the swap header (Linux read_mapping_folio), off the stack
    let mut hdr = crate::util::kmem::try_vec(PAGE_SIZE as usize, 0u8)?;
    read_header(&inode, &mut hdr)?;
    // No slots past the end of the file or device (Linux
    // read_swap_header: i_size of either)
    let size = bdev.as_ref().map_or(inode.get_size() / PAGE_SIZE, |b| {
        b.nr_sects() / SECTORS_PER_PAGE
    });
    let hdr = <&[u8; PAGE_SIZE as usize]>::try_from(hdr.as_slice())
        .map_err(|_| KernelError::InvalidArgument)?;
    let (mut max, nr_bad) = parse_header(hdr, size, bdev.is_none())?;
    // setup_swap_extents: a file's pages mapped to its disk
    let file_map = match &bdev {
        Some(_) => None,
        None => {
            let (ext, pages) = generic_swapfile_activate(&inode, max)?;
            max = pages;
            let sb = inode.superblock().ok_or(KernelError::InvalidArgument)?;
            let b = sb.bdev().ok_or(KernelError::InvalidArgument)?.clone();
            Some((b, ext))
        }
    };
    // No usable slot past the header (Linux "Empty swap-file")
    if max <= 1 {
        return Err(KernelError::InvalidArgument);
    }
    let priority = if swap_flags & SWAP_FLAG_PREFER != 0 {
        (swap_flags & SWAP_FLAG_PRIO_MASK) as i16
    } else {
        -1
    };
    // Allocated before it takes its backing, whose release (a device's
    // close, an iput) a failure leaves for after the unlock (Linux
    // bad_swap: filp_close after inode_unlock)
    let mut si = try_arc(SwapInfo::new(
        (None, None),
        file_map,
        swap_type,
        (max, badpages(hdr, nr_bad)),
        priority,
    )?)?;
    let pages = si.pages;
    let s = Arc::get_mut(&mut si).expect("swapon: a new area is unshared");
    (s.inode, s.bdev) = match bdev {
        Some(b) => (None, Some(b)),
        None => (Some(inode.clone()), None),
    };
    s.swap_file = Some(swap_file);
    // Flush any pending I/O and dirty pages before the area is used
    // (Linux: S_SWAPFILE, then inode_drain_writes)
    inode.set_swapfile(true);
    if let Err(e) = inode_drain_writes(&inode) {
        inode.set_swapfile(false);
        drop(lock);
        drop(si);
        return Err(e);
    }
    // Linux enable_swap_info: listed, SWP_WRITEOK, its slots counted,
    // under swap_lock
    {
        let mut t = SWAP_INFO.write();
        t.dev[swap_type as usize] = Some(si);
        t.rebuild_avail();
        crate::sync::Sole::sole_add(&TOTAL_SWAP_PAGES, pages);
    }
    ty.keep();
    drop(lock);
    Ok(())
}

/// Wait out direct I/O and write back the dirty pages of `inode`
/// (Linux inode_drain_writes); the caller holds its i_rwsem
fn inode_drain_writes(inode: &Inode) -> KernelResult<()> {
    inode.inode_dio_wait();
    crate::mm::cache::filemap::write_and_wait(inode)
}

/// The enabled device whose swap file (or device inode) is `inode`,
/// SWP_WRITEOK taken from it so no other swapoff finds it and its
/// slots no longer counted in the total (Linux swapoff under
/// swap_lock: p->swap_file->f_mapping == mapping among the SWP_WRITEOK
/// areas, then del_from_avail_list and total_swap_pages -= p->pages)
fn swapoff_find(inode: &Inode) -> Option<Arc<SwapInfo>> {
    let mut tbl = SWAP_INFO.write();
    let si = tbl
        .dev
        .iter()
        .flatten()
        .find(|si| si.writeok() && core::ptr::eq(si.swapfile_inode(), inode))?
        .clone();
    si.set_writeok(false);
    tbl.rebuild_avail();
    crate::sync::Sole::sole_add(&TOTAL_SWAP_PAGES, si.pages.wrapping_neg());
    Some(si)
}

/// A swapoff that failed gives its device back (Linux
/// reinsert_swap_info: SWP_WRITEOK and its slots in the total again,
/// under swap_lock)
fn reinsert_swap_info(si: &SwapInfo) {
    let mut tbl = SWAP_INFO.write();
    si.set_writeok(true);
    tbl.rebuild_avail();
    crate::sync::Sole::sole_add(&TOTAL_SWAP_PAGES, si.pages);
}

/// swapoff(2): bring every page of a swap area back into memory and
/// deactivate it (Linux try_to_unuse), with no swapoff lock held while
/// it empties the device
pub fn sys_swapoff(path: UserPtr<u8>) -> KernelResult<()> {
    if !capable(CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    let path = user_path(path)?;
    // A nonexistent file is ENOENT, an existing non-swap file EINVAL;
    // the area is found by its mapping, whatever path names it (Linux
    // swapoff: file_open_name, then f_mapping)
    let p = kern_path(&path, LookupFlags::open())?;
    let victim = mapping_host(p.dentry.get_inode().ok_or(KernelError::NotFound)?)?;
    // No new slots from it (an allocator past get_swap_page's filter
    // rechecks under `map`); only this swapoff takes it out of the table
    let si = swapoff_find(&victim).ok_or(KernelError::InvalidArgument)?;
    let t = si.swap_type;
    if let Err(e) = super::swap_state::try_to_unuse(&si) {
        reinsert_swap_info(&si);
        return Err(e);
    }
    // Wait for every use of the device to end (Linux percpu_ref_kill,
    // synchronize_rcu, wait_for_completion(&p->comp)): from here the
    // last `Arc`s are the table's and this one, dropped below, so the
    // device is released here, in process context
    si.users.kill();
    si.users.wait();
    let table = {
        let mut tbl = SWAP_INFO.write();
        let taken = tbl.dev[t as usize].take();
        tbl.rebuild_avail();
        taken
    };
    let si_inode = si.swapfile_inode();
    let lock = si_inode.lock();
    si_inode.set_swapfile(false);
    drop(lock);
    super::swap_state::destroy_cache(&si);
    drop(table);
    debug_assert_eq!(
        Arc::strong_count(&si),
        1,
        "swapoff: device still referenced"
    );
    drop(si);
    // Last: a new area of this type may claim a device with its holder
    free_type(t);
    Ok(())
}

/// Free slots of the devices taking new ones, less the slots a
/// swapoff's device still holds (Linux nr_swap_pages: below zero while
/// those outnumber the rest's free ones)
fn nr_swap_pages() -> i64 {
    TOTAL_SWAP_PAGES.load(Ordering::Relaxed) as i64 - TOTAL_SWAP_USED.load(Ordering::Relaxed) as i64
}

/// Over half of swap is in use (Linux vm_swap_full): a page read back
/// gives its slot up at once rather than keep a clean copy
pub fn swap_full() -> bool {
    nr_swap_pages() * 2 < TOTAL_SWAP_PAGES.load(Ordering::Relaxed) as i64
}

/// Swap totals in pages: (total, free) (Linux si_swapinfo: meminfo,
/// sysinfo): a swapoff's device counts its slots still in use in both
pub fn swap_totals() -> (u64, u64) {
    let tbl = SWAP_INFO.read();
    let unused: u64 = tbl
        .dev
        .iter()
        .flatten()
        .filter(|si| !si.writeok())
        .map(|si| si.inuse.load(Ordering::Relaxed))
        .sum();
    let total = TOTAL_SWAP_PAGES.load(Ordering::Relaxed) + unused;
    let free = (nr_swap_pages() + unused as i64).max(0) as u64;
    drop(tbl);
    (total, free)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(last_page: u32, version: u32) -> [u8; PAGE_SIZE as usize] {
        let mut h = [0u8; PAGE_SIZE as usize];
        h[SWAP_MAGIC_OFFSET..SWAP_MAGIC_OFFSET + 10].copy_from_slice(SWAP_MAGIC);
        h[1024..1028].copy_from_slice(&version.to_le_bytes());
        h[1028..1032].copy_from_slice(&last_page.to_le_bytes());
        h
    }

    #[test]
    fn header_sizes_the_area() {
        // mkswap of 64MB: last_page 16383, slots 1..=16383
        assert_eq!(
            parse_header(&hdr(16383, 1), u64::MAX, false),
            Ok((16384, 0))
        );
        assert!(parse_header(&hdr(16383, 1), 1000, false).is_err());
        assert_eq!(parse_header(&hdr(16383, 1), 16384, true), Ok((16384, 0)));
        assert!(parse_header(&hdr(16383, 2), u64::MAX, false).is_err());
        assert!(parse_header(&hdr(0, 1), u64::MAX, false).is_err());
        let mut bad = hdr(10, 1);
        bad[SWAP_MAGIC_OFFSET] = b'X';
        assert!(parse_header(&bad, u64::MAX, false).is_err());
    }

    /// `hdr` with the bad-page list `bad`
    fn with_bad(mut hdr: [u8; PAGE_SIZE as usize], bad: &[u32]) -> [u8; PAGE_SIZE as usize] {
        let nr = SWAP_HEADER_INFO_OFFSET + 8;
        hdr[nr..nr + 4].copy_from_slice(&(bad.len() as u32).to_ne_bytes());
        for (i, b) in bad.iter().enumerate() {
            let at = SWAP_BADPAGES_OFFSET + 4 * i;
            hdr[at..at + 4].copy_from_slice(&b.to_ne_bytes());
        }
        hdr
    }

    #[test]
    fn header_bad_pages() {
        assert_eq!(MAX_SWAP_BADPAGES, 637);
        let h = with_bad(hdr(7, 1), &[3, 5]);
        // A device's header lists them; a regular file's may not
        assert_eq!(parse_header(&h, u64::MAX, false), Ok((8, 2)));
        assert!(parse_header(&h, u64::MAX, true).is_err());
        assert_eq!(badpages(&h, 2).collect::<Vec<_>>(), [3, 5]);
        // More than the header holds
        let mut over = hdr(7, 1);
        let nr = SWAP_HEADER_INFO_OFFSET + 8;
        over[nr..nr + 4].copy_from_slice(&638u32.to_ne_bytes());
        assert!(parse_header(&over, u64::MAX, false).is_err());
    }

    /// An area of `max` slots with the bad pages `bad`
    fn area(max: u64, bad: &[u64]) -> Result<SwapInfo, KernelError> {
        SwapInfo::new((None, None), None, 0, (max, bad.iter().copied()), 0)
    }

    #[test]
    fn bad_pages_are_never_handed_out() {
        let si = area(8, &[3, 5]).unwrap();
        assert_eq!(si.pages, 5);
        let mut got = Vec::new();
        while let Some(s) = si.alloc_slot() {
            got.push(s);
        }
        assert_eq!(got, [1, 2, 4, 6, 7]);
        // No count changes on one, and none is reported
        assert_eq!(si.update(3, |_| Some(0)), None);
        assert_eq!(si.count(3), 0);
        assert!(!si.has_cache(5));
        // The header page, a slot past the area, one listed twice
        assert!(area(8, &[0]).is_err());
        assert!(area(8, &[8]).is_err());
        assert!(area(8, &[3, 3]).is_err());
        // Nothing left to use
        assert!(area(3, &[1, 2]).is_err());
        assert!(area(1, &[]).is_err());
    }

    #[test]
    fn slot_counts_and_cache_bit() {
        let si = area(4, &[]).unwrap();
        let a = si.alloc_slot().unwrap();
        let b = si.alloc_slot().unwrap();
        assert_eq!((a, b), (1, 2));
        assert_eq!(si.inuse.load(Ordering::Relaxed), 2);
        // A PTE took the slot, then the cache let go: one reference left
        assert_eq!(si.update(a, |c| Some(c + 1)), Some(SWAP_HAS_CACHE | 1));
        assert_eq!(si.update(a, |c| Some(c & !SWAP_HAS_CACHE)), Some(1));
        assert_eq!(si.count(a), 1);
        // The last reference frees it; rolling cluster_next allocates 3, then wraps to 1
        assert_eq!(si.update(a, |c| Some(c - 1)), Some(0));
        assert_eq!(si.inuse.load(Ordering::Relaxed), 1);
        assert_eq!(si.alloc_slot(), Some(3));
        assert_eq!(si.alloc_slot(), Some(1));
        assert_eq!(si.alloc_slot(), None);
        // The header slot is never touched
        assert_eq!(si.update(0, |_| Some(0)), None);
    }

    #[test]
    fn bitmap_multiword_alloc_free_and_wrap() {
        // 200 slots spans 4 u64 words (bits 1..=199 usable)
        let si = area(200, &[]).unwrap();
        let mut got = Vec::new();
        while let Some(s) = si.alloc_slot() {
            got.push(s);
        }
        assert_eq!(got.len(), 199);
        assert_eq!(got[0], 1);
        assert_eq!(got[198], 199);
        assert_eq!(si.alloc_slot(), None);

        // Free scattered slots across different 64-bit words and reallocate all
        for s in [199u64, 130, 64, 63, 1] {
            assert_eq!(si.update(s, |_| Some(0)), Some(0));
        }
        let mut again = Vec::new();
        while let Some(s) = si.alloc_slot() {
            again.push(s);
        }
        again.sort_unstable();
        assert_eq!(again, [1, 63, 64, 130, 199]);
        assert_eq!(si.alloc_slot(), None);
    }

    #[test]
    fn swap_extents() {
        let mut ext = Vec::new();
        // Pages 0..3 at device pages 10..13, then 3 at 20, 4 at 21
        for (page, block) in [(0, 10), (1, 11), (2, 12), (3, 20), (4, 21)] {
            add_swap_extent(&mut ext, page, 1, block).unwrap();
        }
        assert_eq!(ext.len(), 2);
        let got: Vec<_> = (0..6).map(|o| extent_block(&ext, o)).collect();
        assert_eq!(
            got,
            [Some(10), Some(11), Some(12), Some(20), Some(21), None]
        );
    }
}
