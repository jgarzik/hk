//! Address ranges a test maps, changes and unmaps piece by piece

use crate::arch::*;
use crate::buf::{Pod, Span};
use crate::cmd::shm;
use crate::ipc::sys_shmctl;
use crate::map::Map;
use crate::mm::{sys_mmap, sys_mremap, sys_munmap};
use crate::types::{
    MADV_COLD, MADV_DODUMP, MADV_DOFORK, MADV_DONTDUMP, MADV_KEEPONFORK, MADV_NORMAL, MADV_PAGEOUT,
    MADV_RANDOM, MADV_SEQUENTIAL, MADV_WILLNEED, MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE,
    MAP_PRIVATE, MREMAP_DONTUNMAP, MREMAP_FIXED, MS_ASYNC, PROT_NONE, PROT_READ, PROT_WRITE,
};
use core::ptr;
use core::sync::atomic::AtomicU32;

const PAGE: u64 = 4096;
const EEXIST: i64 = -17;
/// Separate ranges one value can hold
const MAX: usize = 64;

/// A set of address ranges mapped by its own calls, unmapped on drop
///
/// The calls take any address, as the system calls do, and return what those
/// return. One that could change memory mapped by someone else panics before
/// it is made, and the panic names the place of the call. As with
/// [`Map`](crate::Map), the memory is read and written by copy and referred to
/// as atomics only, and an access its protection or file does not allow is a
/// signal.
///
/// # Invariants
/// `own[..n]` are mapped, by this value's calls, and are this value's alone;
/// they are disjoint and do not touch.
pub struct Space {
    own: [(u64, u64); MAX],
    n: usize,
    /// Segments attached: address and length
    shm: [(u64, u64); 4],
}

impl Default for Space {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether the kernel refuses `addr..addr + len` whatever the call, or has
/// nothing to do there: unaligned, empty, or wrapping
fn refused(addr: u64, len: u64) -> bool {
    !addr.is_multiple_of(PAGE)
        || len == 0
        || len
            .checked_next_multiple_of(PAGE)
            .is_none_or(|l| addr.checked_add(l).is_none())
}

/// Where `len` bytes at `addr`, rounded up to pages, end; panics past 2^64
fn end(addr: u64, len: u64) -> u64 {
    let len = len.checked_next_multiple_of(PAGE);
    len.and_then(|l| addr.checked_add(l)).expect("range")
}

/// Whether nothing is mapped in `lo..hi`: the kernel places a mapping there
/// if asked not to replace any, or the addresses cannot be had
fn free(lo: u64, hi: u64) -> bool {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE;
    let r = sys_mmap(lo, hi - lo, PROT_NONE, flags, -1, 0);
    if r.cast_unsigned() == lo {
        // SAFETY: mapped just now
        unsafe { sys_munmap(lo, hi - lo) };
    }
    match r {
        EEXIST => false,
        // Past the end of user space or a limit, which may be so for a part
        ..0 if hi - lo > PAGE => {
            assert!(hi - lo <= 64 * PAGE, "cannot tell what is mapped");
            let mut pages = (lo..hi).step_by(PAGE as usize);
            pages.all(|p| free(p, p + PAGE))
        }
        _ => true,
    }
}

/// Whether `advice` leaves every byte as it is, here and in a child: such
/// advice may go to memory mapped by someone else
fn keeps(advice: i32) -> bool {
    matches!(
        advice,
        MADV_NORMAL
            | MADV_RANDOM
            | MADV_SEQUENTIAL
            | MADV_WILLNEED
            | MADV_DOFORK
            | MADV_DODUMP
            | MADV_DONTDUMP
            | MADV_KEEPONFORK
            | MADV_COLD
            | MADV_PAGEOUT
    )
}

/// Whether `page` can be an address of a mapping
fn user(page: u64) -> bool {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE | MAP_NORESERVE;
    let r = sys_mmap(page, PAGE, PROT_NONE, flags, -1, 0);
    if r.cast_unsigned() == page {
        // SAFETY: mapped just now
        unsafe { sys_munmap(page, PAGE) };
    }
    r.cast_unsigned() == page || r == EEXIST
}

const MAP_NORESERVE: u32 = 0x4000;
const SHM_RND: i32 = 0o20000;
const SHM_REMAP: i32 = 0o40000;

/// The word at any address; a signal if it cannot be read
///
/// The access is the processor's, not the language's: what is there, or
/// whether anything is, does not matter to the compiler.
pub fn load(addr: u64) -> u64 {
    load_word(addr)
}

impl Space {
    pub const fn new() -> Self {
        Self {
            own: [(0, 0); MAX],
            n: 0,
            shm: [(0, 0); 4],
        }
    }

    /// Take `lo..hi` out of the set
    fn remove(&mut self, lo: u64, hi: u64) {
        let (old, n) = (self.own, self.n);
        self.n = 0;
        for &(s, e) in &old[..n] {
            for (s, e) in [(s, e.min(lo)), (s.max(hi), e)] {
                if s < e {
                    self.push(s, e);
                }
            }
        }
    }

    #[track_caller]
    fn push(&mut self, lo: u64, hi: u64) {
        assert!(self.n < MAX, "too many ranges");
        self.own[self.n] = (lo, hi);
        self.n += 1;
    }

    /// Put `lo..hi` into the set, as one range with those it meets
    #[track_caller]
    fn insert(&mut self, mut lo: u64, mut hi: u64) {
        let mut i = 0;
        while i < self.n {
            let (s, e) = self.own[i];
            if s <= hi && lo <= e {
                (lo, hi) = (lo.min(s), hi.max(e));
                self.n -= 1;
                self.own[i] = self.own[self.n];
                i = 0;
            } else {
                i += 1;
            }
        }
        self.push(lo, hi);
    }

    /// Take over `len` bytes at `addr` that were mapped by other means
    ///
    /// # Safety
    /// They are mapped, and nothing else refers to them or unmaps them.
    #[track_caller]
    pub unsafe fn adopt(&mut self, addr: u64, len: u64) {
        self.insert(addr, end(addr, len));
    }

    /// Give `len` bytes at `addr` up; they stay as they are
    #[track_caller]
    pub fn release(&mut self, addr: u64, len: u64) {
        self.remove(addr, end(addr, len));
    }

    /// Panic unless a call that changes `addr..addr + len` is refused or
    /// meets only this value's ranges
    #[track_caller]
    fn check(&self, addr: u64, len: u64) {
        if refused(addr, len) {
            return;
        }
        let (mut lo, hi) = (addr, end(addr, len));
        while lo < hi {
            let mut gap = hi;
            let mut next = lo;
            for &(s, e) in &self.own[..self.n] {
                if s <= lo && lo < e {
                    next = e;
                } else if s > lo {
                    gap = gap.min(s);
                }
            }
            if next == lo {
                assert!(free(lo, gap), "mapped by someone else");
                next = gap;
            }
            lo = next;
        }
    }

    /// As [`Self::check`], for a call that ends at the first page not mapped
    #[track_caller]
    fn check_run(&self, addr: u64, len: u64) {
        if refused(addr, len) {
            return;
        }
        let (mut lo, hi) = (addr, end(addr, len));
        while lo < hi {
            let own = self.own[..self.n].iter().find(|r| r.0 <= lo && lo < r.1);
            let Some(&(_, e)) = own else {
                assert!(free(lo, lo + PAGE), "mapped by someone else");
                return;
            };
            lo = e;
        }
    }

    /// Take over the memory of `map`; its address
    #[track_caller]
    pub fn take(&mut self, map: Map) -> u64 {
        let len = map.len();
        let at = map.leak();
        self.insert(at, end(at, len));
        at
    }

    /// After a call that failed but may have unmapped part of
    /// `addr..addr + len`: hold on only to what is mapped for certain
    fn recheck(&mut self, addr: u64, len: u64) {
        if refused(addr, len) {
            return;
        }
        let hi = end(addr, len);
        let (old, n) = (self.own, self.n);
        for &(s, e) in &old[..n] {
            let (s, e) = (s.max(addr), e.min(hi));
            // Anonymous sync does nothing but look for holes
            // SAFETY: takes numbers only
            if s < e && unsafe { syscall!(SYS_MSYNC, s, e - s, MS_ASYNC) } != 0 {
                self.remove(s, e);
            }
        }
    }

    #[track_caller]
    pub fn mmap(&mut self, addr: u64, len: u64, prot: u32, flags: u32, fd: i32, off: u64) -> i64 {
        let fixed = flags & MAP_FIXED != 0 && flags & MAP_FIXED_NOREPLACE == 0;
        if fixed {
            self.check(addr, len);
        }
        // SAFETY: replaces at most this value's own ranges, to whose bytes
        // `&mut self` says there are no references
        let r = unsafe { syscall!(SYS_MMAP, addr, len, prot, flags, fd, off) };
        if r >= 0 {
            let at = r.cast_unsigned();
            self.insert(at, end(at, len));
        } else if fixed {
            self.recheck(addr, len);
        }
        r
    }

    #[track_caller]
    pub fn munmap(&mut self, addr: u64, len: u64) -> i64 {
        // A range with a part past the end of user space is refused whole
        if !refused(addr, len) && user(end(addr, len) - PAGE) {
            self.check(addr, len);
        }
        // SAFETY: only this value's own ranges, not referred to
        let r = unsafe { sys_munmap(addr, len) };
        if r == 0 && len != 0 {
            self.remove(addr, end(addr, len));
        }
        r
    }

    #[track_caller]
    pub fn mprotect(&self, addr: u64, len: u64, prot: u32) -> i64 {
        // Allowing both, it takes nothing from a reference to the memory
        const RW: u32 = PROT_READ | PROT_WRITE;
        if prot & RW != RW {
            self.check_run(addr, len);
        }
        // SAFETY: takes access only from this value's own ranges, whose users
        // expect signals
        unsafe { syscall!(SYS_MPROTECT, addr, len, prot) }
    }

    #[track_caller]
    pub fn madvise(&self, addr: u64, len: u64, advice: i32) -> i64 {
        if !keeps(advice) {
            self.check(addr, len);
        }
        // SAFETY: changes bytes of this value's own ranges only, which may
        // change at any time
        unsafe { syscall!(SYS_MADVISE, addr, len, advice) }
    }

    #[track_caller]
    pub fn mremap(&mut self, old: u64, old_len: u64, new_len: u64, flags: u32, new: u64) -> i64 {
        let fixed = flags & MREMAP_FIXED != 0;
        self.check(old, old_len);
        if fixed {
            self.check(new, new_len);
        }
        // SAFETY: changes only this value's own ranges, not referred to
        let r = unsafe { sys_mremap(old, old_len, new_len, flags, new) };
        if r >= 0 {
            let at = r.cast_unsigned();
            if flags & MREMAP_DONTUNMAP == 0 && old_len != 0 {
                self.remove(old, end(old, old_len));
            }
            self.insert(at, end(at, new_len));
        } else {
            self.recheck(old, old_len);
            if fixed {
                self.recheck(new, new_len);
            }
        }
        r
    }

    /// shmat; panics if a segment is attached whose size cannot be read
    #[track_caller]
    pub fn shmat(&mut self, id: i32, addr: u64, flags: i32) -> i64 {
        // shm_segsz follows the 48 bytes of shm_perm
        let mut ds = [0u64; 14];
        let known = sys_shmctl(id, shm::IPC_STAT, &mut ds) == 0;
        let len = end(0, ds[6]);
        let remap = flags & SHM_REMAP != 0 && addr != 0;
        // The address the kernel uses (SHMLBA is a page on both machines)
        let at = if flags & SHM_RND != 0 {
            addr - addr % PAGE
        } else {
            addr
        };
        if remap {
            assert!(known);
            self.check(at, len);
        }
        // SAFETY: replaces at most this value's own ranges
        let r = unsafe { syscall!(SYS_SHMAT, id, addr, flags) };
        if r >= 0 {
            assert!(known);
            let at = r.cast_unsigned();
            let slot = self.shm.iter_mut().find(|s| s.1 == 0);
            *slot.expect("too many segments") = (at, len);
            self.insert(at, end(at, len));
        } else if remap {
            self.recheck(at, len);
        }
        r
    }

    /// shmdt of a segment [`Self::shmat`] attached
    #[track_caller]
    pub fn shmdt(&mut self, addr: u64) -> i64 {
        let mine = self.shm.iter_mut().find(|s| s.0 == addr && s.1 != 0);
        let (at, len) = core::mem::take(mine.expect("not attached here"));
        // SAFETY: a segment of this value, not referred to
        let r = unsafe { syscall!(SYS_SHMDT, at) };
        if r == 0 {
            self.remove(at, end(at, len));
        }
        r
    }

    /// The address of `n` bytes at `addr`, which are this value's
    #[track_caller]
    fn at(&self, addr: u64, n: usize) -> *mut u8 {
        let end = addr.checked_add(n as u64);
        let mine = |&(s, e): &(u64, u64)| s <= addr && end.is_some_and(|end| end <= e);
        assert!(self.own[..self.n].iter().any(mine), "not mapped here");
        ptr::with_exposed_provenance_mut(addr as usize)
    }

    #[track_caller]
    pub fn get<T: Pod + Copy>(&self, addr: u64) -> T {
        let p = self.at(addr, size_of::<T>()).cast::<T>();
        assert!(p.is_aligned());
        // SAFETY: mapped, aligned, and any bytes are a `T`
        unsafe { p.read_volatile() }
    }

    #[track_caller]
    pub fn put<T: Pod + Copy>(&self, addr: u64, v: T) {
        let p = self.at(addr, size_of::<T>()).cast::<T>();
        assert!(p.is_aligned());
        // SAFETY: mapped and aligned, and nothing but atomics refers to it
        unsafe { p.write_volatile(v) }
    }

    /// The word at `addr`
    #[track_caller]
    pub fn word(&self, addr: u64) -> &AtomicU32 {
        let p = self.at(addr, 4).cast::<AtomicU32>();
        assert!(p.is_aligned());
        // SAFETY: mapped as long as `self` is borrowed, and aligned; any
        // bytes are valid
        unsafe { &*p }
    }

    /// Byte `i` of `n` at `addr` from `f(i)`
    #[track_caller]
    pub fn write_with(&self, addr: u64, n: usize, f: impl Fn(usize) -> u8) {
        let p = self.at(addr, n);
        for i in 0..n {
            // SAFETY: mapped, and nothing but atomics refers to it
            unsafe { p.add(i).write_volatile(f(i)) };
        }
    }

    /// Copy `data` in at `addr`
    #[track_caller]
    pub fn write(&self, addr: u64, data: &[u8]) {
        self.write_with(addr, data.len(), |i| data[i]);
    }

    /// `n` bytes `b` at `addr`
    #[track_caller]
    pub fn fill(&self, addr: u64, n: usize, b: u8) {
        self.write_with(addr, n, |_| b);
    }

    /// Copy `out.len()` bytes at `addr` out
    #[track_caller]
    pub fn read(&self, addr: u64, out: &mut [u8]) {
        let p = self.at(addr, out.len());
        for (i, b) in out.iter_mut().enumerate() {
            // SAFETY: mapped
            *b = unsafe { p.add(i).read_volatile() };
        }
    }

    /// The first of `n` bytes at `addr` that `f(i)` does not give
    #[track_caller]
    pub fn differs(&self, addr: u64, n: usize, f: impl Fn(usize) -> u8) -> Option<usize> {
        let p = self.at(addr, n);
        // SAFETY: mapped
        (0..n).find(|&i| unsafe { p.add(i).read_volatile() } != f(i))
    }

    /// Whether the bytes at `addr` are `data`
    #[track_caller]
    pub fn is(&self, addr: u64, data: &[u8]) -> bool {
        self.differs(addr, data.len(), |i| data[i]).is_none()
    }

    /// `n` bytes at `addr` for a call
    #[track_caller]
    pub fn span(&self, addr: u64, n: usize) -> Span<'_> {
        // SAFETY: mapped as long as the span borrows `self`, and nothing
        // but atomics refers to it
        unsafe { Span::new(self.at(addr, n), n) }
    }
}

impl Drop for Space {
    #[track_caller]
    fn drop(&mut self) {
        for &(s, e) in &self.own[..self.n] {
            // SAFETY: this value's own range, at its end
            unsafe { sys_munmap(s, e - s) };
        }
    }
}
