//! Per-task file descriptor tables (Linux files_struct)
//!
//! Each task points at a `Files` table, shared by CLONE_FILES or copied
//! by fork. `Task.files` is under the task's alloc_lock (Linux
//! task_lock; lock-free for the task itself); the table has its own
//! lock.
//!
//! ## Locking
//!
//! `Files` wraps the table's `crate::sync::Spinlock` (Linux
//! files->file_lock), a leaf: nothing is allocated, flushed or closed
//! under it. A table too small for a new descriptor is replaced by a
//! bigger one allocated with the lock dropped (Linux expand_files,
//! alloc_fdtable); fork's copy is allocated first and made again if
//! the table grew meanwhile (dup_fd). A new descriptor is reserved
//! under the lock and its file installed later (get_unused_fd_flags,
//! fd_install). Closing detaches the file under the lock and flushes
//! it (the closer's POSIX locks go) after the unlock (Linux
//! file_close_fd_locked, then filp_close after spin_unlock);
//! close_range, exec's close-on-exec and the last reference's close
//! take one descriptor per lock hold. A task's last reference to its
//! table is dropped after its alloc_lock is released, never under it.
//!
//! Lookups take no lock (Linux fdget, __fget_files_rcu): the slots are
//! published for RCU readers (`util::rcuslots`), written under the lock,
//! a grown table's old slots freed a grace period after the new ones
//! are published (Linux expand_fdtable's rcu_assign_pointer and
//! free_fdtable_rcu); a reader takes a reference unless the file is
//! going and checks the slot and the table again. A table no other
//! task uses is read with no reference at all ([`fdget_raw`], Linux
//! __fget_light): only its own task changes it.

use super::current::current;
use super::{FD_CLOEXEC, Task};
use crate::fs::{File, FileRef};
use crate::sync::rcu;
use crate::sync::waitqueue::WaitQueue;
use crate::sync::{Spinlock, SpinlockGuard};
use crate::util::bitmap::{
    self, BITS, clear_bit, find_last_bit, find_next_bit, find_next_zero_bit, set_bit, test_bit,
};
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::rcuslots::{Lookup, RcuRef, RcuSlots, SlotsOwner, SlotsRef};
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU32, Ordering};

/// Slots of a new table (Linux NR_OPEN_DEFAULT)
const NR_OPEN_DEFAULT: usize = BITS;

/// fs.nr_open (Linux sysctl_nr_open): no descriptor at or above it, and
/// no RLIMIT_NOFILE hard limit above it
static NR_OPEN: AtomicU32 = AtomicU32::new(1024 * 1024);
/// Its range (Linux sysctl_nr_open_min, sysctl_nr_open_max)
const NR_OPEN_MIN: i64 = BITS as i64;
const NR_OPEN_MAX: i64 = i32::MAX as i64 & -(BITS as i64);

pub fn nr_open() -> u64 {
    u64::from(NR_OPEN.load(Ordering::Relaxed))
}

/// `/proc/sys/fs/file-max` (Linux fs/file_table.c files_stat.max_files)
static FILE_MAX: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1_048_576);

/// /proc/sys/fs files of the descriptor table
pub static FS_CTLS: &[crate::sysctl::Ctl] = &[
    crate::sysctl::Ctl::ints_ro("fs/dentry-state", crate::fs::dentry::dentry_state),
    crate::sysctl::Ctl::u32(
        "fs/nr_open",
        0o644,
        &NR_OPEN,
        NR_OPEN_MIN as u32,
        NR_OPEN_MAX as u32,
    ),
    crate::sysctl::Ctl::u64("fs/file-max", 0o644, &FILE_MAX, 0, i64::MAX as u64),
];

/// File descriptor number newtype (prevents mixing descriptors with counts,
/// flags, or errno values).
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fd(i32);

impl Fd {
    /// Wrap a raw ABI file descriptor number (converted at the syscall or
    /// user-struct boundary; may be negative, e.g. `AT_FDCWD` or an invalid
    /// descriptor rejected with `EBADF`).
    #[inline]
    pub const fn from_raw(raw: i32) -> Self {
        Self(raw)
    }

    /// Return the raw ABI `i32` descriptor number.
    #[inline]
    pub const fn raw(self) -> i32 {
        self.0
    }

    /// Non-negative descriptor table index, or `None` if negative.
    #[inline]
    pub const fn index(self) -> Option<usize> {
        if self.0 >= 0 {
            Some(self.0 as usize)
        } else {
            None
        }
    }
}

impl core::fmt::Display for Fd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&self.0, f)
    }
}

impl From<Fd> for i32 {
    #[inline]
    fn from(fd: Fd) -> i32 {
        fd.0
    }
}

impl From<Fd> for i64 {
    #[inline]
    fn from(fd: Fd) -> i64 {
        i64::from(fd.0)
    }
}

/// One descriptor table (Linux struct fdtable): `max_fds` slots, fixed
/// when it is allocated, and three bitmaps: `open` (bit `fd` set while
/// `fd` is reserved or holds a file), `cloexec`, and `full` (bit `w` set
/// while word `w` of `open` is all ones). Finding the lowest free
/// descriptor skips full words through `full`. Nothing here allocates
/// but [`Fdt::alloc`], which the caller runs with the table lock dropped.
struct Fdt<F: RcuRef> {
    /// The slots: empty while free or reserved but not installed yet
    fd: SlotsOwner<F>,
    /// `open`, then `cloexec` (max_fds / 64 words each), then `full`,
    /// in one block as Linux's
    bits: Box<[u64]>,
}

impl<F: RcuRef> Fdt<F> {
    /// A table for at least `slots_wanted` descriptors (Linux
    /// alloc_fdtable): the next power of two, at least 64; EMFILE when
    /// fs.nr_open leaves fewer than wanted or the slots would pass
    /// INT_MAX bytes, ENOMEM
    fn alloc(slots_wanted: usize) -> KernelResult<Self> {
        let mut nr = slots_wanted.max(NR_OPEN_DEFAULT).next_power_of_two();
        let cap = nr_open() as usize;
        if nr > cap {
            nr = cap & !(BITS - 1);
            if nr < slots_wanted {
                return Err(KernelError::ProcessFileLimit);
            }
        }
        if nr > i32::MAX as usize / core::mem::size_of::<usize>() {
            return Err(KernelError::ProcessFileLimit);
        }
        let words = nr / BITS;
        let fd = SlotsOwner::alloc(nr)?;
        let bits = crate::util::kmem::try_vec(2 * words + words.div_ceil(BITS), 0u64)?;
        Ok(Self {
            fd,
            bits: bits.into_boxed_slice(),
        })
    }

    /// Its size (Linux fdtable->max_fds), a multiple of 64
    fn max_fds(&self) -> usize {
        self.fd.len()
    }

    fn words(&self) -> usize {
        self.fd.len() / BITS
    }

    fn open(&self) -> &[u64] {
        &self.bits[..self.words()]
    }

    fn cloexec(&self) -> &[u64] {
        let w = self.words();
        &self.bits[w..2 * w]
    }

    fn full(&self) -> &[u64] {
        &self.bits[2 * self.words()..]
    }

    /// `open`, `cloexec`, `full`, mutable
    fn bits_mut(&mut self) -> (&mut [u64], &mut [u64], &mut [u64]) {
        let w = self.words();
        let (open, rest) = self.bits.split_at_mut(w);
        let (cloexec, full) = rest.split_at_mut(w);
        (open, cloexec, full)
    }

    fn is_open(&self, fd: usize) -> bool {
        test_bit(self.open(), fd)
    }

    /// Mark `fd` open, close-on-exec or not (Linux __set_open_fd)
    fn set_open(&mut self, fd: usize, cloexec: bool) {
        let (open, ce, full) = self.bits_mut();
        set_bit(open, fd);
        if cloexec {
            set_bit(ce, fd);
        } else {
            clear_bit(ce, fd);
        }
        if open[fd / BITS] == !0 {
            set_bit(full, fd / BITS);
        }
    }

    /// Mark `fd` free (Linux __clear_open_fd)
    fn clear_open(&mut self, fd: usize) {
        let (open, _, full) = self.bits_mut();
        clear_bit(open, fd);
        clear_bit(full, fd / BITS);
    }

    /// Lowest free descriptor at or above `start` (< max_fds), else
    /// max_fds (Linux find_next_fd: the start word first, then the
    /// words `full` says have room)
    fn find_next_fd(&self, start: usize) -> usize {
        let max = self.max_fds();
        let word_end = (start + 1).next_multiple_of(BITS);
        let fd = find_next_zero_bit(self.open(), word_end, start);
        if fd < word_end {
            return fd;
        }
        let bitbit = find_next_zero_bit(self.full(), max / BITS, start / BITS) * BITS;
        if bitbit >= max {
            return max;
        }
        find_next_zero_bit(self.open(), max, start.max(bitbit))
    }

    /// Copy `old`'s bits into this bigger, empty table (Linux
    /// copy_fdtable's bitmaps)
    fn copy_bits_from(&mut self, old: &Fdt<F>) {
        let n = old.max_fds();
        let (open, ce, full) = self.bits_mut();
        let size = open.len() * BITS;
        bitmap::copy_and_extend(open, old.open(), n, size);
        bitmap::copy_and_extend(ce, old.cloexec(), n, size);
        bitmap::copy_and_extend(full, old.full(), n / BITS, size / BITS);
    }
}

/// What a table's growth left over, freed after the unlock: the old
/// bitmaps and the old slots, whose readers' copy is freed a grace
/// period after the new slots are published (Linux free_fdtable_rcu)
#[must_use]
struct Spare<F: RcuRef> {
    _bits: Box<[u64]>,
    _slots: SlotsRef<F>,
}

/// What [`FdTable::alloc_fd`] found
#[derive(Debug, PartialEq, Eq)]
enum Slot {
    /// This descriptor is now reserved
    Fd(Fd),
    /// The table must first grow to hold this one (Linux expand_files)
    Expand(usize),
}

/// A task's descriptors (Linux files_struct: the current fdtable and
/// next_fd, under file_lock). A descriptor is free, reserved (open bit
/// set, no file: between get_unused_fd_flags and fd_install, invisible
/// to lookups) or installed.
pub struct FdTable<F: RcuRef> {
    fdt: Fdt<F>,
    /// No descriptor below this is free (Linux files_struct.next_fd)
    next_fd: usize,
    /// A task is allocating a bigger table with the lock dropped; others
    /// that need one wait for it (Linux files_struct.resize_in_progress,
    /// `Files::expand_files`)
    resize_in_progress: bool,
}

impl<F: RcuRef> FdTable<F> {
    /// An empty table in `fdt`
    fn new(fdt: Fdt<F>) -> Self {
        Self {
            fdt,
            next_fd: 0,
            resize_in_progress: false,
        }
    }

    /// Descriptors the table has room for (Linux fdtable->max_fds)
    pub fn max_fds(&self) -> usize {
        self.fdt.max_fds()
    }

    /// The slots, for readers (Linux files->fdt->fd)
    pub fn slots(&self) -> SlotsRef<F> {
        self.fdt.fd.shared()
    }

    /// A reference to the file at `fd` (Linux files_lookup_fd_locked)
    pub fn get(&self, fd: Fd) -> Option<F> {
        self.fdt.fd.get(fd.index()?)
    }

    /// A file is installed at `fd`
    pub fn is_valid(&self, fd: Fd) -> bool {
        fd.index().is_some_and(|i| self.fdt.fd.is_some(i))
    }

    /// The descriptor flags of `fd`: FD_CLOEXEC or 0 (Linux
    /// get_close_on_exec)
    pub fn get_fd_flags(&self, fd: Fd) -> u32 {
        match fd.index() {
            Some(i) if i < self.max_fds() && test_bit(self.fdt.cloexec(), i) => FD_CLOEXEC,
            _ => 0,
        }
    }

    /// Set the descriptor flags of `fd` (only FD_CLOEXEC is one, Linux
    /// set_close_on_exec); false if no file is installed there
    pub fn set_fd_flags(&mut self, fd: Fd, flags: u32) -> bool {
        let Some(i) = fd.index() else {
            return false;
        };
        if !self.fdt.fd.is_some(i) {
            return false;
        }
        let (_, ce, _) = self.fdt.bits_mut();
        if flags & FD_CLOEXEC != 0 {
            set_bit(ce, i);
        } else {
            clear_bit(ce, i);
        }
        true
    }

    /// Reserve the lowest free descriptor at or above `start` and below
    /// `end` (RLIMIT_NOFILE), with FD_CLOEXEC from `flags` (Linux
    /// alloc_fd): EMFILE at or past `end`; `Slot::Expand` when the table
    /// is too small, to grow and retry
    fn alloc_fd(&mut self, start: usize, flags: u32, end: u64) -> KernelResult<Slot> {
        let max = self.max_fds();
        let mut fd = start.max(self.next_fd);
        if fd < max {
            fd = self.fdt.find_next_fd(fd);
        }
        if fd as u64 >= end {
            return Err(KernelError::ProcessFileLimit);
        }
        if fd >= max {
            return Ok(Slot::Expand(fd));
        }
        if start <= self.next_fd {
            self.next_fd = fd + 1;
        }
        self.fdt.set_open(fd, flags & FD_CLOEXEC != 0);
        // fd < max_fds <= fs.nr_open <= i32::MAX
        Ok(Slot::Fd(Fd::from_raw(fd as i32)))
    }

    /// Whether descriptor `nr` needs a bigger table (Linux expand_files'
    /// checks): EMFILE at or past fs.nr_open
    pub fn need_expand(&self, nr: usize) -> KernelResult<bool> {
        if nr < self.max_fds() {
            return Ok(false);
        }
        if nr as u64 >= nr_open() {
            return Err(KernelError::ProcessFileLimit);
        }
        Ok(true)
    }

    /// Move into `new`, bigger (Linux expand_fdtable: copy_fdtable, then
    /// the new table replaces the old; under resize_in_progress nothing
    /// else grew it); what is left over is returned to free after the
    /// unlock, the caller publishing the new slots ([`slots`](Self::slots))
    /// before it (Linux rcu_assign_pointer(files->fdt, new_fdt)). Err:
    /// `new` is not bigger, handed back unused to free after the unlock
    /// too (Linux __free_fdtable after spin_unlock)
    fn expand(&mut self, mut new: Fdt<F>) -> Result<Spare<F>, Fdt<F>> {
        if new.max_fds() <= self.max_fds() {
            return Err(new);
        }
        new.copy_bits_from(&self.fdt);
        let Fdt { fd, bits } = new;
        let old = self.fdt.fd.grow(fd);
        Ok(Spare {
            _bits: core::mem::replace(&mut self.fdt.bits, bits),
            _slots: old,
        })
    }

    /// Put `file` in the reserved descriptor `fd` (Linux fd_install)
    pub fn install(&mut self, fd: Fd, file: F) {
        let i = fd.index().expect("install: negative fd");
        // A kernel bug otherwise: fd is not reserved, or already holds a
        // file (Linux VFS_BUG_ON)
        assert!(self.fdt.is_open(i) && !self.fdt.fd.is_some(i));
        self.fdt.fd.replace(i, Some(file));
    }

    /// Release the reserved or closed descriptor `fd` (Linux
    /// __put_unused_fd)
    pub fn put_unused(&mut self, fd: Fd) {
        let i = fd.index().expect("put_unused: negative fd");
        self.fdt.clear_open(i);
        self.next_fd = self.next_fd.min(i);
    }

    /// Detach the file at `fd` and free the descriptor, the caller
    /// releasing the file after the unlock (Linux file_close_fd_locked);
    /// None (EBADF) if no file is installed there, a reservation too
    pub fn close_fd(&mut self, fd: Fd) -> Option<F> {
        let i = fd.index().filter(|&i| i < self.max_fds())?;
        let f = self.fdt.fd.replace(i, None)?;
        self.put_unused(fd);
        Some(f)
    }

    /// Install `file` at `fd`, below max_fds, taking out the file there
    /// before, if any, for the caller to close after the unlock (Linux
    /// do_dup2): EBUSY for a descriptor reserved but not installed yet
    pub fn dup2(&mut self, fd: usize, file: F, flags: u32) -> KernelResult<Option<F>> {
        if !self.fdt.fd.is_some(fd) && self.fdt.is_open(fd) {
            return Err(KernelError::Busy);
        }
        let tofree = self.fdt.fd.replace(fd, Some(file));
        self.fdt.set_open(fd, flags & FD_CLOEXEC != 0);
        Ok(tofree)
    }

    /// Detach the lowest installed descriptor in `from..=hi` (Linux
    /// __range_close, one descriptor per lock hold; reserved ones are
    /// passed over)
    pub fn close_next(&mut self, from: usize, hi: usize) -> Option<(usize, F)> {
        let end = hi.min(self.max_fds() - 1);
        let mut fd = from;
        loop {
            fd = find_next_bit(self.fdt.open(), self.max_fds(), fd);
            if fd > end {
                return None;
            }
            if let Some(f) = self.close_fd(Fd::from_raw(fd as i32)) {
                return Some((fd, f));
            }
            fd += 1;
        }
    }

    /// The lowest close-on-exec descriptor at or above `from`, its flag
    /// cleared and its file, if one is installed, detached (Linux
    /// do_close_on_exec, one descriptor per lock hold)
    pub fn take_cloexec(&mut self, from: usize) -> Option<(usize, Option<F>)> {
        let fd = find_next_bit(self.fdt.cloexec(), self.max_fds(), from);
        if fd >= self.max_fds() {
            return None;
        }
        let (_, ce, _) = self.fdt.bits_mut();
        clear_bit(ce, fd);
        Some((fd, self.close_fd(Fd::from_raw(fd as i32))))
    }

    /// Set close-on-exec on `lo..=hi`, open or not (Linux __range_cloexec)
    pub fn range_cloexec(&mut self, lo: usize, hi: usize) {
        let hi = hi.min(self.max_fds() - 1);
        if lo <= hi {
            let (_, ce, _) = self.fdt.bits_mut();
            bitmap::set(ce, lo, hi - lo + 1);
        }
    }

    /// The lowest descriptor at or above `from` with a file installed
    pub fn next_installed(&self, from: usize) -> Option<Fd> {
        let mut fd = from;
        loop {
            fd = find_next_bit(self.fdt.open(), self.max_fds(), fd);
            if fd >= self.max_fds() {
                return None;
            }
            if self.fdt.fd.is_some(fd) {
                return Some(Fd::from_raw(fd as i32));
            }
            fd += 1;
        }
    }

    /// Slots a copy needs: through the last open descriptor, in whole
    /// words (Linux sane_fdtable_size)
    pub fn sane_size(&self) -> usize {
        let max = self.max_fds();
        match find_last_bit(self.fdt.open(), max) {
            l if l < max => (l + 1).next_multiple_of(BITS),
            _ => NR_OPEN_DEFAULT,
        }
    }

    /// A copy in `new`, which holds at least [`sane_size`](Self::sane_size)
    /// slots (Linux dup_fd): each file gains a reference; a reserved
    /// descriptor is free in the copy
    fn dup_into(&self, mut new: Fdt<F>) -> Self {
        let n = self.sane_size();
        let (open, ce, full) = new.bits_mut();
        let size = open.len() * BITS;
        bitmap::copy_and_extend(open, self.fdt.open(), n, size);
        bitmap::copy_and_extend(ce, self.fdt.cloexec(), n, size);
        bitmap::copy_and_extend(full, self.fdt.full(), n / BITS, size / BITS);
        for i in 0..n {
            match self.fdt.fd.get(i) {
                f @ Some(_) => drop(new.fd.replace(i, f)),
                None => new.clear_open(i),
            }
        }
        Self::new(new)
    }

    /// Installed descriptors
    #[cfg(test)]
    pub fn count(&self) -> usize {
        (0..self.max_fds())
            .filter(|&i| self.fdt.fd.is_some(i))
            .count()
    }
}

/// A descriptor table (Linux files_struct)
pub struct Files {
    table: Spinlock<FdTable<FileRef>>,
    /// The table's slots, for lookups under RCU (Linux files->fdt),
    /// replaced under `table`'s lock when it grows
    slots: RcuSlots<FileRef>,
    /// Its identity as a POSIX lock owner (Linux fl_owner): unique, never
    /// reused, kept across an exec that did not have to copy the table
    id: u64,
    /// Tasks using it (Linux files_struct.count): other `Arc` holders
    /// (a /proc reader, kcmp) do not make it shared
    users: core::sync::atomic::AtomicUsize,
    /// Tasks waiting for another's table growth (Linux
    /// files_struct.resize_wait)
    resize_wait: WaitQueue,
}

/// The locked table (Linux spin_lock(&files->file_lock))
pub type FilesGuard<'a> = SpinlockGuard<'a, FdTable<FileRef>>;

/// Source of `Files::id`
static NEXT_FILES_ID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);

/// Close a detached descriptor's file (Linux filp_close): it is flushed
/// and `owner`'s POSIX locks on it go; then the reference is put
fn filp_close(f: FileRef, owner: u64) {
    crate::fs::file::filp_flush(&f, owner);
    drop(f);
}

impl Files {
    fn new(t: FdTable<FileRef>) -> Self {
        // SAFETY: a new table's slots, published only here; the table
        // grows only in `expand_fdtable`, which publishes the new slots
        // in the same lock hold
        let slots = unsafe { RcuSlots::new(t.slots()) };
        Self {
            slots,
            table: Spinlock::new(t),
            id: NEXT_FILES_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed),
            users: core::sync::atomic::AtomicUsize::new(0),
            resize_wait: WaitQueue::new(),
        }
    }

    /// An empty table (Linux files_struct's embedded NR_OPEN_DEFAULT
    /// slots); ENOMEM
    fn empty() -> KernelResult<Self> {
        Ok(Self::new(FdTable::new(Fdt::alloc(NR_OPEN_DEFAULT)?)))
    }

    /// More than one task uses it
    fn shared(&self) -> bool {
        self.users.load(core::sync::atomic::Ordering::Acquire) > 1
    }

    /// Its POSIX lock-owner identity
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Lock the table (Linux spin_lock(&files->file_lock)): for lookups
    /// and descriptor flags; descriptors come and go through the
    /// methods below
    pub fn lock(&self) -> FilesGuard<'_> {
        self.table.lock()
    }

    /// Make room for descriptor `nr` (Linux expand_files): one task at
    /// a time grows the table (resize_in_progress; the others sleep on
    /// `resize_wait` until it is done, then look again), allocating the
    /// bigger one with the lock dropped (expand_fdtable). EMFILE at or
    /// past fs.nr_open, ENOMEM.
    fn expand_files<'a>(
        &'a self,
        mut t: FilesGuard<'a>,
        nr: usize,
    ) -> (FilesGuard<'a>, KernelResult<()>) {
        loop {
            if nr < t.max_fds() {
                return (t, Ok(()));
            }
            if t.resize_in_progress {
                drop(t);
                self.resize_wait
                    .wait_event(|| !self.lock().resize_in_progress);
                t = self.lock();
                continue;
            }
            if let Err(e) = t.need_expand(nr) {
                return (t, Err(e));
            }
            t.resize_in_progress = true;
            drop(t);
            let r = self.expand_fdtable(nr);
            self.resize_wait.wake_all();
            t = self.lock();
            if let Err(e) = r {
                return (t, Err(e));
            }
        }
    }

    /// Replace the table, under resize_in_progress, by one that holds
    /// `nr` (Linux expand_fdtable): allocated and the old one freed with
    /// the lock dropped; ENOMEM, EMFILE (fs.nr_open lowered meanwhile)
    fn expand_fdtable(&self, nr: usize) -> KernelResult<()> {
        let new = Fdt::alloc(nr + 1);
        let mut t = self.lock();
        t.resize_in_progress = false;
        let spare = t.expand(new?);
        // Published before the lock is released: a later change is made
        // in the new slots, which a reader still on the old ones sees
        // through its recheck of the table (Linux rcu_assign_pointer)
        // SAFETY: the slots `expand` just retired were published here;
        // the new ones, published nowhere else, are unchanged since (the
        // same lock hold)
        let retired = spare
            .is_ok()
            .then(|| unsafe { self.slots.replace(t.slots()) });
        drop(t);
        if let Some(r) = retired {
            r.defer();
        }
        // The old table, or the new one unused: freed unlocked
        drop(spare);
        Ok(())
    }

    /// A reference to the file at `fd`, looked up with no lock (Linux
    /// __fget_files_rcu): taken unless the file is going, kept if the
    /// slot and the table are still the same, else looked up again
    pub fn fget(&self, fd: Fd) -> Option<FileRef> {
        let i = fd.index()?;
        let g = rcu::read_lock();
        loop {
            let s = self.slots.read(&g);
            match s.get(i, &g) {
                Lookup::Empty => return None,
                Lookup::Raced => continue,
                Lookup::Got(f) if core::ptr::eq(self.slots.as_ptr(), s) => return Some(f),
                // Grown meanwhile: the reference goes (a put, never
                // sleeping), the new slots are looked at
                Lookup::Got(f) => drop(f),
            }
        }
    }

    /// The file at `fd` with no reference, for a table only the caller
    /// uses (Linux files_lookup_fd_raw)
    fn lookup_raw(&self, fd: Fd) -> Option<NonNull<File>> {
        let i = fd.index()?;
        let g = rcu::read_lock();
        NonNull::new(self.slots.read(&g).as_ptr(i).cast_mut())
    }

    /// Reserve the lowest free descriptor at or above `start` and below
    /// `end` (RLIMIT_NOFILE), FD_CLOEXEC from `flags` (Linux alloc_fd):
    /// EMFILE, ENOMEM
    fn alloc_fd(&self, start: usize, flags: u32, end: u64) -> KernelResult<Fd> {
        let mut t = self.lock();
        loop {
            match t.alloc_fd(start, flags, end)? {
                Slot::Fd(fd) => return Ok(fd),
                Slot::Expand(nr) => {
                    let (g, r) = self.expand_files(t, nr);
                    t = g;
                    r?;
                }
            }
        }
    }

    /// Detach descriptor `fd` for the caller to close after the unlock
    /// (Linux file_close_fd); None (EBADF) if no file is installed there
    pub fn close_fd(&self, fd: Fd) -> Option<FileRef> {
        self.lock().close_fd(fd)
    }

    /// Make `newfd` a copy of `oldfd` with FD_CLOEXEC from `flags`
    /// (Linux ksys_dup3 under file_lock, do_dup2): room for `newfd`
    /// first, then EBADF for no `oldfd` (and for `newfd` past fs.nr_open),
    /// EBUSY for a `newfd` reserved but not installed yet; the file
    /// `newfd` had is closed after the unlock
    pub fn dup3(&self, oldfd: Fd, newfd: usize, flags: u32) -> KernelResult<()> {
        let (mut t, room) = self.expand_files(self.lock(), newfd);
        let file = t.get(oldfd).ok_or(KernelError::BadFd)?;
        room.map_err(|e| match e {
            KernelError::ProcessFileLimit => KernelError::BadFd,
            e => e,
        })?;
        let tofree = t.dup2(newfd, file, flags)?;
        drop(t);
        if let Some(f) = tofree {
            filp_close(f, self.id);
        }
        Ok(())
    }

    /// Close the descriptors in `lo..=hi` (Linux __range_close): one per
    /// lock hold, each closed after the unlock
    pub fn range_close(&self, lo: usize, hi: usize) {
        let mut fd = lo;
        loop {
            let next = self.lock().close_next(fd, hi);
            let Some((n, f)) = next else {
                return;
            };
            filp_close(f, self.id);
            fd = n + 1;
        }
    }

    /// Mark `lo..=hi` close-on-exec (Linux __range_cloexec)
    pub fn range_cloexec(&self, lo: usize, hi: usize) {
        self.lock().range_cloexec(lo, hi);
    }

    /// Close the close-on-exec descriptors (Linux do_close_on_exec): one
    /// per lock hold, each closed after the unlock
    fn close_on_exec(&self) {
        let mut fd = 0;
        loop {
            let next = self.lock().take_cloexec(fd);
            let Some((n, f)) = next else {
                return;
            };
            if let Some(f) = f {
                filp_close(f, self.id);
            }
            fd = n + 1;
        }
    }

    /// A copy, with a new lock-owner identity (Linux dup_fd): its table
    /// is allocated before the lock is taken, and again with the lock
    /// dropped while the open descriptors outgrow it; ENOMEM, EMFILE
    fn dup_fd(&self) -> KernelResult<Files> {
        let mut fdt = Fdt::alloc(NR_OPEN_DEFAULT)?;
        let mut t = self.lock();
        loop {
            let n = t.sane_size();
            if n <= fdt.max_fds() {
                break;
            }
            drop(t);
            fdt = Fdt::alloc(n)?;
            t = self.lock();
        }
        let new = t.dup_into(fdt);
        drop(t);
        Ok(Files::new(new))
    }
}

/// The last reference closes every descriptor, whoever drops it (Linux
/// put_files_struct -> close_files): each is flushed and its POSIX
/// locks owned by this table go
impl Drop for Files {
    fn drop(&mut self) {
        let id = self.id;
        let t = self.table.get_mut();
        let mut fd = 0;
        while let Some((n, f)) = t.close_next(fd, usize::MAX) {
            filp_close(f, id);
            fd = n + 1;
        }
    }
}

/// What [`fdget_raw`] found (Linux struct fd): a reference, or, from a
/// table no other task uses, the file borrowed with none (Linux
/// FDPUT_FPUT clear)
pub enum FdRef {
    Ref(FileRef),
    /// Stays in the task that looked it up (`fdget_raw`'s contract)
    Borrowed(NonNull<File>, core::marker::PhantomData<*const ()>),
}

impl core::ops::Deref for FdRef {
    type Target = File;
    fn deref(&self) -> &File {
        match self {
            Self::Ref(f) => f,
            // SAFETY: installed in the looking-up task's unshared table,
            // which keeps its reference while the result lives
            // (`fdget_raw`'s contract)
            Self::Borrowed(p, _) => unsafe { p.as_ref() },
        }
    }
}

/// The calling task's file at `fd` (Linux fdget_raw, __fget_light):
/// from a table no other task uses, borrowed with no reference, as
/// nobody else can close it; from a shared one, a reference looked up
/// under RCU ([`Files::fget`]). No lock either way.
///
/// # Safety
/// While the result lives, the calling task keeps it, does not close or
/// replace `fd` (close, dup2, close_range, exec's close-on-exec), and
/// does not share or change its descriptor table (clone with
/// CLONE_FILES, unshare, exec).
pub unsafe fn fdget_raw(fd: Fd) -> Option<FdRef> {
    let me = current();
    // SAFETY: the calling task's own table, which only it replaces
    let files = unsafe { Task::files(&me) }.as_ref()?;
    if files.shared() {
        return files.fget(fd).map(FdRef::Ref);
    }
    files
        .lookup_raw(fd)
        .map(|p| FdRef::Borrowed(p, core::marker::PhantomData))
}

/// A descriptor reserved in a table (Linux get_unused_fd_flags):
/// `install` puts its file there (fd_install); dropped unused, it is
/// released (put_unused_fd)
#[must_use]
pub struct UnusedFd {
    files: Option<Arc<Files>>,
    fd: Fd,
}

impl UnusedFd {
    /// Reserve the lowest free descriptor of `files` at or above
    /// `start`, below `end` (RLIMIT_NOFILE), FD_CLOEXEC from `flags`:
    /// EMFILE, ENOMEM
    pub fn alloc(files: Arc<Files>, start: usize, flags: u32, end: u64) -> KernelResult<Self> {
        let fd = files.alloc_fd(start, flags, end)?;
        Ok(Self {
            files: Some(files),
            fd,
        })
    }

    /// Its number
    pub fn fd(&self) -> Fd {
        self.fd
    }

    /// Put `file` in it (Linux fd_install); its number
    pub fn install(mut self, file: FileRef) -> Fd {
        if let Some(files) = self.files.take() {
            files.lock().install(self.fd, file);
        }
        self.fd
    }
}

impl Drop for UnusedFd {
    fn drop(&mut self) {
        if let Some(files) = self.files.take() {
            files.lock().put_unused(self.fd);
        }
    }
}

/// Point `t` (the task itself, or a child not yet run) at `files`;
/// the table it had is dropped after its alloc_lock is released
pub fn init_task_fd(t: &Task, files: Arc<Files>) {
    use core::sync::atomic::Ordering;
    files.users.fetch_add(1, Ordering::AcqRel);
    let old = t.task_lock().set_files(Some(files));
    if let Some(o) = &old {
        o.users.fetch_sub(1, Ordering::AcqRel);
    }
    drop(old);
}

/// The descriptor table of `t` (under its alloc_lock; the current
/// task's is `current().files()`, lock-free)
pub fn get_task_fd(t: &Task) -> Option<Arc<Files>> {
    t.task_lock().files().cloned()
}

/// Exit (Linux exit_files): drop the task's reference; the last one
/// closes every descriptor, after its alloc_lock is released
/// (releasing a socket can sleep)
pub fn exit_task_fd(t: &Task) {
    let files = t.task_lock().set_files(None);
    if let Some(f) = &files {
        f.users.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
    }
    // The last reference closes every descriptor (Drop for Files)
    drop(files);
}

/// At exec, past its point of no return: give the calling task a
/// private table (Linux unshare_files: a copy if shared through
/// CLONE_FILES, which stays intact for the other tasks) and close its
/// close-on-exec descriptors (do_close_on_exec), the files closed for
/// the private table's lock owner. ENOMEM, EMFILE (the copy).
pub fn exec_task_fd() -> KernelResult<()> {
    let me = current();
    let Some(old) = me.files() else {
        return Ok(());
    };
    // Not shared: the table itself loses its close-on-exec descriptors,
    // staying the same lock owner (Linux keeps an unshared files_struct)
    let files = if old.shared() {
        let new = try_arc(old.dup_fd()?)?;
        init_task_fd(&me, new.clone());
        drop(old);
        new
    } else {
        old
    };
    files.close_on_exec();
    Ok(())
}

/// A private copy of the caller's table if it is shared through
/// CLONE_FILES (Linux unshare_fd: count > 1), not yet installed: tasks
/// sharing the old one keep it. None for a table that is the caller's
/// alone (it keeps its lock-owner identity) or a caller without one;
/// ENOMEM, EMFILE.
pub fn unshare_fd() -> KernelResult<Option<Arc<Files>>> {
    match current().files() {
        Some(old) if old.shared() => try_arc(old.dup_fd()?).map(Some),
        _ => Ok(None),
    }
}

/// The caller's table made private (close_range's
/// CLOSE_RANGE_UNSHARE): [`unshare_fd`]'s copy installed, or the table
/// it has alone. EBADF if it has none, ENOMEM, EMFILE.
pub fn unshare_task_fd() -> KernelResult<Arc<Files>> {
    let me = current();
    let old = me.files().ok_or(KernelError::BadFd)?;
    let Some(new) = unshare_fd()? else {
        return Ok(old);
    };
    init_task_fd(&me, new.clone());
    Ok(new)
}

/// The table for a new task, built before it exists (Linux copy_files,
/// reading current->files lock-free; installed with `init_task_fd`):
/// the caller's with CLONE_FILES (`share`), else a copy; ENOMEM, EMFILE
pub fn fork_task_fd(share: bool) -> Result<Arc<Files>, KernelError> {
    match crate::task::current::current().files() {
        Some(p) if share => Ok(p),
        Some(p) => try_arc(p.dup_fd()?),
        None => try_arc(Files::empty()?),
    }
}

/// Fallible empty descriptor table for fresh user tasks (init and UMH).
pub(crate) fn try_create_empty_fd_table() -> KernelResult<Arc<Files>> {
    try_arc(Files::empty()?)
}

/// Get the RLIMIT_NOFILE limit for the current task.
///
/// Returns the soft limit, or `u64::MAX` if the limit is `RLIM_INFINITY`.
/// This value is passed to fd allocation functions which enforce the limit.
///
/// Following Linux pattern: `RLIMIT_NOFILE` is enforced inside fd allocation
/// functions (`UnusedFd::alloc`, Linux `alloc_fd`), not as separate pre-checks.
#[inline]
pub fn get_nofile_limit() -> u64 {
    let limit = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_NOFILE);
    if limit == crate::task::rlimit::RLIM_INFINITY {
        u64::MAX
    } else {
        limit
    }
}

/// Get the current task's FD table.
///
/// Panics if the current task doesn't have an FD table registered,
/// which would indicate a kernel bug.
pub fn current_fd_table() -> Arc<Files> {
    current().files().expect("current task has no FD table")
}

/// The current task's file at `fd`, or `EBADF`, rejecting path-only (`O_PATH`)
/// files (Linux `fget`/`fdget`): the fd table lock is dropped before return.
pub fn fget(fd: Fd) -> Result<FileRef, KernelError> {
    fget_raw(fd).and_then(|f| {
        if f.is_path() {
            Err(KernelError::BadFd)
        } else {
            Ok(f)
        }
    })
}

/// As [`fget`], including path-only (`O_PATH`) files (Linux `fget_raw`/`fdget_raw`):
/// for calls that only need where the file is (`fstat`, `fstatfs`, `fchdir`).
pub fn fget_raw(fd: Fd) -> Result<FileRef, KernelError> {
    current_fd_table().lock().get(fd).ok_or(KernelError::BadFd)
}

/// Reserve the current task's lowest free descriptor, `FD_CLOEXEC` from
/// `flags` (Linux `get_unused_fd_flags`): `EMFILE` at `RLIMIT_NOFILE`, `ENOMEM`
/// if the table cannot grow.
pub fn get_unused_fd_flags(flags: u32) -> Result<UnusedFd, KernelError> {
    get_unused_fd_nofile(flags, get_nofile_limit())
}

/// A free descriptor below `nofile`, reserved (Linux `__get_unused_fd_flags`):
/// `EMFILE`, `ENOMEM`.
pub fn get_unused_fd_nofile(flags: u32, nofile: u64) -> Result<UnusedFd, KernelError> {
    UnusedFd::alloc(current_fd_table(), 0, flags, nofile)
}

/// Install `file` at the current task's lowest free descriptor with fd
/// flags `flags` (Linux `get_unused_fd_flags` + `fd_install`): `EMFILE` past
/// `RLIMIT_NOFILE`, `ENOMEM` if the table cannot grow.
pub fn fd_install(file: FileRef, flags: u32) -> Result<Fd, KernelError> {
    Ok(get_unused_fd_flags(flags)?.install(file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::rcuslots::tests::TRef;
    use alloc::sync::Arc;

    type T = FdTable<TRef>;

    fn table() -> T {
        FdTable::new(Fdt::alloc(NR_OPEN_DEFAULT).unwrap())
    }

    /// Grow `t` until it holds descriptor `nr` (as `Files::expand_files`)
    fn grow(t: &mut T, nr: usize) {
        while t.need_expand(nr).unwrap() {
            assert!(t.expand(Fdt::alloc(nr + 1).unwrap()).is_ok());
        }
    }

    /// Reserve and install at the lowest free descriptor >= `start`
    fn add(t: &mut T, start: usize, flags: u32, end: u64, f: &Arc<u32>) -> KernelResult<Fd> {
        loop {
            match t.alloc_fd(start, flags, end)? {
                Slot::Fd(fd) => {
                    t.install(fd, TRef(f.clone()));
                    return Ok(fd);
                }
                Slot::Expand(nr) => {
                    t.need_expand(nr)?;
                    grow(t, nr);
                }
            }
        }
    }

    /// Reference: linear probe for the lowest free fd >= start
    fn slow(t: &T, start: usize) -> usize {
        (start..)
            .find(|&fd| fd >= t.max_fds() || !t.fdt.is_open(fd))
            .unwrap()
    }

    #[test]
    fn sizes() {
        let t = table();
        assert_eq!(t.max_fds(), 64);
        assert_eq!(Fdt::<TRef>::alloc(65).unwrap().max_fds(), 128);
        assert_eq!(Fdt::<TRef>::alloc(1000).unwrap().max_fds(), 1024);
        let cap = nr_open() as usize;
        assert_eq!(Fdt::<TRef>::alloc(300_000).unwrap().max_fds(), cap / 2);
        assert_eq!(
            Fdt::<TRef>::alloc(cap + 1).err(),
            Some(KernelError::ProcessFileLimit)
        );
    }

    #[test]
    fn dense_fill_and_growth() {
        let mut t = table();
        let f = Arc::new(7u32);
        for want in 0..10_000 {
            assert_eq!(add(&mut t, 0, 0, u64::MAX, &f), Ok(Fd::from_raw(want)));
        }
        assert_eq!(t.max_fds(), 16384);
        assert_eq!(t.count(), 10_000);
        assert!(t.close_fd(Fd::from_raw(4096)).is_some());
        assert_eq!(add(&mut t, 0, 0, u64::MAX, &f), Ok(Fd::from_raw(4096)));
        assert!(t.close_fd(Fd::from_raw(63)).is_some());
        assert!(t.close_fd(Fd::from_raw(4096)).is_some());
        assert_eq!(add(&mut t, 64, 0, u64::MAX, &f), Ok(Fd::from_raw(4096)));
        assert_eq!(add(&mut t, 0, 0, u64::MAX, &f), Ok(Fd::from_raw(63)));
        // Growth kept every file
        assert_eq!(Arc::strong_count(&f), 10_001);
    }

    #[test]
    fn nr_open_cap() {
        let mut t = table();
        let cap = nr_open() as usize;
        assert_eq!(t.need_expand(cap), Err(KernelError::ProcessFileLimit));
        assert_eq!(t.need_expand(cap - 1), Ok(true));
        assert_eq!(
            t.alloc_fd(cap, 0, u64::MAX),
            Ok(Slot::Expand(cap)),
            "the cap applies when growing"
        );
    }

    #[test]
    fn limit_and_hint() {
        let mut t = table();
        let f = Arc::new(1u32);
        assert_eq!(add(&mut t, 0, 0, 3, &f), Ok(Fd::from_raw(0)));
        assert_eq!(add(&mut t, 0, 0, 3, &f), Ok(Fd::from_raw(1)));
        assert_eq!(
            add(&mut t, 10, 0, 3, &f),
            Err(KernelError::ProcessFileLimit)
        );
        assert_eq!(add(&mut t, 10, 0, 100, &f), Ok(Fd::from_raw(10)));
        assert_eq!(add(&mut t, 0, 0, 100, &f), Ok(Fd::from_raw(2)));
        assert_eq!(add(&mut t, 0, 0, 3, &f), Err(KernelError::ProcessFileLimit));
        t.close_fd(Fd::from_raw(1));
        assert_eq!(add(&mut t, 0, 0, 3, &f), Ok(Fd::from_raw(1)));
        assert!(!t.is_valid(Fd::from_raw(3)) && t.is_valid(Fd::from_raw(10)));
        assert_eq!(add(&mut t, 0, 0, 100, &f), Ok(Fd::from_raw(3)));
        // Past the table: grows to the start descriptor
        assert_eq!(add(&mut t, 5000, 0, u64::MAX, &f), Ok(Fd::from_raw(5000)));
        assert_eq!(t.max_fds(), 8192);
    }

    #[test]
    fn room_below_start() {
        let mut t = table();
        let f = Arc::new(0u32);
        // Word 0 has fd 3 free; words 1..=70 are full
        for _ in 0..(71 * 64) {
            add(&mut t, 0, 0, u64::MAX, &f).unwrap();
        }
        t.close_fd(Fd::from_raw(3));
        assert_eq!(t.fdt.find_next_fd(5), 71 * 64);
        assert_eq!(t.fdt.find_next_fd(0), 3);
    }

    /// A reservation is invisible to lookups, close and copies, and
    /// refuses dup2 (EBUSY) until installed or released
    #[test]
    fn reserved() {
        let mut t = table();
        let f = Arc::new(0u32);
        let fd0 = Fd::from_raw(0);
        let fd1 = Fd::from_raw(1);
        assert_eq!(t.alloc_fd(0, 0, u64::MAX), Ok(Slot::Fd(fd0)));
        assert!(t.get(fd0).is_none() && !t.is_valid(fd0));
        assert!(t.close_fd(fd0).is_none());
        assert!(matches!(
            t.dup2(0, TRef(f.clone()), 0),
            Err(KernelError::Busy)
        ));
        assert_eq!(add(&mut t, 0, 0, u64::MAX, &f), Ok(fd1));
        let c = t.dup_into(Fdt::alloc(t.sane_size()).unwrap());
        assert!(c.is_valid(fd1) && !c.fdt.is_open(0));
        assert!(t.close_next(0, 100).is_some_and(|(fd, _)| fd == 1));
        assert!(t.close_next(0, 100).is_none());
        t.install(fd0, TRef(f.clone()));
        assert!(t.is_valid(fd0));
        assert!(t.close_fd(fd0).is_some());
        assert_eq!(t.alloc_fd(0, 0, u64::MAX), Ok(Slot::Fd(fd0)));
        t.put_unused(fd0);
        assert_eq!(t.alloc_fd(0, 0, u64::MAX), Ok(Slot::Fd(fd0)));
    }

    /// The table keeps its bitmaps in step through every path
    #[test]
    fn paths() {
        let mut t = table();
        let f = Arc::new(7u32);
        for want in 0..200 {
            assert_eq!(add(&mut t, 0, 0, u64::MAX, &f), Ok(Fd::from_raw(want)));
        }
        for fd in 10..=19 {
            assert!(t.close_next(fd, 19).is_some());
        }
        assert_eq!(add(&mut t, 0, 0, u64::MAX, &f), Ok(Fd::from_raw(10)));
        assert!(t.close_fd(Fd::from_raw(5)).is_some());
        assert_eq!(add(&mut t, 3, 0, u64::MAX, &f), Ok(Fd::from_raw(5)));
        // dup2 over an open descriptor hands the old file back
        assert!(t.dup2(11, TRef(f.clone()), FD_CLOEXEC).unwrap().is_none());
        assert_eq!(t.get_fd_flags(Fd::from_raw(11)), FD_CLOEXEC);
        assert!(t.dup2(11, TRef(f.clone()), 0).unwrap().is_some());
        assert_eq!(t.get_fd_flags(Fd::from_raw(11)), 0);
        grow(&mut t, 300);
        assert!(t.dup2(300, TRef(f.clone()), 0).unwrap().is_none());
        assert_eq!(t.max_fds(), 512);
        let c = t.dup_into(Fdt::alloc(t.sane_size()).unwrap());
        assert_eq!(c.count(), t.count());
        assert_eq!(c.max_fds(), 512);
        t.range_cloexec(150, 199);
        assert_eq!(t.get_fd_flags(Fd::from_raw(150)), FD_CLOEXEC);
        assert_eq!(t.get_fd_flags(Fd::from_raw(149)), 0);
        let mut closed = 0;
        let mut fd = 0;
        while let Some((n, file)) = t.take_cloexec(fd) {
            closed += usize::from(file.is_some());
            fd = n + 1;
        }
        // 150..=199 had files; the rest of the range was not open
        assert_eq!(closed, 50);
        assert_eq!(add(&mut t, 100, 0, u64::MAX, &f), Ok(Fd::from_raw(150)));
        assert_eq!(t.next_installed(151), Some(Fd::from_raw(300)));
        let mut fd = 0;
        while let Some((n, _)) = t.close_next(fd, usize::MAX) {
            fd = n + 1;
        }
        assert_eq!(t.count(), 0);
        assert_eq!(t.next_installed(0), None);
        assert_eq!(t.sane_size(), NR_OPEN_DEFAULT);
        assert_eq!(add(&mut t, 0, 0, u64::MAX, &f), Ok(Fd::from_raw(0)));
        drop((t, c));
        assert_eq!(Arc::strong_count(&f), 1);
    }

    #[test]
    fn matches_linear() {
        // xorshift: deterministic pseudo-random alloc/close churn
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut t = table();
        let f = Arc::new(0u32);
        for _ in 0..200_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let fd = (x % 9000) as usize;
            let fd_n = Fd::from_raw(fd as i32);
            if x & (1 << 40) != 0 {
                grow(&mut t, fd);
                if !t.is_valid(fd_n) {
                    assert!(t.dup2(fd, TRef(f.clone()), 0).unwrap().is_none());
                }
            } else {
                t.close_fd(fd_n);
            }
            let start = ((x >> 20) % 9100) as usize;
            let want = slow(&t, start);
            if x & (1 << 41) != 0 {
                assert_eq!(
                    add(&mut t, start, 0, u64::MAX, &f),
                    Ok(Fd::from_raw(want as i32))
                );
            } else if start < t.max_fds() {
                assert_eq!(t.fdt.find_next_fd(start), slow(&t, start));
            }
        }
    }
}
