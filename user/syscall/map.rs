//! Owned mappings

use crate::arch::*;
use crate::buf::{Pod, Span};
use crate::mm::{sys_madvise, sys_mprotect};
use crate::types::{
    MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, PROT_READ, PROT_WRITE,
};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicU64};
use core::{ptr, slice};

/// A mapping of this process, unmapped on drop
///
/// Other processes, devices and the kernel may change it at any time, so it
/// is read and written by copy; references into it are to atomics only. An
/// access the mapping's protection or file does not allow is a signal.
///
/// # Invariants
/// `at..at + len` was mapped by [`Map::new`] and is this value's alone.
pub struct Map {
    at: u64,
    len: u64,
}

impl Map {
    /// mmap of `len` bytes where the kernel likes
    pub fn new(len: u64, prot: u32, flags: u32, fd: i32, off: u64) -> Result<Self, i64> {
        assert!(flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) == 0);
        // SAFETY: a range that was free, so nothing refers to it
        let at = unsafe { syscall!(SYS_MMAP, 0u64, len, prot, flags, fd, off) };
        if at < 0 {
            return Err(at);
        }
        let at = at.cast_unsigned();
        Ok(Self { at, len })
    }

    pub fn addr(&self) -> u64 {
        self.at
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The address of `n` bytes at `off`, which are inside
    fn at(&self, off: u64, n: usize) -> *mut u8 {
        let end = off.checked_add(n as u64);
        assert!(end.is_some_and(|e| e <= self.len), "outside the mapping");
        ptr::with_exposed_provenance_mut((self.at + off) as usize)
    }

    pub fn get<T: Pod + Copy>(&self, off: u64) -> T {
        let p = self.at(off, size_of::<T>()).cast::<T>();
        assert!(p.is_aligned());
        // SAFETY: inside the mapping, aligned, and any bytes are a `T`
        unsafe { p.read_volatile() }
    }

    pub fn put<T: Pod + Copy>(&self, off: u64, v: T) {
        let p = self.at(off, size_of::<T>()).cast::<T>();
        assert!(p.is_aligned());
        // SAFETY: inside the mapping and aligned, and nothing but atomics
        // refers to it
        unsafe { p.write_volatile(v) }
    }

    /// Copy `out.len()` bytes at `off` out
    pub fn read(&self, off: u64, out: &mut [u8]) {
        let p = self.at(off, out.len());
        for (i, b) in out.iter_mut().enumerate() {
            // SAFETY: inside the mapping
            *b = unsafe { p.add(i).read_volatile() };
        }
    }

    /// Copy `data` in at `off`
    pub fn write(&self, off: u64, data: &[u8]) {
        self.write_with(off, data.len(), |i| data[i]);
    }

    /// `n` bytes `b` at `off`
    pub fn fill(&self, off: u64, n: usize, b: u8) {
        self.write_with(off, n, |_| b);
    }

    /// Byte `i` of `n` at `off` from `f(i)`
    pub fn write_with(&self, off: u64, n: usize, f: impl Fn(usize) -> u8) {
        let p = self.at(off, n);
        for i in 0..n {
            // SAFETY: inside the mapping, and nothing but atomics refers
            // to it
            unsafe { p.add(i).write_volatile(f(i)) };
        }
    }

    /// The first of `n` bytes at `off` that `f(i)` does not give
    pub fn differs(&self, off: u64, n: usize, f: impl Fn(usize) -> u8) -> Option<usize> {
        let p = self.at(off, n);
        // SAFETY: inside the mapping
        (0..n).find(|&i| unsafe { p.add(i).read_volatile() } != f(i))
    }

    /// Whether the bytes at `off` are `data`
    pub fn is(&self, off: u64, data: &[u8]) -> bool {
        self.differs(off, data.len(), |i| data[i]).is_none()
    }

    /// `n` bytes at `off` for a call
    pub fn span(&self, off: u64, n: usize) -> Span<'_> {
        // SAFETY: inside the mapping, which the span borrows, and nothing
        // but atomics refers to it
        unsafe { Span::new(self.at(off, n), n) }
    }

    /// mprotect of `n` bytes at `off`
    pub fn protect(&self, off: u64, n: u64, prot: u32) -> i64 {
        let p = self.at(off, n as usize).addr();
        // SAFETY: inside the mapping, whose users expect signals
        unsafe { sys_mprotect(p as u64, n, prot) }
    }

    /// madvise of `n` bytes at `off`
    pub fn advise(&self, off: u64, n: u64, advice: i32) -> i64 {
        let p = self.at(off, n as usize).addr();
        // SAFETY: inside the mapping, whose bytes may change at any time
        unsafe { sys_madvise(p as u64, n, advice) }
    }

    /// munmap now, for its result
    pub fn unmap(self) -> i64 {
        let r = self.munmap();
        core::mem::forget(self);
        r
    }

    /// Give the range up; it stays mapped
    pub fn leak(self) -> u64 {
        let at = self.at;
        core::mem::forget(self);
        at
    }

    fn munmap(&self) -> i64 {
        // SAFETY: this value's own range, at its end
        unsafe { syscall!(SYS_MUNMAP, self.at, self.len) }
    }
}

macro_rules! atomics {
    ($($(#[$m:meta])* $f:ident $t:ty;)*) => { impl Map { $(
        $(#[$m])*
        pub fn $f(&self, off: u64) -> &$t {
            let p = self.at(off, size_of::<$t>()).cast::<$t>();
            assert!(p.is_aligned());
            // SAFETY: inside the mapping, which the reference borrows, and
            // aligned; any bytes are valid
            unsafe { &*p }
        }
    )* } };
}

atomics! {
    /// The word at `off`
    word AtomicU32;
    /// The signed word at `off`
    int AtomicI32;
    /// The 64-bit word at `off`
    long AtomicU64;
}

impl Map {
    /// `n` signed words at `off`
    pub fn ints(&self, off: u64, n: usize) -> &[AtomicI32] {
        let size = n.checked_mul(size_of::<AtomicI32>()).expect("size");
        let p = self.at(off, size).cast::<AtomicI32>();
        assert!(p.is_aligned());
        // SAFETY: as for one word, and the words are back to back
        unsafe { slice::from_raw_parts(p, n) }
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        self.munmap();
    }
}

/// Private anonymous memory, borrowed like any other
///
/// # Invariants
/// All of it stays mapped readable and writable, and only this process
/// changes it: by these references, or by a call that was given an address
/// in it by `unsafe` code.
pub struct Anon(Map);

impl Anon {
    pub fn new(len: usize) -> Result<Self, i64> {
        let (prot, flags) = (PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS);
        Map::new(len as u64, prot, flags, -1, 0).map(Self)
    }

    /// The address of the byte at `off`, for calls that take it as a number
    pub fn addr(&self, off: usize) -> u64 {
        self.0.at(off as u64, 0).expose_provenance() as u64
    }

    /// The address of `n` values at `off`, which are inside
    fn part<T: Pod>(&self, off: usize, n: usize) -> *mut T {
        let size = n.checked_mul(size_of::<T>()).expect("size");
        let p = self.0.at(off as u64, size).cast::<T>();
        assert!(p.is_aligned());
        p
    }

    /// `n` values at `off`
    pub fn slice<T: Pod>(&self, off: usize, n: usize) -> &[T] {
        // SAFETY: inside the mapping and aligned, any bytes are a `T`, and
        // they change only through `&mut self`
        unsafe { slice::from_raw_parts(self.part(off, n), n) }
    }

    /// `n` values at `off`
    pub fn slice_mut<T: Pod>(&mut self, off: usize, n: usize) -> &mut [T] {
        // SAFETY: as in `slice`, and `self` borrows the mapping alone
        unsafe { slice::from_raw_parts_mut(self.part(off, n), n) }
    }

    /// `n` bytes at `off`
    pub fn bytes(&self, off: usize, n: usize) -> &[u8] {
        self.slice(off, n)
    }

    /// `n` bytes at `off`
    pub fn bytes_mut(&mut self, off: usize, n: usize) -> &mut [u8] {
        self.slice_mut(off, n)
    }

    /// All of it, never unmapped
    pub fn leak(self) -> &'static mut [u8] {
        let (at, len) = (self.0.at(0, 0), self.0.len as usize);
        core::mem::forget(self);
        // SAFETY: as in `slice_mut`, and nothing owns the mapping now
        unsafe { slice::from_raw_parts_mut(at, len) }
    }

    /// The mapping, for a test that changes it
    pub fn into_map(self) -> Map {
        self.0
    }
}
