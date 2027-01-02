//! Fallible allocation for sizes the user, the network or a disk control
//!
//! The global allocator cannot fail gracefully (an allocation it cannot
//! meet panics). A buffer whose size comes from outside the kernel must
//! therefore grow through a fallible path that returns
//! [`KernelError::OutOfMemory`] (ENOMEM), as Linux's kvmalloc callers
//! do. The heap serves large blocks from `mm::alloc::vmalloc` (kvmalloc), up
//! to [`MAX_KMALLOC`], Linux kvmalloc's INT_MAX.
//!
//! - [`try_vec`] allocates a filled buffer of a known size.
//! - [`KVec`] and [`KDeque`] wrap the standard containers with growth
//!   that is always fallible: there is no infallible `push`/`extend`/
//!   `with_capacity` on them, so code holding one cannot panic the
//!   kernel by growing it from an untrusted length.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use crate::util::error::KernelError;

/// Largest heap allocation (Linux kvmalloc refuses more than INT_MAX).
/// Host tests use a small cap so its limits can be reached.
#[cfg(not(test))]
pub const MAX_KMALLOC: usize = i32::MAX as usize;
#[cfg(test)]
pub const MAX_KMALLOC: usize = 4 << 20;

/// ENOMEM unless `count` items of `T` fit under [`MAX_KMALLOC`]
fn fits<T>(count: usize) -> Result<usize, KernelError> {
    let bytes = count
        .checked_mul(core::mem::size_of::<T>())
        .ok_or(KernelError::OutOfMemory)?;
    if bytes > MAX_KMALLOC {
        return Err(KernelError::OutOfMemory);
    }
    Ok(bytes)
}

/// A collection's `try_reserve_exact`, made as an allocation that can
/// fail (`kalloc::may_fail`): ENOMEM
fn reserved(
    reserve: impl FnOnce() -> Result<(), alloc::collections::TryReserveError>,
) -> Result<(), KernelError> {
    crate::util::kalloc::may_fail(reserve).map_err(|_| KernelError::OutOfMemory)
}

/// An allocation is about to be made: ENOMEM if fault injection picked
/// it (`mm::alloc::fault_inject`)
pub(crate) fn inject() -> Result<(), KernelError> {
    if crate::mm::alloc::fault_inject::should_failslab() {
        return Err(KernelError::OutOfMemory);
    }
    Ok(())
}

/// `n` copies of `v`, or ENOMEM if that is over [`MAX_KMALLOC`] or the
/// heap cannot provide it
pub fn try_vec<T: Clone>(n: usize, v: T) -> Result<Vec<T>, KernelError> {
    fits::<T>(n)?;
    if n > 0 && core::mem::size_of::<T>() > 0 {
        inject()?;
    }
    let mut x = Vec::new();
    #[expect(
        clippy::disallowed_methods,
        reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
    )]
    reserved(|| x.try_reserve_exact(n))?;
    x.resize(n, v);
    Ok(x)
}

/// [`try_vec`] with each item made by `f`, for a type that is not
/// `Clone`
pub fn try_vec_with<T>(n: usize, f: impl FnMut() -> T) -> Result<Vec<T>, KernelError> {
    fits::<T>(n)?;
    if n > 0 && core::mem::size_of::<T>() > 0 {
        inject()?;
    }
    let mut x = Vec::new();
    #[expect(
        clippy::disallowed_methods,
        reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
    )]
    reserved(|| x.try_reserve_exact(n))?;
    x.resize_with(n, f);
    Ok(x)
}

/// Room in `v` for `extra` more items (exactly), or ENOMEM if that is
/// over [`MAX_KMALLOC`] or the heap cannot provide it (`v` unchanged)
pub fn try_reserve<T>(v: &mut Vec<T>, extra: usize) -> Result<(), KernelError> {
    v.ktry_reserve_exact(extra)
}

/// Fallible reservation routed through `kalloc::may_fail` (`pf::KMALLOC_MAYFAIL`),
/// `MAX_KMALLOC`, and `failslab` fault injection.
///
/// Direct `Vec`/`VecDeque`/`String` `.try_reserve*` calls bypass
/// `pf::KMALLOC_MAYFAIL`, causing the global allocator to wait (`Gfp::NOFAIL`)
/// instead of returning `ENOMEM`; `kernel/clippy.toml` enforces using this trait.
pub trait TryReserveExt {
    /// Reserve room for at least `additional` more elements (amortized growth).
    fn ktry_reserve(&mut self, additional: usize) -> Result<(), KernelError>;

    /// Reserve room for `additional` more elements (exact).
    fn ktry_reserve_exact(&mut self, additional: usize) -> Result<(), KernelError>;
}

impl<T> TryReserveExt for Vec<T> {
    fn ktry_reserve(&mut self, additional: usize) -> Result<(), KernelError> {
        fits::<T>(
            self.len()
                .checked_add(additional)
                .ok_or(KernelError::OutOfMemory)?,
        )?;
        if core::mem::size_of::<T>() > 0 && self.capacity() - self.len() < additional {
            inject()?;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
        )]
        reserved(|| self.try_reserve(additional))
    }

    fn ktry_reserve_exact(&mut self, additional: usize) -> Result<(), KernelError> {
        fits::<T>(
            self.len()
                .checked_add(additional)
                .ok_or(KernelError::OutOfMemory)?,
        )?;
        if core::mem::size_of::<T>() > 0 && self.capacity() - self.len() < additional {
            inject()?;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
        )]
        reserved(|| self.try_reserve_exact(additional))
    }
}

impl<T> TryReserveExt for VecDeque<T> {
    fn ktry_reserve(&mut self, additional: usize) -> Result<(), KernelError> {
        fits::<T>(
            self.len()
                .checked_add(additional)
                .ok_or(KernelError::OutOfMemory)?,
        )?;
        if core::mem::size_of::<T>() > 0 && self.capacity() - self.len() < additional {
            inject()?;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
        )]
        reserved(|| self.try_reserve(additional))
    }

    fn ktry_reserve_exact(&mut self, additional: usize) -> Result<(), KernelError> {
        fits::<T>(
            self.len()
                .checked_add(additional)
                .ok_or(KernelError::OutOfMemory)?,
        )?;
        if core::mem::size_of::<T>() > 0 && self.capacity() - self.len() < additional {
            inject()?;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
        )]
        reserved(|| self.try_reserve_exact(additional))
    }
}

impl TryReserveExt for String {
    fn ktry_reserve(&mut self, additional: usize) -> Result<(), KernelError> {
        fits::<u8>(
            self.len()
                .checked_add(additional)
                .ok_or(KernelError::OutOfMemory)?,
        )?;
        if self.capacity() - self.len() < additional {
            inject()?;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
        )]
        reserved(|| self.try_reserve(additional))
    }

    fn ktry_reserve_exact(&mut self, additional: usize) -> Result<(), KernelError> {
        fits::<u8>(
            self.len()
                .checked_add(additional)
                .ok_or(KernelError::OutOfMemory)?,
        )?;
        if self.capacity() - self.len() < additional {
            inject()?;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
        )]
        reserved(|| self.try_reserve_exact(additional))
    }
}

/// A copy of `s`, or ENOMEM. For buffers made from a packet on a
/// receive path: where Linux's GFP_ATOMIC allocation (skb_clone,
/// alloc_skb) fails and the packet is dropped, the caller drops it too.
pub fn try_to_vec<T: Copy>(s: &[T]) -> Result<Vec<T>, KernelError> {
    let mut v = KVec::try_with_capacity(s.len())?;
    v.try_extend_from_slice(s)?;
    Ok(v.into_vec())
}

/// An empty buffer twice `cap` (at least 4), made before taking the
/// spin lock of a vector that was full at `cap`: [`adopt`] moves the
/// vector into it under the lock, so nothing allocates there (Linux
/// allocates before the lock, as simple_xattr_alloc and alloc_ucounts
/// do); ENOMEM
pub fn spare<T>(cap: usize) -> Result<Vec<T>, KernelError> {
    let n = cap.saturating_mul(2).max(4);
    fits::<T>(n)?;
    inject()?;
    let mut v = Vec::new();
    #[expect(
        clippy::disallowed_methods,
        reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
    )]
    reserved(|| v.try_reserve_exact(n))?;
    Ok(v)
}

/// Under the lock: move `v`'s items into `bigger` if that holds more
/// (no allocation) and make it the vector; the buffer left over (the
/// old one, or `bigger` unused) is returned to free after the unlock
#[must_use]
pub fn adopt<T>(v: &mut Vec<T>, mut bigger: Vec<T>) -> Vec<T> {
    if bigger.capacity() > v.capacity() {
        bigger.append(v);
        core::mem::swap(v, &mut bigger);
    }
    bigger
}

/// Run `f` on what `lock` guards with room for one more item in the
/// vector `vec` picks out of it: a full vector grows first with the
/// lock released, a buffer twice its size made by [`spare`] and taken
/// over under the lock by [`adopt`], the old one freed after it.
/// Nothing allocates under the lock (Linux allocates before taking it:
/// idr_preload, alloc_ucounts). `f` gets the guard, and may return it
/// to go on under the lock; ENOMEM
pub fn grow_locked<G, T, R>(
    lock: impl Fn() -> G,
    vec: impl Fn(&mut G) -> &mut Vec<T>,
    f: impl FnOnce(G) -> R,
) -> Result<R, KernelError> {
    loop {
        let cap = {
            let mut g = lock();
            let v = vec(&mut g);
            if v.len() < v.capacity() {
                return Ok(f(g));
            }
            v.capacity()
        };
        let bigger = spare(cap)?;
        let old = adopt(vec(&mut lock()), bigger);
        drop(old);
    }
}

/// A `Vec` whose every growth is fallible (ENOMEM, capped at
/// [`MAX_KMALLOC`]): hand an untrusted length to one of these and the
/// worst case is an error, not a kernel panic.
#[derive(Debug, Default)]
pub struct KVec<T>(Vec<T>);

impl<T> KVec<T> {
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Reserve `n` up front (one allocation)
    pub fn try_with_capacity(n: usize) -> Result<Self, KernelError> {
        let mut v = Self::new();
        v.try_reserve(n)?;
        Ok(v)
    }

    /// Room for `n` more items, total under [`MAX_KMALLOC`]. Reserves
    /// exactly, so the allocation never exceeds the cap `fits` enforced
    /// (amortized `try_reserve` can round up to roughly twice it).
    pub fn try_reserve(&mut self, n: usize) -> Result<(), KernelError> {
        fits::<T>(self.0.len().saturating_add(n))?;
        if self.0.capacity() - self.0.len() < n {
            inject()?;
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
        )]
        reserved(|| self.0.try_reserve_exact(n))
    }

    /// Append `v`; when full, the capacity doubles (exactly, at most to
    /// [`MAX_KMALLOC`]), so a loop of pushes copies O(n) in all
    pub fn try_push(&mut self, v: T) -> Result<(), KernelError> {
        if self.0.len() == self.0.capacity() {
            let len = self.0.len();
            let max = MAX_KMALLOC / core::mem::size_of::<T>().max(1);
            let target = grow(len, max);
            if target <= len {
                return Err(KernelError::OutOfMemory);
            }
            self.try_reserve(target - len)?;
        }
        self.0.push(v);
        Ok(())
    }

    pub fn into_vec(self) -> Vec<T> {
        self.0
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn pop(&mut self) -> Option<T> {
        self.0.pop()
    }

    /// Take out element `i`, shifting the rest down (panics past the end)
    pub fn remove(&mut self, i: usize) -> T {
        self.0.remove(i)
    }

    /// Keep the elements `f` is true for, in their order, in one pass
    pub fn retain(&mut self, f: impl FnMut(&T) -> bool) {
        self.0.retain(f);
    }

    pub fn iter(&self) -> core::slice::Iter<'_, T> {
        self.0.iter()
    }
}

impl<T: Clone> KVec<T> {
    /// `n` copies of `v`
    pub fn try_filled(n: usize, v: T) -> Result<Self, KernelError> {
        Ok(Self(try_vec(n, v)?))
    }

    /// Grow or shrink to `n`, filling with `v`
    pub fn try_resize(&mut self, n: usize, v: T) -> Result<(), KernelError> {
        if n > self.0.len() {
            self.try_reserve(n - self.0.len())?;
        }
        self.0.resize(n, v);
        Ok(())
    }
}

impl<T: Copy> KVec<T> {
    /// Append `s`; when it does not fit, the capacity at least doubles
    /// (capped as [`KVec::try_push`]), so a loop of appends copies O(n)
    pub fn try_extend_from_slice(&mut self, s: &[T]) -> Result<(), KernelError> {
        let len = self.0.len();
        if self.0.capacity() - len < s.len() {
            let max = MAX_KMALLOC / core::mem::size_of::<T>().max(1);
            let want = len.saturating_add(s.len());
            self.try_reserve(grow(len, max).max(want) - len)?;
        }
        self.0.extend_from_slice(s);
        Ok(())
    }
}

impl<T> core::ops::Deref for KVec<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T> core::ops::DerefMut for KVec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<'a, T> IntoIterator for &'a KVec<T> {
    type Item = &'a T;
    type IntoIter = core::slice::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

/// The capacity after `len` (full): doubled, at least 4, at most `max`
/// items (`len < max`, so it always grows)
fn grow(len: usize, max: usize) -> usize {
    len.saturating_mul(2).max(4).min(max)
}

/// A `VecDeque` whose every growth is fallible (ENOMEM, capped at
/// [`MAX_KMALLOC`]): used for queues fed by untrusted input, e.g. a
/// stream of data chunks.
#[derive(Debug, Default)]
pub struct KDeque<T>(VecDeque<T>);

impl<T> KDeque<T> {
    pub const fn new() -> Self {
        Self(VecDeque::new())
    }

    /// Append `v`. Growth doubles, but reserves exactly and never past
    /// [`MAX_KMALLOC`] (amortized `try_reserve` may round up beyond the
    /// cap and fail while `len + 1` still fits)
    fn try_push_back(&mut self, v: T) -> Result<(), KernelError> {
        let len = self.0.len();
        fits::<T>(len.saturating_add(1))?;
        if len == self.0.capacity() {
            inject()?;
            let max = MAX_KMALLOC / core::mem::size_of::<T>().max(1);
            #[expect(
                clippy::disallowed_methods,
                reason = "kmem wrapper sets pf::KMALLOC_MAYFAIL and checks MAX_KMALLOC"
            )]
            reserved(|| self.0.try_reserve_exact(grow(len, max) - len))?;
        }
        self.0.push_back(v);
        Ok(())
    }

    /// [`try_push_back`](Self::try_push_back) with `gfp` named
    /// (`util::kalloc::with_gfp`)
    pub fn try_push_back_gfp(
        &mut self,
        v: T,
        gfp: crate::mm::alloc::page_alloc::Gfp,
    ) -> Result<(), KernelError> {
        crate::util::kalloc::with_gfp(gfp, || self.try_push_back(v))
    }

    pub fn pop_front(&mut self) -> Option<T> {
        self.0.pop_front()
    }

    pub fn front(&self) -> Option<&T> {
        self.0.front()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn try_vec_caps_at_max() {
        assert!(try_vec::<u8>(MAX_KMALLOC + 1, 0).is_err());
        assert!(try_vec::<u8>(16, 7).unwrap().iter().all(|&b| b == 7));
        // count * size_of overflow is caught, not wrapped
        assert!(try_vec::<u64>(usize::MAX, 0).is_err());
    }

    #[test]
    fn try_to_vec_copies() {
        assert_eq!(try_to_vec(&[1u8, 2, 3]).unwrap(), [1, 2, 3]);
        assert!(try_to_vec::<u8>(&[]).unwrap().is_empty());
        assert!(try_to_vec(&alloc::vec![0u8; MAX_KMALLOC + 1]).is_err());
    }

    #[test]
    fn kvec_growth_is_bounded() {
        let mut v: KVec<u8> = KVec::new();
        v.try_extend_from_slice(&[1, 2, 3]).unwrap();
        v.try_push(4).unwrap();
        assert_eq!(v.as_slice(), &[1, 2, 3, 4]);
        // one item past a full buffer fails rather than panicking
        let mut big: KVec<u8> = KVec::new();
        big.try_resize(MAX_KMALLOC, 0).unwrap();
        assert!(big.try_push(0).is_err());
    }

    #[test]
    fn kvec_push_grows_geometrically() {
        // Doubling, not one slot per push
        let mut v: KVec<u8> = KVec::new();
        for i in 0..5 {
            v.try_push(i).unwrap();
        }
        assert!(v.0.capacity() >= 8);
        // ...and never past the cap: 104 items of 40000 bytes fit
        let mut big: KVec<[u8; 40000]> = KVec::new();
        let max = MAX_KMALLOC / 40000;
        for _ in 0..max {
            big.try_push([0; 40000]).unwrap();
            assert!(big.0.capacity() * 40000 <= MAX_KMALLOC);
        }
        assert_eq!(big.try_push([0; 40000]), Err(KernelError::OutOfMemory));
    }

    #[test]
    fn growth_never_passes_max() {
        assert_eq!(grow(0, 1), 1);
        assert_eq!(grow(1, 2), 2);
        assert_eq!(grow(0, 100), 4);
        assert_eq!(grow(64, 104), 104);
        assert_eq!(grow(8, 100), 16);
    }

    #[test]
    fn kdeque_fills_to_the_cap() {
        // 104 items of 40000 bytes fit; doubling from 64 would not
        let mut q: KDeque<[u8; 40000]> = KDeque::new();
        let max = MAX_KMALLOC / 40000;
        for _ in 0..max {
            q.try_push_back([0; 40000]).unwrap();
            assert!(q.0.capacity() * 40000 <= MAX_KMALLOC);
        }
        assert_eq!(q.try_push_back([0; 40000]), Err(KernelError::OutOfMemory));
    }

    #[test]
    fn kdeque_push_pop() {
        let mut q: KDeque<u32> = KDeque::new();
        q.try_push_back(10).unwrap();
        q.try_push_back(20).unwrap();
        assert_eq!(q.len(), 2);
        assert_eq!(q.pop_front(), Some(10));
        assert_eq!(q.front(), Some(&20));
    }

    #[test]
    fn ktry_reserve_enforces_cap_overflow_and_fault_inject() {
        use crate::mm::alloc::fault_inject::set_fail_nth;

        let mut v: Vec<u8> = Vec::new();
        assert_eq!(
            v.ktry_reserve(MAX_KMALLOC + 1),
            Err(KernelError::OutOfMemory)
        );
        assert_eq!(
            v.ktry_reserve_exact(usize::MAX),
            Err(KernelError::OutOfMemory)
        );
        set_fail_nth(1);
        assert_eq!(v.ktry_reserve(16), Err(KernelError::OutOfMemory));
        set_fail_nth(0);
        v.ktry_reserve_exact(16).unwrap();
        assert!(v.capacity() >= 16);

        let mut d: VecDeque<u64> = VecDeque::new();
        assert_eq!(d.ktry_reserve(MAX_KMALLOC), Err(KernelError::OutOfMemory));
        set_fail_nth(1);
        assert_eq!(d.ktry_reserve_exact(4), Err(KernelError::OutOfMemory));
        set_fail_nth(0);
        d.ktry_reserve(4).unwrap();
        assert!(d.capacity() >= 4);

        let mut s = String::new();
        assert_eq!(
            s.ktry_reserve(MAX_KMALLOC + 1),
            Err(KernelError::OutOfMemory)
        );
        set_fail_nth(1);
        assert_eq!(s.ktry_reserve_exact(8), Err(KernelError::OutOfMemory));
        set_fail_nth(0);
        s.ktry_reserve(8).unwrap();
        assert!(s.capacity() >= 8);
    }
}
