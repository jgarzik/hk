//! The memory a call reads or writes: plain values, and spans of mappings

use core::marker::PhantomData;
use core::ptr;

/// A value that is its bytes, whatever they are
///
/// # Safety
/// The type has no padding, every bit pattern is a valid value of it, and it
/// has no interior mutability.
pub unsafe trait Pod {
    /// The all-zero value.
    #[inline]
    fn zeroed() -> Self
    where
        Self: Sized,
    {
        // SAFETY: every bit pattern, zero included, is valid (`Pod` contract).
        unsafe { core::mem::zeroed() }
    }
}

macro_rules! ints {
    ($($t:ty),*) => {
        // SAFETY: integers have neither padding nor invalid values
        $(unsafe impl Pod for $t {})*
    };
}
ints!(
    u8, i8, u16, i16, u32, i32, u64, i64, u128, i128, usize, isize
);

// SAFETY: elements back to back, each plain
unsafe impl<T: Pod> Pod for [T] {}
// SAFETY: as above
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}

/// The value whose bytes `b` starts with; panics if there are too few
pub fn from_bytes<T: Pod>(b: &[u8]) -> T {
    assert!(b.len() >= size_of::<T>());
    // SAFETY: as many bytes as a `T` has, and any are one
    unsafe { b.as_ptr().cast::<T>().read_unaligned() }
}

/// The size of the field `_f` selects, which must be plain itself
#[doc(hidden)]
pub const fn pod_field<S, F: Pod>(_f: fn(&S) -> &F) -> usize {
    size_of::<F>()
}

/// `pod!(Type { field, ... })`: makes a `#[repr(C)]` structure [`Pod`]; does
/// not compile if a field is missing or not plain, or if there is padding
#[macro_export]
macro_rules! pod {
    ($($t:ident { $($f:ident),* $(,)? })*) => {$(
        const _: () = {
            // Every field, each once (an exhaustive pattern)
            let _ = |x: &$t| {
                let $t { $($f: _),* } = x;
            };
            assert!(
                size_of::<$t>() == 0 $(+ $crate::pod_field(|s: &$t| &s.$f))*,
                concat!(stringify!($t), " has padding")
            );
        };
        // SAFETY: plain fields (`pod_field`'s bound) that fill the
        // structure (checked above)
        unsafe impl $crate::Pod for $t {}
    )*};
}

/// Memory a call reads: a reference to a plain value or slice, a [`Span`], or
/// `None` for NULL and length 0
///
/// # Safety
/// `raw` gives an address and a length the kernel may read as long as the
/// value lives, or an address it refuses.
pub unsafe trait Src {
    fn raw(self) -> (*const u8, usize);
}

/// Memory a call writes: a mutable reference to a plain value or slice, a
/// [`Span`], or `None` for NULL and length 0
///
/// # Safety
/// `raw` gives an address and a length the kernel may write as long as the
/// value lives, or an address it refuses.
pub unsafe trait Dst {
    fn raw(self) -> (*mut u8, usize);
}

// SAFETY: borrowed for the call, and no padding to read
unsafe impl<T: Pod + ?Sized> Src for &T {
    #[inline(always)]
    fn raw(self) -> (*const u8, usize) {
        (ptr::from_ref(self).cast(), size_of_val(self))
    }
}

// SAFETY: borrowed for the call alone, and any bytes are a valid value
unsafe impl<T: Pod + ?Sized> Dst for &mut T {
    #[inline(always)]
    fn raw(self) -> (*mut u8, usize) {
        (ptr::from_mut(self).cast(), size_of_val(self))
    }
}

// SAFETY: `T`'s contract, or nothing to read
unsafe impl<T: Src> Src for Option<T> {
    #[inline(always)]
    fn raw(self) -> (*const u8, usize) {
        self.map_or((ptr::null(), 0), Src::raw)
    }
}

// SAFETY: `T`'s contract, or nothing to write
unsafe impl<T: Dst> Dst for Option<T> {
    #[inline(always)]
    fn raw(self) -> (*mut u8, usize) {
        self.map_or((ptr::null_mut(), 0), Dst::raw)
    }
}

/// Mapped memory given to the kernel by address: what another process, a
/// device or a second thread may change meanwhile, so that no reference to it
/// may exist
#[derive(Clone, Copy)]
pub struct Span<'a> {
    ptr: *mut u8,
    len: usize,
    mem: PhantomData<&'a ()>,
}

impl Span<'_> {
    /// # Safety
    /// While the span is used, no reference to its `len` bytes exists and
    /// nothing else in the program relies on their content; parts of it that
    /// are not mapped are fine, the kernel refuses them.
    pub unsafe fn new(ptr: *mut u8, len: usize) -> Self {
        Self {
            ptr,
            len,
            mem: PhantomData,
        }
    }
}

// SAFETY: `Span::new`'s contract
unsafe impl Src for Span<'_> {
    #[inline(always)]
    fn raw(self) -> (*const u8, usize) {
        (self.ptr, self.len)
    }
}

// SAFETY: `Span::new`'s contract
unsafe impl Dst for Span<'_> {
    #[inline(always)]
    fn raw(self) -> (*mut u8, usize) {
        (self.ptr, self.len)
    }
}

/// `struct iovec` over memory a call reads
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IoIn<'a> {
    base: *const u8,
    len: usize,
    mem: PhantomData<&'a [u8]>,
}

impl<'a> IoIn<'a> {
    pub fn new(mem: impl Src + 'a) -> Self {
        let (base, len) = mem.raw();
        Self {
            base,
            len,
            mem: PhantomData,
        }
    }
}

/// `struct iovec` over memory a call writes
#[repr(C)]
pub struct IoOut<'a> {
    base: *mut u8,
    len: usize,
    mem: PhantomData<&'a mut [u8]>,
}

impl<'a> IoOut<'a> {
    pub fn new(mem: impl Dst + 'a) -> Self {
        let (base, len) = mem.raw();
        Self {
            base,
            len,
            mem: PhantomData,
        }
    }
}

/// `struct iovec` over memory of another process, by its address there
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Remote {
    pub addr: u64,
    pub len: usize,
}
