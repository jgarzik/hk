//! Values that go into a syscall's argument register

use core::ffi::CStr;
use core::ptr;

/// A value as its argument register holds it
pub(crate) trait Arg {
    fn reg(self) -> u64;
}

macro_rules! int_args {
    ($($t:ty: |$v:ident| $e:expr;)*) => {
        $(impl Arg for $t {
            #[inline(always)]
            fn reg(self) -> u64 {
                let $v = self;
                $e
            }
        })*
    };
}

// Signed values are sign-extended, as C passes them
int_args! {
    i32: |v| i64::from(v).cast_unsigned();
    u32: |v| u64::from(v);
    i64: |v| v.cast_unsigned();
    u64: |v| v;
    usize: |v| v as u64;
}

impl<T> Arg for *const T {
    #[inline(always)]
    fn reg(self) -> u64 {
        self.expose_provenance() as u64
    }
}

impl<T> Arg for *mut T {
    #[inline(always)]
    fn reg(self) -> u64 {
        self.expose_provenance() as u64
    }
}

impl Arg for &CStr {
    #[inline(always)]
    fn reg(self) -> u64 {
        self.as_ptr().reg()
    }
}

/// NULL for `None`
impl Arg for Option<&CStr> {
    #[inline(always)]
    fn reg(self) -> u64 {
        self.map_or(ptr::null(), CStr::as_ptr).reg()
    }
}

impl<T> Arg for &T {
    #[inline(always)]
    fn reg(self) -> u64 {
        ptr::from_ref(self).reg()
    }
}

impl<T> Arg for &mut T {
    #[inline(always)]
    fn reg(self) -> u64 {
        ptr::from_mut(self).reg()
    }
}

/// NULL for `None`
impl<T> Arg for Option<&T> {
    #[inline(always)]
    fn reg(self) -> u64 {
        self.map_or(ptr::null(), ptr::from_ref).reg()
    }
}

/// NULL for `None`
impl<T> Arg for Option<&mut T> {
    #[inline(always)]
    fn reg(self) -> u64 {
        self.map_or(ptr::null_mut(), ptr::from_mut).reg()
    }
}

/// The address of a list, NULL for an empty one
pub(crate) fn list_ref<T>(l: &[T]) -> *const T {
    if l.is_empty() {
        ptr::null()
    } else {
        l.as_ptr()
    }
}

/// [`list_ref`] of a list the kernel writes
pub(crate) fn list_mut<T>(l: &mut [T]) -> *mut T {
    if l.is_empty() {
        ptr::null_mut()
    } else {
        l.as_mut_ptr()
    }
}

/// The address of a select set, which has the `nfds` bits the kernel uses
pub(crate) fn words(set: Option<&mut [u64]>, nfds: i32) -> *mut u64 {
    set.map_or(ptr::null_mut(), |s| {
        assert!(usize::try_from(nfds).is_ok_and(|n| n <= s.len() * 64));
        s.as_mut_ptr()
    })
}

/// `syscall6` with up to six arguments of any `Arg` type, the rest zero
macro_rules! syscall {
    ($nr:expr) => { syscall!(@ $nr, 0u64, 0u64, 0u64, 0u64, 0u64, 0u64) };
    ($nr:expr, $a:expr) => { syscall!(@ $nr, $a, 0u64, 0u64, 0u64, 0u64, 0u64) };
    ($nr:expr, $a:expr, $b:expr) => { syscall!(@ $nr, $a, $b, 0u64, 0u64, 0u64, 0u64) };
    ($nr:expr, $a:expr, $b:expr, $c:expr) => { syscall!(@ $nr, $a, $b, $c, 0u64, 0u64, 0u64) };
    ($nr:expr, $a:expr, $b:expr, $c:expr, $d:expr) => {
        syscall!(@ $nr, $a, $b, $c, $d, 0u64, 0u64)
    };
    ($nr:expr, $a:expr, $b:expr, $c:expr, $d:expr, $e:expr) => {
        syscall!(@ $nr, $a, $b, $c, $d, $e, 0u64)
    };
    ($nr:expr, $a:expr, $b:expr, $c:expr, $d:expr, $e:expr, $f:expr) => {
        syscall!(@ $nr, $a, $b, $c, $d, $e, $f)
    };
    (@ $nr:expr, $a:expr, $b:expr, $c:expr, $d:expr, $e:expr, $f:expr) => {
        $crate::arch::syscall6(
            $nr,
            $crate::arg::Arg::reg($a),
            $crate::arg::Arg::reg($b),
            $crate::arg::Arg::reg($c),
            $crate::arg::Arg::reg($d),
            $crate::arg::Arg::reg($e),
            $crate::arg::Arg::reg($f),
        )
    };
}
