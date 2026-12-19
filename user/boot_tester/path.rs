//! Paths and names put together at run time

use core::ffi::CStr;
use core::ops::Deref;

/// A NUL-terminated string built from pieces, passed where `&CStr` goes
///
/// # Invariants
/// `buf[len]` is NUL and no byte before it is.
#[derive(Clone, Copy)]
#[must_use]
pub struct Path<const N: usize = 128> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Path<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    /// This string with `piece` after it; panics if it does not fit or
    /// holds a NUL
    #[must_use]
    pub fn add(mut self, piece: impl Piece) -> Self {
        piece.put(&mut |b| {
            assert!(!b.contains(&0) && self.len + b.len() < N);
            self.buf[self.len..self.len + b.len()].copy_from_slice(b);
            self.len += b.len();
        });
        self
    }

    /// The string without its NUL
    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> Deref for Path<N> {
    type Target = CStr;

    fn deref(&self) -> &CStr {
        // Type invariant: one NUL, at the end of this slice
        CStr::from_bytes_with_nul(&self.buf[..=self.len]).unwrap_or_default()
    }
}

/// What a path is made of: bytes, strings and decimal numbers
pub trait Piece {
    fn put(&self, out: &mut dyn FnMut(&[u8]));
}

impl Piece for &[u8] {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        out(self);
    }
}

impl<const N: usize> Piece for &[u8; N] {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        out(*self);
    }
}

impl Piece for &CStr {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        out(self.to_bytes());
    }
}

impl Piece for u64 {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        let (mut digits, mut at, mut v) = ([0u8; 20], 20, *self);
        loop {
            at -= 1;
            digits[at] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        out(&digits[at..]);
    }
}

/// A number in at least `.1` digits, with leading zeroes
pub struct Padded(pub u32, pub usize);

impl Piece for Padded {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        let digits = self.0.checked_ilog10().unwrap_or(0) as usize + 1;
        for _ in digits..self.1 {
            out(b"0");
        }
        self.0.put(out);
    }
}

impl Piece for i64 {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        if *self < 0 {
            out(b"-");
        }
        self.unsigned_abs().put(out);
    }
}

impl Piece for i32 {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        i64::from(*self).put(out);
    }
}

impl Piece for u32 {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        u64::from(*self).put(out);
    }
}

impl Piece for usize {
    fn put(&self, out: &mut dyn FnMut(&[u8])) {
        (*self as u64).put(out);
    }
}
