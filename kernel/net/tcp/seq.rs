//! Wrapping 32-bit TCP sequence numbers (RFC 9293 / RFC 7323).
//!
//! [`Seq`] intentionally omits [`Ord`] and [`PartialOrd`] so that comparing
//! sequence numbers with `<`, `<=`, `>`, or `>=` is a compile-time error.
//! All ordering comparisons must use the explicit wrap-safe methods
//! ([`Seq::before`], [`Seq::after`], [`Seq::before_eq`], [`Seq::after_eq`],
//! [`Seq::between`]).

use core::fmt;
use core::ops::{Add, AddAssign, Sub, SubAssign};

/// A 32-bit TCP sequence number with wrap-safe modular arithmetic.
///
/// Explicitly does **not** implement `Ord` or `PartialOrd`.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug, Hash)]
pub struct Seq(u32);

impl Seq {
    /// The zero sequence number (`0`).
    pub const ZERO: Self = Self(0);

    /// Wrap a raw 32-bit wire sequence number.
    #[inline]
    pub const fn new(raw: u32) -> Self {
        Self(raw)
    }

    /// Return the underlying 32-bit sequence number.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// `self` is strictly after `other` (mod 2^32): `(other - self) as i32 < 0`.
    #[inline]
    pub const fn after(self, other: Self) -> bool {
        (other.0.wrapping_sub(self.0) as i32) < 0
    }

    /// `self` is strictly before `other` (mod 2^32): `other.after(self)`.
    #[inline]
    pub const fn before(self, other: Self) -> bool {
        other.after(self)
    }

    /// `self` is at or after `other` (mod 2^32): `!self.before(other)`.
    #[inline]
    pub const fn after_eq(self, other: Self) -> bool {
        !self.before(other)
    }

    /// `self` is at or before `other` (mod 2^32): `!self.after(other)`.
    #[inline]
    pub const fn before_eq(self, other: Self) -> bool {
        !self.after(other)
    }

    /// `start <= self <= end` (mod 2^32), matching Linux's `between(self, start, end)`.
    #[inline]
    pub const fn between(self, start: Self, end: Self) -> bool {
        end.0.wrapping_sub(start.0) >= self.0.wrapping_sub(start.0)
    }

    /// Signed modular difference `self - other` (`i32`).
    #[inline]
    pub const fn diff(self, other: Self) -> i32 {
        self.0.wrapping_sub(other.0) as i32
    }

    /// Unsigned modular distance from `earlier` to `self` (`self - earlier`).
    #[inline]
    pub const fn distance(self, earlier: Self) -> u32 {
        self.0.wrapping_sub(earlier.0)
    }

    /// Advance by `n` bytes modulo 2^32.
    #[inline]
    pub const fn add(self, n: u32) -> Self {
        Self(self.0.wrapping_add(n))
    }

    /// Step back by `n` bytes modulo 2^32.
    #[inline]
    pub const fn sub(self, n: u32) -> Self {
        Self(self.0.wrapping_sub(n))
    }

    /// Encode in network (big-endian) byte order.
    #[inline]
    pub const fn to_be_bytes(self) -> [u8; 4] {
        self.0.to_be_bytes()
    }

    /// Decode from network (big-endian) byte order.
    #[inline]
    pub const fn from_be_bytes(bytes: [u8; 4]) -> Self {
        Self(u32::from_be_bytes(bytes))
    }
}

impl Add<u32> for Seq {
    type Output = Self;

    #[inline]
    fn add(self, rhs: u32) -> Self::Output {
        Seq::add(self, rhs)
    }
}

impl AddAssign<u32> for Seq {
    #[inline]
    fn add_assign(&mut self, rhs: u32) {
        *self = Seq::add(*self, rhs);
    }
}

impl Sub<u32> for Seq {
    type Output = Self;

    #[inline]
    fn sub(self, rhs: u32) -> Self::Output {
        Seq::sub(self, rhs)
    }
}

impl SubAssign<u32> for Seq {
    #[inline]
    fn sub_assign(&mut self, rhs: u32) {
        *self = Seq::sub(*self, rhs);
    }
}

impl fmt::Display for Seq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_matches_u32() {
        assert_eq!(core::mem::size_of::<Seq>(), core::mem::size_of::<u32>());
        assert_eq!(core::mem::align_of::<Seq>(), core::mem::align_of::<u32>());
        assert_eq!(Seq::ZERO, Seq::new(0));
        assert_eq!(Seq::default(), Seq::ZERO);
    }

    #[test]
    fn wrap_around_zero_and_u32_max() {
        let max = Seq::new(u32::MAX);
        let zero = Seq::new(0);
        let one = Seq::new(1);
        let near_max = Seq::new(u32::MAX - 10);

        assert!(max.before(zero));
        assert!(zero.after(max));
        assert!(!zero.before(max));
        assert!(!max.after(zero));
        assert!(max.before_eq(zero));
        assert!(zero.after_eq(max));
        assert!(max.before_eq(max));
        assert!(max.after_eq(max));
        assert!(!max.before(max));
        assert!(!max.after(max));

        assert!(near_max.before(one));
        assert!(one.after(near_max));
        assert_eq!(one.distance(near_max), 12);
        assert_eq!(one.diff(near_max), 12);
        assert_eq!(near_max.diff(one), -12);

        assert!(zero.between(near_max, one));
        assert!(max.between(near_max, one));
        assert!(near_max.between(near_max, one));
        assert!(one.between(near_max, one));
        assert!(!Seq::new(2).between(near_max, one));
        assert!(!Seq::new(u32::MAX - 11).between(near_max, one));
    }

    #[test]
    fn half_space_boundaries_i32_max_and_min() {
        let zero = Seq::new(0);
        let half_minus_1 = Seq::new(i32::MAX as u32); // 0x7fff_ffff
        let half = Seq::new(i32::MIN as u32); // 0x8000_0000
        let half_plus_1 = Seq::new((i32::MIN as u32) + 1); // 0x8000_0001

        // 0x7fff_ffff is strictly after 0 by i32::MAX
        assert!(half_minus_1.after(zero));
        assert!(zero.before(half_minus_1));
        assert!(!half_minus_1.before(zero));
        assert!(!zero.after(half_minus_1));
        assert_eq!(half_minus_1.diff(zero), i32::MAX);
        assert_eq!(zero.diff(half_minus_1), -i32::MAX);

        // 0x8000_0001 is strictly before 0 by i32::MAX (distance 0x7fff_ffff behind)
        assert!(half_plus_1.before(zero));
        assert!(zero.after(half_plus_1));
        assert!(!half_plus_1.after(zero));
        assert!(!zero.before(half_plus_1));
        assert_eq!(half_plus_1.diff(zero), -i32::MAX);
        assert_eq!(zero.diff(half_plus_1), i32::MAX);

        // Exact half-space 0x8000_0000 matches Linux before/after semantics:
        // (0 - 0x8000_0000) as i32 == i32::MIN < 0 and (0x8000_0000 - 0) as i32 == i32::MIN < 0.
        assert_eq!(half.diff(zero), i32::MIN);
        assert_eq!(zero.diff(half), i32::MIN);
        assert!(half.before(zero));
        assert!(half.after(zero));
        assert!(zero.before(half));
        assert!(zero.after(half));

        // Transition across i32::MAX -> i32::MIN
        assert!(half_minus_1.before(half));
        assert!(half.after(half_minus_1));
        assert!(half.before(half_plus_1));
        assert!(half_plus_1.after(half));
        assert!(half.between(half_minus_1, half_plus_1));
        assert!(!zero.between(half_minus_1, half_plus_1));
    }

    #[test]
    fn arithmetic_and_wire_encoding() {
        let mut s = Seq::new(u32::MAX - 3);
        assert_eq!(s.add(5), Seq::new(1));
        assert_eq!(s + 5, Seq::new(1));
        s += 5;
        assert_eq!(s, Seq::new(1));
        assert_eq!(s.sub(5), Seq::new(u32::MAX - 3));
        assert_eq!(s - 5, Seq::new(u32::MAX - 3));
        s -= 5;
        assert_eq!(s, Seq::new(u32::MAX - 3));

        let wire = Seq::new(0x1234_5678);
        assert_eq!(wire.to_be_bytes(), [0x12, 0x34, 0x56, 0x78]);
        assert_eq!(Seq::from_be_bytes([0x12, 0x34, 0x56, 0x78]), wire);
        assert_eq!(wire.raw(), 0x1234_5678);
    }

    #[test]
    fn between_degenerate_ranges() {
        let a = Seq::new(100);
        // Single-point range [a, a]
        assert!(a.between(a, a));
        assert!(!a.add(1).between(a, a));
        assert!(!a.sub(1).between(a, a));
        // Full-circle-minus-1 range [a, a - 1]
        assert!(a.between(a, a.sub(1)));
        assert!(a.add(1).between(a, a.sub(1)));
        assert!(a.sub(1).between(a, a.sub(1)));
    }
}
