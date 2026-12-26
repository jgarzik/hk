//! Bitmaps over `u64` words (Linux include/linux/bitmap.h, lib/bitmap.c,
//! lib/find_bit.c)
//!
//! Bit `n` is bit `n % 64` of word `n / 64`, as Linux's `unsigned long`
//! arrays on a 64-bit little-endian machine. The functions take the map
//! as a slice and, where Linux does, its size in bits: bits at or above
//! `size` are not looked at. A search that finds nothing returns `size`,
//! as Linux's.
//!
//! None of this is atomic (Linux __set_bit, __clear_bit): the caller's
//! lock or `&mut` serializes.

/// Bits per word (Linux BITS_PER_LONG)
pub const BITS: usize = u64::BITS as usize;

/// Words that hold `bits` bits (Linux BITS_TO_LONGS)
pub const fn words(bits: usize) -> usize {
    bits.div_ceil(BITS)
}

/// The bits at and above `n % 64` (Linux BITMAP_FIRST_WORD_MASK)
const fn first_word_mask(n: usize) -> u64 {
    !0 << (n % BITS)
}

/// The low `((n - 1) % 64) + 1` bits: the last word of an `n`-bit map,
/// `n > 0` (Linux BITMAP_LAST_WORD_MASK)
const fn last_word_mask(n: usize) -> u64 {
    !0 >> (n.wrapping_neg() % BITS)
}

const fn bit(n: usize) -> u64 {
    1 << (n % BITS)
}

/// Linux test_bit
#[inline]
pub fn test_bit(map: &[u64], n: usize) -> bool {
    map[n / BITS] & bit(n) != 0
}

/// Linux __set_bit
#[inline]
pub fn set_bit(map: &mut [u64], n: usize) {
    map[n / BITS] |= bit(n);
}

/// Linux __clear_bit
#[inline]
pub fn clear_bit(map: &mut [u64], n: usize) {
    map[n / BITS] &= !bit(n);
}

/// Set bit `n`; whether it was set (Linux __test_and_set_bit)
#[cfg_attr(
    all(not(test), not(target_arch = "aarch64"), not(feature = "lockdep")),
    expect(dead_code, reason = "used by the aarch64 ASID allocator and lockdep")
)]
#[inline]
pub fn test_and_set_bit(map: &mut [u64], n: usize) -> bool {
    let was = test_bit(map, n);
    set_bit(map, n);
    was
}

/// The first bit at or above `from` and below `size` of the map whose
/// word `w` is `word(w)`, else `size`
fn find_next(word: impl Fn(usize) -> u64, size: usize, from: usize) -> usize {
    if from >= size {
        return size;
    }
    let mut w = from / BITS;
    let mut v = word(w) & first_word_mask(from);
    while v == 0 {
        w += 1;
        if w * BITS >= size {
            return size;
        }
        v = word(w);
    }
    (w * BITS + v.trailing_zeros() as usize).min(size)
}

/// The first set bit at or above `from`, else `size` (Linux
/// find_next_bit)
pub fn find_next_bit(map: &[u64], size: usize, from: usize) -> usize {
    debug_assert!(size <= map.len() * BITS);
    find_next(|w| map[w], size, from)
}

/// The first clear bit at or above `from`, else `size` (Linux
/// find_next_zero_bit)
pub fn find_next_zero_bit(map: &[u64], size: usize, from: usize) -> usize {
    debug_assert!(size <= map.len() * BITS);
    find_next(|w| !map[w], size, from)
}

/// Linux find_first_bit
pub fn find_first_bit(map: &[u64], size: usize) -> usize {
    find_next_bit(map, size, 0)
}

/// The last set bit, else `size` (Linux find_last_bit)
pub fn find_last_bit(map: &[u64], size: usize) -> usize {
    debug_assert!(size <= map.len() * BITS);
    if size == 0 {
        return 0;
    }
    let mut w = (size - 1) / BITS;
    let mut v = map[w] & last_word_mask(size);
    loop {
        if v != 0 {
            return w * BITS + (BITS - 1 - v.leading_zeros() as usize);
        }
        if w == 0 {
            return size;
        }
        w -= 1;
        v = map[w];
    }
}

/// The set bits below `size`, lowest first (Linux for_each_set_bit)
pub fn iter(map: &[u64], size: usize) -> impl Iterator<Item = usize> + '_ {
    let mut next = 0;
    core::iter::from_fn(move || {
        let n = find_next_bit(map, size, next);
        next = n + 1;
        (n < size).then_some(n)
    })
}

/// How many bits below `size` are set (Linux bitmap_weight)
pub fn weight(map: &[u64], size: usize) -> usize {
    debug_assert!(size <= map.len() * BITS);
    let (full, tail) = (size / BITS, size % BITS);
    let mut n: usize = map[..full].iter().map(|w| w.count_ones() as usize).sum();
    if tail != 0 {
        n += (map[full] & last_word_mask(size)).count_ones() as usize;
    }
    n
}

/// `v` on the bits of `mask` in word `w`
fn assign(map: &mut [u64], w: usize, mask: u64, v: bool) {
    if v {
        map[w] |= mask;
    } else {
        map[w] &= !mask;
    }
}

/// Give the `len` bits from `start` the value `v`
fn fill(map: &mut [u64], start: usize, len: usize, v: bool) {
    if len == 0 {
        return;
    }
    let end = start + len;
    let (first, last) = (start / BITS, (end - 1) / BITS);
    if first == last {
        assign(map, first, first_word_mask(start) & last_word_mask(end), v);
        return;
    }
    assign(map, first, first_word_mask(start), v);
    map[first + 1..last].fill(if v { !0 } else { 0 });
    assign(map, last, last_word_mask(end), v);
}

/// Set the `len` bits from `start` (Linux bitmap_set)
pub fn set(map: &mut [u64], start: usize, len: usize) {
    fill(map, start, len, true);
}

/// Clear the `len` bits from `start` (Linux bitmap_clear)
pub fn clear(map: &mut [u64], start: usize, len: usize) {
    fill(map, start, len, false);
}

/// The start of the first run of `nr` clear bits at or above `start`
/// that ends at or below `size`; a value above `size - nr` when there
/// is none (Linux bitmap_find_next_zero_area, no alignment)
pub fn find_next_zero_area(map: &[u64], size: usize, mut start: usize, nr: usize) -> usize {
    loop {
        let index = find_next_zero_bit(map, size, start);
        let end = index + nr;
        if end > size {
            return end;
        }
        let i = find_next_bit(map, end, index);
        if i >= end {
            return index;
        }
        start = i + 1;
    }
}

/// Copy the first `count` bits of `src` into `dst` and clear the rest
/// of `dst`'s `size` bits, to a whole word (Linux
/// bitmap_copy_and_extend)
pub fn copy_and_extend(dst: &mut [u64], src: &[u64], count: usize, size: usize) {
    debug_assert!(count <= size);
    let w = count / BITS;
    dst[..w].copy_from_slice(&src[..w]);
    let mut done = w;
    if !count.is_multiple_of(BITS) {
        dst[w] = src[w] & last_word_mask(count);
        done += 1;
    }
    dst[done..words(size)].fill(0);
}

/// A bitmap of `WORDS` words held by value (Linux DECLARE_BITMAP). A
/// bit past the end reads as clear and is not written.
#[derive(Clone, Copy)]
pub struct Bitmap<const WORDS: usize> {
    pub words: [u64; WORDS],
}

impl<const WORDS: usize> Bitmap<WORDS> {
    pub const fn new() -> Self {
        Self { words: [0; WORDS] }
    }

    pub const fn all_ones() -> Self {
        Self {
            words: [u64::MAX; WORDS],
        }
    }

    #[inline]
    pub fn set(&mut self, n: usize) {
        if n < WORDS * BITS {
            set_bit(&mut self.words, n);
        }
    }

    #[inline]
    pub fn clear(&mut self, n: usize) {
        if n < WORDS * BITS {
            clear_bit(&mut self.words, n);
        }
    }

    #[inline]
    pub fn change(&mut self, n: usize, val: bool) {
        if val {
            self.set(n);
        } else {
            self.clear(n);
        }
    }

    #[inline]
    pub fn test(&self, n: usize) -> bool {
        n < WORDS * BITS && test_bit(&self.words, n)
    }

    /// True if any bit in `start..end` is set.
    pub fn any_in_range(&self, start: usize, end: usize) -> bool {
        let end = end.min(WORDS * BITS);
        find_next_bit(&self.words, end, start) < end
    }

    /// Its first bytes, little-endian, into `dst`: as many as hold
    /// `max_bit_cnt` bits, the map and `dst` allow (`EVIOCGBIT`,
    /// `EVIOCGKEY`); how many were written
    pub fn copy_bytes(&self, dst: &mut [u8], max_bit_cnt: usize) -> usize {
        let valid_bytes = max_bit_cnt.div_ceil(8).min(WORDS * 8);
        let n = dst.len().min(valid_bytes);
        for (i, slot) in dst.iter_mut().take(n).enumerate() {
            *slot = self.words[i / 8].to_le_bytes()[i % 8];
        }
        n
    }

    /// Load from little-endian bytes (`EVIOCSMASK`); bits past
    /// `src.len() * 8` are cleared, as Linux evdev_set_mask's
    pub fn load_bytes(&mut self, src: &[u8]) {
        self.words = [0; WORDS];
        let n = src.len().min(WORDS * 8);
        for (i, &b) in src.iter().take(n).enumerate() {
            self.words[i / 8] |= u64::from(b) << ((i % 8) * 8);
        }
    }
}

impl<const WORDS: usize> Default for Bitmap<WORDS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// A map of `n` words from a fixed pseudo-random sequence
    fn noise(n: usize, seed: u64) -> Vec<u64> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x
            })
            .collect()
    }

    #[test]
    fn single_bits() {
        let mut m = [0u64; 3];
        set_bit(&mut m, 0);
        set_bit(&mut m, 63);
        set_bit(&mut m, 64);
        set_bit(&mut m, 191);
        assert_eq!(m, [1 | 1 << 63, 1, 1 << 63]);
        assert!(test_bit(&m, 63) && test_bit(&m, 64) && !test_bit(&m, 65));
        assert!(test_and_set_bit(&mut m, 64));
        assert!(!test_and_set_bit(&mut m, 65));
        clear_bit(&mut m, 64);
        assert_eq!(m[1], 2);
        assert_eq!(words(0), 0);
        assert_eq!((words(1), words(64), words(65)), (1, 1, 2));
    }

    /// Every search against a bit-at-a-time scan, over sizes that end
    /// inside a word, on a word boundary and at zero
    #[test]
    fn searches_match_naive() {
        for seed in [1u64, 0xdead_beef, !0] {
            let mut m = noise(4, seed);
            m[1] = 0;
            m[2] = !0;
            for size in [0usize, 1, 63, 64, 65, 130, 192, 255, 256] {
                let set = |n: usize| m[n / 64] >> (n % 64) & 1 == 1;
                for from in 0..=size + 1 {
                    let nb = (from..size).find(|&n| set(n)).unwrap_or(size);
                    let nz = (from..size).find(|&n| !set(n)).unwrap_or(size);
                    assert_eq!(find_next_bit(&m, size, from), nb, "{size} {from}");
                    assert_eq!(find_next_zero_bit(&m, size, from), nz, "{size} {from}");
                }
                let last = (0..size).rev().find(|&n| set(n)).unwrap_or(size);
                assert_eq!(find_last_bit(&m, size), last, "{size}");
                assert_eq!(find_first_bit(&m, size), find_next_bit(&m, size, 0));
                let all: Vec<usize> = (0..size).filter(|&n| set(n)).collect();
                assert_eq!(iter(&m, size).collect::<Vec<_>>(), all, "{size}");
                assert_eq!(weight(&m, size), all.len(), "{size}");
            }
        }
    }

    #[test]
    fn ranges() {
        for (start, len) in [
            (0, 0),
            (0, 1),
            (3, 61),
            (3, 62),
            (60, 8),
            (0, 192),
            (64, 64),
            (1, 190),
        ] {
            let mut m = [0u64; 3];
            set(&mut m, start, len);
            for n in 0..192 {
                assert_eq!(
                    test_bit(&m, n),
                    (start..start + len).contains(&n),
                    "{start} {len} {n}"
                );
            }
            let mut m = [!0u64; 3];
            clear(&mut m, start, len);
            for n in 0..192 {
                assert_eq!(
                    !test_bit(&m, n),
                    (start..start + len).contains(&n),
                    "{start} {len} {n}"
                );
            }
        }
    }

    #[test]
    fn zero_area() {
        let mut m = [0u64; 2];
        set(&mut m, 0, 3);
        set(&mut m, 5, 1);
        set(&mut m, 70, 1);
        // 3..5 is too short for three; the next run starts at 6
        assert_eq!(find_next_zero_area(&m, 128, 0, 2), 3);
        assert_eq!(find_next_zero_area(&m, 128, 0, 3), 6);
        assert_eq!(find_next_zero_area(&m, 128, 0, 64), 6);
        assert_eq!(find_next_zero_area(&m, 128, 0, 65), 71 + 65);
        assert_eq!(find_next_zero_area(&m, 128, 7, 57), 7);
        assert_eq!(find_next_zero_area(&m, 128, 71, 57), 71);
        // No run: past `size - nr`
        assert!(find_next_zero_area(&m, 128, 72, 57) > 128 - 57);
        assert!(find_next_zero_area(&m, 70, 6, 65) > 5);
        assert_eq!(find_next_zero_area(&m, 128, 0, 0), 3);
    }

    #[test]
    fn copy_extends_with_zeros() {
        let src = [!0u64; 3];
        for count in [0usize, 1, 64, 70, 128] {
            let mut dst = [!0u64; 3];
            copy_and_extend(&mut dst, &src, count, 192);
            assert_eq!(weight(&dst, 192), count);
            assert_eq!(find_next_zero_bit(&dst, 192, 0), count);
        }
        // Words past `size` are left alone
        let mut dst = [!0u64; 3];
        copy_and_extend(&mut dst, &src, 10, 128);
        assert_eq!(dst, [0x3ff, 0, !0]);
    }

    #[test]
    fn fixed_bitmap() {
        let mut bm = Bitmap::<2>::new();
        bm.set(1);
        bm.set(127);
        bm.set(128);
        assert!(bm.test(1) && bm.test(127) && !bm.test(128) && !bm.test(1000));
        bm.change(1, false);
        bm.change(9, true);
        assert!(!bm.test(1) && bm.test(9));
        assert!(bm.any_in_range(9, 10) && !bm.any_in_range(10, 127));
        assert!(bm.any_in_range(100, 5000) && !bm.any_in_range(128, 5000));
        bm.clear(127);
        bm.clear(4096);
        assert_eq!(bm.words, [1 << 9, 0]);
        assert!(Bitmap::<2>::all_ones().test(127));
        assert!(!Bitmap::<2>::default().any_in_range(0, 128));
    }

    #[test]
    fn fixed_bitmap_bytes() {
        let mut bm = Bitmap::<2>::new();
        bm.load_bytes(&[0x01, 0x80, 0, 0, 0, 0, 0, 0, 0xff]);
        assert_eq!(bm.words, [0x8001, 0xff]);
        let mut out = [0xaau8; 12];
        assert_eq!(bm.copy_bytes(&mut out, 72), 9);
        assert_eq!(out[..9], [0x01, 0x80, 0, 0, 0, 0, 0, 0, 0xff]);
        assert_eq!(out[9], 0xaa);
        assert_eq!(bm.copy_bytes(&mut out[..2], 128), 2);
        assert_eq!(bm.copy_bytes(&mut out, 1000), 12);
        let mut small = [0u8; 20];
        assert_eq!(bm.copy_bytes(&mut small, 1000), 16);
        // A short load clears what it does not cover
        bm.load_bytes(&[2]);
        assert_eq!(bm.words, [2, 0]);
    }
}
