//! Bob Jenkins' lookup3 hash (Linux include/linux/jhash.h)

/// Linux JHASH_INITVAL
const JHASH_INITVAL: u32 = 0xdead_beef;

/// Linux __jhash_mix
fn mix(mut a: u32, mut b: u32, mut c: u32) -> (u32, u32, u32) {
    a = a.wrapping_sub(c) ^ c.rotate_left(4);
    c = c.wrapping_add(b);
    b = b.wrapping_sub(a) ^ a.rotate_left(6);
    a = a.wrapping_add(c);
    c = c.wrapping_sub(b) ^ b.rotate_left(8);
    b = b.wrapping_add(a);
    a = a.wrapping_sub(c) ^ c.rotate_left(16);
    c = c.wrapping_add(b);
    b = b.wrapping_sub(a) ^ a.rotate_left(19);
    a = a.wrapping_add(c);
    c = c.wrapping_sub(b) ^ b.rotate_left(4);
    b = b.wrapping_add(a);
    (a, b, c)
}

/// Linux __jhash_final
fn final_mix(mut a: u32, mut b: u32, mut c: u32) -> u32 {
    c ^= b;
    c = c.wrapping_sub(b.rotate_left(14));
    a ^= c;
    a = a.wrapping_sub(c.rotate_left(11));
    b ^= a;
    b = b.wrapping_sub(a.rotate_left(25));
    c ^= b;
    c = c.wrapping_sub(b.rotate_left(16));
    a ^= c;
    a = a.wrapping_sub(c.rotate_left(4));
    b ^= a;
    b = b.wrapping_sub(a.rotate_left(14));
    c ^= b;
    c.wrapping_sub(b.rotate_left(24))
}

/// Linux __jhash_nwords
fn nwords(a: u32, b: u32, c: u32, initval: u32) -> u32 {
    final_mix(
        a.wrapping_add(initval),
        b.wrapping_add(initval),
        c.wrapping_add(initval),
    )
}

/// Linux jhash_1word
pub fn jhash_1word(a: u32, initval: u32) -> u32 {
    nwords(
        a,
        0,
        0,
        initval.wrapping_add(JHASH_INITVAL).wrapping_add(1 << 2),
    )
}

/// Linux jhash_3words
pub fn jhash_3words(a: u32, b: u32, c: u32, initval: u32) -> u32 {
    nwords(
        a,
        b,
        c,
        initval.wrapping_add(JHASH_INITVAL).wrapping_add(3 << 2),
    )
}

/// A little-endian word of up to four bytes, the missing ones zero
fn le_word(b: &[u8]) -> u32 {
    let mut w = [0u8; 4];
    w[..b.len()].copy_from_slice(b);
    u32::from_le_bytes(w)
}

/// The words of a block of up to twelve bytes, zero-padded
fn block(b: &[u8]) -> [u32; 3] {
    let mut w = [0u32; 3];
    for (w, c) in w.iter_mut().zip(b.chunks(4)) {
        *w = le_word(c);
    }
    w
}

/// Linux jhash: of a byte string. Both of hk's targets are
/// little-endian, where Linux's result for a key of whole words is
/// jhash2's.
pub fn jhash(key: &[u8], initval: u32) -> u32 {
    // Truncation intended: Linux's length is a u32
    let s = JHASH_INITVAL
        .wrapping_add(key.len() as u32)
        .wrapping_add(initval);
    let (mut a, mut b, mut c) = (s, s, s);
    let mut k = key;
    while k.len() > 12 {
        let (head, rest) = k.split_at(12);
        let w = block(head);
        (a, b, c) = mix(
            a.wrapping_add(w[0]),
            b.wrapping_add(w[1]),
            c.wrapping_add(w[2]),
        );
        k = rest;
    }
    if k.is_empty() {
        return c;
    }
    let w = block(k);
    final_mix(
        a.wrapping_add(w[0]),
        b.wrapping_add(w[1]),
        c.wrapping_add(w[2]),
    )
}

/// Linux jhash2: of an array of words
pub fn jhash2(key: &[u32], initval: u32) -> u32 {
    // Truncation intended: Linux's length is a u32
    let s = JHASH_INITVAL
        .wrapping_add((key.len() as u32) << 2)
        .wrapping_add(initval);
    let (mut a, mut b, mut c) = (s, s, s);
    let mut k = key;
    while k.len() > 3 {
        (a, b, c) = mix(
            a.wrapping_add(k[0]),
            b.wrapping_add(k[1]),
            c.wrapping_add(k[2]),
        );
        k = &k[3..];
    }
    if k.is_empty() {
        return c;
    }
    let w = |i: usize| k.get(i).copied().unwrap_or(0);
    final_mix(
        a.wrapping_add(w(0)),
        b.wrapping_add(w(1)),
        c.wrapping_add(w(2)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Values computed with Linux's jhash.h macros
    #[test]
    fn known_values() {
        assert_eq!(jhash_1word(0, 0), 0x0493_96b8);
        assert_eq!(jhash_1word(0x0100_007f, 0x1234_5678), 0x5ec6_1144);
    }

    /// Values computed from Linux's jhash.h definitions
    #[test]
    fn bytes_and_words() {
        assert_eq!(jhash(b"", 0), 0xdead_beef);
        assert_eq!(jhash(b"a", 0), 0x58d6_8708);
        assert_eq!(jhash(b"hello world", 7), 0x4964_51c9);
        assert_eq!(jhash(b"hello world!", 7), 0x17db_05d9);
        let k: [u8; 29] = core::array::from_fn(|i| i as u8);
        assert_eq!(jhash(&k, 0x1234_5678), 0x2b75_4033);
        assert_eq!(jhash2(&[], 0), 0xdead_beef);
        assert_eq!(jhash2(&[1], 0), 0x72a8_2a9b);
        assert_eq!(jhash2(&[1, 2, 3], 9), 0xb9bf_ee10);
        assert_eq!(jhash2(&[1, 2, 3, 4, 5, 6, 7], 0x00ab_cdef), 0xba1e_a833);
    }

    /// The forms agree where Linux's do: one word, and whole words of
    /// bytes on a little-endian machine
    #[test]
    fn forms_agree() {
        assert_eq!(jhash2(&[0x0100_007f], 5), jhash_1word(0x0100_007f, 5));
        assert_eq!(jhash2(&[1, 2, 3], 5), jhash_3words(1, 2, 3, 5));
        let w = [0x0403_0201u32, 0x0807_0605, 0x0c0b_0a09, 0x100f_0e0d];
        let b: [u8; 16] = core::array::from_fn(|i| i as u8 + 1);
        assert_eq!(jhash(&b, 3), jhash2(&w, 3));
    }
}
