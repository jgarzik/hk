//! NUL-terminated strings in fixed byte buffers (Linux lib/string.c:
//! strnlen, strscpy_pad)
//!
//! A uapi struct carries a name as a fixed array: NUL-padded, and
//! NUL-terminated unless the name fills it. These read such a field
//! without running past it and fill one without leaving stale bytes.

use core::ffi::CStr;

/// The length of the string in `buf`: the bytes before its first NUL,
/// or all of `buf` (Linux strnlen(buf, buf.len()))
#[inline]
pub fn strnlen(buf: &[u8]) -> usize {
    buf.iter().position(|&b| b == 0).unwrap_or(buf.len())
}

/// The string in the fixed field `buf`: the bytes before its first NUL,
/// or all of it where the string fills the field
#[inline]
pub fn until_nul(buf: &[u8]) -> &[u8] {
    &buf[..strnlen(buf)]
}

/// The NUL-terminated string at the start of `buf`, without its NUL;
/// None where `buf` holds no NUL (a string that would run past its
/// table)
#[inline]
pub fn cstr(buf: &[u8]) -> Option<&[u8]> {
    CStr::from_bytes_until_nul(buf).ok().map(CStr::to_bytes)
}

/// Copy the string `src` (to its first NUL, or all of it) into `dst`,
/// cut to leave room for a NUL, and zero the rest of `dst`: it always
/// ends NUL-terminated and holds no byte of what was there (Linux
/// strscpy_pad). The bytes copied, or None if `src` was cut (Linux
/// -E2BIG); an empty `dst` is left alone and takes nothing.
pub fn strscpy_pad(dst: &mut [u8], src: &[u8]) -> Option<usize> {
    let src = until_nul(src);
    let room = dst.len().checked_sub(1)?;
    let n = src.len().min(room);
    dst[..n].copy_from_slice(&src[..n]);
    dst[n..].fill(0);
    (n == src.len()).then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths() {
        assert_eq!(strnlen(b""), 0);
        assert_eq!(strnlen(b"\0"), 0);
        assert_eq!(strnlen(b"abc"), 3);
        assert_eq!(strnlen(b"ab\0c\0"), 2);
    }

    #[test]
    fn fixed_field() {
        assert_eq!(until_nul(b"eth0\0\0\0\0"), b"eth0");
        // A name that fills its field has no NUL
        assert_eq!(until_nul(b"sixteen-byte-nam"), b"sixteen-byte-nam");
        assert_eq!(until_nul(b"\0junk"), b"");
        assert_eq!(until_nul(b""), b"");
    }

    #[test]
    fn terminated() {
        assert_eq!(cstr(b"name\0next\0"), Some(&b"name"[..]));
        assert_eq!(cstr(b"\0"), Some(&b""[..]));
        // No NUL: the string runs out of its table
        assert_eq!(cstr(b"name"), None);
        assert_eq!(cstr(b""), None);
    }

    #[test]
    fn copy_pads_and_terminates() {
        let mut d = [0xffu8; 8];
        assert_eq!(strscpy_pad(&mut d, b"abc"), Some(3));
        assert_eq!(&d, b"abc\0\0\0\0\0");
        // Exactly fits with its NUL
        let mut d = [0xffu8; 4];
        assert_eq!(strscpy_pad(&mut d, b"abc"), Some(3));
        assert_eq!(&d, b"abc\0");
        // Cut: still terminated
        let mut d = [0xffu8; 4];
        assert_eq!(strscpy_pad(&mut d, b"abcdef"), None);
        assert_eq!(&d, b"abc\0");
        // The source ends at its own NUL
        let mut d = [0xffu8; 8];
        assert_eq!(strscpy_pad(&mut d, b"ab\0cdef"), Some(2));
        assert_eq!(&d, b"ab\0\0\0\0\0\0");
        let mut d = [0xffu8; 1];
        assert_eq!(strscpy_pad(&mut d, b""), Some(0));
        assert_eq!(strscpy_pad(&mut d, b"x"), None);
        assert_eq!(d, [0]);
        assert_eq!(strscpy_pad(&mut [], b"x"), None);
        assert_eq!(strscpy_pad(&mut [], b""), None);
    }
}
