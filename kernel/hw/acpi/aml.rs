//! Minimal AML bytecode scanning primitives and `\_S5` sleep-type lookup
//! (Linux `acpi_get_sleep_type_data`, ACPICA AML grammar).
//!
//! hk has no full AML interpreter. Boot-time table scanners (`find_s5`,
//! `prt::parse_prt`, `pnp::parse_pnp`) share the safe bounds-checked
//! decoding primitives in this module.

/// The SLP_TYP values for one sleep state (PM1a and PM1b control).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SleepType {
    pub a: u8,
    pub b: u8,
}

pub const ZERO_OP: u8 = 0x00;
pub const ONE_OP: u8 = 0x01;
pub const NAME_OP: u8 = 0x08;
pub const BYTE_PREFIX: u8 = 0x0a;
pub const WORD_PREFIX: u8 = 0x0b;
pub const DWORD_PREFIX: u8 = 0x0c;
pub const STRING_PREFIX: u8 = 0x0d;
pub const QWORD_PREFIX: u8 = 0x0e;
pub const SCOPE_OP: u8 = 0x10;
pub const BUFFER_OP: u8 = 0x11;
pub const PACKAGE_OP: u8 = 0x12;
pub const VAR_PACKAGE_OP: u8 = 0x13;
pub const METHOD_OP: u8 = 0x14;
pub const DUAL_NAME_PREFIX: u8 = 0x2e;
pub const MULTI_NAME_PREFIX: u8 = 0x2f;
pub const EXT_OP_PREFIX: u8 = 0x5b;
pub const EXT_DEVICE_OP: u8 = 0x82;
pub const ROOT_CHAR: u8 = b'\\';
pub const PARENT_PREFIX_CHAR: u8 = b'^';
pub const RETURN_OP: u8 = 0xa4;
pub const ONES_OP: u8 = 0xff;

/// Decoded AML `NameString`: carries the final 4-byte ACPI `NameSeg` (e.g.
/// `*b"_PRT"`, `*b"LNKA"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NameRef {
    /// Final 4-byte NameSeg (`[0; 4]` for `NullName`).
    pub tail: [u8; 4],
    /// Whether the path started with `\` (root).
    pub rooted: bool,
    /// Number of segments in the path (0 for `NullName`).
    pub seg_count: u8,
}

/// True if `b` is a valid leading character of an ACPI `NameSeg` (`A-Z`, `_`).
pub const fn is_lead_name_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b == b'_'
}

/// True if `b` is a valid character of an ACPI `NameSeg` (`A-Z`, `0-9`, `_`).
pub const fn is_name_char(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'
}

/// Parse a 4-byte ACPI `NameSeg` at the start of `b` and advance `b`.
pub fn name_seg(b: &mut &[u8]) -> Option<[u8; 4]> {
    let seg: [u8; 4] = b.get(..4)?.try_into().ok()?;
    if !is_lead_name_char(seg[0]) || !seg[1..].iter().all(|&c| is_name_char(c)) {
        return None;
    }
    *b = &b[4..];
    Some(seg)
}

/// Parse an AML `NameString` (optional `\` or `^*`, then NullName / DualName /
/// MultiName / single NameSeg), advancing `b` past it.
pub fn name_string(b: &mut &[u8]) -> Option<NameRef> {
    let mut s = *b;
    let mut rooted = false;
    if let Some(rest) = s.strip_prefix(&[ROOT_CHAR]) {
        rooted = true;
        s = rest;
    } else {
        while let Some(rest) = s.strip_prefix(&[PARENT_PREFIX_CHAR]) {
            s = rest;
        }
    }

    let (&head, rest) = s.split_first()?;
    let (tail, seg_count) = match head {
        0x00 => {
            s = rest;
            ([0; 4], 0)
        }
        DUAL_NAME_PREFIX => {
            s = rest;
            let _ = name_seg(&mut s)?;
            let second = name_seg(&mut s)?;
            (second, 2)
        }
        MULTI_NAME_PREFIX => {
            let (&count, mut r) = rest.split_first()?;
            if count == 0 {
                return None;
            }
            let mut last = [0; 4];
            for _ in 0..count {
                last = name_seg(&mut r)?;
            }
            s = r;
            (last, count)
        }
        _ => {
            let seg = name_seg(&mut s)?;
            (seg, 1)
        }
    };
    *b = s;
    Some(NameRef {
        tail,
        rooted,
        seg_count,
    })
}

/// Decode AML `PkgLength`: `(total_length_including_pkg_len_bytes, pkg_len_header_bytes)`.
pub fn pkg_length(b: &[u8]) -> Option<(usize, usize)> {
    let lead = *b.first()?;
    let extra = (lead >> 6) as usize;
    if extra == 0 {
        return Some(((lead & 0x3f) as usize, 1));
    }
    let mut len = (lead & 0x0f) as usize;
    for (i, &byte) in b.get(1..=extra)?.iter().enumerate() {
        len |= (byte as usize) << (4 + 8 * i);
    }
    Some((len, 1 + extra))
}

/// Decode a `PkgLength`-framed payload starting at `b` (right after the opcode).
/// Returns `(payload_slice, rest_after_pkg)`.
pub fn take_pkg(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, hdr) = pkg_length(b)?;
    if len < hdr || len > b.len() {
        return None;
    }
    Some((&b[hdr..len], &b[len..]))
}

/// Parse an AML integer data object, advancing `b` past it.
pub fn integer(b: &mut &[u8]) -> Option<u64> {
    let (&op, rest) = b.split_first()?;
    let (val, size) = match op {
        ZERO_OP => (0, 0),
        ONE_OP => (1, 0),
        ONES_OP => (u64::MAX, 0),
        BYTE_PREFIX => (le(rest, 1)?, 1),
        WORD_PREFIX => (le(rest, 2)?, 2),
        DWORD_PREFIX => (le(rest, 4)?, 4),
        QWORD_PREFIX => (le(rest, 8)?, 8),
        _ => return None,
    };
    *b = &rest[size..];
    Some(val)
}

/// Parse an AML `String` (`StringPrefix 0x0D` followed by NUL-terminated ASCII),
/// advancing `b` past the terminating NUL.
pub fn string<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let rest = b.strip_prefix(&[STRING_PREFIX])?;
    let nul = rest.iter().position(|&c| c == 0)?;
    let s = &rest[..nul];
    *b = &rest[nul + 1..];
    Some(s)
}

/// Parse an AML `Buffer` (`BufferOp PkgLength BufferSize ByteList`), advancing
/// `b` past the buffer and returning its raw byte slice (clamped to declared
/// `BufferSize` when smaller).
pub fn buffer<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let rest = b.strip_prefix(&[BUFFER_OP])?;
    let (mut body, after) = take_pkg(rest)?;
    let declared = integer(&mut body)? as usize;
    let slice = if declared < body.len() {
        &body[..declared]
    } else {
        body
    };
    *b = after;
    Some(slice)
}

/// Parse an AML `Package` (`PackageOp PkgLength NumElements PackageElementList`)
/// or `VarPackage`, advancing `b` past it and returning `(num_elements, elements_slice)`.
pub fn package<'a>(b: &mut &'a [u8]) -> Option<(usize, &'a [u8])> {
    let (&op, rest) = b.split_first()?;
    if op != PACKAGE_OP && op != VAR_PACKAGE_OP {
        return None;
    }
    let (mut body, after) = take_pkg(rest)?;
    let count = if op == PACKAGE_OP {
        let (&c, r) = body.split_first()?;
        body = r;
        usize::from(c)
    } else {
        integer(&mut body)? as usize
    };
    *b = after;
    Some((count, body))
}

/// A little-endian integer of `n` bytes.
fn le(b: &[u8], n: usize) -> Option<u64> {
    let bytes = b.get(..n)?;
    Some(bytes.iter().rev().fold(0, |v, &x| (v << 8) | u64::from(x)))
}

/// The `\_S5` package in an AML table body (the bytes after its header),
/// or `None` if it is missing or not a plain package of integers.
pub fn find_s5(aml: &[u8]) -> Option<SleepType> {
    (0..aml.len()).find_map(|i| name_s5(&aml[i..]))
}

/// `Name ([\]_S5_, Package ...)` at the start of `b`.
fn name_s5(b: &[u8]) -> Option<SleepType> {
    let b = b.strip_prefix(&[NAME_OP])?;
    let b = b.strip_prefix(&[ROOT_CHAR]).unwrap_or(b);
    let mut rest = b.strip_prefix(b"_S5_")?;
    let (count, mut elems) = package(&mut rest)?;
    let a = integer(&mut elems)?;
    match count {
        0 => None,
        1 => Some(SleepType {
            a: a as u8,
            b: (a >> 8) as u8,
        }),
        _ => Some(SleepType {
            a: a as u8,
            b: integer(&mut elems)? as u8,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S5: SleepType = SleepType { a: 7, b: 7 };

    /// Name (_S5, Package (0x04) { 0x07, 0x07, Zero, Zero }), as on
    /// Intel PCH machines
    const INTEL: &[u8] = &[
        0x08, b'_', b'S', b'5', b'_', 0x12, 0x08, 0x04, 0x0a, 0x07, 0x0a, 0x07, 0x00, 0x00,
    ];

    #[test]
    fn intel_pch() {
        let mut aml = alloc::vec![0x10, 0x20, 0x5b, 0x82];
        aml.extend_from_slice(INTEL);
        aml.extend_from_slice(&[0x14, 0x0f]);
        assert_eq!(find_s5(&aml), Some(S5));
    }

    /// Name (\_S5, ...) with the root prefix
    #[test]
    fn root_prefix() {
        let aml = [
            0x08, b'\\', b'_', b'S', b'5', b'_', 0x12, 0x08, 0x04, 0x0a, 0x05, 0x0a, 0x06, 0x00,
            0x00,
        ];
        assert_eq!(find_s5(&aml), Some(SleepType { a: 5, b: 6 }));
    }

    /// Zero and One opcodes, as in QEMU's DSDT
    #[test]
    fn zero_one_ops() {
        let aml = [
            0x08, b'_', b'S', b'5', b'_', 0x12, 0x06, 0x04, 0x00, 0x01, 0x00, 0x00,
        ];
        assert_eq!(find_s5(&aml), Some(SleepType { a: 0, b: 1 }));
    }

    /// A two-byte PkgLength
    #[test]
    fn long_pkg_length() {
        let aml = [
            0x08, b'_', b'S', b'5', b'_', 0x12, 0x49, 0x00, 0x04, 0x0a, 0x07, 0x0a, 0x07, 0x00,
            0x00,
        ];
        assert_eq!(find_s5(&aml), Some(S5));
    }

    /// "_S5_" that is not a Name (a reference, a string) is skipped
    #[test]
    fn skips_non_name() {
        let mut aml = alloc::vec![
            0x0d, b'_', b'S', b'5', b'_', 0x00, 0x70, b'_', b'S', b'5', b'_'
        ];
        aml.extend_from_slice(INTEL);
        assert_eq!(find_s5(&aml), Some(S5));
    }

    /// Missing, truncated, or a Method instead of a package: None, no
    /// panic
    #[test]
    fn missing_or_bad() {
        assert_eq!(find_s5(&[]), None);
        assert_eq!(find_s5(&[0x10, 0x20, 0x30]), None);
        for n in 0..INTEL.len() - 4 {
            assert_eq!(find_s5(&INTEL[..n]), None, "truncated at {n}");
        }
        let method = [0x14, 0x08, b'_', b'S', b'5', b'_', 0x00, 0xa4, 0x00];
        assert_eq!(find_s5(&method), None);
        let one_elem = [0x08, b'_', b'S', b'5', b'_', 0x12, 0x03, 0x01, 0x0a];
        assert_eq!(find_s5(&one_elem), None);
    }

    /// One integer holds both values, a in its low byte (ACPICA)
    #[test]
    fn one_integer() {
        let aml = [
            0x08, b'_', b'S', b'5', b'_', 0x12, 0x05, 0x01, 0x0b, 0x07, 0x05,
        ];
        assert_eq!(find_s5(&aml), Some(SleepType { a: 7, b: 5 }));
    }

    #[test]
    fn name_string_variants() {
        let mut s: &[u8] = b"\\!_SB_LNKA";
        // Invalid '!' after '\' -> None
        assert!(name_string(&mut s).is_none());

        let mut dual: &[u8] = &[
            b'\\',
            DUAL_NAME_PREFIX,
            b'_',
            b'S',
            b'B',
            b'_',
            b'L',
            b'N',
            b'K',
            b'A',
        ];
        let r = name_string(&mut dual).unwrap();
        assert_eq!(r.tail, *b"LNKA");
        assert!(r.rooted);
        assert_eq!(r.seg_count, 2);
        assert!(dual.is_empty());

        let mut multi: &[u8] = &[
            MULTI_NAME_PREFIX,
            3,
            b'_',
            b'S',
            b'B',
            b'_',
            b'P',
            b'C',
            b'I',
            b'0',
            b'L',
            b'N',
            b'K',
            b'B',
        ];
        let r = name_string(&mut multi).unwrap();
        assert_eq!(r.tail, *b"LNKB");
        assert_eq!(r.seg_count, 3);
        assert!(multi.is_empty());
    }

    #[test]
    fn buffer_and_string_decode() {
        let mut b: &[u8] = &[BUFFER_OP, 0x06, BYTE_PREFIX, 0x03, 0x22, 0x10, 0x00];
        assert_eq!(buffer(&mut b), Some(&[0x22, 0x10, 0x00][..]));
        assert!(b.is_empty());

        let mut st: &[u8] = b"\x0dPNP0501\0rest";
        assert_eq!(string(&mut st), Some(&b"PNP0501"[..]));
        assert_eq!(st, b"rest");
    }
}
