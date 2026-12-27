//! GUID Partition Tables (Linux block/partitions/efi.c)
//!
//! As Linux without `gpt` on the command line: a valid protective (or
//! hybrid) MBR is required, and the primary header at LBA 1 must be
//! valid (CRCs, bounds); the backup is not used as a fallback.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;

use crate::util::bytes::{le16, le32, le64};

use super::{Parsed, ReadSector, sector_buf};

const SIG: &[u8; 8] = b"EFI PART";
const PMBR_GPT: u8 = 0xee;
/// struct gpt_header up to the entry array CRC
const HDR_MIN: usize = 92;
const ENTRY: usize = 128;
/// Largest entry array read (Linux bounds it by KMALLOC_MAX_SIZE)
const MAX_ENTRIES: usize = 4096;

/// IEEE CRC-32 (Linux efi_crc32: crc32_le(~0, ...) ^ ~0)
pub fn crc32(data: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in data {
        c ^= u32::from(b);
        for _ in 0..8 {
            c = (c >> 1) ^ (0xedb8_8320 & (c & 1).wrapping_neg());
        }
    }
    !c
}

/// Protective or hybrid MBR (Linux is_pmbr_valid): a 0xEE record
/// starting at LBA 1. Its size is not checked: Linux only logs one that
/// is neither the disk's nor 0xFFFFFFFF, so an image copied to or grown
/// on a larger disk keeps its partitions.
fn pmbr_valid(s: &[u8; 512]) -> bool {
    if s[510] != 0x55 || s[511] != 0xaa {
        return false;
    }
    let rec = |i: usize| 0x1be + 16 * i;
    (0..4).any(|i| s[rec(i) + 4] == PMBR_GPT && le32(s, rec(i) + 8) == Some(1))
}

/// The primary header, checked (Linux is_gpt_valid at LBA 1)
fn header(read: &mut ReadSector<'_>, last: u64) -> Option<Box<[u8; 512]>> {
    let mut h = sector_buf()?;
    read(1, &mut h).ok()?;
    let hsize = le32(&h[..], 12)? as usize;
    if &h[..8] != SIG || !(HDR_MIN..=512).contains(&hsize) {
        return None;
    }
    // The CRC with its own field zeroed, then restored (Linux
    // is_gpt_valid)
    let crc = le32(&h[..], 16)?;
    h[16..20].fill(0);
    let ok = crc32(&h[..hsize]) == crc;
    h[16..20].copy_from_slice(&crc.to_le_bytes());
    if !ok || le64(&h[..], 24)? != 1 {
        return None;
    }
    let (first, lastu) = (le64(&h[..], 40)?, le64(&h[..], 48)?);
    if first > last || lastu > last || lastu < first {
        return None;
    }
    let n = le32(&h[..], 80)? as usize;
    if le32(&h[..], 84)? as usize != ENTRY || n > MAX_ENTRIES {
        return None;
    }
    Some(h)
}

/// The partition entry array, CRC-checked
fn entries(read: &mut ReadSector<'_>, h: &[u8; 512], last: u64) -> Option<alloc::vec::Vec<u8>> {
    // Bounded by MAX_ENTRIES (header check); the array must lie on the
    // disk, past the header
    let len = le32(h, 80)? as usize * ENTRY;
    let lba = le64(h, 72)?;
    let secs = len.div_ceil(512) as u64;
    if lba < 2 || lba.checked_add(secs).is_none_or(|e| e > last + 1) {
        return None;
    }
    let mut buf = vec![0u8; len.next_multiple_of(512)];
    for (i, s) in buf.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        read(lba + i as u64, s).ok()?;
    }
    buf.truncate(len);
    (crc32(&buf) == le32(h, 88)?).then_some(buf)
}

/// Parse a GPT; true if one was found
pub fn efi_partition(st: &mut Parsed, read: &mut ReadSector<'_>, nr_sects: u64) -> bool {
    if nr_sects < 3 {
        return false;
    }
    let last = nr_sects - 1;
    let Some(mut mbr) = sector_buf() else {
        return false;
    };
    if read(0, &mut mbr).is_err() || !pmbr_valid(&mbr) {
        return false;
    }
    drop(mbr);
    let Some(h) = header(read, last) else {
        return false;
    };
    let Some(e) = entries(read, &h, last) else {
        return false;
    };
    let limit = st.limit();
    for (i, p) in e
        .as_chunks::<ENTRY>()
        .0
        .iter()
        .enumerate()
        .take(limit.saturating_sub(1))
    {
        let (Some(start), Some(end)) = (le64(p, 32), le64(p, 40)) else {
            continue;
        };
        // Linux is_pte_valid: used type GUID, inside the disk
        if p[..16].iter().all(|&b| b == 0) || start > last || end > last || end < start {
            continue;
        }
        let uuid = format_efi_guid(&p[16..32]);
        let volname = parse_gpt_volname(&p[56..128]);
        st.put_meta(i + 1, start, end - start + 1, uuid, volname);
    }
    true
}

/// Format a 16-byte mixed-endian EFI GUID as lowercase `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`
/// (Linux `snprintf(..., "%pUl", &pte->unique_partition_guid)`). Returns `None` if all zeros.
fn format_efi_guid(g: &[u8]) -> Option<String> {
    if g.len() < 16 || g[..16].iter().all(|&b| b == 0) {
        return None;
    }
    let d1 = le32(g, 0)?;
    let d2 = le16(g, 4)?;
    let d3 = le16(g, 6)?;
    Some(format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    ))
}

/// Decode a 72-byte UTF-16LE GPT partition name up to the first NUL (Linux `efi_partition`).
fn parse_gpt_volname(raw: &[u8]) -> Option<String> {
    let mut units = [0u16; 36];
    let mut len = 0;
    for &chunk in raw.as_chunks::<2>().0.iter().take(36) {
        let u = u16::from_le_bytes(chunk);
        if u == 0 {
            break;
        }
        units[len] = u;
        len += 1;
    }
    if len == 0 {
        return None;
    }
    let s: String = char::decode_utf16(units[..len].iter().copied())
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect();
    (!s.is_empty()).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::super::Part;
    use super::super::tests::{Img, mbr_entry};
    use super::*;

    const NR: u64 = 262_144; // 128 MiB

    /// A GPT image like tools/mkdisk.sh makes
    fn gpt(parts: &[(u64, u64)]) -> Img {
        let mut img = Img::default();
        mbr_entry(&mut img, 0, 0, PMBR_GPT, 1, (NR - 1) as u32);
        let mut e = vec![0u8; 128 * ENTRY];
        for (i, &(s, n)) in parts.iter().enumerate() {
            let p = &mut e[i * ENTRY..];
            p[0] = 0xaf; // any non-zero type GUID
            p[32..40].copy_from_slice(&s.to_le_bytes());
            p[40..48].copy_from_slice(&(s + n - 1).to_le_bytes());
        }
        for (i, c) in e.chunks(512).enumerate() {
            img.sector(2 + i as u64).copy_from_slice(c);
        }
        let h = img.sector(1);
        h[..8].copy_from_slice(SIG);
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&1u64.to_le_bytes());
        h[32..40].copy_from_slice(&(NR - 1).to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(NR - 34).to_le_bytes());
        h[72..80].copy_from_slice(&2u64.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&(ENTRY as u32).to_le_bytes());
        h[88..92].copy_from_slice(&crc32(&e).to_le_bytes());
        let c = crc32(&h[..92]);
        h[16..20].copy_from_slice(&c.to_le_bytes());
        img
    }

    #[test]
    fn crc32_known_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn mkdisk_layout() {
        let img = gpt(&[(2048, 65536), (67584, 131072), (198656, 32768)]);
        assert_eq!(
            img.scan(NR, 16),
            [
                (1, Part::new(2048, 65536)),
                (2, Part::new(67584, 131072)),
                (3, Part::new(198656, 32768))
            ]
        );
    }

    #[test]
    fn gpt_partuuid_and_volname() {
        let mut img = Img::default();
        mbr_entry(&mut img, 0, 0, PMBR_GPT, 1, (NR - 1) as u32);
        let mut e = vec![0u8; 128 * ENTRY];
        let p = &mut e[..ENTRY];
        p[0] = 0xaf;
        // Mixed-endian GUID 11223344-5566-7788-99aa-bbccddeeff00
        p[16..32].copy_from_slice(&[
            0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ]);
        p[32..40].copy_from_slice(&2048u64.to_le_bytes());
        p[40..48].copy_from_slice(&(2048u64 + 4096 - 1).to_le_bytes());
        for (i, ch) in "hkroot".encode_utf16().enumerate() {
            p[56 + i * 2..58 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        for (i, c) in e.chunks(512).enumerate() {
            img.sector(2 + i as u64).copy_from_slice(c);
        }
        let h = img.sector(1);
        h[..8].copy_from_slice(SIG);
        h[12..16].copy_from_slice(&92u32.to_le_bytes());
        h[24..32].copy_from_slice(&1u64.to_le_bytes());
        h[32..40].copy_from_slice(&(NR - 1).to_le_bytes());
        h[40..48].copy_from_slice(&34u64.to_le_bytes());
        h[48..56].copy_from_slice(&(NR - 34).to_le_bytes());
        h[72..80].copy_from_slice(&2u64.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&(ENTRY as u32).to_le_bytes());
        h[88..92].copy_from_slice(&crc32(&e).to_le_bytes());
        let c = crc32(&h[..92]);
        h[16..20].copy_from_slice(&c.to_le_bytes());

        let got = img.scan(NR, 16);
        assert_eq!(got.len(), 1);
        assert_eq!(
            got[0].1.uuid.as_deref(),
            Some("11223344-5566-7788-99aa-bbccddeeff00")
        );
        assert_eq!(got[0].1.volname.as_deref(), Some("hkroot"));
    }

    #[test]
    fn bad_header_crc_rejected() {
        let mut img = gpt(&[(2048, 100)]);
        img.sector(1)[40] ^= 1;
        assert!(img.scan(NR, 16).is_empty());
    }

    #[test]
    fn bad_entries_crc_rejected() {
        let mut img = gpt(&[(2048, 100)]);
        img.sector(2)[33] ^= 1;
        assert!(img.scan(NR, 16).is_empty());
    }

    #[test]
    fn protective_mbr_required_whatever_its_size() {
        let mut img = gpt(&[(2048, 100)]);
        // A size that is not the disk's (an image moved to a larger
        // disk) is accepted, as is the 32-bit maximum
        img.sector(0)[0x1be + 12..0x1be + 16].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(img.scan(NR, 16).len(), 1);
        img.sector(0)[0x1be + 12..0x1be + 16].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert_eq!(img.scan(NR, 16).len(), 1);
        // The 0xEE record must start at LBA 1
        img.sector(0)[0x1be + 8..0x1be + 12].copy_from_slice(&2u32.to_le_bytes());
        assert!(img.scan(NR, 16).is_empty());
        // No 0xEE record: neither GPT nor (an empty table) MBR
        img.sector(0)[0x1be..0x1be + 16].fill(0);
        assert!(img.scan(NR, 16).is_empty());
    }

    #[test]
    fn entry_array_off_disk_rejected() {
        let mut img = gpt(&[(2048, 100)]);
        let h = img.sector(1);
        h[72..80].copy_from_slice(&u64::MAX.to_le_bytes());
        h[16..20].fill(0);
        let c = crc32(&h[..92]);
        h[16..20].copy_from_slice(&c.to_le_bytes());
        assert!(img.scan(NR, 16).is_empty());
    }

    #[test]
    fn entries_past_limit_or_disk_skipped() {
        let mut parts = alloc::vec::Vec::new();
        for i in 0..20u64 {
            parts.push((2048 + i * 100, 100));
        }
        parts[2] = (NR, 10);
        let img = gpt(&parts);
        let got = img.scan(NR, 16);
        assert_eq!(got.len(), 14);
        assert_eq!(got.last().unwrap().0, 15);
        assert!(got.iter().all(|&(n, _)| n != 3));
    }
}
