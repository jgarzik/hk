//! Castagnoli CRC32C (`metadata_csum`, Linux `fs/ext4/ext4.h::ext4_chksum`).
//!
//! Linux ext4 uses raw `crc32c_le(seed, data)` with initial seed `~0u32` and
//! **no** final XOR inversion.

/// Castagnoli reflected polynomial (`0x82F63B78`).
const POLY: u32 = 0x82F6_3B78;

const TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            c = if c & 1 != 0 { (c >> 1) ^ POLY } else { c >> 1 };
            j += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
};

/// Update a running ext4 CRC32C (`crc32c_le` without final inversion).
#[inline]
pub fn crc32c(mut seed: u32, data: &[u8]) -> u32 {
    for &b in data {
        seed = (seed >> 8) ^ TABLE[((seed ^ u32::from(b)) & 0xff) as usize];
    }
    seed
}

/// Update CRC32C with `n` zero bytes (avoids mutating/copying buffers for checksum fields).
#[inline]
pub fn crc32c_zeros(mut seed: u32, n: usize) -> u32 {
    for _ in 0..n {
        seed = (seed >> 8) ^ TABLE[(seed & 0xff) as usize];
    }
    seed
}

/// Superblock checksum over `sb[0..0x3fc]` (Linux `ext4_superblock_csum`).
pub fn superblock_csum(sb: &[u8]) -> u32 {
    crc32c(!0u32, &sb[..0x3fc])
}

/// Seed derived from filesystem UUID when `EXT4_FEATURE_INCOMPAT_CSUM_SEED` is not set.
pub fn uuid_seed(uuid: &[u8; 16]) -> u32 {
    crc32c(!0u32, uuid)
}

/// Block group descriptor checksum (Linux `ext4_group_desc_csum` for `metadata_csum`).
pub fn group_desc_csum(csum_seed: u32, group: u32, desc: &[u8]) -> u16 {
    let c = crc32c(csum_seed, &group.to_le_bytes());
    // `bg_checksum` is at offset 0x1e..0x20.
    let c = crc32c(c, &desc[..0x1e]);
    let c = crc32c_zeros(c, 2);
    let c = if desc.len() > 0x20 {
        crc32c(c, &desc[0x20..])
    } else {
        c
    };
    (c & 0xffff) as u16
}

/// Inode checksum (Linux `ext4_inode_csum`).
pub fn inode_csum(
    csum_seed: u32,
    ino: u32,
    generation: u32,
    raw: &[u8],
    inode_size: usize,
    extra_isize: usize,
) -> u32 {
    let c = crc32c(csum_seed, &ino.to_le_bytes());
    let c = crc32c(c, &generation.to_le_bytes());
    // `i_checksum_lo` is at 0x7c..0x7e (bytes 124..126).
    let end = inode_size.min(raw.len());
    let c = crc32c(c, &raw[..0x7c]);
    let c = crc32c_zeros(c, 2);
    let c = crc32c(c, &raw[0x7e..128.min(end)]);
    if end > 128 {
        if 128 + extra_isize >= 0x84 && end >= 0x84 {
            // `i_checksum_hi` is at 0x82..0x84 (bytes 130..132).
            let c = crc32c(c, &raw[128..0x82]);
            let c = crc32c_zeros(c, 2);
            crc32c(c, &raw[0x84..end])
        } else {
            crc32c(c, &raw[128..end])
        }
    } else {
        c
    }
}

/// Per-inode metadata seed (`crc32c(csum_seed, ino, gen)`), used by extent,
/// directory, and xattr block checksums.
pub fn inode_seed(csum_seed: u32, ino: u32, generation: u32) -> u32 {
    let c = crc32c(csum_seed, &ino.to_le_bytes());
    crc32c(c, &generation.to_le_bytes())
}

/// Extent block tail checksum (`ext4_extent_block_csum`).
pub fn extent_block_csum(ino_seed: u32, blk: &[u8]) -> u32 {
    let body = blk.len().saturating_sub(4);
    crc32c(ino_seed, &blk[..body])
}

/// Directory block tail checksum (`ext4_dirent_csum`, over `blk[..blk.len() - 12]`).
pub fn dir_block_csum(ino_seed: u32, blk: &[u8]) -> u32 {
    let body = blk.len().saturating_sub(12);
    crc32c(ino_seed, &blk[..body])
}

/// HTree DX node tail checksum (`ext4_dx_csum`: over header + `count` entries +
/// zeroed `dt_checksum` tail).
pub fn dx_block_csum(ino_seed: u32, blk: &[u8], entries_end: usize, tail_off: usize) -> u32 {
    let c = crc32c(ino_seed, &blk[..entries_end.min(blk.len())]);
    // Tail is 8 bytes: `dt_reserved` (4 bytes) + `dt_checksum` (4 bytes, zeroed).
    let tail_end = (tail_off + 4).min(blk.len());
    let c = if tail_off < tail_end {
        crc32c(c, &blk[tail_off..tail_end])
    } else {
        c
    };
    crc32c_zeros(c, 4)
}

/// External xattr block checksum (`ext4_xattr_block_csum`).
pub fn xattr_block_csum(csum_seed: u32, block_nr: u64, blk: &[u8]) -> u32 {
    let c = crc32c(csum_seed, &block_nr.to_le_bytes());
    // `h_checksum` is at offset 0x10..0x14.
    let c = crc32c(c, &blk[..0x10]);
    let c = crc32c_zeros(c, 4);
    crc32c(c, &blk[0x14..])
}

/// Block or inode bitmap checksum (`ext4_block_bitmap_csum_set` / `ext4_inode_bitmap_csum_set`).
pub fn bitmap_csum(csum_seed: u32, bitmap: &[u8], bits_per_group: u32) -> u32 {
    let sz = ((bits_per_group as usize) / 8).min(bitmap.len());
    crc32c(csum_seed, &bitmap[..sz])
}

/// Orphan file block tail checksum (`ext4_orphan_block_csum`).
pub fn orphan_block_csum(ino_seed: u32, blk: &[u8]) -> u32 {
    let body = blk.len().saturating_sub(4);
    crc32c(ino_seed, &blk[..body])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_known_vector() {
        // Standard Castagnoli check value for "123456789" is 0xe3069283 (with final ~0).
        let raw = crc32c(!0u32, b"123456789");
        assert_eq!(!raw, 0xe306_9283);
    }

    #[test]
    fn crc32c_zeros_matches_slice() {
        let a = crc32c(0x1234_5678, &[0u8; 6]);
        let b = crc32c_zeros(0x1234_5678, 6);
        assert_eq!(a, b);
    }
}
