//! On-disk JBD2 wire structures (big-endian, Linux `include/linux/jbd2.h`)
//! and CRC32C checksums (`CSUM_V2` / `CSUM_V3`).

extern crate alloc;

use alloc::vec::Vec;

use hk_mod::err::{EFSCORRUPTED, EINVAL, ENOMEM, EOPNOTSUPP, ModResult};

pub const JBD2_MAGIC_NUMBER: u32 = 0xc03b_3998;

pub const JBD2_DESCRIPTOR_BLOCK: u32 = 1;
pub const JBD2_COMMIT_BLOCK: u32 = 2;
pub const JBD2_SUPERBLOCK_V1: u32 = 3;
pub const JBD2_SUPERBLOCK_V2: u32 = 4;
pub const JBD2_REVOKE_BLOCK: u32 = 5;

pub const JBD2_CRC32C_CHKSUM: u8 = 4;

/// JBD2 incompatible feature flags (`s_feature_incompat`).
#[allow(dead_code)]
pub mod incompat {
    pub const REVOKE: u32 = 0x0001;
    pub const BIT64: u32 = 0x0002;
    pub const ASYNC_COMMIT: u32 = 0x0004;
    pub const CSUM_V2: u32 = 0x0008;
    pub const CSUM_V3: u32 = 0x0010;
    pub const FAST_COMMIT: u32 = 0x0020;

    pub const SUPP: u32 = REVOKE | BIT64 | ASYNC_COMMIT | CSUM_V2 | CSUM_V3;
}

/// JBD2 block tag flags (`t_flags`).
#[allow(dead_code)]
pub mod tag_flags {
    pub const ESCAPE: u32 = 0x0001;
    pub const SAME_UUID: u32 = 0x0002;
    pub const DELETED: u32 = 0x0004;
    pub const LAST_TAG: u32 = 0x0008;
}

const POLY: u32 = 0x82f6_3b78;
const CRC_TABLE: [u32; 256] = {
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

/// Raw Castagnoli CRC32C (`crc32c_le`, no final inversion, matching Linux `jbd2_chksum`).
#[inline]
pub fn crc32c(mut seed: u32, data: &[u8]) -> u32 {
    for &b in data {
        seed = (seed >> 8) ^ CRC_TABLE[((seed ^ u32::from(b)) & 0xff) as usize];
    }
    seed
}

#[inline]
pub fn crc32c_zeros(mut seed: u32, n: usize) -> u32 {
    for _ in 0..n {
        seed = (seed >> 8) ^ CRC_TABLE[(seed & 0xff) as usize];
    }
    seed
}

#[inline]
pub fn be16(b: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([b[off], b[off + 1]])
}

#[inline]
pub fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

#[inline]
pub fn be64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

#[inline]
pub fn put_be16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

#[inline]
pub fn put_be32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_be_bytes());
}

#[allow(dead_code)]
#[inline]
pub fn put_be64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_be_bytes());
}

/// Parsed JBD2 block header (12 bytes at offset 0 of every metadata block).
#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub struct BlockHeader {
    pub magic: u32,
    pub blocktype: u32,
    pub sequence: u32,
}

impl BlockHeader {
    pub fn parse(blk: &[u8]) -> Option<Self> {
        if blk.len() < 12 {
            return None;
        }
        let magic = be32(blk, 0);
        if magic != JBD2_MAGIC_NUMBER {
            return None;
        }
        Some(Self {
            magic,
            blocktype: be32(blk, 4),
            sequence: be32(blk, 8),
        })
    }

    pub fn write(blk: &mut [u8], blocktype: u32, sequence: u32) {
        put_be32(blk, 0, JBD2_MAGIC_NUMBER);
        put_be32(blk, 4, blocktype);
        put_be32(blk, 8, sequence);
    }
}

/// Parsed `journal_superblock_t` (first 1024 bytes of journal block 0).
#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct JournalSuperblock {
    pub blocktype: u32,
    pub blocksize: u32,
    pub maxlen: u32,
    pub first: u32,
    pub sequence: u32,
    pub start: u32,
    pub errno: i32,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub feature_ro_compat: u32,
    pub uuid: [u8; 16],
    pub csum_seed: u32,
    pub raw: Vec<u8>,
}

impl JournalSuperblock {
    pub fn parse(blk: &[u8], expected_bsize: u32) -> ModResult<Self> {
        if blk.len() < 1024 {
            return Err(EFSCORRUPTED);
        }
        let Some(hdr) = BlockHeader::parse(blk) else {
            return Err(EINVAL);
        };
        if hdr.blocktype != JBD2_SUPERBLOCK_V1 && hdr.blocktype != JBD2_SUPERBLOCK_V2 {
            return Err(EINVAL);
        }
        let blocksize = be32(blk, 12);
        let maxlen = be32(blk, 16);
        let first = be32(blk, 20);
        let sequence = be32(blk, 24);
        let start = be32(blk, 28);
        let errno = be32(blk, 32) as i32;

        if blocksize != expected_bsize || maxlen < 2 || first == 0 || first >= maxlen {
            return Err(EFSCORRUPTED);
        }
        if start != 0 && (start < first || start >= maxlen) {
            return Err(EFSCORRUPTED);
        }

        let (feature_compat, feature_incompat, feature_ro_compat) =
            if hdr.blocktype == JBD2_SUPERBLOCK_V2 {
                (be32(blk, 36), be32(blk, 40), be32(blk, 44))
            } else {
                (0, 0, 0)
            };

        if feature_incompat & !incompat::SUPP != 0 {
            return Err(EOPNOTSUPP);
        }

        let raw = hk_mod::try_to_vec(&blk[..1024])?;

        if feature_incompat & (incompat::CSUM_V2 | incompat::CSUM_V3) != 0 {
            if raw[80] != JBD2_CRC32C_CHKSUM {
                return Err(EFSCORRUPTED);
            }
            let stored = be32(&raw, 0xfc);
            let calc = superblock_csum(&raw);
            if stored != calc {
                return Err(EFSCORRUPTED);
            }
        }

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw[48..64]);
        let csum_seed = crc32c(!0u32, &uuid);

        Ok(Self {
            blocktype: hdr.blocktype,
            blocksize,
            maxlen,
            first,
            sequence,
            start,
            errno,
            feature_compat,
            feature_incompat,
            feature_ro_compat,
            uuid,
            csum_seed,
            raw,
        })
    }

    #[inline]
    pub fn has_64bit(&self) -> bool {
        self.feature_incompat & incompat::BIT64 != 0
    }

    #[inline]
    pub fn has_csum_v2(&self) -> bool {
        self.feature_incompat & incompat::CSUM_V2 != 0
    }

    #[inline]
    pub fn has_csum_v3(&self) -> bool {
        self.feature_incompat & incompat::CSUM_V3 != 0
    }

    #[inline]
    pub fn has_csum_v2_or_v3(&self) -> bool {
        self.feature_incompat & (incompat::CSUM_V2 | incompat::CSUM_V3) != 0
    }

    /// Size of one tag in a descriptor block (excluding optional 16-byte UUID).
    #[inline]
    pub fn tag_bytes(&self) -> usize {
        if self.has_csum_v3() {
            16
        } else if self.has_64bit() {
            12
        } else {
            8
        }
    }

    /// Serialize updated `(sequence, start, errno)` back into `self.raw`, updating
    /// `s_checksum` if `CSUM_V2`/`CSUM_V3` is enabled.
    pub fn encode(&mut self) -> &[u8] {
        put_be32(&mut self.raw, 24, self.sequence);
        put_be32(&mut self.raw, 28, self.start);
        put_be32(&mut self.raw, 32, self.errno as u32);
        if self.has_csum_v2_or_v3() {
            self.raw[80] = JBD2_CRC32C_CHKSUM;
            let c = superblock_csum(&self.raw);
            put_be32(&mut self.raw, 0xfc, c);
        }
        &self.raw
    }
}

/// Superblock checksum over all 1024 bytes with `s_checksum` (`0x0fc..0x100`) zeroed.
pub fn superblock_csum(raw: &[u8]) -> u32 {
    let c = crc32c(!0u32, &raw[..0xfc]);
    let c = crc32c_zeros(c, 4);
    crc32c(c, &raw[0x100..1024])
}

/// Descriptor or revoke block tail checksum (over `blk[..len-4]` + 4 zero bytes).
pub fn block_tail_csum(csum_seed: u32, blk: &[u8]) -> u32 {
    let c = crc32c(csum_seed, &blk[..blk.len() - 4]);
    crc32c_zeros(c, 4)
}

/// Data block tag checksum (`jbd2_block_tag_csum_set` / `verify`):
/// `crc32c(csum_seed, be32(seq), data_block)`.
pub fn data_block_csum(csum_seed: u32, seq: u32, data: &[u8]) -> u32 {
    let c = crc32c(csum_seed, &seq.to_be_bytes());
    crc32c(c, data)
}

/// Commit block checksum (`jbd2_commit_block_csum_set`):
/// `crc32c(csum_seed, commit_blk with h_chksum[0] at 16..20 zeroed)`.
pub fn commit_block_csum(csum_seed: u32, blk: &[u8]) -> u32 {
    let c = crc32c(csum_seed, &blk[..16]);
    let c = crc32c_zeros(c, 4);
    crc32c(c, &blk[20..])
}

/// One decoded block tag from a `JBD2_DESCRIPTOR_BLOCK`.
#[derive(Clone, Copy, Debug)]
pub struct BlockTag {
    pub fs_block: u64,
    pub flags: u32,
    pub csum: u32,
}

/// Parse all block tags from a `JBD2_DESCRIPTOR_BLOCK`.
pub fn parse_descriptor_tags(jsb: &JournalSuperblock, blk: &[u8]) -> ModResult<Vec<BlockTag>> {
    let end = if jsb.has_csum_v2_or_v3() {
        blk.len().saturating_sub(4)
    } else {
        blk.len()
    };
    let tag_sz = jsb.tag_bytes();
    let mut out = Vec::new();
    let mut off = 12usize;

    while off + tag_sz <= end {
        let (fs_block, flags, csum) = if jsb.has_csum_v3() {
            let lo = u64::from(be32(blk, off));
            let fl = be32(blk, off + 4);
            let hi = u64::from(be32(blk, off + 8));
            let cs = be32(blk, off + 12);
            (lo | (hi << 32), fl, cs)
        } else {
            let lo = u64::from(be32(blk, off));
            let cs = u32::from(be16(blk, off + 4));
            let fl = u32::from(be16(blk, off + 6));
            let hi = if jsb.has_64bit() {
                u64::from(be32(blk, off + 8))
            } else {
                0
            };
            (lo | (hi << 32), fl, cs)
        };
        off += tag_sz;
        if flags & tag_flags::SAME_UUID == 0 {
            if off + 16 > end {
                return Err(EFSCORRUPTED);
            }
            off += 16;
        }
        out.try_reserve(1).map_err(|_| ENOMEM)?;
        out.push(BlockTag {
            fs_block,
            flags,
            csum,
        });
        if flags & tag_flags::LAST_TAG != 0 {
            break;
        }
    }
    Ok(out)
}

/// Write a `JBD2_DESCRIPTOR_BLOCK` containing `tags` into `blk` (must be zeroed).
pub fn write_descriptor_block(
    jsb: &JournalSuperblock,
    seq: u32,
    tags: &[BlockTag],
    blk: &mut [u8],
) -> ModResult<()> {
    blk.fill(0);
    BlockHeader::write(blk, JBD2_DESCRIPTOR_BLOCK, seq);
    let end = if jsb.has_csum_v2_or_v3() {
        blk.len().saturating_sub(4)
    } else {
        blk.len()
    };
    let tag_sz = jsb.tag_bytes();
    let mut off = 12usize;

    for (i, t) in tags.iter().enumerate() {
        let mut fl = t.flags;
        if i > 0 {
            fl |= tag_flags::SAME_UUID;
        }
        if i + 1 == tags.len() {
            fl |= tag_flags::LAST_TAG;
        }
        let need = tag_sz
            + if fl & tag_flags::SAME_UUID == 0 {
                16
            } else {
                0
            };
        if off + need > end {
            return Err(EINVAL);
        }
        if jsb.has_csum_v3() {
            put_be32(blk, off, t.fs_block as u32);
            put_be32(blk, off + 4, fl);
            put_be32(blk, off + 8, (t.fs_block >> 32) as u32);
            put_be32(blk, off + 12, t.csum);
        } else {
            put_be32(blk, off, t.fs_block as u32);
            put_be16(blk, off + 4, t.csum as u16);
            put_be16(blk, off + 6, fl as u16);
            if jsb.has_64bit() {
                put_be32(blk, off + 8, (t.fs_block >> 32) as u32);
            }
        }
        off += tag_sz;
        if fl & tag_flags::SAME_UUID == 0 {
            blk[off..off + 16].copy_from_slice(&jsb.uuid);
            off += 16;
        }
    }

    if jsb.has_csum_v2_or_v3() {
        let c = block_tail_csum(jsb.csum_seed, blk);
        let tail = blk.len() - 4;
        put_be32(blk, tail, c);
    }
    Ok(())
}

/// Write a `JBD2_COMMIT_BLOCK` into `blk`.
pub fn write_commit_block(jsb: &JournalSuperblock, seq: u32, blk: &mut [u8]) {
    blk.fill(0);
    BlockHeader::write(blk, JBD2_COMMIT_BLOCK, seq);
    if jsb.has_csum_v2_or_v3() {
        let c = commit_block_csum(jsb.csum_seed, blk);
        put_be32(blk, 16, c);
    }
}

/// Parse revoked block numbers from a `JBD2_REVOKE_BLOCK`.
pub fn parse_revoke_block(jsb: &JournalSuperblock, blk: &[u8]) -> ModResult<Vec<u64>> {
    if blk.len() < 16 {
        return Err(EFSCORRUPTED);
    }
    let count = be32(blk, 12) as usize;
    let limit = if jsb.has_csum_v2_or_v3() {
        blk.len().saturating_sub(4)
    } else {
        blk.len()
    };
    if count < 16 || count > limit {
        return Err(EFSCORRUPTED);
    }
    let step = if jsb.has_64bit() { 8 } else { 4 };
    let mut out = Vec::new();
    let mut off = 16usize;
    while off + step <= count {
        let b = if step == 8 {
            be64(blk, off)
        } else {
            u64::from(be32(blk, off))
        };
        out.try_reserve(1).map_err(|_| ENOMEM)?;
        out.push(b);
        off += step;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample_jsb(incompat_flags: u32) -> JournalSuperblock {
        let mut raw = [0u8; 1024];
        BlockHeader::write(&mut raw, JBD2_SUPERBLOCK_V2, 0);
        put_be32(&mut raw, 12, 4096);
        put_be32(&mut raw, 16, 1024);
        put_be32(&mut raw, 20, 1);
        put_be32(&mut raw, 24, 7);
        put_be32(&mut raw, 28, 0);
        put_be32(&mut raw, 40, incompat_flags);
        raw[48..64].copy_from_slice(&[0x11; 16]);
        if incompat_flags & (incompat::CSUM_V2 | incompat::CSUM_V3) != 0 {
            raw[80] = JBD2_CRC32C_CHKSUM;
            let c = superblock_csum(&raw);
            put_be32(&mut raw, 0xfc, c);
        }
        JournalSuperblock::parse(&raw, 4096).unwrap()
    }

    #[test]
    fn descriptor_roundtrip_csum_v3() {
        let jsb = sample_jsb(incompat::REVOKE | incompat::BIT64 | incompat::CSUM_V3);
        let tags = [
            BlockTag {
                fs_block: 0x1_0000_0042,
                flags: tag_flags::ESCAPE,
                csum: 0xdead_beef,
            },
            BlockTag {
                fs_block: 99,
                flags: 0,
                csum: 0x1234_5678,
            },
        ];
        let mut blk = vec![0u8; 4096];
        write_descriptor_block(&jsb, 7, &tags, &mut blk).unwrap();
        assert_eq!(be32(&blk, 4092), block_tail_csum(jsb.csum_seed, &blk));
        let got = parse_descriptor_tags(&jsb, &blk).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].fs_block, 0x1_0000_0042);
        assert_ne!(got[0].flags & tag_flags::ESCAPE, 0);
        assert_eq!(got[0].csum, 0xdead_beef);
        assert_eq!(got[1].fs_block, 99);
        assert_ne!(got[1].flags & tag_flags::LAST_TAG, 0);
    }

    #[test]
    fn commit_csum_roundtrip() {
        let jsb = sample_jsb(incompat::CSUM_V3);
        let mut blk = vec![0u8; 4096];
        write_commit_block(&jsb, 42, &mut blk);
        let hdr = BlockHeader::parse(&blk).unwrap();
        assert_eq!(hdr.blocktype, JBD2_COMMIT_BLOCK);
        assert_eq!(hdr.sequence, 42);
        assert_eq!(be32(&blk, 16), commit_block_csum(jsb.csum_seed, &blk));
    }
}
