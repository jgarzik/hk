//! ext4 block mapping: extent trees (`EXT4_EXTENTS_FL`, Linux `fs/ext4/extents.c`)
//! and legacy direct/indirect block maps.

use hk_mod::err::{EFSCORRUPTED, EIO, ENOMEM, ModResult};

use crate::crc32c;
use crate::ondisk::{le16, le32};
use crate::{Ext4Inode, Ext4Sb};

const EXT4_EXT_MAGIC: u16 = 0xf30a;
const EXT4_MAX_EXTENT_DEPTH: u16 = 5;
const EXT_INIT_MAX_LEN: u16 = 32768;

/// Map logical block `iblock` of `ino` for reading.
///
/// Returns `Ok(Some(pblock))` for a mapped initialized block, `Ok(None)` for a
/// sparse hole or unwritten (preallocated) extent.
pub fn map_block_ro(sb: &Ext4Sb, ino: &Ext4Inode, iblock: u64) -> ModResult<Option<u64>> {
    if ino.has_inline_data() {
        return Ok(None);
    }
    if ino.uses_extents() {
        map_extent_ro(sb, ino, iblock)
    } else {
        map_indirect_ro(sb, ino, iblock)
    }
}

fn map_extent_ro(sb: &Ext4Sb, ino: &Ext4Inode, iblock: u64) -> ModResult<Option<u64>> {
    let Ok(iblk32) = u32::try_from(iblock) else {
        return Ok(None);
    };
    let bs = sb.disk.block_size as usize;
    let mut node_buf = hk_mod::try_vec(60, 0u8)?;
    node_buf.copy_from_slice(&ino.i_block);
    let mut is_root = true;
    let mut expected_depth: Option<u16> = None;

    for _step in 0..=EXT4_MAX_EXTENT_DEPTH {
        if node_buf.len() < 12 {
            return Err(EFSCORRUPTED);
        }
        let magic = le16(&node_buf, 0);
        let entries = le16(&node_buf, 2) as usize;
        let max_entries = le16(&node_buf, 4) as usize;
        let depth = le16(&node_buf, 6);

        if magic != EXT4_EXT_MAGIC || depth > EXT4_MAX_EXTENT_DEPTH || entries > max_entries {
            return Err(EFSCORRUPTED);
        }
        if let Some(exp) = expected_depth
            && depth != exp
        {
            return Err(EFSCORRUPTED);
        }
        let max_possible = (node_buf.len() - 12) / 12;
        if entries > max_possible {
            return Err(EFSCORRUPTED);
        }

        if !is_root && sb.disk.has_metadata_csum() {
            if node_buf.len() < 16 {
                return Err(EFSCORRUPTED);
            }
            let stored = le32(&node_buf, node_buf.len() - 4);
            let seed = crc32c::inode_seed(sb.disk.csum_seed, ino.ino, ino.generation);
            let calc = crc32c::extent_block_csum(seed, &node_buf);
            if stored != calc {
                return Err(EFSCORRUPTED);
            }
        }

        if entries == 0 {
            return Ok(None);
        }

        if depth == 0 {
            // Leaf node: binary search `ext4_extent` entries (12 bytes each starting at +12).
            let mut lo = 0usize;
            let mut hi = entries;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let off = 12 + mid * 12;
                let ee_block = le32(&node_buf, off);
                if ee_block <= iblk32 {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if lo == 0 {
                return Ok(None);
            }
            let off = 12 + (lo - 1) * 12;
            let ee_block = le32(&node_buf, off);
            let raw_len = le16(&node_buf, off + 4);
            let ee_start_hi = u64::from(le16(&node_buf, off + 6));
            let ee_start_lo = u64::from(le32(&node_buf, off + 8));

            let (unwritten, len) = if raw_len > EXT_INIT_MAX_LEN {
                (true, u32::from(raw_len - EXT_INIT_MAX_LEN))
            } else {
                (false, u32::from(raw_len))
            };
            if len == 0 || iblk32 >= ee_block.saturating_add(len) {
                return Ok(None);
            }
            if unwritten {
                return Ok(None);
            }
            let pstart = ee_start_lo | (ee_start_hi << 32);
            let pblk = pstart + u64::from(iblk32 - ee_block);
            if pblk >= sb.disk.blocks_count {
                return Err(EFSCORRUPTED);
            }
            return Ok(Some(pblk));
        }

        // Internal index node: binary search `ext4_extent_idx` entries (12 bytes each at +12).
        let mut lo = 0usize;
        let mut hi = entries;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = 12 + mid * 12;
            let ei_block = le32(&node_buf, off);
            if ei_block <= iblk32 {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return Ok(None);
        }
        let off = 12 + (lo - 1) * 12;
        let leaf_lo = u64::from(le32(&node_buf, off + 4));
        let leaf_hi = u64::from(le16(&node_buf, off + 8));
        let child_blk = leaf_lo | (leaf_hi << 32);
        if child_blk == 0 || child_blk >= sb.disk.blocks_count {
            return Err(EFSCORRUPTED);
        }

        let bh = sb.bread(child_blk)?;
        if node_buf.len() != bs {
            node_buf = hk_mod::try_vec(bs, 0u8)?;
        }
        bh.read_data(0, &mut node_buf);
        is_root = false;
        expected_depth = Some(depth - 1);
    }

    Err(EFSCORRUPTED)
}

fn read_u32_at(sb: &Ext4Sb, blk: u64, idx: u64) -> ModResult<u64> {
    if blk == 0 || blk >= sb.disk.blocks_count {
        return Err(EFSCORRUPTED);
    }
    let bh = sb.bread(blk)?;
    let mut b = [0u8; 4];
    bh.read_data((idx as usize) * 4, &mut b);
    Ok(u64::from(u32::from_le_bytes(b)))
}

fn map_indirect_ro(sb: &Ext4Sb, ino: &Ext4Inode, iblock: u64) -> ModResult<Option<u64>> {
    let ptrs = u64::from(sb.disk.block_size / 4);
    let i_blk = |idx: usize| u64::from(le32(&ino.i_block, idx * 4));

    // Direct blocks 0..12
    if iblock < 12 {
        let p = i_blk(iblock as usize);
        return check_pblk(sb, p);
    }
    let mut rem = iblock - 12;

    // Single indirect (i_block[12])
    if rem < ptrs {
        let ind = i_blk(12);
        if ind == 0 {
            return Ok(None);
        }
        let p = read_u32_at(sb, ind, rem)?;
        return check_pblk(sb, p);
    }
    rem -= ptrs;

    // Double indirect (i_block[13])
    let ptrs2 = ptrs * ptrs;
    if rem < ptrs2 {
        let dind = i_blk(13);
        if dind == 0 {
            return Ok(None);
        }
        let ind = read_u32_at(sb, dind, rem / ptrs)?;
        if ind == 0 {
            return Ok(None);
        }
        let p = read_u32_at(sb, ind, rem % ptrs)?;
        return check_pblk(sb, p);
    }
    rem -= ptrs2;

    // Triple indirect (i_block[14])
    let ptrs3 = ptrs2 * ptrs;
    if rem < ptrs3 {
        let tind = i_blk(14);
        if tind == 0 {
            return Ok(None);
        }
        let dind = read_u32_at(sb, tind, rem / ptrs2)?;
        if dind == 0 {
            return Ok(None);
        }
        let r2 = rem % ptrs2;
        let ind = read_u32_at(sb, dind, r2 / ptrs)?;
        if ind == 0 {
            return Ok(None);
        }
        let p = read_u32_at(sb, ind, r2 % ptrs)?;
        return check_pblk(sb, p);
    }

    let _ = (EIO, ENOMEM);
    Ok(None)
}

fn check_pblk(sb: &Ext4Sb, p: u64) -> ModResult<Option<u64>> {
    if p == 0 {
        Ok(None)
    } else if p >= sb.disk.blocks_count {
        Err(EFSCORRUPTED)
    } else {
        Ok(Some(p))
    }
}
