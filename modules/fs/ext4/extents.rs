//! ext4 block mapping & extent tree mutations (`EXT4_EXTENTS_FL`, Linux `fs/ext4/extents.c`)
//! plus legacy direct/indirect block maps.

extern crate alloc;

use alloc::vec::Vec;

use hk_mod::err::{EFSCORRUPTED, ENOMEM, ENOSPC, EROFS, ModResult};
use hk_mod::fs::Sb;

use crate::balloc::{self, write_meta_block};
use crate::crc32c;
use crate::jbd2_ffi::TxHandle;
use crate::ondisk::{iflags, le16, le32, put_le16, put_le32};
use crate::xattr;
use crate::{Ext4Inode, Ext4Sb, InodeMeta};

const EXT4_EXT_MAGIC: u16 = 0xf30a;
const EXT4_MAX_EXTENT_DEPTH: u16 = 5;
const EXT_INIT_MAX_LEN: u16 = 32768;

/// Initialize an empty root extent header inside `i_block[0..60]`.
pub fn init_root_extent_header(i_block: &mut [u8; 60]) {
    i_block.fill(0);
    put_le16(i_block, 0, EXT4_EXT_MAGIC);
    put_le16(i_block, 2, 0); // eh_entries
    put_le16(i_block, 4, 4); // eh_max (4 entries fit in 60 bytes: 12 + 4*12)
    put_le16(i_block, 6, 0); // eh_depth
}

/// Write `ext4_extent_tail` CRC32C into the last 4 bytes of an external extent block.
fn stamp_extent_tail(esb: &Ext4Sb, ino: u32, generation: u32, blk: &mut [u8]) {
    if esb.has_metadata_csum && blk.len() >= 16 {
        let seed = crc32c::inode_seed(esb.csum_seed, ino, generation);
        let c = crc32c::extent_block_csum(seed, blk);
        let off = blk.len() - 4;
        put_le32(blk, off, c);
    }
}

/// Map logical block `iblock` for reading using `&Ext4Inode` (locks `meta` internally).
pub fn map_block_ro_meta(esb: &Ext4Sb, ino: &Ext4Inode, iblock: u64) -> ModResult<Option<u64>> {
    let meta = ino.meta.lock();
    map_block_ro_locked(esb, ino.ino, ino.generation, &meta, iblock)
}

/// Map logical block `iblock` for reading when caller already holds `meta`.
pub fn map_block_ro_locked(
    esb: &Ext4Sb,
    ino: u32,
    generation: u32,
    meta: &InodeMeta,
    iblock: u64,
) -> ModResult<Option<u64>> {
    if meta.has_inline_data() {
        return Ok(None);
    }
    if meta.uses_extents() {
        map_extent_ro(esb, ino, generation, &meta.i_block, iblock)
    } else {
        map_indirect_ro(esb, &meta.i_block, iblock)
    }
}

fn map_extent_ro(
    esb: &Ext4Sb,
    ino: u32,
    generation: u32,
    i_block: &[u8; 60],
    iblock: u64,
) -> ModResult<Option<u64>> {
    let Ok(iblk32) = u32::try_from(iblock) else {
        return Ok(None);
    };
    let bs = esb.block_size as usize;
    let mut node_buf = hk_mod::try_vec(60, 0u8)?;
    node_buf.copy_from_slice(i_block);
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
        if entries > (node_buf.len() - 12) / 12 {
            return Err(EFSCORRUPTED);
        }
        if !is_root && esb.has_metadata_csum {
            if node_buf.len() < 16 {
                return Err(EFSCORRUPTED);
            }
            let stored = le32(&node_buf, node_buf.len() - 4);
            let seed = crc32c::inode_seed(esb.csum_seed, ino, generation);
            if stored != crc32c::extent_block_csum(seed, &node_buf) {
                return Err(EFSCORRUPTED);
            }
        }
        if entries == 0 {
            return Ok(None);
        }

        if depth == 0 {
            let mut lo = 0usize;
            let mut hi = entries;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let off = 12 + mid * 12;
                if le32(&node_buf, off) <= iblk32 {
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
            if len == 0 || iblk32 >= ee_block.saturating_add(len) || unwritten {
                return Ok(None);
            }
            let pblk = (ee_start_lo | (ee_start_hi << 32)) + u64::from(iblk32 - ee_block);
            if pblk >= esb.blocks_count {
                return Err(EFSCORRUPTED);
            }
            return Ok(Some(pblk));
        }

        let mut lo = 0usize;
        let mut hi = entries;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = 12 + mid * 12;
            if le32(&node_buf, off) <= iblk32 {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo == 0 {
            return Ok(None);
        }
        let off = 12 + (lo - 1) * 12;
        let child_blk =
            u64::from(le32(&node_buf, off + 4)) | (u64::from(le16(&node_buf, off + 8)) << 32);
        if child_blk == 0 || child_blk >= esb.blocks_count {
            return Err(EFSCORRUPTED);
        }
        let bh = esb.bread(child_blk)?;
        if node_buf.len() != bs {
            node_buf = hk_mod::try_vec(bs, 0u8)?;
        }
        bh.read_data(0, &mut node_buf);
        is_root = false;
        expected_depth = Some(depth - 1);
    }

    Err(EFSCORRUPTED)
}

fn read_u32_at(esb: &Ext4Sb, blk: u64, idx: u64) -> ModResult<u64> {
    if blk == 0 || blk >= esb.blocks_count {
        return Err(EFSCORRUPTED);
    }
    let bh = esb.bread(blk)?;
    let mut b = [0u8; 4];
    bh.read_data((idx as usize) * 4, &mut b);
    Ok(u64::from(u32::from_le_bytes(b)))
}

fn map_indirect_ro(esb: &Ext4Sb, i_block: &[u8; 60], iblock: u64) -> ModResult<Option<u64>> {
    let ptrs = u64::from(esb.block_size / 4);
    let i_blk = |idx: usize| u64::from(le32(i_block, idx * 4));

    if iblock < 12 {
        return check_pblk(esb, i_blk(iblock as usize));
    }
    let mut rem = iblock - 12;
    if rem < ptrs {
        let ind = i_blk(12);
        return if ind == 0 {
            Ok(None)
        } else {
            check_pblk(esb, read_u32_at(esb, ind, rem)?)
        };
    }
    rem -= ptrs;
    let ptrs2 = ptrs * ptrs;
    if rem < ptrs2 {
        let dind = i_blk(13);
        if dind == 0 {
            return Ok(None);
        }
        let ind = read_u32_at(esb, dind, rem / ptrs)?;
        return if ind == 0 {
            Ok(None)
        } else {
            check_pblk(esb, read_u32_at(esb, ind, rem % ptrs)?)
        };
    }
    rem -= ptrs2;
    let ptrs3 = ptrs2 * ptrs;
    if rem < ptrs3 {
        let tind = i_blk(14);
        if tind == 0 {
            return Ok(None);
        }
        let dind = read_u32_at(esb, tind, rem / ptrs2)?;
        if dind == 0 {
            return Ok(None);
        }
        let r2 = rem % ptrs2;
        let ind = read_u32_at(esb, dind, r2 / ptrs)?;
        return if ind == 0 {
            Ok(None)
        } else {
            check_pblk(esb, read_u32_at(esb, ind, r2 % ptrs)?)
        };
    }
    Ok(None)
}

fn check_pblk(esb: &Ext4Sb, p: u64) -> ModResult<Option<u64>> {
    if p == 0 {
        Ok(None)
    } else if p >= esb.blocks_count {
        Err(EFSCORRUPTED)
    } else {
        Ok(Some(p))
    }
}

// ============================================================================
// Read-write extent allocation, insertion, splitting, inline conversion & truncate
// ============================================================================

/// One parsed leaf extent entry (`ext4_extent`).
#[derive(Clone, Copy, Debug)]
struct LeafExt {
    lblk: u32,
    len: u16,
    pblk: u64,
}

fn read_leaf_ext(buf: &[u8], idx: usize) -> LeafExt {
    let off = 12 + idx * 12;
    let lblk = le32(buf, off);
    let len = le16(buf, off + 4);
    let hi = u64::from(le16(buf, off + 6));
    let lo = u64::from(le32(buf, off + 8));
    LeafExt {
        lblk,
        len,
        pblk: lo | (hi << 32),
    }
}

fn write_leaf_ext(buf: &mut [u8], idx: usize, e: LeafExt) {
    let off = 12 + idx * 12;
    put_le32(buf, off, e.lblk);
    put_le16(buf, off + 4, e.len);
    put_le16(buf, off + 6, (e.pblk >> 32) as u16);
    put_le32(buf, off + 8, e.pblk as u32);
}

fn write_idx_ext(buf: &mut [u8], idx: usize, lblk: u32, child_pblk: u64) {
    let off = 12 + idx * 12;
    put_le32(buf, off, lblk);
    put_le32(buf, off + 4, child_pblk as u32);
    put_le16(buf, off + 8, (child_pblk >> 32) as u16);
    put_le16(buf, off + 10, 0);
}

/// Collect all initialized leaf extents of an extent-based inode (for rebuilding
/// on tree growth or truncation cleanly without complex in-place multi-level splits).
fn collect_all_extents(
    esb: &Ext4Sb,
    ino: u32,
    generation: u32,
    i_block: &[u8; 60],
    out_extents: &mut Vec<LeafExt>,
    out_tree_blocks: &mut Vec<u64>,
) -> ModResult<()> {
    fn walk(
        esb: &Ext4Sb,
        ino: u32,
        generation: u32,
        buf: &[u8],
        expected_depth: Option<u16>,
        out_extents: &mut Vec<LeafExt>,
        out_tree_blocks: &mut Vec<u64>,
    ) -> ModResult<()> {
        if buf.len() < 12 || le16(buf, 0) != EXT4_EXT_MAGIC {
            return Err(EFSCORRUPTED);
        }
        let entries = le16(buf, 2) as usize;
        let depth = le16(buf, 6);
        if depth > EXT4_MAX_EXTENT_DEPTH || entries > (buf.len() - 12) / 12 {
            return Err(EFSCORRUPTED);
        }
        if let Some(exp) = expected_depth
            && depth != exp
        {
            return Err(EFSCORRUPTED);
        }
        if expected_depth.is_some() && esb.has_metadata_csum {
            let stored = le32(buf, buf.len() - 4);
            let seed = crc32c::inode_seed(esb.csum_seed, ino, generation);
            if stored != crc32c::extent_block_csum(seed, buf) {
                return Err(EFSCORRUPTED);
            }
        }
        if depth == 0 {
            out_extents.try_reserve(entries).map_err(|_| ENOMEM)?;
            for i in 0..entries {
                out_extents.push(read_leaf_ext(buf, i));
            }
            return Ok(());
        }
        let bs = esb.block_size as usize;
        let mut child = hk_mod::try_vec(bs, 0u8)?;
        for i in 0..entries {
            let off = 12 + i * 12;
            let cblk = u64::from(le32(buf, off + 4)) | (u64::from(le16(buf, off + 8)) << 32);
            if cblk == 0 || cblk >= esb.blocks_count {
                return Err(EFSCORRUPTED);
            }
            out_tree_blocks.try_reserve(1).map_err(|_| ENOMEM)?;
            out_tree_blocks.push(cblk);
            esb.bread(cblk)?.read_data(0, &mut child);
            walk(
                esb,
                ino,
                generation,
                &child,
                Some(depth - 1),
                out_extents,
                out_tree_blocks,
            )?;
        }
        Ok(())
    }

    walk(
        esb,
        ino,
        generation,
        i_block,
        None,
        out_extents,
        out_tree_blocks,
    )
}

/// Rebuild a clean minimal-depth extent tree from a sorted, non-overlapping list of
/// `LeafExt`s (depth 0 if <= 4 extents, depth 1 if <= 4 * max_leaf, depth 2 otherwise).
#[expect(clippy::too_many_arguments)]
fn write_extent_tree(
    esb: &Ext4Sb,
    sb: Sb,
    ino: u32,
    generation: u32,
    meta: &mut InodeMeta,
    exts: &[LeafExt],
    old_tree_blocks: &[u64],
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    let goal = esb.inode_group(ino);
    let bs = esb.block_size as usize;
    let sectors_per_blk = u64::from(esb.block_size / 512);
    // Max entries in an external block (reserving 4B tail for metadata_csum).
    let max_ext = (bs - 12 - 4) / 12;

    // Free old internal tree blocks first (after allocating new ones on success? Better:
    // allocate new tree blocks first so ENOSPC never corrupts the existing tree!).
    let mut new_tree_blocks: Vec<u64> = Vec::new();
    let mut new_root = [0u8; 60];

    let build_res = (|| -> ModResult<()> {
        if exts.len() <= 4 {
            init_root_extent_header(&mut new_root);
            put_le16(&mut new_root, 2, exts.len() as u16);
            for (i, &e) in exts.iter().enumerate() {
                write_leaf_ext(&mut new_root, i, e);
            }
            return Ok(());
        }

        // Build depth-1 leaf blocks.
        let mut leaf_nodes: Vec<(u32, u64)> = Vec::new();
        let mut blk = hk_mod::try_vec(bs, 0u8)?;
        for chunk in exts.chunks(max_ext) {
            new_tree_blocks.try_reserve(1).map_err(|_| ENOMEM)?;
            leaf_nodes.try_reserve(1).map_err(|_| ENOMEM)?;
            let pblk = balloc::alloc_block(esb, goal, tx)?;
            new_tree_blocks.push(pblk);
            blk.fill(0);
            put_le16(&mut blk, 0, EXT4_EXT_MAGIC);
            put_le16(&mut blk, 2, chunk.len() as u16);
            put_le16(&mut blk, 4, max_ext as u16);
            put_le16(&mut blk, 6, 0);
            for (i, &e) in chunk.iter().enumerate() {
                write_leaf_ext(&mut blk, i, e);
            }
            stamp_extent_tail(esb, ino, generation, &mut blk);
            write_meta_block(esb, pblk, &blk, tx)?;
            leaf_nodes.push((chunk[0].lblk, pblk));
        }

        // Collapse upward until <= 4 nodes remain for the root inside `i_block`.
        let mut cur_level = leaf_nodes;
        let mut depth = 1u16;
        while cur_level.len() > 4 {
            let mut next_level: Vec<(u32, u64)> = Vec::new();
            for chunk in cur_level.chunks(max_ext) {
                new_tree_blocks.try_reserve(1).map_err(|_| ENOMEM)?;
                next_level.try_reserve(1).map_err(|_| ENOMEM)?;
                let pblk = balloc::alloc_block(esb, goal, tx)?;
                new_tree_blocks.push(pblk);
                blk.fill(0);
                put_le16(&mut blk, 0, EXT4_EXT_MAGIC);
                put_le16(&mut blk, 2, chunk.len() as u16);
                put_le16(&mut blk, 4, max_ext as u16);
                put_le16(&mut blk, 6, depth);
                for (i, &(lblk, child)) in chunk.iter().enumerate() {
                    write_idx_ext(&mut blk, i, lblk, child);
                }
                stamp_extent_tail(esb, ino, generation, &mut blk);
                write_meta_block(esb, pblk, &blk, tx)?;
                next_level.push((chunk[0].0, pblk));
            }
            cur_level = next_level;
            depth += 1;
            if depth > EXT4_MAX_EXTENT_DEPTH {
                return Err(ENOSPC);
            }
        }

        init_root_extent_header(&mut new_root);
        put_le16(&mut new_root, 2, cur_level.len() as u16);
        put_le16(&mut new_root, 6, depth);
        for (i, &(lblk, child)) in cur_level.iter().enumerate() {
            write_idx_ext(&mut new_root, i, lblk, child);
        }
        Ok(())
    })();

    if let Err(e) = build_res {
        for &b in &new_tree_blocks {
            let _ = balloc::free_blocks(esb, sb, b, 1, tx);
        }
        return Err(e);
    }

    // Commit new root and free replaced internal tree blocks.
    meta.i_block = new_root;
    for &b in old_tree_blocks {
        let _ = balloc::free_blocks(esb, sb, b, 1, tx);
    }
    let data_blks: u64 = exts
        .iter()
        .map(|e| {
            u64::from(if e.len > EXT_INIT_MAX_LEN {
                e.len - EXT_INIT_MAX_LEN
            } else {
                e.len
            })
        })
        .sum();
    let xattr_blks = u64::from(meta.file_acl != 0);
    meta.blocks_512 = (data_blks + new_tree_blocks.len() as u64 + xattr_blks) * sectors_per_blk;
    Ok(())
}

/// Convert an `EXT4_INLINE_DATA_FL` regular file into a normal block-backed extent file.
pub fn convert_inline_file(
    esb: &Ext4Sb,
    sb: Sb,
    ino: u32,
    meta: &mut InodeMeta,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    if !meta.has_inline_data() {
        return Ok(());
    }
    let inline_bytes = xattr::read_inline_bytes_locked(esb, meta)?;
    let bs = esb.block_size as usize;
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    let copy_len = (meta.size as usize).min(inline_bytes.len()).min(bs);
    blk[..copy_len].copy_from_slice(&inline_bytes[..copy_len]);
    let pblk = balloc::alloc_block(esb, esb.inode_group(ino), tx)?;
    let bh = match esb.bdev.getblk(pblk, esb.block_size) {
        Ok(b) => b,
        Err(e) => {
            let _ = balloc::free_blocks(esb, sb, pblk, 1, tx);
            return Err(e);
        }
    };
    bh.write_data(0, &blk);
    bh.set_uptodate();
    bh.mark_dirty();

    // Remove `system.data` xattr from ibody.
    xattr::remove_system_data_locked(meta);
    meta.flags &= !iflags::INLINE_DATA;
    meta.flags |= iflags::EXTENTS;
    init_root_extent_header(&mut meta.i_block);
    put_le16(&mut meta.i_block, 2, 1);
    write_leaf_ext(
        &mut meta.i_block,
        0,
        LeafExt {
            lblk: 0,
            len: 1,
            pblk,
        },
    );
    let xattr_blks = u64::from(meta.file_acl != 0);
    meta.blocks_512 = (1 + xattr_blks) * u64::from(esb.block_size / 512);
    Ok(())
}

/// Replace an extent-based inode's entire block map with `new_pblks` (at logical
/// blocks `0..new_pblks.len()`) and free all previous data + tree blocks ONLY
/// after the new tree is committed cleanly. Used by `dir::ensure_linear_dir`
/// so `ENOSPC`/`ENOMEM` can never lose existing directory entries.
pub fn replace_all_blocks(
    esb: &Ext4Sb,
    sb: Sb,
    ino: u32,
    generation: u32,
    meta: &mut InodeMeta,
    new_pblks: &[u64],
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    let mut old_exts = Vec::new();
    let mut old_tree = Vec::new();
    if meta.uses_extents() {
        collect_all_extents(
            esb,
            ino,
            generation,
            &meta.i_block,
            &mut old_exts,
            &mut old_tree,
        )?;
    }
    let mut new_exts: Vec<LeafExt> = Vec::new();
    for (idx, &pblk) in new_pblks.iter().enumerate() {
        insert_merged(&mut new_exts, idx as u32, pblk)?;
    }
    write_extent_tree(esb, sb, ino, generation, meta, &new_exts, &old_tree, tx)?;
    for e in old_exts {
        let len = u64::from(if e.len > EXT_INIT_MAX_LEN {
            e.len - EXT_INIT_MAX_LEN
        } else {
            e.len
        });
        let _ = balloc::free_blocks(esb, sb, e.pblk, len, tx);
    }
    Ok(())
}

/// Convert a single unwritten block at `iblk32` to initialized by splitting its
/// unwritten extent and zeroing the physical block on disk.
fn convert_unwritten_block(
    esb: &Ext4Sb,
    sb: Sb,
    ino: u32,
    generation: u32,
    meta: &mut InodeMeta,
    iblk32: u32,
    tx: Option<&TxHandle>,
) -> ModResult<Option<u64>> {
    let mut all = Vec::new();
    let mut old_tree = Vec::new();
    collect_all_extents(esb, ino, generation, &meta.i_block, &mut all, &mut old_tree)?;

    let mut found: Option<(usize, u64)> = None;
    for (i, &e) in all.iter().enumerate() {
        if e.len > EXT_INIT_MAX_LEN {
            let elen = u32::from(e.len - EXT_INIT_MAX_LEN);
            if iblk32 >= e.lblk && iblk32 < e.lblk.saturating_add(elen) {
                let pblk = e.pblk + u64::from(iblk32 - e.lblk);
                if pblk >= esb.blocks_count {
                    return Err(EFSCORRUPTED);
                }
                found = Some((i, pblk));
                break;
            }
        }
    }
    let Some((idx, pblk)) = found else {
        return Ok(None);
    };

    // Zero the physical block before marking it initialized.
    let zeros = hk_mod::try_vec(esb.block_size as usize, 0u8)?;
    let bh = esb.bdev.getblk(pblk, esb.block_size)?;
    bh.write_data(0, &zeros);
    bh.set_uptodate();
    bh.mark_dirty();

    let orig = all.remove(idx);
    let elen = u32::from(orig.len - EXT_INIT_MAX_LEN);
    let before = iblk32 - orig.lblk;
    let after = elen - before - 1;
    let mut ins = idx;
    if before > 0 {
        all.try_reserve(1).map_err(|_| ENOMEM)?;
        all.insert(
            ins,
            LeafExt {
                lblk: orig.lblk,
                len: (before as u16) + EXT_INIT_MAX_LEN,
                pblk: orig.pblk,
            },
        );
        ins += 1;
    }
    all.try_reserve(1).map_err(|_| ENOMEM)?;
    all.insert(
        ins,
        LeafExt {
            lblk: iblk32,
            len: 1,
            pblk,
        },
    );
    ins += 1;
    if after > 0 {
        all.try_reserve(1).map_err(|_| ENOMEM)?;
        all.insert(
            ins,
            LeafExt {
                lblk: iblk32 + 1,
                len: (after as u16) + EXT_INIT_MAX_LEN,
                pblk: pblk + 1,
            },
        );
    }
    write_extent_tree(esb, sb, ino, generation, meta, &all, &old_tree, tx)?;
    Ok(Some(pblk))
}

/// Map logical block `iblock` for reading or writing (`create == true` allocates).
/// Returns `(Some(pblk), is_new)` or `(None, false)` for a read hole.
#[expect(clippy::too_many_arguments)]
pub fn map_block_rw(
    esb: &Ext4Sb,
    sb: Sb,
    ino: u32,
    generation: u32,
    meta: &mut InodeMeta,
    iblock: u64,
    create: bool,
    tx: Option<&TxHandle>,
) -> ModResult<(Option<u64>, bool)> {
    if !create {
        return Ok((
            map_block_ro_locked(esb, ino, generation, meta, iblock)?,
            false,
        ));
    }
    if esb.is_rdonly() {
        return Err(EROFS);
    }
    if meta.has_inline_data() {
        convert_inline_file(esb, sb, ino, meta, tx)?;
    }
    if let Some(existing) = map_block_ro_locked(esb, ino, generation, meta, iblock)? {
        return Ok((Some(existing), false));
    }
    if !meta.uses_extents() {
        // Convert empty legacy inode to extents if it has no blocks yet.
        if meta.blocks_512 == 0 {
            meta.flags |= iflags::EXTENTS;
            init_root_extent_header(&mut meta.i_block);
        } else {
            return map_indirect_alloc(esb, sb, ino, meta, iblock, tx);
        }
    }

    let iblk32 = u32::try_from(iblock).map_err(|_| ENOSPC)?;
    // If `iblk32` falls inside an unwritten (preallocated) extent, convert it
    // in place instead of allocating an overlapping duplicate block.
    if let Some(pblk) = convert_unwritten_block(esb, sb, ino, generation, meta, iblk32, tx)? {
        return Ok((Some(pblk), true));
    }
    let goal = esb.inode_group(ino);

    // Fast path: root-only extent tree (`depth == 0`) with room or contiguous merge!
    let root_depth = le16(&meta.i_block, 6);
    let root_entries = le16(&meta.i_block, 2) as usize;
    if root_depth == 0 {
        let pblk = balloc::alloc_block(esb, goal, tx)?;
        // Check if we can merge onto the end of the last extent (common sequential write case!).
        if root_entries > 0 {
            let last = read_leaf_ext(&meta.i_block, root_entries - 1);
            if last.len < EXT_INIT_MAX_LEN
                && last.lblk.checked_add(u32::from(last.len)) == Some(iblk32)
                && last.pblk.checked_add(u64::from(last.len)) == Some(pblk)
            {
                write_leaf_ext(
                    &mut meta.i_block,
                    root_entries - 1,
                    LeafExt {
                        lblk: last.lblk,
                        len: last.len + 1,
                        pblk: last.pblk,
                    },
                );
                meta.blocks_512 += u64::from(esb.block_size / 512);
                return Ok((Some(pblk), true));
            }
        }
        if root_entries < 4 {
            // Insert sorted into root leaf.
            let mut exts = [LeafExt {
                lblk: 0,
                len: 0,
                pblk: 0,
            }; 5];
            for (i, slot) in exts.iter_mut().enumerate().take(root_entries) {
                *slot = read_leaf_ext(&meta.i_block, i);
            }
            let pos = exts[..root_entries]
                .iter()
                .position(|e| e.lblk > iblk32)
                .unwrap_or(root_entries);
            for i in (pos..root_entries).rev() {
                exts[i + 1] = exts[i];
            }
            exts[pos] = LeafExt {
                lblk: iblk32,
                len: 1,
                pblk,
            };
            put_le16(&mut meta.i_block, 2, (root_entries + 1) as u16);
            for (i, &e) in exts.iter().enumerate().take(root_entries + 1) {
                write_leaf_ext(&mut meta.i_block, i, e);
            }
            meta.blocks_512 += u64::from(esb.block_size / 512);
            return Ok((Some(pblk), true));
        }
        // Root full (4 extents): fall through to general insert + rebuild with this pblk.
        let mut all = Vec::new();
        let mut old_tree = Vec::new();
        if let Err(e) =
            collect_all_extents(esb, ino, generation, &meta.i_block, &mut all, &mut old_tree)
                .and_then(|()| insert_merged(&mut all, iblk32, pblk))
                .and_then(|()| {
                    write_extent_tree(esb, sb, ino, generation, meta, &all, &old_tree, tx)
                })
        {
            let _ = balloc::free_blocks(esb, sb, pblk, 1, tx);
            return Err(e);
        }
        return Ok((Some(pblk), true));
    }

    // General depth >= 1 path: allocate block, merge into sorted extent list, rebuild tree.
    let pblk = balloc::alloc_block(esb, goal, tx)?;
    let mut all = Vec::new();
    let mut old_tree = Vec::new();
    if let Err(e) =
        collect_all_extents(esb, ino, generation, &meta.i_block, &mut all, &mut old_tree)
    {
        let _ = balloc::free_blocks(esb, sb, pblk, 1, tx);
        return Err(e);
    }
    if let Err(e) = insert_merged(&mut all, iblk32, pblk) {
        let _ = balloc::free_blocks(esb, sb, pblk, 1, tx);
        return Err(e);
    }
    if let Err(e) = write_extent_tree(esb, sb, ino, generation, meta, &all, &old_tree, tx) {
        let _ = balloc::free_blocks(esb, sb, pblk, 1, tx);
        return Err(e);
    }
    Ok((Some(pblk), true))
}

/// Insert `(lblk, pblk, len=1)` into sorted `exts`, coalescing adjacent contiguous extents.
fn insert_merged(exts: &mut Vec<LeafExt>, lblk: u32, pblk: u64) -> ModResult<()> {
    let pos = exts
        .iter()
        .position(|e| e.lblk > lblk)
        .unwrap_or(exts.len());
    // Try merge with predecessor.
    if pos > 0 {
        let prev = exts[pos - 1];
        if prev.len < EXT_INIT_MAX_LEN
            && prev.lblk.checked_add(u32::from(prev.len)) == Some(lblk)
            && prev.pblk.checked_add(u64::from(prev.len)) == Some(pblk)
        {
            exts[pos - 1].len += 1;
            // Also try coalescing with successor!
            if pos < exts.len() {
                let updated = exts[pos - 1];
                let next = exts[pos];
                if next.len <= EXT_INIT_MAX_LEN
                    && u32::from(updated.len) + u32::from(next.len) <= u32::from(EXT_INIT_MAX_LEN)
                    && updated.lblk + u32::from(updated.len) == next.lblk
                    && updated.pblk + u64::from(updated.len) == next.pblk
                {
                    exts[pos - 1].len += next.len;
                    exts.remove(pos);
                }
            }
            return Ok(());
        }
    }
    // Try merge with successor.
    if pos < exts.len() {
        let next = &mut exts[pos];
        if next.len < EXT_INIT_MAX_LEN && lblk + 1 == next.lblk && pblk + 1 == next.pblk {
            next.lblk = lblk;
            next.pblk = pblk;
            next.len += 1;
            return Ok(());
        }
    }
    exts.try_reserve(1).map_err(|_| ENOMEM)?;
    exts.insert(pos, LeafExt { lblk, len: 1, pblk });
    Ok(())
}

/// Minimal direct/single-indirect block allocation for legacy non-extent inodes.
fn map_indirect_alloc(
    esb: &Ext4Sb,
    sb: Sb,
    ino: u32,
    meta: &mut InodeMeta,
    iblock: u64,
    tx: Option<&TxHandle>,
) -> ModResult<(Option<u64>, bool)> {
    let goal = esb.inode_group(ino);
    let sec_per_blk = u64::from(esb.block_size / 512);
    if iblock < 12 {
        let pblk = balloc::alloc_block(esb, goal, tx)?;
        let Ok(p32) = u32::try_from(pblk) else {
            let _ = balloc::free_blocks(esb, sb, pblk, 1, tx);
            return Err(ENOSPC);
        };
        put_le32(&mut meta.i_block, (iblock as usize) * 4, p32);
        meta.blocks_512 += sec_per_blk;
        return Ok((Some(pblk), true));
    }
    let ptrs = u64::from(esb.block_size / 4);
    let rem = iblock - 12;
    if rem < ptrs {
        let existing_ind = u64::from(le32(&meta.i_block, 12 * 4));
        let bs = esb.block_size as usize;
        let mut buf = hk_mod::try_vec(bs, 0u8)?;
        if existing_ind != 0 {
            if existing_ind >= esb.blocks_count {
                return Err(EFSCORRUPTED);
            }
            esb.bread(existing_ind)?.read_data(0, &mut buf);
        }
        let new_ind = if existing_ind == 0 {
            let ind = balloc::alloc_block(esb, goal, tx)?;
            if u32::try_from(ind).is_err() {
                let _ = balloc::free_blocks(esb, sb, ind, 1, tx);
                return Err(ENOSPC);
            }
            Some(ind)
        } else {
            None
        };
        let pblk = match balloc::alloc_block(esb, goal, tx) {
            Ok(p) => match u32::try_from(p) {
                Ok(p32) => (p, p32),
                Err(_) => {
                    let _ = balloc::free_blocks(esb, sb, p, 1, tx);
                    if let Some(ind) = new_ind {
                        let _ = balloc::free_blocks(esb, sb, ind, 1, tx);
                    }
                    return Err(ENOSPC);
                }
            },
            Err(e) => {
                if let Some(ind) = new_ind {
                    let _ = balloc::free_blocks(esb, sb, ind, 1, tx);
                }
                return Err(e);
            }
        };
        let ind = new_ind.unwrap_or(existing_ind);
        put_le32(&mut buf, (rem as usize) * 4, pblk.1);
        if let Err(e) = write_meta_block(esb, ind, &buf, tx) {
            let _ = balloc::free_blocks(esb, sb, pblk.0, 1, tx);
            if let Some(ni) = new_ind {
                let _ = balloc::free_blocks(esb, sb, ni, 1, tx);
            }
            return Err(e);
        }
        if let Some(ni) = new_ind {
            put_le32(&mut meta.i_block, 12 * 4, ni as u32);
            meta.blocks_512 += sec_per_blk;
        }
        meta.blocks_512 += sec_per_blk;
        return Ok((Some(pblk.0), true));
    }
    Err(ENOSPC)
}

/// Free all blocks of `ino` at logical index `>= keep_blocks` (Linux `ext4_ext_truncate`).
pub fn truncate_blocks(
    esb: &Ext4Sb,
    sb: Sb,
    ino: u32,
    generation: u32,
    meta: &mut InodeMeta,
    keep_blocks: u64,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    if meta.has_inline_data() {
        if keep_blocks == 0 {
            meta.i_block.fill(0);
            xattr::remove_system_data_locked(meta);
        }
        return Ok(());
    }
    if !meta.uses_extents() {
        return truncate_indirect(esb, sb, meta, keep_blocks, tx);
    }

    let keep32 = u32::try_from(keep_blocks).unwrap_or(u32::MAX);
    let mut all = Vec::new();
    let mut old_tree = Vec::new();
    collect_all_extents(esb, ino, generation, &meta.i_block, &mut all, &mut old_tree)?;

    let mut kept: Vec<LeafExt> = Vec::new();
    kept.try_reserve(all.len()).map_err(|_| ENOMEM)?;
    let mut to_free: Vec<(u64, u64)> = Vec::new();

    for e in all {
        let unw = e.len > EXT_INIT_MAX_LEN;
        let elen = u32::from(if unw { e.len - EXT_INIT_MAX_LEN } else { e.len });
        let end = e.lblk.saturating_add(elen);
        if end <= keep32 {
            kept.push(e);
        } else if e.lblk >= keep32 {
            to_free.try_reserve(1).map_err(|_| ENOMEM)?;
            to_free.push((e.pblk, u64::from(elen)));
        } else {
            // Partial extent: keep `[e.lblk .. keep32)`, free `[keep32 .. end)`.
            let keep_n = (keep32 - e.lblk) as u16;
            let free_n = elen - u32::from(keep_n);
            kept.push(LeafExt {
                lblk: e.lblk,
                len: if unw {
                    keep_n + EXT_INIT_MAX_LEN
                } else {
                    keep_n
                },
                pblk: e.pblk,
            });
            to_free.try_reserve(1).map_err(|_| ENOMEM)?;
            to_free.push((e.pblk + u64::from(keep_n), u64::from(free_n)));
        }
    }

    write_extent_tree(esb, sb, ino, generation, meta, &kept, &old_tree, tx)?;
    for (pstart, cnt) in to_free {
        balloc::free_blocks(esb, sb, pstart, cnt, tx)?;
    }
    Ok(())
}

/// Recursively free an indirect block tree (`level == 1` single, `2` double, `3` triple)
/// starting at relative block index `keep_rel` (0 frees the entire subtree and `blk` itself).
fn free_indirect_tree(
    esb: &Ext4Sb,
    sb: Sb,
    meta: &mut InodeMeta,
    blk: u64,
    level: u8,
    keep_rel: u64,
    tx: Option<&TxHandle>,
) -> ModResult<bool> {
    if blk == 0 {
        return Ok(true);
    }
    if blk >= esb.blocks_count {
        return Err(EFSCORRUPTED);
    }
    let bs = esb.block_size as usize;
    let ptrs = u64::from(esb.block_size / 4);
    let sec_per_blk = u64::from(esb.block_size / 512);
    let mut buf = hk_mod::try_vec(bs, 0u8)?;
    esb.bread(blk)?.read_data(0, &mut buf);

    let sub_span = match level {
        1 => 1u64,
        2 => ptrs,
        3 => ptrs * ptrs,
        _ => return Err(EFSCORRUPTED),
    };
    let mut dirty = false;
    for i in 0..ptrs {
        let slot_start = i * sub_span;
        let slot_end = slot_start + sub_span;
        if slot_end <= keep_rel {
            continue;
        }
        let child = u64::from(le32(&buf, (i as usize) * 4));
        if child == 0 {
            continue;
        }
        if level == 1 {
            if child >= esb.blocks_count {
                return Err(EFSCORRUPTED);
            }
            put_le32(&mut buf, (i as usize) * 4, 0);
            dirty = true;
            balloc::free_blocks(esb, sb, child, 1, tx)?;
            meta.blocks_512 = meta.blocks_512.saturating_sub(sec_per_blk);
        } else {
            let child_keep = keep_rel.saturating_sub(slot_start);
            if free_indirect_tree(esb, sb, meta, child, level - 1, child_keep, tx)? {
                put_le32(&mut buf, (i as usize) * 4, 0);
                dirty = true;
            }
        }
    }
    if keep_rel == 0 {
        balloc::free_blocks(esb, sb, blk, 1, tx)?;
        meta.blocks_512 = meta.blocks_512.saturating_sub(sec_per_blk);
        Ok(true)
    } else {
        if dirty {
            write_meta_block(esb, blk, &buf, tx)?;
        }
        Ok(false)
    }
}

fn truncate_indirect(
    esb: &Ext4Sb,
    sb: Sb,
    meta: &mut InodeMeta,
    keep_blocks: u64,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    let sec_per_blk = u64::from(esb.block_size / 512);
    let ptrs = u64::from(esb.block_size / 4);
    for idx in (keep_blocks.min(12) as usize)..12 {
        let p = u64::from(le32(&meta.i_block, idx * 4));
        if p != 0 {
            if p >= esb.blocks_count {
                return Err(EFSCORRUPTED);
            }
            put_le32(&mut meta.i_block, idx * 4, 0);
            balloc::free_blocks(esb, sb, p, 1, tx)?;
            meta.blocks_512 = meta.blocks_512.saturating_sub(sec_per_blk);
        }
    }
    let ind = u64::from(le32(&meta.i_block, 12 * 4));
    if ind != 0 && keep_blocks < 12 + ptrs {
        let keep_rel = keep_blocks.saturating_sub(12);
        if free_indirect_tree(esb, sb, meta, ind, 1, keep_rel, tx)? {
            put_le32(&mut meta.i_block, 12 * 4, 0);
        }
    }
    let dind = u64::from(le32(&meta.i_block, 13 * 4));
    let d_start = 12 + ptrs;
    let d_span = ptrs * ptrs;
    if dind != 0 && keep_blocks < d_start + d_span {
        let keep_rel = keep_blocks.saturating_sub(d_start);
        if free_indirect_tree(esb, sb, meta, dind, 2, keep_rel, tx)? {
            put_le32(&mut meta.i_block, 13 * 4, 0);
        }
    }
    let tind = u64::from(le32(&meta.i_block, 14 * 4));
    let t_start = d_start + d_span;
    if tind != 0 {
        let keep_rel = keep_blocks.saturating_sub(t_start);
        if free_indirect_tree(esb, sb, meta, tind, 3, keep_rel, tx)? {
            put_le32(&mut meta.i_block, 14 * 4, 0);
        }
    }
    Ok(())
}
