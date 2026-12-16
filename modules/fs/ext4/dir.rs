//! ext4 directory lookup, readdir, and mutations: linear blocks, HTree `dir_index`
//! (`EXT4_INDEX_FL`), and inline directories (`EXT4_INLINE_DATA_FL`)
//! (Linux `fs/ext4/namei.c`, `fs/ext4/dir.c`, `fs/ext4/hash.c`).

extern crate alloc;

use alloc::vec::Vec;

use hk_mod::err::{EFSCORRUPTED, ENOENT, ENOMEM, ModResult};
use hk_mod::fs::{DirCtx, Sb};

use crate::balloc::{self, write_meta_block};
use crate::crc32c;
use crate::extents;
use crate::jbd2_ffi::TxHandle;
use crate::ondisk::{ft, iflags, le16, le32, put_le16, put_le32};
use crate::xattr;
use crate::{Ext4Sb, InodeMeta};

const DX_HASH_LEGACY: u8 = 0;
const DX_HASH_HALF_MD4: u8 = 1;
const DX_HASH_TEA: u8 = 2;
const DX_HASH_LEGACY_UNSIGNED: u8 = 3;
const DX_HASH_HALF_MD4_UNSIGNED: u8 = 4;
const DX_HASH_TEA_UNSIGNED: u8 = 5;

#[inline]
fn decode_rec_len(raw: u16, block_size: usize) -> usize {
    if raw == 0xffff {
        block_size
    } else {
        usize::from(raw)
    }
}

#[inline]
fn encode_rec_len(len: usize) -> u16 {
    if len >= 65536 { 0xffff } else { len as u16 }
}

/// Effective usable bytes in a directory block (reserving 12B tail when `metadata_csum`).
#[inline]
fn dir_block_usable(esb: &Ext4Sb) -> usize {
    let bs = esb.block_size as usize;
    if esb.has_metadata_csum { bs - 12 } else { bs }
}

/// Stamp `ext4_dir_entry_tail` checksum into the last 12 bytes of a linear directory block.
fn stamp_dir_tail(esb: &Ext4Sb, dir_ino: u32, dir_gen: u32, blk: &mut [u8]) {
    if !esb.has_metadata_csum || blk.len() < 12 {
        return;
    }
    let tail = blk.len() - 12;
    put_le32(blk, tail, 0); // det_reserved_zero1
    put_le16(blk, tail + 4, 12); // det_rec_len
    blk[tail + 6] = 0; // det_reserved_zero2
    blk[tail + 7] = ft::DIR_CSUM; // det_reserved_ft
    let seed = crc32c::inode_seed(esb.csum_seed, dir_ino, dir_gen);
    let c = crc32c::dir_block_csum(seed, blk);
    put_le32(blk, tail + 8, c);
}

fn verify_dir_block(esb: &Ext4Sb, dir_ino: u32, dir_gen: u32, blk: &[u8]) -> ModResult<()> {
    if !esb.has_metadata_csum {
        return Ok(());
    }
    if blk.len() < 12 {
        return Err(EFSCORRUPTED);
    }
    let tail_off = blk.len() - 12;
    if le32(blk, tail_off) == 0
        && le16(blk, tail_off + 4) == 12
        && blk[tail_off + 6] == 0
        && blk[tail_off + 7] == ft::DIR_CSUM
    {
        let stored = le32(blk, tail_off + 8);
        let seed = crc32c::inode_seed(esb.csum_seed, dir_ino, dir_gen);
        if stored != crc32c::dir_block_csum(seed, blk) {
            return Err(EFSCORRUPTED);
        }
    }
    Ok(())
}

fn scan_entries_for(
    buf: &[u8],
    block_size: usize,
    has_filetype: bool,
    target: &[u8],
) -> ModResult<Option<u32>> {
    let mut off = 0usize;
    while off + 8 <= buf.len() {
        let ino = le32(buf, off);
        let rec_len = decode_rec_len(le16(buf, off + 4), block_size);
        let name_len = if has_filetype {
            usize::from(buf[off + 6])
        } else {
            usize::from(le16(buf, off + 6))
        };
        if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > buf.len() {
            return Err(EFSCORRUPTED);
        }
        if 8 + name_len > rec_len {
            return Err(EFSCORRUPTED);
        }
        if ino != 0 && &buf[off + 8..off + 8 + name_len] == target {
            return Ok(Some(ino));
        }
        off += rec_len;
    }
    Ok(None)
}

/// Lookup `name` inside directory `(dir_ino, dir_gen, meta)`.
pub fn lookup(
    esb: &Ext4Sb,
    dir_ino: u32,
    dir_gen: u32,
    meta: &InodeMeta,
    name: &[u8],
) -> ModResult<Option<u32>> {
    if name.is_empty() || name.len() > 255 {
        return Ok(None);
    }
    if meta.has_inline_data() {
        return lookup_inline(esb, dir_ino, meta, name);
    }
    if meta.is_indexed_dir() {
        match lookup_htree(esb, dir_ino, dir_gen, meta, name) {
            Ok(res) => return Ok(res),
            Err(e) if e == ENOENT => {}
            Err(e) => return Err(e),
        }
    }
    lookup_linear(esb, dir_ino, dir_gen, meta, name)
}

fn lookup_inline(
    esb: &Ext4Sb,
    dir_ino: u32,
    meta: &InodeMeta,
    name: &[u8],
) -> ModResult<Option<u32>> {
    if name == b"." {
        return Ok(Some(dir_ino));
    }
    if name == b".." {
        return Ok(Some(le32(&meta.i_block, 0)));
    }
    let bs = esb.block_size as usize;
    let inline_size = (meta.size as usize).min(60);
    if inline_size > 4
        && let Some(ino) =
            scan_entries_for(&meta.i_block[4..inline_size], bs, esb.has_filetype, name)?
    {
        return Ok(Some(ino));
    }
    if let Some(extra) =
        xattr::find_raw_xattr_locked(esb, meta, xattr::EXT4_XATTR_INDEX_SYSTEM, b"data")?
        && let Some(ino) = scan_entries_for(&extra, bs, esb.has_filetype, name)?
    {
        return Ok(Some(ino));
    }
    Ok(None)
}

fn lookup_linear(
    esb: &Ext4Sb,
    dir_ino: u32,
    dir_gen: u32,
    meta: &InodeMeta,
    name: &[u8],
) -> ModResult<Option<u32>> {
    let bs = esb.block_size as usize;
    let nblocks = meta.size.div_ceil(u64::from(esb.block_size));
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    for lblk in 0..nblocks {
        let Some(pblk) = extents::map_block_ro_locked(esb, dir_ino, dir_gen, meta, lblk)? else {
            continue;
        };
        esb.bread(pblk)?.read_data(0, &mut blk);
        verify_dir_block(esb, dir_ino, dir_gen, &blk)?;
        if let Some(ino) = scan_entries_for(&blk, bs, esb.has_filetype, name)? {
            return Ok(Some(ino));
        }
    }
    Ok(None)
}

fn lookup_htree(
    esb: &Ext4Sb,
    dir_ino: u32,
    dir_gen: u32,
    meta: &InodeMeta,
    name: &[u8],
) -> ModResult<Option<u32>> {
    let bs = esb.block_size as usize;
    let Some(p0) = extents::map_block_ro_locked(esb, dir_ino, dir_gen, meta, 0)? else {
        return Err(ENOENT);
    };
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    esb.bread(p0)?.read_data(0, &mut blk);

    if bs < 40 {
        return Err(ENOENT);
    }
    let dot_rec = le16(&blk, 4);
    let dotdot_rec = decode_rec_len(le16(&blk, 16), bs);
    if dot_rec != 12 || dotdot_rec != bs - 12 {
        return Err(ENOENT);
    }
    if name == b"." {
        return Ok(Some(le32(&blk, 0)));
    }
    if name == b".." {
        return Ok(Some(le32(&blk, 12)));
    }

    let hash_version = blk[28];
    let info_len = blk[29];
    let indirect_levels = blk[30];
    if info_len != 8 || indirect_levels > 2 {
        return Err(ENOENT);
    }
    let Some((major_hash, _)) = dx_hash(hash_version, &esb.hash_seed, name) else {
        return Err(ENOENT);
    };
    let search_hash = major_hash & !1u32;

    let mut entries_off = 32usize;
    let mut level = indirect_levels;
    let leaf_lblk: u32;
    let mut frames: [(u64, usize, usize, usize); 3] = [(0, 0, 0, 0); 3];
    let mut depth = 0usize;

    loop {
        let limit = usize::from(le16(&blk, entries_off));
        let count = usize::from(le16(&blk, entries_off + 2));
        let max_entries = (bs - entries_off) / 8;
        if count == 0 || count > limit || limit > max_entries {
            return Err(EFSCORRUPTED);
        }
        if esb.has_metadata_csum {
            let tail_off = entries_off + limit * 8;
            if tail_off + 8 <= bs {
                let stored = le32(&blk, tail_off + 4);
                let seed = crc32c::inode_seed(esb.csum_seed, dir_ino, dir_gen);
                if stored != crc32c::dx_block_csum(seed, &blk, entries_off + count * 8, tail_off) {
                    return Err(EFSCORRUPTED);
                }
            }
        }
        let mut lo = 1usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if le32(&blk, entries_off + mid * 8) <= search_hash {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let chosen = lo - 1;
        let next_lblk = le32(&blk, entries_off + chosen * 8 + 4) & 0x0fff_ffff;
        frames[depth] = (
            if depth == 0 { p0 } else { frames[depth].0 },
            entries_off,
            chosen,
            count,
        );
        if level == 0 {
            leaf_lblk = next_lblk;
            break;
        }
        level -= 1;
        depth += 1;
        let Some(pnext) =
            extents::map_block_ro_locked(esb, dir_ino, dir_gen, meta, u64::from(next_lblk))?
        else {
            return Err(EFSCORRUPTED);
        };
        frames[depth].0 = pnext;
        esb.bread(pnext)?.read_data(0, &mut blk);
        entries_off = 8;
    }

    let mut cur_lblk = leaf_lblk;
    let mut visited = 0usize;
    loop {
        visited += 1;
        if visited > 1024 {
            return Err(EFSCORRUPTED);
        }
        let Some(pblk) =
            extents::map_block_ro_locked(esb, dir_ino, dir_gen, meta, u64::from(cur_lblk))?
        else {
            return Err(EFSCORRUPTED);
        };
        esb.bread(pblk)?.read_data(0, &mut blk);
        verify_dir_block(esb, dir_ino, dir_gen, &blk)?;
        if let Some(ino) = scan_entries_for(&blk, bs, esb.has_filetype, name)? {
            return Ok(Some(ino));
        }
        let (node_pblk, eoff, mut idx, count) = frames[depth];
        idx += 1;
        if idx >= count {
            if depth > 0 {
                return Err(ENOENT);
            }
            return Ok(None);
        }
        esb.bread(node_pblk)?.read_data(0, &mut blk);
        let next_hash = le32(&blk, eoff + idx * 8);
        if (next_hash & 1) == 0 || (next_hash & !1) > search_hash {
            return Ok(None);
        }
        frames[depth].2 = idx;
        cur_lblk = le32(&blk, eoff + idx * 8 + 4) & 0x0fff_ffff;
    }
}

/// VFS `readdir` for ext4 (supports inline, linear, and HTree directories).
pub fn readdir(
    esb: &Ext4Sb,
    dir_ino: u32,
    dir_gen: u32,
    meta: &InodeMeta,
    ctx: &mut DirCtx,
) -> ModResult<()> {
    if meta.has_inline_data() {
        return readdir_inline(esb, dir_ino, meta, ctx);
    }
    let bs = esb.block_size as usize;
    let bs64 = u64::from(esb.block_size);
    let dir_size = meta.size;
    let has_ft = esb.has_filetype;
    let mut pos = ctx.pos();
    let mut blk = hk_mod::try_vec(bs, 0u8)?;

    while pos < dir_size {
        let lblk = pos / bs64;
        let blk_off = (pos % bs64) as usize;
        let Some(pblk) = extents::map_block_ro_locked(esb, dir_ino, dir_gen, meta, lblk)? else {
            pos = (lblk + 1) * bs64;
            ctx.set_pos(pos);
            continue;
        };
        esb.bread(pblk)?.read_data(0, &mut blk);
        if !meta.is_indexed_dir() || lblk > 0 {
            verify_dir_block(esb, dir_ino, dir_gen, &blk)?;
        }

        let mut off = blk_off;
        if meta.is_indexed_dir()
            && lblk > 0
            && off == 0
            && le32(&blk, 0) == 0
            && decode_rec_len(le16(&blk, 4), bs) == bs
        {
            pos = (lblk + 1) * bs64;
            ctx.set_pos(pos);
            continue;
        }

        while off + 8 <= bs {
            let ino = le32(&blk, off);
            let rec_len = decode_rec_len(le16(&blk, off + 4), bs);
            let name_len = if has_ft {
                usize::from(blk[off + 6])
            } else {
                usize::from(le16(&blk, off + 6))
            };
            let ftype = if has_ft { ft::to_dt(blk[off + 7]) } else { 0 };
            if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > bs {
                return Err(EFSCORRUPTED);
            }
            if 8 + name_len > rec_len {
                return Err(EFSCORRUPTED);
            }
            let cur_pos = lblk * bs64 + off as u64;
            let next_pos = lblk * bs64 + (off + rec_len) as u64;
            if ino != 0 && name_len > 0 {
                let name = &blk[off + 8..off + 8 + name_len];
                if !ctx.emit_at(cur_pos, u64::from(ino), ftype, name) {
                    return Ok(());
                }
            }
            off += rec_len;
            pos = next_pos;
            ctx.set_pos(pos);
        }
        if off < bs {
            pos = (lblk + 1) * bs64;
            ctx.set_pos(pos);
        }
    }
    Ok(())
}

fn readdir_inline(esb: &Ext4Sb, dir_ino: u32, meta: &InodeMeta, ctx: &mut DirCtx) -> ModResult<()> {
    let bs = esb.block_size as usize;
    let has_ft = esb.has_filetype;
    let mut pos = ctx.pos();

    if pos == 0 {
        if !ctx.emit_at(0, u64::from(dir_ino), 4, b".") {
            return Ok(());
        }
        pos = 1;
        ctx.set_pos(pos);
    }
    if pos == 1 {
        let parent = u64::from(le32(&meta.i_block, 0));
        if !ctx.emit_at(1, parent, 4, b"..") {
            return Ok(());
        }
        pos = 4;
        ctx.set_pos(pos);
    }

    let inline_end = (meta.size as usize).min(60);
    if pos < inline_end as u64 {
        let mut off = (pos as usize).max(4);
        while off + 8 <= inline_end {
            let ino = le32(&meta.i_block, off);
            let rec_len = decode_rec_len(le16(&meta.i_block, off + 4), bs);
            let name_len = if has_ft {
                usize::from(meta.i_block[off + 6])
            } else {
                usize::from(le16(&meta.i_block, off + 6))
            };
            let ftype = if has_ft {
                ft::to_dt(meta.i_block[off + 7])
            } else {
                0
            };
            if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > inline_end {
                return Err(EFSCORRUPTED);
            }
            if 8 + name_len > rec_len {
                return Err(EFSCORRUPTED);
            }
            if ino != 0 && name_len > 0 {
                let name = &meta.i_block[off + 8..off + 8 + name_len];
                if !ctx.emit_at(off as u64, u64::from(ino), ftype, name) {
                    return Ok(());
                }
            }
            off += rec_len;
            pos = off as u64;
            ctx.set_pos(pos);
        }
        pos = 60;
        ctx.set_pos(pos);
    }

    if let Some(extra) =
        xattr::find_raw_xattr_locked(esb, meta, xattr::EXT4_XATTR_INDEX_SYSTEM, b"data")?
    {
        let mut off = (pos.saturating_sub(60)) as usize;
        while off + 8 <= extra.len() {
            let ino = le32(&extra, off);
            let rec_len = decode_rec_len(le16(&extra, off + 4), bs);
            let name_len = if has_ft {
                usize::from(extra[off + 6])
            } else {
                usize::from(le16(&extra, off + 6))
            };
            let ftype = if has_ft { ft::to_dt(extra[off + 7]) } else { 0 };
            if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > extra.len() {
                return Err(EFSCORRUPTED);
            }
            if 8 + name_len > rec_len {
                return Err(EFSCORRUPTED);
            }
            if ino != 0 && name_len > 0 {
                let name = &extra[off + 8..off + 8 + name_len];
                if !ctx.emit_at(60 + off as u64, u64::from(ino), ftype, name) {
                    return Ok(());
                }
            }
            off += rec_len;
            ctx.set_pos(60 + off as u64);
        }
    }
    Ok(())
}

// ============================================================================
// Read-write directory mutations
// ============================================================================

struct SavedEntry {
    ino: u32,
    ftype: u8,
    name: Vec<u8>,
}

/// Write a single `ext4_dir_entry_2` at `blk[off..]`.
fn write_entry(blk: &mut [u8], off: usize, ino: u32, rec_len: usize, ftype: u8, name: &[u8]) {
    put_le32(blk, off, ino);
    put_le16(blk, off + 4, encode_rec_len(rec_len));
    blk[off + 6] = name.len() as u8;
    blk[off + 7] = ftype;
    blk[off + 8..off + 8 + name.len()].copy_from_slice(name);
}

/// Initialize block 0 of a brand-new directory with `.` and `..` and `metadata_csum` tail.
pub fn init_new_dir_block(
    esb: &Ext4Sb,
    sb: Sb,
    dir_ino: u32,
    dir_gen: u32,
    parent_ino: u32,
    meta: &mut InodeMeta,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    let (Some(pblk), _) = extents::map_block_rw(esb, sb, dir_ino, dir_gen, meta, 0, true, tx)?
    else {
        return Err(EFSCORRUPTED);
    };
    let bs = esb.block_size as usize;
    let usable = dir_block_usable(esb);
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    let ft_dir = if esb.has_filetype { ft::DIR } else { 0 };
    write_entry(&mut blk, 0, dir_ino, 12, ft_dir, b".");
    write_entry(&mut blk, 12, parent_ino, usable - 12, ft_dir, b"..");
    stamp_dir_tail(esb, dir_ino, dir_gen, &mut blk);
    write_meta_block(esb, pblk, &blk, tx)?;
    meta.size = u64::from(esb.block_size);
    Ok(())
}

/// Collect all real directory entries (for converting inline or HTree dirs to clean linear blocks).
fn collect_dir_entries(
    esb: &Ext4Sb,
    dir_ino: u32,
    dir_gen: u32,
    meta: &InodeMeta,
) -> ModResult<Vec<SavedEntry>> {
    let mut out = Vec::new();
    let bs = esb.block_size as usize;
    let has_ft = esb.has_filetype;
    let ft_dir = if has_ft { ft::DIR } else { 0 };

    let parse_slice = |out: &mut Vec<SavedEntry>, slice: &[u8]| -> ModResult<()> {
        let mut off = 0usize;
        while off + 8 <= slice.len() {
            let ino = le32(slice, off);
            let rec_len = decode_rec_len(le16(slice, off + 4), bs);
            let name_len = if has_ft {
                usize::from(slice[off + 6])
            } else {
                usize::from(le16(slice, off + 6))
            };
            let ftype = if has_ft { slice[off + 7] } else { 0 };
            if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > slice.len() {
                return Err(EFSCORRUPTED);
            }
            if 8 + name_len > rec_len {
                return Err(EFSCORRUPTED);
            }
            if ino != 0 && name_len > 0 {
                let name = &slice[off + 8..off + 8 + name_len];
                out.try_reserve(1).map_err(|_| ENOMEM)?;
                out.push(SavedEntry {
                    ino,
                    ftype,
                    name: hk_mod::try_to_vec(name)?,
                });
            }
            off += rec_len;
        }
        Ok(())
    };

    if meta.has_inline_data() {
        out.try_reserve(2).map_err(|_| ENOMEM)?;
        out.push(SavedEntry {
            ino: dir_ino,
            ftype: ft_dir,
            name: hk_mod::try_to_vec(b".")?,
        });
        out.push(SavedEntry {
            ino: le32(&meta.i_block, 0),
            ftype: ft_dir,
            name: hk_mod::try_to_vec(b"..")?,
        });
        let inline_end = (meta.size as usize).min(60);
        if inline_end > 4 {
            parse_slice(&mut out, &meta.i_block[4..inline_end])?;
        }
        if let Some(extra) =
            xattr::find_raw_xattr_locked(esb, meta, xattr::EXT4_XATTR_INDEX_SYSTEM, b"data")?
        {
            parse_slice(&mut out, &extra)?;
        }
        return Ok(out);
    }

    let nblks = meta.size.div_ceil(u64::from(esb.block_size));
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    for lblk in 0..nblks {
        let Some(pblk) = extents::map_block_ro_locked(esb, dir_ino, dir_gen, meta, lblk)? else {
            continue;
        };
        esb.bread(pblk)?.read_data(0, &mut blk);
        if meta.is_indexed_dir()
            && lblk > 0
            && le32(&blk, 0) == 0
            && decode_rec_len(le16(&blk, 4), bs) == bs
        {
            continue;
        }
        parse_slice(&mut out, &blk)?;
    }
    Ok(out)
}

/// Convert an inline or HTree-indexed directory into clean linear blocks so all
/// mutations maintain 100% `e2fsck`-valid directory blocks and checksums.
///
/// Allocates and writes all replacement linear blocks BEFORE swapping the extent
/// tree or freeing old HTree blocks, so `ENOSPC`/`ENOMEM` never loses entries.
fn ensure_linear_dir(
    esb: &Ext4Sb,
    sb: Sb,
    dir_ino: u32,
    dir_gen: u32,
    meta: &mut InodeMeta,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    if !meta.has_inline_data() && !meta.is_indexed_dir() {
        return Ok(());
    }
    let entries = collect_dir_entries(esb, dir_ino, dir_gen, meta)?;
    let bs = esb.block_size as usize;
    let usable = dir_block_usable(esb);
    let goal = esb.inode_group(dir_ino);

    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    let mut new_pblks: Vec<u64> = Vec::new();
    let mut off = 0usize;
    let mut prev_off: Option<usize> = None;

    let build_res = (|| -> ModResult<()> {
        let mut emit_block = |blk: &mut [u8], prev_off: Option<usize>| -> ModResult<()> {
            if let Some(po) = prev_off {
                put_le16(blk, po + 4, encode_rec_len(usable - po));
            } else {
                put_le32(blk, 0, 0);
                put_le16(blk, 4, encode_rec_len(usable));
            }
            stamp_dir_tail(esb, dir_ino, dir_gen, blk);
            new_pblks.try_reserve(1).map_err(|_| ENOMEM)?;
            let pblk = balloc::alloc_block(esb, goal, tx)?;
            new_pblks.push(pblk);
            write_meta_block(esb, pblk, blk, tx)
        };

        for e in &entries {
            let need = (8 + e.name.len()).next_multiple_of(4);
            if off + need > usable {
                emit_block(&mut blk, prev_off)?;
                blk.fill(0);
                off = 0;
            }
            write_entry(&mut blk, off, e.ino, need, e.ftype, &e.name);
            prev_off = Some(off);
            off += need;
        }
        emit_block(&mut blk, prev_off)
    })();

    if let Err(e) = build_res {
        for &p in &new_pblks {
            let _ = balloc::free_blocks(esb, sb, p, 1, tx);
        }
        return Err(e);
    }

    // All new linear blocks are written on disk: atomically swap extent tree and
    // free old blocks (or clear inline_data).
    let was_inline = meta.has_inline_data();
    if let Err(e) = extents::replace_all_blocks(esb, sb, dir_ino, dir_gen, meta, &new_pblks, tx) {
        for &p in &new_pblks {
            let _ = balloc::free_blocks(esb, sb, p, 1, tx);
        }
        return Err(e);
    }
    if was_inline {
        xattr::remove_system_data_locked(meta);
        meta.flags &= !iflags::INLINE_DATA;
        meta.flags |= iflags::EXTENTS;
    } else {
        meta.flags &= !iflags::INDEX;
    }
    meta.size = (new_pblks.len() as u64) * u64::from(esb.block_size);
    Ok(())
}

/// Add `(name, child_ino, ftype)` to directory `(dir_ino, dir_gen, meta)`.
#[expect(clippy::too_many_arguments)]
pub fn add_entry(
    esb: &Ext4Sb,
    sb: Sb,
    dir_ino: u32,
    dir_gen: u32,
    meta: &mut InodeMeta,
    name: &[u8],
    child_ino: u32,
    ftype: u8,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    ensure_linear_dir(esb, sb, dir_ino, dir_gen, meta, tx)?;
    let bs = esb.block_size as usize;
    let usable = dir_block_usable(esb);
    let need = (8 + name.len()).next_multiple_of(4);
    let ft_byte = if esb.has_filetype { ftype } else { 0 };
    let nblks = meta.size.div_ceil(u64::from(esb.block_size));
    let mut blk = hk_mod::try_vec(bs, 0u8)?;

    for lblk in 0..nblks {
        let Some(pblk) = extents::map_block_ro_locked(esb, dir_ino, dir_gen, meta, lblk)? else {
            continue;
        };
        esb.bread(pblk)?.read_data(0, &mut blk);
        let mut off = 0usize;
        while off + 8 <= usable {
            let ino = le32(&blk, off);
            let rec_len = decode_rec_len(le16(&blk, off + 4), bs);
            if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > bs {
                return Err(EFSCORRUPTED);
            }
            // Respect metadata_csum tail at `usable`.
            let eff_len = rec_len.min(usable.saturating_sub(off));
            if ino == 0 && eff_len >= need {
                write_entry(&mut blk, off, child_ino, eff_len, ft_byte, name);
                stamp_dir_tail(esb, dir_ino, dir_gen, &mut blk);
                return write_meta_block(esb, pblk, &blk, tx);
            }
            if ino != 0 {
                let name_len = usize::from(blk[off + 6]);
                let actual = (8 + name_len).next_multiple_of(4);
                if eff_len >= actual + need {
                    put_le16(&mut blk, off + 4, encode_rec_len(actual));
                    write_entry(
                        &mut blk,
                        off + actual,
                        child_ino,
                        eff_len - actual,
                        ft_byte,
                        name,
                    );
                    stamp_dir_tail(esb, dir_ino, dir_gen, &mut blk);
                    return write_meta_block(esb, pblk, &blk, tx);
                }
            }
            off += rec_len;
        }
    }

    // No free slot: append a new directory block.
    let new_lblk = nblks;
    let (Some(pblk), _) =
        extents::map_block_rw(esb, sb, dir_ino, dir_gen, meta, new_lblk, true, tx)?
    else {
        return Err(EFSCORRUPTED);
    };
    blk.fill(0);
    write_entry(&mut blk, 0, child_ino, usable, ft_byte, name);
    stamp_dir_tail(esb, dir_ino, dir_gen, &mut blk);
    write_meta_block(esb, pblk, &blk, tx)?;
    meta.size = (new_lblk + 1) * u64::from(esb.block_size);
    Ok(())
}

/// Remove `name` from directory `(dir_ino, dir_gen, meta)`, returning its removed inode number.
pub fn remove_entry(
    esb: &Ext4Sb,
    sb: Sb,
    dir_ino: u32,
    dir_gen: u32,
    meta: &mut InodeMeta,
    name: &[u8],
    tx: Option<&TxHandle>,
) -> ModResult<u32> {
    ensure_linear_dir(esb, sb, dir_ino, dir_gen, meta, tx)?;
    let bs = esb.block_size as usize;
    let usable = dir_block_usable(esb);
    let nblks = meta.size.div_ceil(u64::from(esb.block_size));
    let mut blk = hk_mod::try_vec(bs, 0u8)?;

    for lblk in 0..nblks {
        let Some(pblk) = extents::map_block_ro_locked(esb, dir_ino, dir_gen, meta, lblk)? else {
            continue;
        };
        esb.bread(pblk)?.read_data(0, &mut blk);
        let mut off = 0usize;
        let mut prev_off: Option<usize> = None;
        while off + 8 <= usable {
            let ino = le32(&blk, off);
            let rec_len = decode_rec_len(le16(&blk, off + 4), bs);
            if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > bs {
                return Err(EFSCORRUPTED);
            }
            let name_len = usize::from(blk[off + 6]);
            if ino != 0 && 8 + name_len <= rec_len && &blk[off + 8..off + 8 + name_len] == name {
                if let Some(po) = prev_off {
                    let prev_len = decode_rec_len(le16(&blk, po + 4), bs);
                    put_le16(&mut blk, po + 4, encode_rec_len(prev_len + rec_len));
                } else {
                    put_le32(&mut blk, off, 0);
                }
                stamp_dir_tail(esb, dir_ino, dir_gen, &mut blk);
                write_meta_block(esb, pblk, &blk, tx)?;
                return Ok(ino);
            }
            prev_off = Some(off);
            off += rec_len;
        }
    }
    Err(ENOENT)
}

/// Update an existing directory entry `name` in place to point to `(new_ino, new_ftype)`.
#[expect(clippy::too_many_arguments)]
pub fn replace_entry(
    esb: &Ext4Sb,
    sb: Sb,
    dir_ino: u32,
    dir_gen: u32,
    meta: &mut InodeMeta,
    name: &[u8],
    new_ino: u32,
    new_ftype: u8,
    tx: Option<&TxHandle>,
) -> ModResult<u32> {
    ensure_linear_dir(esb, sb, dir_ino, dir_gen, meta, tx)?;
    let bs = esb.block_size as usize;
    let usable = dir_block_usable(esb);
    let nblks = meta.size.div_ceil(u64::from(esb.block_size));
    let mut blk = hk_mod::try_vec(bs, 0u8)?;

    for lblk in 0..nblks {
        let Some(pblk) = extents::map_block_ro_locked(esb, dir_ino, dir_gen, meta, lblk)? else {
            continue;
        };
        esb.bread(pblk)?.read_data(0, &mut blk);
        let mut off = 0usize;
        while off + 8 <= usable {
            let ino = le32(&blk, off);
            let rec_len = decode_rec_len(le16(&blk, off + 4), bs);
            if rec_len < 8 || !rec_len.is_multiple_of(4) || off + rec_len > bs {
                return Err(EFSCORRUPTED);
            }
            let name_len = usize::from(blk[off + 6]);
            if ino != 0 && 8 + name_len <= rec_len && &blk[off + 8..off + 8 + name_len] == name {
                put_le32(&mut blk, off, new_ino);
                if esb.has_filetype {
                    blk[off + 7] = new_ftype;
                }
                stamp_dir_tail(esb, dir_ino, dir_gen, &mut blk);
                write_meta_block(esb, pblk, &blk, tx)?;
                return Ok(ino);
            }
            off += rec_len;
        }
    }
    Err(ENOENT)
}

/// Update a directory's `..` entry to `new_parent_ino` (used on cross-directory `rename`).
pub fn update_dotdot(
    esb: &Ext4Sb,
    sb: Sb,
    dir_ino: u32,
    dir_gen: u32,
    meta: &mut InodeMeta,
    new_parent_ino: u32,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    if meta.has_inline_data() {
        put_le32(&mut meta.i_block, 0, new_parent_ino);
        return Ok(());
    }
    let _ = replace_entry(
        esb,
        sb,
        dir_ino,
        dir_gen,
        meta,
        b"..",
        new_parent_ino,
        ft::DIR,
        tx,
    )?;
    Ok(())
}

/// Return `true` if directory contains only `.` and `..`.
pub fn is_empty(esb: &Ext4Sb, dir_ino: u32, dir_gen: u32, meta: &InodeMeta) -> ModResult<bool> {
    let entries = collect_dir_entries(esb, dir_ino, dir_gen, meta)?;
    Ok(entries
        .iter()
        .all(|e| e.name.as_slice() == b"." || e.name.as_slice() == b".."))
}

// ============================================================================
// Linux ext4 HTree directory hash algorithms (`fs/ext4/hash.c`)
// ============================================================================

pub fn dx_hash(version: u8, seed: &[u32; 4], name: &[u8]) -> Option<(u32, u32)> {
    let mut buf = [0x6745_2301u32, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    if seed != &[0, 0, 0, 0] {
        buf = *seed;
    }
    match version {
        DX_HASH_LEGACY => Some((dx_hack_hash(name, false), 0)),
        DX_HASH_LEGACY_UNSIGNED => Some((dx_hack_hash(name, true), 0)),
        DX_HASH_HALF_MD4 | DX_HASH_HALF_MD4_UNSIGNED => {
            let unsigned = version == DX_HASH_HALF_MD4_UNSIGNED;
            let mut p = name;
            while !p.is_empty() {
                let n = p.len().min(32);
                let mut words = [0u32; 8];
                str2hashbuf(p, n, &mut words, unsigned);
                half_md4_transform(&mut buf, &words);
                p = &p[n..];
            }
            Some((buf[1] & !1, buf[2]))
        }
        DX_HASH_TEA | DX_HASH_TEA_UNSIGNED => {
            let unsigned = version == DX_HASH_TEA_UNSIGNED;
            let mut p = name;
            while !p.is_empty() {
                let n = p.len().min(16);
                let mut words = [0u32; 4];
                str2hashbuf(p, n, &mut words, unsigned);
                tea_transform(&mut buf, &words);
                p = &p[n..];
            }
            Some((buf[0] & !1, buf[1]))
        }
        _ => None,
    }
}

fn str2hashbuf(msg: &[u8], len: usize, out: &mut [u32], unsigned: bool) {
    let pad = (len as u32) | ((len as u32) << 8);
    let pad = pad | (pad << 16);
    let mut val = pad;
    let mut i = 0usize;
    let mut w = 0usize;
    while i < len {
        let b = if unsigned {
            u32::from(msg[i])
        } else {
            i32::from(msg[i] as i8) as u32
        };
        val = (val << 8).wrapping_add(b);
        i += 1;
        if i & 3 == 0 {
            out[w] = val;
            w += 1;
            val = pad;
        }
    }
    if w < out.len() {
        out[w] = val;
        w += 1;
        while w < out.len() {
            out[w] = pad;
            w += 1;
        }
    }
}

fn dx_hack_hash(name: &[u8], unsigned: bool) -> u32 {
    let mut hash0: u32 = 0x12a3_fe2d;
    let mut hash1: u32 = 0x37ab_e8f9;
    for &b in name {
        let c = if unsigned {
            u32::from(b)
        } else {
            i32::from(b as i8) as u32
        };
        let hash = hash1.wrapping_add(hash0 ^ c.wrapping_mul(7152373));
        let hash = if hash & 0x8000_0000 != 0 {
            hash.wrapping_sub(0x7fff_ffff)
        } else {
            hash
        };
        hash1 = hash0;
        hash0 = hash;
    }
    hash0 << 1
}

fn half_md4_transform(buf: &mut [u32; 4], inp: &[u32; 8]) {
    let (mut a, mut b, mut c, mut d) = (buf[0], buf[1], buf[2], buf[3]);
    let f = |x: u32, y: u32, z: u32| z ^ (x & (y ^ z));
    let g = |x: u32, y: u32, z: u32| (x & y) | ((x | y) & z);
    let h = |x: u32, y: u32, z: u32| x ^ y ^ z;

    macro_rules! round {
        ($fn:expr, $a:ident, $b:ident, $c:ident, $d:ident, $x:expr, $s:expr) => {
            $a = $a.wrapping_add($fn($b, $c, $d)).wrapping_add($x);
            $a = $a.rotate_left($s);
        };
    }

    round!(f, a, b, c, d, inp[0], 3);
    round!(f, d, a, b, c, inp[1], 7);
    round!(f, c, d, a, b, inp[2], 11);
    round!(f, b, c, d, a, inp[3], 19);
    round!(f, a, b, c, d, inp[4], 3);
    round!(f, d, a, b, c, inp[5], 7);
    round!(f, c, d, a, b, inp[6], 11);
    round!(f, b, c, d, a, inp[7], 19);

    const K2: u32 = 0x5a82_7999;
    round!(g, a, b, c, d, inp[1].wrapping_add(K2), 3);
    round!(g, d, a, b, c, inp[3].wrapping_add(K2), 5);
    round!(g, c, d, a, b, inp[5].wrapping_add(K2), 9);
    round!(g, b, c, d, a, inp[7].wrapping_add(K2), 13);
    round!(g, a, b, c, d, inp[0].wrapping_add(K2), 3);
    round!(g, d, a, b, c, inp[2].wrapping_add(K2), 5);
    round!(g, c, d, a, b, inp[4].wrapping_add(K2), 9);
    round!(g, b, c, d, a, inp[6].wrapping_add(K2), 13);

    const K3: u32 = 0x6ed9_eba1;
    round!(h, a, b, c, d, inp[3].wrapping_add(K3), 3);
    round!(h, d, a, b, c, inp[7].wrapping_add(K3), 9);
    round!(h, c, d, a, b, inp[2].wrapping_add(K3), 11);
    round!(h, b, c, d, a, inp[6].wrapping_add(K3), 15);
    round!(h, a, b, c, d, inp[1].wrapping_add(K3), 3);
    round!(h, d, a, b, c, inp[5].wrapping_add(K3), 9);
    round!(h, c, d, a, b, inp[0].wrapping_add(K3), 11);
    round!(h, b, c, d, a, inp[4].wrapping_add(K3), 15);

    buf[0] = buf[0].wrapping_add(a);
    buf[1] = buf[1].wrapping_add(b);
    buf[2] = buf[2].wrapping_add(c);
    buf[3] = buf[3].wrapping_add(d);
}

fn tea_transform(buf: &mut [u32; 4], inp: &[u32; 4]) {
    let mut sum = 0u32;
    let mut b0 = buf[0];
    let mut b1 = buf[1];
    let (a, b, c, d) = (inp[0], inp[1], inp[2], inp[3]);
    for _ in 0..16 {
        sum = sum.wrapping_add(0x9e37_79b9);
        b0 = b0.wrapping_add(
            ((b1 << 4).wrapping_add(a)) ^ (b1.wrapping_add(sum)) ^ ((b1 >> 5).wrapping_add(b)),
        );
        b1 = b1.wrapping_add(
            ((b0 << 4).wrapping_add(c)) ^ (b0.wrapping_add(sum)) ^ ((b0 >> 5).wrapping_add(d)),
        );
    }
    buf[0] = buf[0].wrapping_add(b0);
    buf[1] = buf[1].wrapping_add(b1);
}
