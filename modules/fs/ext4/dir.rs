//! ext4 directory lookup & readdir: linear blocks, HTree `dir_index`
//! (`EXT4_INDEX_FL`), and inline directories (`EXT4_INLINE_DATA_FL`)
//! (Linux `fs/ext4/namei.c`, `fs/ext4/dir.c`, `fs/ext4/hash.c`).

use hk_mod::err::{EFSCORRUPTED, ENOENT, ModResult};
use hk_mod::fs::DirCtx;

use crate::crc32c;
use crate::extents;
use crate::ondisk::{ft, le16, le32};
use crate::xattr;
use crate::{Ext4Inode, Ext4Sb};

const DX_HASH_LEGACY: u8 = 0;
const DX_HASH_HALF_MD4: u8 = 1;
const DX_HASH_TEA: u8 = 2;
const DX_HASH_LEGACY_UNSIGNED: u8 = 3;
const DX_HASH_HALF_MD4_UNSIGNED: u8 = 4;
const DX_HASH_TEA_UNSIGNED: u8 = 5;

/// Decode ext4 `rec_len` (64 KiB block uses 0xffff sentinel; normal blocks <= 4096).
#[inline]
fn decode_rec_len(raw: u16, block_size: usize) -> usize {
    if raw == 0xffff {
        block_size
    } else {
        usize::from(raw)
    }
}

/// Verify directory leaf block checksum tail (`ext4_dir_entry_tail`) if present.
fn verify_dir_block(sb: &Ext4Sb, dir: &Ext4Inode, blk: &[u8]) -> ModResult<()> {
    if !sb.disk.has_metadata_csum() {
        return Ok(());
    }
    if blk.len() < 12 {
        return Err(EFSCORRUPTED);
    }
    let tail_off = blk.len() - 12;
    let ino = le32(blk, tail_off);
    let rec_len = le16(blk, tail_off + 4);
    let name_len = blk[tail_off + 6];
    let file_type = blk[tail_off + 7];
    if ino == 0 && rec_len == 12 && name_len == 0 && file_type == ft::DIR_CSUM {
        let stored = le32(blk, tail_off + 8);
        let seed = crc32c::inode_seed(sb.disk.csum_seed, dir.ino, dir.generation);
        let calc = crc32c::dir_block_csum(seed, blk);
        if stored != calc {
            return Err(EFSCORRUPTED);
        }
    }
    Ok(())
}

/// Scan a contiguous slice of `ext4_dir_entry_2` records looking for `target`.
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
        if ino != 0 {
            let name = &buf[off + 8..off + 8 + name_len];
            if name == target {
                return Ok(Some(ino));
            }
        }
        off += rec_len;
    }
    Ok(None)
}

/// Lookup `name` inside directory `dir`. Returns `Ok(Some(ino))`, `Ok(None)` if not found.
pub fn lookup(sb: &Ext4Sb, dir: &Ext4Inode, name: &[u8]) -> ModResult<Option<u32>> {
    if name.is_empty() || name.len() > 255 {
        return Ok(None);
    }
    if dir.has_inline_data() {
        return lookup_inline(sb, dir, name);
    }
    if dir.is_indexed_dir() {
        match lookup_htree(sb, dir, name) {
            Ok(res) => return Ok(res),
            // Fall back to linear scan if HTree uses an unsupported hash or isn't initialized.
            Err(e) if e == ENOENT => {}
            Err(e) => return Err(e),
        }
    }
    lookup_linear(sb, dir, name)
}

fn lookup_inline(sb: &Ext4Sb, dir: &Ext4Inode, name: &[u8]) -> ModResult<Option<u32>> {
    if name == b"." {
        return Ok(Some(dir.ino));
    }
    if name == b".." {
        return Ok(Some(le32(&dir.i_block, 0)));
    }
    let bs = sb.disk.block_size as usize;
    let has_ft = sb.disk.has_filetype();
    let inline_size = (dir.size as usize).min(60);
    if inline_size > 4
        && let Some(ino) = scan_entries_for(&dir.i_block[4..inline_size], bs, has_ft, name)?
    {
        return Ok(Some(ino));
    }
    if let Some(extra) = xattr::find_raw_xattr(sb, dir, xattr::EXT4_XATTR_INDEX_SYSTEM, b"data")?
        && let Some(ino) = scan_entries_for(&extra, bs, has_ft, name)?
    {
        return Ok(Some(ino));
    }
    Ok(None)
}

fn lookup_linear(sb: &Ext4Sb, dir: &Ext4Inode, name: &[u8]) -> ModResult<Option<u32>> {
    let bs = sb.disk.block_size as usize;
    let nblocks = dir.size.div_ceil(u64::from(sb.disk.block_size));
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    for lblk in 0..nblocks {
        let Some(pblk) = extents::map_block_ro(sb, dir, lblk)? else {
            continue;
        };
        let bh = sb.bread(pblk)?;
        bh.read_data(0, &mut blk);
        verify_dir_block(sb, dir, &blk)?;
        if let Some(ino) = scan_entries_for(&blk, bs, sb.disk.has_filetype(), name)? {
            return Ok(Some(ino));
        }
    }
    Ok(None)
}

/// HTree `dir_index` lookup (Linux `ext4_dx_find_entry`).
/// Returns `Err(ENOENT)` to signal caller to fall back to linear scan when
/// block 0 is not a valid DX root or uses an unknown hash version.
fn lookup_htree(sb: &Ext4Sb, dir: &Ext4Inode, name: &[u8]) -> ModResult<Option<u32>> {
    let bs = sb.disk.block_size as usize;
    let Some(p0) = extents::map_block_ro(sb, dir, 0)? else {
        return Err(ENOENT);
    };
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    sb.bread(p0)?.read_data(0, &mut blk);

    // Block 0 layout: `.` (12B at 0), `..` (12B at 12), `dx_root_info` (8B at 24).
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
    let Some((major_hash, _minor)) = dx_hash(hash_version, &sb.disk.hash_seed, name) else {
        return Err(ENOENT);
    };
    let search_hash = major_hash & !1u32;

    // Walk from root (entries at offset 32) down `indirect_levels` internal nodes.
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
        // Verify DX checksum tail when `metadata_csum` is enabled (tail sits at `entries_off + limit * 8`).
        if sb.disk.has_metadata_csum() {
            let tail_off = entries_off + limit * 8;
            if tail_off + 8 <= bs {
                let stored = le32(&blk, tail_off + 4);
                let seed = crc32c::inode_seed(sb.disk.csum_seed, dir.ino, dir.generation);
                let calc = crc32c::dx_block_csum(seed, &blk, entries_off + count * 8, tail_off);
                if stored != calc {
                    return Err(EFSCORRUPTED);
                }
            }
        }

        // Binary search `entries[1..count]` (entry 0 holds `[limit, count, block0]`).
        let mut lo = 1usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let h = le32(&blk, entries_off + mid * 8);
            if h <= search_hash {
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
        let Some(pnext) = extents::map_block_ro(sb, dir, u64::from(next_lblk))? else {
            return Err(EFSCORRUPTED);
        };
        frames[depth].0 = pnext;
        sb.bread(pnext)?.read_data(0, &mut blk);
        entries_off = 8;
    }

    // Search leaf block and follow hash-collision continuation blocks (`hash & 1 != 0`).
    let mut cur_lblk = leaf_lblk;
    let mut visited = 0usize;
    loop {
        visited += 1;
        if visited > 1024 {
            return Err(EFSCORRUPTED);
        }
        let Some(pblk) = extents::map_block_ro(sb, dir, u64::from(cur_lblk))? else {
            return Err(EFSCORRUPTED);
        };
        sb.bread(pblk)?.read_data(0, &mut blk);
        verify_dir_block(sb, dir, &blk)?;
        if let Some(ino) = scan_entries_for(&blk, bs, sb.disk.has_filetype(), name)? {
            return Ok(Some(ino));
        }

        // Check whether the next entry in the lowest DX frame has a matching continued hash.
        let (node_pblk, eoff, mut idx, count) = frames[depth];
        idx += 1;
        if idx >= count {
            // Simple multi-level advance isn't needed unless a collision spans a full DX node;
            // fall back to linear scan in that rare case so correctness is 100% preserved.
            if depth > 0 {
                return Err(ENOENT);
            }
            return Ok(None);
        }
        sb.bread(node_pblk)?.read_data(0, &mut blk);
        let next_hash = le32(&blk, eoff + idx * 8);
        if (next_hash & 1) == 0 || (next_hash & !1) > search_hash {
            return Ok(None);
        }
        frames[depth].2 = idx;
        cur_lblk = le32(&blk, eoff + idx * 8 + 4) & 0x0fff_ffff;
    }
}

/// VFS `readdir` for ext4 (supports inline, linear, and HTree directories).
pub fn readdir(sb: &Ext4Sb, dir: &Ext4Inode, ctx: &mut DirCtx) -> ModResult<()> {
    if dir.has_inline_data() {
        return readdir_inline(sb, dir, ctx);
    }
    let bs = sb.disk.block_size as usize;
    let bs64 = u64::from(sb.disk.block_size);
    let dir_size = dir.size;
    let has_ft = sb.disk.has_filetype();
    let mut pos = ctx.pos();
    let mut blk = hk_mod::try_vec(bs, 0u8)?;

    while pos < dir_size {
        let lblk = pos / bs64;
        let blk_off = (pos % bs64) as usize;
        let Some(pblk) = extents::map_block_ro(sb, dir, lblk)? else {
            pos = (lblk + 1) * bs64;
            ctx.set_pos(pos);
            continue;
        };
        sb.bread(pblk)?.read_data(0, &mut blk);
        if !dir.is_indexed_dir() || lblk > 0 {
            verify_dir_block(sb, dir, &blk)?;
        }

        let mut off = blk_off;
        // Skip internal HTree index blocks (fake entry `ino == 0 && rec_len == block_size`).
        if dir.is_indexed_dir()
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

fn readdir_inline(sb: &Ext4Sb, dir: &Ext4Inode, ctx: &mut DirCtx) -> ModResult<()> {
    let bs = sb.disk.block_size as usize;
    let has_ft = sb.disk.has_filetype();
    let mut pos = ctx.pos();

    if pos == 0 {
        if !ctx.emit_at(0, u64::from(dir.ino), 4, b".") {
            return Ok(());
        }
        pos = 1;
        ctx.set_pos(pos);
    }
    if pos == 1 {
        let parent = u64::from(le32(&dir.i_block, 0));
        if !ctx.emit_at(1, parent, 4, b"..") {
            return Ok(());
        }
        pos = 4;
        ctx.set_pos(pos);
    }

    // Entries inside `i_block[4..inline_end]` at logical pos `4..60`.
    let inline_end = (dir.size as usize).min(60);
    if pos < inline_end as u64 {
        let mut off = (pos as usize).max(4);
        while off + 8 <= inline_end {
            let ino = le32(&dir.i_block, off);
            let rec_len = decode_rec_len(le16(&dir.i_block, off + 4), bs);
            let name_len = if has_ft {
                usize::from(dir.i_block[off + 6])
            } else {
                usize::from(le16(&dir.i_block, off + 6))
            };
            let ftype = if has_ft {
                ft::to_dt(dir.i_block[off + 7])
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
                let name = &dir.i_block[off + 8..off + 8 + name_len];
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

    // Overflow entries inside `system.data` xattr at logical pos `60..`.
    if let Some(extra) = xattr::find_raw_xattr(sb, dir, xattr::EXT4_XATTR_INDEX_SYSTEM, b"data")? {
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

    // Round 1 (K = 0)
    round!(f, a, b, c, d, inp[0], 3);
    round!(f, d, a, b, c, inp[1], 7);
    round!(f, c, d, a, b, inp[2], 11);
    round!(f, b, c, d, a, inp[3], 19);
    round!(f, a, b, c, d, inp[4], 3);
    round!(f, d, a, b, c, inp[5], 7);
    round!(f, c, d, a, b, inp[6], 11);
    round!(f, b, c, d, a, inp[7], 19);

    // Round 2 (K = 0x5A827999)
    const K2: u32 = 0x5a82_7999;
    round!(g, a, b, c, d, inp[1].wrapping_add(K2), 3);
    round!(g, d, a, b, c, inp[3].wrapping_add(K2), 5);
    round!(g, c, d, a, b, inp[5].wrapping_add(K2), 9);
    round!(g, b, c, d, a, inp[7].wrapping_add(K2), 13);
    round!(g, a, b, c, d, inp[0].wrapping_add(K2), 3);
    round!(g, d, a, b, c, inp[2].wrapping_add(K2), 5);
    round!(g, c, d, a, b, inp[4].wrapping_add(K2), 9);
    round!(g, b, c, d, a, inp[6].wrapping_add(K2), 13);

    // Round 3 (K = 0x6ED9EBA1)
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
