//! ext4 extended attributes (`EXT4_XATTR_MAGIC`) and inline data (`system.data`)
//! reader & writer (Linux `fs/ext4/xattr.c`, `fs/ext4/inline.c`).

extern crate alloc;

use alloc::vec::Vec;

use hk_mod::err::{
    EEXIST, EFSCORRUPTED, EINVAL, ENODATA, ENOMEM, ENOSPC, EOPNOTSUPP, ERANGE, ModResult,
};
use hk_mod::fs::Sb;

use crate::balloc::{self, write_meta_block};
use crate::crc32c;
use crate::jbd2_ffi::TxHandle;
use crate::ondisk::{le16, le32, put_le16, put_le32};
use crate::{Ext4Sb, InodeMeta};

pub const EXT4_XATTR_MAGIC: u32 = 0xea02_0000;
pub const EXT4_XATTR_INDEX_SYSTEM: u8 = 7;

const XATTR_CREATE: u32 = 1;
const XATTR_REPLACE: u32 = 2;

/// Map ext4 `e_name_index` to its namespace prefix (Linux `ext4_xattr_handler_map`).
pub fn index_prefix(idx: u8) -> Option<&'static [u8]> {
    match idx {
        1 => Some(b"user."),
        2 => Some(b"system.posix_acl_access"),
        3 => Some(b"system.posix_acl_default"),
        4 => Some(b"trusted."),
        6 => Some(b"security."),
        7 => Some(b"system."),
        8 => Some(b"system.richacl"),
        _ => None,
    }
}

/// Split a full xattr name (e.g. `b"user.foo"`) into `(e_name_index, suffix)`.
pub fn split_name(full: &[u8]) -> Option<(u8, &[u8])> {
    if let Some(s) = full.strip_prefix(b"user.") {
        return Some((1, s));
    }
    if full == b"system.posix_acl_access" {
        return Some((2, b""));
    }
    if full == b"system.posix_acl_default" {
        return Some((3, b""));
    }
    if let Some(s) = full.strip_prefix(b"trusted.") {
        return Some((4, s));
    }
    if let Some(s) = full.strip_prefix(b"security.") {
        return Some((6, s));
    }
    if full == b"system.richacl" {
        return Some((8, b""));
    }
    if let Some(s) = full.strip_prefix(b"system.") {
        return Some((7, s));
    }
    None
}

/// Walk entries in one xattr region (`entries` starts at the first `ext4_xattr_entry`,
/// `val_base` is the slice relative to which `e_value_offs` is measured).
fn walk_region<F>(entries: &[u8], val_base: &[u8], mut cb: F) -> ModResult<()>
where
    F: FnMut(u8, &[u8], &[u8]) -> ModResult<bool>,
{
    let mut off = 0usize;
    while off + 4 <= entries.len() {
        if le32(entries, off) == 0 {
            break;
        }
        if off + 16 > entries.len() {
            return Err(EFSCORRUPTED);
        }
        let name_len = usize::from(entries[off]);
        let name_idx = entries[off + 1];
        let val_offs = usize::from(le16(entries, off + 2));
        let val_inum = le32(entries, off + 4);
        let val_size = le32(entries, off + 8) as usize;
        let entry_len = (16 + name_len).next_multiple_of(4);
        if off + entry_len > entries.len() {
            return Err(EFSCORRUPTED);
        }
        let name = &entries[off + 16..off + 16 + name_len];
        if val_inum != 0 {
            if !cb(name_idx, name, &[])? {
                return Ok(());
            }
        } else {
            let vend = val_offs.checked_add(val_size).ok_or(EFSCORRUPTED)?;
            if vend > val_base.len() {
                return Err(EFSCORRUPTED);
            }
            if !cb(name_idx, name, &val_base[val_offs..vend])? {
                return Ok(());
            }
        }
        off += entry_len;
    }
    Ok(())
}

/// Read the raw external xattr block (`i_file_acl`), verifying magic and `metadata_csum`.
fn read_ext_block(esb: &Ext4Sb, block_nr: u64) -> ModResult<Vec<u8>> {
    if block_nr >= esb.blocks_count {
        return Err(EFSCORRUPTED);
    }
    let bh = esb.bread(block_nr)?;
    let bs = esb.block_size as usize;
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    bh.read_data(0, &mut blk);
    if blk.len() < 32 || le32(&blk, 0) != EXT4_XATTR_MAGIC {
        return Err(EFSCORRUPTED);
    }
    if esb.has_metadata_csum {
        let stored = le32(&blk, 0x10);
        let calc = crc32c::xattr_block_csum(esb.csum_seed, block_nr, &blk);
        if stored != calc {
            return Err(EFSCORRUPTED);
        }
    }
    Ok(blk)
}

/// Look up xattr `(target_idx, target_suffix)` in both in-inode and external xattr regions.
pub fn find_raw_xattr_locked(
    esb: &Ext4Sb,
    meta: &InodeMeta,
    target_idx: u8,
    target_suffix: &[u8],
) -> ModResult<Option<Vec<u8>>> {
    if meta.ibody_xattr.len() >= 4 && le32(&meta.ibody_xattr, 0) == EXT4_XATTR_MAGIC {
        let body = &meta.ibody_xattr[4..];
        let mut found: Option<Vec<u8>> = None;
        walk_region(body, body, |idx, name, val| {
            if idx == target_idx && name == target_suffix {
                found = Some(hk_mod::try_to_vec(val)?);
                return Ok(false);
            }
            Ok(true)
        })?;
        if found.is_some() {
            return Ok(found);
        }
    }

    if meta.file_acl != 0 {
        let blk = read_ext_block(esb, meta.file_acl)?;
        let mut found: Option<Vec<u8>> = None;
        walk_region(&blk[32..], &blk, |idx, name, val| {
            if idx == target_idx && name == target_suffix {
                found = Some(hk_mod::try_to_vec(val)?);
                return Ok(false);
            }
            Ok(true)
        })?;
        if found.is_some() {
            return Ok(found);
        }
    }

    Ok(None)
}

/// VFS `getxattr` implementation for ext4.
pub fn getxattr(esb: &Ext4Sb, meta: &InodeMeta, name: &[u8], dst: &mut [u8]) -> ModResult<usize> {
    let Some((idx, suffix)) = split_name(name) else {
        return Err(EOPNOTSUPP);
    };
    if idx == EXT4_XATTR_INDEX_SYSTEM {
        return Err(EOPNOTSUPP);
    }
    let Some(val) = find_raw_xattr_locked(esb, meta, idx, suffix)? else {
        return Err(ENODATA);
    };
    if dst.is_empty() {
        return Ok(val.len());
    }
    if dst.len() < val.len() {
        return Err(ERANGE);
    }
    dst[..val.len()].copy_from_slice(&val);
    Ok(val.len())
}

/// VFS `listxattr` implementation for ext4.
pub fn listxattr(esb: &Ext4Sb, meta: &InodeMeta, dst: &mut [u8]) -> ModResult<usize> {
    let mut out = Vec::new();
    let mut emit = |idx: u8, name: &[u8]| -> ModResult<bool> {
        if idx == EXT4_XATTR_INDEX_SYSTEM && name == b"data" {
            return Ok(true);
        }
        let Some(prefix) = index_prefix(idx) else {
            return Ok(true);
        };
        let need = prefix.len() + name.len() + 1;
        out.try_reserve(need).map_err(|_| ENOMEM)?;
        out.extend_from_slice(prefix);
        out.extend_from_slice(name);
        out.push(0);
        Ok(true)
    };

    if meta.ibody_xattr.len() >= 4 && le32(&meta.ibody_xattr, 0) == EXT4_XATTR_MAGIC {
        let body = &meta.ibody_xattr[4..];
        walk_region(body, body, |idx, name, _| emit(idx, name))?;
    }
    if meta.file_acl != 0 {
        let blk = read_ext_block(esb, meta.file_acl)?;
        walk_region(&blk[32..], &blk, |idx, name, _| emit(idx, name))?;
    }

    if dst.is_empty() {
        return Ok(out.len());
    }
    if dst.len() < out.len() {
        return Err(ERANGE);
    }
    dst[..out.len()].copy_from_slice(&out);
    Ok(out.len())
}

/// Assemble the inline data bytes of an `EXT4_INLINE_DATA_FL` inode (`i_block[0..60]`
/// concatenated with optional `system.data` xattr value).
pub fn read_inline_bytes_locked(esb: &Ext4Sb, meta: &InodeMeta) -> ModResult<Vec<u8>> {
    let extra = find_raw_xattr_locked(esb, meta, EXT4_XATTR_INDEX_SYSTEM, b"data")?;
    let total = 60 + extra.as_ref().map_or(0, Vec::len);
    let mut buf = Vec::new();
    buf.try_reserve_exact(total).map_err(|_| ENOMEM)?;
    buf.extend_from_slice(&meta.i_block);
    if let Some(ex) = extra {
        buf.extend_from_slice(&ex);
    }
    Ok(buf)
}

// ============================================================================
// Extended attribute serialization & mutation (`setxattr`, `removexattr`)
// ============================================================================

struct RawEntry {
    idx: u8,
    name: Vec<u8>,
    val: Vec<u8>,
}

fn decode_entries(entries: &[u8], val_base: &[u8]) -> ModResult<Vec<RawEntry>> {
    let mut list = Vec::new();
    walk_region(entries, val_base, |idx, name, val| {
        list.try_reserve(1).map_err(|_| ENOMEM)?;
        list.push(RawEntry {
            idx,
            name: hk_mod::try_to_vec(name)?,
            val: hk_mod::try_to_vec(val)?,
        });
        Ok(true)
    })?;
    Ok(list)
}

/// Linux `ext4_xattr_hash_entry` for external xattr block entries.
fn xattr_entry_hash(name: &[u8], val: &[u8]) -> u32 {
    let mut hash = 0u32;
    for &b in name {
        hash = (hash << 5) ^ (hash >> 27) ^ u32::from(b);
    }
    for chunk in val.chunks(4) {
        let mut w = [0u8; 4];
        w[..chunk.len()].copy_from_slice(chunk);
        hash = (hash << 16) ^ (hash >> 16) ^ u32::from_le_bytes(w);
    }
    hash
}

/// Pack `entries` into `buf` (at `hdr_len` offset for entries, values growing down from `buf.len()`).
/// Returns `Ok(true)` if all entries fit, `Ok(false)` if insufficient space.
fn pack_region(
    entries: &[RawEntry],
    buf: &mut [u8],
    hdr_len: usize,
    val_base_off: usize,
    compute_hashes: bool,
) -> ModResult<bool> {
    if entries.is_empty() {
        buf.fill(0);
        return Ok(true);
    }
    // Check total space needed: header + entries + 4B NUL terminator + 4B-aligned values.
    let mut ent_bytes = hdr_len + 4;
    let mut val_bytes = 0usize;
    for e in entries {
        ent_bytes += (16 + e.name.len()).next_multiple_of(4);
        val_bytes += e.val.len().next_multiple_of(4);
    }
    if ent_bytes + val_bytes > buf.len() {
        return Ok(false);
    }
    buf.fill(0);
    let mut ent_off = hdr_len;
    let mut val_cursor = buf.len();
    for e in entries {
        let vpad = e.val.len().next_multiple_of(4);
        let voff = if e.val.is_empty() {
            0
        } else {
            val_cursor -= vpad;
            buf[val_cursor..val_cursor + e.val.len()].copy_from_slice(&e.val);
            val_cursor - val_base_off
        };
        buf[ent_off] = e.name.len() as u8;
        buf[ent_off + 1] = e.idx;
        put_le16(buf, ent_off + 2, voff as u16);
        put_le32(buf, ent_off + 4, 0); // e_value_inum
        put_le32(buf, ent_off + 8, e.val.len() as u32);
        let h = if compute_hashes {
            xattr_entry_hash(&e.name, &e.val)
        } else {
            0
        };
        put_le32(buf, ent_off + 12, h);
        buf[ent_off + 16..ent_off + 16 + e.name.len()].copy_from_slice(&e.name);
        ent_off += (16 + e.name.len()).next_multiple_of(4);
    }
    Ok(true)
}

/// Remove `system.data` from `meta.ibody_xattr` when converting inline data to blocks.
pub fn remove_system_data_locked(meta: &mut InodeMeta) {
    if meta.ibody_xattr.len() < 4 || le32(&meta.ibody_xattr, 0) != EXT4_XATTR_MAGIC {
        return;
    }
    let Ok(mut entries) = decode_entries(&meta.ibody_xattr[4..], &meta.ibody_xattr[4..]) else {
        return;
    };
    entries.retain(|e| !(e.idx == EXT4_XATTR_INDEX_SYSTEM && e.name == b"data"));
    if entries.is_empty() {
        meta.ibody_xattr.fill(0);
    } else {
        let len = meta.ibody_xattr.len();
        let Ok(mut new_buf) = hk_mod::try_vec(len, 0u8) else {
            return;
        };
        if pack_region(&entries, &mut new_buf, 4, 4, false).unwrap_or(false) {
            put_le32(&mut new_buf, 0, EXT4_XATTR_MAGIC);
            meta.ibody_xattr = new_buf;
        }
    }
}

/// Release one reference to an external xattr block (`i_file_acl`): decrements
/// `h_refcount` in place when shared (`h_refcount > 1`), or frees the block when
/// the last reference drops.
pub fn release_file_acl(esb: &Ext4Sb, sb: Sb, blk_nr: u64, tx: Option<&TxHandle>) -> ModResult<()> {
    if blk_nr == 0 {
        return Ok(());
    }
    let mut blk = read_ext_block(esb, blk_nr)?;
    let refcnt = le32(&blk, 4);
    if refcnt > 1 {
        put_le32(&mut blk, 4, refcnt - 1);
        if esb.has_metadata_csum {
            let c = crc32c::xattr_block_csum(esb.csum_seed, blk_nr, &blk);
            put_le32(&mut blk, 0x10, c);
        }
        write_meta_block(esb, blk_nr, &blk, tx)
    } else {
        balloc::free_blocks(esb, sb, blk_nr, 1, tx)
    }
}

/// VFS `setxattr` / `removexattr` (`val == None` removes the attribute).
#[expect(clippy::too_many_arguments)]
pub fn set_or_remove_xattr(
    esb: &Ext4Sb,
    sb: Sb,
    ino: u32,
    meta: &mut InodeMeta,
    name: &[u8],
    val: Option<&[u8]>,
    flags: u32,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    if flags & !(XATTR_CREATE | XATTR_REPLACE) != 0 {
        return Err(EINVAL);
    }
    let Some((idx, suffix)) = split_name(name) else {
        return Err(EOPNOTSUPP);
    };
    if idx == EXT4_XATTR_INDEX_SYSTEM || suffix.len() > 255 {
        return Err(EOPNOTSUPP);
    }

    // Collect existing entries from ibody and external block.
    let mut ibody_entries =
        if meta.ibody_xattr.len() >= 4 && le32(&meta.ibody_xattr, 0) == EXT4_XATTR_MAGIC {
            decode_entries(&meta.ibody_xattr[4..], &meta.ibody_xattr[4..])?
        } else {
            Vec::new()
        };
    let mut ext_entries = if meta.file_acl != 0 {
        let blk = read_ext_block(esb, meta.file_acl)?;
        decode_entries(&blk[32..], &blk)?
    } else {
        Vec::new()
    };

    let in_ibody = ibody_entries
        .iter()
        .position(|e| e.idx == idx && e.name == suffix);
    let in_ext = ext_entries
        .iter()
        .position(|e| e.idx == idx && e.name == suffix);
    let existed = in_ibody.is_some() || in_ext.is_some();

    match val {
        None => {
            if !existed {
                return Err(ENODATA);
            }
            if let Some(p) = in_ibody {
                ibody_entries.remove(p);
            }
            if let Some(p) = in_ext {
                ext_entries.remove(p);
            }
        }
        Some(v) => {
            if flags & XATTR_CREATE != 0 && existed {
                return Err(EEXIST);
            }
            if flags & XATTR_REPLACE != 0 && !existed {
                return Err(ENODATA);
            }
            if let Some(p) = in_ibody {
                ibody_entries.remove(p);
            }
            if let Some(p) = in_ext {
                ext_entries.remove(p);
            }
            let entry = RawEntry {
                idx,
                name: hk_mod::try_to_vec(suffix)?,
                val: hk_mod::try_to_vec(v)?,
            };
            // Try placing in ibody first if there is room; otherwise external block.
            ibody_entries.try_reserve(1).map_err(|_| ENOMEM)?;
            ibody_entries.push(entry);
            let mut test_ibody = hk_mod::try_vec(meta.ibody_xattr.len(), 0u8)?;
            let fits_ibody = meta.ibody_xattr.len() >= 24
                && pack_region(&ibody_entries, &mut test_ibody, 4, 4, false)?;
            if !fits_ibody {
                let moved = ibody_entries.pop().expect("just pushed");
                ext_entries.try_reserve(1).map_err(|_| ENOMEM)?;
                ext_entries.push(moved);
            }
        }
    }

    // Sort entries by (idx, name) with in-place insertion sort (zero stack scratch).
    let sort_entries = |v: &mut [RawEntry]| {
        for i in 1..v.len() {
            let mut j = i;
            while j > 0
                && (v[j].idx, v[j].name.as_slice()) < (v[j - 1].idx, v[j - 1].name.as_slice())
            {
                v.swap(j, j - 1);
                j -= 1;
            }
        }
    };
    sort_entries(&mut ibody_entries);
    sort_entries(&mut ext_entries);

    // Prepare packed ibody buffer BEFORE mutating `meta` so `ENOSPC`/`ENOMEM`
    // in external block packing/allocation leaves `meta` completely untouched.
    let new_ibody_opt = if ibody_entries.is_empty() {
        None
    } else {
        let mut new_ibody = hk_mod::try_vec(meta.ibody_xattr.len(), 0u8)?;
        if !pack_region(&ibody_entries, &mut new_ibody, 4, 4, false)? {
            return Err(ENOSPC);
        }
        put_le32(&mut new_ibody, 0, EXT4_XATTR_MAGIC);
        Some(new_ibody)
    };

    // Prepare external xattr block (copy-on-write if shared `h_refcount > 1`) before mutating `meta`.
    let sec_per_blk = u64::from(esb.block_size / 512);
    if ext_entries.is_empty() {
        let old = meta.file_acl;
        if old != 0 {
            release_file_acl(esb, sb, old, tx)?;
            meta.file_acl = 0;
            meta.blocks_512 = meta.blocks_512.saturating_sub(sec_per_blk);
        }
    } else {
        let bs = esb.block_size as usize;
        let mut blk = hk_mod::try_vec(bs, 0u8)?;
        if !pack_region(&ext_entries, &mut blk, 32, 0, true)? {
            return Err(ENOSPC);
        }
        let old = meta.file_acl;
        let old_shared = if old != 0 {
            let cur = read_ext_block(esb, old)?;
            le32(&cur, 4) > 1
        } else {
            false
        };
        let (target_blk, allocated_new) = if old != 0 && !old_shared {
            (old, false)
        } else {
            (balloc::alloc_block(esb, esb.inode_group(ino), tx)?, true)
        };
        put_le32(&mut blk, 0, EXT4_XATTR_MAGIC);
        put_le32(&mut blk, 4, 1); // h_refcount
        put_le32(&mut blk, 8, 1); // h_blocks
        let mut bhash = 0u32;
        for e in &ext_entries {
            let eh = xattr_entry_hash(&e.name, &e.val);
            bhash = (bhash << 16) ^ (bhash >> 16) ^ eh;
        }
        put_le32(&mut blk, 12, bhash);
        if esb.has_metadata_csum {
            let c = crc32c::xattr_block_csum(esb.csum_seed, target_blk, &blk);
            put_le32(&mut blk, 0x10, c);
        }
        if let Err(e) = write_meta_block(esb, target_blk, &blk, tx) {
            if allocated_new {
                let _ = balloc::free_blocks(esb, sb, target_blk, 1, tx);
            }
            return Err(e);
        }
        if old_shared {
            let _ = release_file_acl(esb, sb, old, tx);
        } else if allocated_new {
            meta.blocks_512 += sec_per_blk;
        }
        meta.file_acl = target_blk;
    }

    // Commit repacked ibody only after all fallible external block operations succeeded.
    match new_ibody_opt {
        Some(buf) => meta.ibody_xattr = buf,
        None => meta.ibody_xattr.fill(0),
    }

    Ok(())
}
