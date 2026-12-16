//! ext4 extended attributes (`EXT4_XATTR_MAGIC`) and inline data (`system.data`)
//! reader (Linux `fs/ext4/xattr.c`, `fs/ext4/inline.c`).

extern crate alloc;

use alloc::vec::Vec;

use hk_mod::err::{EFSCORRUPTED, ENODATA, ENOMEM, EOPNOTSUPP, ERANGE, ModResult};

use crate::crc32c;
use crate::ondisk::{le16, le32};
use crate::{Ext4Inode, Ext4Sb};

pub const EXT4_XATTR_MAGIC: u32 = 0xea02_0000;
pub const EXT4_XATTR_INDEX_SYSTEM: u8 = 7;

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
        // End of entries: 4 zero bytes (`IS_LAST_ENTRY`).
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
            // EA_INODE values not supported in RO v1; skip or report unsupported on match.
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
fn read_ext_block(sb: &Ext4Sb, block_nr: u64) -> ModResult<Vec<u8>> {
    if block_nr >= sb.disk.blocks_count {
        return Err(EFSCORRUPTED);
    }
    let bh = sb.bread(block_nr)?;
    let bs = sb.disk.block_size as usize;
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    bh.read_data(0, &mut blk);
    if blk.len() < 32 || le32(&blk, 0) != EXT4_XATTR_MAGIC {
        return Err(EFSCORRUPTED);
    }
    if sb.disk.has_metadata_csum() {
        let stored = le32(&blk, 0x10);
        let calc = crc32c::xattr_block_csum(sb.disk.csum_seed, block_nr, &blk);
        if stored != calc {
            return Err(EFSCORRUPTED);
        }
    }
    Ok(blk)
}

/// Look up xattr `(target_idx, target_suffix)` in both in-inode and external xattr regions.
pub fn find_raw_xattr(
    sb: &Ext4Sb,
    ino: &Ext4Inode,
    target_idx: u8,
    target_suffix: &[u8],
) -> ModResult<Option<Vec<u8>>> {
    // 1. In-inode xattrs (after `128 + extra_isize`).
    if ino.ibody_xattr.len() >= 4 && le32(&ino.ibody_xattr, 0) == EXT4_XATTR_MAGIC {
        let body = &ino.ibody_xattr[4..];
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

    // 2. External xattr block (`i_file_acl`).
    if ino.file_acl != 0 {
        let blk = read_ext_block(sb, ino.file_acl)?;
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
pub fn getxattr(sb: &Ext4Sb, ino: &Ext4Inode, name: &[u8], dst: &mut [u8]) -> ModResult<usize> {
    let Some((idx, suffix)) = split_name(name) else {
        return Err(EOPNOTSUPP);
    };
    // Internal `system.*` attributes (e.g. `system.data` backing inline_data) have no
    // VFS xattr handler on Linux ext4, so `getxattr` returns `-EOPNOTSUPP`.
    if idx == EXT4_XATTR_INDEX_SYSTEM {
        return Err(EOPNOTSUPP);
    }
    let Some(val) = find_raw_xattr(sb, ino, idx, suffix)? else {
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
pub fn listxattr(sb: &Ext4Sb, ino: &Ext4Inode, dst: &mut [u8]) -> ModResult<usize> {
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

    if ino.ibody_xattr.len() >= 4 && le32(&ino.ibody_xattr, 0) == EXT4_XATTR_MAGIC {
        let body = &ino.ibody_xattr[4..];
        walk_region(body, body, |idx, name, _| emit(idx, name))?;
    }
    if ino.file_acl != 0 {
        let blk = read_ext_block(sb, ino.file_acl)?;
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
pub fn read_inline_bytes(sb: &Ext4Sb, ino: &Ext4Inode) -> ModResult<Vec<u8>> {
    let extra = find_raw_xattr(sb, ino, EXT4_XATTR_INDEX_SYSTEM, b"data")?;
    let total = 60 + extra.as_ref().map_or(0, Vec::len);
    let mut buf = Vec::new();
    buf.try_reserve_exact(total).map_err(|_| ENOMEM)?;
    buf.extend_from_slice(&ino.i_block);
    if let Some(ex) = extra {
        buf.extend_from_slice(&ex);
    }
    Ok(buf)
}
