//! ext4 block & inode allocators, superblock/GDT writeback, and metadata
//! journaling (`metadata_csum` + `UNINIT` group handling, Linux `balloc.c` / `ialloc.c`).

use hk_mod::err::{EFSCORRUPTED, ENOSPC, ModResult};
use hk_mod::fs::Sb;
use hk_mod::sync::current_time;

use crate::crc32c;
use crate::jbd2_ffi::TxHandle;
use crate::ondisk::{bg_flags, compat, has_superblock_backup};
use crate::{Ext4Sb, SbState};

/// Write modified block `blk_nr` (`data` bytes) into buffer cache and log to `tx` (if any).
pub fn write_meta_block(
    esb: &Ext4Sb,
    blk_nr: u64,
    data: &[u8],
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    let bh = esb.bdev.getblk(blk_nr, esb.block_size)?;
    bh.write_data(0, data);
    bh.set_uptodate();
    bh.mark_dirty();
    if let Some(h) = tx {
        h.dirty_metadata(blk_nr, data)?;
    }
    Ok(())
}

/// Persist the primary ext4 superblock at byte offset 1024 (block 0 for 4 KiB/2 KiB,
/// block 1 for 1 KiB).
pub fn write_superblock_locked(
    esb: &Ext4Sb,
    st: &mut SbState,
    clean: bool,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    let now = current_time().sec.max(0) as u32;
    let bs = esb.block_size as usize;
    if bs == 1024 {
        let enc = st.disk.encode(now, clean);
        write_meta_block(esb, 1, enc, tx)?;
    } else {
        let mut blk = hk_mod::try_vec(bs, 0u8)?;
        esb.bread(0)?.read_data(0, &mut blk);
        let enc = st.disk.encode(now, clean);
        blk[1024..2048].copy_from_slice(enc);
        write_meta_block(esb, 0, &blk, tx)?;
    }
    Ok(())
}

/// Persist block group `group`'s descriptor into its GDT block and update superblock.
pub fn write_group_desc_locked(
    esb: &Ext4Sb,
    st: &mut SbState,
    group: u32,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    let (gdt_blk, off) = st.disk.group_desc_block(u64::from(group));
    let dsz = usize::from(st.disk.desc_size);
    let mut gdt_bytes = [0u8; 64];
    {
        let gd = st.groups.get_mut(group as usize).ok_or(EFSCORRUPTED)?;
        gdt_bytes[..dsz].copy_from_slice(gd.encode(&st.disk, group));
    }
    let bs = esb.block_size as usize;
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    esb.bread(gdt_blk)?.read_data(0, &mut blk);
    blk[off..off + dsz].copy_from_slice(&gdt_bytes[..dsz]);
    write_meta_block(esb, gdt_blk, &blk, tx)?;
    write_superblock_locked(esb, st, false, tx)
}

/// Number of filesystem blocks belonging to block group `group`.
fn group_block_count(st: &SbState, group: u32) -> u32 {
    let first = u64::from(st.disk.first_data_block)
        + u64::from(group) * u64::from(st.disk.blocks_per_group);
    let rem = st.disk.blocks_count.saturating_sub(first);
    rem.min(u64::from(st.disk.blocks_per_group)) as u32
}

/// Initialize an uninitialized block bitmap (`EXT4_BG_BLOCK_UNINIT`) for `group`.
fn init_block_bitmap(esb: &Ext4Sb, st: &mut SbState, group: u32, bmp: &mut [u8]) {
    bmp.fill(0);
    let nblks = group_block_count(st, group) as usize;
    let total_bits = bmp.len() * 8;
    // Mark padding bits past `nblks` as used (standard ext4 invariant).
    for bit in nblks..total_bits {
        bmp[bit / 8] |= 1 << (bit % 8);
    }
    let g_start = u64::from(st.disk.first_data_block)
        + u64::from(group) * u64::from(st.disk.blocks_per_group);
    let mark_if_in_group = |bmp: &mut [u8], blk: u64| {
        if blk >= g_start && blk < g_start + nblks as u64 {
            let rel = (blk - g_start) as usize;
            bmp[rel / 8] |= 1 << (rel % 8);
        }
    };
    if has_superblock_backup(&st.disk, u64::from(group)) {
        mark_if_in_group(bmp, g_start);
        // Reserve GDT blocks (plus `s_reserved_gdt_blocks` when RESIZE_INODE is set).
        let desc_per_blk = u64::from(st.disk.block_size) / u64::from(st.disk.desc_size);
        let gdt_blks = st.disk.groups_count.div_ceil(desc_per_blk);
        let res_gdt = if st.disk.feature_compat & compat::RESIZE_INODE != 0 {
            u64::from(st.disk.reserved_gdt_blocks)
        } else {
            0
        };
        for k in 1..=(gdt_blks.saturating_add(res_gdt)) {
            mark_if_in_group(bmp, g_start + k);
        }
    }
    let gd = st.groups[group as usize];
    mark_if_in_group(bmp, gd.block_bitmap);
    mark_if_in_group(bmp, gd.inode_bitmap);
    let itbl_blks = (u64::from(st.disk.inodes_per_group) * u64::from(st.disk.inode_size))
        .div_ceil(u64::from(esb.block_size));
    for k in 0..itbl_blks {
        mark_if_in_group(bmp, gd.inode_table + k);
    }
    st.groups[group as usize].flags &= !bg_flags::BLOCK_UNINIT;
}

/// Allocate 1 free physical data/metadata block near `goal_group`.
pub fn alloc_block(esb: &Ext4Sb, goal_group: u32, tx: Option<&TxHandle>) -> ModResult<u64> {
    let mut st = esb.state.lock();
    let ngroups = st.groups.len();
    if ngroups == 0 || st.disk.free_blocks_count == 0 {
        return Err(ENOSPC);
    }
    let bs = esb.block_size as usize;
    let mut bmp = hk_mod::try_vec(bs, 0u8)?;

    for step in 0..ngroups {
        let g = ((goal_group as usize + step) % ngroups) as u32;
        if st.groups[g as usize].free_blocks_count == 0 {
            continue;
        }
        let bmp_blk = st.groups[g as usize].block_bitmap;
        if st.groups[g as usize].flags & bg_flags::BLOCK_UNINIT != 0 {
            init_block_bitmap(esb, &mut st, g, &mut bmp);
        } else {
            esb.bread(bmp_blk)?.read_data(0, &mut bmp);
        }

        let nblks = group_block_count(&st, g) as usize;
        let mut found: Option<usize> = None;
        for (byte_i, &v) in bmp.iter().enumerate().take(nblks.div_ceil(8)) {
            if v != 0xff {
                let bit = (!v).trailing_zeros() as usize;
                let idx = byte_i * 8 + bit;
                if idx < nblks {
                    found = Some(idx);
                    break;
                }
            }
        }
        let Some(rel) = found else {
            continue;
        };

        bmp[rel / 8] |= 1 << (rel % 8);
        write_meta_block(esb, bmp_blk, &bmp, tx)?;

        if st.disk.has_metadata_csum() {
            let c = crc32c::bitmap_csum(st.disk.csum_seed, &bmp, st.disk.blocks_per_group);
            st.groups[g as usize].block_bitmap_csum = c;
        }
        st.groups[g as usize].free_blocks_count =
            st.groups[g as usize].free_blocks_count.saturating_sub(1);
        st.disk.free_blocks_count = st.disk.free_blocks_count.saturating_sub(1);
        write_group_desc_locked(esb, &mut st, g, tx)?;

        let pblk = u64::from(st.disk.first_data_block)
            + u64::from(g) * u64::from(st.disk.blocks_per_group)
            + rel as u64;
        return Ok(pblk);
    }

    Err(ENOSPC)
}

/// Free `count` contiguous physical blocks starting at `start`.
pub fn free_blocks(
    esb: &Ext4Sb,
    sb: Sb,
    start: u64,
    count: u64,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    if count == 0 {
        return Ok(());
    }
    sb.clean_bdev_aliases(start, count);
    let mut st = esb.state.lock();
    let bs = esb.block_size as usize;
    let first_data = u64::from(st.disk.first_data_block);
    let bpg = u64::from(st.disk.blocks_per_group);
    let mut bmp = hk_mod::try_vec(bs, 0u8)?;

    let mut cur = start;
    let end = start.saturating_add(count);
    while cur < end {
        if cur < first_data || cur >= st.disk.blocks_count {
            return Err(EFSCORRUPTED);
        }
        let g = ((cur - first_data) / bpg) as u32;
        let rel_start = ((cur - first_data) % bpg) as usize;
        let nblks = group_block_count(&st, g) as usize;
        let run = ((end - cur) as usize).min(nblks.saturating_sub(rel_start));
        if run == 0 {
            break;
        }
        let bmp_blk = st.groups[g as usize].block_bitmap;
        esb.bread(bmp_blk)?.read_data(0, &mut bmp);

        let mut freed = 0u32;
        for r in rel_start..rel_start + run {
            let mask = 1u8 << (r % 8);
            if bmp[r / 8] & mask != 0 {
                bmp[r / 8] &= !mask;
                freed += 1;
            }
        }
        if freed > 0 {
            write_meta_block(esb, bmp_blk, &bmp, tx)?;
            if st.disk.has_metadata_csum() {
                let c = crc32c::bitmap_csum(st.disk.csum_seed, &bmp, st.disk.blocks_per_group);
                st.groups[g as usize].block_bitmap_csum = c;
            }
            st.groups[g as usize].free_blocks_count = st.groups[g as usize]
                .free_blocks_count
                .saturating_add(freed);
            st.disk.free_blocks_count = st.disk.free_blocks_count.saturating_add(u64::from(freed));
            write_group_desc_locked(esb, &mut st, g, tx)?;
        }
        cur += run as u64;
    }
    Ok(())
}

/// Zero any unzeroed inode table blocks for group `g` up to inode index `rel_idx`.
fn ensure_itable_zeroed(
    esb: &Ext4Sb,
    st: &mut SbState,
    g: u32,
    rel_idx: u32,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    let ipg = st.disk.inodes_per_group;
    let gd = &mut st.groups[g as usize];
    let used_limit = ipg.saturating_sub(gd.itable_unused);
    if rel_idx < used_limit {
        return Ok(());
    }
    let isz = u64::from(st.disk.inode_size);
    let bs = u64::from(esb.block_size);
    let inodes_per_blk = (bs / isz).max(1) as u32;
    let need_used = ((rel_idx / inodes_per_blk) + 1) * inodes_per_blk;
    let new_unused = ipg.saturating_sub(need_used);
    if gd.flags & bg_flags::INODE_ZEROED == 0 {
        let first_blk = used_limit / inodes_per_blk;
        let last_blk = rel_idx / inodes_per_blk;
        let zeros = hk_mod::try_vec(esb.block_size as usize, 0u8)?;
        let itbl = gd.inode_table;
        for b in first_blk..=last_blk {
            write_meta_block(esb, itbl + u64::from(b), &zeros, tx)?;
        }
    }
    st.groups[g as usize].itable_unused = new_unused;
    Ok(())
}

/// Allocate 1 free inode near `goal_group`, returning its 1-based inode number.
pub fn alloc_inode(
    esb: &Ext4Sb,
    goal_group: u32,
    is_dir: bool,
    tx: Option<&TxHandle>,
) -> ModResult<u32> {
    let mut st = esb.state.lock();
    let ngroups = st.groups.len();
    if ngroups == 0 || st.disk.free_inodes_count == 0 {
        return Err(ENOSPC);
    }
    let bs = esb.block_size as usize;
    let ipg = st.disk.inodes_per_group as usize;
    let first_ino = st.disk.first_ino.max(11);
    let mut bmp = hk_mod::try_vec(bs, 0u8)?;

    for step in 0..ngroups {
        let g = ((goal_group as usize + step) % ngroups) as u32;
        if st.groups[g as usize].free_inodes_count == 0 {
            continue;
        }
        let bmp_blk = st.groups[g as usize].inode_bitmap;
        if st.groups[g as usize].flags & bg_flags::INODE_UNINIT != 0 {
            bmp.fill(0);
            for bit in ipg..(bs * 8) {
                bmp[bit / 8] |= 1 << (bit % 8);
            }
            st.groups[g as usize].flags &= !bg_flags::INODE_UNINIT;
        } else {
            esb.bread(bmp_blk)?.read_data(0, &mut bmp);
        }

        let start_idx = if g == 0 { (first_ino - 1) as usize } else { 0 };
        let mut found: Option<usize> = None;
        for idx in start_idx..ipg {
            if bmp[idx / 8] & (1 << (idx % 8)) == 0 {
                found = Some(idx);
                break;
            }
        }
        let Some(rel) = found else {
            continue;
        };

        ensure_itable_zeroed(esb, &mut st, g, rel as u32, tx)?;

        bmp[rel / 8] |= 1 << (rel % 8);
        write_meta_block(esb, bmp_blk, &bmp, tx)?;

        if st.disk.has_metadata_csum() {
            let c = crc32c::bitmap_csum(st.disk.csum_seed, &bmp, st.disk.inodes_per_group);
            st.groups[g as usize].inode_bitmap_csum = c;
        }
        st.groups[g as usize].free_inodes_count =
            st.groups[g as usize].free_inodes_count.saturating_sub(1);
        if is_dir {
            st.groups[g as usize].used_dirs_count =
                st.groups[g as usize].used_dirs_count.saturating_add(1);
        }
        st.disk.free_inodes_count = st.disk.free_inodes_count.saturating_sub(1);
        write_group_desc_locked(esb, &mut st, g, tx)?;

        let ino = g * st.disk.inodes_per_group + (rel as u32) + 1;
        return Ok(ino);
    }

    Err(ENOSPC)
}

/// Free inode `ino` back into its group's inode bitmap.
pub fn free_inode(esb: &Ext4Sb, ino: u32, is_dir: bool, tx: Option<&TxHandle>) -> ModResult<()> {
    let mut st = esb.state.lock();
    if ino == 0 || ino > st.disk.inodes_count {
        return Err(EFSCORRUPTED);
    }
    let g = (ino - 1) / st.disk.inodes_per_group;
    let rel = ((ino - 1) % st.disk.inodes_per_group) as usize;
    let bmp_blk = st.groups[g as usize].inode_bitmap;
    let mut bmp = hk_mod::try_vec(esb.block_size as usize, 0u8)?;
    esb.bread(bmp_blk)?.read_data(0, &mut bmp);

    let mask = 1u8 << (rel % 8);
    if bmp[rel / 8] & mask != 0 {
        bmp[rel / 8] &= !mask;
        write_meta_block(esb, bmp_blk, &bmp, tx)?;
        if st.disk.has_metadata_csum() {
            let c = crc32c::bitmap_csum(st.disk.csum_seed, &bmp, st.disk.inodes_per_group);
            st.groups[g as usize].inode_bitmap_csum = c;
        }
        st.groups[g as usize].free_inodes_count =
            st.groups[g as usize].free_inodes_count.saturating_add(1);
        if is_dir {
            st.groups[g as usize].used_dirs_count =
                st.groups[g as usize].used_dirs_count.saturating_sub(1);
        }
        st.disk.free_inodes_count = st.disk.free_inodes_count.saturating_add(1);
        write_group_desc_locked(esb, &mut st, g, tx)?;
    }
    Ok(())
}
