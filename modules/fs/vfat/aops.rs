//! vfat block mapping & write-failure hooks (`fat_get_block`, `fat_get_block_bmap`,
//! `fat_write_failed`), plugged into `hk-kernel`'s generic `ModuleFs` `Aops` + `fs::direct_io`.

use core::sync::atomic::Ordering;

use hk_mod::blk::MapBh;
use hk_mod::err::{EIO, ModResult};
use hk_mod::fs::{Inode, Sb};
use hk_mod::printkln;

use super::fatent::{fat_alloc_clusters, fat_free_clusters};
use super::{VfatSbData, cache, fat_chain_add, fat_truncate_blocks, msdos_sb_of, with_vi};

/// Add one cluster to the end of the file's chain (Linux `fat_add_cluster`).
pub fn fat_add_cluster(sbi: &VfatSbData, inode: Inode) -> ModResult<()> {
    let mut cluster = [0u32];
    fat_alloc_clusters(sbi, inode, &mut cluster)?;
    let r = fat_chain_add(sbi, inode, cluster[0], 1);
    if r.is_err() {
        let _ = fat_free_clusters(sbi, inode, cluster[0]);
    }
    r
}

fn fat_map_blocks(
    (sb, sb_data): (Sb, &VfatSbData),
    inode: Inode,
    iblock: u64,
    max_blocks: &mut u64,
    bh: MapBh,
    create: bool,
) -> ModResult<()> {
    let (phys, mapped) = cache::fat_bmap(sb_data, inode, iblock, create, false)?;
    if phys != 0 {
        bh.map(sb, phys, false)?;
        *max_blocks = (*max_blocks).min(mapped);
        return Ok(());
    }
    if !create {
        return Ok(());
    }
    let bits = sb_data.bytes_per_sector.trailing_zeros();
    let (mmu_private, clusters, i_pos) = with_vi(inode, |v| {
        let d = v.d.lock();
        (v.mmu_private.load(Ordering::Relaxed), d.clusters, d.i_pos)
    })?;
    if iblock != mmu_private >> bits {
        printkln!("FAT-fs: corrupted file size (i_pos {i_pos}, {mmu_private})");
        return Err(EIO);
    }
    let spc = u64::from(sb_data.sectors_per_cluster);
    let last_block = u64::from(clusters) * spc;
    let offset = iblock & (spc - 1);
    if offset == 0 && iblock >= last_block {
        fat_add_cluster(sb_data, inode)?;
    }
    *max_blocks = (*max_blocks).min(spc - offset);
    with_vi(inode, |v| {
        v.mmu_private
            .fetch_add(*max_blocks << bits, Ordering::Relaxed)
    })?;
    let (phys, mapped) = cache::fat_bmap(sb_data, inode, iblock, create, false)?;
    if phys == 0 {
        printkln!("FAT-fs: invalid FAT chain (i_pos {i_pos}, last_block {last_block})");
        return Err(EIO);
    }
    debug_assert_eq!(*max_blocks, mapped);
    bh.map(sb, phys, true)
}

/// The file's `get_block` (Linux `fat_get_block`).
pub fn fat_get_block(inode: Inode, iblock: u64, bh: MapBh, create: bool) -> ModResult<()> {
    let bits = inode.blkbits();
    let mut max_blocks = (bh.size() >> bits) as u64;
    let sb = inode.sb();
    let sbi = msdos_sb_of(inode);
    fat_map_blocks((sb, sbi), inode, iblock, &mut max_blocks, bh, create)?;
    bh.set_size((max_blocks << bits) as usize);
    Ok(())
}

/// The file's `get_block` for `bmap` (Linux `fat_get_block_bmap`).
pub fn fat_get_block_bmap(inode: Inode, iblock: u64, bh: MapBh) -> ModResult<()> {
    let sb = inode.sb();
    let bits = inode.blkbits();
    let mut max_blocks = (bh.size() >> bits) as u64;
    let (bmap, mapped) = cache::fat_bmap(msdos_sb_of(inode), inode, iblock, false, true)?;
    if bmap != 0 {
        bh.map(sb, bmap, false)?;
        max_blocks = max_blocks.min(mapped);
    }
    bh.set_size((max_blocks << bits) as usize);
    Ok(())
}

/// A write to `to` that failed or came up short past the size (Linux `fat_write_failed`).
pub fn fat_write_failed(inode: Inode, to: u64) {
    if to <= inode.size() {
        return;
    }
    inode.dio_wait();
    inode.truncate_pagecache(inode.size());
    let _ = fat_truncate_blocks(inode, inode.size());
}

/// Zero the file from `from` to the end of its block (Linux `fat_block_truncate_page`).
pub fn fat_block_truncate_page(inode: Inode, from: u64) -> ModResult<()> {
    inode.block_truncate_page(from)
}
