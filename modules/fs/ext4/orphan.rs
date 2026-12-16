//! ext4 orphan list (`s_last_orphan`) and `orphan_file` (`COMPAT_ORPHAN_FILE` /
//! `RO_COMPAT_ORPHAN_PRESENT`) recovery and runtime tracking (Linux `fs/ext4/orphan.c`).

use hk_mod::abi::{S_IFDIR, S_IFMT};
use hk_mod::err::ModResult;
use hk_mod::fs::Sb;
use hk_mod::sync::current_time;

use crate::balloc::{self, write_meta_block, write_superblock_locked};
use crate::crc32c;
use crate::extents;
use crate::jbd2_ffi::TxHandle;
use crate::ondisk::{InodeDisk, compat, le32, put_le32, ro_compat};
use crate::xattr;
use crate::{Ext4Inode, Ext4Sb, InodeMeta};

/// Clean up any unlinked orphan inodes left in `s_last_orphan` or `s_orphan_file_inum`
/// when mounting read-write (or remounting `ro -> rw`), matching Linux `ext4_orphan_cleanup`.
pub fn cleanup_orphans(esb: &Ext4Sb, sb: Sb) -> ModResult<()> {
    let (mut cur, has_orphan_file, orphan_file_ino) = {
        let st = esb.state.lock();
        let has_of = (st.disk.feature_compat & compat::ORPHAN_FILE != 0)
            && (st.disk.feature_ro_compat & ro_compat::ORPHAN_PRESENT != 0)
            && st.disk.orphan_file_inum != 0;
        (st.disk.last_orphan, has_of, st.disk.orphan_file_inum)
    };

    // 1. Walk `s_last_orphan` singly-linked list (each orphan's `i_dtime` holds next ino).
    let mut visited = 0u32;
    while cur != 0 && visited < 4096 {
        visited += 1;
        let next = match esb.read_raw_inode(cur) {
            Ok(raw) => {
                let parsed = {
                    let st = esb.state.lock();
                    InodeDisk::parse(&st.disk, cur, &raw)
                };
                match parsed {
                    Ok(disk) => {
                        let next_ino = disk.dtime;
                        if disk.nlink == 0 && disk.mode != 0 {
                            let _ = purge_orphan_inode(esb, sb, cur, &disk);
                        }
                        next_ino
                    }
                    Err(_) => 0,
                }
            }
            Err(_) => 0,
        };
        cur = next;
    }

    if visited > 0 {
        let tx = esb.start_tx()?;
        let mut st = esb.state.lock();
        st.disk.last_orphan = 0;
        write_superblock_locked(esb, &mut st, false, tx.as_ref())?;
        drop(st);
        if let Some(h) = tx {
            h.stop()?;
        }
    }

    // 2. Process `orphan_file` inode if `RO_COMPAT_ORPHAN_PRESENT` is set.
    if has_orphan_file {
        let _ = cleanup_orphan_file(esb, sb, orphan_file_ino);
    }
    Ok(())
}

fn cleanup_orphan_file(esb: &Ext4Sb, sb: Sb, orphan_ino: u32) -> ModResult<()> {
    let raw = esb.read_raw_inode(orphan_ino)?;
    let of_disk = {
        let st = esb.state.lock();
        InodeDisk::parse(&st.disk, orphan_ino, &raw)?
    };
    let bs = esb.block_size as usize;
    let nblks = of_disk.size.div_ceil(u64::from(esb.block_size));
    let mut blk = hk_mod::try_vec(bs, 0u8)?;

    let of_ei = Ext4Inode::from_disk_ro(orphan_ino, &of_disk)?;
    let tx = esb.start_tx()?;

    for lblk in 0..nblks {
        let Some(pblk) = extents::map_block_ro_meta(esb, &of_ei, lblk)? else {
            continue;
        };
        esb.bread(pblk)?.read_data(0, &mut blk);
        // Each block holds LE u32 inode numbers up to the 8-byte `ext4_orphan_block_tail`.
        let slots_end = bs.saturating_sub(8);
        let mut modified = false;
        for off in (0..slots_end).step_by(4) {
            let ino = le32(&blk, off);
            if ino == 0 {
                continue;
            }
            if let Ok(iraw) = esb.read_raw_inode(ino)
                && let Ok(idisk) = {
                    let st = esb.state.lock();
                    InodeDisk::parse(&st.disk, ino, &iraw)
                }
                && idisk.nlink == 0
                && idisk.mode != 0
            {
                let _ = purge_orphan_inode(esb, sb, ino, &idisk);
            }
            put_le32(&mut blk, off, 0);
            modified = true;
        }
        if modified {
            if esb.has_metadata_csum && bs >= 8 {
                let seed = crc32c::inode_seed(esb.csum_seed, orphan_ino, of_disk.generation);
                let c = crc32c::orphan_block_csum(seed, &blk);
                put_le32(&mut blk, bs - 4, c);
            }
            write_meta_block(esb, pblk, &blk, tx.as_ref())?;
        }
    }

    let mut st = esb.state.lock();
    st.disk.feature_ro_compat &= !ro_compat::ORPHAN_PRESENT;
    write_superblock_locked(esb, &mut st, false, tx.as_ref())?;
    drop(st);
    if let Some(h) = tx {
        h.stop()?;
    }
    Ok(())
}

/// Truncate all data/xattr blocks of an unlinked orphan inode and free its inode slot.
fn purge_orphan_inode(esb: &Ext4Sb, sb: Sb, ino: u32, disk: &InodeDisk) -> ModResult<()> {
    let tx = esb.start_tx()?;
    let mut meta = InodeMeta::from_disk(disk, alloc::vec::Vec::new());
    extents::truncate_blocks(esb, sb, ino, disk.generation, &mut meta, 0, tx.as_ref())?;
    if meta.file_acl != 0 {
        xattr::release_file_acl(esb, sb, meta.file_acl, tx.as_ref())?;
        meta.file_acl = 0;
    }
    let mut cleared = disk.clone();
    cleared.size = 0;
    cleared.blocks_512 = 0;
    cleared.file_acl = 0;
    cleared.i_block = meta.i_block;
    cleared.dtime = current_time().sec.max(0) as u32;
    esb.write_raw_inode_disk(ino, &cleared, &[], tx.as_ref())?;
    balloc::free_inode(esb, ino, (disk.mode & S_IFMT) == S_IFDIR, tx.as_ref())?;
    if let Some(h) = tx {
        h.stop()?;
    }
    Ok(())
}

/// Add an unlinked-while-open inode to the `s_last_orphan` linked list.
///
/// Serialized entirely under `esb.state.lock()` with the in-memory `st.orphans`
/// mirror so out-of-order evictions and concurrent inode writebacks never
/// corrupt or resurrect deleted orphan links.
pub fn orphan_add(
    esb: &Ext4Sb,
    ino: u32,
    meta: &mut InodeMeta,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    if meta.in_orphan {
        return Ok(());
    }
    let mut st = esb.state.lock();
    st.orphans.try_reserve(1).map_err(|_| hk_mod::err::ENOMEM)?;
    let prev_head = st.disk.last_orphan;
    st.orphans.insert(0, ino);
    st.disk.last_orphan = ino;
    meta.dtime = prev_head;
    meta.in_orphan = true;
    if let Err(e) = write_superblock_locked(esb, &mut st, false, tx) {
        st.orphans.remove(0);
        st.disk.last_orphan = prev_head;
        meta.dtime = 0;
        meta.in_orphan = false;
        return Err(e);
    }
    Ok(())
}

/// Remove `ino` from `s_last_orphan` during eviction, updating either `s_last_orphan`
/// or its predecessor's on-disk `i_dtime` atomically under `esb.state.lock()`.
pub fn orphan_del(
    esb: &Ext4Sb,
    ino: u32,
    meta: &mut InodeMeta,
    tx: Option<&TxHandle>,
) -> ModResult<()> {
    if !meta.in_orphan {
        return Ok(());
    }
    meta.in_orphan = false;
    meta.dtime = 0;

    let mut st = esb.state.lock();
    let Some(pos) = st.orphans.iter().position(|&x| x == ino) else {
        return Ok(());
    };
    let next_of_me = st.orphans.get(pos + 1).copied().unwrap_or(0);
    st.orphans.remove(pos);

    if pos == 0 {
        st.disk.last_orphan = next_of_me;
        write_superblock_locked(esb, &mut st, false, tx)?;
        return Ok(());
    }

    // Non-head removal: update predecessor's on-disk `i_dtime` while holding `st`.
    let prev_ino = st.orphans[pos - 1];
    let isz = usize::from(esb.inode_size);
    let bs = esb.block_size as usize;
    let (blk_nr, off) = esb.inode_location(&st, prev_ino)?;
    let mut blk = hk_mod::try_vec(bs, 0u8)?;
    esb.bread(blk_nr)?.read_data(0, &mut blk);
    let raw_prev = &blk[off..off + isz];
    if let Ok(mut pdisk) = InodeDisk::parse(&st.disk, prev_ino, raw_prev) {
        pdisk.dtime = next_of_me;
        let xstart = 128 + usize::from(pdisk.extra_isize);
        let xtail = if xstart < isz {
            hk_mod::try_to_vec(&raw_prev[xstart..isz])?
        } else {
            alloc::vec::Vec::new()
        };
        let mut enc = hk_mod::try_vec(isz, 0u8)?;
        pdisk.encode(&st.disk, prev_ino, &xtail, &mut enc);
        blk[off..off + isz].copy_from_slice(&enc);
        write_meta_block(esb, blk_nr, &blk, tx)?;
    }
    Ok(())
}
