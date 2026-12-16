//! FAT entries through the device's buffer heads (Linux fs/fat/fatent.c).

use hk_mod::abi::PAGE_SIZE;
use hk_mod::blk::{Bh, blk_plug};
use hk_mod::err::{EIO, ENOSPC, ModResult};
use hk_mod::fs::Inode;
use hk_mod::sync::cond_resched;

use super::{VfatSbData, mmb_dirty};

pub const FAT_ENT_FREE: u32 = 0;
pub const BAD_FAT32: u32 = 0x0FFF_FFF7;
pub const FAT_ENT_EOF: u32 = 0x0FFF_FFFF;
pub const FAT_START_ENT: u32 = 2;
pub const MAX_BUF_PER_PAGE: usize = PAGE_SIZE / 512;

const FATENT_SHIFT: u32 = 2;

pub struct Bhs {
    b: [Option<Bh>; MAX_BUF_PER_PAGE],
    n: usize,
}

impl Bhs {
    pub const fn new() -> Self {
        Self {
            b: [const { None }; MAX_BUF_PER_PAGE],
            n: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_full(&self) -> bool {
        self.n == MAX_BUF_PER_PAGE
    }

    pub fn push(&mut self, bh: Bh) {
        assert!(!self.is_full(), "vfat: more buffers than a page holds");
        self.b[self.n] = Some(bh);
        self.n += 1;
    }

    pub fn clear(&mut self) {
        self.b[..self.n].fill(None);
        self.n = 0;
    }

    pub fn forget(&mut self) {
        for bh in self.b[..self.n].iter_mut().filter_map(Option::take) {
            bh.bforget();
        }
        self.n = 0;
    }

    pub fn iter(&self) -> impl Clone + Iterator<Item = &Bh> {
        self.b[..self.n].iter().flatten()
    }

    pub fn get(&self, i: usize) -> Option<&Bh> {
        self.b[..self.n].get(i)?.as_ref()
    }

    pub fn last(&self) -> Option<&Bh> {
        self.n.checked_sub(1).and_then(|i| self.get(i))
    }

    pub fn push_new(&mut self, bh: &Bh) {
        if self.last().is_none_or(|b| !Bh::ptr_eq(b, bh)) {
            self.push(bh.clone());
        }
    }
}

pub struct FatEnt {
    pub entry: u32,
    off: Option<usize>,
    bh: Option<Bh>,
}

impl FatEnt {
    pub const fn new() -> Self {
        Self {
            entry: 0,
            off: None,
            bh: None,
        }
    }

    fn set_entry(&mut self, entry: u32) {
        self.entry = entry;
        self.off = None;
    }

    pub fn brelse(&mut self) {
        self.bh = None;
        self.off = None;
    }
}

fn fat_valid_entry(sb: &VfatSbData, c: u32) -> bool {
    (FAT_START_ENT..sb.max_cluster).contains(&c)
}

fn ent_blocknr(sb: &VfatSbData, entry: u32) -> (usize, u64) {
    let bytes = u64::from(entry) << FATENT_SHIFT;
    let bs = u64::from(sb.bytes_per_sector);
    ((bytes % bs) as usize, sb.fat_start_sector + bytes / bs)
}

fn ent_bread(sb: &VfatSbData, fe: &mut FatEnt, offset: usize, blocknr: u64) -> ModResult<()> {
    let bh = sb.bdev.bread(blocknr, sb.bytes_per_sector)?;
    fe.bh = Some(bh);
    fe.off = Some(offset);
    Ok(())
}

fn ent_raw(fe: &FatEnt) -> u32 {
    let (Some(bh), Some(off)) = (&fe.bh, fe.off) else {
        return FAT_ENT_EOF;
    };
    let mut b = [0u8; 4];
    bh.read_data(off, &mut b);
    u32::from_le_bytes(b)
}

pub fn ent_get(fe: &FatEnt) -> u32 {
    let next = ent_raw(fe) & 0x0FFF_FFFF;
    if next >= BAD_FAT32 { FAT_ENT_EOF } else { next }
}

fn ent_put(sb: &VfatSbData, fe: &FatEnt, new: u32) {
    let (Some(bh), Some(off)) = (&fe.bh, fe.off) else {
        return;
    };
    debug_assert!(new & 0xF000_0000 == 0);
    let v = new | (ent_raw(fe) & !0x0FFF_FFFF);
    bh.write_data(off, &v.to_le_bytes());
    mmb_dirty(sb.fat_inode.get(), bh);
}

fn ent_next(sb: &VfatSbData, fe: &mut FatEnt) -> bool {
    fe.entry += 1;
    match fe.off {
        Some(o) if o + 4 < sb.bytes_per_sector as usize => {
            fe.off = Some(o + 4);
            true
        }
        _ => {
            fe.off = None;
            false
        }
    }
}

fn fat_ent_update_ptr(fe: &mut FatEnt, offset: usize, blocknr: u64) -> bool {
    match &fe.bh {
        Some(bh) if bh.blocknr() == blocknr => {
            fe.off = Some(offset);
            true
        }
        _ => false,
    }
}

pub fn fat_ent_read(sb: &VfatSbData, fe: &mut FatEnt, entry: u32) -> ModResult<u32> {
    if !fat_valid_entry(sb, entry) {
        fe.brelse();
        return Err(EIO);
    }
    fe.set_entry(entry);
    let (offset, blocknr) = ent_blocknr(sb, entry);
    if !fat_ent_update_ptr(fe, offset, blocknr) {
        fe.brelse();
        ent_bread(sb, fe, offset, blocknr)?;
    }
    Ok(ent_get(fe))
}

pub fn fat_sync_bhs<'a>(bhs: impl Clone + Iterator<Item = &'a Bh>) -> ModResult<()> {
    for bh in bhs.clone() {
        bh.write_dirty();
    }
    let mut err = Ok(());
    for bh in bhs {
        bh.wait();
        if err.is_ok() && !bh.uptodate() {
            err = Err(EIO);
        }
    }
    err
}

fn fat_mirror_bhs<'a>(
    sb: &VfatSbData,
    inode: Inode,
    bhs: impl Clone + Iterator<Item = &'a Bh>,
) -> ModResult<()> {
    let bs = sb.bytes_per_sector as usize;
    let sync = inode.is_sync();
    for copy in 1..sb.num_fats {
        let backup_fat = sb.fat_sectors * copy;
        for bh in bhs.clone() {
            let c_bh = sb
                .bdev
                .getblk(backup_fat + bh.blocknr(), sb.bytes_per_sector)?;
            c_bh.lock();
            let mut chunk = [0u8; 512];
            for at in (0..bs).step_by(chunk.len()) {
                bh.read_data(at, &mut chunk);
                c_bh.write_data(at, &chunk);
            }
            c_bh.set_uptodate();
            c_bh.unlock();
            mmb_dirty(sb.fat_inode.get(), &c_bh);
            if sync {
                c_bh.sync_dirty()?;
            }
        }
    }
    Ok(())
}

pub fn fat_ent_write(
    sb: &VfatSbData,
    inode: Inode,
    fe: &FatEnt,
    new: u32,
    wait: bool,
) -> ModResult<()> {
    ent_put(sb, fe, new);
    let Some(bh) = &fe.bh else {
        return Err(EIO);
    };
    if wait {
        fat_sync_bhs(core::iter::once(bh))?;
    }
    fat_mirror_bhs(sb, inode, core::iter::once(bh))
}

fn fat_ent_next(sb: &VfatSbData, fe: &mut FatEnt) -> bool {
    ent_next(sb, fe) && fe.entry < sb.max_cluster
}

fn fat_ent_read_block(sb: &VfatSbData, fe: &mut FatEnt) -> ModResult<()> {
    fe.brelse();
    let (offset, blocknr) = ent_blocknr(sb, fe.entry);
    ent_bread(sb, fe, offset, blocknr)
}

fn fat_collect_bhs(bhs: &mut Bhs, fe: &FatEnt) {
    if let Some(bh) = &fe.bh
        && !bhs.iter().any(|b| Bh::ptr_eq(b, bh))
    {
        bhs.push(bh.clone());
    }
}

pub fn inode_needs_sync(inode: Inode) -> bool {
    inode.is_sync() || (inode.is_dir() && inode.is_dirsync())
}

pub fn fat_alloc_clusters(sb: &VfatSbData, inode: Inode, cluster: &mut [u32]) -> ModResult<()> {
    let nr_cluster = cluster.len();
    assert!(nr_cluster <= MAX_BUF_PER_PAGE / 2, "fixed limit");
    let mut bhs = Bhs::new();
    let mut idx_clus = 0;
    let mut fatent = FatEnt::new();
    let mut err = {
        let mut st = sb.fat.lock();
        if st.free >= 0 && (st.free as usize) < nr_cluster {
            return Err(ENOSPC);
        }
        let mut prev_ent = FatEnt::new();
        let mut count = FAT_START_ENT;
        fatent.set_entry(st.prev_free + 1);
        let r = 'out: {
            while count < sb.max_cluster {
                if fatent.entry >= sb.max_cluster {
                    fatent.entry = FAT_START_ENT;
                }
                fatent.set_entry(fatent.entry);
                if let Err(e) = fat_ent_read_block(sb, &mut fatent) {
                    break 'out Err(e);
                }
                loop {
                    if ent_get(&fatent) == FAT_ENT_FREE {
                        let entry = fatent.entry;
                        ent_put(sb, &fatent, FAT_ENT_EOF);
                        if prev_ent.bh.is_some() {
                            ent_put(sb, &prev_ent, entry);
                        }
                        fat_collect_bhs(&mut bhs, &fatent);
                        st.prev_free = entry;
                        if st.free != -1 {
                            st.free -= 1;
                        }
                        cluster[idx_clus] = entry;
                        idx_clus += 1;
                        if idx_clus == nr_cluster {
                            break 'out Ok(());
                        }
                        prev_ent = FatEnt {
                            entry: fatent.entry,
                            off: fatent.off,
                            bh: fatent.bh.clone(),
                        };
                    }
                    count += 1;
                    if count == sb.max_cluster {
                        break;
                    }
                    if !fat_ent_next(sb, &mut fatent) {
                        break;
                    }
                }
            }
            st.free = 0;
            Err(ENOSPC)
        };
        drop(prev_ent);
        r
    };
    fatent.brelse();
    if err.is_ok() {
        if inode_needs_sync(inode) {
            err = fat_sync_bhs(bhs.iter());
        }
        if err.is_ok() {
            err = fat_mirror_bhs(sb, inode, bhs.iter());
        }
    }
    drop(bhs);
    if err.is_err() && idx_clus != 0 {
        let _ = fat_free_clusters(sb, inode, cluster[0]);
    }
    err
}

pub fn fat_free_clusters(sb: &VfatSbData, inode: Inode, cluster: u32) -> ModResult<()> {
    let mut bhs = Bhs::new();
    let sync = inode.is_sync();
    let mut fatent = FatEnt::new();
    let mut st = sb.fat.lock();
    let mut cluster = cluster;
    let r = 'error: {
        loop {
            cluster = match fat_ent_read(sb, &mut fatent, cluster) {
                Ok(FAT_ENT_FREE) => break 'error Err(EIO),
                Ok(c) => c,
                Err(e) => break 'error Err(e),
            };
            ent_put(sb, &fatent, FAT_ENT_FREE);
            if st.free != -1 {
                st.free += 1;
            }
            if bhs.is_full() {
                if sync && let Err(e) = fat_sync_bhs(bhs.iter()) {
                    break 'error Err(e);
                }
                if let Err(e) = fat_mirror_bhs(sb, inode, bhs.iter()) {
                    break 'error Err(e);
                }
                bhs.clear();
            }
            fat_collect_bhs(&mut bhs, &fatent);
            if cluster == FAT_ENT_EOF {
                break;
            }
        }
        if sync && let Err(e) = fat_sync_bhs(bhs.iter()) {
            break 'error Err(e);
        }
        fat_mirror_bhs(sb, inode, bhs.iter())
    };
    fatent.brelse();
    drop(bhs);
    drop(st);
    r
}

struct FatentRa {
    cur: u64,
    limit: u64,
    ra_blocks: u64,
    ra_advance: u64,
    ra_next: u64,
    ra_limit: u64,
}

const RA_PAGES: u64 = 128 * 1024 / PAGE_SIZE as u64;

fn fat_ra_init(sb: &VfatSbData, fatent: &FatEnt, ent_limit: u32) -> FatentRa {
    let mut ra = FatentRa {
        cur: 0,
        limit: 0,
        ra_blocks: 0,
        ra_advance: 0,
        ra_next: 0,
        ra_limit: 0,
    };
    if fatent.entry >= ent_limit {
        return ra;
    }
    let page_shift = PAGE_SIZE.trailing_zeros();
    let reada_blocks = RA_PAGES << (page_shift - sb.bytes_per_sector.trailing_zeros() + 1);
    let (_, blocknr) = ent_blocknr(sb, fatent.entry);
    let (_, block_end) = ent_blocknr(sb, ent_limit - 1);
    ra.limit = (block_end + 1) - blocknr;
    ra.ra_blocks = reada_blocks >> 1;
    ra.ra_limit = reada_blocks.min(ra.limit);
    ra
}

fn fat_ent_reada(sb: &VfatSbData, ra: &mut FatentRa, fatent: &FatEnt) {
    if ra.ra_next >= ra.ra_limit {
        return;
    }
    if ra.cur >= ra.ra_advance {
        let (_, blocknr) = ent_blocknr(sb, fatent.entry);
        let diff = blocknr - ra.cur;
        let bs = sb.bytes_per_sector;
        let _ = blk_plug(|| {
            while ra.ra_next < ra.ra_limit {
                sb.bdev.breadahead(ra.ra_next + diff, bs);
                ra.ra_next += 1;
            }
            Ok(())
        });
        ra.ra_advance += ra.ra_blocks;
        ra.ra_limit += ra.ra_blocks.min(ra.limit - ra.ra_limit);
    }
    ra.cur += 1;
}

pub fn fat_count_free_clusters(sb: &VfatSbData) -> ModResult<u64> {
    let mut st = sb.fat.lock();
    if st.free != -1 {
        return Ok(st.free as u64);
    }
    let mut free = 0i64;
    let mut fatent = FatEnt::new();
    fatent.set_entry(FAT_START_ENT);
    let mut ra = fat_ra_init(sb, &fatent, sb.max_cluster);
    while fatent.entry < sb.max_cluster {
        fat_ent_reada(sb, &mut ra, &fatent);
        fat_ent_read_block(sb, &mut fatent)?;
        loop {
            if ent_get(&fatent) == FAT_ENT_FREE {
                free += 1;
            }
            if !fat_ent_next(sb, &mut fatent) {
                break;
            }
        }
        cond_resched();
    }
    st.free = free;
    Ok(free as u64)
}

pub fn fat_ent_link(
    sb: &VfatSbData,
    inode: Inode,
    last: u32,
    new: u32,
    wait: bool,
) -> ModResult<()> {
    let mut fatent = FatEnt::new();
    let old = fat_ent_read(sb, &mut fatent, last)?;
    let r = fat_ent_write(sb, inode, &fatent, new, wait);
    if r.is_err() {
        let _ = fat_ent_write(sb, inode, &fatent, old, wait);
    }
    r
}
