//! A vfat file's cluster chain positions (Linux fs/fat/cache.c:
//! fat_cache, fat_get_cluster, fat_bmap).

use core::sync::atomic::Ordering;

use hk_mod::err::{EIO, ModResult};
use hk_mod::fs::Inode;
use hk_mod::printkln;
use hk_mod::sync::SpinLock;

use super::fatent::{FatEnt, fat_ent_read};
use super::{VfatInode, VfatSbData, get_inode_data, is_end_of_chain, with_vi};

/// Runs cached per file (Linux FAT_MAX_CACHE).
const FAT_MAX_CACHE: usize = 8;

/// File clusters `fclus..=fclus + nr_contig` are disk clusters
/// `dclus..=dclus + nr_contig` (Linux struct fat_cache).
#[derive(Clone, Copy, Default)]
struct Run {
    fclus: u32,
    dclus: u32,
    nr_contig: u32,
}

impl Run {
    fn next_f(&self) -> u32 {
        self.fclus + self.nr_contig + 1
    }

    fn extends(&self, f: u32, d: u32) -> bool {
        f == self.next_f() && d == self.dclus + self.nr_contig + 1
    }
}

type Hit = Option<(Run, u32)>;

/// A file's cached runs, in `VfatInode.cache`.
#[derive(Default)]
pub struct FatCache {
    runs: [Run; FAT_MAX_CACHE],
    nr: usize,
    id: u32,
    start: u32,
}

impl FatCache {
    fn touch(&mut self, i: usize) {
        self.runs[..=i].rotate_right(1);
    }

    fn lookup(&mut self, fclus: u32) -> Hit {
        let mut hit: Option<usize> = None;
        for (i, r) in self.runs[..self.nr].iter().enumerate() {
            if r.fclus <= fclus && hit.is_none_or(|h| self.runs[h].fclus < r.fclus) {
                hit = Some(i);
                if fclus < r.next_f() {
                    break;
                }
            }
        }
        let i = hit?;
        self.touch(i);
        let r = self.runs[0];
        Some((r, (fclus - r.fclus).min(r.nr_contig)))
    }

    fn add(&mut self, id: u32, new: Run) {
        if id != self.id {
            return;
        }
        if let Some(i) = self.runs[..self.nr]
            .iter()
            .position(|r| r.fclus == new.fclus)
        {
            let r = &mut self.runs[i];
            r.nr_contig = r.nr_contig.max(new.nr_contig);
            self.touch(i);
            return;
        }
        if self.nr < FAT_MAX_CACHE {
            self.nr += 1;
        }
        self.touch(self.nr - 1);
        self.runs[0] = new;
    }

    pub fn inval(&mut self) {
        self.nr = 0;
        self.id = self.id.wrapping_add(1);
    }

    pub fn set_start(&mut self, start: u32) {
        if start != self.start {
            self.start = start;
            self.inval();
        }
    }

    fn begin(&mut self, fclus: u32) -> Option<(u32, u32, Hit)> {
        if self.start == 0 {
            return None;
        }
        Some((self.id, self.start, self.lookup(fclus)))
    }
}

fn valid(max_cluster: u32, c: u32) -> bool {
    (2..max_cluster).contains(&c)
}

fn resume(max_cluster: u32, start: u32, hit: Hit) -> ModResult<(Run, u32, u32)> {
    if !valid(max_cluster, start) {
        return Err(EIO);
    }
    let (cid, off) = hit.unwrap_or((
        Run {
            fclus: 0,
            dclus: start,
            nr_contig: 0,
        },
        0,
    ));
    let d = cid.dclus.checked_add(off).ok_or(EIO)?;
    if !valid(max_cluster, d) {
        return Err(EIO);
    }
    Ok((
        Run {
            nr_contig: off,
            ..cid
        },
        cid.fclus + off,
        d,
    ))
}

fn chain_next(max_cluster: u32, n: u32) -> ModResult<Option<u32>> {
    if is_end_of_chain(n) {
        return Ok(None);
    }
    if !valid(max_cluster, n) {
        return Err(EIO);
    }
    Ok(Some(n))
}

struct Walk<'a> {
    sb: &'a VfatSbData,
    vi: &'a VfatInode,
    fat: FatEnt,
    id: u32,
    cid: Run,
    f: u32,
    d: u32,
}

impl<'a> Walk<'a> {
    fn new(sb: &'a VfatSbData, vi: &'a VfatInode, fclus: u32) -> ModResult<Option<Self>> {
        let Some((id, start, hit)) = vi.cache.lock().begin(fclus) else {
            return Ok(None);
        };
        let (cid, f, d) = resume(sb.max_cluster, start, hit)?;
        Ok(Some(Self {
            sb,
            vi,
            fat: FatEnt::new(),
            id,
            cid,
            f,
            d,
        }))
    }

    fn next(&mut self) -> ModResult<bool> {
        let limit = (1u64 << 32) / u64::from(self.sb.cluster_size);
        if u64::from(self.f) >= limit {
            return Err(EIO);
        }
        let e = fat_ent_read(self.sb, &mut self.fat, self.d)?;
        let Some(n) = chain_next(self.sb.max_cluster, e)? else {
            return Ok(false);
        };
        self.f += 1;
        self.d = n;
        if self.cid.extends(self.f, n) {
            self.cid.nr_contig += 1;
        } else {
            self.cid = Run {
                fclus: self.f,
                dclus: n,
                nr_contig: 0,
            };
        }
        Ok(true)
    }

    fn to(&mut self, fclus: u32) -> ModResult<()> {
        while self.f < fclus && self.next()? {}
        Ok(())
    }

    fn done(self) {
        self.vi.cache.lock().add(self.id, self.cid);
    }
}

fn with_walk<R>(
    sb: &VfatSbData,
    inode: Inode,
    fclus: u32,
    f: impl FnOnce(&mut Walk<'_>) -> ModResult<R>,
) -> ModResult<Option<R>> {
    with_vi(inode, |vi| {
        let Some(mut w) = Walk::new(sb, vi, fclus)? else {
            return Ok(None);
        };
        w.to(fclus)?;
        let r = f(&mut w)?;
        w.done();
        Ok(Some(r))
    })?
}

pub fn get_cluster(sb: &VfatSbData, inode: Inode, fclus: u32) -> ModResult<Option<(u32, u32)>> {
    with_walk(sb, inode, fclus, |w| Ok((w.f, w.d)))
}

pub fn last_cluster(sb: &VfatSbData, inode: Inode) -> ModResult<Option<(u32, u32)>> {
    get_cluster(sb, inode, u32::MAX)
}

pub fn fat_clus_to_blknr(sb: &VfatSbData, cluster: u32) -> u64 {
    u64::from(cluster - 2) * u64::from(sb.sectors_per_cluster) + sb.data_start_sector
}

fn fat_bmap_cluster(sb: &VfatSbData, inode: Inode, cluster: u32) -> ModResult<u32> {
    match get_cluster(sb, inode, cluster)? {
        None => Ok(0),
        Some((f, _)) if f < cluster => {
            printkln!(
                "FAT-fs: fat_bmap_cluster: request beyond EOF (i_pos {})",
                get_inode_data(inode)?.i_pos
            );
            Err(EIO)
        }
        Some((_, d)) => Ok(d),
    }
}

fn fat_get_mapped_cluster(
    sb: &VfatSbData,
    inode: Inode,
    sector: u64,
    last_block: u64,
) -> ModResult<(u64, u64)> {
    let spc = u64::from(sb.sectors_per_cluster);
    let cluster = u32::try_from(sector / spc).map_err(|_| EIO)?;
    let offset = sector & (spc - 1);
    match fat_bmap_cluster(sb, inode, cluster)? {
        0 => Ok((0, 0)),
        c => Ok((
            fat_clus_to_blknr(sb, c) + offset,
            (spc - offset).min(last_block - sector),
        )),
    }
}

pub fn fat_bmap(
    sb: &VfatSbData,
    inode: Inode,
    sector: u64,
    create: bool,
    from_bmap: bool,
) -> ModResult<(u64, u64)> {
    let bs = u64::from(sb.bytes_per_sector);
    let (clusters, mmu_private) = with_vi(inode, |v| {
        (v.d.lock().clusters, v.mmu_private.load(Ordering::Relaxed))
    })?;
    let last_block = if from_bmap {
        u64::from(clusters) * u64::from(sb.sectors_per_cluster)
    } else {
        let last = inode.size().div_ceil(bs);
        if sector >= last && create {
            mmu_private.div_ceil(bs)
        } else {
            last
        }
    };
    if sector >= last_block {
        return Ok((0, 0));
    }
    fat_get_mapped_cluster(sb, inode, sector, last_block)
}

pub fn inval(inode: Inode) -> ModResult<()> {
    with_vi(inode, |vi| vi.cache.lock().inval())
}

pub fn new_cache(start: u32) -> ModResult<SpinLock<FatCache>> {
    // Lockdep class 1 for VFAT cluster cache leaf spinlock (distinct from class 0 `d` & class 2 `ipos`).
    SpinLock::try_new(
        FatCache {
            start,
            ..FatCache::default()
        },
        1,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(fclus: u32, dclus: u32, nr_contig: u32) -> Run {
        Run {
            fclus,
            dclus,
            nr_contig,
        }
    }

    #[test]
    fn lookup_nearest() {
        let mut c = FatCache::default();
        assert!(c.lookup(5).is_none());
        c.add(0, run(0, 100, 3));
        c.add(0, run(10, 200, 4));
        let (r, off) = c.lookup(12).unwrap();
        assert_eq!((r.fclus, off), (10, 2));
        let (r, off) = c.lookup(8).unwrap();
        assert_eq!((r.fclus, off), (0, 3));
        let (r, off) = c.lookup(30).unwrap();
        assert_eq!((r.fclus, off), (10, 4));
    }

    #[test]
    fn add_merge_evict() {
        let mut c = FatCache::default();
        c.add(0, run(4, 50, 1));
        c.add(0, run(4, 50, 6));
        assert_eq!(c.nr, 1);
        assert_eq!(c.runs[0].nr_contig, 6);
        for i in 0..FAT_MAX_CACHE as u32 + 2 {
            c.add(0, run(100 + i * 10, 1000 + i * 100, 0));
        }
        assert_eq!(c.nr, FAT_MAX_CACHE);
        assert!(c.runs.iter().all(|r| r.fclus != 4));
        let id = c.id;
        c.inval();
        c.add(id, run(1, 2, 3));
        assert_eq!(c.nr, 0);
        assert!(c.lookup(1).is_none());
    }

    #[test]
    fn new_start_drops_runs() {
        let mut c = FatCache::default();
        c.set_start(10);
        c.add(c.id, run(0, 10, 4));
        let (id, start, hit) = c.begin(2).unwrap();
        assert_eq!((start, hit.unwrap().1), (10, 2));
        c.set_start(50);
        c.add(id, run(0, 10, 9));
        let (_, start, hit) = c.begin(2).unwrap();
        assert_eq!(start, 50);
        assert!(hit.is_none());
        let id = c.id;
        c.set_start(50);
        assert_eq!(c.id, id);
        c.set_start(0);
        assert!(c.begin(0).is_none());
    }

    #[test]
    fn bad_clusters_are_eio() {
        const MAX: u32 = 1000;
        for start in [1, MAX, u32::MAX] {
            assert_eq!(resume(MAX, start, None).err(), Some(EIO));
        }
        assert_eq!(resume(MAX, 5, None).ok().map(|r| (r.1, r.2)), Some((0, 5)));
        let hit = Some((run(4, MAX - 2, 6), 3));
        assert_eq!(resume(MAX, 5, hit).err(), Some(EIO));
        let hit = Some((run(4, u32::MAX - 1, 6), 3));
        assert_eq!(resume(MAX, 5, hit).err(), Some(EIO));
        let hit = Some((run(4, 100, 6), 3));
        assert_eq!(resume(MAX, 5, hit).ok().map(|r| (r.1, r.2)), Some((7, 103)));
        assert_eq!(chain_next(MAX, 0x0FFF_FFF8), Ok(None));
        assert_eq!(chain_next(MAX, 0x0FFF_FFFF), Ok(None));
        for e in [0, 1, 0x0FFF_FFF7, MAX] {
            assert_eq!(chain_next(MAX, e), Err(EIO));
        }
        assert_eq!(chain_next(MAX, 7), Ok(Some(7)));
    }

    #[test]
    fn walk_from_mid_run_keeps_one_run() {
        let mut c = FatCache::default();
        c.set_start(100);
        c.add(c.id, run(0, 100, 9));
        let (id, start, hit) = c.begin(3).unwrap();
        let (mut cid, mut f, mut d) = resume(1000, start, hit).unwrap();
        assert_eq!((f, d), (3, 103));
        for _ in 0..12 {
            f += 1;
            d += 1;
            assert!(cid.extends(f, d), "cluster {f}");
            cid.nr_contig += 1;
        }
        c.add(id, cid);
        assert_eq!(c.nr, 1);
        assert_eq!((c.runs[0].fclus, c.runs[0].nr_contig), (0, 15));
    }

    #[test]
    fn contiguity() {
        let r = run(3, 40, 2);
        assert!(r.extends(6, 43));
        assert!(!r.extends(6, 44));
        assert!(!r.extends(7, 44));
    }
}
