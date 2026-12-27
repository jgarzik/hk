//! Partition table parsing, scanning, and rescanning (Linux `block/partitions/core.c`).
//!
//! Parsers read sectors through a callback, so they run unchanged on
//! host unit tests. Like Linux `check_partition`, GPT is tried before
//! MBR (an MBR parser must not mistake a protective MBR for a table).
//! Partition scans (`scan_partitions`) and rescans (`rescan` / `BLKRRPART`)
//! run under the disk's `open_mutex`.

pub mod efi;
pub mod msdos;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use super::bdev::{BlockDevice, bdev_add, bdev_rw_bytes};
use super::bio::BioOp;
use super::genhd::{OpenState, bdev_device_add, drop_bdevs};

/// A partition: sectors on the disk (512-byte units) plus optional GPT/MBR metadata
/// (Linux `struct partition_meta_info`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub start: u64,
    pub size: u64,
    /// Lowercase partition UUID (GPT GUID `%pUl` or MBR `{sig:08x}-{partno:02x}`).
    pub uuid: Option<String>,
    /// GPT UTF-8 partition label (`PARTNAME`).
    pub volname: Option<String>,
}

#[cfg(test)]
impl Part {
    pub fn new(start: u64, size: u64) -> Self {
        Self {
            start,
            size,
            uuid: None,
            volname: None,
        }
    }
}

/// Parse result (Linux struct parsed_partitions): slot `n` is
/// partition `n`; slot 0 is unused
pub struct Parsed {
    pub parts: Vec<Option<Part>>,
    /// Next logical partition number (msdos extended partitions)
    pub next: usize,
}

impl Parsed {
    /// Room for partitions 1..limit-1
    pub fn new(limit: usize) -> Self {
        Self {
            parts: vec![None; limit],
            next: 1,
        }
    }

    pub fn limit(&self) -> usize {
        self.parts.len()
    }

    /// Record partition `n` with optional PARTUUID and PARTNAME metadata.
    pub fn put_meta(
        &mut self,
        n: usize,
        start: u64,
        size: u64,
        uuid: Option<String>,
        volname: Option<String>,
    ) {
        if n < self.limit() {
            self.parts[n] = Some(Part {
                start,
                size,
                uuid,
                volname,
            });
        }
    }
}

/// Reads one 512-byte sector
pub type ReadSector<'a> = dyn FnMut(u64, &mut [u8; 512]) -> Result<(), KernelError> + 'a;

/// A sector buffer off the stack, which the device probe paths that scan
/// partitions run deep on (Linux read_part_sector reads into the page
/// cache); None on ENOMEM, which reads as no table
fn sector_buf() -> Option<alloc::boxed::Box<[u8; 512]>> {
    let v = crate::util::kmem::try_vec(512, 0u8).ok()?;
    v.into_boxed_slice().try_into().ok()
}

/// Find the partitions of a disk of `nr_sects` sectors with at most
/// `limit - 1` partitions. Returns (number, partition), clipped to the
/// disk like Linux blk_add_partitions.
pub fn scan(read: &mut ReadSector<'_>, nr_sects: u64, limit: usize) -> Vec<(u16, Part)> {
    let mut st = Parsed::new(limit);
    if !efi::efi_partition(&mut st, read, nr_sects) {
        st = Parsed::new(limit);
        msdos::msdos_partition(&mut st, read);
    }
    st.parts
        .into_iter()
        .enumerate()
        .filter_map(|(n, p)| {
            let mut p = p?;
            if p.size == 0 || p.start >= nr_sects {
                return None;
            }
            p.size = p.size.min(nr_sects - p.start);
            Some((n as u16, p))
        })
        .collect()
}

/// Name of partition `partno` of `disk`: vda1, but nvme0n1p1 after a
/// digit (Linux bdevname/disk_name)
pub fn part_name(disk: &str, partno: u16) -> String {
    if disk.ends_with(|c: char| c.is_ascii_digit()) {
        format!("{}p{}", disk, partno)
    } else {
        format!("{}{}", disk, partno)
    }
}

/// Read the partition table and add a block device per partition
/// (Linux blk_add_partitions), under `open_mutex` (`st`)
pub(super) fn scan_partitions(st: &mut OpenState, whole: &BlockDevice) {
    let parent = whole.kdev.get().and_then(|d| d.upgrade());
    let disk = &whole.disk;
    let mut rd = |s: u64, b: &mut [u8; 512]| bdev_rw_bytes(whole, BioOp::Read, s << 9, b);
    let parts = scan(&mut rd, whole.nr_sects(), disk.minors as usize);
    for (no, p) in parts {
        // A partition that cannot be had is skipped (Linux
        // blk_add_partition)
        let Ok(b) = BlockDevice::new_with_meta(
            disk.clone(),
            no,
            p.start,
            p.size,
            part_name(&disk.name, no),
            p.volname,
        )
        .and_then(try_arc) else {
            continue;
        };
        if bdev_add(st, &b).is_ok() {
            bdev_device_add(&b, parent.as_ref());
        }
    }
}

/// BLKRRPART: re-read the partition table (Linux disk_scan_partitions):
/// EINVAL on a partition or a disk without partitions, EBUSY while a
/// partition is in use or another holder claims the disk. The disk is
/// claimed for the scan unless the caller's file (`excl`, opened
/// O_EXCL) already has it, so no exclusive opener races it.
pub fn rescan(bdev: &BlockDevice, excl: bool) -> Result<(), KernelError> {
    let disk = &bdev.disk;
    if bdev.partno != 0 || disk.minors <= 1 {
        return Err(KernelError::InvalidArgument);
    }
    // Linux holder disk_scan_partitions
    let holder = rescan as fn(&BlockDevice, bool) -> Result<(), KernelError> as usize;
    if !excl {
        crate::block::claim::prepare(bdev, holder)?;
    }
    let r = rescan_locked(bdev);
    if !excl {
        crate::block::claim::abort(bdev, holder);
    }
    r
}

/// `rescan` under `open_mutex`
fn rescan_locked(bdev: &BlockDevice) -> Result<(), KernelError> {
    let mut st = bdev.disk.open_mutex.lock();
    // A partition is open: a file, a mounted filesystem or active swap
    // (each opens the device, as in Linux)
    if st.open_partitions != 0 {
        return Err(KernelError::Busy);
    }
    drop_bdevs(&mut st, 1);
    scan_partitions(&mut st, bdev);
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    /// A sparse disk image for parser tests
    #[derive(Default)]
    pub struct Img(pub BTreeMap<u64, [u8; 512]>);

    impl Img {
        pub fn sector(&mut self, s: u64) -> &mut [u8; 512] {
            self.0.entry(s).or_insert([0; 512])
        }

        pub fn scan(&self, nr: u64, limit: usize) -> Vec<(u16, Part)> {
            let mut rd = |s: u64, b: &mut [u8; 512]| {
                *b = self.0.get(&s).copied().unwrap_or([0; 512]);
                Ok(())
            };
            scan(&mut rd, nr, limit)
        }
    }

    pub fn mbr_entry(img: &mut Img, sector: u64, slot: usize, sys: u8, start: u32, n: u32) {
        let s = img.sector(sector);
        let o = 0x1be + 16 * slot;
        s[o + 4] = sys;
        s[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
        s[o + 12..o + 16].copy_from_slice(&n.to_le_bytes());
        s[510] = 0x55;
        s[511] = 0xAA;
    }

    #[test]
    fn clipped_to_disk() {
        let mut img = Img::default();
        mbr_entry(&mut img, 0, 0, 0x83, 2048, 100_000);
        mbr_entry(&mut img, 0, 1, 0x83, 200_000, 10);
        assert_eq!(img.scan(50_000, 16), [(1, Part::new(2048, 50_000 - 2048))]);
    }

    #[test]
    fn part_names() {
        assert_eq!(part_name("vda", 3), "vda3");
        assert_eq!(part_name("nvme0n1", 1), "nvme0n1p1");
    }
}
