//! Disk registration, partitions and naming (Linux block/genhd.c,
//! block/partitions/core.c)
//!
//! `add_disk` registers the whole-disk block device as a block-class
//! device (its sysfs directory, /sys/block link, devtmpfs node and
//! uevent) and scans the partition table, each partition a device below
//! the disk; `rescan` (BLKRRPART) replaces the partitions;
//! `/proc/partitions` lists every block device. Partition scans and
//! rescans run under the disk's `open_mutex`.

use crate::fs::seq_file::SeqBuf;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;

use spin::Once;

use crate::base::uevent::{Action, uevent_env};
use crate::base::{Class, ClassOps, ClassReg, Device, DeviceInfo, device_create};
use crate::fs::filesystems::kernfs::{self, KNode};
use crate::util::error::KernelError;
use crate::util::kalloc::{box_nofail, try_arc};

use super::bdev::{BlockDevice, Medium, bdev_add, bdev_del, bdev_rw_bytes, for_each_bdev};
use super::bio::BioOp;
use super::gendisk::{Disk, OpenState, disk_release};
use super::part;
use super::queue::WriteCache;

/// Name of disk `index` with `prefix`: vda..vdz, vdaa.. (Linux
/// sd_format_disk_name)
pub fn disk_name(prefix: &str, mut index: u32) -> String {
    let mut s = Vec::new();
    loop {
        s.push(b'a' + (index % 26) as u8);
        index /= 26;
        if index == 0 {
            break;
        }
        index -= 1;
    }
    s.reverse();
    let mut n = String::from(prefix);
    n.push_str(core::str::from_utf8(&s).unwrap_or(""));
    n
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

struct BlockClassOps;

impl ClassOps for BlockClassOps {
    fn uevent(&self, dev: &Arc<Device>, env: &mut Vec<Vec<u8>>) {
        block_uevent(dev, env);
    }
}

/// The block class (Linux block_class)
static BLOCK_CLASS: Once<ClassReg> = Once::new();

fn block_class() -> &'static Arc<Class> {
    BLOCK_CLASS.get().expect("genhd_init").class()
}

/// /sys/block (Linux block_depr)
static SYS_BLOCK: Once<Arc<KNode>> = Once::new();

/// Linux genhd_device_init: the class and /sys/block
pub fn genhd_init() {
    super::blk_mq::kblockd_init();
    BLOCK_CLASS.call_once(|| {
        Class::register("block", box_nofail(BlockClassOps), true, None).expect("block class")
    });
    SYS_BLOCK.call_once(|| crate::fs::filesystems::kernfs::sysfs::top_dir(b"block"));
    if let Err(e) =
        crate::fs::filesystems::proc::proc_create_single("partitions", 0o444, None, proc_partitions)
    {
        crate::printkln!("ERR: procfs: partitions: {:?}", e);
    }
}

fn bdev_of(dev: &Device) -> Option<&BlockDevice> {
    dev.data::<BlockDevice>()
}

/// Linux part_uevent (DISKSEQ, PARTN, PARTNAME) and disk_uevent (DISKSEQ)
fn block_uevent(dev: &Device, env: &mut Vec<Vec<u8>>) {
    let Some(b) = bdev_of(dev) else { return };
    env.push(format!("DISKSEQ={}", b.disk.seq()).into_bytes());
    if b.partno != 0 {
        env.push(format!("PARTN={}", b.partno).into_bytes());
        if let Some(ref name) = b.part_volname {
            env.push(format!("PARTNAME={name}").into_bytes());
        }
    }
}

/// A text attribute of `dev` showing `f(bdev)`; it refers to the block
/// device weakly (a removed one's node may outlive it in the dcache,
/// as Linux's kernfs_node does its kobject)
fn battr(
    dev: &Arc<Device>,
    dir: &Arc<KNode>,
    name: &[u8],
    f: fn(&BlockDevice) -> String,
) -> Result<(), KernelError> {
    let b = dev.data_arc::<BlockDevice>().ok_or(KernelError::NoDevice)?;
    let b = Arc::downgrade(&b);
    dir.create_file(
        name,
        0o444,
        kernfs::show(move |o| {
            if let Some(b) = b.upgrade() {
                let _ = o.write_bytes(f(&b).as_bytes());
            }
        }),
    )?;
    Ok(())
}

/// An attribute: its name and its value from the block device
type BAttr = (&'static [u8], fn(&BlockDevice) -> String);

/// Attributes both disks and partitions have
const COMMON_ATTRS: [BAttr; 4] = [
    (b"size", |b| format!("{}\n", b.nr_sects())),
    (b"ro", |b| format!("{}\n", u8::from(b.ro()))),
    (b"alignment_offset", |b| {
        format!("{}\n", b.alignment_offset())
    }),
    (b"discard_alignment", |_| String::from("0\n")),
];

/// A disk's attributes and queue/ (Linux disk_attrs, queue_attrs)
fn disk_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    let d = dev.kobj();
    let attrs: [BAttr; 7] = [
        (b"removable", |b| {
            format!("{}\n", u8::from(b.disk.check_media.get().is_some()))
        }),
        (b"hidden", |_| String::from("0\n")),
        (b"range", |b| format!("{}\n", b.disk.minors)),
        (b"ext_range", |b| format!("{}\n", b.disk.minors)),
        // GENHD_FL_NO_PART for a disk without partitions
        (b"capability", |b| {
            format!("{:x}\n", if b.disk.minors > 1 { 0 } else { 4 })
        }),
        (b"diskseq", |b| format!("{}\n", b.disk.seq())),
        (b"inflight", |_| String::from("       0        0\n")),
    ];
    for (n, f) in COMMON_ATTRS.into_iter().chain(attrs) {
        battr(dev, d, n, f)?;
    }
    let q = d.create_dir(b"queue", 0o755)?;
    let qattrs: [BAttr; 13] = [
        (b"logical_block_size", |b| {
            format!("{}\n", b.logical_block_size())
        }),
        (b"physical_block_size", |b| {
            format!("{}\n", b.physical_block_size())
        }),
        (b"hw_sector_size", |b| {
            format!("{}\n", b.logical_block_size())
        }),
        (b"minimum_io_size", |b| format!("{}\n", b.io_min())),
        (b"optimal_io_size", |b| format!("{}\n", b.io_opt())),
        (b"rotational", |b| {
            format!("{}\n", u8::from(b.disk.queue.limits.rotational))
        }),
        (b"max_sectors_kb", |b| {
            format!("{}\n", b.disk.queue.limits.max_sectors / 2)
        }),
        (b"max_hw_sectors_kb", |b| {
            format!("{}\n", b.disk.queue.limits.max_hw_sectors / 2)
        }),
        (b"max_segments", |b| {
            format!("{}\n", b.disk.queue.limits.max_segments)
        }),
        (b"max_segment_size", |b| {
            format!("{}\n", b.disk.queue.limits.max_segment_size)
        }),
        (b"read_ahead_kb", |_| String::from("128\n")),
        (b"write_cache", |b| {
            let through = b.disk.queue.cache() == WriteCache::Through;
            String::from(if through {
                "write through\n"
            } else {
                "write back\n"
            })
        }),
        (b"fua", |b| {
            let fua = b.disk.queue.cache() == WriteCache::BackFua;
            format!("{}\n", u8::from(fua))
        }),
    ];
    for (n, f) in qattrs {
        battr(dev, &q, n, f)?;
    }
    d.create_dir(b"holders", 0o755)?;
    d.create_dir(b"slaves", 0o755)?;
    Ok(())
}

/// A partition's attributes (Linux part_attrs)
fn part_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    let d = dev.kobj();
    let attrs: [BAttr; 2] = [
        (b"partition", |b| format!("{}\n", b.partno)),
        (b"start", |b| format!("{}\n", b.start)),
    ];
    for (n, f) in COMMON_ATTRS.into_iter().chain(attrs) {
        battr(dev, d, n, f)?;
    }
    Ok(())
}

/// The block-class device of `b` below `parent` (Linux device_add of
/// the disk's or partition's struct device)
fn bdev_device_add(b: &Arc<BlockDevice>, parent: Option<&Arc<Device>>) {
    let disk = b.partno == 0;
    let r = device_create(DeviceInfo {
        parent,
        class: Some(block_class().clone()),
        devt: Some(b.dev),
        devtype: Some(alloc::borrow::Cow::Borrowed(if disk {
            "disk"
        } else {
            "partition"
        })),
        data: Some(b.clone()),
        attrs: Some(if disk {
            &disk_attrs as &crate::base::core::AttrsFn<'_>
        } else {
            &part_attrs
        }),
        ..DeviceInfo::named(&b.name)
    });
    match r {
        Ok(d) => {
            if disk && let Some(sb) = SYS_BLOCK.get() {
                let _ = sb.create_link(b.name.as_bytes(), d.kobj());
            }
            b.kdev.call_once(|| Arc::downgrade(&d));
        }
        Err(e) => crate::printkln!("block: {}: {:?}", b.name, e),
    }
}

fn bdev_device_del(b: &BlockDevice) {
    if let Some(d) = b.kdev.get().and_then(|d| d.upgrade()) {
        if b.partno == 0
            && let Some(sb) = SYS_BLOCK.get()
        {
            sb.remove_child(b.name.as_bytes());
        }
        d.del();
    }
}

/// Register a disk below `parent` and its partitions (Linux
/// device_add_disk)
pub fn add_disk(
    disk: Arc<Disk>,
    parent: Option<&Arc<Device>>,
) -> Result<Arc<BlockDevice>, KernelError> {
    let whole = try_arc(BlockDevice::new(
        disk.clone(),
        0,
        0,
        disk.capacity(),
        disk.name.clone(),
    )?)?;
    // Hold `open_mutex` across whole-disk registration, devtmpfs/uevent
    // creation, and initial partition scan so no opener can race
    // `scan_partitions` (Linux `device_add_disk`).
    {
        let mut st = disk.open_mutex.lock();
        bdev_add(&mut st, &whole)?;
        bdev_device_add(&whole, parent);
        if disk.minors > 1 {
            scan_partitions(&mut st, &whole);
        }
    }
    Ok(whole)
}

/// Read the partition table and add a block device per partition
/// (Linux blk_add_partitions), under `open_mutex` (`st`)
fn scan_partitions(st: &mut OpenState, whole: &BlockDevice) {
    let parent = whole.kdev.get().and_then(|d| d.upgrade());
    let disk = &whole.disk;
    let mut rd = |s: u64, b: &mut [u8; 512]| bdev_rw_bytes(whole, BioOp::Read, s << 9, b);
    let parts = part::scan(&mut rd, whole.nr_sects(), disk.minors as usize);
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

/// Remove the block devices with `partno >= from`, partitions before
/// their disk, under `open_mutex` (`st`)
fn drop_bdevs(st: &mut OpenState, from: u16) {
    let n = u16::try_from(st.part_tbl.len()).unwrap_or(u16::MAX);
    for no in (from..n).rev() {
        if let Some(b) = bdev_del(st, no) {
            bdev_device_del(&b);
        }
    }
}

/// Ask a removable disk for its medium, at the disk's first open under
/// `open_mutex` (`st`): another one's size and partitions replace the
/// last one's (Linux sd_open, bdev_disk_changed); with no medium there
/// are none, and ENOMEDIUM. While the disk is open elsewhere it is not
/// asked, and the driver goes on refusing I/O to another medium: what
/// the openers have cached belongs to the last one
pub(super) fn check_media(st: &mut OpenState, disk: &Disk) -> Result<(), KernelError> {
    let Some(check) = disk.check_media.get() else {
        return Ok(());
    };
    let (medium, r) = match check(disk) {
        Ok(None) => return Ok(()),
        Ok(Some(m)) => (m, Ok(())),
        Err(KernelError::NoMedium) => {
            let none = Medium {
                sectors: 0,
                cache: disk.queue.cache(),
            };
            (none, Err(KernelError::NoMedium))
        }
        Err(e) => return Err(e),
    };
    let sectors = medium.sectors;
    let Some(whole) = st.part_tbl.first().cloned().flatten() else {
        return Err(KernelError::NoDeviceOrAddress);
    };
    if sectors == 0 && disk.capacity() == 0 {
        return r;
    }
    if disk.minors > 1 {
        drop_bdevs(st, 1);
    }
    super::bdev::kill_bdev(&whole);
    disk.set_medium(medium);
    whole.bd_inode.set_size(sectors << super::bio::SECTOR_SHIFT);
    if sectors != 0 && disk.minors > 1 {
        scan_partitions(st, &whole);
    }
    if let Some(d) = whole.kdev.get().and_then(|d| d.upgrade()) {
        uevent_env(&d, Action::Change, &[b"DISK_MEDIA_CHANGE=1".to_vec()]);
    }
    r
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

/// Unregister a disk and its partitions (Linux del_gendisk): new I/O
/// fails with EIO, open files get EIO, and the requests in flight
/// complete before it returns, so the driver may then stop the device
pub fn del_gendisk(disk: &Arc<Disk>) {
    // An orderly removal writes the cached data back first (Linux
    // blk_report_disk_dead(disk, false) -> bdev_mark_dead: sync_blockdev
    // of each block device), with no lock held: the writes sleep
    let bdevs: Vec<Arc<BlockDevice>> = disk
        .open_mutex
        .lock()
        .part_tbl
        .iter()
        .flatten()
        .cloned()
        .collect();
    for b in &bdevs {
        let _ = crate::block::bdev::sync_blockdev(b);
    }
    drop(bdevs);
    {
        // Under open_mutex, like a rescan: an open in progress either
        // finished before or sees the device dead
        let mut st = disk.open_mutex.lock();
        disk.queue.start_drain();
        drop_bdevs(&mut st, 0);
    }
    // Started requests complete before the bdi goes (Linux freezes the
    // queue before tearing the disk down)
    disk.queue.drain();
    disk_release(disk);
}

/// /proc/partitions (Linux show_partition): every block device with a
/// non-zero size, in device number order; gathered one device at a
/// time from the bdev superblock, formatted with no lock held
fn proc_partitions(m: &mut SeqBuf) -> Result<(), KernelError> {
    let mut all: Vec<Arc<BlockDevice>> = Vec::new();
    for_each_bdev(|b| {
        if b.nr_sects() != 0 {
            all.push(b.clone());
        }
    });
    all.sort_unstable_by_key(|b| b.dev);
    let _ = m.write_str("major minor  #blocks  name\n\n");
    for b in all {
        let _ = writeln!(
            m,
            "{:4}  {:7} {:10} {}",
            b.dev.major(),
            b.dev.minor(),
            b.nr_sects() >> 1,
            b.name
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(disk_name("vd", 0), "vda");
        assert_eq!(disk_name("vd", 25), "vdz");
        assert_eq!(disk_name("sd", 26), "sdaa");
        assert_eq!(disk_name("sd", 27), "sdab");
        assert_eq!(disk_name("sd", 26 + 26 * 26), "sdaaa");
        assert_eq!(part_name("vda", 3), "vda3");
        assert_eq!(part_name("nvme0n1", 1), "nvme0n1p1");
    }
}
