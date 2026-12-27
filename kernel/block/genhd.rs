//! Generic disk (`Disk` / Linux `struct gendisk`), block major registry,
//! disk registration and naming (Linux `block/genhd.c`, `include/linux/blkdev.h`).
//!
//! `add_disk` registers the whole-disk block device as a block-class
//! device (its sysfs directory, `/sys/block` link, devtmpfs node and
//! uevent) and delegates partition table scanning to `block::part`;
//! `/proc/partitions` lists every block device.
//!
//! ## Locking (doc/LOCKING.md 3.10, Block Device Subsystem)
//!
//! - `MAJORS` (sleeping `sync::Mutex`, Linux `major_names_lock`): block major numbers.
//! - `Disk.open_mutex` (sleeping `sync::Mutex`, Linux `disk->open_mutex`):
//!   serializes opens, releases and partition rescans and owns the
//!   disk's `part_tbl`; I/O, the inode cache and devtmpfs node updates
//!   happen under it.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use spin::Once;

use crate::base::uevent::{Action, uevent_env};
use crate::base::{Class, ClassOps, ClassReg, Device, DeviceInfo, device_create};
pub use crate::fs::chardev::{DevId, DevMajor, DevMinor};
use crate::fs::filesystems::kernfs::{self, KNode};
use crate::fs::seq_file::SeqBuf;
use crate::mm::cache::writeback::{BdiWriteback, bdi_register, bdi_unregister};
use crate::util::error::KernelError;
use crate::util::kalloc::{box_nofail, try_arc};

use super::bdev::{BdevOpen, BlockDevice, Medium, bdev_add, bdev_del, for_each_bdev};
use super::part;
use super::queue::{RequestQueue, WriteCache};

// Major numbers (Linux register_blkdev)

/// Highest major handed out dynamically (Linux searches 254 down to 1)
const DYN_MAJOR_MAX: DevMajor = 254;

/// Block majors in use (Linux major_names, under the major_names_lock
/// mutex)
static MAJORS: crate::sync::Mutex<BTreeMap<DevMajor, alloc::borrow::Cow<'static, str>>> =
    crate::sync::Mutex::new(BTreeMap::new());

/// Register block major `major` with an owned or static name (for loadable `.ko` modules).
pub fn register_blkdev_dyn(
    major: DevMajor,
    name: alloc::borrow::Cow<'static, str>,
) -> Result<DevMajor, KernelError> {
    let mut m = MAJORS.lock();
    let major = if major == 0 {
        (1..=DYN_MAJOR_MAX)
            .rev()
            .find(|n| !m.contains_key(n))
            .ok_or(KernelError::Busy)?
    } else if m.get(&major).is_some_and(|n| n.as_ref() != name.as_ref()) {
        return Err(KernelError::Busy);
    } else {
        major
    };
    m.entry(major).or_insert(name);
    Ok(major)
}

/// Unregister block major `major` previously registered under `name`
/// (Linux `unregister_blkdev`).
pub fn unregister_blkdev(major: DevMajor, name: &str) {
    let mut m = MAJORS.lock();
    if m.get(&major).is_some_and(|n| n.as_ref() == name) {
        m.remove(&major);
    }
}

// Disks

/// What a disk's `open_mutex` guards beyond serializing opens,
/// releases and rescans
pub(super) struct OpenState {
    /// Partitions currently open (Linux open_partitions)
    pub(super) open_partitions: u32,
    /// Total opens across whole disk and partitions (pins `Disk.owner`)
    pub(super) total_openers: usize,
    /// Module reference held while `total_openers > 0`
    pub(super) mod_ref: Option<crate::module::ModuleRef>,
    /// Per-partition opener counts indexed by `partno` (Linux `bd_openers`),
    /// exclusively accessed under `Disk.open_mutex`.
    pub(super) part_openers: Box<[u32]>,
    /// Its block devices by partition number, the whole disk at 0, one
    /// slot per minor (Linux disk->part_tbl); each holds a reference
    pub(super) part_tbl: Box<[Option<Arc<BlockDevice>>]>,
}

/// A disk's CHS geometry and a block device's first sector (Linux
/// struct hd_geometry, HDIO_GETGEO)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HdGeometry {
    pub heads: u8,
    pub sectors: u8,
    pub cylinders: u16,
    pub start: u64,
}

/// Linux `struct hd_geometry` (64-bit LP64 user layout: 16 bytes, explicit pad)
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UserHdGeometry {
    pub heads: u8,
    pub sectors: u8,
    pub cylinders: u16,
    pub _pad: u32,
    pub start: u64,
}
crate::pod!(UserHdGeometry {
    heads,
    sectors,
    cylinders,
    _pad,
    start
});
const _: () = assert!(core::mem::size_of::<UserHdGeometry>() == 16);

impl HdGeometry {
    /// Convert into the 64-bit Linux `struct hd_geometry` user ABI layout
    pub fn to_user(self) -> UserHdGeometry {
        UserHdGeometry {
            heads: self.heads,
            sectors: self.sectors,
            cylinders: self.cylinders,
            _pad: 0,
            start: self.start,
        }
    }
}

/// A driver's HDIO_GETGEO (Linux block_device_operations.getgeo): fills
/// in the geometry, `start` already set and the driver's to override
pub type GetGeo = fn(&Disk, &mut HdGeometry) -> Result<(), KernelError>;

/// A driver's custom block device ioctl handler (Linux
/// `block_device_operations.ioctl`, e.g. `sd_ioctl` for `SG_IO`).
pub type DiskIoctl = fn(&Disk, BdevOpen, u32, u64) -> Result<i64, KernelError>;

/// A removable disk's check at the first open (Linux sd_open's
/// disk_check_media_change and sd_revalidate_disk): the size in sectors
/// of a medium that is not the last one seen; ENOMEDIUM without one
pub type CheckMedia = fn(&Disk) -> Result<Option<Medium>, KernelError>;

/// Next disk sequence number (Linux diskseq: an atomic64 counter; only
/// uniqueness matters)
static DISKSEQ: AtomicU64 = AtomicU64::new(1);

/// A disk (Linux struct gendisk)
pub struct Disk {
    pub major: DevMajor,
    pub first_minor: DevMinor,
    /// Minors reserved: 1 + the most partitions (1 = no partitions)
    pub minors: u16,
    pub name: String,
    /// Size in sectors: changes only with a removable disk's medium, at
    /// its first open under `open_mutex`, when nothing else uses the
    /// disk; a lone value, read lock-free (Linux part0's bd_nr_sectors)
    capacity: AtomicU64,
    /// Write-protected by the device, fixed before the disk is added
    /// (Linux GD_READ_ONLY)
    ro: bool,
    /// The whole disk's BLKROSET flag (Linux BD_READ_ONLY of part0,
    /// which get_disk_ro tests for every partition); here, so a
    /// partition's write checks it without the part table
    pub(super) part0_ro: AtomicBool,
    pub queue: RequestQueue,
    pub bdi: Arc<BdiWriteback>,
    /// Opens, releases and rescans (Linux open_mutex), and the state
    /// they share
    pub(super) open_mutex: crate::sync::Mutex<OpenState>,
    /// Its devices' exclusive claims (Linux bd_holder, bd_holders,
    /// bd_claiming), under `claim::BDEV_LOCK`
    pub(super) claims: super::claim::DiskClaims,
    /// Sequence number, unique for the boot: a new one with each medium
    /// (Linux diskseq), as lock-free as `capacity`
    seq: AtomicU64,
    /// Driver state freed with the disk, after its last reference
    /// (Linux private_data with fops->free_disk: a driver's disk index)
    pub private: spin::Once<Box<dyn core::any::Any + Send + Sync>>,
    /// The driver's HDIO_GETGEO, set before the disk is added; none:
    /// ENOTTY (Linux fops->getgeo)
    pub getgeo: spin::Once<GetGeo>,
    /// The driver's custom ioctl handler, set before the disk is added;
    /// none: ENOTTY (Linux fops->ioctl)
    pub ioctl: spin::Once<DiskIoctl>,
    /// A removable disk's check for another medium, set before the disk
    /// is added; none: not removable (Linux GENHD_FL_REMOVABLE)
    pub check_media: spin::Once<CheckMedia>,
    /// Owning loadable module (Linux `fops->owner`), pinned while any opener
    /// holds the whole disk or a partition.
    pub owner: spin::Once<Arc<crate::module::Module>>,
}

impl Disk {
    pub fn new(
        major: DevMajor,
        first_minor: DevMinor,
        minors: u16,
        name: String,
        capacity: u64,
        queue: RequestQueue,
        ro: bool,
    ) -> Result<Arc<Self>, KernelError> {
        // Linux __add_disk: each of the disk's minors is one of a dev_t
        // (EINVAL), so its partitions' numbers are too
        let last = u32::from(minors.max(1)) - 1;
        let dev = DevId::try_new(major, first_minor).ok_or(KernelError::InvalidArgument)?;
        first_minor
            .checked_add(last)
            .and_then(|m| DevId::try_new(major, m))
            .ok_or(KernelError::InvalidArgument)?;
        let slots = usize::from(minors.max(1));
        let part_tbl = crate::util::kmem::try_vec(slots, None)?;
        let part_openers = crate::util::kmem::try_vec(slots, 0u32)?;
        let claims = super::claim::Claims::new(usize::from(minors))?;
        let bdi = bdi_register(dev);
        let wb = bdi.clone();
        try_arc(Self {
            major,
            first_minor,
            minors,
            name,
            capacity: AtomicU64::new(capacity),
            ro,
            part0_ro: AtomicBool::new(false),
            queue,
            bdi,
            open_mutex: crate::sync::Mutex::new(OpenState {
                open_partitions: 0,
                total_openers: 0,
                mod_ref: None,
                part_openers: part_openers.into_boxed_slice(),
                part_tbl: part_tbl.into_boxed_slice(),
            }),
            claims: crate::sync::LockedBy::new(claims),
            seq: AtomicU64::new(DISKSEQ.fetch_add(1, Ordering::Relaxed)),
            private: spin::Once::new(),
            getgeo: spin::Once::new(),
            ioctl: spin::Once::new(),
            check_media: spin::Once::new(),
            owner: spin::Once::new(),
        })
        .inspect_err(|_| bdi_unregister(&wb))
    }

    /// Capacity in sectors
    pub fn capacity(&self) -> u64 {
        self.capacity.load(Ordering::Relaxed)
    }

    /// Its sequence number (Linux diskseq)
    pub fn seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed)
    }

    /// Medium `m` is in the disk (Linux set_capacity, inc_diskseq,
    /// sd_set_flush_flag), under `open_mutex`
    pub(super) fn set_medium(&self, m: Medium) {
        self.capacity.store(m.sectors, Ordering::Relaxed);
        self.queue.set_cache(m.cache);
        let seq = DISKSEQ.fetch_add(1, Ordering::Relaxed);
        self.seq.store(seq, Ordering::Relaxed);
    }

    /// Read-only, by the device or BLKROSET on the whole disk (Linux
    /// get_disk_ro)
    pub fn ro(&self) -> bool {
        self.ro || self.part0_ro.load(Ordering::Relaxed)
    }

    /// Its block devices, whole disk first (its `part_tbl`, under
    /// `open_mutex`)
    pub fn bdevs(&self) -> Vec<Arc<BlockDevice>> {
        let st = self.open_mutex.lock();
        st.part_tbl.iter().flatten().cloned().collect()
    }
}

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
pub(super) fn bdev_device_add(b: &Arc<BlockDevice>, parent: Option<&Arc<Device>>) {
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
            part::scan_partitions(&mut st, &whole);
        }
    }
    Ok(whole)
}

/// Remove the block devices with `partno >= from`, partitions before
/// their disk, under `open_mutex` (`st`)
pub(super) fn drop_bdevs(st: &mut OpenState, from: u16) {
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
        part::scan_partitions(st, &whole);
    }
    if let Some(d) = whole.kdev.get().and_then(|d| d.upgrade()) {
        uevent_env(&d, Action::Change, &[b"DISK_MEDIA_CHANGE=1".to_vec()]);
    }
    r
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
    bdi_unregister(&disk.bdi);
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
    }

    /// struct hd_geometry: heads, sectors, cylinders, padding, start
    #[test]
    fn hd_geometry_layout() {
        let g = HdGeometry {
            heads: 16,
            sectors: 63,
            cylinders: 0x0102,
            start: 198656,
        };
        let u = g.to_user();
        let b = crate::util::pod::IntoBytes::as_bytes(&u);
        assert_eq!(b[..4], [16, 63, 0x02, 0x01]);
        assert_eq!(b[4..8], [0; 4]);
        assert_eq!(b[8..], 198656u64.to_le_bytes());
    }
}
