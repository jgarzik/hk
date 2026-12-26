//! Generic disk (`Disk` / Linux `struct gendisk`) and block major registry
//!
//! Linux reference: `block/genhd.c`, `include/linux/blkdev.h`.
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
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub use crate::fs::chardev::{DevId, DevMajor, DevMinor};
use crate::mm::cache::writeback::{BdiWriteback, bdi_register, bdi_unregister};
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use super::bdev::{BdevOpen, BlockDevice, Medium};
use super::queue::RequestQueue;

/// Fixed block major numbers (Linux include/uapi/linux/major.h)
pub mod major {
    use super::DevMajor;

    /// RAM disks
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const RAMDISK: DevMajor = 1;
    /// SCSI disks sda..sdp (16 minors each)
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const SCSI_DISK: DevMajor = 8;
}

// ============================================================================
// Major numbers (Linux register_blkdev)
// ============================================================================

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

// ============================================================================
// Disks
// ============================================================================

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

/// Forget a disk's writeback state (Linux del_gendisk, with genhd)
pub(super) fn disk_release(disk: &Disk) {
    bdi_unregister(&disk.bdi);
}

#[cfg(test)]
mod tests {
    use super::*;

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
