//! SCSI Disk Driver (`sd`, Linux `drivers/scsi/sd.c`)
//!
//! A `SCSI_BUS` driver matching direct-access block devices (`TYPE_DISK`,
//! `TYPE_MOD`, `TYPE_RBC`). For each bound `ScsiDevice`, `sd_probe` creates:
//! - `/sys/class/scsi_disk/H:C:I:L` (`cache_type`, `FUA`, `allow_restart`,
//!   `manage_start_stop`, `protection_type`), and
//! - a `gendisk` (`sda`, `sdb`, ... on block major 8, 16 minors each) parented
//!   under the `ScsiDevice` (`/sys/devices/.../H:C:I:L/block/sda`).
//!
//! Bios become synchronous SCSI `READ(10/16)`, `WRITE(10/16)`, and
//! `SYNCHRONIZE CACHE(10)` commands in the submitter's thread context.
#![expect(clippy::undocumented_unsafe_blocks)] // TODO(unsafe): SAFETY comments (doc/UNSAFE.md)

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::any::Any;
use core::fmt::Write;
use core::mem::MaybeUninit;

use crate::base::{Bound, Device, DeviceInfo, Driver, device_create};
use crate::fs::kernfs;
use crate::util::error::KernelError;
use crate::util::kalloc::{try_arc, try_box};

use super::blkdev::{
    Bio, BioOp, BlockDevice, BlockDriver, Disk, QueueLimits, RequestQueue, SECTOR_SHIFT, bio_endio,
    major, register_blkdev,
};
use super::genhd::{add_disk, del_gendisk, disk_name};
use super::scsi::{
    Capacity, Cdb, ReadCapacityData, ScsiCommand, ScsiError, ScsiResult, capacity_16, device_type,
};
pub use super::scsi_midlayer::ScsiDeviceState;
use super::scsi_midlayer::{SCSI_BUS, SCSI_DISK_CLASS, ScsiDevice, ScsiDriverIds};

/// Execute `TEST UNIT READY` via `ScsiDevice` with retries (USB MSC devices
/// often return `UNIT ATTENTION` right after attach).
fn sdev_test_unit_ready(sdev: &ScsiDevice) -> ScsiResult<()> {
    const MAX_RETRIES: u32 = 5;
    let cmd = ScsiCommand::no_data(Cdb::test_unit_ready(), 5000);
    for attempt in 0..MAX_RETRIES {
        match sdev.execute(&cmd) {
            Ok(_) => return Ok(()),
            Err(e) => {
                if attempt + 1 < MAX_RETRIES {
                    for _ in 0..100 {
                        for _ in 0..10000 {
                            core::hint::spin_loop();
                        }
                    }
                } else {
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

/// Execute `READ CAPACITY(10)` (falling back to `READ CAPACITY(16)` when last
/// LBA is `u32::MAX`) via `ScsiDevice`.
fn sdev_read_capacity(sdev: &ScsiDevice) -> ScsiResult<Capacity> {
    let mut data = try_box(ReadCapacityData {
        last_lba: [0; 4],
        block_length: [0; 4],
    })
    .map_err(|_| ScsiError::NoMemory)?;
    let cmd = ScsiCommand::read(
        Cdb::read_capacity_10(),
        (&raw mut *data).cast::<u8>(),
        8,
        5000,
    );
    sdev.execute(&cmd)?;
    if data.last_lba() != u32::MAX {
        return Ok(Capacity {
            blocks: data.total_blocks(),
            block_size: data.block_length(),
        });
    }
    let mut d16 = try_box([0u8; 32]).map_err(|_| ScsiError::NoMemory)?;
    let cmd = ScsiCommand::read(Cdb::read_capacity_16(), d16.as_mut_ptr(), 32, 5000);
    sdev.execute(&cmd)?;
    Ok(capacity_16(&d16))
}

/// SCSI Disk device state (backed by a midlayer [`ScsiDevice`]).
pub struct ScsiDisk {
    sdev: Arc<ScsiDevice>,
    capacity_sectors: u64,
    sector_size: u32,
}

impl ScsiDisk {
    /// Probe capacity/readiness of a midlayer [`ScsiDevice`].
    #[inline(never)]
    pub fn probe(sdev: Arc<ScsiDevice>) -> ScsiResult<Self> {
        crate::printkln!("sd {}: probing", sdev.name());
        sdev_test_unit_ready(&sdev)?;
        let cap = sdev_read_capacity(&sdev)?;

        // Device-reported geometry is untrusted (Linux sd_read_capacity):
        // 512..4096-byte power-of-two sectors only.
        let sector_size = cap.block_size;
        if !(512..=4096).contains(&sector_size) || !sector_size.is_power_of_two() {
            crate::printkln!(
                "sd {}: unsupported sector size {}",
                sdev.name(),
                sector_size
            );
            return Err(ScsiError::NotSupported);
        }
        let capacity_sectors = cap.blocks;
        if capacity_sectors
            .checked_mul(u64::from(sector_size))
            .is_none()
        {
            crate::printkln!(
                "sd {}: capacity of {} blocks too big",
                sdev.name(),
                capacity_sectors
            );
            return Err(ScsiError::NotSupported);
        }

        Ok(Self {
            sdev,
            capacity_sectors,
            sector_size,
        })
    }

    pub fn sdev(&self) -> &Arc<ScsiDevice> {
        &self.sdev
    }

    pub fn capacity_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    fn use_16(&self) -> bool {
        self.capacity_sectors > u64::from(u32::MAX)
    }

    pub fn sector_size(&self) -> u32 {
        self.sector_size
    }

    pub fn capacity_bytes(&self) -> u64 {
        self.capacity_sectors
            .saturating_mul(u64::from(self.sector_size))
    }

    fn rw(&self, cmd: &ScsiCommand, len: usize) -> ScsiResult<usize> {
        let n = self.sdev.execute(cmd)?;
        if n < len {
            return Err(ScsiError::IoError);
        }
        Ok(n)
    }

    pub fn read_sectors(&self, lba: u64, count: u32, buf: &mut [u8]) -> ScsiResult<usize> {
        if !self.sdev.accepts_io() {
            return Err(ScsiError::NoDevice);
        }
        let expected_len = count as usize * self.sector_size as usize;
        if buf.len() < expected_len {
            return Err(ScsiError::IllegalRequest);
        }
        let cmd = ScsiCommand::read(
            Cdb::rw(false, lba, count, self.use_16()),
            buf.as_mut_ptr(),
            expected_len,
            30000,
        );
        self.rw(&cmd, expected_len)
    }

    pub fn write_sectors(&self, lba: u64, count: u32, buf: &[u8]) -> ScsiResult<usize> {
        if !self.sdev.accepts_io() {
            return Err(ScsiError::NoDevice);
        }
        let expected_len = count as usize * self.sector_size as usize;
        if buf.len() < expected_len {
            return Err(ScsiError::IllegalRequest);
        }
        let cmd = ScsiCommand::write(
            Cdb::rw(true, lba, count, self.use_16()),
            buf.as_ptr().cast_mut(),
            expected_len,
            30000,
        );
        self.rw(&cmd, expected_len)
    }

    pub fn sync_cache(&self) -> ScsiResult<()> {
        if !self.sdev.accepts_io() {
            return Err(ScsiError::NoDevice);
        }
        let cmd = ScsiCommand::no_data(Cdb::synchronize_cache_10(), 60000);
        self.sdev.execute(&cmd)?;
        Ok(())
    }
}

/// Bio-based `BlockDriver` wrapping a [`ScsiDisk`].
pub struct ScsiDiskDriver {
    disk: Arc<ScsiDisk>,
    /// Disk index, freed when the last reference to the driver drops.
    _index: SdIndex,
}

impl ScsiDiskDriver {
    fn do_bio(&self, bio: &Bio) -> Result<(), KernelError> {
        let ss = u64::from(self.disk.sector_size());
        if bio.op == BioOp::Flush {
            return self.disk.sync_cache().map_err(|_| KernelError::Io);
        }
        let mut pos = bio.sector << SECTOR_SHIFT;
        for seg in &bio.segs {
            if !pos.is_multiple_of(ss) || !(seg.len as u64).is_multiple_of(ss) {
                return Err(KernelError::Io);
            }
            let (lba, n) = (pos / ss, (seg.len as u64 / ss) as u32);
            let p = unsafe { crate::arch::phys_to_virt(seg.frame).add(seg.offset) };
            let r = if bio.op == BioOp::Write {
                let buf = unsafe { core::slice::from_raw_parts(p.cast_const(), seg.len) };
                self.disk.write_sectors(lba, n, buf)
            } else {
                let buf = unsafe { core::slice::from_raw_parts_mut(p, seg.len) };
                self.disk.read_sectors(lba, n, buf)
            };
            r.map_err(|_| KernelError::Io)?;
            pos += seg.len as u64;
        }
        Ok(())
    }
}

impl BlockDriver for ScsiDiskDriver {
    fn submit_bio(&self, mut bio: Box<Bio>) {
        bio.status = self.do_bio(&bio);
        bio_endio(bio);
    }
}

/// Minors per disk: the disk and 15 partitions (Linux `SD_MINORS`)
const SD_MINORS: u16 = 16;

/// Disks on major 8 (its 256 minors)
const SD_MAX: u32 = 16;

/// Disk indexes in use (Linux `sd_index_ida`)
static SD_INDEX: crate::util::ida::Ida = crate::util::ida::Ida::new();

struct SdIndex(u32);

impl SdIndex {
    fn alloc() -> Result<Self, KernelError> {
        let i = SD_INDEX.alloc();
        if i >= SD_MAX {
            SD_INDEX.free(i);
            return Err(KernelError::NoSpace);
        }
        Ok(Self(i))
    }
}

impl Drop for SdIndex {
    fn drop(&mut self) {
        SD_INDEX.free(self.0);
    }
}

// ============================================================================
// `SCSI_BUS` driver registration (`SD_DRIVER`) and `/sys/class/scsi_disk`
// ============================================================================

static SD_TYPES: [u8; 3] = [device_type::DISK, device_type::MOD, device_type::RBC];
static SD_IDS: ScsiDriverIds = ScsiDriverIds::Types(&SD_TYPES);

/// The SCSI Disk Driver on `SCSI_BUS` (Linux `sd_template`).
pub static SD_DRIVER: Driver = Driver::new("sd", &SCSI_BUS, None, &SD_IDS, sd_probe);

fn scsi_disk_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    dev.create_file(
        b"cache_type",
        0o444,
        kernfs::show(|o| {
            let _ = writeln!(o, "write through");
        }),
    )?;
    dev.create_file(
        b"FUA",
        0o444,
        kernfs::show(|o| {
            let _ = writeln!(o, "0");
        }),
    )?;
    dev.create_file(
        b"allow_restart",
        0o444,
        kernfs::show(|o| {
            let _ = writeln!(o, "0");
        }),
    )?;
    dev.create_file(
        b"manage_start_stop",
        0o444,
        kernfs::show(|o| {
            let _ = writeln!(o, "0");
        }),
    )?;
    dev.create_file(
        b"protection_type",
        0o444,
        kernfs::show(|o| {
            let _ = writeln!(o, "0");
        }),
    )?;
    Ok(())
}

struct BoundSd {
    bdev: Arc<BlockDevice>,
    scsi_disk: Arc<ScsiDisk>,
    disk_cls: Arc<Device>,
}

impl Bound for BoundSd {
    fn as_any(&self) -> &dyn Any {
        self
    }

    fn shutdown(&self) {
        let _ = self.scsi_disk.sync_cache();
    }

    fn remove(&self) {
        let all = self.bdev.disk.bdevs();
        let pages: u64 = all.iter().map(|b| b.bd_inode.i_mapping().nrpages()).sum();
        del_gendisk(&self.bdev.disk);
        self.disk_cls.del();
        crate::printkln!(
            "sd {}: {} removed ({} cached pages freed)",
            self.scsi_disk.sdev().name(),
            self.bdev.name,
            pages
        );
    }
}

fn sd_probe(dev: &Arc<Device>) -> Result<Box<dyn Bound>, KernelError> {
    let sdev = dev.data_arc::<ScsiDevice>().ok_or(KernelError::NoDevice)?;
    let slot = try_box(MaybeUninit::<BoundSd>::uninit())?;

    let scsi_disk = try_arc(ScsiDisk::probe(sdev.clone()).map_err(|e| match e {
        ScsiError::NoMemory => KernelError::OutOfMemory,
        _ => KernelError::NoDevice,
    })?)?;

    let index = SdIndex::alloc()?;
    let i = index.0;
    register_blkdev(major::SCSI_DISK, "sd")?;

    let ss = scsi_disk.sector_size();
    let limits = QueueLimits {
        logical_block_size: ss,
        physical_block_size: ss,
        dma_alignment: ss.saturating_sub(1),
        ..QueueLimits::default()
    };
    let q = RequestQueue::new_bio(
        try_arc(ScsiDiskDriver {
            disk: scsi_disk.clone(),
            _index: index,
        })?,
        limits,
        true,
    );
    let name = disk_name("sd", i);
    let disk = Disk::new(
        major::SCSI_DISK,
        i as u16 * SD_MINORS,
        SD_MINORS,
        name.clone(),
        scsi_disk.capacity_bytes() >> SECTOR_SHIFT,
        q,
        false,
    )?;
    // Expose `ScsiDevice` on the `Disk` for `SG_IO` / `SG_GET_SCSI_ID` ioctls
    let priv_sdev = try_box(sdev.clone())?;
    disk.private.call_once(|| priv_sdev);
    disk.ioctl.call_once(|| super::sg::sd_ioctl);

    let disk_cls = device_create(DeviceInfo {
        name: sdev.name(),
        parent: Some(dev),
        class: Some(&SCSI_DISK_CLASS),
        data: Some(sdev.clone()),
        attrs: Some(scsi_disk_attrs),
        ..Default::default()
    })?;

    let bdev = match add_disk(disk, Some(dev)) {
        Ok(b) => b,
        Err(e) => {
            disk_cls.del();
            return Err(e);
        }
    };

    crate::printkln!(
        "sd {}: [{}] {} ({} MB, {} byte sectors)",
        sdev.name(),
        name,
        core::str::from_utf8(sdev.model_raw()).unwrap_or("").trim(),
        scsi_disk.capacity_bytes() / (1024 * 1024),
        ss
    );

    Ok(Box::write(
        slot,
        BoundSd {
            bdev,
            scsi_disk,
            disk_cls,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::super::scsi_midlayer::device_state_legal as legal;
    use super::{ScsiDeviceState as S, *};

    #[test]
    fn state_transitions() {
        assert!(legal(S::Running, S::Cancel));
        assert!(legal(S::Cancel, S::Del));
        assert!(!legal(S::Del, S::Running));
        assert!(!legal(S::Cancel, S::Running));
        assert!(!legal(S::Running, S::Del));
        assert!(legal(S::Offline, S::Running));
    }

    #[test]
    fn cdbs() {
        use crate::block::scsi::{Cdb, capacity_16, opcode};
        let c = Cdb::rw(false, 5, 8, false);
        assert_eq!((c.len, c.bytes[0]), (10, opcode::READ_10));
        let c = Cdb::rw(true, 1 << 32, 8, false);
        assert_eq!((c.len, c.bytes[0]), (16, opcode::WRITE_16));
        assert_eq!(&c.bytes[2..10], &(1u64 << 32).to_be_bytes());
        assert_eq!(&c.bytes[10..14], &8u32.to_be_bytes());
        assert_eq!(Cdb::rw(false, 0, 0x1_0000, false).len, 16);
        assert_eq!(Cdb::rw(false, 0, 1, true).len, 16);
        let c = Cdb::read_capacity_16();
        assert_eq!((c.bytes[0], c.bytes[1], c.bytes[13]), (0x9e, 0x10, 32));
        let mut d = [0u8; 32];
        d[0..8].copy_from_slice(&0x1_2345_6789u64.to_be_bytes());
        d[8..12].copy_from_slice(&4096u32.to_be_bytes());
        let cap = capacity_16(&d);
        assert_eq!((cap.blocks, cap.block_size), (0x1_2345_678a, 4096));
    }

    #[test]
    fn index_reuse() {
        let a = SdIndex::alloc().unwrap();
        let b = SdIndex::alloc().unwrap();
        assert_eq!((a.0, b.0), (0, 1));
        drop(a);
        let c = SdIndex::alloc().unwrap();
        assert_eq!(c.0, 0);
        let rest: alloc::vec::Vec<_> = (2..SD_MAX).map(|_| SdIndex::alloc().unwrap()).collect();
        assert!(SdIndex::alloc().is_err());
        drop(rest);
        assert_eq!(SdIndex::alloc().unwrap().0, 2);
    }
}
