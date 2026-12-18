//! Storage stack
//!
//! Block layer (bios, blk-mq-lite, disks, partitions) and in-kernel ramdisk.
//! SCSI (`scsi_mod`, `sd_mod`, `sg`) lives exclusively in loadable `.ko`
//! modules under `modules/drivers/scsi/`.

pub mod blk_mq;
pub mod blkdev;
pub mod claim;
pub mod dio;
pub mod genhd;
pub mod part;
pub mod plug;
pub mod ramdisk;

pub use blkdev::{
    Bio, BioOp, BioSeg, BlockDevice, BlockDriver, DevId, DevMajor, DevMinor, Disk, QueueLimits,
    RequestQueue, SECTOR_SIZE, get_blkdev, major, register_blkdev,
};
pub use ramdisk::{create_ramdisk, create_ramdisk_from_data};
