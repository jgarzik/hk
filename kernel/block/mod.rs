//! Storage stack
//!
//! Block layer (bios, blk-mq-lite, disks, partitions). Block and SCSI drivers
//! (`brd`, `scsi_mod`, `sd_mod`, `sg`) live exclusively in loadable `.ko`
//! modules under `modules/`.

pub mod blk_mq;
pub mod blkdev;
pub mod claim;
pub mod dio;
pub mod genhd;
pub mod part;
pub mod plug;

pub use blkdev::{
    Bio, BioOp, BioSeg, BlockDevice, BlockDriver, DevId, DevMajor, DevMinor, Disk, QueueLimits,
    RequestQueue, SECTOR_SIZE, get_blkdev, major, register_blkdev,
};
