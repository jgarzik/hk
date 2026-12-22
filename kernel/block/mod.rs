//! Storage stack
//!
//! Block layer (bios, blk-mq-lite, disks, partitions). Block and SCSI drivers
//! (`brd`, `scsi`) live exclusively in loadable `.ko` modules under
//! `modules/`.

pub mod blk_mq;
pub mod blkdev;
pub mod claim;
pub mod dio;
pub mod genhd;
pub mod ioprio;
pub mod part;
pub mod plug;

pub use blkdev::{BlockDevice, DevId, get_blkdev};
