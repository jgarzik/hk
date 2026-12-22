//! Storage stack
//!
//! Block layer (bios, blk-mq-lite, disks, partitions). Block and SCSI drivers
//! (`brd`, `scsi`) live exclusively in loadable `.ko` modules under
//! `modules/`.

pub mod bdev;
pub mod bio;
pub mod blk_mq;
pub mod claim;
pub mod dio;
pub mod flush;
pub mod gendisk;
pub mod genhd;
pub mod ioprio;
pub mod part;
pub mod plug;
pub mod queue;
pub mod request;

pub use crate::fs::chardev::DevId;
pub use bdev::{BlockDevice, get_blkdev};
