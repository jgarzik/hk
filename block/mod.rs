//! Storage stack
//!
//! Block layer (bios, blk-mq-lite, disks, partitions), the SCSI command
//! layer and the disk drivers.

pub mod blk_mq;
pub mod blkdev;
pub mod claim;
pub mod dio;
pub mod genhd;
pub mod part;
pub mod plug;
pub mod ramdisk;

// SCSI layer
pub mod scsi;
pub mod scsi_midlayer;
pub mod sd;
pub mod sg;

pub use blkdev::{
    Bio, BioOp, BioSeg, BlockDevice, BlockDriver, DevId, DevMajor, DevMinor, Disk, QueueLimits,
    RequestQueue, SECTOR_SIZE, get_blkdev, major, register_blkdev,
};
pub use ramdisk::{create_ramdisk, create_ramdisk_from_data};
pub use scsi::{Cdb, DataDirection, ScsiCommand, ScsiCompletion, ScsiError, ScsiHost, ScsiResult};
pub use scsi_midlayer::{
    SCSI_BUS, SCSI_DEVICE_CLASS, SCSI_DISK_CLASS, SCSI_GENERIC_CLASS, SCSI_HOST_CLASS, ScsiDevice,
    ScsiDeviceState, ScsiDriverIds, ScsiHostDev, ScsiHostState, scsi_add_host, scsi_host_alloc,
    scsi_init, scsi_remove_device, scsi_remove_host, scsi_scan_host,
};
pub use sd::{SD_DRIVER, ScsiDisk};
pub use sg::sg_init;
