//! Block devices and direct I/O tests

pub mod ahci;
pub mod bdev_excl;
pub mod bufhead;
pub mod dio;
pub mod dio_alias;
pub mod dio_bench;
pub mod dio_nowait;
pub mod dio_pin;
pub mod dio_stack;
pub mod dioalign;
pub mod disk;
pub mod dsync;
pub mod limits;
pub mod mmap_dirty;
pub mod nvme;
pub mod odirect;
pub mod scsi;
pub mod vfat_dio;
pub mod writeback;
