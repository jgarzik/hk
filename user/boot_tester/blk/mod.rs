//! Block devices and direct I/O tests

mod ahci;
mod bdev_excl;
mod bufhead;
mod clean_race;
pub(crate) mod dio;
mod dio_alias;
pub(crate) mod dio_bench;
mod dio_nowait;
mod dio_pin;
mod dio_stack;
mod dioalign;
mod disk;
pub(crate) mod dsync;
mod iscsi;
mod limits;
mod mmap_dirty;
mod nvme;
mod odirect;
mod scsi;
mod vfat_dio;
mod writeback;

pub fn run_tests() {
    crate::harness::isolated(b"BLK", disk::run_tests);
    limits::run_tests();
    odirect::run_tests();
    dioalign::run_tests();
    dsync::run_tests();
    bufhead::run_tests();
    dio_pin::run_tests();
    dio_alias::run_tests();
    dio::run_tests();
    vfat_dio::run_tests();
    bdev_excl::run_tests();
    dio_stack::run_tests();
    mmap_dirty::run_tests();
    clean_race::run_tests();
    dio_nowait::run_tests();
    writeback::run_tests();
    dio_bench::run_tests();
}

pub fn drivers() {
    ahci::run_tests();
    scsi::run_tests();
    iscsi::run_tests();
    nvme::run_tests();
}
