//! fs filesystems tests

mod autofs;
mod cpio_nodes;
mod ext4;
mod mount_api;
mod overlay;
mod tmpfs;
mod vfat_disk;
mod vfat_names;

pub(super) fn run_tests() {
    cpio_nodes::run_tests();
    crate::harness::isolated(b"VFAT_CI_DENTRY", vfat_names::run_tests);
    crate::harness::isolated(b"VFAT_DOTDOT", vfat_disk::run_tests);
    crate::harness::isolated(b"EXT4_RO_MOUNT", ext4::run_tests);
    crate::harness::isolated(b"MOUNT_API_FSOPEN", mount_api::run_tests);
    crate::harness::isolated(b"AUTOFS_DEV", autofs::run_tests);
    crate::harness::isolated(b"OVERLAY_SUNRPC", overlay::run_tests);
    tmpfs::run_tests();
}
