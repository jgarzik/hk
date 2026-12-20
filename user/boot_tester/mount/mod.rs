//! Mount tests: the mount tree, flags, propagation and what /proc and

mod detach;
mod dpath_umount;
mod mntns_check;
mod mount_poll;
mod mount_race;
mod mountflags;
pub(crate) mod mountinfo;
mod mounts;
mod pnode;

pub fn run_tests() {
    mountflags::run_tests();
    mounts::run_tests();
    mntns_check::run_tests();
    mountinfo::run_tests();
    mount_poll::run_tests();
    pnode::run_tests();
    detach::run_tests();
    mount_race::run_tests();
    crate::harness::isolated(b"DPATH_UMOUNT", dpath_umount::run_tests);
}
