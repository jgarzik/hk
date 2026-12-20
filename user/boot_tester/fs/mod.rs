//! Filesystem and VFS tests

pub(crate) mod file;
mod filesystems;
pub(crate) mod fs_common;
mod locks;
mod metadata;
mod notify;
pub(crate) mod paths;

pub fn initial() {
    paths::initial();
    file::initial();
    metadata::initial();
}

pub fn run_tests() {
    file::run_tests();
    paths::run_tests();
    metadata::run_tests();
    filesystems::run_tests();
    notify::run_tests();
    locks::run_tests();
}
