//! fs paths tests

mod deep_chain;
pub(crate) mod dirents;
mod dpath_rename;
mod emptypath;
mod errno_pass;
mod fhandle;
mod linkat;
mod namei;
mod o_path;
mod openat2;
mod rename2;
mod reopen;
mod resolve;
mod vfs;

pub(super) fn initial() {
    vfs::run_tests();
    dirents::run_tests();
    namei::run_tests();
}

pub(super) fn run_tests() {
    rename2::run_tests();
    linkat::run_tests();
    o_path::run_tests();
    openat2::run_tests();
    resolve::run_tests();
    emptypath::run_tests();
    fhandle::run_tests();
    reopen::run_tests();
    deep_chain::run_tests();
    crate::harness::isolated(b"DPATH_RENAME", dpath_rename::run_tests);
    errno_pass::run_tests();
}
