//! fs metadata tests

mod attributes;
mod dac;
mod fs_times;
mod permissions;
mod xattr;

pub(super) fn initial() {
    fs_times::run_tests();
}

pub(super) fn run_tests() {
    permissions::run_tests();
    dac::run_tests();
    attributes::run_tests();
    xattr::run_tests();
}
