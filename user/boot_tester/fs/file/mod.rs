//! fs file tests

mod anon_inode;
mod append;
mod bigio;
mod etxtbsy;
mod fifo;
mod fs_ops;
mod io;
pub(crate) mod open_flags;
mod pread_special;
mod splice;
mod sync;

pub(super) fn initial() {
    append::run_tests();
}

pub(super) fn run_tests() {
    io::run_tests();
    bigio::run_tests();
    fs_ops::run_tests();
    open_flags::run_tests();
    sync::run_tests();
    fifo::run_tests();
    splice::run_tests();
    anon_inode::run_tests();
    etxtbsy::run_tests();
    pread_special::run_tests();
}
