//! net socket tests

pub(crate) mod disconnect;
mod fasync_tap;
mod mmsg;
mod sock_diag;
mod sock_filter;
pub(crate) mod sockcm;
mod sockcore;
mod sockets;
mod sockopts;

pub(super) fn run_tests() {
    sockets::run_tests();
    sockcore::run_tests();
    sockopts::run_tests();
    sock_diag::run_tests();
    disconnect::run_tests();
    sockcm::run_tests();
    mmsg::run_tests();
    sock_filter::run_tests();
    fasync_tap::run_tests();
}
