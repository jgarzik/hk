//! net tcp tests

mod accept;
mod ack;
mod buf;
mod close;
mod comp;
mod conn;
mod err6;
mod errown;
mod listen;
mod mem;
mod mtu;
mod opt;
mod requests;
pub(crate) mod snmp;
pub(crate) mod sockstat;
mod stream;
pub(crate) mod synrecv;
pub(crate) mod tsq;
pub(crate) mod xfer;

pub(super) fn run_tests() {
    stream::run_tests();
    xfer::run_tests();
    conn::run_tests();
    mem::run_tests();
    opt::run_tests();
    buf::run_tests();
    close::run_tests();
    snmp::run_tests();
    sockstat::run_tests();
    synrecv::run_tests();
    listen::run_tests();
    accept::run_tests();
    ack::run_tests();
    requests::run_tests();
    tsq::run_tests();
    mtu::run_tests();
    comp::run_tests();
    err6::run_tests();
    errown::run_tests();
}
