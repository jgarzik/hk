//! proc system tests

mod acct;
mod cpu_acct;
mod cpuinfo;
mod interrupts;
mod ioports;
mod smaps;
mod sysinfo;
pub(crate) mod vmstat;

pub(super) fn run_tests() {
    sysinfo::run_tests();
    cpuinfo::run_tests();
    smaps::run_tests();
    vmstat::run_tests();
    interrupts::run_tests();
    ioports::run_tests();
    acct::run_tests();
    crate::harness::isolated(b"CPU_ACCT", cpu_acct::run_tests);
}
