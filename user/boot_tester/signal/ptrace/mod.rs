//! signal ptrace tests

mod access;
mod attach_errno;
mod event;
pub(crate) mod exit;
mod listen;
mod poke_race;
mod stop;

pub(super) fn tracing() {
    crate::harness::isolated(b"PTRACE_ACCESS", access::run_tests);
    stop::run_tests();
    crate::harness::isolated(b"PTRACE_POKE_RACE", poke_race::run_tests);
    exit::run_tests();
    event::run_tests();
    listen::run_tests();
    attach_errno::run_tests();
}
