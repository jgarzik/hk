//! signal ptrace tests

mod access;
mod attach_errno;
mod event;
pub(crate) mod exit;
mod listen;
mod poke_race;
mod r1_soak;
mod stop;

pub(super) fn tracing() {
    crate::harness::isolated(b"PTRACE_ACCESS", access::run_tests);
    stop::run_tests();
    crate::harness::isolated(b"PTRACE_POKE_RACE", poke_race::run_tests);
    exit::run_tests();
    event::run_tests();
    listen::run_tests();
    attach_errno::run_tests();
    r1_soak::run_tests();
}

/// Fast Ring 1 ptrace/signal soak subset for `hk.r1_test`.
pub(super) fn r1_tests() {
    stop::run_tests();
    r1_soak::run_tests();
}
