//! exec and dynamic linking tests

pub(crate) mod busybox;
mod dyn_exec;
mod elf_exec;
mod exec_args;
mod exec_at;
mod exec_fcap;
pub(crate) mod exec_identity;
mod exec_race;
mod exec_setid;
mod execve;
mod script_exec;

pub fn run_tests() {
    execve::run_tests();
    exec_at::run_tests();
    script_exec::run_tests();
    crate::harness::isolated(b"ELF_EXEC", elf_exec::run_tests);
    crate::harness::isolated(b"EXEC_ARGS", exec_args::run_tests);
    crate::harness::isolated(b"EXEC_IDENTITY", exec_identity::run_tests);
    crate::harness::isolated(b"EXEC_RACE", exec_race::run_tests);
    crate::harness::isolated(b"EXEC_SETID", exec_setid::run_tests);
    crate::harness::isolated(b"EXEC_FCAP", exec_fcap::run_tests);
}

pub fn workloads() {
    crate::harness::isolated(b"BUSYBOX", busybox::run_tests);
    crate::harness::isolated(b"DYN_EXEC", dyn_exec::run_tests);
}

/// Fast Ring 1 exec (`RLIMIT_AS`, cred identity) and race subset for `hk.r1_test`.
pub fn r1_tests() {
    execve::run_tests();
    crate::harness::isolated(b"EXEC_IDENTITY", exec_identity::run_tests);
    crate::harness::isolated(b"EXEC_RACE", exec_race::run_tests);
}
