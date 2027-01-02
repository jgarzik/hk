//! IPC, futex and key tests

mod basics;
mod futex;
mod futex_pi;
mod futex_requeue;
mod futex_shared;
mod keys;
mod mqueue;
mod shm_info;
mod sysv_race;

pub fn run_tests() {
    basics::run_tests();
    shm_info::run_tests();
    futex::run_tests();
    futex_requeue::run_tests();
    futex_shared::run_tests();
    futex_pi::run_tests();
    sysv_race::run_tests();
    mqueue::run_tests();
    keys::run_tests();
}
