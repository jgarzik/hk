//! io terminal tests

mod input;
mod pty;
mod tty;
mod tty_mode;
mod vt;

pub(super) fn terminal() {
    tty::run_tests();
    tty_mode::run_tests();
    pty::run_tests();
    vt::run_tests();
    input::run_tests();
}
