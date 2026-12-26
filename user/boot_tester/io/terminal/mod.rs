//! io terminal tests

mod input;
mod pty;
mod pty_limit;
mod tty;
mod tty_mode;
mod vt;

pub(super) fn terminal() {
    tty::run_tests();
    tty_mode::run_tests();
    pty::run_tests();
    pty_limit::run_tests();
    vt::run_tests();
    input::run_tests();
}
