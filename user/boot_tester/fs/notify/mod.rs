//! fs notify tests

mod fanotify;
mod inotify;

pub(super) fn run_tests() {
    inotify::run_tests();
    fanotify::run_tests();
}
