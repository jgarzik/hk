//! io events tests

mod epoll;
mod eventfd;
mod fcntl_owner;
mod poll;
mod pollperm;
mod restart;
mod sigio;

pub(super) fn run_tests() {
    eventfd::run_tests();
    epoll::run_tests();
    pollperm::run_tests();
}

pub(super) fn events() {
    fcntl_owner::run_tests();
    sigio::run_tests();
    poll::run_tests();
    restart::run_tests();
}
