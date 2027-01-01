//! Differential tests for loadable `iscsi_tcp` sysfs transport registration
//! and `NETLINK_ISCSI` socket binding (hk and Linux).

use hk_syscall::{SOCK_CLOEXEC, SOCK_RAW, Stat, sys_bind, sys_close, sys_socket, sys_stat};

use crate::harness::T;
use crate::helpers::{ensure_module, read_file};
use crate::net::nl::{AF_NETLINK, nladdr};

const NETLINK_ISCSI: i32 = 8;

pub fn run_tests() {
    let mut t = T::new(b"ISCSI_TCP_SYSFS");
    if !t.ok(b"modprobe iscsi_tcp", ensure_module(c"iscsi_tcp"), -1) {
        return t.done();
    }
    let mut st = Stat::default();
    t.eq(
        b"sys_iscsi_tcp",
        sys_stat(c"/sys/module/iscsi_tcp", &mut st),
        0,
    );

    let mut buf = [0u8; 64];
    let n = read_file(c"/sys/class/iscsi_transport/tcp/handle", &mut buf);
    t.ok(b"transport_handle", n > 0, n);
    let n = read_file(c"/sys/class/iscsi_transport/tcp/caps", &mut buf);
    t.ok(b"transport_caps", n > 0, n);

    let fd = sys_socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ISCSI);
    if t.ok(b"nl_iscsi_open", fd >= 0, fd) {
        let sa = nladdr(0, 1); // ISCSI_NL_GRP_ISCSID
        t.eq(b"nl_iscsi_bind", sys_bind(fd as i32, &sa), 0);
        sys_close(fd as u64);
    }
    t.done();
}
