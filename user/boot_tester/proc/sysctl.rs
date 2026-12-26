//! /proc/sys/net (hk and Linux): defaults, writes with validation,
//! wiring (ip_local_port_range -> ephemeral ports, somaxconn),
//! permissions (non-root cannot open for writing), and network
//! namespaces: a file acts on the namespace it was opened in, whoever
//! reads it (SYSCTL_NETNS_BIND), and the machine-wide tcp_mem and
//! mem_pcpu_rsv exist in the initial namespace only
//! (SYSCTL_NETNS_INIT_ONLY). Every read and write through an open file
//! checks the caller's permission again (SYSCTL_PERM_CALL).

use core::ffi::CStr;
use hk_syscall::{
    _LINUX_CAPABILITY_VERSION_3, CLONE_NEWNET, CapUserData, CapUserHeader, O_DIRECTORY, O_RDONLY,
    O_RDWR, O_WRONLY, PR_SET_KEEPCAPS, sys_capget, sys_capset, sys_close, sys_exit, sys_fork,
    sys_open, sys_openat, sys_prctl, sys_pread64, sys_pwrite64, sys_read, sys_setns, sys_setresuid,
    sys_unshare, sys_wait4, sys_write,
};

use crate::harness::T;
use crate::net::sk::*;

pub fn run_tests() {
    crate::helpers::println(b"=== Sysctl Tests ===");
    test_defaults();
    test_port_range();
    test_validation();
    test_perm();
    test_perm_net_admin();
    test_proc_net_udp();
    test_netns_bind();
    test_netns_init_only();
    test_netns_global();
    test_perm_call();
    test_unregister_timeout();
    test_kernel_uts_and_fs();
    test_proc_pid_userns_comm();
}

/// Read the file `path` into `buf`; returns the length or -errno
pub fn read_file(path: &CStr, buf: &mut [u8]) -> i64 {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return fd;
    }
    let mut n = 0usize;
    loop {
        let r = sys_read(fd as u64, &mut buf[n..]);
        if r <= 0 {
            break;
        }
        n += r as usize;
        if n == buf.len() {
            break;
        }
    }
    sys_close(fd as u64);
    n as i64
}

/// Write `val` to a /proc/sys file; the write's result or open's error
pub fn write_file(path: &CStr, val: &[u8]) -> i64 {
    let fd = sys_open(path, O_WRONLY, 0);
    if fd < 0 {
        return fd;
    }
    let r = sys_write(fd as u64, val);
    sys_close(fd as u64);
    r
}

/// Does the file read exactly `want`?
pub fn reads(path: &CStr, want: &[u8]) -> bool {
    let mut buf = [0u8; 128];
    let n = read_file(path, &mut buf);
    n >= 0 && &buf[..n as usize] == want
}

const PING: &CStr = c"/proc/sys/net/ipv4/ping_group_range";
const PORTS: &CStr = c"/proc/sys/net/ipv4/ip_local_port_range";
const SYN: &CStr = c"/proc/sys/net/ipv4/tcp_syn_retries";
const SOMAX: &CStr = c"/proc/sys/net/core/somaxconn";

/// Linux defaults
fn test_defaults() {
    let mut t = T::new(b"SYSCTL_DEFAULTS");
    let want: [(&CStr, &[u8]); 15] = [
        (PING, b"1\t0\n"),
        (PORTS, b"32768\t60999\n"),
        (c"/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", b"1\n"),
        (c"/proc/sys/net/ipv4/icmp_echo_ignore_all", b"0\n"),
        (c"/proc/sys/net/ipv4/icmp_ratelimit", b"1000\n"),
        (c"/proc/sys/net/ipv4/icmp_ratemask", b"6168\n"),
        (SYN, b"6\n"),
        (c"/proc/sys/net/ipv4/tcp_synack_retries", b"5\n"),
        (c"/proc/sys/net/ipv4/tcp_retries2", b"15\n"),
        (c"/proc/sys/net/ipv4/tcp_fin_timeout", b"60\n"),
        (c"/proc/sys/net/ipv4/ip_forward", b"0\n"),
        (c"/proc/sys/net/ipv4/ipfrag_high_thresh", b"4194304\n"),
        (c"/proc/sys/net/ipv4/ipfrag_low_thresh", b"3145728\n"),
        (c"/proc/sys/net/ipv4/ipfrag_time", b"30\n"),
        (SOMAX, b"4096\n"),
    ];
    for (i, (p, v)) in want.iter().enumerate() {
        t.ok(b"value", reads(p, v), i as i64);
    }
    t.done();
}

/// ip_local_port_range bounds the ephemeral ports of UDP and TCP
fn test_port_range() {
    let mut t = T::new(b"SYSCTL_PORT_RANGE");
    t.eq(b"write", write_file(PORTS, b"40000 40003\n"), 12);
    t.ok(b"read back", reads(PORTS, b"40000\t40003\n"), 0);
    let mut fds = [-1i32; 4];
    for f in fds.iter_mut() {
        *f = udp();
        let r = bind(*f, LO, 0);
        let p = port(*f);
        t.ok(
            b"udp port in range",
            r == 0 && (40000..=40003).contains(&p),
            i64::from(p),
        );
    }
    // The range is exhausted for a fifth socket on the same address
    let x = udp();
    t.eq(b"exhausted", bind(x, LO, 0), EADDRINUSE);
    close(x);
    for f in fds {
        close(f);
    }
    let c = tcp();
    t.eq(b"tcp bind", bind(c, LO, 0), 0);
    let p = port(c);
    t.ok(
        b"tcp port in range",
        (40000..=40003).contains(&p),
        i64::from(p),
    );
    close(c);
    t.eq(b"restore", write_file(PORTS, b"32768 60999"), 11);
    t.done();
}

/// Out-of-range and malformed values are EINVAL; an inverted ping
/// range means nobody
fn test_validation() {
    let mut t = T::new(b"SYSCTL_VALIDATE");
    t.eq(b"privileged low", write_file(PORTS, b"1000 2000"), EINVAL);
    t.eq(b"inverted", write_file(PORTS, b"5000 4000"), EINVAL);
    t.eq(b"too big", write_file(PORTS, b"5000 70000"), EINVAL);
    t.eq(b"garbage", write_file(PORTS, b"abc"), EINVAL);
    t.ok(b"unchanged", reads(PORTS, b"32768\t60999\n"), 0);
    t.eq(b"syn 0", write_file(SYN, b"0"), EINVAL);
    t.eq(b"syn 200", write_file(SYN, b"200"), EINVAL);
    t.eq(b"syn 3", write_file(SYN, b"3"), 1);
    t.ok(b"syn read", reads(SYN, b"3\n"), 0);
    write_file(SYN, b"6");
    t.eq(b"ping inverted", write_file(PING, b"5 2"), 3);
    t.ok(b"ping nobody", reads(PING, b"1\t0\n"), 0);
    t.eq(b"ping range", write_file(PING, b"100 200"), 7);
    t.ok(b"ping read", reads(PING, b"100\t200\n"), 0);
    write_file(PING, b"1 0");
    t.eq(b"somaxconn", write_file(SOMAX, b"16"), 2);
    t.ok(b"somaxconn read", reads(SOMAX, b"16\n"), 0);
    write_file(SOMAX, b"4096");
    t.done();
}

/// net.core.netdev_unregister_timeout_secs: 10 at boot, 1..3600 (Linux
/// net_core_table, proc_dointvec_minmax)
fn test_unregister_timeout() {
    const P: &CStr = c"/proc/sys/net/core/netdev_unregister_timeout_secs";
    let mut t = T::new(b"SYSCTL_UNREGISTER_TIMEOUT");
    t.ok(b"default", reads(P, b"10\n"), 0);
    t.eq(b"zero", write_file(P, b"0"), EINVAL);
    t.eq(b"too big", write_file(P, b"3601"), EINVAL);
    t.eq(b"set", write_file(P, b"5"), 1);
    t.ok(b"read", reads(P, b"5\n"), 0);
    write_file(P, b"10");
    t.done();
}

/// Non-root cannot open a sysctl for writing (EACCES) but can read it
fn test_perm() {
    let mut t = T::new(b"SYSCTL_PERM");
    let pid = sys_fork();
    if pid == 0 {
        if sys_setresuid(65534, 65534, 65534) != 0 {
            sys_exit(90);
        }
        let w = sys_open(PORTS, O_WRONLY, 0);
        if w != EACCES {
            sys_exit(1);
        }
        if !reads(PORTS, b"32768\t60999\n") {
            sys_exit(2);
        }
        sys_exit(0);
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"child", i64::from(st), 0);
    t.done();
}

/// Non-root with only CAP_NET_ADMIN may write network sysctls, not vm
/// ones such as min_free_kbytes (Linux net_ctl_permissions vs
/// test_perm)
fn test_perm_net_admin() {
    const MIN_FREE: &CStr = c"/proc/sys/vm/min_free_kbytes";
    const CAP_NET_ADMIN: u32 = 12;
    let mut t = T::new(b"SYSCTL_PERM_NET_ADMIN");
    let pid = sys_fork();
    if pid == 0 {
        if sys_prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 || sys_setresuid(65534, 65534, 65534) != 0 {
            sys_exit(90);
        }
        let mut h = CapUserHeader {
            version: _LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut d = [CapUserData::default(); 2];
        if sys_capget(&mut h, Some(&mut d)) != 0 {
            sys_exit(91);
        }
        d[0].effective = 1 << CAP_NET_ADMIN;
        d[1].effective = 0;
        if sys_capset(&h, &d) != 0 {
            sys_exit(92);
        }
        let w = sys_open(MIN_FREE, O_WRONLY, 0);
        if w != EACCES {
            sys_exit(1);
        }
        let w = sys_open(PORTS, O_WRONLY, 0);
        if w < 0 {
            sys_exit(2);
        }
        sys_close(w as u64);
        sys_exit(0);
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"child", i64::from(st), 0);
    t.done();
}

/// Upper-case hex of `v` in `w` digits
fn hex(v: u64, w: usize, out: &mut [u8]) {
    for (i, o) in out[..w].iter_mut().enumerate() {
        let d = ((v >> (4 * (w - 1 - i))) & 0xf) as u8;
        *o = if d < 10 { b'0' + d } else { b'A' + d - 10 };
    }
}

/// Decimal text of `v`
fn dec(mut v: u64, out: &mut [u8; 20]) -> usize {
    let mut tmp = [0u8; 20];
    let mut n = 0;
    loop {
        tmp[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in 0..n {
        out[i] = tmp[n - 1 - i];
    }
    n
}

/// /proc/net/udp lists a bound socket: local 127.0.0.1:port, state 07
/// (unconnected) or 01 with the peer, its inode
fn test_proc_net_udp() {
    use hk_syscall::{Stat, sys_fstat};
    let mut t = T::new(b"PROC_NET_UDP");
    let (a, pa) = udp_lo();
    let (b, pb) = udp_lo();
    connect(b, LO, pa);
    let mut st = Stat::default();
    sys_fstat(a, &mut st);
    let mut buf = [0u8; 8192];
    let n = read_file(c"/proc/net/udp", &mut buf);
    let text = &buf[..n.max(0) as usize];
    t.ok(
        b"header",
        text.starts_with(b"   sl  local_address rem_address   st tx_queue rx_queue"),
        n,
    );
    let find = |port: u16| {
        let mut key = *b"0100007F:0000";
        hex(u64::from(port), 4, &mut key[9..]);
        text.split(|&c| c == b'\n')
            .find(|l| l.len() > 20 && l[7..20] == key[..])
    };
    let la = find(pa);
    t.ok(b"a listed", la.is_some(), i64::from(pa));
    if let Some(l) = la {
        t.ok(
            b"a unconnected",
            &l[21..34] == b"00000000:0000" && &l[35..37] == b"07",
            0,
        );
        let mut d = [0u8; 20];
        let k = dec(st.st_ino, &mut d);
        let has = l
            .windows(k + 2)
            .any(|w| w[0] == b' ' && w[1..k + 1] == d[..k] && w[k + 1] == b' ');
        t.ok(b"inode", has, st.st_ino as i64);
        t.eq(b"width", l.len() as i64, 127);
    }
    let lb = find(pb);
    t.ok(b"b listed", lb.is_some(), i64::from(pb));
    if let Some(l) = lb {
        let mut rem = *b"0100007F:0000";
        hex(u64::from(pa), 4, &mut rem[9..]);
        t.ok(
            b"b connected",
            l[21..34] == rem[..] && &l[35..37] == b"01",
            0,
        );
    }
    close(a);
    close(b);
    let n = read_file(c"/proc/net/udp", &mut buf);
    let text = &buf[..n.max(0) as usize];
    let mut key = *b"0100007F:0000";
    hex(u64::from(pa), 4, &mut key[9..]);
    let gone = !text.windows(13).any(|w| w == &key[..]);
    t.ok(b"gone after close", gone, 0);
    t.done();
}

const ENOENT: i64 = -2;

/// Run `f` in a child, PASS on exit 0; exit 2 is an unshare refused
/// on a host (SKIP)
fn in_child(name: &'static [u8], f: fn() -> u64) {
    let mut t = T::new(name);
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(f());
    }
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    if st == 2 << 8 && crate::helpers::host_mode() {
        crate::helpers::skip(name, b"unshare(CLONE_NEWNET) not permitted");
        return;
    }
    t.eq(b"child", i64::from(st), 0);
    t.done();
}

/// The value read through `fd` from offset 0 is `want`
fn fd_reads(fd: i64, want: &[u8]) -> bool {
    let mut buf = [0u8; 32];
    let n = sys_pread64(fd as i32, &mut buf, 0);
    n >= 0 && &buf[..n as usize] == want
}

/// An fd opened in namespace A reads and writes A after the opener
/// moved to B, and a directory opened in A finds A's files from B
/// (Linux: the file's ctl_table_header is A's net->sysctls)
fn test_netns_bind() {
    in_child(b"SYSCTL_NETNS_BIND", || {
        if sys_unshare(CLONE_NEWNET) != 0 {
            return 2;
        }
        let a = sys_open(c"/proc/self/ns/net", O_RDONLY, 0);
        let fd = sys_open(SYN, O_RDWR, 0);
        let dir = sys_open(c"/proc/sys/net/ipv4", O_RDONLY | O_DIRECTORY, 0);
        if a < 0 || fd < 0 || dir < 0 {
            return 10;
        }
        if sys_pwrite64(fd as i32, b"3", 0) != 1 {
            return 11;
        }
        if sys_unshare(CLONE_NEWNET) != 0 {
            return 12;
        }
        // B's own value, A's through the fd
        if !reads(SYN, b"6\n") || !fd_reads(fd, b"3\n") {
            return 13;
        }
        if sys_pwrite64(fd as i32, b"4", 0) != 1 || !reads(SYN, b"6\n") {
            return 14;
        }
        let f = sys_openat(dir as i32, c"tcp_syn_retries", O_RDONLY, 0);
        if f < 0 || !fd_reads(f, b"4\n") {
            return 15;
        }
        sys_close(f as u64);
        // Back in A, its path shows what the fd wrote
        if sys_setns(a as i32, CLONE_NEWNET as i32) != 0 || !reads(SYN, b"4\n") {
            return 16;
        }
        0
    });
}

/// tcp_mem and mem_pcpu_rsv are in the initial namespace's tree only
/// (Linux ipv4_table, net_core_table: register_net_sysctl(&init_net));
/// an fd opened there still reads from another namespace, and the
/// failed lookup there leaves nothing that hides tcp_mem from the
/// initial namespace (proc_sys_compare: no negative dentry matches)
fn test_netns_init_only() {
    const TCP_MEM: &CStr = c"/proc/sys/net/ipv4/tcp_mem";
    const RSV: &CStr = c"/proc/sys/net/core/mem_pcpu_rsv";
    in_child(b"SYSCTL_NETNS_INIT_ONLY", || {
        let init = sys_open(c"/proc/self/ns/net", O_RDONLY, 0);
        let fd = sys_open(TCP_MEM, O_RDONLY, 0);
        let rsv = sys_open(RSV, O_RDONLY, 0);
        if init < 0 || fd < 0 || rsv < 0 {
            return 10;
        }
        sys_close(rsv as u64);
        if sys_unshare(CLONE_NEWNET) != 0 {
            return 2;
        }
        if sys_open(TCP_MEM, O_RDONLY, 0) != ENOENT || sys_open(RSV, O_RDONLY, 0) != ENOENT {
            return 11;
        }
        let mut buf = [0u8; 96];
        if read_file(SOMAX, &mut buf) <= 0 {
            return 12;
        }
        if sys_pread64(fd as i32, &mut buf, 0) <= 0 {
            return 13;
        }
        // Back in the initial namespace the path finds tcp_mem again
        if sys_setns(init as i32, CLONE_NEWNET as i32) != 0 {
            return 14;
        }
        let f = sys_open(TCP_MEM, O_RDONLY, 0);
        if f < 0 {
            return 15;
        }
        sys_close(f as u64);
        0
    });
}

/// The congestion control lists are global: read-only outside the
/// initial namespace (Linux ipv4_net_table_dup clears the write bits of
/// entries without per-net data); a new namespace's default comes from
/// init_net (tcp_sk_init) and is its own
fn test_netns_global() {
    const ALLOWED: &CStr = c"/proc/sys/net/ipv4/tcp_allowed_congestion_control";
    const CA: &CStr = c"/proc/sys/net/ipv4/tcp_congestion_control";
    in_child(b"SYSCTL_NETNS_GLOBAL", || {
        let w = sys_open(ALLOWED, O_WRONLY, 0);
        if w < 0 {
            return 10;
        }
        sys_close(w as u64);
        let init = sys_open(c"/proc/self/ns/net", O_RDONLY, 0);
        if init < 0 {
            return 11;
        }
        if sys_unshare(CLONE_NEWNET) != 0 {
            return 2;
        }
        if sys_open(ALLOWED, O_WRONLY, 0) >= 0 {
            return 12;
        }
        if !reads(ALLOWED, b"reno cubic\n") || !reads(CA, b"cubic\n") {
            return 13;
        }
        if write_file(CA, b"reno") != 4 || !reads(CA, b"reno\n") {
            return 14;
        }
        if sys_setns(init as i32, CLONE_NEWNET as i32) != 0 || !reads(CA, b"cubic\n") {
            return 15;
        }
        0
    });
}

/// A file opened by root and used after a drop to nobody: its read of
/// a 0600 sysctl and its write are EPERM (Linux proc_sys_call_handler:
/// sysctl_perm on every call)
fn test_perm_call() {
    in_child(b"SYSCTL_PERM_CALL", || {
        // Root-only readable (0600 in Linux kern_table and hk)
        let r = sys_open(c"/proc/sys/kernel/cad_pid", O_RDONLY, 0);
        let w = sys_open(SYN, O_WRONLY, 0);
        if r < 0 || w < 0 {
            return 10;
        }
        if !fd_reads(r, b"1\n") {
            return 11;
        }
        if sys_setresuid(65534, 65534, 65534) != 0 {
            return 12;
        }
        let mut buf = [0u8; 8];
        if sys_pread64(r as i32, &mut buf, 0) != EPERM {
            return 13;
        }
        if sys_pwrite64(w as i32, b"6", 0) != EPERM {
            return 14;
        }
        0
    });
}

/// /proc/sys/kernel/{hostname,domainname,osrelease,ostype,threads-max,
/// random/boot_id} and /proc/sys/fs/file-max
fn test_kernel_uts_and_fs() {
    use hk_syscall::CLONE_NEWUTS;
    in_child(b"SYSCTL_KERNEL_UTS", || {
        let mut buf = [0u8; 128];
        for path in [
            c"/proc/sys/kernel/hostname",
            c"/proc/sys/kernel/domainname",
            c"/proc/sys/kernel/osrelease",
            c"/proc/sys/kernel/ostype",
            c"/proc/sys/kernel/threads-max",
            c"/proc/sys/fs/file-max",
        ] {
            if read_file(path, &mut buf) <= 1 {
                return 10;
            }
        }
        if !reads(c"/proc/sys/kernel/ostype", b"Linux\n") {
            return 11;
        }
        // boot_id: 36-char UUID + '\n', stable across reads
        let mut b1 = [0u8; 64];
        let mut b2 = [0u8; 64];
        let n1 = read_file(c"/proc/sys/kernel/random/boot_id", &mut b1);
        let n2 = read_file(c"/proc/sys/kernel/random/boot_id", &mut b2);
        if n1 != 37 || n2 != 37 || b1[..37] != b2[..37] {
            return 12;
        }
        if b1[8] != b'-' || b1[13] != b'-' || b1[18] != b'-' || b1[23] != b'-' || b1[36] != b'\n' {
            return 13;
        }
        // Write domainname inside a private UTS namespace
        if sys_unshare(CLONE_NEWUTS) != 0 {
            return 14;
        }
        if write_file(c"/proc/sys/kernel/domainname", b"hktest.local\n") <= 0 {
            return 15;
        }
        if !reads(c"/proc/sys/kernel/domainname", b"hktest.local\n") {
            return 16;
        }
        // fs.file-max accepts values below 1024 (Linux SYSCTL_LONG_ZERO); restore after.
        let mut orig_fmax = [0u8; 64];
        let fn_len = read_file(c"/proc/sys/fs/file-max", &mut orig_fmax);
        if fn_len <= 1 {
            return 17;
        }
        if write_file(c"/proc/sys/fs/file-max", b"512\n") <= 0 {
            return 18;
        }
        let ok_512 = reads(c"/proc/sys/fs/file-max", b"512\n");
        let _ = write_file(c"/proc/sys/fs/file-max", &orig_fmax[..fn_len as usize]);
        if !ok_512 {
            return 19;
        }
        0
    });
}

/// /proc/self/{comm,uid_map,gid_map,setgroups}
fn test_proc_pid_userns_comm() {
    use hk_syscall::CLONE_NEWUSER;
    in_child(b"PROC_PID_USERNS_COMM", || {
        // 1. /proc/self/comm read + write roundtrip
        let mut buf = [0u8; 64];
        if read_file(c"/proc/self/comm", &mut buf) <= 1 {
            return 10;
        }
        if write_file(c"/proc/self/comm", b"hk_comm_test") <= 0 {
            return 11;
        }
        if !reads(c"/proc/self/comm", b"hk_comm_test\n") {
            return 12;
        }
        // 2. init_user_ns maps and setgroups
        if read_file(c"/proc/self/uid_map", &mut buf) <= 0
            || read_file(c"/proc/self/gid_map", &mut buf) <= 0
            || !reads(c"/proc/self/setgroups", b"allow\n")
        {
            return 13;
        }
        // 3. New user namespace: deny setgroups, write uid_map + gid_map once
        if sys_unshare(CLONE_NEWUSER) != 0 {
            return 14;
        }
        if write_file(c"/proc/self/setgroups", b"deny\n") <= 0 {
            return 15;
        }
        if !reads(c"/proc/self/setgroups", b"deny\n") {
            return 16;
        }
        if write_file(c"/proc/self/setgroups", b"allow\n") != EPERM {
            return 17;
        }
        // Blank lines in uid_map must fail EINVAL (Linux map_write)
        if write_file(c"/proc/self/uid_map", b"\n0 0 1\n") != EINVAL
            || write_file(c"/proc/self/uid_map", b"0 0 1\n\n") != EINVAL
        {
            return 25;
        }
        if write_file(c"/proc/self/uid_map", b"0 0 1\n") <= 0 {
            return 18;
        }
        if write_file(c"/proc/self/gid_map", b"0 0 1\n") <= 0 {
            return 19;
        }
        // Writing uid_map a second time must fail with EPERM
        if write_file(c"/proc/self/uid_map", b"0 0 1\n") != EPERM {
            return 20;
        }
        if !reads(c"/proc/self/uid_map", b"         0          0          1\n") {
            return 21;
        }
        // 4. Nested user namespace: parent maps 0->1000, child maps 0->0
        //    (parent ID 0 => kernel UID 1000), unmapped parent ID 5 fails EPERM.
        let nested = sys_fork();
        if nested == 0 {
            if sys_unshare(CLONE_NEWUSER) != 0 {
                sys_exit(30);
            }
            if write_file(c"/proc/self/setgroups", b"deny\n") <= 0 {
                sys_exit(31);
            }
            // In parent ns (which mapped 0->0 only), parent ID 5 is unmapped -> EPERM.
            if write_file(c"/proc/self/uid_map", b"0 5 1\n") != EPERM {
                sys_exit(32);
            }
            if write_file(c"/proc/self/uid_map", b"0 0 1\n") <= 0 {
                sys_exit(33);
            }
            if !reads(c"/proc/self/uid_map", b"         0          0          1\n") {
                sys_exit(34);
            }
            sys_exit(0);
        }
        let mut nst = 0;
        sys_wait4(nested, Some(&mut nst), 0, None);
        if nst != 0 {
            return 22;
        }
        0
    });
}
