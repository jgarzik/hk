//! AF_UNIX options (hk and Linux): SO_PEEK_OFF on stream, datagram and
//! seqpacket sockets (Linux selftests af_unix/so_peek_off.c);
//! SO_PASSPIDFD / SCM_PIDFD and SO_PEERPIDFD (af_unix/scm_pidfd.c);
//! SIOCUNIXFILE; what a long stream write sends with each buffer and how
//! long it waits; the mode of a bound file.

use crate::path::Path;
use hk_syscall::{
    AF_UNIX, F_GETFD, F_GETFL, Int, O_PATH, SO_PASSCRED, SO_PASSPIDFD, SO_PEEK_OFF, SO_PEERPIDFD,
    SO_RCVTIMEO, SO_SNDBUF, SO_SNDTIMEO, SOL_SOCKET, Stat, cmds, sys_bind, sys_fstat, sys_ioctl,
    sys_socket, sys_stat, sys_unlink,
};
use hk_syscall::{
    F_SETFL, F_SETOWN, SigInfo, Timespec, Zeroable, sys_rt_sigprocmask, sys_rt_sigtimedwait,
};
use hk_syscall::{
    O_RDONLY, SOCK_DGRAM, SOCK_STREAM, sys_exit, sys_fcntl, sys_fork, sys_getpid, sys_open,
    sys_pidfd_send_signal, sys_pipe, sys_read, sys_setsockopt, sys_wait4, sys_write,
};
use hk_syscall::{sys_dup, sys_fchmod, sys_umask};

use crate::harness::T;
use crate::helpers::sleep_ms;
use crate::net::nl::rxbuf;
use crate::net::sk::*;
use crate::net::unix::stream::{pair, send_cmsg};

const SOCK_SEQPACKET: i32 = 5;
const SCM_PIDFD: i32 = 4;
const SCM_CREDENTIALS: i32 = 2;
// SAFETY: numbers and arguments as in Linux include/uapi/linux/sockios.h
cmds! {
    unsafe Ioctl {
        SIOCUNIXFILE = 0x89E0 => Int;
    }
}

pub fn run_tests() {
    crate::helpers::println(b"=== AF_UNIX option Tests ===");
    for ty in [SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET] {
        test_peek_off(ty);
    }
    test_pidfd();
    test_pidfd_child();
    test_unixfile();
    test_creds_long();
    test_sndtimeo();
    test_sndtimeo_sigio();
    test_bind_mode();
}

/// Receive into a `len`-byte buffer: exactly the bytes `want`
fn recveq(fd: i32, len: usize, flags: i32, want: &[u8]) -> bool {
    let mut buf = [0u8; 128];
    let r = recv(fd, &mut buf[..len], flags);
    r == want.len() as i64 && &buf[..want.len()] == want
}

fn peek_off(fd: i32) -> i64 {
    let (r, v) = getint(fd, SO_PEEK_OFF);
    if r < 0 { r } else { i64::from(v) }
}

/// so_peek_off.c single_chunk, two_chunks and two_chunks_overlap: each
/// peek starts at the offset and moves it; reads move it back
fn test_peek_off(ty: i32) {
    let mut t = T::new(match ty {
        SOCK_STREAM => b"UNIX_PEEK_OFF_STREAM",
        SOCK_DGRAM => b"UNIX_PEEK_OFF_DGRAM",
        _ => b"UNIX_PEEK_OFF_SEQPACKET",
    });
    let (a, b) = pair(ty);
    t.eq(b"default off", peek_off(b), -1);
    t.eq(b"set", setint(b, SO_PEEK_OFF, 0), 0);
    t.eq(b"get", peek_off(b), 0);
    // single_chunk
    send(a, b"aaaabbbb", 0);
    t.ok(b"single peek 1", recveq(b, 4, MSG_PEEK, b"aaaa"), 0);
    t.eq(b"single off 1", peek_off(b), 4);
    t.ok(b"single peek 2", recveq(b, 100, MSG_PEEK, b"bbbb"), 0);
    t.eq(b"single off 2", peek_off(b), 8);
    t.ok(b"single read", recveq(b, 8, 0, b"aaaabbbb"), 0);
    t.eq(b"single off 0", peek_off(b), 0);
    // two_chunks
    send(a, b"aaaa", 0);
    send(a, b"bbbb", 0);
    t.ok(b"two peek 1", recveq(b, 4, MSG_PEEK, b"aaaa"), 0);
    t.eq(b"two off 1", peek_off(b), 4);
    t.ok(b"two peek 2", recveq(b, 100, MSG_PEEK, b"bbbb"), 0);
    t.eq(b"two off 2", peek_off(b), 8);
    t.ok(b"two read 1", recveq(b, 4, 0, b"aaaa"), 0);
    t.ok(b"two read 2", recveq(b, 4, 0, b"bbbb"), 0);
    t.eq(b"two off 0", peek_off(b), 0);
    // two_chunks_overlap
    send(a, b"aaaa", 0);
    t.ok(b"overlap peek", recveq(b, 2, MSG_PEEK, b"aa"), 0);
    t.eq(b"overlap off", peek_off(b), 2);
    send(a, b"bbbb", 0);
    if ty == SOCK_STREAM {
        // A stream fills the buffer
        t.ok(b"overlap peek 2", recveq(b, 4, MSG_PEEK, b"aabb"), 0);
        t.eq(b"overlap off 2", peek_off(b), 6);
        t.ok(b"overlap peek 3", recveq(b, 100, MSG_PEEK, b"bb"), 0);
    } else {
        // Datagrams end at the message boundary
        t.ok(b"overlap peek 2", recveq(b, 100, MSG_PEEK, b"aa"), 0);
        t.eq(b"overlap off 2", peek_off(b), 4);
        t.ok(b"overlap peek 3", recveq(b, 100, MSG_PEEK, b"bbbb"), 0);
    }
    t.eq(b"overlap off 3", peek_off(b), 8);
    t.ok(b"overlap read 1", recveq(b, 4, 0, b"aaaa"), 0);
    t.ok(b"overlap read 2", recveq(b, 4, 0, b"bbbb"), 0);
    t.eq(b"overlap off 0", peek_off(b), 0);
    // An offset past the queue: nothing to peek
    send(a, b"cc", 0);
    setint(b, SO_PEEK_OFF, 2);
    let mut buf = [0u8; 8];
    t.eq(
        b"peek past end",
        recv(b, &mut buf, MSG_PEEK | MSG_DONTWAIT),
        EAGAIN,
    );
    if ty != SOCK_STREAM {
        // A blocking peek there waits for a new message, not spinning
        // on the queued one (Linux __skb_wait_for_more_packets)
        let tv: [i64; 2] = [0, 50_000];
        sys_setsockopt(b, SO_RCVTIMEO, &tv);
        t.eq(
            b"blocking peek past end",
            recv(b, &mut buf, MSG_PEEK),
            EAGAIN,
        );
        let zero: [i64; 2] = [0, 0];
        sys_setsockopt(b, SO_RCVTIMEO, &zero);
    }
    t.ok(b"read after", recveq(b, 8, 0, b"cc"), 0);
    close(a);
    close(b);
    t.done();
}

/// The `Pid:` of a pidfd's /proc/self/fdinfo (-1000 if unreadable)
fn fdinfo_pid(fd: i32) -> i64 {
    let path: Path = Path::new().with(b"/proc/self/fdinfo/").with(fd);
    let f = sys_open(&path, O_RDONLY, 0) as i32;
    if f < 0 {
        return -1000;
    }
    let mut buf = [0u8; 512];
    let n = sys_read(f as u64, &mut buf);
    close(f);
    if n <= 0 {
        return -1000;
    }
    let text = &buf[..n as usize];
    let Some(line) = text
        .split(|&c| c == b'\n')
        .find(|l| l.starts_with(b"Pid:\t"))
    else {
        return -1000;
    };
    let mut v: i64 = 0;
    let mut neg = false;
    for &c in &line[5..] {
        match c {
            b'-' => neg = true,
            b'0'..=b'9' => v = v * 10 + i64::from(c - b'0'),
            _ => break,
        }
    }
    if neg { -v } else { v }
}

/// The SCM_PIDFD of a received message (-1000 if none)
fn recv_pidfd(fd: i32) -> i64 {
    let mut buf = [0u8; 8];
    let mut ctl = [0u8; 64];
    let (r, _, clen) = recv_msg(fd, &mut buf, &mut ctl, 0);
    if r < 0 {
        return r;
    }
    match cmsg_find(&ctl, clen, SOL_SOCKET, SCM_PIDFD) {
        Some(d) if d.len() >= 4 => i64::from(i32::from_ne_bytes(d[..4].try_into().unwrap())),
        _ => -1000,
    }
}

/// A pidfd names `pid`, is O_CLOEXEC and signals (signal 0)
fn pidfd_is(t: &mut T, fd: i64, pid: i64) {
    t.ok(b"pidfd", fd >= 0, fd);
    if fd < 0 {
        return;
    }
    let fd = fd as i32;
    t.eq(b"fdinfo Pid", fdinfo_pid(fd), pid);
    t.eq(b"FD_CLOEXEC", sys_fcntl(fd, F_GETFD, 0) & 1, 1);
    t.eq(
        b"pidfd_send_signal 0",
        sys_pidfd_send_signal(fd, 0, None, 0),
        0,
    );
    close(fd);
}

/// SO_PASSPIDFD: a message comes with SCM_PIDFD of its sender;
/// SO_PEERPIDFD: a pidfd of the peer's creator; ENODATA without peer
fn test_pidfd() {
    let mut t = T::new(b"UNIX_PIDFD");
    let me = sys_getpid();
    let (a, b) = pair(SOCK_STREAM);
    t.eq(b"off", i64::from(getint(b, SO_PASSPIDFD).1), 0);
    t.eq(b"set", setint(b, SO_PASSPIDFD, 1), 0);
    t.eq(b"on", i64::from(getint(b, SO_PASSPIDFD).1), 1);
    send(a, b"x", 0);
    let fd = recv_pidfd(b);
    pidfd_is(&mut t, fd, me);
    // Without the option, none
    send(b, b"y", 0);
    t.eq(b"none unasked", recv_pidfd(a), -1000);
    let (r, fd) = getint(a, SO_PEERPIDFD);
    t.eq(b"SO_PEERPIDFD", r, 0);
    pidfd_is(&mut t, i64::from(fd), me);
    // A fault copying the number out installs nothing (put_unused_fd)
    let free = sys_dup(0);
    close(free as i32);
    let mut len = 4u32;
    // SAFETY: 1 is no mapped address; the length is ours
    let bad = unsafe { raw_getsockopt(a, SO_PEERPIDFD, 1, &raw mut len as u64) };
    t.eq(b"SO_PEERPIDFD fault", bad, EFAULT);
    let next = sys_dup(0);
    t.eq(b"no fd left", next, free);
    close(next as i32);
    let u = udp();
    t.eq(b"udp", getint(u, SO_PEERPIDFD).0, -61);
    for f in [a, b, u] {
        close(f);
    }
    t.done();
}

/// Another process's datagram: SCM_PIDFD names it
fn test_pidfd_child() {
    let mut t = T::new(b"UNIX_PIDFD_CHILD");
    let (a, b) = pair(SOCK_DGRAM);
    setint(b, SO_PASSPIDFD, 1);
    let mut p = [0i32; 2];
    sys_pipe(&mut p);
    let pid = sys_fork();
    if pid == 0 {
        send(a, b"c", 0);
        let mut c = [0u8; 1];
        sys_read(p[0] as u64, &mut c);
        sys_exit(0);
    }
    let fd = recv_pidfd(b);
    pidfd_is(&mut t, fd, pid);
    sys_write(p[1] as u64, b"x");
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    for f in [a, b, p[0], p[1]] {
        close(f);
    }
    t.done();
}

/// A sockaddr_un for a filesystem name (length to pass)
fn sun(p: &[u8]) -> ([u8; 110], u32) {
    let mut b = [0u8; 110];
    b[..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    b[2..2 + p.len()].copy_from_slice(p);
    (b, (2 + p.len() + 1) as u32)
}

/// SIOCUNIXFILE: an O_PATH, O_CLOEXEC descriptor of the socket inode
/// a filesystem name bound; ENOENT unbound or abstract
fn test_unixfile() {
    let mut t = T::new(b"UNIX_SIOCUNIXFILE");
    let path = c"/tmp/ux_unixfile";
    sys_unlink(path);
    let s = sys_socket(AF_UNIX, SOCK_STREAM, 0) as i32;
    t.eq(b"unbound", sys_ioctl(s, SIOCUNIXFILE, 0), -2);
    let (a, len) = sun(path.to_bytes());
    t.eq(b"bind", sys_bind(s, &a[..len as usize]), 0);
    let fd = sys_ioctl(s, SIOCUNIXFILE, 0);
    t.ok(b"open", fd >= 0, fd);
    if fd >= 0 {
        let fd = fd as i32;
        let fl = sys_fcntl(fd, F_GETFL, 0);
        t.ok(b"O_PATH", fl >= 0 && fl as u32 & O_PATH != 0, fl);
        t.eq(b"FD_CLOEXEC", sys_fcntl(fd, F_GETFD, 0) & 1, 1);
        let mut st = Stat::default();
        let mut st2 = Stat::default();
        t.eq(b"fstat", sys_fstat(fd, &mut st), 0);
        sys_stat(path, &mut st2);
        t.ok(
            b"socket inode",
            st.st_mode & 0o170000 == 0o140000 && st.st_ino == st2.st_ino,
            i64::from(st.st_mode),
        );
        close(fd);
    }
    // An abstract name has no inode
    let d = sys_socket(AF_UNIX, SOCK_DGRAM, 0) as i32;
    let mut b = [0u8; 110];
    b[..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    b[3..8].copy_from_slice(b"uxuf!");
    sys_bind(d, &b[..8]);
    t.eq(b"abstract", sys_ioctl(d, SIOCUNIXFILE, 0), -2);
    close(d);
    close(s);
    sys_unlink(path);
    t.done();
}

/// Explicit SCM_CREDENTIALS go with every buffer of a long write
/// (Linux unix_scm_to_skb), so one read joins them all
fn test_creds_long() {
    let mut t = T::new(b"UNIX_CREDS_LONG");
    let (a, b) = pair(SOCK_STREAM);
    setint(a, SO_SNDBUF, 32768);
    setint(b, SO_PASSCRED, 1);
    // 65536 / 2 - 64 bytes go in the first buffer
    let buf = &mut *rxbuf();
    let mut cred = [0u8; 12];
    cred[..4].copy_from_slice(&(sys_getpid() as i32).to_ne_bytes());
    cred[4..8].copy_from_slice(&1234u32.to_ne_bytes());
    cred[8..].copy_from_slice(&1235u32.to_ne_bytes());
    let n = buf.len();
    t.eq(
        b"send",
        send_cmsg(a, buf, SOL_SOCKET, SCM_CREDENTIALS, &cred, 0),
        n as i64,
    );
    let mut ctl = [0u8; 64];
    let (r, _, clen) = recv_msg(b, buf, &mut ctl, 0);
    t.eq(b"one read", r, n as i64);
    let c = cmsg_find(&ctl, clen, SOL_SOCKET, SCM_CREDENTIALS);
    t.ok(b"creds", c.is_some_and(|d| d == cred), clen as i64);
    close(a);
    close(b);
    t.done();
}

/// A send that gives up at SO_SNDTIMEO leaves the socket marked as
/// short of room, so the room that comes later raises SIGIO (Linux
/// sock_alloc_send_pskb sets SOCKWQ_ASYNC_NOSPACE again before it
/// fails; sock_wake_async sends nothing without it)
fn test_sndtimeo_sigio() {
    const SIGIO: u32 = 29;
    const O_ASYNC: u64 = 0o20000;
    const SIG_BLOCK: i32 = 0;
    const SIG_SETMASK: i32 = 2;
    let mut t = T::new(b"UNIX_SNDTIMEO_SIGIO");
    let mask = 1u64 << (SIGIO - 1);
    let mut old = 0u64;
    sys_rt_sigprocmask(SIG_BLOCK, Some(&mask), Some(&mut old));
    // SIGIO pending, or arriving within `ms`: the signal or -errno
    let take = |ms: i64| {
        let mut info = SigInfo::zeroed();
        let ts = Timespec {
            tv_sec: 0,
            tv_nsec: ms * 1_000_000,
        };
        sys_rt_sigtimedwait(&mask, Some(&mut info), Some(&ts))
    };
    let (a, b) = pair(SOCK_DGRAM);
    setint(a, SO_SNDBUF, 4096);
    let tv: [i64; 2] = [0, 50_000];
    sys_setsockopt(a, SO_SNDTIMEO, &tv);
    sys_fcntl(a, F_SETOWN, sys_getpid() as u64);
    let fl = sys_fcntl(a, F_GETFL, 0);
    t.eq(b"O_ASYNC", sys_fcntl(a, F_SETFL, fl as u64 | O_ASYNC), 0);
    // Datagrams nobody reads, until one waits for room in vain
    let (mut fit, mut last) = (0, 0);
    while fit < 64 {
        last = send(a, &[0u8; 1000], 0);
        if last < 0 {
            break;
        }
        fit += 1;
    }
    t.ok(b"some fit", fit > 0 && fit < 64, fit);
    t.eq(b"timed out", last, EAGAIN);
    t.eq(b"nothing yet", take(0), EAGAIN);
    let mut buf = [0u8; 1024];
    while recv(b, &mut buf, MSG_DONTWAIT) > 0 {}
    t.eq(b"SIGIO", take(500), i64::from(SIGIO));
    while take(0) > 0 {}
    sys_rt_sigprocmask(SIG_SETMASK, Some(&old), None);
    close(a);
    close(b);
    t.done();
}

/// SO_SNDTIMEO limits the wait for each buffer (Linux
/// sock_alloc_send_pskb), not the whole write: a reader slower than it
/// in total, but not for any one buffer, gets everything
fn test_sndtimeo() {
    const ROUNDS: usize = 4;
    let mut t = T::new(b"UNIX_SNDTIMEO_STREAM");
    let (a, b) = pair(SOCK_STREAM);
    setint(a, SO_SNDBUF, 4096);
    let tv: [i64; 2] = [1, 0];
    sys_setsockopt(a, SO_SNDTIMEO, &tv);
    // What fits without a reader
    let buf = &mut *rxbuf();
    let mut fit = 0;
    loop {
        let r = send(a, &buf[..4096 - 64], MSG_DONTWAIT);
        if r <= 0 {
            break;
        }
        fit += r as usize;
    }
    if !t.ok(b"fits", fit > 0 && fit * ROUNDS < buf.len(), fit as i64) {
        close(a);
        close(b);
        return t.done();
    }
    let len = fit * ROUNDS;
    let pid = sys_fork();
    if pid == 0 {
        close(a);
        // Each round empties the queue; the write ends with the last
        let mut got = 0;
        while got < fit + len {
            sleep_ms(400);
            loop {
                let r = recv(b, buf, MSG_DONTWAIT);
                if r == 0 {
                    sys_exit(0);
                }
                if r < 0 {
                    break;
                }
                got += r as usize;
            }
        }
        sys_exit(0);
    }
    close(b);
    t.eq(
        b"whole write",
        send(a, &buf[..len], MSG_NOSIGNAL),
        len as i64,
    );
    close(a);
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.done();
}

/// bind makes the file with the socket inode's mode, less the umask
/// (Linux unix_bind_bsd): fchmod before it decides who may connect
fn test_bind_mode() {
    let mut t = T::new(b"UNIX_BIND_FCHMOD");
    let path = c"/tmp/ux_mode";
    let (a, len) = sun(path.to_bytes());
    let old = sys_umask(0o022);
    for (mode, want) in [(None, 0o755), (Some(0o620), 0o600), (Some(0o4777), 0o4755)] {
        sys_unlink(path);
        let s = sys_socket(AF_UNIX, SOCK_STREAM, 0) as i32;
        if let Some(m) = mode {
            t.eq(b"fchmod", sys_fchmod(s, m), 0);
        }
        t.eq(b"bind", sys_bind(s, &a[..len as usize]), 0);
        let mut st = Stat::default();
        t.eq(b"stat", sys_stat(path, &mut st), 0);
        t.eq(b"mode", i64::from(st.st_mode), 0o140000 | want);
        close(s);
    }
    sys_unlink(path);
    sys_umask(old as u32);
    t.done();
}
