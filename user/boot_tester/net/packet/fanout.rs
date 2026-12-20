//! AF_PACKET fanout (hk and Linux), after Linux
//! tools/testing/selftests/net/psock_fanout.c: PACKET_FANOUT's rules
//! (types, flags, binding, EALREADY, ENOSPC, unique ids), the modes'
//! distribution of frames sent over lo (LB alternates, HASH keeps a
//! flow together, QM and CBPF pick by queue and program, ROLLOVER
//! passes on what a full member cannot take), PACKET_FANOUT_DATA and
//! PACKET_ROLLOVER_STATS, and a member leaving.

use hk_syscall::{BPF_K, BPF_RET, SockFprog, bpf_stmt, sys_fanout_filter, sys_fanout_prog};
use hk_syscall::{
    PACKET_FANOUT, PACKET_FANOUT_DATA, PACKET_ROLLOVER_STATS, SO_LOCK_FILTER, SO_RCVBUF, SOCK_RAW,
    SOL_PACKET, sys_getsockopt, sys_setsockopt,
};

use crate::harness::T;
use crate::helpers::println;
use crate::helpers::sleep_ms;
use crate::net::packet::raw::{ETH_P_TEST, Sll, ifindex, pbind, psock, sendto_ll, test_frame};
use crate::net::sk::*;

const HASH: u16 = 0;
const LB: u16 = 1;
const ROLLOVER: u16 = 3;
const QM: u16 = 5;
const CBPF: u16 = 6;
const EBPF: u16 = 7;
const FLAG_ROLLOVER: u16 = 0x1000;
const FLAG_UNIQUEID: u16 = 0x2000;
const FLAG_DEFRAG: u16 = 0x8000;

const EBUSY_NOSPC: i64 = -28;

pub fn run_tests() {
    println(b"=== AF_PACKET fanout Tests ===");
    let lo = ifindex(b"lo");
    test_rules(lo);
    test_mode(lo, LB, 0x4b10, b"PACKET_FANOUT_LB");
    test_mode(lo, HASH, 0x4b11, b"PACKET_FANOUT_HASH");
    test_mode(lo, QM, 0x4b12, b"PACKET_FANOUT_QM");
    test_cbpf(lo);
    test_rollover(lo);
    test_defrag(lo);
}

/// A member: SOCK_RAW for ETH_P_TEST on lo
fn member(lo: i32) -> i32 {
    let fd = psock(SOCK_RAW, ETH_P_TEST);
    pbind(fd, ETH_P_TEST, lo);
    fd
}

/// setsockopt(PACKET_FANOUT) as an int
fn join(fd: i32, id: u16, type_flags: u16) -> i64 {
    setint(
        fd,
        PACKET_FANOUT,
        (u32::from(id) | u32::from(type_flags) << 16) as i32,
    )
}

/// setsockopt(PACKET_FANOUT) with struct fanout_args
fn join_max(fd: i32, id: u16, type_flags: u16, max: u32) -> i64 {
    let a = [(u32::from(id) | u32::from(type_flags) << 16), max];
    sys_setsockopt(fd, PACKET_FANOUT, &a)
}

/// Send `n` test frames of `len` bytes to lo
fn burst(lo: i32, n: usize, len: usize) {
    let tx = psock(SOCK_RAW, 0);
    let mut b = [0u8; 1100];
    for i in 0..n {
        sendto_ll(
            tx,
            test_frame(&mut b, i as u8, len),
            &Sll::new(ETH_P_TEST, lo),
            20,
        );
    }
    close(tx);
    sleep_ms(200);
}

/// Frames queued on `fd`, drained
fn count(fd: i32) -> i64 {
    let mut b = [0u8; 1100];
    let mut n = 0;
    while recv(fd, &mut b, MSG_DONTWAIT) > 0 {
        n += 1;
    }
    n
}

/// PACKET_FANOUT's argument rules (Linux fanout_add)
fn test_rules(lo: i32) {
    let mut t = T::new(b"PACKET_FANOUT_RULES");
    let a = member(lo);
    let v = [0u8; 4];
    t.eq(b"optlen", sys_setsockopt(a, PACKET_FANOUT, &v[..2]), EINVAL);
    t.eq(b"bad type", join(a, 0x4b00, 8), EINVAL);
    t.eq(
        b"rollover flag",
        join(a, 0x4b00, ROLLOVER | FLAG_ROLLOVER),
        EINVAL,
    );
    t.eq(b"max too big", join_max(a, 0x4b00, LB, 0x10001), EINVAL);
    t.eq(b"data no group", sys_fanout_prog(a, 0), EINVAL);
    t.eq(
        b"stats no rollover",
        getint(a, PACKET_ROLLOVER_STATS).0,
        EINVAL,
    );
    let idle = psock(SOCK_RAW, 0);
    t.eq(b"no protocol", join(idle, 0x4b00, LB), EINVAL);
    close(idle);
    t.eq(b"join", join_max(a, 0x4b00, LB, 1), 0);
    t.eq(
        b"get",
        i64::from(getint(a, PACKET_FANOUT).1),
        0x4b00 | i64::from(LB) << 16,
    );
    t.eq(b"again", join(a, 0x4b00, LB), EALREADY);
    t.eq(b"bind in group", pbind(a, ETH_P_TEST, 0), EINVAL);
    let b = member(lo);
    t.eq(b"other type", join(b, 0x4b00, HASH), EINVAL);
    t.eq(b"other flags", join(b, 0x4b00, LB | FLAG_ROLLOVER), EINVAL);
    t.eq(b"other max", join_max(b, 0x4b00, LB, 2), EINVAL);
    t.eq(b"full", join(b, 0x4b00, LB), EBUSY_NOSPC);
    let c = psock(SOCK_RAW, ETH_P_TEST);
    t.eq(b"other device", join(c, 0x4b00, LB), EINVAL);
    close(c);
    t.eq(b"unique with id", join(b, 1, LB | FLAG_UNIQUEID), EINVAL);
    t.eq(b"unique", join(b, 0, LB | FLAG_UNIQUEID), 0);
    let g = getint(b, PACKET_FANOUT).1 as u32;
    t.eq(b"unique type, no flag", i64::from(g >> 16), i64::from(LB));
    t.ok(b"unique id", g & 0xffff != 0x4b00, i64::from(g));
    let r = member(lo);
    t.eq(b"rollover", join(r, 0x4b01, LB | FLAG_ROLLOVER), 0);
    let mut st = [0u64; 3];
    let mut len = 24u32;
    let n = sys_getsockopt(r, PACKET_ROLLOVER_STATS, &mut st, &mut len);
    t.eq(b"rollover stats", n, 0);
    t.eq(b"rollover stats len", i64::from(len), 24);
    // PACKET_FANOUT_EBPF: an fd that is no BPF program
    let e = member(lo);
    t.eq(b"ebpf", join(e, 0x4b02, EBPF), 0);
    let u = udp();
    let v = [u as u32, 0];
    let set = |len: u32| {
        // SAFETY: an eBPF group takes a descriptor, within `v`
        unsafe { raw_setsockopt(e, SOL_PACKET, PACKET_FANOUT_DATA, v.as_ptr() as u64, len) }
    };
    t.eq(b"ebpf len", set(8), EINVAL);
    t.eq(b"ebpf not bpf", set(4), EINVAL);

    t.eq(b"ebpf bad fd", sys_fanout_prog(e, 9999), EBADF);
    close(u);
    close(e);
    close(r);
    close(b);
    close(a);
    t.done();
}

/// Two members of a group of `mode`: LB alternates, HASH and QM send
/// everything to one (one flow; queue 0, the first member)
fn test_mode(lo: i32, mode: u16, id: u16, name: &'static [u8]) {
    let mut t = T::new(name);
    let a = member(lo);
    let b = member(lo);
    t.eq(b"join a", join(a, id, mode), 0);
    t.eq(b"join b", join(b, id, mode), 0);
    burst(lo, 10, 60);
    let (na, nb) = (count(a), count(b));
    t.eq(b"all", na + nb, 10);
    match mode {
        LB => {
            t.eq(b"a half", na, 5);
            t.eq(b"b half", nb, 5);
        }
        QM => {
            t.eq(b"first member", na, 10);
        }
        _ => {
            t.ok(b"one flow, one member", na == 10 || nb == 10, na);
        }
    };
    if mode == LB {
        close(a);
        burst(lo, 4, 60);
        t.eq(b"after leave", count(b), 4);
    } else {
        close(a);
    }
    close(b);
    t.done();
}

/// PACKET_FANOUT_CBPF: the program's return picks the member
/// (modulo the members); a locked filter is EPERM
fn test_cbpf(lo: i32) {
    let mut t = T::new(b"PACKET_FANOUT_CBPF");
    let a = member(lo);
    let b = member(lo);
    t.eq(b"join a", join(a, 0x4b13, CBPF), 0);
    t.eq(b"join b", join(b, 0x4b13, CBPF), 0);
    // No program yet: member 0
    burst(lo, 3, 60);
    t.eq(b"no program", count(a), 3);
    let p = [bpf_stmt(BPF_RET | BPF_K, 3)];
    t.eq(b"data", sys_fanout_filter(a, &p), 0);
    burst(lo, 4, 60);
    t.eq(b"ret 3 -> b", count(b), 4);
    t.eq(b"none to a", count(a), 0);
    let fp = SockFprog::new(&p);
    // SAFETY: `fp` is longer, and its filter live
    let short =
        unsafe { raw_setsockopt(a, SOL_PACKET, PACKET_FANOUT_DATA, &raw const fp as u64, 8) };
    t.eq(b"short", short, EINVAL);

    t.eq(b"lock", setint(b, SO_LOCK_FILTER, 1), 0);
    t.eq(b"locked", sys_fanout_filter(b, &p), EPERM);
    close(a);
    close(b);
    t.done();
}

/// PACKET_FANOUT_ROLLOVER: a member with a tiny receive buffer passes
/// frames on to the next; PACKET_ROLLOVER_STATS counts them
fn test_rollover(lo: i32) {
    let mut t = T::new(b"PACKET_FANOUT_ROLLOVER");
    let a = member(lo);
    setint(a, SO_RCVBUF, 0);
    let b = member(lo);
    t.eq(b"join a", join(a, 0x4b14, ROLLOVER), 0);
    t.eq(b"join b", join(b, 0x4b14, ROLLOVER), 0);
    burst(lo, 20, 1000);
    let (na, nb) = (count(a), count(b));
    t.eq(b"all", na + nb, 20);
    t.ok(b"rolled over", nb > 0, nb);
    let mut st = [0u64; 3];
    let mut len = 24u32;
    sys_getsockopt(a, PACKET_ROLLOVER_STATS, &mut st, &mut len);
    t.ok(b"tp_all", st[0] > 0, st[0] as i64);
    close(a);
    close(b);
    t.done();
}

/// A fragment of a datagram of an unknown protocol to ourselves, in an
/// Ethernet frame: `n` bytes at `off`
fn fragment(off: u16, n: usize, more: bool, out: &mut [u8; 64]) -> usize {
    out.fill(0);
    out[12..14].copy_from_slice(&[8, 0]);
    let h = &mut out[14..];
    let fo = (off / 8) | if more { 0x2000 } else { 0 };
    h[0] = 0x45;
    h[3] = 20 + n as u8;
    h[4..6].copy_from_slice(&[0x4b, 0x17]);
    h[6..8].copy_from_slice(&fo.to_be_bytes());
    h[8..10].copy_from_slice(&[64, 253]);
    h[12..20].copy_from_slice(&[127, 0, 0, 1, 127, 0, 0, 1]);
    let sum = crate::net::ipv4::raw::csum(&h[..20]);
    h[10..12].copy_from_slice(&sum.to_be_bytes());
    for (i, b) in h[20..20 + n].iter_mut().enumerate() {
        *b = off as u8 + i as u8;
    }
    34 + n
}

/// The length `rx` gets one UDP_SEGMENT send of 3000 bytes over lo as,
/// which is no fragment
fn gso_frame(rx: i32) -> i64 {
    const MSG_TRUNC: i32 = 0x20;
    let (u, port) = udp_lo();
    let tx = udp();
    setint(tx, hk_syscall::UDP_SEGMENT, 1000);
    send_to(tx, &[7; 3000], LO, port, 0);
    let (mut b, mut len) = ([0u8; 64], 0);
    while poll1(rx, 1, 100).0 == 1 {
        let n = recv(rx, &mut b, MSG_DONTWAIT | MSG_TRUNC);
        if b[23] == 17 && b[36..38] == port.to_be_bytes() {
            len = n;
            break;
        }
    }
    close(tx);
    close(u);
    len
}

/// PACKET_FANOUT_FLAG_DEFRAG: the group gets IPv4 datagrams whole, with
/// the first fragment's link-layer header (Linux ip_check_defrag), and
/// takes nothing from the host's own reassembly
fn test_defrag(lo: i32) {
    const ETH_P_IP: u16 = 0x0800;
    let mut t = T::new(b"PACKET_FANOUT_DEFRAG");
    for (id, flag, frames) in [(0x4b15, 0, 2), (0x4b16, FLAG_DEFRAG, 1)] {
        let rx = psock(SOCK_RAW, ETH_P_IP);
        pbind(rx, ETH_P_IP, lo);
        t.eq(b"join", join(rx, id, LB | flag), 0);
        let tx = psock(SOCK_RAW, 0);
        let mut f = [0u8; 64];
        for (off, n, more) in [(16, 8, false), (0, 16, true)] {
            let len = fragment(off, n, more, &mut f);
            sendto_ll(tx, &f[..len], &Sll::new(ETH_P_IP, lo), 20);
        }
        sleep_ms(100);
        let (mut b, mut got) = ([0u8; 256], 0);
        loop {
            let n = recv(rx, &mut b, MSG_DONTWAIT);
            if n <= 0 {
                break;
            }
            if b[23] != 253 {
                continue;
            }
            got += 1;
            if flag != 0 {
                t.eq(b"length", n, 14 + 20 + 24);
                t.eq(b"tot_len", i64::from(b[17]), 44);
                t.eq(b"no fragment", i64::from(b[20] | b[21]), 0);
                let data = b[34..58].iter().enumerate();
                t.ok(
                    b"data",
                    data.fold(true, |ok, (i, v)| ok && *v == i as u8),
                    0,
                );
            }
        }
        t.eq(b"frames", got, frames);
        t.eq(b"GSO frame", gso_frame(rx), 14 + 28 + 3000);
        close(tx);
        close(rx);
    }
    t.done();
}
