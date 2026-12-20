//! Path MTU probing (hk and Linux; RFC 4821), over a veth pair whose far
//! end loses full frames once the connection is up: a filter on the
//! peer's socket drops them, as the sender would hear of a drop by the
//! device (NET_XMIT_DROP) and keep the segment unsent
//!
//! - TCP_MTU_BLACKHOLE: with net.ipv4.tcp_mtu_probing 1 a segment that
//!   vanishes is sent in pieces of tcp_base_mss after tcp_retries1
//!   timeouts (Linux tcp_mtu_probing), without it never arrives
//! - TCP_MTU_PROBE: with 2 a connection starts from tcp_base_mss and
//!   probes; those that arrive and those lost settle it just below what
//!   the path takes (Linux tcp_mtu_probe)

use core::ffi::CStr;

use hk_syscall::{SockFilter, sys_attach_filter};

use crate::harness::T;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::*;
use crate::net::sk::*;
use crate::net::tcp::snmp::Mib;
use crate::net::tcp::tsq::{Net, info, until};
use crate::proc::sysctl::write_file;

/// struct tcp_info: tcpi_snd_mss, tcpi_unacked
const SND_MSS: usize = 16;
const UNACKED: usize = 24;
/// The most payload the path takes in a frame
const MOST: i64 = 1232;
const BASE: i64 = 1024;
const PROBING: &CStr = c"/proc/sys/net/ipv4/tcp_mtu_probing";
const RETRIES1: &CStr = c"/proc/sys/net/ipv4/tcp_retries1";

pub fn run_tests() {
    crate::helpers::println(b"=== TCP MTU Probing Tests ===");
    in_netns(b"TCP_MTU_BLACKHOLE", black_hole);
    in_netns(b"TCP_MTU_PROBE", probe);
}

/// At the first turn, lose frames with more than `MOST` bytes after a
/// 32-byte TCP header (timestamps). Two segments or more in one skb
/// (TSO), which pass for their length alone, would be smaller frames
fn shrink(_nl: &mut Nl, _dev: u32, c: i32, n: u32) {
    let insn = |code, jt, jf, k| SockFilter { code, jt, jf, k };
    let prog = [
        // BPF_LD | BPF_W | BPF_LEN
        insn(0x80, 0, 0, 0),
        // BPF_JMP | BPF_JGT | BPF_K: TSO, then too long
        insn(0x25, 1, 0, 2 * BASE as u32),
        insn(0x25, 1, 0, 32 + MOST as u32),
        // BPF_RET | BPF_K: all of it, or none
        insn(0x06, 0, 0, u32::MAX),
        insn(0x06, 0, 0, 0),
    ];
    if n == 0 {
        sys_attach_filter(c, &prog);
    }
}

fn tcpext(name: &[u8]) -> i64 {
    Mib::read(c"/proc/net/netstat").map_or(-1, |m| m.val(b"TcpExt", name))
}

fn black_hole(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    t.eq(b"retries1", write_file(RETRIES1, b"1"), 1);
    t.eq(b"off", write_file(PROBING, b"0"), 1);
    let Some(n) = Net::with(&mut t, shrink, true) else {
        return false;
    };
    n.turn(&mut t);
    let mss = info(n.fd, SND_MSS);
    t.ok(b"mss before", mss > 1400, mss);
    t.eq(b"send", send(n.fd, &[7; 1400], 0), 1400);
    // Timeouts at about 0.2, 0.6 and 1.4 s
    t.ok(b"lost", !until(1700, || info(n.fd, UNACKED) == 0), 0);
    // It is read at the next timeout, in under 2 s
    t.eq(b"on", write_file(PROBING, b"1"), 1);
    t.ok(b"arrived", until(8000, || info(n.fd, UNACKED) == 0), 0);
    let mss = info(n.fd, SND_MSS);
    t.ok(b"mss after", mss <= BASE, mss);
    !t.failed()
}

fn probe(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    t.eq(b"always", write_file(PROBING, b"2"), 1);
    let Some(n) = Net::with(&mut t, shrink, true) else {
        return false;
    };
    n.turn(&mut t);
    t.eq(b"mss before", info(n.fd, SND_MSS), BASE);
    // The peer does not read yet, so the send queue fills: a probe needs
    // unsent data behind it
    let buf = [7u8; 16384];
    let mut sent = 0;
    loop {
        let r = send(n.fd, &buf, MSG_DONTWAIT);
        if r <= 0 {
            break;
        }
        sent += r;
    }
    n.turn(&mut t);
    while sent < 8 << 20 {
        let r = send(n.fd, &buf, 0);
        if r <= 0 {
            t.ok(b"send", false, r);
            break;
        }
        sent += r;
    }
    t.ok(b"sent", until(10_000, || info(n.fd, UNACKED) == 0), 0);
    let (ok, fail) = (tcpext(b"TCPMTUPSuccess"), tcpext(b"TCPMTUPFail"));
    t.ok(b"probes arrived", ok > 0, ok);
    t.ok(b"probes lost", fail > 0, fail);
    // Within tcp_probe_threshold of what the path takes
    let mss = info(n.fd, SND_MSS);
    t.ok(b"mss after", (MOST - 8..=MOST).contains(&mss), mss);
    !t.failed()
}
