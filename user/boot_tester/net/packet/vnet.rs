//! AF_PACKET PACKET_VNET_HDR (hk and Linux), after Linux
//! tools/testing/selftests/net/psock_snd.c: the options (SOCK_RAW
//! only, 10 or 12 bytes, EBUSY with a ring), sends with a struct
//! virtio_net_hdr in front (its validation: short, hdr_len, checksum
//! bounds, GSO types), receives with one (recvmsg and the ring's
//! frame layout), GSO frames both ways, one whose payload is not in its
//! head, PACKET_QDISC_BYPASS.

use core::ffi::CStr;
use hk_syscall::{
    Anon, PACKET_AUXDATA, PACKET_QDISC_BYPASS, PACKET_RX_RING, PACKET_VERSION, PACKET_VNET_HDR,
    PACKET_VNET_HDR_SZ, SOCK_DGRAM, SOCK_RAW, SOL_PACKET, Space, UDP_SEGMENT, sys_sendto,
    sys_setsockopt, sys_write,
};

use crate::harness::T;
use crate::helpers::println;
use crate::net::packet::raw::{
    ETH_P_ALL, ETH_P_IP, ETH_P_TEST, Sll, find, ifindex, pbind, psock, test_frame,
};
use crate::net::packet::ring::{TP_STATUS_USER, TPACKET_V2, map, rd8, rd16, rd32, ring_req};
use crate::net::sk::*;
use crate::proc::sysctl::write_file;

const EBUSY: i64 = -16;

pub fn run_tests() {
    println(b"=== AF_PACKET vnet Tests ===");
    let lo = ifindex(b"lo");
    test_opts();
    test_snd(lo);
    test_rcv(lo);
    test_csum(lo);
    test_gso(lo);
    test_paged(lo);
    test_big(lo);
}

/// struct virtio_net_hdr
pub fn vh(flags: u8, gso: u8, hdr_len: u16, gso_size: u16, start: u16, off: u16) -> [u8; 10] {
    let mut b = [0u8; 10];
    b[0] = flags;
    b[1] = gso;
    b[2..4].copy_from_slice(&hdr_len.to_le_bytes());
    b[4..6].copy_from_slice(&gso_size.to_le_bytes());
    b[6..8].copy_from_slice(&start.to_le_bytes());
    b[8..10].copy_from_slice(&off.to_le_bytes());
    b
}

/// Send `hdr` then `frame` as one datagram to lo
fn snd(fd: i32, lo: i32, hdr: &[u8], frame: &[u8]) -> i64 {
    let mut b = [0u8; 256];
    b[..hdr.len()].copy_from_slice(hdr);
    b[hdr.len()..hdr.len() + frame.len()].copy_from_slice(frame);
    let a = Sll::new(ETH_P_TEST, lo).bytes();
    sys_sendto(fd, &b[..hdr.len() + frame.len()], 0, &a[..20])
}

/// An Ethernet + IPv4 + UDP test frame of 60 bytes (EtherType IPv4 is
/// rewritten by the receiver's filter: it listens to ETH_P_TEST, so
/// the frame keeps ETH_P_TEST and carries an IPv4-looking payload)
fn udp_frame(out: &mut [u8; 64], tag: u8) -> &[u8] {
    test_frame(&mut out[..], tag, 60);
    out[14] = 0x45;
    out[15] = tag;
    out[23] = 17;
    &out[..60]
}

/// The options
fn test_opts() {
    let mut t = T::new(b"PACKET_VNET_OPTS");
    let d = psock(SOCK_DGRAM, 0);
    t.eq(b"dgram", setint(d, PACKET_VNET_HDR, 1), EINVAL);
    close(d);
    let fd = psock(SOCK_RAW, 0);

    t.eq(
        b"optlen",
        sys_setsockopt(fd, PACKET_VNET_HDR, &1u16),
        EINVAL,
    );
    t.eq(b"on", setint(fd, PACKET_VNET_HDR, 1), 0);
    t.eq(b"get", i64::from(getint(fd, PACKET_VNET_HDR).1), 1);
    t.eq(b"get sz", i64::from(getint(fd, PACKET_VNET_HDR_SZ).1), 10);
    t.eq(b"sz 12", setint(fd, PACKET_VNET_HDR_SZ, 12), 0);
    t.eq(b"get 12", i64::from(getint(fd, PACKET_VNET_HDR_SZ).1), 12);
    t.eq(b"sz 11", setint(fd, PACKET_VNET_HDR_SZ, 11), EINVAL);
    t.eq(b"off", setint(fd, PACKET_VNET_HDR, 0), 0);
    t.eq(b"get off", i64::from(getint(fd, PACKET_VNET_HDR_SZ).1), 0);
    t.eq(
        b"ring",
        ring_req(fd, PACKET_RX_RING, &[4096, 1, 2048, 2], 16),
        0,
    );
    t.eq(b"busy", setint(fd, PACKET_VNET_HDR, 1), EBUSY);
    t.eq(b"bypass", setint(fd, PACKET_QDISC_BYPASS, 1), 0);
    t.eq(
        b"bypass get",
        i64::from(getint(fd, PACKET_QDISC_BYPASS).1),
        1,
    );
    let w = [1i32, 0];
    t.eq(
        b"bypass optlen",
        sys_setsockopt(fd, PACKET_QDISC_BYPASS, &w),
        EINVAL,
    );
    close(fd);
    t.done();
}

/// Sends with a header: what goes out, what Linux refuses
fn test_snd(lo: i32) {
    let mut t = T::new(b"PACKET_VNET_SND");
    let rx = psock(SOCK_RAW, ETH_P_TEST);
    pbind(rx, ETH_P_TEST, lo);
    let tx = psock(SOCK_RAW, 0);
    t.eq(b"vnet", setint(tx, PACKET_VNET_HDR, 1), 0);
    let mut f = [0u8; 64];
    let mut buf = [0u8; 256];
    t.eq(
        b"plain",
        snd(tx, lo, &vh(0, 0, 0, 0, 0, 0), udp_frame(&mut f, 0xa1)),
        70,
    );
    poll1(rx, 1, 2000);
    let n = recv(rx, &mut buf, MSG_DONTWAIT);
    t.eq(b"frame only", n, 60);
    t.eq(b"tag", i64::from(buf[15]), 0xa1);
    t.eq(b"short", snd(tx, lo, &[0u8; 5], &[]), EINVAL);
    t.eq(
        b"hdr_len past",
        snd(tx, lo, &vh(0, 0, 61, 0, 0, 0), udp_frame(&mut f, 0)),
        EINVAL,
    );
    t.eq(
        b"csum past",
        snd(tx, lo, &vh(1, 0, 0, 0, 34, 40), udp_frame(&mut f, 0)),
        EINVAL,
    );
    t.eq(
        b"gso type",
        snd(tx, lo, &vh(0, 9, 0, 1000, 0, 0), udp_frame(&mut f, 0)),
        EINVAL,
    );
    t.eq(
        b"gso size 0",
        snd(tx, lo, &vh(1, 5, 0, 0, 34, 6), udp_frame(&mut f, 0)),
        EINVAL,
    );
    t.eq(
        b"udp_l4 no csum",
        snd(tx, lo, &vh(0, 5, 0, 1000, 0, 0), udp_frame(&mut f, 0)),
        EINVAL,
    );
    t.eq(
        b"needs csum",
        snd(tx, lo, &vh(1, 0, 0, 0, 34, 6), udp_frame(&mut f, 0xa2)),
        70,
    );
    poll1(rx, 1, 2000);
    let n = recv(rx, &mut buf, MSG_DONTWAIT);
    t.ok(b"csum frame", n == 60 && buf[15] == 0xa2, n);
    t.eq(b"12-byte header", setint(tx, PACKET_VNET_HDR_SZ, 12), 0);
    let mut h12 = [0u8; 12];
    h12[..10].copy_from_slice(&vh(0, 0, 0, 0, 0, 0));
    t.eq(
        b"sz 12 send",
        snd(tx, lo, &h12, udp_frame(&mut f, 0xa3)),
        72,
    );
    poll1(rx, 1, 2000);
    let n = recv(rx, &mut buf, MSG_DONTWAIT);
    t.ok(b"sz 12 frame", n == 60 && buf[15] == 0xa3, n);
    // write(2) on a bound socket skips the whole 12-byte header too
    // (Linux iov_iter_advance past num_buffers)
    t.eq(b"bind", pbind(tx, 0, lo), 0);
    let mut w = [0u8; 72];
    w[12..].copy_from_slice(udp_frame(&mut f, 0xa4));
    t.eq(b"sz 12 write", sys_write(tx as u64, &w), 72);
    poll1(rx, 1, 2000);
    let n = recv(rx, &mut buf, MSG_DONTWAIT);
    t.ok(b"sz 12 write frame", n == 60 && buf[..60] == w[12..], n);
    close(tx);
    close(rx);
    t.done();
}

/// Receives: the header before the frame (no GSO), a buffer shorter
/// than it EINVAL; a ring frame's MAC header after a header's room
fn test_rcv(lo: i32) {
    let mut vm = Space::new();
    let mut t = T::new(b"PACKET_VNET_RCV");
    let rx = psock(SOCK_RAW, ETH_P_TEST);
    pbind(rx, ETH_P_TEST, lo);
    t.eq(b"vnet", setint(rx, PACKET_VNET_HDR, 1), 0);
    let tx = psock(SOCK_RAW, 0);
    let mut f = [0u8; 64];
    let a = Sll::new(ETH_P_TEST, lo).bytes();
    let fr = udp_frame(&mut f, 0xb1);
    sys_sendto(tx, fr, 0, &a[..20]);
    poll1(rx, 1, 2000);
    let mut buf = [0u8; 256];
    let n = recv(rx, &mut buf, MSG_DONTWAIT);
    t.eq(b"header + frame", n, 70);
    t.eq(b"no csum flags", i64::from(buf[0]), 0);
    t.eq(b"gso none", i64::from(buf[1]), 0);
    t.eq(
        b"hdr_len",
        i64::from(u16::from_le_bytes([buf[2], buf[3]])),
        0,
    );
    t.eq(b"tag", i64::from(buf[10 + 15]), 0xb1);
    let fr = udp_frame(&mut f, 0xb2);
    sys_sendto(tx, fr, 0, &a[..20]);
    poll1(rx, 1, 2000);
    let mut small = [0u8; 4];
    t.eq(b"short buffer", recv(rx, &mut small, MSG_DONTWAIT), EINVAL);
    close(rx);

    let rx = psock(SOCK_RAW, ETH_P_TEST);
    pbind(rx, ETH_P_TEST, lo);
    setint(rx, PACKET_VNET_HDR, 1);
    setint(rx, PACKET_VERSION, TPACKET_V2);
    t.eq(
        b"ring",
        ring_req(rx, PACKET_RX_RING, &[4096, 1, 2048, 2], 16),
        0,
    );
    let m = map(&mut vm, rx, 4096, 0);
    t.ok(b"map", m > 0, m);
    if m > 0 {
        let base = m as u64;
        let fr = udp_frame(&mut f, 0xb3);
        sys_sendto(tx, fr, 0, &a[..20]);
        let end = now_ms() + 2000;
        while u64::from(rd32(&vm, base)) & TP_STATUS_USER == 0 && now_ms() < end {
            crate::helpers::sleep_ms(10);
        }
        // TPACKET_ALIGN(52 + 16) + 10 = 90, the MAC header 14 before
        t.eq(b"tp_net", i64::from(rd16(&vm, base + 14)), 90);
        t.eq(b"tp_mac", i64::from(rd16(&vm, base + 12)), 76);
        t.eq(b"tag", i64::from(rd8(&vm, base + 76 + 15)), 0xb3);
        t.eq(b"gso none", i64::from(rd8(&vm, base + 76 - 10 + 1)), 0);
        vm.munmap(base, 4096);
    }
    close(tx);
    close(rx);
    t.done();
}

/// tpacket_auxdata.tp_status of the next frame on `fd` within 2 s that
/// `pred` picks
fn aux_status(fd: i32, pred: &dyn Fn(&[u8]) -> bool) -> Option<u32> {
    let end = now_ms() + 2000;
    let mut buf = [0u8; 256];
    let mut ctl = [0u8; 128];
    while now_ms() < end {
        poll1(fd, 1, 200);
        let (n, _, clen) = recv_msg(fd, &mut buf, &mut ctl, MSG_DONTWAIT);
        if n > 0 && pred(&buf[..n as usize]) {
            let aux = cmsg_find(&ctl, clen, SOL_PACKET, PACKET_AUXDATA.name())?;
            return Some(u32::from_ne_bytes([aux[0], aux[1], aux[2], aux[3]]));
        }
    }
    None
}

/// Checksum state as Linux reports it over lo: a UDP datagram is
/// CHECKSUM_PARTIAL (lo offloads it), TP_STATUS_CSUMNOTREADY both ways
/// and NEEDS_CSUM in a virtio_net_hdr with the UDP checksum's place; a
/// packet socket's frame has neither CSUMNOTREADY nor CSUM_VALID
fn test_csum(lo: i32) {
    let mut t = T::new(b"PACKET_CSUM_STATUS");
    let all = psock(SOCK_RAW, ETH_P_ALL);
    pbind(all, ETH_P_ALL, lo);
    t.eq(b"auxdata", setint(all, PACKET_AUXDATA, 1), 0);
    let v = psock(SOCK_RAW, ETH_P_IP);
    pbind(v, ETH_P_IP, lo);
    t.eq(b"vnet", setint(v, PACKET_VNET_HDR, 1), 0);
    let (u, port) = udp_lo();
    t.eq(b"udp send", send_to(u, b"csum", LO, port, 0), 4);
    let is_udp = |f: &[u8]| {
        f.len() >= 46
            && f[12..14] == ETH_P_IP.to_be_bytes()
            && f[23] == 17
            && f[36..38] == port.to_be_bytes()
    };
    let out = aux_status(all, &is_udp);
    t.ok(
        b"udp outgoing notready",
        out.is_some_and(|s| s & 8 != 0),
        i64::from(out.unwrap_or(0)),
    );
    let inc = aux_status(all, &is_udp);
    t.ok(
        b"udp incoming notready",
        inc.is_some_and(|s| s & 8 != 0),
        i64::from(inc.unwrap_or(0)),
    );
    t.ok(
        b"udp not valid",
        inc.is_some_and(|s| s & 0x80 == 0),
        i64::from(inc.unwrap_or(0)),
    );
    let mut buf = [0u8; 256];
    let hit = find(v, &mut buf, 2000, &|f: &[u8], _: &Sll| {
        f.len() >= 56 && f[10 + 23] == 17 && f[10 + 36..10 + 38] == port.to_be_bytes()
    });
    t.ok(b"vnet udp", hit.is_some(), 0);
    if hit.is_some() {
        t.eq(b"needs csum", i64::from(buf[0]), 1);
        t.eq(
            b"csum_start",
            i64::from(u16::from_le_bytes([buf[6], buf[7]])),
            34,
        );
        t.eq(
            b"csum_offset",
            i64::from(u16::from_le_bytes([buf[8], buf[9]])),
            6,
        );
    }
    // A datagram of several sends has its checksum filled in (Linux
    // __ip_append_data: CHECKSUM_NONE with MSG_MORE)
    const MSG_MORE: i32 = 0x8000;
    t.eq(b"more", send_to(u, b"cork", LO, port, MSG_MORE), 4);
    t.eq(b"last", send_to(u, b"ed", LO, port, 0), 2);
    let corked = |f: &[u8]| is_udp(f) && f.ends_with(b"corked");
    for what in [&b"corked outgoing"[..], b"corked incoming"] {
        let s = aux_status(all, &corked);
        t.ok(what, s.is_some_and(|s| s & 8 == 0), s.map_or(-1, i64::from));
    }
    // TCP data over lo: tcp_v4_send_check's CHECKSUM_PARTIAL
    let l = tcp();
    bind(l, LO, 0);
    hk_syscall::sys_listen(l, 1);
    let c = tcp();
    t.eq(b"connect", connect(c, LO, crate::net::sk::port(l)), 0);
    t.eq(b"tcp send", send(c, b"tcpcs", 0), 5);
    let is_tcp = |f: &[u8]| {
        f.len() >= 59 && f[12..14] == ETH_P_IP.to_be_bytes() && f[23] == 6 && f.ends_with(b"tcpcs")
    };
    let out = aux_status(all, &is_tcp);
    t.ok(
        b"tcp outgoing notready",
        out.is_some_and(|s| s & 8 != 0),
        i64::from(out.unwrap_or(0)),
    );
    let inc = aux_status(all, &is_tcp);
    t.ok(
        b"tcp incoming notready",
        inc.is_some_and(|s| s & 8 != 0),
        i64::from(inc.unwrap_or(0)),
    );
    close(c);
    close(l);
    let tx = psock(SOCK_RAW, 0);
    let mut f = [0u8; 64];
    let fr = test_frame(&mut f, 0xd1, 60);
    let a = Sll::new(ETH_P_TEST, lo).bytes();
    sys_sendto(tx, fr, 0, &a[..20]);
    let st = aux_status(all, &|f: &[u8]| f.len() == 60 && f[14] == 0xd1);
    t.ok(
        b"frame no csum bits",
        st.is_some_and(|s| s & 0x88 == 0),
        i64::from(st.unwrap_or(0)),
    );
    close(tx);
    close(u);
    close(v);
    close(all);
    t.done();
}

/// An Ethernet + IPv4 + UDP frame over lo to `port` with `n` payload
/// bytes (`i % 251`), its checksum field the pseudo header's sum
fn gso_frame(out: &mut [u8], port: u16, n: usize) -> usize {
    let sum = |b: &[u8]| {
        let mut s = 0u32;
        for w in b.chunks(2) {
            s += u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0));
        }
        while s >> 16 != 0 {
            s = (s & 0xffff) + (s >> 16);
        }
        s as u16
    };
    let len = 42 + n;
    out[..len].fill(0);
    out[12..14].copy_from_slice(&ETH_P_IP.to_be_bytes());
    out[14] = 0x45;
    out[16..18].copy_from_slice(&((28 + n) as u16).to_be_bytes());
    out[22] = 64;
    out[23] = 17;
    out[26..30].copy_from_slice(&LO);
    out[30..34].copy_from_slice(&LO);
    let c = !sum(&out[14..34]);
    out[24..26].copy_from_slice(&c.to_be_bytes());
    out[34..36].copy_from_slice(&4000u16.to_be_bytes());
    out[36..38].copy_from_slice(&port.to_be_bytes());
    let ul = ((8 + n) as u16).to_be_bytes();
    out[38..40].copy_from_slice(&ul);
    let mut ph = [0u8; 12];
    ph[..8].copy_from_slice(&out[26..34]);
    ph[9] = 17;
    ph[10..12].copy_from_slice(&ul);
    out[40..42].copy_from_slice(&sum(&ph).to_be_bytes());
    for (i, b) in out[42..len].iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    len
}

/// A UDP_L4 frame beyond the MTU of one segment reaches a UDP socket as
/// its datagrams; a tap sees it whole, its header saying how it is cut.
/// Headers that do not match the GSO type reach nobody. A frame put on lo
/// has no route yet, so 127/8 from ourselves needs two sysctls (Linux
/// tools/testing/selftests/net/psock_snd.sh).
fn test_gso(lo: i32) {
    const CONF: [&CStr; 2] = [
        c"/proc/sys/net/ipv4/conf/lo/route_localnet",
        c"/proc/sys/net/ipv4/conf/lo/accept_local",
    ];
    let mut t = T::new(b"PACKET_VNET_GSO");
    for c in CONF {
        t.ok(b"sysctl", write_file(c, b"1") > 0, 0);
    }
    let tap = psock(SOCK_RAW, ETH_P_IP);
    pbind(tap, ETH_P_IP, lo);
    t.eq(b"vnet rx", setint(tap, PACKET_VNET_HDR, 1), 0);
    let tx = psock(SOCK_RAW, 0);
    t.eq(b"vnet tx", setint(tx, PACKET_VNET_HDR, 1), 0);
    let (u, port) = udp_lo();
    let mut b = [0u8; 2600];
    b[..10].copy_from_slice(&vh(1, 5, 42, 1000, 34, 6));
    let len = 10 + gso_frame(&mut b[10..], port, 2500);
    let a = Sll::new(ETH_P_IP, lo).bytes();
    let send = |b: &[u8]| sys_sendto(tx, &b[..len], 0, &a[..20]);
    t.eq(b"send", send(&b), len as i64);
    let mut got = [0u8; 2600];
    for (k, want) in [1000usize, 1000, 500].into_iter().enumerate() {
        t.ok(b"waited", poll1(u, 1, 1000).0 == 1, k as i64);
        let n = recv(u, &mut got, MSG_DONTWAIT);
        let off = 52 + k * 1000;
        t.ok(
            b"datagram",
            n == want as i64 && got[..want] == b[off..off + want],
            n,
        );
    }
    let hit = find(tap, &mut got, 2000, &|f: &[u8], _: &Sll| {
        f.len() == len && f[10 + 36..10 + 38] == port.to_be_bytes()
    });
    t.ok(b"tap whole", hit.is_some(), 0);
    if hit.is_some() {
        t.eq(b"gso type", i64::from(got[1]), 5);
        t.eq(
            b"gso size",
            i64::from(u16::from_le_bytes([got[4], got[5]])),
            1000,
        );
        t.eq(b"needs csum", i64::from(got[0]), 1);
        t.eq(
            b"start",
            i64::from(u16::from_le_bytes([got[6], got[7]])),
            34,
        );
    }
    // An IP header length of 60 puts the UDP header elsewhere than
    // csum_start says: dropped by the segmentation code or the receiver
    b[10 + 14] = 0x4f;
    send(&b);
    t.ok(b"bad header unseen", poll1(u, 1, 50).0 == 0, 0);
    for fd in [tap, tx, u] {
        close(fd);
    }
    for c in CONF {
        write_file(c, b"0");
    }
    t.done();
}

/// A tap sees a socket's own GSO skb, whose payload is in fragments
/// behind the headers, whole and described, with and without a
/// virtio_net_hdr
fn test_paged(lo: i32) {
    let mut t = T::new(b"PACKET_GSO_PAGED");
    let data: [u8; 2500] = core::array::from_fn(|i| (i % 251) as u8);
    for hdr in [0usize, 10] {
        let tap = psock(SOCK_RAW, ETH_P_IP);
        pbind(tap, ETH_P_IP, lo);
        if hdr != 0 {
            t.eq(b"vnet", setint(tap, PACKET_VNET_HDR, 1), 0);
        }
        let (a, _) = udp_lo();
        let (b, port) = udp_lo();
        t.eq(b"segment", setint(a, UDP_SEGMENT, 1000), 0);
        t.eq(b"send", send_to(a, &data, LO, port, 0), 2500);
        let mut got = [0u8; 2600];
        let hit = find(tap, &mut got, 2000, &|f: &[u8], _: &Sll| {
            f.len() == hdr + 42 + 2500 && f[hdr + 36..hdr + 38] == port.to_be_bytes()
        });
        t.ok(b"whole", hit.is_some(), hdr as i64);
        t.ok(b"data", got[hdr + 42..hdr + 2542] == data, hdr as i64);
        if hdr != 0 {
            let w = |at: usize| i64::from(u16::from_le_bytes([got[at], got[at + 1]]));
            t.eq(b"gso type", i64::from(got[1]), 5);
            t.ok(b"hdr_len", (42..=2542).contains(&w(2)), w(2));
            t.eq(b"gso size", w(4), 1000);
        }
        for fd in [tap, a, b] {
            close(fd);
        }
    }
    t.done();
}

/// Frames of many pages, most of which Linux and hk keep out of the
/// skb's head, arrive whole: a GSO one with and without a hint of how
/// much is headers (hdr_len), one sent as it is, one through SOCK_DGRAM
fn test_big(lo: i32) {
    const CONF: [&CStr; 2] = [
        c"/proc/sys/net/ipv4/conf/lo/route_localnet",
        c"/proc/sys/net/ipv4/conf/lo/accept_local",
    ];
    const N: usize = 60000;
    const SEG: usize = 4000;
    let mut t = T::new(b"PACKET_SEND_BIG");
    let mut mem = Anon::new(2 * (N + 52)).expect("mmap");
    let (b, got) = mem.bytes_mut(0, 2 * (N + 52)).split_at_mut(N + 52);
    for c in CONF {
        t.ok(b"sysctl", write_file(c, b"1") > 0, 0);
    }
    let tx = psock(SOCK_RAW, 0);
    t.eq(b"vnet tx", setint(tx, PACKET_VNET_HDR, 1), 0);
    let (u, port) = udp_lo();
    let a = Sll::new(ETH_P_IP, lo).bytes();
    for hint in [0u16, 5000] {
        b[..10].copy_from_slice(&vh(1, 5, hint, SEG as u16, 34, 6));
        let len = 10 + gso_frame(&mut b[10..], port, N);
        let r = sys_sendto(tx, &b[..len], 0, &a[..20]);
        t.eq(b"send gso", r, len as i64);
        for k in 0..N / SEG {
            t.ok(b"waited", poll1(u, 1, 1000).0 == 1, k as i64);
            let n = recv(u, got, MSG_DONTWAIT);
            let off = 52 + k * SEG;
            let same = got[..SEG] == b[off..off + SEG];
            t.ok(b"datagram", n == SEG as i64 && same, n);
        }
    }
    // As it is: to a tap, the Ethernet header made by the kernel or not
    let tap = psock(SOCK_RAW, ETH_P_TEST);
    pbind(tap, ETH_P_TEST, lo);
    let a = Sll::new(ETH_P_TEST, lo).bytes();
    let f = &mut b[10..];
    f[..12].fill(0);
    f[12..14].copy_from_slice(&ETH_P_TEST.to_be_bytes());
    for dgram in [false, true] {
        let s = psock(if dgram { SOCK_DGRAM } else { SOCK_RAW }, 0);
        let from = if dgram { 14 } else { 0 };
        let r = sys_sendto(s, &f[from..N], 0, &a[..20]);
        t.eq(b"send", r, (N - from) as i64);
        let hit = find(tap, got, 2000, &|g: &[u8], _: &Sll| g.len() == N);
        t.ok(b"tap", hit.is_some(), i64::from(dgram));
        t.ok(b"same", got[..N] == f[..N], i64::from(dgram));
        close(s);
    }
    for fd in [tap, tx, u] {
        close(fd);
    }
    for c in CONF {
        write_file(c, b"0");
    }
    t.done();
}
