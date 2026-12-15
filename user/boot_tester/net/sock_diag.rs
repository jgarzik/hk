//! NETLINK_SOCK_DIAG (hk and Linux)
//!
//! Exercises socket(AF_NETLINK, SOCK_DGRAM, NETLINK_SOCK_DIAG), request
//! validation (EINVAL / ENOENT), and SOCK_DIAG_BY_FAMILY dumps for AF_INET
//! (TCP listener + UDP bound), AF_UNIX (bound abstract socket + UNIX_DIAG_NAME),
//! AF_PACKET, and AF_NETLINK. On reference Linux initramfs without *_diag.ko
//! modules loaded, per-family handlers return -ENOENT, which is accepted in
//! host_mode() while still running full assertions whenever a handler replies.

use hk_syscall::{
    AF_INET, AF_UNIX, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM, sys_bind, sys_close, sys_getsockname,
    sys_listen, sys_recvfrom, sys_sendto, sys_socket,
};

use crate::harness::T;
use crate::helpers::{host_mode, println};
use crate::net::nl::{AF_NETLINK, NLM_F_DUMP, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, rxbuf};

const AF_PACKET: i32 = 17;
const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const TCP_LISTEN: u8 = 10;

const UDIAG_SHOW_NAME: u32 = 0x01;
const UDIAG_SHOW_RQLEN: u32 = 0x10;
const UDIAG_SHOW_UID: u32 = 0x40;
const UNIX_DIAG_NAME: u16 = 0;

const NDIAG_PROTO_ALL: u8 = 0xff;
const ETH_P_IP_BE: i32 = 0x0008;

const ENOENT: i32 = -2;
const EINVAL: i32 = -22;

fn nl_open() -> i32 {
    let fd = sys_socket(AF_NETLINK, SOCK_DGRAM, NETLINK_SOCK_DIAG) as i32;
    if fd < 0 {
        return fd;
    }
    let mut sa = [0u8; 12];
    sa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    if sys_bind(fd, sa.as_ptr(), sa.len() as u32) != 0 {
        sys_close(fd as u64);
        return -1;
    }
    fd
}

fn nl_send_req(fd: i32, ty: u16, flags: u16, seq: u32, payload: &[u8]) -> i64 {
    let mut buf = [0u8; 128];
    let len = 16 + payload.len();
    buf[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
    buf[4..6].copy_from_slice(&ty.to_ne_bytes());
    buf[6..8].copy_from_slice(&flags.to_ne_bytes());
    buf[8..12].copy_from_slice(&seq.to_ne_bytes());
    buf[12..16].copy_from_slice(&0u32.to_ne_bytes());
    buf[16..len].copy_from_slice(payload);
    let mut sa = [0u8; 12];
    sa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    sys_sendto(fd, buf.as_ptr(), len, 0, sa.as_ptr(), sa.len() as u32)
}

/// Read all messages of a dump or a single NLMSG_ERROR reply; calls `on_msg`
/// for each non-control message payload. Returns Ok(count) or Err(errno).
fn nl_read_dump(fd: i32, mut on_msg: impl FnMut(u16, &[u8])) -> Result<usize, i32> {
    let mut count = 0usize;
    let buf = rxbuf();
    loop {
        let n = sys_recvfrom(
            fd,
            buf.as_mut_ptr(),
            buf.len(),
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        if n <= 0 {
            return Err(n as i32);
        }
        let mut off = 0usize;
        let total = n as usize;
        while off + 16 <= total {
            let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let mty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            if mlen < 16 || off + mlen > total {
                return Err(EINVAL);
            }
            let payload = &buf[off + 16..off + mlen];
            if mty == NLMSG_ERROR {
                if payload.len() < 4 {
                    return Err(EINVAL);
                }
                let err = i32::from_ne_bytes(payload[0..4].try_into().unwrap());
                return if err == 0 { Ok(count) } else { Err(err) };
            }
            if mty == NLMSG_DONE {
                return Ok(count);
            }
            on_msg(mty, payload);
            count += 1;
            off += (mlen + 3) & !3;
        }
    }
}

fn inet_req(family: u8, proto: u8, states: u32) -> [u8; 56] {
    let mut r = [0u8; 56];
    r[0] = family;
    r[1] = proto;
    r[4..8].copy_from_slice(&states.to_ne_bytes());
    r
}

fn bind_loopback(stype: i32) -> (i32, u16) {
    let s = sys_socket(AF_INET, stype, 0) as i32;
    if s < 0 {
        return (-1, 0);
    }
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    if sys_bind(s, sa.as_ptr(), sa.len() as u32) != 0 {
        sys_close(s as u64);
        return (-1, 0);
    }
    let mut len = 16u32;
    let _ = sys_getsockname(s, sa.as_mut_ptr(), &mut len);
    let port = u16::from_be_bytes([sa[2], sa[3]]);
    (s, port)
}

pub fn run_tests() {
    println(b"=== NETLINK_SOCK_DIAG Tests ===");
    let mut t = T::new(b"NET_SOCK_DIAG");
    let nl = nl_open();
    if nl < 0 {
        t.ok(b"open_sock_diag", false, nl as i64);
        t.done();
        return;
    }
    let mut seq = 1u32;

    // 1. Validation: bad msg type -> EINVAL, bad family >= AF_MAX -> EINVAL, unregistered -> ENOENT
    nl_send_req(nl, 99, NLM_F_REQUEST, seq, &[2, 6]);
    seq += 1;
    t.eq(
        b"bad_type_einval",
        nl_read_dump(nl, |_, _| {}).err().unwrap_or(0) as i64,
        EINVAL as i64,
    );

    nl_send_req(
        nl,
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        &[60, 0],
    );
    seq += 1;
    t.eq(
        b"bad_family_einval",
        nl_read_dump(nl, |_, _| {}).err().unwrap_or(0) as i64,
        EINVAL as i64,
    );

    nl_send_req(
        nl,
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        &[40, 0],
    );
    seq += 1;
    t.eq(
        b"unreg_family_enoent",
        nl_read_dump(nl, |_, _| {}).err().unwrap_or(0) as i64,
        ENOENT as i64,
    );

    // 2. AF_INET TCP listener dump
    let (tcp_fd, tcp_port) = bind_loopback(SOCK_STREAM);
    let _ = sys_listen(tcp_fd, 4);
    let req = inet_req(AF_INET as u8, IPPROTO_TCP, 1u32 << TCP_LISTEN);
    nl_send_req(
        nl,
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        &req,
    );
    seq += 1;
    let mut found_tcp = false;
    let r = nl_read_dump(nl, |_, p| {
        if p.len() >= 72 && p[0] == AF_INET as u8 && p[1] == TCP_LISTEN {
            let sp = u16::from_be_bytes([p[4], p[5]]);
            if sp == tcp_port {
                found_tcp = true;
            }
        }
    });
    let tcp_ok = match r {
        Ok(_) => found_tcp,
        Err(ENOENT) if host_mode() => true,
        Err(_) => false,
    };
    t.ok(b"inet_tcp_dump", tcp_ok, r.err().unwrap_or(0) as i64);
    sys_close(tcp_fd as u64);

    // 3. AF_INET UDP bound dump
    let (udp_fd, udp_port) = bind_loopback(SOCK_DGRAM);
    let req = inet_req(AF_INET as u8, IPPROTO_UDP, u32::MAX);
    nl_send_req(
        nl,
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        &req,
    );
    seq += 1;
    let mut found_udp = false;
    let r = nl_read_dump(nl, |_, p| {
        if p.len() >= 72 && p[0] == AF_INET as u8 {
            let sp = u16::from_be_bytes([p[4], p[5]]);
            if sp == udp_port {
                found_udp = true;
            }
        }
    });
    let udp_ok = match r {
        Ok(_) => found_udp,
        Err(ENOENT) if host_mode() => true,
        Err(_) => false,
    };
    t.ok(b"inet_udp_dump", udp_ok, r.err().unwrap_or(0) as i64);
    sys_close(udp_fd as u64);

    // 4. AF_UNIX bound abstract socket dump + UNIX_DIAG_NAME
    let ux_fd = sys_socket(AF_UNIX, SOCK_STREAM, 0) as i32;
    let mut ux_sa = [0u8; 20];
    ux_sa[0..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    let abs_name = b"\0hk-diag-unix";
    ux_sa[2..2 + abs_name.len()].copy_from_slice(abs_name);
    let _ = sys_bind(ux_fd, ux_sa.as_ptr(), (2 + abs_name.len()) as u32);
    let _ = sys_listen(ux_fd, 4);

    let mut ureq = [0u8; 24];
    ureq[0] = AF_UNIX as u8;
    ureq[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
    ureq[12..16]
        .copy_from_slice(&(UDIAG_SHOW_NAME | UDIAG_SHOW_RQLEN | UDIAG_SHOW_UID).to_ne_bytes());
    nl_send_req(
        nl,
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        &ureq,
    );
    seq += 1;
    let mut found_unix = false;
    let r = nl_read_dump(nl, |_, p| {
        if p.len() >= 16 && p[0] == AF_UNIX as u8 {
            let mut off = 16usize;
            while off + 4 <= p.len() {
                let alen = u16::from_ne_bytes([p[off], p[off + 1]]) as usize;
                let aty = u16::from_ne_bytes([p[off + 2], p[off + 3]]);
                if alen < 4 || off + alen > p.len() {
                    break;
                }
                if aty == UNIX_DIAG_NAME && &p[off + 4..off + alen] == abs_name {
                    found_unix = true;
                }
                off += (alen + 3) & !3;
            }
        }
    });
    let ux_ok = match r {
        Ok(_) => found_unix,
        Err(ENOENT) if host_mode() => true,
        Err(_) => false,
    };
    t.ok(b"unix_dump", ux_ok, r.err().unwrap_or(0) as i64);
    sys_close(ux_fd as u64);

    // 5. AF_PACKET dump
    let pkt_fd = sys_socket(AF_PACKET, SOCK_RAW, ETH_P_IP_BE) as i32;
    let mut preq = [0u8; 20];
    preq[0] = AF_PACKET as u8;
    preq[8..12].copy_from_slice(&1u32.to_ne_bytes()); // PACKET_SHOW_INFO
    nl_send_req(
        nl,
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        &preq,
    );
    seq += 1;
    let r = nl_read_dump(nl, |_, _| {});
    let pkt_ok = match r {
        Ok(cnt) => cnt >= 1,
        Err(ENOENT) if host_mode() => true,
        Err(_) => false,
    };
    t.ok(b"packet_dump", pkt_ok, r.err().unwrap_or(0) as i64);
    if pkt_fd >= 0 {
        sys_close(pkt_fd as u64);
    }

    // 6. AF_NETLINK dump (must at least see our own bound sock_diag socket)
    let mut nreq = [0u8; 20];
    nreq[0] = AF_NETLINK as u8;
    nreq[1] = NDIAG_PROTO_ALL;
    nl_send_req(
        nl,
        SOCK_DIAG_BY_FAMILY,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        &nreq,
    );
    let mut found_nl = false;
    let r = nl_read_dump(nl, |_, p| {
        if p.len() >= 28 && p[0] == AF_NETLINK as u8 && p[2] == NETLINK_SOCK_DIAG as u8 {
            found_nl = true;
        }
    });
    let nl_ok = match r {
        Ok(_) => found_nl,
        Err(ENOENT) if host_mode() => true,
        Err(_) => false,
    };
    t.ok(b"netlink_dump", nl_ok, r.err().unwrap_or(0) as i64);

    sys_close(nl as u64);
    t.done();
}
