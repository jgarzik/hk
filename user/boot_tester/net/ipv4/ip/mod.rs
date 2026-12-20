//! IPv4 input, output and routing seen from the wire: one end of a veth
//! pair (`ip0`, 10.66.0.1/24) is the host, frames are written and read
//! at the other (`ip1`) by packet sockets

use hk_syscall::sys_close;

use crate::harness::T;
use crate::net::device::link::{index, set_flags};
use crate::net::device::vdev::create_veth_req;
use crate::net::ipv4::raw::csum;
use crate::net::nl::*;
use crate::net::packet::raw::{ETH_P_ALL, PACKET_OUTGOING, Sll, bound, find, sendto_ll};

mod arp;
mod fib;
mod forward;
mod input;
mod pmtu;
mod redirect;

const SOCK_RAW: i32 = 3;
const ETH_P_ARP: u16 = 0x0806;
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_UDP: u8 = 17;

/// The host end's address, and a peer with a permanent ARP entry
const ME: [u8; 4] = [10, 66, 0, 1];
const PEER: [u8; 4] = [10, 66, 0, 2];
const PEER_MAC: [u8; 6] = [2, 0x66, 0, 0, 0, 2];

pub fn run_tests() {
    crate::helpers::println(b"=== IPv4 Input, Output and Route Tests ===");
    input::run_tests();
    pmtu::run_tests();
    fib::run_tests();
    arp::run_tests();
    forward::run_tests();
    redirect::run_tests();
}

/// The pair, set up
struct Wire {
    nl: Nl,
    /// Link indices: the host's end, the wire's
    host: u32,
    wire: u32,
    /// Packet socket on the wire's end
    fd: i32,
    mac: [u8; 6],
}

impl Wire {
    fn new(t: &mut T) -> Option<Self> {
        Self::pair(t, [b"ip0\0", b"ip1\0"], ME, PEER)
    }

    /// A pair named `names` whose host end has the address `me`/24
    /// and knows `peer` at PEER_MAC
    fn pair(t: &mut T, names: [&[u8]; 2], me: [u8; 4], peer: [u8; 4]) -> Option<Self> {
        let mut nl = Nl::open()?;
        let r = create_veth_req(&mut nl, names[0], names[1], None);
        t.eq(b"veth", r, 0);
        let [host, wire] = names.map(|n| index(&mut nl, n));
        t.eq(b"up host", set_flags(&mut nl, host, IFF_UP, IFF_UP), 0);
        t.eq(b"up wire", set_flags(&mut nl, wire, IFF_UP, IFF_UP), 0);
        let f = NLM_F_CREATE | NLM_F_EXCL;
        t.eq(
            b"address",
            i64::from(addr(&mut nl, true, host, me, 24, f)),
            0,
        );
        let perm = (0x80, 0);
        let r = crate::net::routing::neigh_nl::add(
            &mut nl,
            host,
            NLM_F_CREATE,
            perm,
            peer,
            Some(PEER_MAC),
            0,
        );
        t.eq(b"neighbour", r, 0);
        let mac = mac_of(&mut nl, host)?;
        let fd = bound(SOCK_RAW, ETH_P_ALL, wire as i32);
        (!t.failed()).then_some(Self {
            nl,
            host,
            wire,
            fd,
            mac,
        })
    }

    /// Put a frame from `src` to `dst` on the wire
    fn put(&self, dst: [u8; 6], src: [u8; 6], ty: u16, data: &[u8]) {
        let mut f = [0u8; 1600];
        f[..6].copy_from_slice(&dst);
        f[6..12].copy_from_slice(&src);
        f[12..14].copy_from_slice(&ty.to_be_bytes());
        f[14..14 + data.len()].copy_from_slice(data);
        let to = Sll::new(ty, self.wire as i32);
        sendto_ll(self.fd, &f[..14 + data.len()], &to, 20);
    }

    /// An IP packet from the peer to the host's MAC
    fn put_ip(&self, pkt: &[u8]) {
        self.put(self.mac, PEER_MAC, ETH_P_IP, pkt);
    }

    /// The next frame of type `ty` the host sent whose data `want`
    /// takes; its data go to `out`. 0 if there is none in `ms`.
    fn next(&self, ty: u16, ms: u64, out: &mut [u8], want: &dyn Fn(&[u8]) -> bool) -> usize {
        let mut buf = [0u8; 1600];
        let got = find(self.fd, &mut buf, ms, &|f, a| {
            a.pkttype != PACKET_OUTGOING
                && f.len() > 14
                && f[12..14] == ty.to_be_bytes()
                && want(&f[14..])
        });
        let Some((n, _)) = got else {
            return 0;
        };
        let n = (n - 14).min(out.len());
        out[..n].copy_from_slice(&buf[14..14 + n]);
        n
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        sys_close(self.fd as u64);
    }
}

/// The address of link `idx`
pub fn mac_of(nl: &mut Nl, idx: u32) -> Option<[u8; 6]> {
    let seq = nl.send(&mut Req::new(RTM_GETLINK, 0, &ifinfo(idx, 0, 0)));
    let buf = &mut *rxbuf();
    let n = usize::try_from(nl.recv(buf, 0)).ok()?;
    let mut mac = None;
    each_msg(&buf[..n], &mut |m| {
        if m.seq == seq && m.ty == RTM_NEWLINK {
            mac = m.attr(16, IFLA_ADDRESS).and_then(|a| a.try_into().ok());
        }
    });
    mac
}

/// An IPv4 header's variable parts
struct Ip {
    tos: u8,
    id: u16,
    /// Flags and fragment offset
    frag: u16,
    proto: u8,
    src: [u8; 4],
    dst: [u8; 4],
}

impl Ip {
    fn new(proto: u8, src: [u8; 4], dst: [u8; 4]) -> Self {
        Self {
            tos: 0,
            id: 0x6600,
            frag: 0,
            proto,
            src,
            dst,
        }
    }

    /// The packet with payload `data`; its length
    fn build(&self, data: &[u8], out: &mut [u8]) -> usize {
        let n = 20 + data.len();
        out[..12].copy_from_slice(&[0x45, self.tos, 0, 0, 0, 0, 0, 0, 64, self.proto, 0, 0]);
        out[2..4].copy_from_slice(&(n as u16).to_be_bytes());
        out[4..6].copy_from_slice(&self.id.to_be_bytes());
        out[6..8].copy_from_slice(&self.frag.to_be_bytes());
        out[12..16].copy_from_slice(&self.src);
        out[16..20].copy_from_slice(&self.dst);
        let c = csum(&out[..20]);
        out[10..12].copy_from_slice(&c.to_be_bytes());
        out[20..n].copy_from_slice(data);
        n
    }
}

/// A UDP datagram without a checksum; its length
fn udp_dgram(sport: u16, dport: u16, data: &[u8], out: &mut [u8]) -> usize {
    let n = 8 + data.len();
    out[..2].copy_from_slice(&sport.to_be_bytes());
    out[2..4].copy_from_slice(&dport.to_be_bytes());
    out[4..6].copy_from_slice(&(n as u16).to_be_bytes());
    out[6..8].fill(0);
    out[8..n].copy_from_slice(data);
    n
}

/// An ICMP error `ty`/`code` with `rest`, quoting a UDP datagram
/// ME:`sport` -> `dst`:`dport`; its length
fn icmp_err(
    (ty, code): (u8, u8),
    rest: [u8; 4],
    sport: u16,
    (dst, dport): ([u8; 4], u16),
    out: &mut [u8],
) -> usize {
    let mut u = [0u8; 8];
    udp_dgram(sport, dport, &[], &mut u);
    out[..8].copy_from_slice(&[ty, code, 0, 0, rest[0], rest[1], rest[2], rest[3]]);
    let n = 8 + Ip::new(IPPROTO_UDP, ME, dst).build(&u, &mut out[8..]);
    let c = csum(&out[..n]);
    out[2..4].copy_from_slice(&c.to_be_bytes());
    n
}
