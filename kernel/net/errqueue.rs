//! Family-neutral extended socket error queue (`IP_RECVERR` / `IPV6_RECVERR`,
//! `MSG_ERRQUEUE`; Linux `sock_exterr_skb`, `ip_recv_error`, `ipv6_recv_error`).
//!
//! An error is queued as it came: an ICMPv4 or local IPv4 one with
//! IPv4 addresses, for an `AF_INET6` socket too. The reader's family
//! decides the form it is read in (Linux inet_recv_error): an
//! `AF_INET6` socket gets `IPV6_RECVERR` and `sockaddr_in6`, with IPv4
//! addresses v4-mapped.

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::IpAddr;
use crate::net::core::dgram::RxInfo;
use crate::net::core::skb::{SkBuff, SkbCb};
use crate::net::core::sock::Sock;
use crate::net::inet::af_inet::{self, IP_RECVERR, SOL_IP};
use crate::net::inet6::af_inet6::{self, IPV6_RECVERR, SOL_IPV6};
use crate::net::msg::{Cmsg, MSG_ERRQUEUE, MSG_TRUNC, RecvMsg};
use crate::net::socket::AF_INET6;
use crate::util::error::KernelError;
use crate::util::kalloc::try_box_gfp;

/// `sock_extended_err` origins (`SO_EE_ORIGIN_*`).
pub const EE_ORIGIN_LOCAL: u8 = 1;
pub const EE_ORIGIN_ICMP: u8 = 2;
pub const EE_ORIGIN_ICMP6: u8 = 3;

/// Size of `struct sock_extended_err` (Linux `include/uapi/linux/errqueue.h`).
const SOCK_EXTENDED_ERR_LEN: usize = 16;

/// An error-queue entry's `struct sock_extended_err` and what
/// `recvmsg(MSG_ERRQUEUE)` returns with it (Linux `sock_exterr_skb`, the
/// cb of an skb on `Sock.errq` whose data is the quoted payload).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtErr {
    pub errno: u32,
    pub origin: u8,
    pub ty: u8,
    pub code: u8,
    pub info: u32,
    /// `msg_name`: the offending packet's destination and port
    pub addr: IpAddr,
    pub port: u16,
    /// `SO_EE_OFFENDER`: who reported it (an ICMP / ICMPv6 error's sender)
    pub offender: IpAddr,
    /// Receive metadata of the ICMP / ICMPv6 message (for `IP_PKTINFO` / `IPV6_PKTINFO` etc.)
    pub rx: Option<RxInfo>,
}

impl ExtErr {
    /// True if this error originated from an ICMP or ICMPv6 message.
    #[inline]
    pub const fn is_icmp(&self) -> bool {
        matches!(self.origin, EE_ORIGIN_ICMP | EE_ORIGIN_ICMP6)
    }

    /// Encode `msg_name`: `sockaddr_in6` for an `AF_INET6` reader (`v6`,
    /// an IPv4 address v4-mapped), else `sockaddr_in`.
    pub fn msg_name(&self, v6: bool) -> Vec<u8> {
        if !v6 {
            return af_inet::sin_bytes(self.addr.as_v4().unwrap_or_default(), self.port);
        }
        let a = self.addr.to_v6_mapped();
        let scope = if a.needs_scope_id() {
            self.rx.map_or(0, |r| r.ifindex)
        } else {
            0
        };
        af_inet6::encode_sin6(a, self.port, 0, scope)
    }

    /// Encode the `IP_RECVERR` / `IPV6_RECVERR` control message:
    /// `(cmsg_level, cmsg_type, payload)` where `payload` is
    /// `struct sock_extended_err` (16 bytes) followed by `SO_EE_OFFENDER`:
    /// `sockaddr_in6` (28 bytes, 44 in all) for an `AF_INET6` reader
    /// (`v6`), else `sockaddr_in` (16 bytes, 32 in all).
    pub fn encode_cmsg(&self, v6: bool) -> (i32, i32, Vec<u8>) {
        if v6 {
            let mut data = alloc::vec![0u8; SOCK_EXTENDED_ERR_LEN + af_inet6::SIN6_LEN];
            data[0..4].copy_from_slice(&self.errno.to_ne_bytes());
            data[4] = self.origin;
            data[5] = self.ty;
            data[6] = self.code;
            data[8..12].copy_from_slice(&self.info.to_ne_bytes());
            if self.is_icmp() {
                let off_v6 = self.offender.to_v6_mapped();
                let scope = if off_v6.needs_scope_id() {
                    self.rx.map_or(0, |r| r.ifindex)
                } else {
                    0
                };
                let sa = af_inet6::encode_sin6(off_v6, 0, 0, scope);
                data[SOCK_EXTENDED_ERR_LEN..].copy_from_slice(&sa);
            }
            (SOL_IPV6, IPV6_RECVERR, data)
        } else {
            let mut data = alloc::vec![0u8; SOCK_EXTENDED_ERR_LEN + af_inet::SIN_LEN];
            data[0..4].copy_from_slice(&self.errno.to_ne_bytes());
            data[4] = self.origin;
            data[5] = self.ty;
            data[6] = self.code;
            data[8..12].copy_from_slice(&self.info.to_ne_bytes());
            if self.is_icmp() {
                let off_v4 = self.offender.as_v4().unwrap_or_default();
                let sa = af_inet::sin_bytes(off_v4, 0);
                data[SOCK_EXTENDED_ERR_LEN..].copy_from_slice(&sa[..af_inet::SIN_LEN]);
            }
            (SOL_IP, IP_RECVERR, data)
        }
    }
}

/// The `ExtErr` of an error-queue skb.
pub fn exterr(skb: &SkBuff) -> ExtErr {
    match &skb.cb {
        SkbCb::Exterr(e) => **e,
        _ => ExtErr::default(),
    }
}

/// Build an error-queue skb carrying `payload` and boxed `ee` in its cb,
/// allocated `GFP_ATOMIC` before the socket's error-queue lock (receive path
/// or `ip_local_error`).
pub fn err_skb(payload: &[u8], ee: ExtErr) -> Option<Box<SkBuff>> {
    let mut skb = SkBuff::alloc(0, payload.len(), Gfp::ATOMIC)?;
    skb.put_slice(payload)?;
    let boxed = try_box_gfp(ee, Gfp::ATOMIC).ok()?;
    skb.cb = SkbCb::Exterr(boxed);
    Some(skb)
}

/// Family-neutral `recvmsg(MSG_ERRQUEUE)` core (Linux `ip_recv_error` /
/// `ipv6_recv_error`, chosen by the socket's family as inet_recv_error
/// does): `WouldBlock` when empty; copies quoted payload, populates
/// `msg_name` (`sockaddr_in` or `sockaddr_in6`), invokes `emit_rx` for
/// optional ICMP/ICMPv6 RX metadata cmsgs, and appends `IP_RECVERR` or
/// `IPV6_RECVERR`.
pub fn recv_error(
    sk: &Sock,
    m: &mut RecvMsg<'_>,
    emit_rx: impl FnOnce(&RxInfo, &mut Cmsg),
) -> Result<usize, KernelError> {
    let skb = sk.dequeue_err().ok_or(KernelError::WouldBlock)?;
    let e = exterr(&skb);
    let v6 = sk.family == AF_INET6;
    let n = m.data.put(0, skb.data())?;
    if n < skb.len() {
        m.flags |= MSG_TRUNC;
    }
    if m.want_name {
        m.name = Some(e.msg_name(v6));
    }
    if e.is_icmp()
        && let Some(rx) = &e.rx
    {
        emit_rx(rx, &mut m.cmsg);
    }
    let (level, ty, payload) = e.encode_cmsg(v6);
    m.cmsg.put(level, ty, &payload);
    m.flags |= MSG_ERRQUEUE;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::Ipv4Addr;
    use crate::net::Ipv6Addr;
    use crate::net::socket::AF_INET;

    #[test]
    fn exterr_v4_icmp_formatting() {
        let dst = Ipv4Addr::new(192, 0, 2, 10);
        let offender = Ipv4Addr::new(192, 0, 2, 1);
        let ee = ExtErr {
            errno: 111, // ECONNREFUSED
            origin: EE_ORIGIN_ICMP,
            ty: 3,
            code: 3,
            info: 1400,
            addr: IpAddr::V4(dst),
            port: 5353,
            offender: IpAddr::V4(offender),
            rx: None,
        };
        assert!(ee.is_icmp());

        let name = ee.msg_name(false);
        assert_eq!(name.len(), af_inet::SIN_LEN);
        assert_eq!(u16::from_ne_bytes([name[0], name[1]]), AF_INET);
        assert_eq!(u16::from_be_bytes([name[2], name[3]]), 5353);
        assert_eq!(&name[4..8], &dst.to_be_bytes());

        let (lvl, ty, data) = ee.encode_cmsg(false);
        assert_eq!((lvl, ty), (SOL_IP, IP_RECVERR));
        assert_eq!(data.len(), 32);
        assert_eq!(u32::from_ne_bytes(data[0..4].try_into().unwrap()), 111);
        assert_eq!((data[4], data[5], data[6]), (EE_ORIGIN_ICMP, 3, 3));
        assert_eq!(u32::from_ne_bytes(data[8..12].try_into().unwrap()), 1400);
        assert_eq!(u16::from_ne_bytes([data[16], data[17]]), AF_INET);
        assert_eq!(&data[20..24], &offender.to_be_bytes());
    }

    #[test]
    fn exterr_v6_icmp6_formatting() {
        let dst = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
        let offender = Ipv6Addr::from_segments([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
        let ee = ExtErr {
            errno: 90, // EMSGSIZE
            origin: EE_ORIGIN_ICMP6,
            ty: 2, // PKT_TOOBIG
            code: 0,
            info: 1280,
            addr: IpAddr::V6(dst),
            port: 443,
            offender: IpAddr::V6(offender),
            rx: None,
        };
        assert!(ee.is_icmp());

        let name = ee.msg_name(true);
        assert_eq!(name.len(), af_inet6::SIN6_LEN);
        assert_eq!(u16::from_ne_bytes([name[0], name[1]]), AF_INET6);
        assert_eq!(u16::from_be_bytes([name[2], name[3]]), 443);
        assert_eq!(&name[8..24], &dst.octets());

        let (lvl, ty, data) = ee.encode_cmsg(true);
        assert_eq!((lvl, ty), (SOL_IPV6, IPV6_RECVERR));
        assert_eq!(data.len(), 44);
        assert_eq!(u32::from_ne_bytes(data[0..4].try_into().unwrap()), 90);
        assert_eq!((data[4], data[5], data[6]), (EE_ORIGIN_ICMP6, 2, 0));
        assert_eq!(u32::from_ne_bytes(data[8..12].try_into().unwrap()), 1280);
        assert_eq!(u16::from_ne_bytes([data[16], data[17]]), AF_INET6);
        assert_eq!(&data[24..40], &offender.octets());
    }

    /// An ICMPv4 error as an AF_INET6 socket reads it (Linux
    /// ipv6_recv_error): IPV6_RECVERR, the addresses v4-mapped
    #[test]
    fn exterr_v4_read_by_v6() {
        let (dst, offender) = (Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 1));
        let ee = ExtErr {
            errno: 113,
            origin: EE_ORIGIN_ICMP,
            ty: 3,
            code: 1,
            addr: IpAddr::V4(dst),
            port: 7,
            offender: IpAddr::V4(offender),
            ..Default::default()
        };
        let name = ee.msg_name(true);
        assert_eq!(name.len(), af_inet6::SIN6_LEN);
        assert_eq!(u16::from_ne_bytes([name[0], name[1]]), AF_INET6);
        assert_eq!(&name[8..24], &Ipv6Addr::from_ipv4_mapped(dst).octets());
        let (lvl, ty, data) = ee.encode_cmsg(true);
        assert_eq!((lvl, ty), (SOL_IPV6, IPV6_RECVERR));
        assert_eq!((data[4], data[5], data[6]), (EE_ORIGIN_ICMP, 3, 1));
        assert_eq!(u16::from_ne_bytes([data[16], data[17]]), AF_INET6);
        let mapped = Ipv6Addr::from_ipv4_mapped(offender).octets();
        assert_eq!(&data[24..40], &mapped);
    }

    #[test]
    fn exterr_local_zeroes_offender_for_both_families() {
        let v4 = ExtErr {
            errno: 90,
            origin: EE_ORIGIN_LOCAL,
            info: 1400,
            addr: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            port: 80,
            ..Default::default()
        };
        let (lvl4, ty4, d4) = v4.encode_cmsg(false);
        assert_eq!((lvl4, ty4), (SOL_IP, IP_RECVERR));
        assert_eq!(d4.len(), 32);
        assert!(d4[16..].iter().all(|&b| b == 0));

        let v6 = ExtErr {
            errno: 90,
            origin: EE_ORIGIN_LOCAL,
            info: 1280,
            addr: IpAddr::V6(Ipv6Addr::LOOPBACK),
            port: 80,
            ..Default::default()
        };
        let (lvl6, ty6, d6) = v6.encode_cmsg(true);
        assert_eq!((lvl6, ty6), (SOL_IPV6, IPV6_RECVERR));
        assert_eq!(d6.len(), 44);
        assert!(d6[16..].iter().all(|&b| b == 0));
    }
}
