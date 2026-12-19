//! NLMSG_ERROR, the answer to a request: an error or an ACK (Linux
//! netlink_ack), with its extended ACK attributes

use alloc::vec::Vec;

use super::attr::{Hdr, NLA_HDRLEN, NLMSG_HDRLEN, NlBuf, align, attr_size, nlmsg_new};
use super::policy::{Attr, write_attr};
use super::{
    ExtAck, NLM_F_ACK_TLVS, NLM_F_CAPPED, NLMSG_ERROR, NLMSGERR_ATTR_MSG, NLMSGERR_ATTR_OFFS,
    NLMSGERR_ATTR_POLICY, NlSock, kernel_skb, sflags,
};
use crate::util::error::KernelError;
use crate::util::kmem::KVec;

/// More than the longest policy of one attribute (Linux
/// netlink_policy_dump_attr_size_estimate)
const POLICY_MAX: usize = 64;

/// Queue an NLMSG_ERROR (err 0 = ACK) for request `msg` (Linux
/// netlink_ack): errors echo the whole request unless NETLINK_CAP_ACK;
/// with NETLINK_EXT_ACK the handler's message and, for an error, the
/// offending attribute's offset and policy follow
/// (netlink_ack_tlv_fill)
pub fn ack(sk: &NlSock, h: &Hdr, msg: &[u8], err: i32, ext: &ExtAck) {
    let echo = err != 0 && !sk.has_flag(sflags::CAP_ACK);
    let tlv = if sk.has_flag(sflags::EXT_ACK) {
        AckTlv {
            msg: ext.get_msg(),
            offs: ext.offs(msg).filter(|_| err != 0),
            policy: ext.get_policy().filter(|_| err != 0),
        }
    } else {
        AckTlv::default()
    };
    match ack_msg(h.seq, sk.portid(), msg, err, echo, &tlv) {
        Some(m) => {
            sk.unicast(kernel_skb(m, 0));
        }
        // Linux netlink_ack: no memory for even the capped ACK reports
        // ENOBUFS on the socket
        None => sk.sk.set_err(KernelError::NoBufferSpace),
    }
}

/// nlmsghdr bytes
fn nlmsg_hdr(len: usize, ty: u16, flags: u16, seq: u32, pid: u32) -> [u8; NLMSG_HDRLEN] {
    let mut b = [0u8; NLMSG_HDRLEN];
    b[0..4].copy_from_slice(&(len as u32).to_ne_bytes());
    b[4..6].copy_from_slice(&ty.to_ne_bytes());
    b[6..8].copy_from_slice(&flags.to_ne_bytes());
    b[8..12].copy_from_slice(&seq.to_ne_bytes());
    b[12..16].copy_from_slice(&pid.to_ne_bytes());
    b
}

/// The extended ACK attributes of an NLMSG_ERROR (Linux
/// netlink_ack_tlv_len / netlink_ack_tlv_fill)
#[derive(Default)]
struct AckTlv {
    /// NLMSGERR_ATTR_MSG
    msg: Option<&'static str>,
    /// NLMSGERR_ATTR_OFFS (errors only)
    offs: Option<u32>,
    /// NLMSGERR_ATTR_POLICY (errors only), written by `policy_tlv`
    policy: Option<&'static Attr>,
}

impl AckTlv {
    /// The policy as an attribute, if there is something to tell (Linux
    /// netlink_policy_dump_write_attr)
    fn policy_tlv(&self) -> Option<Vec<u8>> {
        let a = self.policy?;
        let mut v = nlmsg_new(POLICY_MAX).ok()?;
        let told = write_attr(
            &mut NlBuf::new(&mut v, POLICY_MAX),
            a,
            NLMSGERR_ATTR_POLICY,
            &|_| None,
        );
        matches!(told, Ok(true)).then_some(v)
    }

    fn len(&self) -> usize {
        self.msg.map_or(0, |m| attr_size(m.len() + 1))
            + self.offs.map_or(0, |_| attr_size(4))
            + self.policy_tlv().map_or(0, |p| p.len())
    }

    /// Append them to `m` (room reserved by the caller)
    fn fill(&self, m: &mut KVec<u8>) -> Option<()> {
        if let Some(s) = self.msg {
            tlv_put(m, NLMSGERR_ATTR_MSG, &[s.as_bytes(), &[0]])?;
        }
        if let Some(o) = self.offs {
            tlv_put(m, NLMSGERR_ATTR_OFFS, &[&o.to_ne_bytes()])?;
        }
        if let Some(p) = self.policy_tlv() {
            m.try_extend_from_slice(&p).ok()?;
        }
        Some(())
    }
}

/// One attribute whose payload is `parts`, padded to 4
fn tlv_put(m: &mut KVec<u8>, ty: u16, parts: &[&[u8]]) -> Option<()> {
    let n: usize = parts.iter().map(|p| p.len()).sum();
    let len = u16::try_from(NLA_HDRLEN + n).ok()?;
    m.try_extend_from_slice(&len.to_ne_bytes()).ok()?;
    m.try_extend_from_slice(&ty.to_ne_bytes()).ok()?;
    for p in parts {
        m.try_extend_from_slice(p).ok()?;
    }
    m.try_resize(align(m.len()), 0).ok()
}

/// The NLMSG_ERROR for request `msg`: the error, then the whole request
/// when `echo` and the message fits a fallible allocation; else the
/// error and the request header with NLM_F_CAPPED (Linux netlink_ack
/// fails instead: hk falls back to the small form); the extended ACK
/// attributes `tlv` last, with NLM_F_ACK_TLVS. None if no memory.
fn ack_msg(seq: u32, pid: u32, msg: &[u8], err: i32, echo: bool, tlv: &AckTlv) -> Option<Vec<u8>> {
    if echo && let Some(m) = err_msg(seq, pid, msg, err, false, tlv) {
        return Some(m);
    }
    err_msg(seq, pid, &msg[..NLMSG_HDRLEN], err, true, tlv)
}

/// An NLMSG_ERROR carrying `req` (the whole request, or its header:
/// NLM_F_CAPPED), allocated fallibly in one exact piece
fn err_msg(
    seq: u32,
    pid: u32,
    req: &[u8],
    err: i32,
    capped: bool,
    tlv: &AckTlv,
) -> Option<Vec<u8>> {
    let body = NLMSG_HDRLEN + 4 + align(req.len());
    let len = body + tlv.len();
    let mut flags = if capped { NLM_F_CAPPED } else { 0 };
    if tlv.len() != 0 {
        flags |= NLM_F_ACK_TLVS;
    }
    let mut m = KVec::try_with_capacity(len).ok()?;
    m.try_extend_from_slice(&nlmsg_hdr(len, NLMSG_ERROR, flags, seq, pid))
        .ok()?;
    m.try_extend_from_slice(&err.to_ne_bytes()).ok()?;
    m.try_extend_from_slice(req).ok()?;
    m.try_resize(body, 0).ok()?;
    tlv.fill(&mut m)?;
    Some(m.into_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::netlink::attr::Attrs;
    use crate::util::kmem::MAX_KMALLOC;

    fn req(len: usize) -> Vec<u8> {
        let mut m = alloc::vec![0xabu8; len];
        m[..4].copy_from_slice(&(len as u32).to_ne_bytes());
        m
    }

    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_ne_bytes(b[o..o + 4].try_into().unwrap())
    }

    /// An error echoes the request, padded to 4
    #[test]
    fn ack_echoes() {
        let r = req(21);
        let m = ack_msg(7, 9, &r, -22, true, &AckTlv::default()).unwrap();
        assert_eq!(m.len(), 16 + 4 + 24);
        assert_eq!(u32_at(&m, 0) as usize, m.len());
        assert_eq!(u16::from_ne_bytes([m[6], m[7]]), 0);
        assert_eq!(u32_at(&m, 8), 7);
        assert_eq!(u32_at(&m, 16) as i32, -22);
        assert_eq!(&m[20..41], &r[..]);
    }

    /// An ACK (or CAP_ACK) carries the error and the request header
    #[test]
    fn ack_capped() {
        let r = req(40);
        let m = ack_msg(1, 2, &r, 0, false, &AckTlv::default()).unwrap();
        assert_eq!(m.len(), 36);
        assert_eq!(u32_at(&m, 0), 36);
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), NLMSG_ERROR);
        assert_eq!(u16::from_ne_bytes([m[6], m[7]]), NLM_F_CAPPED);
        assert_eq!(u32_at(&m, 16), 0);
        assert_eq!(&m[20..36], &r[..16]);
    }

    /// A request whose echo would pass MAX_KMALLOC once the headers are
    /// added gets the capped form, never an oversized allocation
    #[test]
    fn ack_echo_too_big() {
        let r = req(MAX_KMALLOC - 8);
        let m = ack_msg(1, 2, &r, -22, true, &AckTlv::default()).unwrap();
        assert_eq!(m.len(), 36);
        assert_eq!(u16::from_ne_bytes([m[6], m[7]]), NLM_F_CAPPED);
        assert_eq!(u32_at(&m, 16) as i32, -22);
    }

    /// Extended ACK attributes follow the (padded) request: the message
    /// NUL-terminated, the offset as a u32, and NLM_F_ACK_TLVS is set
    #[test]
    fn ack_tlvs() {
        let r = req(21);
        let tlv = AckTlv {
            msg: Some("abc"),
            offs: Some(24),
            policy: None,
        };
        let m = ack_msg(3, 4, &r, -34, true, &tlv).unwrap();
        assert_eq!(m.len(), 16 + 4 + 24 + 8 + 8);
        assert_eq!(u32_at(&m, 0) as usize, m.len());
        assert_eq!(u16::from_ne_bytes([m[6], m[7]]), NLM_F_ACK_TLVS);
        let a = Attrs::parse(&m[44..], 2).unwrap();
        assert_eq!(a.get(NLMSGERR_ATTR_MSG), Some(&b"abc\0"[..]));
        assert_eq!(a.u32(NLMSGERR_ATTR_OFFS).unwrap(), Some(24));
        // Capped: the request header only
        let m = ack_msg(3, 4, &r, -34, false, &tlv).unwrap();
        assert_eq!(m.len(), 36 + 16);
        assert_eq!(
            u16::from_ne_bytes([m[6], m[7]]),
            NLM_F_CAPPED | NLM_F_ACK_TLVS
        );
    }

    /// An attribute offset is reported only inside the request's
    /// payload (Linux nlmsg_check_in_payload)
    #[test]
    fn ext_offs() {
        let r = req(40);
        let ext = ExtAck::default();
        assert_eq!(ext.offs(&r), None);
        ext.bad_attr(&r[28..32]);
        assert_eq!(ext.offs(&r), Some(24));
        ext.bad_attr(&r[2..4]);
        assert_eq!(ext.offs(&r), None);
        let other = req(40);
        ext.bad_attr(&other[28..32]);
        assert_eq!(ext.offs(&r), None);
    }
}
