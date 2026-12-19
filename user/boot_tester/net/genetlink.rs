//! NETLINK_GENERIC (nlctrl) and ethtool generic netlink family (hk and Linux)

use hk_syscall::{
    AF_INET, SOCK_DGRAM, sys_bind, sys_close, sys_ioctl, sys_recvfrom, sys_sendto, sys_socket,
};

use crate::harness::T;
use crate::helpers::println;
use crate::net::nl::{AF_NETLINK, NLM_F_DUMP, NLM_F_REQUEST, NLMSG_DONE, NLMSG_ERROR, rxbuf};

const NETLINK_GENERIC: i32 = 16;
const GENL_ID_CTRL: u16 = 16;

const CTRL_CMD_NEWFAMILY: u8 = 1;
const CTRL_CMD_GETFAMILY: u8 = 3;

const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const CTRL_ATTR_VERSION: u16 = 3;

const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

const ETHTOOL_MSG_LINKINFO_GET: u8 = 2;
const ETHTOOL_MSG_LINKMODES_GET: u8 = 4;
const ETHTOOL_MSG_LINKSTATE_GET: u8 = 6;
const ETHTOOL_MSG_FEATURES_GET: u8 = 11;
const ETHTOOL_MSG_RINGS_GET: u8 = 15;

const ETHTOOL_MSG_LINKINFO_GET_REPLY: u8 = 2;
const ETHTOOL_MSG_LINKMODES_GET_REPLY: u8 = 4;
const ETHTOOL_MSG_LINKSTATE_GET_REPLY: u8 = 6;
const ETHTOOL_MSG_FEATURES_GET_REPLY: u8 = 11;
const ETHTOOL_MSG_RINGS_GET_REPLY: u8 = 16;

const ETHTOOL_A_HEADER_DEV_NAME: u16 = 2;
const ETHTOOL_A_LINKINFO_PORT: u16 = 2;
const ETHTOOL_A_LINKMODES_SPEED: u16 = 5;
const ETHTOOL_A_LINKSTATE_LINK: u16 = 2;
const ETHTOOL_A_FEATURES_HW: u16 = 2;
const ETHTOOL_A_RINGS_RX_MAX: u16 = 2;

const SIOCGIFNAME: u64 = 0x8910;
const SIOCGIFFLAGS: u64 = 0x8913;
const IFF_LOOPBACK: u16 = 0x8;

const ENOENT: i32 = -2;
const ENODEV: i32 = -19;
const EINVAL: i32 = -22;

pub struct ReqBuf {
    buf: [u8; 256],
    len: usize,
}

impl ReqBuf {
    pub fn new(ty: u16, flags: u16, seq: u32, cmd: u8, ver: u8) -> Self {
        let mut r = Self {
            buf: [0u8; 256],
            len: 20,
        };
        r.buf[4..6].copy_from_slice(&ty.to_ne_bytes());
        r.buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        r.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        r.buf[16] = cmd;
        r.buf[17] = ver;
        r
    }

    pub fn attr(&mut self, ty: u16, data: &[u8]) {
        let nla_len = 4 + data.len();
        self.buf[self.len..self.len + 2].copy_from_slice(&(nla_len as u16).to_ne_bytes());
        self.buf[self.len + 2..self.len + 4].copy_from_slice(&ty.to_ne_bytes());
        self.buf[self.len + 4..self.len + 4 + data.len()].copy_from_slice(data);
        self.len += (nla_len + 3) & !3;
    }

    pub fn attr_cstr(&mut self, ty: u16, s: &[u8]) {
        let mut tmp = [0u8; 32];
        let n = s.len().min(31);
        tmp[..n].copy_from_slice(&s[..n]);
        self.attr(ty, &tmp[..n + 1]);
    }

    fn attr_dev_hdr(&mut self, name: &[u8]) {
        let start = self.len;
        self.len += 4;
        self.attr_cstr(ETHTOOL_A_HEADER_DEV_NAME, name);
        let nla_len = (self.len - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&nla_len.to_ne_bytes());
        self.buf[start + 2..start + 4].copy_from_slice(&(1u16 | NLA_F_NESTED).to_ne_bytes());
    }

    pub fn finish(&mut self) -> &[u8] {
        self.buf[0..4].copy_from_slice(&(self.len as u32).to_ne_bytes());
        &self.buf[..self.len]
    }
}

pub fn genl_open() -> i32 {
    let fd = sys_socket(AF_NETLINK, SOCK_DGRAM, NETLINK_GENERIC) as i32;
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

pub fn genl_send(fd: i32, data: &[u8]) -> i64 {
    let mut sa = [0u8; 12];
    sa[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
    sys_sendto(
        fd,
        data.as_ptr(),
        data.len(),
        0,
        sa.as_ptr(),
        sa.len() as u32,
    )
}

pub fn for_each_attr(b: &[u8], mut f: impl FnMut(u16, &[u8])) {
    let mut off = 0usize;
    while off + 4 <= b.len() {
        let alen = u16::from_ne_bytes([b[off], b[off + 1]]) as usize;
        let aty = u16::from_ne_bytes([b[off + 2], b[off + 3]]) & NLA_TYPE_MASK;
        if alen < 4 || off + alen > b.len() {
            break;
        }
        f(aty, &b[off + 4..off + alen]);
        off += (alen + 3) & !3;
    }
}

/// Read single unicast reply or NLMSG_ERROR
pub fn genl_recv_one(fd: i32, mut on_msg: impl FnMut(u8, &[u8])) -> Result<bool, i32> {
    let buf = rxbuf();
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
    let total = n as usize;
    if total < 16 {
        return Err(EINVAL);
    }
    let mlen = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
    let mty = u16::from_ne_bytes([buf[4], buf[5]]);
    if mlen < 16 || mlen > total {
        return Err(EINVAL);
    }
    if mty == NLMSG_ERROR {
        if mlen < 20 {
            return Err(EINVAL);
        }
        let err = i32::from_ne_bytes(buf[16..20].try_into().unwrap());
        return if err == 0 { Ok(false) } else { Err(err) };
    }
    if mlen < 20 {
        return Err(EINVAL);
    }
    on_msg(buf[16], &buf[20..mlen]);
    Ok(true)
}

pub fn genl_recv_dump(fd: i32, mut on_msg: impl FnMut(u8, &[u8])) -> Result<usize, i32> {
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
        let total = n as usize;
        let mut off = 0usize;
        while off + 16 <= total {
            let mlen = u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let mty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
            if mlen < 16 || off + mlen > total {
                return Err(EINVAL);
            }
            if mty == NLMSG_ERROR {
                if mlen < 20 {
                    return Err(EINVAL);
                }
                let err = i32::from_ne_bytes(buf[off + 16..off + 20].try_into().unwrap());
                return if err == 0 { Ok(count) } else { Err(err) };
            }
            if mty == NLMSG_DONE {
                return Ok(count);
            }
            if mlen >= 20 {
                on_msg(buf[off + 16], &buf[off + 20..off + mlen]);
                count += 1;
            }
            off += (mlen + 3) & !3;
        }
    }
}

fn find_ether() -> ([u8; 16], usize) {
    let fd = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    if fd < 0 {
        return ([0; 16], 0);
    }
    for idx in 1..16i32 {
        let mut ifr = [0u8; 40];
        ifr[16..20].copy_from_slice(&idx.to_ne_bytes());
        if sys_ioctl(fd, SIOCGIFNAME, ifr.as_mut_ptr() as u64) != 0 {
            continue;
        }
        let len = ifr[..16].iter().position(|&b| b == 0).unwrap_or(16);
        let mut fl = [0u8; 40];
        fl[..len].copy_from_slice(&ifr[..len]);
        if sys_ioctl(fd, SIOCGIFFLAGS, fl.as_mut_ptr() as u64) != 0 {
            continue;
        }
        let flags = u16::from_ne_bytes([fl[16], fl[17]]);
        if flags & IFF_LOOPBACK == 0 {
            let mut out = [0u8; 16];
            out[..len].copy_from_slice(&ifr[..len]);
            sys_close(fd as u64);
            return (out, len);
        }
    }
    sys_close(fd as u64);
    ([0; 16], 0)
}

pub fn run_tests() {
    println(b"=== NETLINK_GENERIC & Ethtool Netlink Tests ===");
    let mut t = T::new(b"NET_GENETLINK");
    let fd = genl_open();
    if fd < 0 {
        t.ok(b"open_genl", false, fd as i64);
        t.done();
        return;
    }
    let mut seq = 1u32;

    // 1. nlctrl DUMP: must contain nlctrl (id 16) and ethtool
    let mut req = ReqBuf::new(
        GENL_ID_CTRL,
        NLM_F_REQUEST | NLM_F_DUMP,
        seq,
        CTRL_CMD_GETFAMILY,
        2,
    );
    seq += 1;
    genl_send(fd, req.finish());
    let mut saw_ctrl = false;
    let mut saw_ethtool_dump = false;
    let r = genl_recv_dump(fd, |cmd, attrs| {
        if cmd != CTRL_CMD_NEWFAMILY {
            return;
        }
        let mut id = 0u16;
        let mut is_ctrl = false;
        let mut is_eth = false;
        for_each_attr(attrs, |ty, d| match ty {
            CTRL_ATTR_FAMILY_ID if d.len() >= 2 => id = u16::from_ne_bytes([d[0], d[1]]),
            CTRL_ATTR_FAMILY_NAME => {
                if d == b"nlctrl\0" {
                    is_ctrl = true;
                } else if d == b"ethtool\0" {
                    is_eth = true;
                }
            }
            _ => {}
        });
        if is_ctrl && id == GENL_ID_CTRL {
            saw_ctrl = true;
        }
        if is_eth && id >= GENL_ID_CTRL {
            saw_ethtool_dump = true;
        }
    });
    t.ok(
        b"nlctrl_dump",
        r.is_ok() && saw_ctrl && saw_ethtool_dump,
        r.err().unwrap_or(0) as i64,
    );

    // 2. nlctrl GETFAMILY by name "ethtool"
    let mut req = ReqBuf::new(GENL_ID_CTRL, NLM_F_REQUEST, seq, CTRL_CMD_GETFAMILY, 2);
    seq += 1;
    req.attr_cstr(CTRL_ATTR_FAMILY_NAME, b"ethtool");
    genl_send(fd, req.finish());
    let mut ethtool_id = 0u16;
    let mut ethtool_ver = 0u32;
    let r = genl_recv_one(fd, |cmd, attrs| {
        if cmd == CTRL_CMD_NEWFAMILY {
            for_each_attr(attrs, |ty, d| match ty {
                CTRL_ATTR_FAMILY_ID if d.len() >= 2 => {
                    ethtool_id = u16::from_ne_bytes([d[0], d[1]])
                }
                CTRL_ATTR_VERSION if d.len() >= 4 => {
                    ethtool_ver = u32::from_ne_bytes(d[0..4].try_into().unwrap());
                }
                _ => {}
            });
        }
    });
    t.ok(
        b"nlctrl_get_ethtool",
        r == Ok(true) && ethtool_id >= GENL_ID_CTRL && ethtool_ver >= 1,
        ethtool_id as i64,
    );

    // 3. nlctrl GETFAMILY by id 16 -> nlctrl
    let mut req = ReqBuf::new(GENL_ID_CTRL, NLM_F_REQUEST, seq, CTRL_CMD_GETFAMILY, 2);
    seq += 1;
    req.attr(CTRL_ATTR_FAMILY_ID, &GENL_ID_CTRL.to_ne_bytes());
    genl_send(fd, req.finish());
    let mut got_ctrl = false;
    let r = genl_recv_one(fd, |cmd, attrs| {
        if cmd == CTRL_CMD_NEWFAMILY {
            for_each_attr(attrs, |ty, d| {
                if ty == CTRL_ATTR_FAMILY_NAME && d == b"nlctrl\0" {
                    got_ctrl = true;
                }
            });
        }
    });
    t.ok(
        b"nlctrl_get_by_id",
        r == Ok(true) && got_ctrl,
        r.err().unwrap_or(0) as i64,
    );

    // 4. Unknown family -> ENOENT
    let mut req = ReqBuf::new(GENL_ID_CTRL, NLM_F_REQUEST, seq, CTRL_CMD_GETFAMILY, 2);
    seq += 1;
    req.attr_cstr(CTRL_ATTR_FAMILY_NAME, b"no_such_genl");
    genl_send(fd, req.finish());
    t.eq(
        b"nlctrl_unknown_enoent",
        genl_recv_one(fd, |_, _| {}).err().unwrap_or(0) as i64,
        ENOENT as i64,
    );

    if ethtool_id >= GENL_ID_CTRL {
        // 5. ethtool LINKSTATE_GET on lo -> link == 1
        let mut req = ReqBuf::new(ethtool_id, NLM_F_REQUEST, seq, ETHTOOL_MSG_LINKSTATE_GET, 1);
        seq += 1;
        req.attr_dev_hdr(b"lo");
        genl_send(fd, req.finish());
        let mut link = 0xffu8;
        let r = genl_recv_one(fd, |cmd, attrs| {
            if cmd == ETHTOOL_MSG_LINKSTATE_GET_REPLY {
                for_each_attr(attrs, |ty, d| {
                    if ty == ETHTOOL_A_LINKSTATE_LINK && !d.is_empty() {
                        link = d[0];
                    }
                });
            }
        });
        t.ok(
            b"ethnl_lo_linkstate",
            r == Ok(true) && link == 1,
            link as i64,
        );

        // 6. ethtool LINKSTATE_GET DUMP across devices
        let mut req = ReqBuf::new(
            ethtool_id,
            NLM_F_REQUEST | NLM_F_DUMP,
            seq,
            ETHTOOL_MSG_LINKSTATE_GET,
            1,
        );
        seq += 1;
        genl_send(fd, req.finish());
        let r = genl_recv_dump(fd, |_, _| {});
        t.ok(
            b"ethnl_linkstate_dump",
            matches!(r, Ok(n) if n >= 1),
            r.err().unwrap_or(0) as i64,
        );

        // 7. ethtool FEATURES_GET on lo
        let mut req = ReqBuf::new(ethtool_id, NLM_F_REQUEST, seq, ETHTOOL_MSG_FEATURES_GET, 1);
        seq += 1;
        req.attr_dev_hdr(b"lo");
        genl_send(fd, req.finish());
        let mut got_hw = false;
        let r = genl_recv_one(fd, |cmd, attrs| {
            if cmd == ETHTOOL_MSG_FEATURES_GET_REPLY {
                for_each_attr(attrs, |ty, _| {
                    if ty == ETHTOOL_A_FEATURES_HW {
                        got_hw = true;
                    }
                });
            }
        });
        t.ok(
            b"ethnl_lo_features",
            r == Ok(true) && got_hw,
            r.err().unwrap_or(0) as i64,
        );

        // 8. Nonexistent device -> ENODEV
        let mut req = ReqBuf::new(ethtool_id, NLM_F_REQUEST, seq, ETHTOOL_MSG_LINKSTATE_GET, 1);
        seq += 1;
        req.attr_dev_hdr(b"no_such_nic0");
        genl_send(fd, req.finish());
        t.eq(
            b"ethnl_nonexistent_enodev",
            genl_recv_one(fd, |_, _| {}).err().unwrap_or(0) as i64,
            ENODEV as i64,
        );

        // 9. Ethernet NIC: LINKINFO_GET, LINKMODES_GET, RINGS_GET
        let (eth_buf, eth_len) = find_ether();
        if eth_len > 0 {
            let eth = &eth_buf[..eth_len];

            let mut req = ReqBuf::new(ethtool_id, NLM_F_REQUEST, seq, ETHTOOL_MSG_LINKINFO_GET, 1);
            seq += 1;
            req.attr_dev_hdr(eth);
            genl_send(fd, req.finish());
            let mut got_port = false;
            let r = genl_recv_one(fd, |cmd, attrs| {
                if cmd == ETHTOOL_MSG_LINKINFO_GET_REPLY {
                    for_each_attr(attrs, |ty, d| {
                        if ty == ETHTOOL_A_LINKINFO_PORT && !d.is_empty() {
                            got_port = true;
                        }
                    });
                }
            });
            t.ok(
                b"ethnl_eth_linkinfo",
                r == Ok(true) && got_port,
                r.err().unwrap_or(0) as i64,
            );

            let mut req = ReqBuf::new(ethtool_id, NLM_F_REQUEST, seq, ETHTOOL_MSG_LINKMODES_GET, 1);
            seq += 1;
            req.attr_dev_hdr(eth);
            genl_send(fd, req.finish());
            let mut got_speed = false;
            let r = genl_recv_one(fd, |cmd, attrs| {
                if cmd == ETHTOOL_MSG_LINKMODES_GET_REPLY {
                    for_each_attr(attrs, |ty, d| {
                        if ty == ETHTOOL_A_LINKMODES_SPEED && d.len() >= 4 {
                            got_speed = true;
                        }
                    });
                }
            });
            t.ok(
                b"ethnl_eth_linkmodes",
                r == Ok(true) && got_speed,
                r.err().unwrap_or(0) as i64,
            );

            let mut req = ReqBuf::new(ethtool_id, NLM_F_REQUEST, seq, ETHTOOL_MSG_RINGS_GET, 1);
            req.attr_dev_hdr(eth);
            genl_send(fd, req.finish());
            let mut rx_max = 0u32;
            let r = genl_recv_one(fd, |cmd, attrs| {
                if cmd == ETHTOOL_MSG_RINGS_GET_REPLY {
                    for_each_attr(attrs, |ty, d| {
                        if ty == ETHTOOL_A_RINGS_RX_MAX && d.len() >= 4 {
                            rx_max = u32::from_ne_bytes(d[0..4].try_into().unwrap());
                        }
                    });
                }
            });
            t.ok(
                b"ethnl_eth_rings",
                r == Ok(true) && rx_max > 0,
                rx_max as i64,
            );
        }
    }

    sys_close(fd as u64);
    t.done();
}
