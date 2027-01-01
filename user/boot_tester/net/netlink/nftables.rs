//! Differential tests for loadable `nf_conntrack` and `nf_tables` modules over
//! `NETLINK_NETFILTER` (hk and Linux), isolated in a fresh network namespace.

use hk_syscall::{
    SOCK_CLOEXEC, SOCK_RAW, Stat, sys_bind, sys_close, sys_recv, sys_sendto, sys_socket, sys_stat,
};

use crate::harness::T;
use crate::helpers::ensure_module;
use crate::net::netlink::rtnl_ack::in_netns;
use crate::net::nl::{
    AF_NETLINK, NLM_F_ACK, NLM_F_CREATE, NLM_F_REQUEST, NLMSG_ERROR, each_msg, nladdr, rxbuf,
};

const NETLINK_NETFILTER: i32 = 12;
const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFNL_MSG_BATCH_BEGIN: u16 = 0x10;
const NFNL_MSG_BATCH_END: u16 = 0x11;

const NFT_MSG_NEWTABLE: u16 = NFNL_SUBSYS_NFTABLES << 8;
const NFT_MSG_GETTABLE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 1;
const NFT_MSG_DELTABLE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 2;
const NFT_MSG_NEWCHAIN: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 3;
const NFT_MSG_GETCHAIN: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 4;
const NFT_MSG_NEWRULE: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 6;
const NFT_MSG_NEWSET: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 9;
const NFT_MSG_GETSET: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 10;
const NFT_MSG_NEWSETELEM: u16 = (NFNL_SUBSYS_NFTABLES << 8) | 12;

const NFPROTO_INET: u8 = 1;
const NLA_F_NESTED: u16 = 1 << 15;
const ENOENT: i32 = -2;

fn push_attr(buf: &mut [u8], pos: &mut usize, ty: u16, data: &[u8]) {
    let nla_len = 4 + data.len();
    buf[*pos..*pos + 2].copy_from_slice(&(nla_len as u16).to_ne_bytes());
    buf[*pos + 2..*pos + 4].copy_from_slice(&ty.to_ne_bytes());
    buf[*pos + 4..*pos + 4 + data.len()].copy_from_slice(data);
    *pos += (nla_len + 3) & !3;
}

fn begin_nest(buf: &mut [u8], pos: &mut usize, ty: u16) -> usize {
    let start = *pos;
    buf[start + 2..start + 4].copy_from_slice(&(ty | NLA_F_NESTED).to_ne_bytes());
    *pos += 4;
    start
}

fn end_nest(buf: &mut [u8], pos: &mut usize, start: usize) {
    let len = (*pos - start) as u16;
    buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
}

fn begin_nfmsg(
    buf: &mut [u8],
    pos: &mut usize,
    ty: u16,
    flags: u16,
    seq: u32,
    family: u8,
    res_id: u16,
) -> usize {
    let start = *pos;
    buf[start + 4..start + 6].copy_from_slice(&ty.to_ne_bytes());
    buf[start + 6..start + 8].copy_from_slice(&flags.to_ne_bytes());
    buf[start + 8..start + 12].copy_from_slice(&seq.to_ne_bytes());
    buf[start + 16] = family;
    buf[start + 17] = 0; // NFNETLINK_V0
    buf[start + 18..start + 20].copy_from_slice(&res_id.to_be_bytes());
    *pos += 20;
    start
}

fn end_nfmsg(buf: &mut [u8], pos: &mut usize, start: usize) {
    let len = (*pos - start) as u32;
    buf[start..start + 4].copy_from_slice(&len.to_ne_bytes());
}

fn open_nfnl() -> i32 {
    let fd = sys_socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if fd < 0 {
        return -1;
    }
    let sa = nladdr(0, 0);
    if sys_bind(fd as i32, &sa) != 0 {
        sys_close(fd as u64);
        return -1;
    }
    fd as i32
}

fn send_nfnl(fd: i32, msg: &[u8]) -> bool {
    let dst = nladdr(0, 0);
    sys_sendto(fd, msg, 0, &dst) == msg.len() as i64
}

fn recv_acks(fd: i32, want_count: usize) -> (usize, i32) {
    let mut rx = rxbuf();
    let mut got = 0usize;
    let mut first_err = 0i32;
    while got < want_count {
        let n = sys_recv(fd, &mut rx[..], 0);
        if n <= 0 {
            return (got, -5);
        }
        each_msg(&rx[..n as usize], &mut |m| {
            if m.ty == NLMSG_ERROR && m.body.len() >= 4 {
                let err = m.error();
                if err != 0 && first_err == 0 {
                    first_err = err;
                }
                got += 1;
            }
        });
    }
    (got, first_err)
}

fn query_one(fd: i32, msg: &[u8]) -> (u16, i32) {
    if !send_nfnl(fd, msg) {
        return (0, -5);
    }
    let mut rx = rxbuf();
    let n = sys_recv(fd, &mut rx[..], 0);
    if n <= 0 {
        return (0, -5);
    }
    let mut out_ty = 0u16;
    let mut out_err = 0i32;
    each_msg(&rx[..n as usize], &mut |m| {
        if out_ty == 0 {
            out_ty = m.ty;
            if m.ty == NLMSG_ERROR && m.body.len() >= 4 {
                out_err = m.error();
            }
        }
    });
    (out_ty, out_err)
}

fn nftables_test(name: &'static [u8]) -> bool {
    let mut t = T::new(name);
    if !t.ok(b"modprobe nf_conntrack", ensure_module(c"nf_conntrack"), -1)
        || !t.ok(b"modprobe nf_tables", ensure_module(c"nf_tables"), -1)
    {
        return !t.failed();
    }
    let mut st = Stat::default();
    t.eq(
        b"sys_conntrack",
        sys_stat(c"/sys/module/nf_conntrack", &mut st),
        0,
    );
    t.eq(
        b"sys_nftables",
        sys_stat(c"/sys/module/nf_tables", &mut st),
        0,
    );

    let fd = open_nfnl();
    if !t.ok(b"nfnl_open", fd >= 0, i64::from(fd)) {
        return !t.failed();
    }

    // Batch: create table `hktest`, base chain `input`, set `ports`, elem 8443, and accept rule.
    let mut buf = [0u8; 1024];
    let mut pos = 0usize;

    let m = begin_nfmsg(
        &mut buf,
        &mut pos,
        NFNL_MSG_BATCH_BEGIN,
        NLM_F_REQUEST,
        1,
        0,
        NFNL_SUBSYS_NFTABLES,
    );
    end_nfmsg(&mut buf, &mut pos, m);

    let m = begin_nfmsg(
        &mut buf,
        &mut pos,
        NFT_MSG_NEWTABLE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        2,
        NFPROTO_INET,
        0,
    );
    push_attr(&mut buf, &mut pos, 1, b"hktest\0");
    end_nfmsg(&mut buf, &mut pos, m);

    let m = begin_nfmsg(
        &mut buf,
        &mut pos,
        NFT_MSG_NEWCHAIN,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        3,
        NFPROTO_INET,
        0,
    );
    push_attr(&mut buf, &mut pos, 1, b"hktest\0");
    push_attr(&mut buf, &mut pos, 3, b"input\0");
    let hook = begin_nest(&mut buf, &mut pos, 4);
    push_attr(&mut buf, &mut pos, 1, &1u32.to_be_bytes());
    push_attr(&mut buf, &mut pos, 2, &0i32.to_be_bytes());
    end_nest(&mut buf, &mut pos, hook);
    push_attr(&mut buf, &mut pos, 5, &1u32.to_be_bytes());
    push_attr(&mut buf, &mut pos, 7, b"filter\0");
    end_nfmsg(&mut buf, &mut pos, m);

    let m = begin_nfmsg(
        &mut buf,
        &mut pos,
        NFT_MSG_NEWSET,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        4,
        NFPROTO_INET,
        0,
    );
    push_attr(&mut buf, &mut pos, 1, b"hktest\0");
    push_attr(&mut buf, &mut pos, 2, b"ports\0");
    push_attr(&mut buf, &mut pos, 3, &0u32.to_be_bytes());
    push_attr(&mut buf, &mut pos, 4, &13u32.to_be_bytes());
    push_attr(&mut buf, &mut pos, 5, &2u32.to_be_bytes());
    push_attr(&mut buf, &mut pos, 10, &1u32.to_be_bytes());
    end_nfmsg(&mut buf, &mut pos, m);

    let m = begin_nfmsg(
        &mut buf,
        &mut pos,
        NFT_MSG_NEWSETELEM,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        5,
        NFPROTO_INET,
        0,
    );
    push_attr(&mut buf, &mut pos, 1, b"hktest\0");
    push_attr(&mut buf, &mut pos, 2, b"ports\0");
    let elems = begin_nest(&mut buf, &mut pos, 3);
    let elem = begin_nest(&mut buf, &mut pos, 1);
    let key = begin_nest(&mut buf, &mut pos, 1);
    push_attr(&mut buf, &mut pos, 1, &8443u16.to_be_bytes());
    end_nest(&mut buf, &mut pos, key);
    end_nest(&mut buf, &mut pos, elem);
    end_nest(&mut buf, &mut pos, elems);
    end_nfmsg(&mut buf, &mut pos, m);

    let m = begin_nfmsg(
        &mut buf,
        &mut pos,
        NFT_MSG_NEWRULE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE,
        6,
        NFPROTO_INET,
        0,
    );
    push_attr(&mut buf, &mut pos, 1, b"hktest\0");
    push_attr(&mut buf, &mut pos, 2, b"input\0");
    let exprs = begin_nest(&mut buf, &mut pos, 4);
    let expr = begin_nest(&mut buf, &mut pos, 1);
    push_attr(&mut buf, &mut pos, 1, b"immediate\0");
    let edata = begin_nest(&mut buf, &mut pos, 2);
    push_attr(&mut buf, &mut pos, 1, &0u32.to_be_bytes());
    let idata = begin_nest(&mut buf, &mut pos, 2);
    let verd = begin_nest(&mut buf, &mut pos, 2);
    push_attr(&mut buf, &mut pos, 1, &1u32.to_be_bytes());
    end_nest(&mut buf, &mut pos, verd);
    end_nest(&mut buf, &mut pos, idata);
    end_nest(&mut buf, &mut pos, edata);
    end_nest(&mut buf, &mut pos, expr);
    end_nest(&mut buf, &mut pos, exprs);
    end_nfmsg(&mut buf, &mut pos, m);

    let m = begin_nfmsg(
        &mut buf,
        &mut pos,
        NFNL_MSG_BATCH_END,
        NLM_F_REQUEST,
        7,
        0,
        NFNL_SUBSYS_NFTABLES,
    );
    end_nfmsg(&mut buf, &mut pos, m);

    t.ok(b"send_batch", send_nfnl(fd, &buf[..pos]), -1);
    let (cnt, err) = recv_acks(fd, 5);
    t.eq(b"batch_acks", cnt as i64, 5);
    t.eq(b"batch_err", i64::from(err), 0);

    // Read back table, chain, and set.
    let mut q = [0u8; 128];
    let mut qpos = 0usize;
    let m = begin_nfmsg(
        &mut q,
        &mut qpos,
        NFT_MSG_GETTABLE,
        NLM_F_REQUEST,
        10,
        NFPROTO_INET,
        0,
    );
    push_attr(&mut q, &mut qpos, 1, b"hktest\0");
    end_nfmsg(&mut q, &mut qpos, m);
    let (ty, _) = query_one(fd, &q[..qpos]);
    t.eq(b"gettable_ty", i64::from(ty), i64::from(NFT_MSG_NEWTABLE));

    q.fill(0);
    qpos = 0;
    let m = begin_nfmsg(
        &mut q,
        &mut qpos,
        NFT_MSG_GETCHAIN,
        NLM_F_REQUEST,
        11,
        NFPROTO_INET,
        0,
    );
    push_attr(&mut q, &mut qpos, 1, b"hktest\0");
    push_attr(&mut q, &mut qpos, 3, b"input\0");
    end_nfmsg(&mut q, &mut qpos, m);
    let (ty, _) = query_one(fd, &q[..qpos]);
    t.eq(b"getchain_ty", i64::from(ty), i64::from(NFT_MSG_NEWCHAIN));

    q.fill(0);
    qpos = 0;
    let m = begin_nfmsg(
        &mut q,
        &mut qpos,
        NFT_MSG_GETSET,
        NLM_F_REQUEST,
        12,
        NFPROTO_INET,
        0,
    );
    push_attr(&mut q, &mut qpos, 1, b"hktest\0");
    push_attr(&mut q, &mut qpos, 2, b"ports\0");
    end_nfmsg(&mut q, &mut qpos, m);
    let (ty, _) = query_one(fd, &q[..qpos]);
    t.eq(b"getset_ty", i64::from(ty), i64::from(NFT_MSG_NEWSET));

    // Delete table in a batch and verify GETTABLE now returns -ENOENT.
    buf.fill(0);
    pos = 0;
    let m = begin_nfmsg(
        &mut buf,
        &mut pos,
        NFNL_MSG_BATCH_BEGIN,
        NLM_F_REQUEST,
        20,
        0,
        NFNL_SUBSYS_NFTABLES,
    );
    end_nfmsg(&mut buf, &mut pos, m);
    let m = begin_nfmsg(
        &mut buf,
        &mut pos,
        NFT_MSG_DELTABLE,
        NLM_F_REQUEST | NLM_F_ACK,
        21,
        NFPROTO_INET,
        0,
    );
    push_attr(&mut buf, &mut pos, 1, b"hktest\0");
    end_nfmsg(&mut buf, &mut pos, m);
    let m = begin_nfmsg(
        &mut buf,
        &mut pos,
        NFNL_MSG_BATCH_END,
        NLM_F_REQUEST,
        22,
        0,
        NFNL_SUBSYS_NFTABLES,
    );
    end_nfmsg(&mut buf, &mut pos, m);
    t.ok(b"send_del", send_nfnl(fd, &buf[..pos]), -1);
    let (_, derr) = recv_acks(fd, 1);
    t.eq(b"deltable_err", i64::from(derr), 0);

    q.fill(0);
    qpos = 0;
    let m = begin_nfmsg(
        &mut q,
        &mut qpos,
        NFT_MSG_GETTABLE,
        NLM_F_REQUEST,
        23,
        NFPROTO_INET,
        0,
    );
    push_attr(&mut q, &mut qpos, 1, b"hktest\0");
    end_nfmsg(&mut q, &mut qpos, m);
    let (ty, gerr) = query_one(fd, &q[..qpos]);
    t.eq(b"gone_ty", i64::from(ty), i64::from(NLMSG_ERROR));
    t.eq(b"gone_enoent", i64::from(gerr), i64::from(ENOENT));

    sys_close(fd as u64);
    !t.failed()
}

pub fn run_tests() {
    in_netns(b"NFTABLES_BASIC", nftables_test);
}
