//! AF_NETLINK sockets for NETLINK_SOCK_DIAG (Linux net/netlink/diag.c):
//! those with a port id, then the members of groups without one

use core::mem::size_of;
use core::sync::atomic::Ordering;

use super::attr::NlBuf;
use super::sock_diag::{Pos, Reply, SkMemInfo, cookie};
use super::{MAX_LINKS, NL_TABLE, NlSock, sflags};
use crate::net::NetNamespace;
use crate::util::error::KernelError;
use crate::util::pod::IntoBytes;

use crate::net::uapi::AF_NETLINK;
/// `protocol` of a request for all
const NDIAG_PROTO_ALL: u8 = 0xff;

// `show` bits and attributes
const SHOW_MEMINFO: u32 = 0x1;
const SHOW_GROUPS: u32 = 0x2;
const SHOW_FLAGS: u32 = 0x8;
const NETLINK_DIAG_MEMINFO: u16 = 0;
const NETLINK_DIAG_GROUPS: u16 = 1;
const NETLINK_DIAG_FLAGS: u16 = 4;

/// NDIAG_FLAG_CB_RUNNING
const CB_RUNNING: u32 = 0x1;
/// The other NDIAG_FLAG_* bits and what they show
const FLAGS: [(u32, u32); 5] = [
    (sflags::PKTINFO, 0x2),
    (sflags::BCAST_ERR, 0x4),
    (sflags::NO_ENOBUFS, 0x8),
    (sflags::LISTEN_ALL, 0x10),
    (sflags::CAP_ACK, 0x20),
];

/// struct netlink_diag_msg
#[repr(C)]
#[derive(Clone, Copy)]
struct Msg {
    family: u8,
    stype: u8,
    protocol: u8,
    state: u8,
    portid: u32,
    dst_portid: u32,
    dst_group: u32,
    ino: u32,
    cookie: [u32; 2],
}

crate::pod!(Msg {
    family,
    stype,
    protocol,
    state,
    portid,
    dst_portid,
    dst_group,
    ino,
    cookie
});

const _: () = assert!(size_of::<Msg>() == 28);

impl NlSock {
    /// Its message with what `show` asks for (Linux sk_diag_fill)
    pub(super) fn diag_fill(
        &self,
        nb: &mut NlBuf<'_>,
        r: &Reply,
        show: u32,
    ) -> Result<(), KernelError> {
        let dst = *self.dst.lock();
        let (dst_portid, dst_group) = dst.unwrap_or_default();
        let ino = self.sk.ino.load(Ordering::Relaxed);
        let hdr = Msg {
            family: AF_NETLINK as u8,
            stype: self.sk.stype as u8,
            protocol: self.sk.protocol as u8,
            state: u8::from(dst.is_some()),
            portid: self.portid(),
            dst_portid,
            dst_group,
            ino: ino as u32,
            cookie: cookie(ino),
        };
        r.put(nb, hdr.as_bytes(), |nb| {
            let groups = self.groups_all();
            if show & SHOW_GROUPS != 0 && groups != 0 {
                nb.put(NETLINK_DIAG_GROUPS, &groups.to_ne_bytes())?;
            }
            if show & SHOW_MEMINFO != 0 {
                let m = SkMemInfo {
                    drops: self.drops.load(Ordering::Relaxed),
                    ..SkMemInfo::of(&self.sk, self.rmem.load(Ordering::Relaxed), 0)
                };
                nb.put(NETLINK_DIAG_MEMINFO, m.as_bytes())?;
            }
            if show & SHOW_FLAGS != 0 {
                nb.put_u32(NETLINK_DIAG_FLAGS, self.diag_flags())?;
            }
            Ok(())
        })
    }

    /// Linux sk_diag_put_flags
    fn diag_flags(&self) -> u32 {
        let have = self.flags.load(Ordering::Acquire);
        let run = self.running.load(Ordering::Acquire);
        FLAGS
            .iter()
            .filter(|(f, _)| have & f != 0)
            .fold(if run { CB_RUNNING } else { 0 }, |v, (_, d)| v | d)
    }
}

/// Walk the sockets of `net` from `pos` on under RCU, until `emit`
/// returns false; ENOENT for a protocol there cannot be (Linux
/// netlink_diag_dump)
pub(super) fn walk(
    net: &NetNamespace,
    pos: &mut Pos,
    protocol: u8,
    emit: &mut dyn FnMut(&NlSock) -> bool,
) -> Result<(), KernelError> {
    let all = protocol == NDIAG_PROTO_ALL;
    if !all && usize::from(protocol) >= MAX_LINKS {
        return Err(KernelError::NotFound);
    }
    let want = |s: &NlSock| s.sk.net.id == net.id && (all || s.sk.protocol == i32::from(protocol));
    let chains = NL_TABLE.hash.get().map_or(&[][..], |h| h);
    while pos.table == 0 {
        let Some(chain) = chains.get(pos.slot) else {
            pos.next_table();
            break;
        };
        crate::task::sched::cond_resched();
        let g = crate::sync::rcu::read_lock();
        let on = chain.iter_ref(&g).enumerate().skip(pos.num);
        for (num, s) in on {
            if want(&s) && !emit(&s) {
                pos.num = num;
                return Ok(());
            }
        }
        pos.next_slot();
    }
    while pos.slot < MAX_LINKS {
        let g = crate::sync::rcu::read_lock();
        let on = net.nl.mc(pos.slot as i32).iter_ref(&g).enumerate();
        for (num, s) in on.skip(pos.num) {
            // Those with a port id came from its chain
            if want(&s) && s.portid() == 0 && !emit(&s) {
                pos.num = num;
                return Ok(());
            }
        }
        pos.next_slot();
    }
    Ok(())
}
