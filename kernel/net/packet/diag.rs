//! AF_PACKET sockets for NETLINK_SOCK_DIAG (Linux net/packet/diag.c)
//!
//! Sockets are referenced under RCU, `BATCH` at a time, and shown after
//! it: the memberships and rings are read under sleeping locks.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::Ordering;

use super::ring::{PgRing, TPACKET_V2};
use super::{PacketSock, pf};
use crate::net::netlink::attr::NlBuf;
use crate::net::netlink::sock_diag::{BATCH, Batch, Pos, Reply, SkMemInfo, cookie, emit_batch};
use crate::util::error::KernelError;
use crate::util::pod::IntoBytes;

use crate::net::uapi::AF_PACKET;

// `show` bits
const SHOW_INFO: u32 = 0x01;
const SHOW_MCLIST: u32 = 0x02;
const SHOW_RING_CFG: u32 = 0x04;
const SHOW_FANOUT: u32 = 0x08;
const SHOW_MEMINFO: u32 = 0x10;
const SHOW_FILTER: u32 = 0x20;

// Attributes
const PACKET_DIAG_INFO: u16 = 0;
const PACKET_DIAG_MCLIST: u16 = 1;
const PACKET_DIAG_RX_RING: u16 = 2;
const PACKET_DIAG_TX_RING: u16 = 3;
const PACKET_DIAG_FANOUT: u16 = 4;
const PACKET_DIAG_UID: u16 = 5;
const PACKET_DIAG_MEMINFO: u16 = 6;
const PACKET_DIAG_FILTER: u16 = 7;

// `Info.flags`
const PDI_RUNNING: u32 = 0x01;
const PDI_AUXDATA: u32 = 0x02;
const PDI_ORIGDEV: u32 = 0x04;
const PDI_VNETHDR: u32 = 0x08;
const PDI_LOSS: u32 = 0x10;

/// struct packet_diag_msg
#[repr(C)]
#[derive(Clone, Copy)]
struct Msg {
    family: u8,
    stype: u8,
    num: u16,
    ino: u32,
    cookie: [u32; 2],
}

/// struct packet_diag_info
#[repr(C)]
#[derive(Clone, Copy)]
struct Info {
    index: u32,
    version: u32,
    reserve: u32,
    copy_thresh: u32,
    tstamp: u32,
    flags: u32,
}

/// struct packet_diag_ring
#[repr(C)]
#[derive(Clone, Copy)]
struct Ring {
    block_size: u32,
    block_nr: u32,
    frame_size: u32,
    frame_nr: u32,
    retire_tmo: u32,
    sizeof_priv: u32,
    features: u32,
}

crate::pod!(
    Msg { family, stype, num, ino, cookie };
    Info { index, version, reserve, copy_thresh, tstamp, flags };
    Ring { block_size, block_nr, frame_size, frame_nr, retire_tmo, sizeof_priv, features };
);

const _: () = {
    assert!(size_of::<Msg>() == 16);
    assert!(size_of::<Info>() == 24);
    assert!(size_of::<Ring>() == 28);
};

impl Ring {
    /// Linux pdiag_put_ring; `v3`: retire timeout, private bytes and
    /// features of a V3 ring
    fn of(r: &PgRing, v3: (u32, u32, u32)) -> Self {
        Self {
            block_size: r.pg.block(0).len() as u32,
            block_nr: r.pg.len() as u32,
            frame_size: r.frame_size,
            frame_nr: r.frame_max + 1,
            retire_tmo: v3.0,
            sizeof_priv: v3.1,
            features: v3.2,
        }
    }
}

impl PacketSock {
    /// Its message with what `show` asks for (Linux sk_diag_fill)
    pub(crate) fn diag_fill(
        &self,
        nb: &mut NlBuf<'_>,
        r: &Reply,
        show: u32,
        net_admin: bool,
    ) -> Result<(), KernelError> {
        let ino = self.sk.ino.load(Ordering::Acquire);
        let hdr = Msg {
            family: AF_PACKET as u8,
            stype: self.sk.stype as u8,
            num: self.bound().0,
            ino: ino as u32,
            cookie: cookie(ino),
        };
        let want = |bit| show & bit != 0;
        r.put(nb, hdr.as_bytes(), |nb| {
            if want(SHOW_INFO) {
                nb.put(PACKET_DIAG_INFO, self.diag_info().as_bytes())?;
                nb.put_u32(PACKET_DIAG_UID, self.sk.cred.fsuid.raw())?;
            }
            if want(SHOW_MCLIST) {
                self.put_mclist(nb)?;
            }
            if want(SHOW_RING_CFG) {
                self.put_rings(nb)?;
            }
            if want(SHOW_FANOUT)
                && let Some(f) = self.fanout.lock().clone()
            {
                let v = u32::from(f.id) | u32::from(f.ty) << 16;
                nb.put_u32(PACKET_DIAG_FANOUT, v)?;
            }
            if want(SHOW_MEMINFO) {
                let m = SkMemInfo::of(&self.sk, self.rxq.rmem(), 0);
                nb.put(PACKET_DIAG_MEMINFO, m.as_bytes())?;
            }
            if want(SHOW_FILTER) {
                self.put_filter(nb, net_admin)?;
            }
            Ok(())
        })
    }

    /// Linux pdiag_put_info
    fn diag_info(&self) -> Info {
        let get = |v: &core::sync::atomic::AtomicU32| v.load(Ordering::Acquire);
        let flag = |on: bool, f| if on { f } else { 0 };
        Info {
            index: self.bound().1 as u32,
            version: get(&self.tp_version),
            reserve: get(&self.tp_reserve),
            copy_thresh: get(&self.copy_thresh),
            tstamp: get(&self.tp_tstamp),
            flags: flag(self.flag(pf::RUNNING), PDI_RUNNING)
                | flag(self.flag(pf::AUXDATA), PDI_AUXDATA)
                | flag(self.flag(pf::ORIGDEV), PDI_ORIGDEV)
                | flag(get(&self.vnet_hdr_sz) != 0, PDI_VNETHDR)
                | flag(self.flag(pf::TP_LOSS), PDI_LOSS),
        }
    }

    /// Linux pdiag_put_mclist: a struct packet_diag_mclist for each
    /// membership
    fn put_mclist(&self, nb: &mut NlBuf<'_>) -> Result<(), KernelError> {
        let nest = nb.nest_start(PACKET_DIAG_MCLIST)?;
        for m in self.mclist.lock().iter() {
            nb.put_raw(&m.diag())?;
        }
        nb.nest_end(nest)
    }

    /// Linux pdiag_put_rings_cfg
    fn put_rings(&self, nb: &mut NlBuf<'_>) -> Result<(), KernelError> {
        let _g = self.pg_vec_lock.lock();
        let rx = {
            let g = self.rx.lock();
            let v3 = match &g.kbdq {
                Some(k) if self.version() > TPACKET_V2 => k.diag(),
                _ => (0, 0, 0),
            };
            g.ring.as_ref().map(|r| Ring::of(r, v3))
        };
        let tx = self.tx.lock().ring.as_ref().map(|r| Ring::of(r, (0, 0, 0)));
        for (ty, r) in [(PACKET_DIAG_RX_RING, rx), (PACKET_DIAG_TX_RING, tx)] {
            if let Some(r) = r {
                nb.put(ty, r.as_bytes())?;
            }
        }
        Ok(())
    }

    /// Linux sock_diag_put_filterinfo: the classic program as it was
    /// attached; without CAP_NET_ADMIN an empty attribute
    fn put_filter(&self, nb: &mut NlBuf<'_>, net_admin: bool) -> Result<(), KernelError> {
        if !net_admin {
            // Linux ignores that it did not fit
            let _ = nb.put(PACKET_DIAG_FILTER, &[]);
            return Ok(());
        }
        let f = self.sk.filter_clone();
        let Some(insns) = f.as_ref().and_then(|f| f.orig_insns()) else {
            return Ok(());
        };
        let b: Vec<u8> = insns.iter().flat_map(|i| i.to_bytes()).collect();
        nb.put(PACKET_DIAG_FILTER, &b)
    }
}

/// Walk the sockets of `net` from `pos` on, until `emit` returns false
/// (Linux packet_diag_dump)
pub(crate) fn walk(
    net: &crate::net::NetNamespace,
    pos: &mut Pos,
    emit: &mut dyn FnMut(&Arc<PacketSock>) -> bool,
) {
    loop {
        crate::task::sched::cond_resched();
        let mut b = Batch::<Arc<PacketSock>>::default();
        let mut n = 0;
        {
            let g = crate::sync::rcu::read_lock();
            for (num, s) in net.packet.iter(&g).enumerate().skip(pos.num).take(BATCH) {
                b[n] = Some((num, s.get()));
                n += 1;
            }
        }
        if let Some(num) = emit_batch(b, emit) {
            pos.num = num;
            return;
        }
        pos.num += n;
        if n < BATCH {
            return;
        }
    }
}
