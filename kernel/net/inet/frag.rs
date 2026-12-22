//! IPv4 reassembly (Linux `net/ipv4/ip_fragment.c`), plugged into the shared
//! generic reassembly engine [`crate::net::core::frag`].
//!
//! Fragments of a datagram (keyed by source, destination, id, protocol, and
//! defrag user) collect in a [`FragQueue`] until the first and last pieces are
//! in and the payload has no holes. All bucket hashing, RCU lookups, memory
//! accounting, zero-copy [`SkBuff`] rbtree storage, overlap rejection, and
//! per-queue expiry timers live in `net/core/frag.rs`; this module supplies the
//! IPv4 key/metadata, `ipfrag_max_dist` restart check, IPv4 header reassembly,
//! and ICMP Time Exceeded expiry callback.
//!
//! ## Locking
//!
//! See `net/core/frag.rs` and `doc/LOCKING.md`: `FragQueue.st` -> bucket
//! `NullsHead` lock / timer base. Nothing is allocated under either lock: a
//! completed datagram is assembled, and an expiry's ICMP error sent, after `st`
//! is dropped.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use crate::mm::alloc::page_alloc::Gfp;
use crate::net::NetNamespace;
use crate::net::core::frag::{
    FqDir, FragCache, FragInsert, FragQueue as CoreFragQueue, FragState, Ins, OverlapPolicy,
    ecn_bit, frag_cb, reasm_ecn,
};
use crate::net::inet::ipv4::Ipv4Addr;
use crate::net::inet::peer::InetPeer;
use crate::net::inet::route::OutKey;
use crate::net::inet::rt_input::{InKey, Input, input};
use crate::net::mib::*;
use crate::net::skb::SkBuff;

/// Largest IPv4 datagram.
const IP_MAX: usize = 65535;

/// Who reassembles: each has queues of its own (Linux `enum ip_defrag_users`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum User {
    LocalDeliver,
    Packet,
}

/// Queue identity (Linux `ipq`: saddr, daddr, id, protocol, user).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FragKey {
    pub saddr: Ipv4Addr,
    pub daddr: Ipv4Addr,
    pub id: u16,
    pub proto: u8,
    pub user: User,
}

/// IPv4-specific per-queue metadata stored inside [`FragState::meta`].
#[derive(Default)]
pub struct Ip4Meta {
    /// Source's peer when `ipfrag_max_dist > 0` (Linux `qp->peer`).
    peer: Option<Arc<InetPeer>>,
    /// Source's fragment count when the latest fragment arrived (Linux `qp->rid`).
    rid: u32,
}

/// One IPv4 datagram being reassembled (Linux `struct ipq`).
pub type FragQueue = CoreFragQueue<FragKey, Ip4Meta>;

/// Global IPv4 fragment hash table.
static FRAG4_CACHE: FragCache<FragKey, Ip4Meta> = FragCache::new(0x6970_3466_7261_6700, ip_expire);

/// Size the IPv4 fragment hash table from memory (one bucket per 2 MiB, 256 to 64 Ki).
pub fn init() {
    FRAG4_CACHE.init();
}

/// What the reassembled skb takes from the fragment that completed it.
struct Meta {
    dev: Option<Arc<crate::net::NetDevice>>,
    pkt_type: crate::net::ethernet::PktType,
    ip_bcast: bool,
}

/// Assemble the whole IPv4 datagram from a complete queue's fragments: the
/// first fragment's header (fixed up), then each payload; in an skb allocated
/// `Gfp::ATOMIC` with `last`'s receive metadata (Linux `ip_frag_reasm`).
/// Returns `None` beyond 65535 bytes, out of memory, or on illegal ECN mixing.
fn assemble(f: &FragState<Ip4Meta>, last: &Meta) -> Option<Box<SkBuff>> {
    if !f.first_in {
        return None;
    }
    let ihl = f.first_hlen;
    if ihl + f.len > IP_MAX {
        return None;
    }
    let ecn = reasm_ecn(f.ecn)?;
    let first = f.tree.first()?;
    // The first fragment's link-layer header stays with the datagram.
    let mac = first.mac_header().unwrap_or_default();
    let len = mac.len() + ihl + f.len;
    let mut s = SkBuff::alloc(crate::net::skb::NET_SKB_PAD, len, Gfp::ATOMIC)?;
    s.mark_mac_header();
    s.put_slice(mac)?;
    s.pull(mac.len())?;
    s.put_slice(&first.head()[..ihl])?;
    for frag in f.tree.iter() {
        let c = frag_cb(frag);
        let from = c.hlen as usize;
        let to = s.put((c.end - c.off) as usize)?;
        if !frag.view().copy_bits(from, to) {
            return None;
        }
    }
    let out = s.head_mut()?;
    let tot = u16::try_from(out.len()).ok()?;
    out[1] |= ecn;
    out[2..4].copy_from_slice(&tot.to_be_bytes());
    out[6] = 0;
    out[7] = 0;
    out[10] = 0;
    out[11] = 0;
    let c = crate::net::inet::ipv4::ip_checksum(&out[..ihl]);
    out[10..12].copy_from_slice(&c.to_be_bytes());
    s.dev = last.dev.clone();
    s.pkt_type = last.pkt_type;
    let m = s.v4_or_init();
    m.bcast = last.ip_bcast;
    // The head's parsed options stay (Linux `ip_frag_reasm` keeps `IPCB(head)->opt`).
    if let Some(fm) = first.v4() {
        m.opt = fm.opt;
    }
    Some(s)
}

/// Per-namespace IPv4 reassembly accounting (Linux `net->ipv4.fqdir`).
#[derive(Default)]
pub struct FragTable {
    dir: FqDir,
}

/// What [`FragTable::add`] decided.
pub enum Defrag {
    /// Keep waiting (or dropped).
    Pending,
    /// The complete datagram (IP header first).
    Whole(Box<SkBuff>),
}

impl FragTable {
    /// Queues and bytes held (as `/proc/net/sockstat`'s `FRAG` line shows them).
    pub fn usage(&self) -> (usize, usize) {
        self.dir.usage()
    }

    /// Add `skb`, a fragment `user` got (header validated) in `net`
    /// (Linux `ip_defrag`). Counted as Linux does: `ReasmReqds` for each,
    /// `ReasmFails` (and `ReasmOverlaps`) when the queue dies or the datagram
    /// cannot be built; the caller counts `ReasmOKs` for a `Whole`.
    pub fn add(&self, net: &Arc<NetNamespace>, skb: Box<SkBuff>, user: User) -> Defrag {
        let ip = &net.mib.ip;
        ip.inc(IPSTATS_MIB_REASMREQDS);
        let pkt = skb.head();
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let tos = pkt[1];
        let fo = u16::from_be_bytes([pkt[6], pkt[7]]);
        let key = FragKey {
            saddr: Ipv4Addr::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]),
            daddr: Ipv4Addr::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]),
            id: u16::from_be_bytes([pkt[4], pkt[5]]),
            proto: pkt[9],
            user,
        };
        let off = ((fo & 0x1fff) as usize) * 8;
        let more = fo & 0x2000 != 0;
        let high = net.sysctl.frag_high.load(Ordering::Relaxed);
        let timeout_ms = (net.sysctl.frag_time.load(Ordering::Relaxed).max(1) as u64) * 1000;
        let Some(q) = FRAG4_CACHE.find_or_create(&self.dir, net, &key, high, timeout_ms, || {
            // Linux `ip4_frag_init`: look up the source's peer when `max_dist` is set.
            let peer = if net.sysctl.frag_max_dist.load(Ordering::Relaxed) > 0 {
                net.peers.get(key.saddr)
            } else {
                None
            };
            Ip4Meta { peer, rid: 0 }
        }) else {
            // Linux `ip_find` fails: over the memory limit, or no memory.
            ip.inc(IPSTATS_MIB_REASMFAILS);
            return Defrag::Pending;
        };
        let meta = Meta {
            dev: skb.dev.clone(),
            pkt_type: skb.pkt_type,
            ip_bcast: skb.v4().is_some_and(|m| m.bcast),
        };
        // Declared before `st` so any old fragments from `reinit` drop after
        // `q.st` is released.
        let mut _reinit_old: Option<FragState<Ip4Meta>> = None;
        let mut st = q.lock();
        if st.complete {
            // Lost a race with completion or expiry (`INET_FRAG_COMPLETE`).
            drop(st);
            ip.inc(IPSTATS_MIB_REASMFAILS);
            return Defrag::Pending;
        }
        if too_far(net, &mut st) {
            match FRAG4_CACHE.reinit(&self.dir, &q, &mut st, timeout_ms, |m| Ip4Meta {
                peer: m.peer.take(),
                rid: m.rid,
            }) {
                Some(old) => _reinit_old = Some(old),
                None => {
                    // Linux `ip_frag_queue`: the timer already fired.
                    let dead = FRAG4_CACHE.kill(&self.dir, &q, &mut st);
                    drop(st);
                    drop(dead);
                    ip.inc(IPSTATS_MIB_REASMFAILS);
                    return Defrag::Pending;
                }
            }
        }
        let before = st.mem;
        st.iif = meta.dev.as_ref().map_or(0, |d| d.ifindex());
        let r = st.insert(
            skb,
            FragInsert {
                hlen: ihl,
                off,
                more,
                trim_non_final: true,
                max_len: IP_MAX,
                first_overhead: ihl,
                min_first_overhead: crate::net::inet::ipv4::IP_HLEN_MIN,
                ecn: ecn_bit(tos),
                overlap: OverlapPolicy::SubsetDup,
            },
        );
        self.dir.add_mem(st.mem - before);
        match r {
            Ins::More | Ins::Dup => Defrag::Pending,
            Ins::Kill | Ins::Overlap => {
                let dead = FRAG4_CACHE.kill(&self.dir, &q, &mut st);
                drop(st);
                drop(dead);
                if r == Ins::Overlap {
                    ip.inc(IPSTATS_MIB_REASM_OVERLAPS);
                }
                ip.inc(IPSTATS_MIB_REASMFAILS);
                Defrag::Pending
            }
            Ins::Done => {
                let dead = FRAG4_CACHE.kill(&self.dir, &q, &mut st);
                drop(st);
                match assemble(&dead, &meta) {
                    Some(s) => Defrag::Whole(s),
                    None => {
                        ip.inc(IPSTATS_MIB_REASMFAILS);
                        Defrag::Pending
                    }
                }
            }
        }
    }
}

/// More than `ipfrag_max_dist` fragments came from the source since this
/// queue's last one (Linux `ip_frag_too_far`, `ReasmFails` then).
fn too_far(net: &NetNamespace, st: &mut FragState<Ip4Meta>) -> bool {
    let max = net.sysctl.frag_max_dist.load(Ordering::Relaxed);
    let Some(peer) = st.meta.peer.as_ref().filter(|_| max > 0) else {
        return false;
    };
    let start = st.meta.rid;
    let end = peer.rid.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    st.meta.rid = end;
    let far = !st.tree.is_empty() && end.wrapping_sub(start) > max as u32;
    if far {
        net.mib.ip.inc(IPSTATS_MIB_REASMFAILS);
    }
    far
}

/// `net` exits: no new queue, and each of its queues killed and freed now
/// (Linux `ipv4_frags_exit_net` -> `fqdir_exit`), not left to its timer.
pub fn net_exit(net: &NetNamespace) {
    FRAG4_CACHE.net_exit(&net.frags.dir, net);
}

/// A queue's timer expired (Linux `ip_expire`, `ktimers/N`): kill it and, if
/// its first fragment was in and its route still holds, send ICMP time
/// exceeded (reassembly) from that fragment's header and first 8 payload bytes.
fn ip_expire(q: Arc<FragQueue>) {
    let Some((net, dead)) = FRAG4_CACHE.expire(&q, |n| &n.frags.dir) else {
        return;
    };
    net.mib.ip.inc(IPSTATS_MIB_REASMFAILS);
    net.mib.ip.inc(IPSTATS_MIB_REASMTIMEOUT);
    if !dead.first_in {
        return;
    }
    let ihl = dead.first_hlen;
    let Some(first) = dead.tree.first() else {
        return;
    };
    // The head has no route: look it up again on the input device, the full
    // way (Linux `ip_route_input_noref`), so a loopback-addressed or
    // self-sourced datagram gets no error (martian), as on Linux.
    let Some(dev) = net.dev_get_by_index(dead.iif) else {
        return;
    };
    let d = first.head();
    let saddr = Ipv4Addr::from_be_bytes([d[12], d[13], d[14], d[15]]);
    let daddr = Ipv4Addr::from_be_bytes([d[16], d[17], d[18], d[19]]);
    let key = InKey {
        dev: &dev,
        saddr,
        daddr,
        k: OutKey {
            tos: d[1] & 0xfc,
            mark: first.mark,
            ..Default::default()
        },
        ip: true,
    };
    // Not for a packet socket's copy of what others reassemble (Linux
    // `frag_expire_skip_icmp`).
    let ours = match input(&net, &key) {
        Input::Local(_) => true,
        Input::Broadcast(_) => q.key.user == User::LocalDeliver,
        _ => false,
    };
    if ours {
        crate::net::inet::icmp::frag_expired(&net, first.view().first(ihl + 8));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HDR: [u8; 20] = [
        0x45, 0, 0, 0, 0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
    ];

    /// A fragment: `hdr`, then `n` payload bytes of `v`.
    fn frag(hdr: &[u8], n: usize, v: u8) -> Box<SkBuff> {
        let mut s = SkBuff::alloc(0, hdr.len() + n, Gfp::KERNEL).unwrap();
        s.put_slice(hdr).unwrap();
        s.put_slice(&alloc::vec![v; n]).unwrap();
        s
    }

    fn ins_raw(
        f: &mut FragState<Ip4Meta>,
        skb: Box<SkBuff>,
        ihl: usize,
        off: usize,
        more: bool,
    ) -> Ins {
        let tos = skb.head()[1];
        f.insert(
            skb,
            FragInsert {
                hlen: ihl,
                off,
                more,
                trim_non_final: true,
                max_len: IP_MAX,
                first_overhead: ihl,
                min_first_overhead: crate::net::inet::ipv4::IP_HLEN_MIN,
                ecn: ecn_bit(tos),
                overlap: OverlapPolicy::SubsetDup,
            },
        )
    }

    fn ins(f: &mut FragState<Ip4Meta>, off: usize, n: usize, v: u8, more: bool) -> Ins {
        ins_raw(f, frag(&HDR, n, v), 20, off, more)
    }

    fn meta() -> Meta {
        Meta {
            dev: None,
            pkt_type: Default::default(),
            ip_bcast: false,
        }
    }

    #[test]
    fn in_order_and_reordered() {
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 0, 16, 1, true), Ins::More);
        assert_eq!(ins(&mut q, 16, 8, 2, false), Ins::Done);
        let s = assemble(&q, &meta()).unwrap();
        let d = s.data();
        assert_eq!(d.len(), 44);
        assert_eq!(u16::from_be_bytes([d[2], d[3]]), 44);
        assert_eq!(&d[20..36], &[1; 16]);
        assert_eq!(&d[36..], &[2; 8]);
        assert_eq!(crate::net::inet::ipv4::ip_checksum(&d[..20]), 0);

        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 16, 4, 2, false), Ins::More);
        assert_eq!(ins(&mut q, 8, 8, 3, true), Ins::More);
        assert_eq!(ins(&mut q, 0, 8, 1, true), Ins::Done);
    }

    #[test]
    fn overlap_kills_duplicate_drops() {
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 0, 16, 1, true), Ins::More);
        assert_eq!(ins(&mut q, 0, 16, 1, true), Ins::Dup);
        assert_eq!(ins(&mut q, 8, 8, 1, true), Ins::Dup);
        assert_eq!(ins(&mut q, 8, 16, 9, true), Ins::Overlap);
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 16, 16, 1, true), Ins::More);
        assert_eq!(ins(&mut q, 8, 16, 1, true), Ins::Overlap);
    }

    #[test]
    fn inconsistent_lengths_kill() {
        // Two different last fragments
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 16, 8, 1, false), Ins::More);
        assert_eq!(ins(&mut q, 16, 16, 1, false), Ins::Kill);
        // Data beyond the last fragment
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 8, 8, 1, false), Ins::More);
        assert_eq!(ins(&mut q, 16, 8, 1, true), Ins::Kill);
        // Empty fragment
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 8, 4, 1, true), Ins::Kill);
        // Beyond 65535
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 65528, 16, 1, false), Ins::Kill);
    }

    #[test]
    fn non_final_trimmed_to_8() {
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 0, 13, 1, true), Ins::More);
        assert_eq!(ins(&mut q, 8, 8, 2, false), Ins::Done);
        assert_eq!(assemble(&q, &meta()).unwrap().len(), 36);
    }

    #[test]
    fn oversized_never_truncated() {
        // A long first header, then a fragment pushing the total past
        // 65535 with a short header of its own
        let mut big = [0u8; 60];
        big[0] = 0x4f;
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins_raw(&mut q, frag(&big, 8, 1), 60, 0, true), Ins::More);
        assert_eq!(ins(&mut q, 65464, 16, 2, false), Ins::Kill);
        // Same pieces, first fragment last
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 65464, 16, 2, false), Ins::More);
        assert_eq!(ins_raw(&mut q, frag(&big, 8, 1), 60, 0, true), Ins::Kill);
        // Exactly 65535 is fine and its header says so
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 0, 65512, 1, true), Ins::More);
        assert_eq!(ins(&mut q, 65512, 3, 2, false), Ins::Done);
        let s = assemble(&q, &meta()).unwrap();
        assert_eq!(s.len(), 65535);
        assert_eq!(u16::from_be_bytes([s.data()[2], s.data()[3]]), 65535);
        // Largest offset with a payload overflowing 16 bits
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 65528, 64, 1, false), Ins::Kill);
    }

    /// The fragments' ECN fields, by the bit each sets (Linux
    /// `ip_frag_ecn_table`).
    #[test]
    fn ecn_sets() {
        let (not, ect1, ect0, ce) = (ecn_bit(0), ecn_bit(1), ecn_bit(0xfe), ecn_bit(0xff));
        for s in [not, ect1, ect0, ect0 | ect1, ce] {
            assert_eq!(reasm_ecn(s), Some(0));
        }
        for s in [ce | ect0, ce | ect1, ce | ect0 | ect1] {
            assert_eq!(reasm_ecn(s), Some(3));
        }
        for s in [ce, ect0, ect1, ce | ect0 | ect1] {
            assert_eq!(reasm_ecn(s | not), None);
        }
    }

    /// The head fragment's parsed options survive, whichever fragment
    /// completed the datagram.
    #[test]
    fn head_options_kept() {
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 8, 8, 2, false), Ins::More);
        let mut head = frag(&HDR, 8, 1);
        head.v4_or_init().opt.rr = 20;
        head.v4_or_init().opt.optlen = 8;
        assert_eq!(ins_raw(&mut q, head, 20, 0, true), Ins::Done);
        let s = assemble(&q, &meta()).unwrap();
        let opt = s.v4().unwrap().opt;
        assert_eq!((opt.rr, opt.optlen), (20, 8));
    }

    /// Each fragment is charged its skb's truesize.
    #[test]
    fn memory_charged() {
        let mut q = FragState::<Ip4Meta>::default();
        let f = frag(&HDR, 800, 1);
        let ts = f.truesize();
        assert_eq!(ins_raw(&mut q, f, 20, 0, true), Ins::More);
        assert_eq!(q.mem, ts);
    }

    /// A duplicate/overlapping final fragment must not latch `last_in` and
    /// wedge reassembly of subsequent valid fragments.
    #[test]
    fn dup_final_does_not_wedge() {
        let mut q = FragState::<Ip4Meta>::default();
        assert_eq!(ins(&mut q, 0, 16, 1, true), Ins::More);
        // Duplicate sub-range piece with MF=0 at [8, 16)
        assert_eq!(ins(&mut q, 8, 8, 2, false), Ins::Dup);
        assert!(!q.last_in);
        // Genuine final fragment at [16, 24) still completes the datagram
        assert_eq!(ins(&mut q, 16, 8, 3, false), Ins::Done);
        assert_eq!(q.len, 24);
    }
}
