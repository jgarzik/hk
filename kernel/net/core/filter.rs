//! Classic BPF socket filters (Linux net/core/filter.c: SO_ATTACH_FILTER)
//!
//! A filter is checked once when attached (`bpf::classic::check`),
//! converted to eBPF and verified (`bpf::convert`, Linux
//! bpf_migrate_filter), and runs on the eBPF interpreter. The
//! program sees the packet as the socket will receive it (from the
//! link-layer header for SOCK_RAW packet sockets, from the network
//! header for SOCK_DGRAM), plus the SKF_NET_OFF / SKF_LL_OFF negative
//! offsets and the SKF_AD_* ancillary loads. An out-of-bounds load or a
//! division by zero ends the program with 0 (drop). The result is the
//! number of bytes to keep (0 = drop).
//!
//! No locks: a `Filter` is immutable and shared by `Arc`.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::bpf::classic::{self, SKF_AD_OFF, SKF_LL_OFF, SKF_NET_OFF, ad};
pub use crate::bpf::classic::{BPF_MAXINSNS, Insn};
use crate::bpf::verifier::SK_BUFF_SIZE;
use crate::bpf::{
    BPF_FUNC_GET_PRANDOM_U32, BPF_FUNC_GET_SMP_PROCESSOR_ID, BPF_FUNC_KTIME_GET_NS, BpfInsn,
    BpfMap, BpfProg, convert, interp,
};
use crate::net::core::skb_data::View;
use crate::util::error::KernelError;

/// What a program may inspect besides the packet bytes
#[derive(Clone, Copy, Default)]
pub struct Ctx<'a> {
    /// The packet as the socket sees it
    pub data: View<'a>,
    /// The whole frame from its link-layer header (SKF_LL_OFF loads)
    pub frame: View<'a>,
    /// Offset of the network header in `frame` (SKF_NET_OFF loads)
    pub net_off: usize,
    /// EtherType (host order), PACKET_* type, device index and type
    pub protocol: u16,
    pub pkt_type: u8,
    pub ifindex: u32,
    pub ingress_ifindex: u32,
    pub hatype: u16,
    pub mark: u32,
    pub priority: u32,
    pub queue_mapping: u32,
    pub hash: u32,
}

impl classic::Env for Ctx<'_> {
    fn pkt_len(&self) -> u32 {
        self.data.len() as u32
    }

    /// `size` bytes at packet offset `off` (negative: SKF_NET_OFF/SKF_LL_OFF)
    fn load(&self, off: i32, size: usize) -> Option<u32> {
        let (from, at) = if off >= 0 {
            (self.data, off as usize)
        } else if off >= SKF_NET_OFF {
            // SKF_AD_OFF range never reaches here for IND loads in Linux
            // either: those offsets are simply out of bounds
            if off >= SKF_AD_OFF {
                return None;
            }
            let o = self.net_off.checked_add((off - SKF_NET_OFF) as usize)?;
            (self.frame, o)
        } else if off >= SKF_LL_OFF {
            (self.frame, (off - SKF_LL_OFF) as usize)
        } else {
            return None;
        };
        // A word, half or byte, anywhere in the packet (Linux
        // skb_copy_bits in bpf_skb_load_helper), clamped for Spectre v1.
        let size = size.min(4);
        if size == 0 || size > from.len() || at > from.len() - size {
            return None;
        }
        let at = crate::util::array_index_nospec(at, from.len() - size + 1);
        let mut b = [0u8; 4];
        let to = b.get_mut(4 - size..)?;
        from.copy_bits(at, to).then(|| u32::from_be_bytes(b))
    }

    fn anc(&self, k: u32) -> u32 {
        match k {
            ad::PROTOCOL => u32::from(self.protocol),
            ad::PKTTYPE => u32::from(self.pkt_type),
            ad::IFINDEX => self.ifindex,
            ad::MARK => self.mark,
            ad::HATYPE => u32::from(self.hatype),
            ad::CPU => crate::cpu::this_id(),
            ad::RANDOM => crate::random::get_random_u32(),
            // No netlink attributes, queues, hashes or VLAN tags here
            _ => 0,
        }
    }
}

/// Full 192-byte Linux `struct __sk_buff` mirror passed as `R1` to native
/// `BPF_PROG_TYPE_SOCKET_FILTER` eBPF programs (`SO_ATTACH_BPF`).
struct SkBuffEnv<'a> {
    buf: [u8; SK_BUFF_SIZE],
    data: View<'a>,
    maps: &'a [Arc<BpfMap>],
}

impl<'a> SkBuffEnv<'a> {
    fn from_ctx(c: &'a Ctx<'a>, maps: &'a [Arc<BpfMap>]) -> Self {
        let mut b = [0u8; SK_BUFF_SIZE];
        let put = |b: &mut [u8], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        };
        // Populate `struct __sk_buff` fields at Linux UAPI offsets.
        put(&mut b, 0, c.data.len() as u32);
        put(&mut b, 4, u32::from(c.pkt_type));
        put(&mut b, 8, c.mark);
        put(&mut b, 12, c.queue_mapping);
        // Linux __sk_buff.protocol is network-byte-order __be16 zero-extended
        // to u32.
        put(&mut b, 16, u32::from(c.protocol.to_be()));
        // 20..32: vlan_present, vlan_tci, vlan_proto (0)
        put(&mut b, 32, c.priority);
        put(&mut b, 36, c.ingress_ifindex);
        put(&mut b, 40, c.ifindex);
        // 44..48: tc_index (0)
        // 48..68: cb[5] (writable scratch, zeroed at entry)
        put(&mut b, 68, c.hash);
        // 84..88: napi_id (0), 164..168: gso_segs (0), 176..180: gso_size (0)
        Self {
            buf: b,
            data: c.data,
            maps,
        }
    }
}

impl interp::Env for SkBuffEnv<'_> {
    fn ctx(&self) -> &[u8] {
        &self.buf
    }

    /// Only `__sk_buff.cb[0..5]` (offsets 48..68) is writable for
    /// `SOCKET_FILTER`.
    fn ctx_write(&mut self, off: usize, src: &[u8]) -> bool {
        if off < 48 || off.checked_add(src.len()).is_none_or(|end| end > 68) {
            return false;
        }
        self.buf[off..off + src.len()].copy_from_slice(src);
        true
    }

    fn skb_data(&self) -> Option<View<'_>> {
        Some(self.data)
    }

    fn maps(&self) -> &[Arc<BpfMap>] {
        self.maps
    }

    fn call(&mut self, id: i32, _args: [u64; 5]) -> Option<u64> {
        match id {
            BPF_FUNC_KTIME_GET_NS => Some(crate::time::monotonic_ns()),
            BPF_FUNC_GET_PRANDOM_U32 => Some(u64::from(crate::random::get_random_u32())),
            BPF_FUNC_GET_SMP_PROCESSOR_ID => Some(u64::from(crate::cpu::this_id())),
            _ => None,
        }
    }
}

#[derive(Debug)]
enum FilterProg {
    /// Classic BPF converted to eBPF (`SO_ATTACH_FILTER`), retaining the
    /// original classic instructions for `SO_GET_FILTER`.
    Classic { prog: Vec<BpfInsn>, orig: Vec<Insn> },
    /// Native verified eBPF `BPF_PROG_TYPE_SOCKET_FILTER` (`SO_ATTACH_BPF`).
    Ebpf(Arc<BpfProg>),
}

/// A socket filter: either a classic BPF program (`SO_ATTACH_FILTER`) or a
/// native eBPF socket filter (`SO_ATTACH_BPF`).
#[derive(Debug)]
pub struct Filter {
    inner: FilterProg,
}

impl Filter {
    /// Check a classic program (Linux bpf_check_basics_ok + bpf_check_classic)
    /// and convert it (bpf_migrate_filter), keeping the original instructions
    /// for `SO_GET_FILTER`.
    pub fn new(insns: Vec<Insn>) -> Result<Self, KernelError> {
        classic::check(&insns)?;
        let prog = convert::convert(&insns)?;
        Ok(Self {
            inner: FilterProg::Classic { prog, orig: insns },
        })
    }

    /// Wrap a verified `BPF_PROG_TYPE_SOCKET_FILTER` eBPF program
    /// (`SO_ATTACH_BPF`).
    pub fn from_ebpf(prog: Arc<BpfProg>) -> Self {
        Self {
            inner: FilterProg::Ebpf(prog),
        }
    }

    /// Original classic BPF instructions for `SO_GET_FILTER` (`None` for eBPF,
    /// which returns `-EACCES` matching Linux `sk_get_filter`).
    pub fn orig_insns(&self) -> Option<&[Insn]> {
        match &self.inner {
            FilterProg::Classic { orig, .. } => Some(orig),
            FilterProg::Ebpf(_) => None,
        }
    }

    /// Run the program: bytes of the packet to keep (0 = drop)
    pub fn run(&self, c: &Ctx<'_>) -> u32 {
        match &self.inner {
            FilterProg::Classic { prog, .. } => convert::run(prog, &[], c),
            FilterProg::Ebpf(prog) => {
                let mut env = SkBuffEnv::from_ctx(c, prog.maps());
                interp::run(prog.insns(), &mut env).unwrap_or(0) as u32
            }
        }
    }
}

/// sizeof(struct sock_fprog) (64-bit)
const FPROG_LEN: usize = 16;

/// Copy `struct sock_fprog { u16 len; struct sock_filter *filter; }` from
/// user space (Linux `copy_bpf_fprog_from_user`), returning `(len, filter_ptr)`.
pub fn read_fprog_hdr(v: crate::net::socket::OptIn) -> Result<(usize, u64), KernelError> {
    if v.len != FPROG_LEN {
        return Err(KernelError::InvalidArgument);
    }
    let b = v.bytes(FPROG_LEN)?;
    let n = crate::util::bytes::ne16(&b, 0).ok_or(KernelError::InvalidArgument)? as usize;
    let ptr = crate::util::bytes::ne64(&b, 8).ok_or(KernelError::InvalidArgument)?;
    Ok((n, ptr))
}

/// Validate and compile a classic BPF filter from the `(len, filter_ptr)`
/// copied by [`read_fprog_hdr`] (Linux `__get_filter`).
pub fn load_fprog(n: usize, ptr: u64) -> Result<Filter, KernelError> {
    if ptr == 0 || n == 0 || n > BPF_MAXINSNS {
        return Err(KernelError::InvalidArgument);
    }
    let raw = crate::net::socket::OptIn { ptr, len: n * 8 }.bytes(n * 8)?;
    // As many as the caller says: ENOMEM, not an abort (Linux
    // bpf_prog_alloc)
    let mut insns = alloc::vec::Vec::new();
    crate::util::kmem::try_reserve(&mut insns, n)?;
    insns.extend(raw.as_chunks::<8>().0.iter().map(Insn::from_bytes));
    Filter::new(insns)
}

/// Parse `struct sock_fprog { u16 len; struct sock_filter *filter; }` from
/// user space and validate/compile it into a `Filter` (Linux
/// copy_bpf_fprog_from_user + __get_filter)
pub fn read_fprog(v: crate::net::socket::OptIn) -> Result<Filter, KernelError> {
    let (n, ptr) = read_fprog_hdr(v)?;
    load_fprog(n, ptr)
}

/// Construct a non-branching classic BPF instruction for unit tests.
#[cfg(test)]
pub(crate) fn stmt(code: u16, k: u32) -> Insn {
    Insn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

/// Construct a branching classic BPF instruction for unit tests.
#[cfg(test)]
pub(crate) fn jmp(code: u16, k: u32, jt: u8, jf: u8) -> Insn {
    Insn { code, jt, jf, k }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::classic::*;

    /// busybox udhcpc's filter: UDP to port 68, not a fragment
    fn udhcpc() -> Vec<Insn> {
        alloc::vec![
            stmt(LD | B | ABS, 9),
            jmp(JMP | JEQ | K, 17, 0, 6),
            stmt(LD | H | ABS, 6),
            jmp(JMP | JSET | K, 0x1fff, 4, 0),
            stmt(LDX | B | MSH, 0),
            stmt(LD | H | IND, 2),
            jmp(JMP | JEQ | K, 68, 0, 1),
            stmt(RET | K, 0x7fff_ffff),
            stmt(RET | K, 0),
        ]
    }

    fn ip_udp(dport: u16, frag: u16) -> Vec<u8> {
        let mut p = alloc::vec![0u8; 28];
        p[0] = 0x45;
        p[6..8].copy_from_slice(&frag.to_be_bytes());
        p[9] = 17;
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p
    }

    fn ctx(d: &[u8]) -> Ctx<'_> {
        Ctx {
            data: d.into(),
            frame: d.into(),
            ..Default::default()
        }
    }

    #[test]
    fn udhcpc_filter() {
        let f = Filter::new(udhcpc()).unwrap();
        assert_eq!(f.run(&ctx(&ip_udp(68, 0))), 0x7fff_ffff);
        assert_eq!(f.run(&ctx(&ip_udp(67, 0))), 0);
        assert_eq!(f.run(&ctx(&ip_udp(68, 0x0001))), 0);
        // Too short for the IND load: dropped
        assert_eq!(f.run(&ctx(&ip_udp(68, 0)[..21])), 0);
    }

    #[test]
    fn validation() {
        let bad = |v: Vec<Insn>| Filter::new(v).is_err();
        assert!(bad(alloc::vec![]));
        // Missing RET
        assert!(bad(alloc::vec![stmt(LD | IMM, 1)]));
        assert!(bad(alloc::vec![stmt(0xffff, 0), stmt(RET | K, 0)]));
        assert!(bad(alloc::vec![stmt(ALU | DIV | K, 0), stmt(RET | K, 0)]));
        assert!(bad(alloc::vec![stmt(ALU | LSH | K, 32), stmt(RET | K, 0)]));
        assert!(bad(alloc::vec![stmt(ST, 16), stmt(RET | K, 0)]));
        // Jump past the end
        assert!(bad(alloc::vec![stmt(JMP | JA, 1), stmt(RET | K, 0)]));
        assert!(bad(alloc::vec![
            jmp(JMP | JEQ | K, 0, 1, 0),
            stmt(RET | K, 0)
        ]));
        // Load of a never-stored slot, and of one stored on one path only
        assert!(bad(alloc::vec![stmt(LD | MEM, 0), stmt(RET | A, 0)]));
        assert!(bad(alloc::vec![
            jmp(JMP | JEQ | K, 0, 0, 1),
            stmt(ST, 3),
            stmt(LD | MEM, 3),
            stmt(RET | A, 0),
        ]));
        // Unknown ancillary offset
        assert!(bad(alloc::vec![
            stmt(LD | W | ABS, SKF_AD_OFF as u32 + 64),
            stmt(RET | A, 0)
        ]));
        assert!(
            Filter::new(alloc::vec![
                stmt(ST, 3),
                stmt(LD | MEM, 3),
                stmt(RET | A, 0)
            ])
            .is_ok()
        );
        assert!(Filter::new(alloc::vec![stmt(RET | K, 0); BPF_MAXINSNS + 1]).is_err());
    }

    #[test]
    fn alu_and_ancillary() {
        let d = [1u8, 2, 3, 4];
        let c = Ctx {
            data: d[..].into(),
            frame: d[..].into(),
            protocol: 0x0800,
            ..Default::default()
        };
        let prog = alloc::vec![
            stmt(LD | W | ABS, 0),
            stmt(ALU | RSH | K, 8),
            stmt(MISC | TAX, 0),
            stmt(LD | W | ABS, SKF_AD_OFF as u32 + ad::PROTOCOL),
            stmt(ALU | ADD | X, 0),
            stmt(RET | A, 0),
        ];
        assert_eq!(Filter::new(prog).unwrap().run(&c), 0x0800 + 0x010203);
        // Division by a zero X ends the program with 0
        let div = alloc::vec![stmt(LD | IMM, 7), stmt(ALU | DIV | X, 0), stmt(RET | K, 9)];
        assert_eq!(Filter::new(div).unwrap().run(&c), 0);
        // LEN and the link-layer negative offset
        let ll = alloc::vec![stmt(LD | B | ABS, SKF_LL_OFF as u32 + 3), stmt(RET | A, 0)];
        assert_eq!(Filter::new(ll).unwrap().run(&c), 4);
    }
}
