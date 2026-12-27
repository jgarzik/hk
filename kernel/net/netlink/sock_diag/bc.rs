//! INET_DIAG_REQ_BYTECODE: the filter `ss` compiles its expression to
//! (Linux inet_diag_bc_audit, inet_diag_bc_run)
//!
//! A program is a run of 4-byte operations, each with what it compares
//! after it; `yes` and `no` are the distances to the next operation.
//! Ending exactly at the end accepts the socket. `audit` proves that
//! every operation a run reaches is whole, so `run` cannot loop or
//! leave the program.

use alloc::vec::Vec;

use super::{AF_INET, AF_INET6, InetDiagEntry};
use crate::net::uapi::IpAddr;
use crate::util::bitmap;
use crate::util::error::KernelError;

const NOP: u8 = 0;
const JMP: u8 = 1;
const S_GE: u8 = 2;
const S_LE: u8 = 3;
const D_GE: u8 = 4;
const D_LE: u8 = 5;
const AUTO: u8 = 6;
const S_COND: u8 = 7;
const D_COND: u8 = 8;
const DEV_COND: u8 = 9;
const MARK_COND: u8 = 10;
const S_EQ: u8 = 11;
const D_EQ: u8 = 12;

/// sizeof(struct inet_diag_bc_op): code, yes, no
const OP: usize = 4;
/// sizeof(struct inet_diag_hostcond) without the address: family,
/// prefix length, port
const HOSTCOND: usize = 8;

/// An operation and what follows it
struct Op<'a> {
    code: u8,
    yes: usize,
    no: usize,
    arg: &'a [u8],
}

impl<'a> Op<'a> {
    fn at(b: &'a [u8]) -> Option<Self> {
        let (&[code, yes, n0, n1], arg) = b.split_first_chunk::<OP>()?;
        Some(Self {
            code,
            yes: usize::from(yes),
            no: usize::from(u16::from_ne_bytes([n0, n1])),
            arg,
        })
    }

    fn word(&self, i: usize) -> Option<u32> {
        let b = self.arg.get(i * 4..i * 4 + 4)?;
        Some(u32::from_ne_bytes(b.try_into().ok()?))
    }

    /// The port of a comparison: the `no` of a second operation
    fn port(&self) -> Option<u16> {
        Op::at(self.arg).map(|o| o.no as u16)
    }

    /// Its length with its argument (Linux valid_hostcond,
    /// valid_devcond, valid_port_comparison, valid_markcond)
    fn min_len(&self, net_admin: bool) -> Result<usize, KernelError> {
        let bad = KernelError::InvalidArgument;
        Ok(OP
            + match self.code {
                NOP | JMP | AUTO => 0,
                S_GE | S_LE | D_GE | D_LE | S_EQ | D_EQ => OP,
                DEV_COND => 4,
                MARK_COND if !net_admin => return Err(KernelError::NotPermitted),
                MARK_COND => 8,
                S_COND | D_COND => {
                    let c = self.arg.get(..HOSTCOND).ok_or(bad)?;
                    let alen = match u16::from(c[0]) {
                        0 => 0,
                        AF_INET => 4,
                        AF_INET6 => 16,
                        _ => return Err(bad),
                    };
                    if usize::from(c[1]) > 8 * alen {
                        return Err(bad);
                    }
                    HOSTCOND + alen
                }
                _ => return Err(bad),
            })
    }

    /// Whether the socket passes it; None is an operation `audit`
    /// refuses
    fn eval(&self, e: &InetDiagEntry<'_>) -> Option<bool> {
        Some(match self.code {
            NOP => true,
            JMP => false,
            S_EQ => e.sport == self.port()?,
            S_GE => e.sport >= self.port()?,
            S_LE => e.sport <= self.port()?,
            D_EQ => e.dport == self.port()?,
            D_GE => e.dport >= self.port()?,
            D_LE => e.dport <= self.port()?,
            // Its port is not one bind() asked for
            AUTO => !e.full.as_ref().is_some_and(|f| f.inet.get().port_lock),
            S_COND => self.host(e.sport, e.saddr)?,
            D_COND => self.host(e.dport, e.daddr)?,
            DEV_COND => e.bound_if == self.word(0)?,
            MARK_COND => e.mark & self.word(1)? == self.word(0)?,
            _ => return None,
        })
    }

    /// Linux `inet_diag_bc_run`'s `INET_DIAG_BC_S_COND` / `D_COND` on an
    /// `AF_INET` or `AF_INET6` socket.
    fn host(&self, port: u16, addr: IpAddr) -> Option<bool> {
        let (family, plen) = (*self.arg.first()?, u32::from(*self.arg.get(1)?));
        let want = self.word(1)? as i32;
        if want != -1 && want != i32::from(port) {
            return Some(false);
        }
        let sock_family = addr.family().as_u8();
        if family != 0 && family != sock_family {
            return Some(false);
        }
        if plen == 0 {
            return Some(true);
        }
        match addr {
            IpAddr::V4(v4) => {
                let mask = u32::MAX.checked_shl(32 - plen).unwrap_or(0);
                let cond = self.arg.get(HOSTCOND..HOSTCOND + 4)?;
                let cond = u32::from_be_bytes(cond.try_into().ok()?);
                Some((cond ^ u32::from_be_bytes(v4.to_be_bytes())) & mask == 0)
            }
            IpAddr::V6(v6) => {
                let mask = u128::MAX.checked_shl(128 - plen).unwrap_or(0);
                let cond = self.arg.get(HOSTCOND..HOSTCOND + 16)?;
                let cond = u128::from_be_bytes(cond.try_into().ok()?);
                let a = u128::from_be_bytes(v6.octets());
                Some((cond ^ a) & mask == 0)
            }
        }
    }
}

/// The 4-byte words of a program that begin an operation on the path of
/// `yes` steps, up to the first that leads nowhere. Linux's valid_cc
/// walks that path for every jump; a program has 64 KiB at most, and
/// this walks it once.
struct Starts(Vec<u64>);

impl Starts {
    fn of(bc: &[u8]) -> Result<Self, KernelError> {
        let n = bc.len().div_ceil(OP * 64);
        let mut v = Vec::new();
        v.try_reserve_exact(n)
            .map_err(|_| KernelError::OutOfMemory)?;
        v.resize(n, 0);
        let mut i = 0;
        while i < bc.len() {
            bitmap::set_bit(&mut v, i / OP);
            match Op::at(&bc[i..]) {
                Some(o) if o.yes >= OP && o.yes & 3 == 0 => i += o.yes,
                _ => break,
            }
        }
        Ok(Self(v))
    }

    /// Offset `at`, a multiple of 4 in the program, is one
    fn has(&self, at: usize) -> bool {
        bitmap::test_bit(&self.0, at / OP)
    }
}

/// Check a program before it runs: EINVAL, and EPERM for a comparison
/// of marks without CAP_NET_ADMIN, whichever comes first
pub(super) fn audit(bc: &[u8], net_admin: bool) -> Result<(), KernelError> {
    let bad = Err(KernelError::InvalidArgument);
    if bc.len() < OP {
        return bad;
    }
    let starts = Starts::of(bc)?;
    let mut i = 0;
    while i < bc.len() {
        let left = bc.len() - i;
        let Some(op) = Op::at(&bc[i..]) else {
            return bad;
        };
        let min = op.min_len(net_admin)?;
        if min > left {
            return bad;
        }
        // Past the end by one operation rejects the socket
        let ok = |to: usize| to >= min && to <= left + OP && to & 3 == 0;
        if op.code != NOP && (!ok(op.no) || (op.no < left && !starts.has(i + op.no))) {
            return bad;
        }
        if !ok(op.yes) {
            return bad;
        }
        i += op.yes;
    }
    if i == bc.len() { Ok(()) } else { bad }
}

/// Whether an audited program accepts `e`
pub(super) fn run(bc: &[u8], e: &InetDiagEntry<'_>) -> bool {
    let mut i = 0;
    while i < bc.len() {
        let Some(op) = Op::at(&bc[i..]) else {
            return false;
        };
        let Some(yes) = op.eval(e) else {
            return false;
        };
        i += if yes { op.yes } else { op.no };
    }
    i == bc.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::inet::ipv4::Ipv4Addr;

    fn entry() -> InetDiagEntry<'static> {
        InetDiagEntry {
            sport: 80,
            dport: 4000,
            saddr: IpAddr::V4(Ipv4Addr::from_be_bytes([10, 1, 2, 3])),
            mark: 0x12,
            bound_if: 3,
            ..InetDiagEntry::default()
        }
    }

    fn op(code: u8, yes: u8, no: u16) -> Vec<u8> {
        let n = no.to_ne_bytes();
        alloc::vec![code, yes, n[0], n[1]]
    }

    /// `code` comparing with `port`; a mismatch leaves
    fn port(code: u8, port: u16) -> Vec<u8> {
        [op(code, 8, 12), op(NOP, 0, port)].concat()
    }

    fn host(plen: u8, port: i32, a: [u8; 4]) -> Vec<u8> {
        let p = port.to_ne_bytes();
        [
            op(S_COND, 16, 20),
            alloc::vec![AF_INET as u8, plen, 0, 0],
            p.to_vec(),
            a.to_vec(),
        ]
        .concat()
    }

    fn accepts(bc: &[u8]) -> bool {
        assert_eq!(audit(bc, true), Ok(()));
        run(bc, &entry())
    }

    #[test]
    fn ports() {
        assert!(accepts(&port(S_EQ, 80)));
        assert!(!accepts(&port(S_EQ, 81)));
        assert!(accepts(&port(S_GE, 80)));
        assert!(!accepts(&port(S_GE, 81)));
        assert!(accepts(&port(D_LE, 4000)));
        assert!(!accepts(&port(D_LE, 3999)));
    }

    #[test]
    fn hosts_and_prefixes() {
        assert!(accepts(&host(24, -1, [10, 1, 2, 99])));
        assert!(!accepts(&host(32, -1, [10, 1, 2, 99])));
        assert!(accepts(&host(32, 80, [10, 1, 2, 3])));
        assert!(!accepts(&host(0, 81, [0; 4])));

        // IPv6 host prefix matching
        let v6_addr = crate::net::inet6::ipv6::Ipv6Addr::from_bytes([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5,
        ]);
        let e6 = InetDiagEntry {
            sport: 443,
            saddr: IpAddr::V6(v6_addr),
            daddr: IpAddr::V6(crate::net::inet6::ipv6::Ipv6Addr::UNSPECIFIED),
            ..InetDiagEntry::default()
        };
        let host6 = |plen: u8, port: i32, a: [u8; 16]| {
            [
                op(S_COND, 28, 32),
                alloc::vec![AF_INET6 as u8, plen, 0, 0],
                port.to_ne_bytes().to_vec(),
                a.to_vec(),
            ]
            .concat()
        };
        let bc6_match = host6(
            64,
            -1,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 99],
        );
        let bc6_miss = host6(
            128,
            -1,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 99],
        );
        assert_eq!(audit(&bc6_match, true), Ok(()));
        assert!(run(&bc6_match, &e6));
        assert!(!run(&bc6_match, &entry()));
        assert_eq!(audit(&bc6_miss, true), Ok(()));
        assert!(!run(&bc6_miss, &e6));
    }

    /// "sport = :81 or sport = :80", as ss compiles it: a jump joins
    /// the branches
    #[test]
    fn either_of_two() {
        let first = [op(S_EQ, 8, 12), op(NOP, 0, 81), op(JMP, 4, 12)].concat();
        assert!(accepts(&[first, port(S_EQ, 80)].concat()));
    }

    #[test]
    fn device_and_mark() {
        let dev = |i: u32| [op(DEV_COND, 8, 12), i.to_ne_bytes().to_vec()].concat();
        assert!(accepts(&dev(3)));
        assert!(!accepts(&dev(4)));
        let mark = [
            op(MARK_COND, 12, 16),
            2u32.to_ne_bytes().to_vec(),
            0xfu32.to_ne_bytes().to_vec(),
        ]
        .concat();
        assert!(accepts(&mark));
        assert_eq!(audit(&mark, false), Err(KernelError::NotPermitted));
    }

    #[test]
    fn refused_programs() {
        let bad = Err(KernelError::InvalidArgument);
        // Too short, unknown, cut off in its argument
        assert_eq!(audit(&[0; 3], true), bad);
        assert_eq!(audit(&op(99, 4, 8), true), bad);
        assert_eq!(audit(&op(S_EQ, 8, 12), true), bad);
        // No progress, beyond the end, unaligned
        assert_eq!(audit(&op(NOP, 0, 0), true), bad);
        assert_eq!(audit(&op(JMP, 4, 12), true), bad);
        assert_eq!(audit(&op(JMP, 6, 4), true), bad);
        // A jump into an argument
        let into = [op(JMP, 4, 8), port(S_EQ, 80)].concat();
        assert_eq!(audit(&into, true), bad);
        // A prefix longer than the address
        assert_eq!(audit(&host(33, -1, [0; 4]), true), bad);
    }

    /// Linux valid_cc: the path of `yes` steps from the start meets `at`
    fn valid_cc(bc: &[u8], at: usize) -> bool {
        let mut i = 0;
        while i < at {
            match Op::at(&bc[i..]) {
                Some(o) if o.yes >= OP && o.yes & 3 == 0 => i += o.yes,
                _ => return false,
            }
        }
        i == at
    }

    /// `audit` as Linux has it, a walk for every jump
    fn plain_audit(bc: &[u8], net_admin: bool) -> Result<(), KernelError> {
        let bad = Err(KernelError::InvalidArgument);
        if bc.len() < OP {
            return bad;
        }
        let mut i = 0;
        while i < bc.len() {
            let left = bc.len() - i;
            let Some(op) = Op::at(&bc[i..]) else {
                return bad;
            };
            let min = op.min_len(net_admin)?;
            let ok = |to: usize| to >= min && to <= left + OP && to & 3 == 0;
            let lands = |to: usize| to >= left || valid_cc(bc, i + to);
            if min > left || op.code != NOP && !(ok(op.no) && lands(op.no)) || !ok(op.yes) {
                return bad;
            }
            i += op.yes;
        }
        if i == bc.len() { Ok(()) } else { bad }
    }

    fn same(bc: &[u8]) -> Result<(), KernelError> {
        for admin in [false, true] {
            assert_eq!(audit(bc, admin), plain_audit(bc, admin), "{bc:?}");
        }
        audit(bc, true)
    }

    /// Short programs of every kind, most of them broken somewhere
    #[test]
    fn audits_agree() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 32) % n
        };
        let (mut good, mut marks) = (0, 0);
        for _ in 0..20_000 {
            let mut bc = Vec::new();
            for _ in 0..=rnd(8) {
                let no = 4 * rnd(12) as u16;
                bc.extend(match rnd(16) {
                    0..4 => op(NOP, 4, no),
                    4..8 => op(JMP, 4, no),
                    8..10 => [op(S_EQ, 8, no), op(NOP, 0, 80)].concat(),
                    10..12 => [op(DEV_COND, 8, no), op(0, 0, 3)].concat(),
                    12 => [op(MARK_COND, 12, no), op(0, 0, 1), op(0, 0, 1)].concat(),
                    13 => op(NOP, 4 * rnd(4) as u8, no),
                    14 => op(JMP, rnd(16) as u8, rnd(48) as u16),
                    _ => op(rnd(15) as u8, 4, no),
                });
            }
            bc.truncate(bc.len() - rnd(16).saturating_sub(12) as usize);
            good += u32::from(same(&bc).is_ok());
            marks += u32::from(audit(&bc, false) == Err(KernelError::NotPermitted));
        }
        assert!(good > 500 && marks > 500, "{good} {marks}");
    }

    /// The longest program an attribute holds: jumps all over it, then
    /// one into an argument at its end, then an end that is cut off
    #[test]
    fn audits_agree_on_64k() {
        const WORDS: usize = 16382;
        let jump = |i: usize| op(JMP, 4, (4 * (WORDS - 2 - i)).max(4) as u16);
        // Few jumps, for the plain audit's sake
        let mut bc: Vec<u8> = (0..WORDS - 2)
            .flat_map(|i| if i % 512 == 0 { jump(i) } else { op(NOP, 4, 0) })
            .collect();
        bc.extend(port(S_EQ, 80));
        bc[4 * (WORDS - 2) + 2..][..2].copy_from_slice(&8u16.to_ne_bytes());
        assert_eq!((bc.len(), same(&bc)), (4 * WORDS, Ok(())));
        let bad = Err(KernelError::InvalidArgument);
        let into = 4 * (WORDS - 1 - 512) as u16;
        bc[4 * 512 + 2..][..2].copy_from_slice(&into.to_ne_bytes());
        assert_eq!(same(&bc), bad);
        bc[4 * 512 + 2..][..2].copy_from_slice(&4u16.to_ne_bytes());
        assert_eq!(same(&bc), Ok(()));
        bc.truncate(bc.len() - 4);
        assert_eq!(same(&bc), bad);

        // Every operation a jump, to the end: what took the time
        let all: Vec<u8> = (0..WORDS - 2).flat_map(jump).collect();
        let all = [all, port(S_EQ, 80)].concat();
        assert_eq!(audit(&all, true), Ok(()));
    }
}
