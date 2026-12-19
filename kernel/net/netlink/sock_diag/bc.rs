//! INET_DIAG_REQ_BYTECODE: the filter `ss` compiles its expression to
//! (Linux inet_diag_bc_audit, inet_diag_bc_run)
//!
//! A program is a run of 4-byte operations, each with what it compares
//! after it; `yes` and `no` are the distances to the next operation.
//! Ending exactly at the end accepts the socket. `audit` proves that
//! every operation a run reaches is whole, so `run` cannot loop or
//! leave the program.

use super::{AF_INET, AF_INET6, InetDiagEntry};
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
                    let alen = match c[0] {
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
            S_COND => self.host(e.sport, e.saddr.to_be_bytes())?,
            D_COND => self.host(e.dport, e.daddr.to_be_bytes())?,
            DEV_COND => e.bound_if == self.word(0)?,
            MARK_COND => e.mark & self.word(1)? == self.word(0)?,
            _ => return None,
        })
    }

    /// Linux inet_diag_bc_run's INET_DIAG_BC_S_COND / D_COND on an
    /// AF_INET socket
    fn host(&self, port: u16, addr: [u8; 4]) -> Option<bool> {
        let (family, plen) = (self.arg.first()?, u32::from(*self.arg.get(1)?));
        let want = self.word(1)? as i32;
        if want != -1 && want != i32::from(port) {
            return Some(false);
        }
        if *family != 0 && *family != AF_INET {
            return Some(false);
        }
        if plen == 0 {
            return Some(true);
        }
        let mask = u32::MAX.checked_shl(32 - plen).unwrap_or(0);
        let cond = self.arg.get(HOSTCOND..HOSTCOND + 4)?;
        let cond = u32::from_be_bytes(cond.try_into().ok()?);
        Some((cond ^ u32::from_be_bytes(addr)) & mask == 0)
    }
}

/// Offset `at` begins an operation on the path of `yes` steps (Linux
/// valid_cc)
fn starts_op(bc: &[u8], at: usize) -> bool {
    let mut i = 0;
    while i < at {
        match Op::at(&bc[i..]) {
            Some(o) if o.yes >= OP && o.yes & 3 == 0 => i += o.yes,
            _ => return false,
        }
    }
    i == at
}

/// Check a program before it runs: EINVAL, and EPERM for a comparison
/// of marks without CAP_NET_ADMIN
pub(super) fn audit(bc: &[u8], net_admin: bool) -> Result<(), KernelError> {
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
        if min > left {
            return bad;
        }
        // Past the end by one operation rejects the socket
        let ok = |to: usize| to >= min && to <= left + OP && to & 3 == 0;
        if op.code != NOP && (!ok(op.no) || (op.no < left && !starts_op(bc, i + op.no))) {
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
    use crate::net::ipv4::Ipv4Addr;
    use alloc::vec::Vec;

    fn entry() -> InetDiagEntry<'static> {
        InetDiagEntry {
            sport: 80,
            dport: 4000,
            saddr: Ipv4Addr::from_be_bytes([10, 1, 2, 3]),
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
            alloc::vec![AF_INET, plen, 0, 0],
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
}
