//! Attribute policies (Linux struct nla_policy, lib/nlattr.c) and how
//! they are told to user space (net/netlink/policy.c)
//!
//! A request's attributes are all checked before any is used, in the
//! order they came, so the first bad one is the one reported.

use alloc::vec::Vec;

use super::ExtAck;
use super::attr::{NLA_F_NESTED, NLA_HDRLEN, NlBuf, align};
use crate::util::error::KernelError;

// How strict a parse is (Linux enum netlink_validation)
/// Bytes left after the last whole attribute are refused
const TRAILING: u8 = 1;
/// Types above the policy's are refused
const MAXTYPE: u8 = 2;
/// Types the policy does not have are refused
const UNSPEC: u8 = 4;
/// Numbers must have their exact length
const STRICT_ATTRS: u8 = 8;
/// NLA_F_NESTED must be on nests, and only there
const NESTED: u8 = 16;
/// nlmsg_parse_deprecated
pub const LIBERAL: u8 = 0;
/// nlmsg_parse_deprecated_strict
pub const DEPRECATED_STRICT: u8 = TRAILING | MAXTYPE;
/// nlmsg_parse
pub const STRICT: u8 = TRAILING | MAXTYPE | UNSPEC | STRICT_ATTRS | NESTED;

/// Nests within nests a check follows
const MAX_DEPTH: u32 = 10;

/// What an attribute holds (Linux NLA_*)
#[derive(Clone, Copy)]
pub enum Kind {
    /// No type, at least so many bytes; as the rest of a policy, one
    /// it does not know
    Unspec(u16),
    Reject,
    Flag,
    U8,
    U16,
    U32,
    U64,
    S32,
    Be16,
    Be32,
    /// At most so many bytes before the NUL (0: any)
    Str(u16),
    NulStr(u16),
    Binary(u16),
    Nested(Option<&'static Policy>),
}

/// A further check of the value
#[derive(Clone, Copy)]
pub enum Check {
    None,
    Range(i64, i64),
    Mask(u64),
}

/// The policy of one attribute
#[derive(Clone, Copy)]
pub struct Attr {
    kind: Kind,
    check: Check,
}

impl Attr {
    pub const fn new(kind: Kind) -> Self {
        Self {
            kind,
            check: Check::None,
        }
    }

    pub const fn range(kind: Kind, min: i64, max: i64) -> Self {
        Self {
            kind,
            check: Check::Range(min, max),
        }
    }

    pub const fn mask(kind: Kind, mask: u64) -> Self {
        Self {
            kind,
            check: Check::Mask(mask),
        }
    }
}

/// The attributes of a message or nest, by type
pub struct Policy {
    /// Types from this one on are always checked strictly (0: none)
    pub strict_from: u16,
    pub attrs: &'static [Attr],
}

impl Policy {
    pub const fn new(attrs: &'static [Attr]) -> Self {
        Self {
            strict_from: 0,
            attrs,
        }
    }

    /// The highest type (Linux maxtype)
    pub fn max(&self) -> u16 {
        self.attrs.len() as u16 - 1
    }
}

/// The table of a policy from the types it knows; N is the highest + 1
pub const fn table<const N: usize>(known: &[(u16, Kind)]) -> [Attr; N] {
    let mut t = [Attr::new(Kind::Unspec(0)); N];
    let mut i = 0;
    while i < known.len() {
        t[known[i].0 as usize] = Attr::new(known[i].1);
        i += 1;
    }
    t
}

/// `t` with the checks of `more` (types already in it or not)
pub const fn with<const N: usize>(mut t: [Attr; N], more: &[(u16, Attr)]) -> [Attr; N] {
    let mut i = 0;
    while i < more.len() {
        t[more[i].0 as usize] = more[i].1;
        i += 1;
    }
    t
}

// ============================================================================
// Checking
// ============================================================================

impl Kind {
    /// Bytes of a number
    fn size(self) -> Option<usize> {
        Some(match self {
            Kind::U8 => 1,
            Kind::U16 | Kind::Be16 => 2,
            Kind::U32 | Kind::S32 | Kind::Be32 => 4,
            Kind::U64 => 8,
            _ => return None,
        })
    }

    /// A number's value, its length checked
    fn value(self, b: &[u8]) -> Option<i128> {
        let b = b.get(..self.size()?)?;
        let mut v = [0u8; 8];
        v[..b.len()].copy_from_slice(b);
        Some(match self {
            Kind::S32 => i32::from_ne_bytes([b[0], b[1], b[2], b[3]]).into(),
            Kind::Be16 => u16::from_be_bytes([b[0], b[1]]).into(),
            Kind::Be32 => u32::from_be_bytes([b[0], b[1], b[2], b[3]]).into(),
            // The kernel's byte order is little-endian on both
            _ => u64::from_le_bytes(v).into(),
        })
    }
}

/// Linux validate_nla's checks by type: whether `b` holds `kind`
fn holds(kind: Kind, b: &[u8]) -> Result<(), KernelError> {
    let ok = match kind {
        Kind::Reject => return Err(KernelError::InvalidArgument),
        Kind::Unspec(min) => b.len() >= min.into(),
        Kind::Flag => b.is_empty(),
        Kind::Str(max) => str_ok(b, max),
        Kind::NulStr(max) => {
            let n = match max {
                0 => b.len(),
                m => b.len().min(usize::from(m) + 1),
            };
            if !b[..n].contains(&0) {
                return Err(KernelError::InvalidArgument);
            }
            str_ok(b, max)
        }
        Kind::Binary(max) => max == 0 || b.len() <= max.into(),
        Kind::Nested(_) => b.is_empty() || b.len() >= NLA_HDRLEN,
        _ => kind.size().is_none_or(|n| b.len() >= n),
    };
    if ok { Ok(()) } else { Err(KernelError::Range) }
}

fn str_ok(b: &[u8], max: u16) -> bool {
    let Some((last, head)) = b.split_last() else {
        return false;
    };
    let n = if *last == 0 { head.len() } else { b.len() };
    max == 0 || n <= max.into()
}

/// Check one attribute, `b` its payload and `nested` its NLA_F_NESTED
/// (Linux validate_nla)
fn check(
    pol: &'static Policy,
    ty: u16,
    nested: bool,
    b: &[u8],
    mut level: u8,
    ext: &ExtAck,
    depth: u32,
) -> Result<(), KernelError> {
    if pol.strict_from != 0 && ty >= pol.strict_from {
        level |= STRICT;
    }
    let pt = &pol.attrs[usize::from(ty)];
    let bad = |m, e| {
        ext.policy_msg(b, m, Some(pt));
        Err(e)
    };
    const E: KernelError = KernelError::InvalidArgument;
    if level & STRICT_ATTRS != 0 && pt.kind.size().is_some_and(|n| n != b.len()) {
        return bad("invalid attribute length", E);
    }
    if level & NESTED != 0 {
        match pt.kind {
            Kind::Nested(_) if !nested => return bad("NLA_F_NESTED is missing", E),
            Kind::Nested(_) | Kind::Unspec(_) => {}
            _ if nested => return bad("NLA_F_NESTED not expected", E),
            _ => {}
        }
    }
    if matches!(pt.kind, Kind::Unspec(_)) && level & UNSPEC != 0 {
        ext.attr_msg(b, "Unsupported attribute");
        return Err(E);
    }
    if let Err(e) = holds(pt.kind, b) {
        return bad("Attribute failed policy validation", e);
    }
    if let Kind::Nested(Some(p)) = pt.kind
        && !b.is_empty()
    {
        return walk(b, p, level, ext, depth + 1, &mut |_, _| {});
    }
    match (pt.check, pt.kind.value(b)) {
        (Check::Range(lo, hi), Some(v)) if v < lo.into() || v > hi.into() => {
            bad("integer out of range", KernelError::Range)
        }
        (Check::Mask(m), Some(v)) if v & !i128::from(m) != 0 => {
            ext.attr_msg(b, "reserved bit set");
            Err(E)
        }
        _ => Ok(()),
    }
}

/// Check the attributes in `b` and give each known one to `f` (Linux
/// __nla_validate_parse)
pub fn walk<'a>(
    mut b: &'a [u8],
    pol: &'static Policy,
    level: u8,
    ext: &ExtAck,
    depth: u32,
    f: &mut dyn FnMut(u16, &'a [u8]),
) -> Result<(), KernelError> {
    const E: KernelError = KernelError::InvalidArgument;
    if depth >= MAX_DEPTH {
        ext.msg("allowed policy recursion depth exceeded");
        return Err(E);
    }
    while let Some(h) = b.first_chunk::<NLA_HDRLEN>() {
        let len = usize::from(u16::from_ne_bytes([h[0], h[1]]));
        let raw = u16::from_ne_bytes([h[2], h[3]]);
        let ty = raw & super::attr::NLA_TYPE_MASK;
        let Some(p) = b.get(NLA_HDRLEN..len) else {
            break;
        };
        if ty == 0 || ty > pol.max() {
            if level & MAXTYPE != 0 {
                ext.attr_msg(p, "Unknown attribute type");
                return Err(E);
            }
        } else {
            check(pol, ty, raw & NLA_F_NESTED != 0, p, level, ext, depth)?;
            f(ty, p);
        }
        b = b.get(align(len)..).unwrap_or_default();
    }
    if !b.is_empty() {
        ext.msg("bytes leftover after parsing attributes");
        if level & TRAILING != 0 {
            return Err(E);
        }
    }
    Ok(())
}

// ============================================================================
// Telling user space
// ============================================================================

// NL_POLICY_TYPE_ATTR_*
const TYPE: u16 = 1;
const MIN_VALUE_S: u16 = 2;
const MAX_VALUE_S: u16 = 3;
const MIN_VALUE_U: u16 = 4;
const MAX_VALUE_U: u16 = 5;
const MAX_LENGTH: u16 = 7;
const POLICY_IDX: u16 = 8;
const POLICY_MAXTYPE: u16 = 9;
const MASK: u16 = 12;
const BYTE_ORDER: u16 = 13;
/// NL_POLICY_BYTE_ORDER_BIG_ENDIAN
const BIG_ENDIAN: u32 = 1;

impl Kind {
    /// NL_ATTR_TYPE_*; None: nothing to tell of it
    fn told(self) -> Option<u32> {
        Some(match self {
            Kind::Unspec(_) | Kind::Reject => return None,
            Kind::Flag => 1,
            Kind::U8 => 2,
            Kind::U16 | Kind::Be16 => 3,
            Kind::U32 | Kind::Be32 => 4,
            Kind::U64 => 5,
            Kind::S32 => 8,
            Kind::Binary(_) => 10,
            Kind::Str(_) => 11,
            Kind::NulStr(_) => 12,
            Kind::Nested(_) => 13,
        })
    }
}

/// One attribute's policy as nest `ty`; false if there is nothing to
/// tell (Linux __netlink_policy_dump_write_attr). `index` gives a
/// nested policy its number.
pub fn write_attr(
    nb: &mut NlBuf<'_>,
    pt: &Attr,
    ty: u16,
    index: &dyn Fn(&'static Policy) -> Option<u32>,
) -> Result<bool, KernelError> {
    let Some(told) = pt.kind.told() else {
        return Ok(false);
    };
    let nest = nb.nest_start(ty | NLA_F_NESTED)?;
    match pt.kind {
        Kind::Nested(Some(p)) => {
            if let Some(i) = index(p) {
                nb.put_u32(POLICY_IDX, i)?;
                nb.put_u32(POLICY_MAXTYPE, p.max().into())?;
            }
        }
        Kind::Str(n) | Kind::NulStr(n) | Kind::Binary(n) if n != 0 => {
            nb.put_u32(MAX_LENGTH, n.into())?;
        }
        k => {
            if matches!(k, Kind::Be16 | Kind::Be32) {
                nb.put_u32(BYTE_ORDER, BIG_ENDIAN)?;
            }
            if let Some(n) = k.size() {
                put_limits(nb, pt.check, n, matches!(k, Kind::S32))?;
            }
        }
    }
    nb.put_u32(TYPE, told)?;
    nb.nest_end(nest)?;
    Ok(true)
}

/// The values a number of `n` bytes may have
fn put_limits(nb: &mut NlBuf<'_>, c: Check, n: usize, signed: bool) -> Result<(), KernelError> {
    let (min, max, lo, hi) = if signed {
        let top = (1i64 << (8 * n - 1)) - 1;
        (MIN_VALUE_S, MAX_VALUE_S, -top - 1, top as u64)
    } else {
        (MIN_VALUE_U, MAX_VALUE_U, 0, u64::MAX >> (64 - 8 * n))
    };
    let (lo, hi) = match c {
        Check::Mask(m) => return nb.put(MASK, &m.to_ne_bytes()),
        Check::Range(a, b) => (a, b as u64),
        Check::None => (lo, hi),
    };
    nb.put(min, &lo.to_ne_bytes())?;
    nb.put(max, &hi.to_ne_bytes())
}

/// The policies a dump tells of, each with its number: those added and
/// every one nested in them (Linux struct netlink_policy_dump_state)
#[derive(Default)]
pub struct PolicyList {
    v: Vec<&'static Policy>,
    /// The next attribute to tell of
    policy: usize,
    attr: u16,
}

impl PolicyList {
    pub fn index(&self, p: &'static Policy) -> Option<u32> {
        let i = self.v.iter().position(|q| core::ptr::eq(*q, p))?;
        Some(i as u32)
    }

    fn push(&mut self, p: &'static Policy) -> Result<(), KernelError> {
        if self.index(p).is_none() {
            self.v
                .try_reserve(1)
                .map_err(|_| KernelError::OutOfMemory)?;
            self.v.push(p);
        }
        Ok(())
    }

    /// Linux netlink_policy_dump_add_policy
    pub fn add(&mut self, p: &'static Policy) -> Result<(), KernelError> {
        self.push(p)?;
        let mut i = 0;
        while let Some(p) = self.v.get(i) {
            for a in p.attrs {
                if let Kind::Nested(Some(n)) = a.kind {
                    self.push(n)?;
                }
            }
            i += 1;
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.v.is_empty()
    }

    /// The next attribute there is something to tell of: its policy's
    /// number, its type and policy
    fn next(&mut self) -> Option<(u16, u16, &'static Attr)> {
        while let Some(p) = self.v.get(self.policy) {
            if let Some(a) = p.attrs.get(usize::from(self.attr)) {
                if a.kind.told().is_some() {
                    return Some((self.policy as u16, self.attr, a));
                }
                self.attr += 1;
            } else {
                self.policy += 1;
                self.attr = 0;
            }
        }
        None
    }

    /// Nothing is left to tell
    pub fn finished(&mut self) -> bool {
        self.next().is_none()
    }

    /// Tell of the next attribute (Linux netlink_policy_dump_write); it
    /// stays the next if it does not fit
    pub fn write(&mut self, nb: &mut NlBuf<'_>) -> Result<(), KernelError> {
        let Some((pi, ty, a)) = self.next() else {
            return Ok(());
        };
        let nest = nb.nest_start(pi | NLA_F_NESTED)?;
        write_attr(nb, a, ty, &|p| self.index(p))?;
        nb.nest_end(nest)?;
        self.attr += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::netlink::attr::{Attrs, nlmsg_new};
    use KernelError::{InvalidArgument, Range};

    static INNER: Policy = Policy::new(&{ table::<3>(&[(1, Kind::U32), (2, Kind::NulStr(3))]) });
    static OUTER: Policy = Policy {
        strict_from: 7,
        attrs: &with::<9>(
            table(&[
                (1, Kind::U32),
                (2, Kind::Str(3)),
                (3, Kind::Nested(Some(&INNER))),
                (4, Kind::Reject),
                (5, Kind::Unspec(8)),
                (7, Kind::U16),
                (8, Kind::Flag),
            ]),
            &[(6, Attr::range(Kind::U8, 1, 9))],
        ),
    };

    fn at(ty: u16, b: &[u8]) -> Vec<u8> {
        let mut v = ((b.len() + 4) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&ty.to_ne_bytes());
        v.extend_from_slice(b);
        v.resize(align(v.len()), 0);
        v
    }

    fn run(b: &[u8], level: u8) -> (Result<(), KernelError>, Option<&'static str>) {
        let ext = ExtAck::default();
        let r = walk(b, &OUTER, level, &ext, 0, &mut |_, _| {});
        (r, ext.get_msg())
    }

    const FAILED: Option<&str> = Some("Attribute failed policy validation");

    #[test]
    fn kinds() {
        assert_eq!(run(&at(1, &[0; 4]), LIBERAL), (Ok(()), None));
        assert_eq!(run(&at(1, &[0; 3]), LIBERAL), (Err(Range), FAILED));
        assert_eq!(run(&at(2, b"abc\0"), LIBERAL).0, Ok(()));
        assert_eq!(run(&at(2, b"abcd"), LIBERAL).0, Err(Range));
        assert_eq!(run(&at(2, b""), LIBERAL).0, Err(Range));
        assert_eq!(run(&at(4, b""), LIBERAL).0, Err(InvalidArgument));
        assert_eq!(run(&at(5, &[0; 7]), LIBERAL).0, Err(Range));
        assert_eq!(run(&at(8, &[1]), LIBERAL).0, Err(Range));
        assert_eq!(
            run(&at(6, &[10]), LIBERAL),
            (Err(Range), Some("integer out of range"))
        );
    }

    /// The first bad attribute is the one reported
    #[test]
    fn first_bad() {
        let b = [at(4, b""), at(1, &[0])].concat();
        assert_eq!(run(&b, LIBERAL).0, Err(InvalidArgument));
        let b = [at(1, &[0]), at(4, b"")].concat();
        assert_eq!(run(&b, LIBERAL).0, Err(Range));
    }

    #[test]
    fn nests() {
        let b = at(3, &at(2, b"ab"));
        assert_eq!(run(&b, LIBERAL).0, Err(InvalidArgument));
        let b = at(3, &at(2, b"ab\0"));
        assert_eq!(run(&b, LIBERAL).0, Ok(()));
        assert_eq!(
            run(&b, STRICT),
            (Err(InvalidArgument), Some("NLA_F_NESTED is missing"))
        );
        assert_eq!(
            run(&at(3 | NLA_F_NESTED, &at(2, b"ab\0")), STRICT).0,
            Ok(())
        );
    }

    #[test]
    fn strictness() {
        let left = Some("bytes leftover after parsing attributes");
        assert_eq!(run(&[0; 3], LIBERAL), (Ok(()), left));
        assert_eq!(run(&[0; 3], STRICT), (Err(InvalidArgument), left));
        assert_eq!(run(&at(99, b""), LIBERAL).0, Ok(()));
        assert_eq!(run(&at(99, b""), DEPRECATED_STRICT).0, Err(InvalidArgument));
        assert_eq!(run(&at(1, &[0; 8]), LIBERAL).0, Ok(()));
        assert_eq!(run(&at(1, &[0; 8]), STRICT).0, Err(InvalidArgument));
        assert_eq!(run(&at(5, &[0; 8]), STRICT).0, Err(InvalidArgument));
        // From `strict_from` on always
        assert_eq!(run(&at(7, &[0; 4]), LIBERAL).0, Err(InvalidArgument));
    }

    /// Every attribute is told of once, nested policies by number
    #[test]
    fn telling() {
        let mut l = PolicyList::default();
        l.add(&OUTER).unwrap();
        assert_eq!(l.index(&INNER), Some(1));
        let mut seen = Vec::new();
        while !l.finished() {
            let mut v = nlmsg_new(256).unwrap();
            l.write(&mut NlBuf::new(&mut v, 256)).unwrap();
            let p = Attrs::parse(&v, 1).unwrap();
            let (i, b) = (0..2).find_map(|i| Some((i, p.get(i)?))).unwrap();
            let a = Attrs::parse(b, 8).unwrap();
            let (t, b) = (0..9).find_map(|t| Some((t, a.get(t)?))).unwrap();
            seen.push((i, t));
            let t = Attrs::parse(b, 13).unwrap();
            assert!(t.u32(TYPE).unwrap().is_some());
            if seen.last() == Some(&(0, 3)) {
                assert_eq!(t.u32(POLICY_IDX).unwrap(), Some(1));
                assert_eq!(t.u32(POLICY_MAXTYPE).unwrap(), Some(2));
            }
        }
        let want = [
            (0, 1),
            (0, 2),
            (0, 3),
            (0, 6),
            (0, 7),
            (0, 8),
            (1, 1),
            (1, 2),
        ];
        assert_eq!(seen, want);
    }
}
