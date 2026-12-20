//! An skb's bytes: a linear head, then page fragments (Linux skb->head /
//! data / tail / end and skb_shinfo)
//!
//! ```text
//!  head block                       frags
//! +----------+-------------+------+ +--------+--------+-----
//! | headroom | linear data | room | | frag 0 | frag 1 | ...
//! +----------+-------------+------+ +--------+--------+-----
//!            ^data         ^tail
//!            |<- headlen ->|        |<--- data_len --->|
//! ```
//!
//! ## Ownership
//!
//! Head and fragment list are counted apart, each by its `Arc`. Linux
//! keeps both counts in one word (skb_shinfo dataref, its upper half the
//! payload-only holders), which can overflow from one half into the
//! other; two counts cannot.
//!
//! - A clone (`share`) takes a reference on both.
//! - A transmit copy (`share_frags`, Linux pskb_copy) has a head of its
//!   own for the headers and shares the fragment list.
//! - Whoever writes the head or changes the list must be its only
//!   holder: `Arc::get_mut` proves it. Otherwise the writer first gets
//!   its own (`cow_head`, `frags_mut`), or the call fails. Moving `data`
//!   or `tail` writes nothing: each holder has its own.
//! - A fragment's bytes are never written (`mm::page_frag`).
//!
//! ## Memory for devices
//!
//! Counted heads and all fragments are [`Block`]s, physically contiguous
//! by construction: a driver may map them. A message (`from_vec`, netlink
//! and AF_UNIX only) keeps the Vec it was built in, perhaps vmalloc
//! memory, as its head (Linux netlink_alloc_large_skb): it is never sent
//! on a device, a clone copies it, and it never becomes a fragment.
//!
//! ## The whole packet
//!
//! `head` is the linear part only. Nothing here returns "the data" of a
//! paged skb as one slice: a [`View`] walks all of it, `may_pull` brings
//! the first bytes into the head.
//!
//! ## Header marks
//!
//! The offsets of the MAC and network headers live here, because the
//! operations that give the skb another head must move them with it, and
//! the ones that cut the head must drop a mark past its end.

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::mm::page_alloc::Gfp;
use crate::mm::page_frag::{Block, Frag};
use crate::util::kalloc::{try_arc_gfp, with_gfp};
use crate::util::kmem::try_to_vec;

/// Most fragments of an skb (Linux MAX_SKB_FRAGS)
pub const MAX_SKB_FRAGS: usize = 17;
/// Spare room a head gets when a pull makes it grow (Linux
/// __pskb_pull_tail)
const PULL_SLACK: usize = 128;

/// A fragment list
///
/// # Invariants
/// The first `n` slots are Some and not empty, the others None.
#[derive(Clone, Default)]
pub struct Frags {
    v: [Option<Frag>; MAX_SKB_FRAGS],
    n: usize,
}

impl Frags {
    pub fn iter(&self) -> impl Iterator<Item = &Frag> {
        self.v[..self.n].iter().flatten()
    }

    /// The `n` bytes from `off` on, by reference
    fn range(&self, mut off: usize, mut n: usize) -> Self {
        let mut r = Self::default();
        for f in self.iter() {
            if off >= f.len() {
                off -= f.len();
                continue;
            }
            if n == 0 {
                break;
            }
            let mut g = f.clone();
            g.advance(off);
            g.truncate(n);
            off = 0;
            n -= g.len();
            // No join: at most as many as here
            r.v[r.n] = Some(g);
            r.n += 1;
        }
        r
    }

    /// Append `f`, into the last one if it continues it; handed back
    /// when the list is full
    fn push(&mut self, f: Frag) -> Result<(), Frag> {
        if f.is_empty() {
            return Ok(());
        }
        let f = match self.n.checked_sub(1).and_then(|i| self.v[i].as_mut()) {
            Some(last) => match last.join(f) {
                Ok(()) => return Ok(()),
                Err(f) => f,
            },
            None => f,
        };
        match self.v.get_mut(self.n) {
            Some(slot) => {
                *slot = Some(f);
                self.n += 1;
                Ok(())
            }
            None => Err(f),
        }
    }

    /// Drop the first `n` bytes (Linux __pskb_trim_head)
    fn eat(&mut self, mut n: usize) {
        let mut k = 0;
        for i in 0..self.n {
            let Some(mut f) = self.v[i].take() else {
                continue;
            };
            let gone = n.min(f.len());
            f.advance(gone);
            n -= gone;
            if !f.is_empty() {
                self.v[k] = Some(f);
                k += 1;
            }
        }
        self.n = k;
    }

    /// Keep the first `at` bytes; the rest (Linux skb_split_no_header)
    fn cut(&mut self, at: usize) -> Self {
        let (mut rest, mut pos, mut keep) = (Self::default(), 0, 0);
        for i in 0..self.n {
            let Some(mut f) = self.v[i].take() else {
                continue;
            };
            let len = f.len();
            if pos + len > at {
                let mut r = f.clone();
                r.advance(at.saturating_sub(pos));
                // No join: at most as many as here
                rest.v[rest.n] = Some(r);
                rest.n += 1;
                f.truncate(at.saturating_sub(pos));
            }
            if !f.is_empty() {
                self.v[keep] = Some(f);
                keep += 1;
            }
            pos += len;
        }
        self.n = keep;
        rest
    }
}

/// A packet's bytes to read, or a range of them: linear ones, then
/// fragments (Linux skb_header_pointer and skb_copy_bits on an skb)
///
/// # Invariants
/// `off + len` is at most the bytes of `head` and `frags`.
#[derive(Clone, Copy, Default)]
pub struct View<'a> {
    head: &'a [u8],
    frags: Option<&'a Frags>,
    off: usize,
    len: usize,
}

impl<'a> From<&'a [u8]> for View<'a> {
    fn from(head: &'a [u8]) -> Self {
        Self {
            head,
            frags: None,
            off: 0,
            len: head.len(),
        }
    }
}

impl<'a> View<'a> {
    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The range from `n` on (empty past the end)
    pub fn skip(self, n: usize) -> Self {
        let n = n.min(self.len);
        Self {
            off: self.off + n,
            len: self.len - n,
            ..self
        }
    }

    /// The first `n` bytes of the range, or all of it
    pub fn first(self, n: usize) -> Self {
        Self {
            len: self.len.min(n),
            ..self
        }
    }

    /// The linear part of the range
    pub fn head(&self) -> &'a [u8] {
        let h = &self.head[self.off.min(self.head.len())..];
        &h[..h.len().min(self.len)]
    }

    /// The bytes, piece by piece in order
    pub fn pieces(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let (mut skip, mut left) = (self.off, self.len);
        let frags = self.frags.into_iter().flat_map(Frags::iter);
        core::iter::once(self.head)
            .chain(frags.map(Frag::data))
            .filter_map(move |d| {
                let at = skip.min(d.len());
                skip -= at;
                let n = (d.len() - at).min(left);
                left -= n;
                (n != 0).then(|| &d[at..at + n])
            })
    }

    /// Copy the bytes at `off` to `to` (Linux skb_copy_bits); false,
    /// and `to` unchanged, if there are fewer
    #[must_use]
    pub fn copy_bits(&self, off: usize, to: &mut [u8]) -> bool {
        if off.checked_add(to.len()).is_none_or(|e| e > self.len) {
            return false;
        }
        let mut at = 0;
        for d in self.skip(off).first(to.len()).pieces() {
            to[at..at + d.len()].copy_from_slice(d);
            at += d.len();
        }
        true
    }

    /// The `N` bytes at `off`, None past the end
    pub fn bytes<const N: usize>(&self, off: usize) -> Option<[u8; N]> {
        let mut b = [0; N];
        self.copy_bits(off, &mut b).then_some(b)
    }

    /// The big-endian 16 bits at `off`
    pub fn be16(&self, off: usize) -> Option<u16> {
        self.bytes(off).map(u16::from_be_bytes)
    }
}

/// Who holds a head block
enum Head {
    /// This skb alone, uncounted: an adopted message, not for a device
    Own(Vec<u8>),
    /// Counted, perhaps shared
    Arc(Arc<Block>),
}

impl Head {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Own(v) => v,
            Self::Arc(b) => b.bytes(),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Own(b) => b.len(),
            Self::Arc(b) => b.len(),
        }
    }

    fn capacity(&self) -> usize {
        match self {
            Self::Own(b) => b.capacity(),
            Self::Arc(b) => b.len(),
        }
    }

    fn shared(&self) -> bool {
        matches!(self, Self::Arc(b) if Arc::strong_count(b) != 1)
    }

    /// All of it to write; None while shared
    fn get_mut(&mut self) -> Option<&mut [u8]> {
        match self {
            Self::Own(v) => Some(v),
            Self::Arc(b) => Arc::get_mut(b).map(Block::bytes_mut),
        }
    }
}

/// The bytes of an skb
///
/// # Invariants
/// `data <= tail <= head.len()`; `data_len` is the sum of the
/// fragments' lengths, and `frags` is None when it is 0; `mac`, `nh` and
/// `csum` are at most `tail`.
pub struct SkbData {
    head: Head,
    data: usize,
    tail: usize,
    /// Start of the MAC header in the head, if marked
    mac: Option<usize>,
    /// Start of the network header in the head, if marked
    nh: Option<usize>,
    /// Where a checksum left to the device starts (Linux csum_start:
    /// the transport header), if marked
    csum: Option<usize>,
    frags: Option<Arc<Frags>>,
    data_len: usize,
}

impl Default for SkbData {
    fn default() -> Self {
        Self::from_vec(Vec::new())
    }
}

impl SkbData {
    pub fn alloc(headroom: usize, room: usize, gfp: Gfp) -> Option<Self> {
        let head = Head::Arc(Block::new(headroom.checked_add(room)?, gfp)?);
        Some(Self::of(head, headroom, headroom))
    }

    /// `v` as the linear data, taken over without a copy: a message that
    /// goes to a socket, never to a device
    pub fn from_vec(v: Vec<u8>) -> Self {
        let n = v.len();
        Self::of(Head::Own(v), 0, n)
    }

    fn of(head: Head, data: usize, tail: usize) -> Self {
        Self {
            head,
            data,
            tail,
            mac: None,
            nh: None,
            csum: None,
            frags: None,
            data_len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.tail - self.data + self.data_len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Bytes in the head (Linux skb_headlen)
    pub fn headlen(&self) -> usize {
        self.tail - self.data
    }

    /// Bytes in fragments (Linux skb->data_len)
    pub fn data_len(&self) -> usize {
        self.data_len
    }

    pub fn nr_frags(&self) -> usize {
        self.frags.as_ref().map_or(0, |f| f.n)
    }

    pub fn frags(&self) -> impl Iterator<Item = &Frag> {
        self.frags.iter().flat_map(|f| f.iter())
    }

    pub fn headroom(&self) -> usize {
        self.data
    }

    /// Room to append to the head: none before fragments (Linux
    /// skb_tailroom)
    pub fn tailroom(&self) -> usize {
        if self.data_len != 0 {
            0
        } else {
            self.head.len() - self.tail
        }
    }

    /// Someone else holds the head (Linux skb_header_cloned)
    pub fn head_shared(&self) -> bool {
        self.head.shared()
    }

    /// Bytes of memory the head block takes
    pub fn capacity(&self) -> usize {
        self.head.capacity()
    }

    /// The packet from head offset `from` on
    fn view_at(&self, from: usize) -> View<'_> {
        let head = self.linear(from, self.tail);
        View {
            head,
            frags: self.frags.as_deref(),
            off: 0,
            len: head.len() + self.data_len,
        }
    }

    /// The packet
    pub fn view(&self) -> View<'_> {
        self.view_at(self.data)
    }

    /// The data starts at the MAC header
    pub fn mark_mac(&mut self) {
        self.mac = Some(self.data);
    }

    /// The data starts at the network header
    pub fn mark_network(&mut self) {
        self.nh = Some(self.data);
    }

    pub fn clear_marks(&mut self) {
        self.mac = None;
        self.nh = None;
    }

    /// The checksum starts `at` bytes into the linear part; unmarked
    /// past its end
    pub fn mark_csum(&mut self, at: usize) {
        self.csum = (at <= self.headlen()).then_some(self.data + at);
    }

    /// The checksum's start from the data's (Linux
    /// skb_checksum_start_offset); None if unmarked or before it
    pub fn csum_offset(&self) -> Option<usize> {
        self.csum?.checked_sub(self.data)
    }

    /// The checksum's start from the MAC header, or from the data if
    /// there is none
    pub fn csum_from_mac(&self) -> Option<usize> {
        self.csum?.checked_sub(self.mac.unwrap_or(self.data))
    }

    /// The packet from its MAC header, if marked
    pub fn mac_view(&self) -> Option<View<'_>> {
        Some(self.view_at(self.mac?))
    }

    /// The packet from its network header, if marked
    pub fn network_view(&self) -> Option<View<'_>> {
        Some(self.view_at(self.nh?))
    }

    /// How far the data is past the network header; None if unmarked or
    /// the data starts before it
    pub fn network_offset(&self) -> Option<usize> {
        self.data.checked_sub(self.nh?)
    }

    /// Bytes of the head from the network header to its end
    pub fn network_headlen(&self) -> Option<usize> {
        Some(self.tail - self.nh?)
    }

    /// Marks past the head's end go
    fn settle_marks(&mut self) {
        let tail = self.tail;
        self.mac = self.mac.filter(|&m| m <= tail);
        self.nh = self.nh.filter(|&n| n <= tail);
        self.csum = self.csum.filter(|&c| c <= tail);
    }

    /// The linear part
    pub fn head(&self) -> &[u8] {
        self.linear(self.data, self.tail)
    }

    /// [from, to) of the head block (within `tail`)
    fn linear(&self, from: usize, to: usize) -> &[u8] {
        self.head
            .bytes()
            .get(from..to.min(self.tail))
            .unwrap_or(&[])
    }

    /// The linear part to write; None while the head is shared
    pub fn head_mut(&mut self) -> Option<&mut [u8]> {
        let (a, b) = (self.data, self.tail);
        self.head.get_mut()?.get_mut(a..b)
    }

    /// A head of our own with at least `headroom` before and `room`
    /// after the linear data (Linux pskb_expand_head); false without
    /// memory (unchanged)
    pub fn expand_head(&mut self, headroom: usize, room: usize, gfp: Gfp) -> bool {
        let n = self.headlen();
        let Some(size) = headroom.checked_add(n).and_then(|s| s.checked_add(room)) else {
            return false;
        };
        let Some(mut b) = Block::new(size, gfp) else {
            return false;
        };
        let Some(new) = Arc::get_mut(&mut b).map(Block::bytes_mut) else {
            return false;
        };
        // The bytes before `data` too, as far as they fit: pulled
        // headers that marks point at
        let from = self.data - headroom.min(self.data);
        let at = headroom - (self.data - from);
        new[at..headroom + n].copy_from_slice(&self.head.bytes()[from..self.tail]);
        let moved = |m: Option<usize>| m?.checked_sub(from).map(|m| m + at);
        self.mac = moved(self.mac);
        self.nh = moved(self.nh);
        self.csum = moved(self.csum);
        self.head = Head::Arc(b);
        self.data = headroom;
        self.tail = headroom + n;
        true
    }

    /// A head of our own with `headroom` before the data (Linux
    /// skb_cow_head); the old offsets stay if it fits already
    pub fn cow_head(&mut self, headroom: usize, gfp: Gfp) -> bool {
        if !self.head_shared() && self.headroom() >= headroom {
            return true;
        }
        let room = self.head.len() - self.tail;
        self.expand_head(headroom.max(self.data), room, gfp)
    }

    /// `n` more bytes before the data, to write (Linux skb_cow_head +
    /// skb_push): a shared head is copied first (GFP_ATOMIC), so no
    /// other holder sees them. None without headroom or memory
    pub fn push(&mut self, n: usize) -> Option<&mut [u8]> {
        let at = self.data.checked_sub(n)?;
        if self.head_shared() && !self.cow_head(n, Gfp::ATOMIC) {
            return None;
        }
        let end = self.data;
        let b = self.head.get_mut()?;
        self.data = at;
        b.get_mut(at..end)
    }

    /// Move the data back over `n` bytes pulled before, which stay as
    /// they are (Linux skb_push to read a header again): a shared head
    /// stays shared. None if fewer were before the data
    pub fn unpull(&mut self, n: usize) -> Option<()> {
        self.data = self.data.checked_sub(n)?;
        Some(())
    }

    /// `n` more bytes at the end of the linear data, to write; None
    /// without tailroom, with fragments or a shared head
    pub fn put(&mut self, n: usize) -> Option<&mut [u8]> {
        if self.tailroom() < n {
            return None;
        }
        let at = self.tail;
        let b = self.head.get_mut()?;
        self.tail += n;
        b.get_mut(at..at + n)
    }

    /// Take `n` bytes off the front of the head; None if it has fewer
    /// (`may_pull` first)
    pub fn pull(&mut self, n: usize) -> Option<&[u8]> {
        if self.headlen() < n {
            return None;
        }
        self.data += n;
        Some(self.linear(self.data - n, self.data))
    }

    /// The fragment list to change, ours alone (Linux skb_unclone for
    /// the frags): None without memory
    fn frags_mut(&mut self, gfp: Gfp) -> Option<&mut Frags> {
        let a = match self.frags.take() {
            None => try_arc_gfp(Frags::default(), gfp).ok()?,
            Some(a) if Arc::strong_count(&a) == 1 => a,
            Some(a) => match try_arc_gfp(Frags::clone(&a), gfp) {
                Ok(own) => own,
                Err(_) => {
                    self.frags = Some(a);
                    return None;
                }
            },
        };
        Arc::get_mut(self.frags.insert(a))
    }

    /// INVARIANT: no empty list is kept
    fn settle(&mut self) {
        if self.data_len == 0 {
            self.frags = None;
        }
    }

    /// Append `f` (Linux skb_fill_page_desc, or growing the last one);
    /// handed back when the list is full or cannot be had
    pub fn add_frag(&mut self, f: Frag, gfp: Gfp) -> Result<(), Frag> {
        let n = f.len();
        let Some(l) = self.frags_mut(gfp) else {
            return Err(f);
        };
        let r = l.push(f);
        if r.is_ok() {
            self.data_len += n;
        }
        self.settle();
        r
    }

    /// The first `n` bytes are in the head, moved there from the
    /// fragments if need be (Linux pskb_may_pull, __pskb_pull_tail,
    /// always GFP_ATOMIC); false if there are fewer or without memory
    #[must_use]
    pub fn may_pull(&mut self, n: usize) -> bool {
        if n <= self.headlen() {
            return true;
        }
        if n > self.len() {
            return false;
        }
        let more = n - self.headlen();
        let gfp = Gfp::ATOMIC;
        // The list first: nothing changes if it cannot be had
        if self.frags_mut(gfp).is_none() {
            return false;
        }
        let room = self.head.len() - self.tail;
        if self.head_shared() || room < more {
            let slack = if room < more { PULL_SLACK } else { room - more };
            if !self.expand_head(self.data, more + slack, gfp) {
                return false;
            }
        }
        let at = self.tail;
        let (Some(b), Some(l)) = (
            self.head.get_mut(),
            self.frags.as_mut().and_then(Arc::get_mut),
        ) else {
            return false;
        };
        let mut to = &mut b[at..at + more];
        for f in l.iter() {
            let k = to.len().min(f.len());
            let (a, rest) = to.split_at_mut(k);
            a.copy_from_slice(&f.data()[..k]);
            to = rest;
        }
        l.eat(more);
        self.tail += more;
        self.data_len -= more;
        self.settle();
        true
    }

    /// All of it in the head (Linux skb_linearize)
    #[must_use]
    pub fn linearize(&mut self) -> bool {
        self.may_pull(self.len())
    }

    /// Keep the first `len` bytes (Linux pskb_trim); false without
    /// memory (unchanged). The head is only cut, never written, so a
    /// shared one stays shared
    #[must_use]
    pub fn trim_to(&mut self, len: usize, gfp: Gfp) -> bool {
        if len >= self.len() {
            return true;
        }
        let hl = self.headlen();
        if len <= hl {
            self.frags = None;
            self.data_len = 0;
            self.tail = self.data + len;
            self.settle_marks();
            return true;
        }
        let Some(l) = self.frags_mut(gfp) else {
            return false;
        };
        drop(l.cut(len - hl));
        self.data_len = len - hl;
        true
    }

    /// Drop the first `n` bytes, head first (Linux pskb_pull,
    /// tcp_trim_head); false if there are fewer or without memory
    #[must_use]
    pub fn eat(&mut self, n: usize, gfp: Gfp) -> bool {
        let hl = self.headlen();
        if n <= hl {
            self.data += n;
            return true;
        }
        if n > self.len() {
            return false;
        }
        let Some(l) = self.frags_mut(gfp) else {
            return false;
        };
        l.eat(n - hl);
        self.data_len -= n - hl;
        self.data = self.tail;
        self.settle();
        true
    }

    /// Move what follows the first `at` bytes to `to`, which is empty
    /// (Linux skb_split): head bytes are copied into its room, fragments
    /// move; false without room or memory (both unchanged)
    #[must_use]
    pub fn split(&mut self, to: &mut Self, at: usize, gfp: Gfp) -> bool {
        if at > self.len() || !to.is_empty() {
            return false;
        }
        let hl = self.headlen();
        let moved = hl.saturating_sub(at);
        if self.data_len != 0 && self.frags_mut(gfp).is_none() {
            return false;
        }
        let rest = if self.data_len == 0 {
            None
        } else {
            let Ok(a) = try_arc_gfp(Frags::default(), gfp) else {
                return false;
            };
            Some(a)
        };
        if moved != 0 {
            match to.put(moved) {
                Some(d) => d.copy_from_slice(&self.head()[at..]),
                None => return false,
            }
            self.tail -= moved;
            self.settle_marks();
        }
        if let (Some(mut a), Some(l)) = (rest, self.frags.as_mut().and_then(Arc::get_mut)) {
            let keep = at.saturating_sub(hl);
            if let Some(r) = Arc::get_mut(&mut a) {
                *r = l.cut(keep);
            }
            to.data_len = self.data_len - keep;
            to.frags = Some(a);
            self.data_len = keep;
            to.settle();
            self.settle();
        }
        true
    }

    /// Move the first `n` bytes of `from` to our end by reference (Linux
    /// skb_shift): only whole from fragments; false if `from` has linear
    /// data or fewer bytes, our list would overflow, or without memory
    /// (both unchanged)
    #[must_use]
    pub fn shift(&mut self, from: &mut Self, n: usize, gfp: Gfp) -> bool {
        if from.headlen() != 0 || n > from.data_len {
            return false;
        }
        if n == 0 {
            return true;
        }
        let Some(src) = from.frags.clone() else {
            return false;
        };
        let mut list = self
            .frags
            .as_ref()
            .map_or_else(Frags::default, |f| Frags::clone(f));
        let mut left = n;
        for f in src.iter() {
            if left == 0 {
                break;
            }
            let mut f = f.clone();
            f.truncate(left);
            left -= f.len();
            if list.push(f).is_err() {
                return false;
            }
        }
        drop(src);
        let Ok(list) = try_arc_gfp(list, gfp) else {
            return false;
        };
        let Some(l) = from.frags_mut(gfp) else {
            return false;
        };
        l.eat(n);
        from.data_len -= n;
        from.settle();
        self.frags = Some(list);
        self.data_len += n;
        true
    }

    /// The head may become a fragment: counted, and this skb's alone
    fn countable(&self) -> bool {
        matches!(&self.head, Head::Arc(b) if Arc::strong_count(b) == 1)
    }

    /// Append all of `from` (Linux skb_try_coalesce): copied when it
    /// fits our tailroom, else its head and fragments join ours by
    /// reference. Refused, `from` handed back, when our head is shared,
    /// `from`'s is or is a message's, the fragments would be too many or
    /// without memory. Returns
    /// whether `from`'s memory moved here
    pub fn try_coalesce(&mut self, from: Self, gfp: Gfp) -> Result<bool, Self> {
        if self.head_shared() {
            return Err(from);
        }
        let n = from.len();
        if n <= self.tailroom() {
            if let Some(d) = self.put(n) {
                let all = from.view().copy_bits(0, d);
                debug_assert!(all, "skb: short copy in try_coalesce");
            }
            return Ok(false);
        }
        let hl = from.headlen();
        if self.nr_frags() + from.nr_frags() + usize::from(hl != 0) > MAX_SKB_FRAGS
            || (hl != 0 && !from.countable())
            || self.frags_mut(gfp).is_none()
        {
            return Err(from);
        }
        let Some(l) = self.frags.as_mut().and_then(Arc::get_mut) else {
            return Err(from);
        };
        let Self {
            head, data, frags, ..
        } = from;
        // Room was checked and the head is `from`'s alone: nothing is
        // refused from here on
        let head = match head {
            Head::Arc(b) if hl != 0 => Frag::of_block(b, data, hl),
            _ => None,
        };
        let mut got = 0;
        for f in head
            .into_iter()
            .chain(frags.iter().flat_map(|f| f.iter()).cloned())
        {
            let k = f.len();
            if l.push(f).is_ok() {
                got += k;
            }
        }
        debug_assert_eq!(got, n, "skb: bytes lost in try_coalesce");
        self.data_len += got;
        Ok(true)
    }

    /// A clone: the same head and fragments (Linux skb_clone); None
    /// without memory, which only an adopted message needs (copied)
    pub fn share(&self, gfp: Gfp) -> Option<Self> {
        let head = match &self.head {
            Head::Arc(b) => Head::Arc(Arc::clone(b)),
            Head::Own(v) => Head::Own(with_gfp(gfp, || try_to_vec(v).ok())?),
        };
        Some(Self {
            head,
            frags: self.frags.clone(),
            ..*self
        })
    }

    /// A copy with its own head, `headroom` before the linear data, and
    /// the same fragments (Linux __pskb_copy)
    pub fn share_frags(&self, headroom: usize, gfp: Gfp) -> Option<Self> {
        let mut c = Self::alloc(headroom, self.headlen(), gfp)?;
        c.put(self.headlen())?.copy_from_slice(self.head());
        c.frags = self.frags.clone();
        c.data_len = self.data_len;
        Some(c)
    }

    /// A packet of `hdr` and the `n` bytes from `off` on, behind
    /// `headroom` bytes: linear bytes are copied, fragments shared if
    /// `sg`, else copied too (Linux one turn of skb_segment); None
    /// without memory or past the end
    pub fn segment(
        &self,
        headroom: usize,
        hdr: &[u8],
        off: usize,
        n: usize,
        sg: bool,
        gfp: Gfp,
    ) -> Option<Self> {
        if off.checked_add(n)? > self.len() {
            return None;
        }
        let hl = self.headlen();
        let lin = if sg { n.min(hl.saturating_sub(off)) } else { n };
        let mut s = Self::alloc(headroom, hdr.len() + lin, gfp)?;
        s.put(hdr.len())?.copy_from_slice(hdr);
        if lin != 0 && !self.view().copy_bits(off, s.put(lin)?) {
            return None;
        }
        if let (true, Some(f)) = (lin < n, self.frags.as_ref()) {
            let r = f.range((off + lin).saturating_sub(hl), n - lin);
            s.frags = Some(try_arc_gfp(r, gfp).ok()?);
            s.data_len = n - lin;
        }
        Some(s)
    }
}

/// Boot-time check that only a message's bytes may lie in vmalloc
/// memory: a block larger than any contiguous one, for which the heap
/// turns to vmalloc at once, as it does for a smaller one when memory is
/// fragmented, is refused to a head. The size stands in for the
/// fragmentation, which cannot be had at will.
pub fn selftest() -> bool {
    use crate::mm::{page_alloc::MAX_ORDER, vmalloc};
    const BIG: usize = (4096 << MAX_ORDER) + 1;
    let k = Gfp::KERNEL;
    let mapped = |d: &SkbData| vmalloc::contains(d.head.bytes().as_ptr() as u64);
    let fallback = crate::util::kmem::try_vec(BIG, 0u8).is_ok_and(|v| {
        let m = SkbData::from_vec(v);
        mapped(&m) && m.share(k).is_none_or(|c| mapped(&c))
    });
    fallback
        && SkbData::alloc(0, BIG, k).is_none()
        && SkbData::alloc(64, 1500, k)
            .is_some_and(|mut d| !d.expand_head(64, BIG, k) && !mapped(&d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::page_frag::PageFrag;

    const GFP: Gfp = Gfp::KERNEL;

    /// A small generator (xorshift): the same run every time
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 11) as usize % n.max(1)
        }

        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.below(256) as u8).collect()
        }
    }

    fn frag(p: &mut PageFrag, b: &[u8]) -> Option<Frag> {
        p.refill(GFP)?;
        let r: Result<_, ()> = p.fill(b.len(), |d| {
            d.copy_from_slice(&b[..d.len()]);
            Ok(d.len())
        });
        r.unwrap()
    }

    /// Invariants, and the bytes are `m`
    fn check(d: &SkbData, m: &[u8]) {
        assert!(d.data <= d.tail && d.tail <= d.head.len());
        assert_eq!(d.len(), m.len());
        assert_eq!(d.data_len, d.frags().map(Frag::len).sum::<usize>());
        assert_eq!(d.frags.is_none(), d.data_len == 0);
        assert!(d.nr_frags() <= MAX_SKB_FRAGS && d.frags().all(|f| !f.is_empty()));
        let mut v = alloc::vec![0; m.len()];
        assert_eq!(d.view().len(), m.len());
        assert!(d.view().copy_bits(0, &mut v));
        assert_eq!(v, m);
        assert_eq!(d.head(), &m[..d.headlen()]);
    }

    /// A new one of random shape with its model
    fn make(r: &mut Rng, p: &mut PageFrag) -> Option<(SkbData, Vec<u8>)> {
        let (hr, n, room) = (r.below(80), r.below(120), r.below(150));
        let mut m = r.bytes(n);
        let mut d = if r.below(4) == 0 {
            SkbData::from_vec(m.clone())
        } else {
            let mut d = SkbData::alloc(hr, n + room, GFP)?;
            d.put(n)?.copy_from_slice(&m);
            d
        };
        for _ in 0..r.below(6) {
            let n = 1 + r.below(300);
            let b = r.bytes(n);
            let f = frag(p, &b)?;
            let k = f.len();
            if d.add_frag(f, GFP).is_ok() {
                m.extend_from_slice(&b[..k]);
            }
        }
        Some((d, m))
    }

    /// One random operation on `d` and its model; whether it was done.
    /// Refused, nothing may have changed (the caller checks)
    fn step(r: &mut Rng, p: &mut PageFrag, d: &mut SkbData, m: &mut Vec<u8>) -> bool {
        let n = r.below(m.len() + 2);
        match r.below(13) {
            0 => {
                let ok = d.may_pull(n);
                assert!(!ok || d.headlen() >= n);
                ok
            }
            1 => {
                let ok = d.trim_to(n, GFP);
                if ok {
                    m.truncate(n);
                }
                ok
            }
            2 => {
                let ok = d.eat(n, GFP);
                if ok {
                    m.drain(..n);
                }
                ok
            }
            3 => {
                let n = r.below(40);
                let b = r.bytes(n);
                let Some(to) = d.push(n) else {
                    return false;
                };
                to.copy_from_slice(&b);
                m.splice(0..0, b);
                true
            }
            4 => {
                let n = r.below(60);
                let b = r.bytes(n);
                let Some(to) = d.put(n) else {
                    return false;
                };
                to.copy_from_slice(&b);
                m.extend(b);
                true
            }
            5 => {
                let Some(h) = d.pull(n) else {
                    return false;
                };
                assert_eq!(h, &m[..n]);
                m.drain(..n);
                true
            }
            6 => {
                let n = 1 + r.below(500);
                let b = r.bytes(n);
                let Some(f) = frag(p, &b) else {
                    return false;
                };
                let k = f.len();
                let ok = d.add_frag(f, GFP).is_ok();
                if ok {
                    m.extend_from_slice(&b[..k]);
                }
                ok
            }
            7 => d.cow_head(r.below(200), GFP),
            8 => {
                let Some(mut to) = SkbData::alloc(0, r.below(300), GFP) else {
                    return false;
                };
                let ok = d.split(&mut to, n, GFP);
                let rest = if ok { m.split_off(n) } else { Vec::new() };
                check(&to, &rest);
                ok
            }
            9 => {
                let Some((mut o, mut om)) = make(r, p) else {
                    return false;
                };
                let hl = o.headlen();
                if r.below(4) != 0 && o.eat(hl, GFP) {
                    om.drain(..hl);
                }
                let k = r.below(om.len() + 2);
                let ok = d.shift(&mut o, k, GFP);
                if ok {
                    m.extend(om.drain(..k));
                }
                check(&o, &om);
                ok
            }
            10 => {
                let Some((o, om)) = make(r, p) else {
                    return false;
                };
                let held = (r.below(3) == 0).then(|| o.share(GFP)).flatten();
                let ok = match d.try_coalesce(o, GFP) {
                    Ok(_) => {
                        m.extend_from_slice(&om);
                        true
                    }
                    Err(o) => {
                        check(&o, &om);
                        false
                    }
                };
                if let Some(h) = held {
                    check(&h, &om);
                }
                ok
            }
            11 => {
                let Some(c) = d.share_frags(r.below(100), GFP) else {
                    return false;
                };
                check(&c, m);
                *d = c;
                true
            }
            _ => {
                let Some(h) = d.head_mut() else {
                    return false;
                };
                for (a, b) in h.iter_mut().zip(m.iter_mut()) {
                    *a ^= 0x5a;
                    *b ^= 0x5a;
                }
                true
            }
        }
    }

    /// Every operation against a byte vector, with clones held: no
    /// operation shows in a clone, and a refused one changes nothing
    #[test]
    fn random_operations_match_a_vector() {
        let mut done = 0;
        for seed in 1..300 {
            let mut r = Rng(0x9e37_79b9_7f4a_7c15u64.wrapping_mul(seed));
            let mut p = PageFrag::new();
            let Some((mut d, mut m)) = make(&mut r, &mut p) else {
                continue;
            };
            let mut clones: Vec<(SkbData, Vec<u8>)> = Vec::new();
            for _ in 0..80 {
                done += usize::from(step(&mut r, &mut p, &mut d, &mut m));
                check(&d, &m);
                match r.below(6) {
                    0 => clones.extend(d.share(GFP).map(|c| (c, m.clone()))),
                    1 | 2 => drop(clones.pop()),
                    3 => {
                        // Work on the clone, hold the original
                        if let Some((c, cm)) = clones.last_mut() {
                            core::mem::swap(c, &mut d);
                            core::mem::swap(cm, &mut m);
                        }
                    }
                    _ => {}
                }
                for (c, cm) in &clones {
                    check(c, cm);
                }
            }
            let (off, n) = (r.below(m.len() + 1), r.below(m.len() + 1));
            let v: Vec<u8> = d
                .view()
                .skip(off)
                .first(n)
                .pieces()
                .flatten()
                .copied()
                .collect();
            let want = &m[off..(off + n).min(m.len())];
            assert_eq!(v, want);
            let r = d.view().skip(off).first(n);
            assert_eq!((r.len(), r.head()), (want.len(), &want[..r.head().len()]));
            assert_eq!(
                r.bytes::<4>(1),
                want.get(1..5).map(|b| [b[0], b[1], b[2], b[3]])
            );
        }
        assert!(done > 5000, "{done} operations done");
    }

    /// Marks follow the headers they point at into a new head, and go
    /// with the bytes they point at
    #[test]
    fn marks_follow_the_head() {
        let make = || {
            let mut d = SkbData::alloc(10, 40, GFP).unwrap();
            let p: Vec<u8> = (0..40).collect();
            d.put(40).unwrap().copy_from_slice(&p);
            d.mark_mac();
            d.pull(14).unwrap();
            d.mark_network();
            d.pull(20).unwrap();
            d
        };
        let d = make();
        assert_eq!(d.network_offset(), Some(20));
        let whole: Vec<u8> = d.mac_view().unwrap().pieces().flatten().copied().collect();
        assert_eq!(whole, (0..40).collect::<Vec<u8>>());
        // More room, enough, only the network header's, none
        for (room, mac, nh) in [
            (99, true, true),
            (34, true, true),
            (20, false, true),
            (3, false, false),
        ] {
            let mut d = make();
            assert!(d.expand_head(room, 5, GFP));
            assert_eq!(d.head(), [34, 35, 36, 37, 38, 39]);
            assert_eq!(d.mac_view().map(|v| v.head()[0]), mac.then_some(0));
            assert_eq!(d.network_view().map(|v| v.head()[0]), nh.then_some(14));
            assert_eq!(d.network_offset(), nh.then_some(20));
        }
        // A cut below a mark drops it
        let mut d = make();
        d.unpull(34).unwrap();
        assert!(d.trim_to(10, GFP));
        assert!(d.mac_view().is_some() && d.network_view().is_none());
        assert_eq!(d.network_offset(), None);
    }

    /// A push on a clone shows in no other holder; going back over a
    /// pulled header copies nothing
    #[test]
    fn push_unshares_unpull_does_not() {
        let mut d = SkbData::alloc(0, 8, GFP).unwrap();
        d.put(8).unwrap().copy_from_slice(b"hdrsdata");
        d.pull(4).unwrap();
        let mut c = d.share(GFP).unwrap();
        c.unpull(4).unwrap();
        assert!(c.head_shared());
        assert_eq!(c.head(), b"hdrsdata");
        d.push(4).unwrap().copy_from_slice(b"HDRS");
        assert_eq!(d.head(), b"HDRSdata");
        assert_eq!(c.head(), b"hdrsdata");
        assert!(!c.head_shared() && d.push(1).is_none() && c.unpull(1).is_none());
    }

    /// The list stops at MAX_SKB_FRAGS, the fragment handed back
    #[test]
    fn full_list_refuses() {
        let mut d = SkbData::alloc(0, 0, GFP).unwrap();
        let (mut p, mut q) = (PageFrag::new(), PageFrag::new());
        for i in 0..MAX_SKB_FRAGS {
            // Two writers in turn: no two neighbours join
            let w = if i % 2 == 0 { &mut p } else { &mut q };
            assert!(d.add_frag(frag(w, b"ab").unwrap(), GFP).is_ok());
        }
        assert_eq!(d.nr_frags(), MAX_SKB_FRAGS);
        let mut far = PageFrag::new();
        assert_eq!(
            d.add_frag(frag(&mut far, b"xyz").unwrap(), GFP)
                .err()
                .map(|f| f.len()),
            Some(3)
        );
    }
}
