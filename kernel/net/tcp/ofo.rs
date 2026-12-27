//! TCP out-of-order receive queue (Linux `tp->out_of_order_queue`,
//! `tcp_data_queue_ofo`, `tcp_ofo_queue`, `tcp_prune_ofo_queue`).

use alloc::boxed::Box;

use super::sack::Dsack;
use super::seq::Seq;
use crate::net::core::skb::{SkBuff, SkbHead, SkbTree};

/// The out-of-order queue (Linux tp->out_of_order_queue): received
/// skbs beyond RCV.NXT in an rbtree by sequence number, linked through
/// their own `rb` node, so queueing allocates nothing (Linux
/// tcp_data_queue_ofo). An skb wholly inside one held already is
/// dropped; one starting where another starts and reaching past it
/// replaces it, and the ones it covers after it go; partial overlaps
/// stay and are trimmed as they reach RCV.NXT (tcp_ofo_queue).
#[derive(Default)]
pub struct Ooo {
    tree: SkbTree,
    /// The skbs' truesize (their part of Linux sk_rmem_alloc)
    truesize: usize,
    /// Skbs dropped as covered since the owner last looked (Linux
    /// TCPOFOMerge)
    pub(super) merged: u64,
}

/// A contiguous range of the out-of-order queue (Linux
/// tcp_collapse_ofo_queue's head, start, end, range_truesize)
#[derive(Clone, Copy, Debug)]
pub(super) struct OooRange {
    /// Its first skb's sequence number
    pub head: Seq,
    pub start: Seq,
    pub end: Seq,
    pub head_truesize: usize,
    pub truesize: usize,
}

/// `skb`'s payload end (its `end_seq` less a FIN)
pub(super) fn data_end(skb: &SkBuff) -> Seq {
    skb.tcp().seq + skb.len() as u32
}

impl Ooo {
    #[cfg(test)]
    pub fn bytes(&self) -> usize {
        self.tree.iter().map(|s| s.len()).sum()
    }

    /// The skbs' truesize, charged to the receive buffer
    pub fn truesize(&self) -> usize {
        self.truesize
    }

    #[cfg(test)]
    pub fn pieces(&self) -> usize {
        self.tree.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Queue `skb` (payload at `skb.tcp.seq`, beyond RCV.NXT; Linux
    /// tcp_data_queue_ofo). Duplicate bytes go into `d` (Linux
    /// tcp_dsack_set / tcp_dsack_extend: wholly covered, a partial
    /// overlap with the one before, the ones it covers); returns what
    /// became of it and how many D-SACK blocks were started (each a
    /// TCPDSACKOfoSent)
    pub fn insert(&mut self, mut skb: Box<SkBuff>, mut d: Option<&mut Dsack>) -> (Ins, u64) {
        let (seq, end) = (skb.tcp().seq, data_end(&skb));
        let mut sets = 0;
        let mut c = self.tree.cursor_floor_mut(|x| x.tcp().seq.before_eq(seq));
        if let Some(prev) = c.current() {
            let pend = data_end(prev);
            if end.before_eq(pend) {
                // Wholly inside one held: drop
                self.merged += 1;
                if let Some(d) = d.as_deref_mut() {
                    d.on = false;
                    sets += u64::from(d.extend(seq, end));
                }
                return (Ins::Covered, sets);
            }
            if prev.tcp().seq == seq {
                // It covers `prev` (Linux rb_replace_node)
                let pseq = prev.tcp().seq;
                let ts = skb.truesize();
                let old = c.replace_current(skb);
                self.truesize = self.truesize + ts - old.truesize();
                self.merged += 1;
                if let Some(d) = d.as_deref_mut() {
                    sets += u64::from(d.extend(pseq, pend));
                }
                sets += self.drop_covered(seq, end, d);
                return (Ins::Queued, sets);
            }
            if seq.before(pend) {
                // Partial overlap with the one before
                if let Some(d) = d.as_deref_mut() {
                    d.on = false;
                    sets += u64::from(d.extend(seq, pend));
                }
            } else {
                // Linux tcp_ooo_try_coalesce. What it covers beyond
                // stays, as there: `take` drops it
                let mut s = Some(skb);
                let r = c.with_current_mut(|p| {
                    let s = s.take().expect("insert: taken once");
                    super::input::try_coalesce(p, s)
                });
                skb = match r {
                    Some(Ok(delta)) => {
                        self.truesize += delta;
                        return (Ins::Merged, sets);
                    }
                    Some(Err(s)) => s,
                    None => s.take().expect("insert: no current"),
                };
            }
        }
        self.truesize += skb.truesize();
        self.tree
            .insert_by(skb, |a, b| a.tcp().seq.before(b.tcp().seq));
        sets += self.drop_covered(seq, end, d);
        (Ins::Queued, sets)
    }

    /// Remove the skbs after the one at `seq` that [`seq`, `end`)
    /// covers, their bytes D-SACKed, and D-SACK the overlap with the
    /// first it does not cover (Linux tcp_data_queue_ofo merge_right)
    fn drop_covered(&mut self, seq: Seq, end: Seq, mut d: Option<&mut Dsack>) -> u64 {
        let mut sets = 0;
        let mut c = self.tree.cursor_floor_mut(|x| x.tcp().seq.before_eq(seq));
        c.move_next();
        while let Some(n) = c.current() {
            let (nseq, nend) = (n.tcp().seq, data_end(n));
            if end.before_eq(nseq) {
                break;
            }
            if nend.after(end) {
                if let Some(d) = d.as_deref_mut() {
                    sets += u64::from(d.extend(nseq, end));
                }
                break;
            }
            if let Some(gone) = c.remove_current() {
                self.truesize -= gone.truesize();
                self.merged += 1;
            }
            if let Some(d) = d.as_deref_mut() {
                sets += u64::from(d.extend(nseq, nend));
            }
        }
        sets
    }

    /// The end of the last skb's payload (Linux ooo_last_skb)
    pub(super) fn last_end(&self) -> Option<Seq> {
        self.tree.last().map(data_end)
    }

    /// The range of contiguous or overlapping skbs that starts with the
    /// first skb after `from` (None: the first skb), read in place
    /// (Linux tcp_collapse_ofo_queue's walk)
    pub(super) fn range_after(&mut self, from: Option<Seq>) -> Option<OooRange> {
        let mut c = match from {
            None => self.tree.cursor_front_mut(),
            Some(f) => {
                let mut c = self.tree.cursor_floor_mut(|x| x.tcp().seq.before_eq(f));
                if c.current().is_some() {
                    c.move_next();
                } else {
                    c = self.tree.cursor_front_mut();
                }
                c
            }
        };
        let head = c.current()?;
        let mut r = OooRange {
            head: head.tcp().seq,
            start: head.tcp().seq,
            end: data_end(head),
            head_truesize: head.truesize(),
            truesize: head.truesize(),
        };
        while let Some(n) = c.peek_next() {
            let (seq, end) = (n.tcp().seq, data_end(n));
            if seq.after(r.end) || end.before(r.start) {
                break;
            }
            r.truesize += n.truesize();
            if seq.before(r.start) {
                r.start = seq;
            }
            if end.after(r.end) {
                r.end = end;
            }
            c.move_next();
        }
        Some(r)
    }

    /// Unlink the skbs of range `r` (from its head up to its end), in
    /// sequence order, leaving the rest of the tree as it is
    pub(super) fn take_range(&mut self, r: &OooRange) -> SkbHead<Box<SkBuff>> {
        let mut q = SkbHead::new();
        let mut c = self
            .tree
            .cursor_floor_mut(|x| x.tcp().seq.before_eq(r.head));
        while let Some(s) = c.current() {
            if s.tcp().seq.after(r.end) {
                break;
            }
            let Some(s) = c.remove_current() else {
                break;
            };
            self.truesize -= s.truesize();
            q.push_back(s);
        }
        q
    }

    /// Queue the skbs of `q` (a range `take_range` gave, collapsed)
    pub(super) fn put_all(&mut self, mut q: SkbHead<Box<SkBuff>>) {
        while let Some(s) = q.pop_front() {
            self.truesize += s.truesize();
            self.tree
                .insert_by(s, |a, b| a.tcp().seq.before(b.tcp().seq));
        }
    }

    /// Drop the last skb unless `seq` lies after it: its truesize if
    /// one went (Linux tcp_prune_ofo_queue, from the highest sequence
    /// down, stopping where the incoming skb would land last)
    pub fn prune_after(&mut self, seq: Seq) -> Option<usize> {
        let mut c = self.tree.cursor_back_mut();
        match c.current() {
            Some(l) if seq.before_eq(l.tcp().seq) => {}
            _ => return None,
        }
        let gone = c.remove_current()?;
        self.truesize -= gone.truesize();
        Some(gone.truesize())
    }

    /// The first skb that reaches `nxt`, its payload trimmed to start
    /// there; skbs `nxt` already passed are dropped on the way (Linux
    /// tcp_ofo_queue). Bytes of each below `high` (RCV.NXT before the
    /// walk) are D-SACKed into `d`; returns how many blocks that started
    pub fn take(
        &mut self,
        nxt: Seq,
        high: Seq,
        mut d: Option<&mut Dsack>,
    ) -> (Option<Box<SkBuff>>, u64) {
        let mut sets = 0;
        loop {
            let Some(first) = self.tree.first() else {
                return (None, sets);
            };
            if first.tcp().seq.after(nxt) {
                return (None, sets);
            }
            let Some(mut skb) = self.tree.pop_first() else {
                return (None, sets);
            };
            self.truesize -= skb.truesize();
            let (seq, end) = (skb.tcp().seq, data_end(&skb));
            if seq.before(high)
                && let Some(d) = d.as_deref_mut()
            {
                let e = if end.before(high) { end } else { high };
                sets += u64::from(d.extend(seq, e));
            }
            if end.after(nxt) {
                let skip = nxt.distance(seq) as usize;
                // Without memory it is dropped, as tcp_prune_ofo_queue
                // drops what was SACKed: the peer keeps it until ACKed
                if skb.eat(skip) {
                    skb.tcp_mut().seq = nxt;
                    return (Some(skb), sets);
                }
            }
        }
    }
}

/// What became of an skb offered to the out-of-order queue
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ins {
    Queued,
    /// Its bytes were all held already
    Covered,
    /// Joined to the one it continues
    Merged,
}
