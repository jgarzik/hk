//! Sent skbs in the order they last went out (Linux
//! tp->tsorted_sent_queue), so RACK looks only at those sent before the
//! most recently delivered one, not at the whole retransmit queue
//!
//! On the list is every skb of the retransmit queue that may still turn
//! out lost: not a SACKed one, nor one RACK marked lost until it is
//! retransmitted. The queue's tree owns the skbs and finds them by
//! sequence number, so the links are sequence numbers too (`SentLink`):
//! a step costs a lookup. An skb whose `seq` moves is linked anew
//! ([`TcpCb::sent_moved`]).

use super::cb::{Seq, TcpCb};

/// The sent skbs before and after one, by their `seq`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SentLink {
    pub prev: Option<Seq>,
    pub next: Option<Seq>,
}

/// The list's ends
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Sent {
    head: Option<Seq>,
    tail: Option<Seq>,
}

impl TcpCb {
    /// The one sent longest ago
    pub(super) fn sent_first(&self) -> Option<Seq> {
        self.sent.head
    }

    /// The one before a link now comes before `to`
    fn sent_set_next(&mut self, at: Option<Seq>, to: Option<Seq>) {
        match at {
            Some(p) => {
                self.rtx_with(p, |s| {
                    if let Some(l) = &mut s.sent {
                        l.next = to;
                    }
                });
            }
            None => self.sent.head = to,
        }
    }

    /// The one after a link now comes after `to`
    fn sent_set_prev(&mut self, at: Option<Seq>, to: Option<Seq>) {
        match at {
            Some(n) => {
                self.rtx_with(n, |s| {
                    if let Some(l) = &mut s.sent {
                        l.prev = to;
                    }
                });
            }
            None => self.sent.tail = to,
        }
    }

    /// The skb that had `link` left the queue: close the gap
    pub(super) fn sent_gone(&mut self, link: Option<SentLink>) {
        if let Some(l) = link {
            self.sent_set_next(l.prev, l.next);
            self.sent_set_prev(l.next, l.prev);
        }
    }

    /// Take the skb at `seq` off (Linux list_del_init)
    pub(super) fn sent_del(&mut self, seq: Seq) {
        let l = self.rtx_with(seq, |s| s.sent.take()).flatten();
        self.sent_gone(l);
    }

    /// The skb at `seq` went out (Linux tcp_update_skb_after_send's
    /// list_move_tail)
    pub(super) fn sent_move_tail(&mut self, seq: Seq) {
        self.sent_del(seq);
        self.sent_link(seq, self.sent.tail, None);
    }

    /// The skb at `seq` was cut off the one at `at`: next to it, if that
    /// is on the list (Linux tcp_fragment's list_add)
    pub(super) fn sent_add_after(&mut self, at: Seq, seq: Seq) {
        if let Some(l) = self.rtx_with(at, |s| s.sent).flatten() {
            self.sent_link(seq, Some(at), l.next);
        }
    }

    fn sent_link(&mut self, seq: Seq, prev: Option<Seq>, next: Option<Seq>) {
        self.rtx_with(seq, |s| s.sent = Some(SentLink { prev, next }));
        self.sent_set_next(prev, Some(seq));
        self.sent_set_prev(next, Some(seq));
    }

    /// The skb now at `seq` began elsewhere: its neighbours follow
    pub(super) fn sent_moved(&mut self, seq: Seq) {
        if let Some(l) = self.rtx_with(seq, |s| s.sent).flatten() {
            self.sent_set_next(l.prev, Some(seq));
            self.sent_set_prev(l.next, Some(seq));
        }
    }
}
