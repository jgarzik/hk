//! Packetization layer path MTU discovery (RFC 4821; Linux
//! tcp_mtu_probing, tcp_mtu_probe): when no ICMP error tells that big
//! segments vanish, a black hole, repeated timeouts make the segments
//! small, and probes of one bigger segment find what the path takes
//!
//! tcp_mtu_probing 1 starts it once a black hole shows, 2 always. The
//! search keeps `low`, an MTU that works, and `high`, the most that may.
//! A probe is one segment of new data half way between, sent when enough
//! follows it that its loss alone shows as duplicate ACKs: that says the
//! path is narrower, not congested, so cwnd stays.

use alloc::boxed::Box;

use super::cb::{Out, TcpCb, after};
use super::output::{HEAD_TRUESIZE, stream_alloc};
use super::recovery::CaState;
use crate::mm::alloc::page_alloc::Gfp;
use crate::net::mib::*;
use crate::net::skb::SkBuff;

/// The search (Linux icsk_mtup); MTUs count the IP header
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Mtup {
    pub enabled: bool,
    pub low: u32,
    pub high: u32,
    pub probe: Option<Probe>,
    /// When the search began, jiffies
    stamp: u32,
}

/// The probe in flight (Linux probe_size, tp->mtu_probe)
#[derive(Clone, Copy, Debug)]
pub(super) struct Probe {
    pub mtu: u32,
    pub start: u32,
    pub end: u32,
}

/// What became of the chance to probe (Linux tcp_mtu_probe's result)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Probed {
    /// Send as usual (-1)
    No,
    /// Send nothing: the probe goes once the window has room (0)
    Wait,
    Sent,
}

impl TcpCb {
    /// The send MSS of `mtu`: under the peer's and the user's clamp, less
    /// the IP and TCP options (Linux tcp_mtu_to_mss)
    pub(super) fn mtu_to_mss(&self, mtu: u32) -> u32 {
        let min = self.cfg.min_snd_mss;
        mtu.saturating_sub(self.hdr_len())
            .min(self.mss_clamp())
            .saturating_sub(self.ext_hdr_len)
            .max(min)
            .saturating_sub(self.opt_len())
            .max(min)
    }

    /// Linux tcp_mss_to_mtu
    fn mss_to_mtu(&self, mss: u32) -> u32 {
        mss + self.hdr_len() + self.opt_len() + self.ext_hdr_len
    }

    /// The most the peer and the user allow (Linux rx_opt.mss_clamp)
    fn mss_clamp(&self) -> u32 {
        match self.opts.user_mss {
            0 => self.peer_mss,
            u => self.peer_mss.min(u),
        }
    }

    /// Linux tcp_mtup_init
    pub(super) fn mtup_init(&mut self) {
        self.mtup = Mtup {
            enabled: self.cfg.mtu_probing > 1,
            low: self.mss_to_mtu(self.cfg.base_mss),
            high: self.mss_clamp() + self.hdr_len(),
            probe: None,
            stamp: self.jiffies32(),
        };
    }

    /// Timeouts went on past tcp_retries1: maybe a black hole. Start
    /// with small segments, then halve them (Linux tcp_mtu_probing)
    pub(super) fn mtu_probing(&mut self) {
        if self.cfg.mtu_probing == 0 {
            return;
        }
        if !self.mtup.enabled {
            self.mtup.enabled = true;
            self.mtup.stamp = self.jiffies32();
        } else {
            let mss = (self.mtu_to_mss(self.mtup.low) >> 1)
                .min(self.cfg.base_mss)
                .max(self.cfg.mtu_probe_floor)
                .max(self.cfg.min_snd_mss);
            self.mtup.low = self.mss_to_mtu(mss);
        }
        self.update_mss();
    }

    /// The probe was lost and what followed it was not: the path is
    /// narrower. False if no probe heads the flight (Linux
    /// tcp_fastretrans_alert, tcp_mtup_probe_failed)
    pub(super) fn mtup_failed(&mut self, out: &mut Out) -> bool {
        let start = self.snd_una;
        let Some(p) = self.mtup.probe.filter(|p| p.start == start) else {
            return false;
        };
        if self.ca_state >= CaState::Cwr {
            return false;
        }
        self.mtup.high = p.mtu - 1;
        self.mtup.probe = None;
        self.net_stat(LINUX_MIB_TCPMTUPFAIL);
        // What the probe took
        self.cong.set_cwnd(self.cong.snd_cwnd() + 1);
        self.simple_retransmit(out);
        true
    }

    /// Data was acknowledged: up to the probe's end, it arrived, and the
    /// segments grow with as many bytes in flight (Linux
    /// tcp_mtup_probe_success)
    pub(super) fn mtup_acked(&mut self) {
        let una = self.snd_una;
        let Some(p) = self.mtup.probe.filter(|p| !after(p.end, una)) else {
            return;
        };
        self.prior_ssthresh = self.current_ssthresh();
        let was = u64::from(self.mss_to_mtu(self.live.mss.get()));
        let cwnd = u64::from(self.cong.snd_cwnd()) * was / u64::from(p.mtu.max(1));
        self.cong
            .set_cwnd(u32::try_from(cwnd).unwrap_or(u32::MAX).max(1));
        self.cong.reset_cnt();
        self.cong.stamp = self.jiffies32();
        let ss = self.current_ssthresh();
        self.cong.set_ssthresh(ss);
        self.mtup.low = p.mtu;
        self.mtup.probe = None;
        self.update_mss();
        self.net_stat(LINUX_MIB_TCPMTUPSUCCESS);
    }

    /// The search is over: begin another once tcp_probe_interval passed,
    /// as the path may have changed (Linux tcp_mtu_check_reprobe)
    fn mtup_check_reprobe(&mut self) {
        let waited = self.jiffies32().wrapping_sub(self.mtup.stamp);
        if u64::from(waited) < u64::from(self.cfg.probe_interval) * 1000 {
            return;
        }
        self.mtup.probe = None;
        self.mtup.high = self.mss_clamp() + self.hdr_len();
        self.mtup.low = self.mss_to_mtu(self.cur_mss());
        self.mtup.stamp = self.jiffies32();
    }

    /// Send a probe if it is time for one (Linux tcp_mtu_probe)
    pub(super) fn mtu_probe(&mut self, out: &mut Out) -> Probed {
        // SACK blocks of varying length would blur what was probed
        if !self.mtup.enabled
            || self.mtup.probe.is_some()
            || self.ca_state != CaState::Open
            || self.cong.snd_cwnd() < 11
            || self.sack_opt_len() != 0
        {
            return Probed::No;
        }
        let (low, high) = (self.mtup.low, self.mtup.high);
        let size = self.mtu_to_mss(((u64::from(high) + u64::from(low)) >> 1) as u32);
        let threshold = i64::from(self.cfg.probe_threshold);
        if size > self.mtu_to_mss(high) || i64::from(high) - i64::from(low) < threshold {
            self.mtup_check_reprobe();
            return Probed::No;
        }
        // The duplicate ACKs that show its loss need this much
        let mss = u64::from(self.live.mss.get());
        let need = u64::from(size) + (u64::from(self.reordering) + 1) * mss;
        let unsent = self.write_seq.wrapping_sub(self.snd_nxt);
        if u64::from(unsent) < need || u64::from(self.snd_wnd) < need {
            return Probed::No;
        }
        let end = self.snd_nxt.wrapping_add(need as u32);
        if after(end, self.snd_una.wrapping_add(self.snd_wnd)) {
            return Probed::Wait;
        }
        // "With none in flight, don't stall"
        let flight = self.in_flight();
        if flight + 2 > self.cong.snd_cwnd() {
            return match flight {
                0 => Probed::No,
                _ => Probed::Wait,
            };
        }
        let Some(skb) = self.probe_skb(size as usize, out.gfp) else {
            return Probed::No;
        };
        let start = skb.tcp().seq;
        if self.send_mtu_probe(skb, size, out).is_err() {
            return Probed::No;
        }
        // It counts as two packets
        self.cong.set_cwnd(self.cong.snd_cwnd() - 1);
        self.mtup.probe = Some(Probe {
            mtu: self.mss_to_mtu(size),
            start,
            end: start.wrapping_add(size),
        });
        Probed::Sent
    }

    /// The first `size` bytes of the write queue in one skb (Linux
    /// tcp_clone_payload, and taking them off the skbs they were in).
    /// None without memory or with too many fragments: what was gathered
    /// stays at the queue's head
    fn probe_skb(&mut self, size: usize, gfp: Gfp) -> Option<Box<SkBuff>> {
        let mut n = stream_alloc(gfp)?;
        let seq = self.snd_nxt;
        n.tcp_mut().seq = seq;
        n.tcp_mut().end_seq = seq;
        self.wmem_queued += HEAD_TRUESIZE;
        let mut ok = true;
        while ok && n.len() < size {
            let Some(mut s) = self.wq.pop_front() else {
                ok = false;
                break;
            };
            let k = s.len().min(size - n.len());
            let mut d = s.take_bytes();
            ok = n.shift(&mut d, k);
            s.set_bytes(d);
            if ok {
                n.set_truesize(n.truesize() + k);
                n.tcp_mut().end_seq = seq.wrapping_add(n.len() as u32);
                s.set_truesize(s.truesize().saturating_sub(k));
                s.tcp_mut().seq = s.tcp().seq.wrapping_add(k as u32);
            }
            match s.is_empty() {
                true => self.wmem_free(s),
                false => self.wq.push_front(s),
            }
        }
        if ok {
            return Some(n);
        }
        match n.is_empty() {
            true => self.wmem_free(n),
            false => self.wq.push_front(n),
        }
        None
    }
}
