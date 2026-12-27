//! TCP handshake and Fast Open state machine (split out of `net/tcp/cb.rs`).

/// Active Fast Open option format carried on the SYN (Linux `syn_fastopen`
/// + `syn_fastopen_exp`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FastOpenOpt {
    /// No Fast Open option on the SYN (e.g. `TCP_FASTOPEN_NO_COOKIE`).
    #[default]
    None,
    /// Standard RFC 7413 option (kind 34).
    Standard,
    /// Experimental option (kind 254, magic 0xF989).
    Experimental,
}

/// Active Fast Open SYN payload lifecycle (Linux `syn_data` + `syn_data_acked`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SynData {
    /// SYN carried no payload.
    #[default]
    None,
    /// SYN carried payload data, not yet acknowledged (or retransmitted).
    Sent,
    /// SYN-ACK acknowledged the SYN payload.
    Acked,
}

/// Active (client-side) Fast Open state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ActiveFastOpen {
    /// Standard active open (no Fast Open).
    #[default]
    None,
    /// `TCP_FASTOPEN_CONNECT` deferred the SYN to the first write
    /// (Linux `DEFER_CONNECT`).
    Deferred,
    /// Fast Open SYN sent (with a Fast Open option and/or SYN data).
    Sent { opt: FastOpenOpt, data: SynData },
}

/// Active-open handshake state (mutually exclusive with passive-open state).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ActiveHandshake {
    pub fastopen: ActiveFastOpen,
    /// Blackhole recovery check is armed (Linux `syn_fastopen_ch`).
    pub blackhole_check: bool,
}

/// Passive (server-side) listener child handshake state (Linux `passive`,
/// `tp->fastopen_rsk`, and `reqsk_fastopen_remove`'s reset flag).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PassiveHandshake {
    /// Regular 3-way handshake child (no Fast Open).
    #[default]
    Normal,
    /// Fast Open child whose SYN-ACK is not yet acknowledged (in
    /// `SYN_RECEIVED` or `FIN_WAIT_1`): already accepted, may send/receive.
    FastOpenPending,
    /// Fast Open child whose SYN-ACK was acknowledged normally.
    FastOpenAcked,
    /// Fast Open child ended by a valid RST while pending (counted for 60 s
    /// on the listener's Fast Open queue).
    FastOpenReset,
}

/// Mutually exclusive active vs. passive handshake role and Fast Open state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenRole {
    /// Active open (including unopened/closed sockets and simultaneous open).
    Active(ActiveHandshake),
    /// Listener child (`open_req` / `fastopen_open`).
    Passive(PassiveHandshake),
}

impl Default for OpenRole {
    fn default() -> Self {
        Self::Active(ActiveHandshake::default())
    }
}

/// Structured handshake and Fast Open state for a [`super::cb::TcpCb`].
///
/// Replaces the cluster of independent handshake/TFO booleans so impossible
/// combinations (such as passive-TFO + active `defer_connect`, or
/// `syn_data_acked` without `syn_data`) cannot be constructed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HandshakeState {
    /// When our SYN or SYN-ACK last went out, us (Linux: the SYN skb's
    /// `skb_mstamp_ns`, the request's `snt_synack`).
    pub(super) syn_mstamp: u64,
    /// Our SYN or SYN-ACK was retransmitted (Karn's algorithm).
    pub(super) syn_rtx: bool,
    /// Our SYN or SYN-ACK is not yet acknowledged (Linux: the SYN skb heads
    /// the retransmit queue).
    pub(super) syn_unacked: bool,
    /// Active vs. passive open role and Fast Open lifecycle.
    pub(super) role: OpenRole,
}

impl HandshakeState {
    /// True if this control block is a listener's passive child (not a
    /// simultaneous open).
    #[inline]
    pub const fn is_passive(&self) -> bool {
        matches!(self.role, OpenRole::Passive(_))
    }

    /// True if this is a passive Fast Open child whose SYN-ACK has not yet
    /// been acknowledged (Linux `tp->fastopen_rsk`).
    #[inline]
    pub const fn is_passive_tfo(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Passive(PassiveHandshake::FastOpenPending)
        )
    }

    /// True if a passive Fast Open child was ended by a valid RST while
    /// pending (Linux `reqsk_fastopen_remove`'s reset path).
    #[inline]
    pub const fn is_tfo_reset(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Passive(PassiveHandshake::FastOpenReset)
        )
    }

    /// True if `TCP_FASTOPEN_CONNECT` deferred the SYN to the first write
    /// (Linux `DEFER_CONNECT`).
    #[inline]
    pub const fn is_deferred(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Active(ActiveHandshake {
                fastopen: ActiveFastOpen::Deferred,
                ..
            })
        )
    }

    /// True if an active SYN carried a Fast Open option (Linux `syn_fastopen`).
    #[inline]
    pub const fn syn_fastopen(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Active(ActiveHandshake {
                fastopen: ActiveFastOpen::Sent {
                    opt: FastOpenOpt::Standard | FastOpenOpt::Experimental,
                    ..
                },
                ..
            })
        )
    }

    /// True if an active SYN carried the experimental Fast Open option
    /// (Linux `syn_fastopen_exp`).
    #[inline]
    pub const fn syn_fastopen_exp(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Active(ActiveHandshake {
                fastopen: ActiveFastOpen::Sent {
                    opt: FastOpenOpt::Experimental,
                    ..
                },
                ..
            })
        )
    }

    /// True if an active SYN carried payload data (Linux `syn_data`).
    #[inline]
    pub const fn syn_data(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Active(ActiveHandshake {
                fastopen: ActiveFastOpen::Sent {
                    data: SynData::Sent | SynData::Acked,
                    ..
                },
                ..
            })
        )
    }

    /// True if an active Fast Open SYN carried an option or payload data.
    #[inline]
    pub const fn active_fastopen_sent(&self) -> bool {
        self.syn_fastopen() || self.syn_data()
    }

    /// True if active Fast Open blackhole recovery check is armed
    /// (Linux `syn_fastopen_ch`).
    #[inline]
    pub const fn blackhole_check(&self) -> bool {
        matches!(
            self.role,
            OpenRole::Active(ActiveHandshake {
                blackhole_check: true,
                ..
            })
        )
    }

    /// Mark this connection as a normal passive child.
    #[inline]
    pub fn set_passive(&mut self) {
        self.role = OpenRole::Passive(PassiveHandshake::Normal);
    }

    /// Mark this passive child as a Fast Open child awaiting its ACK.
    #[inline]
    pub fn enter_passive_fastopen(&mut self) {
        self.role = OpenRole::Passive(PassiveHandshake::FastOpenPending);
    }

    /// Transition a pending passive Fast Open child to acknowledged.
    #[inline]
    pub fn ack_passive_fastopen(&mut self) {
        if let OpenRole::Passive(p @ PassiveHandshake::FastOpenPending) = &mut self.role {
            *p = PassiveHandshake::FastOpenAcked;
        }
    }

    /// Transition a pending passive Fast Open child to reset-aborted.
    #[inline]
    pub fn reset_passive_fastopen(&mut self) {
        if let OpenRole::Passive(p @ PassiveHandshake::FastOpenPending) = &mut self.role {
            *p = PassiveHandshake::FastOpenReset;
        }
    }

    /// Defer the active SYN until the first write (`TCP_FASTOPEN_CONNECT`).
    #[inline]
    pub fn set_deferred(&mut self) {
        debug_assert!(matches!(self.role, OpenRole::Active(_)));
        if let OpenRole::Active(a) = &mut self.role {
            a.fastopen = ActiveFastOpen::Deferred;
        }
    }

    /// Clear a deferred active SYN without disturbing already-sent Fast Open state.
    #[inline]
    pub fn clear_deferred(&mut self) {
        if let OpenRole::Active(a) = &mut self.role
            && a.fastopen == ActiveFastOpen::Deferred
        {
            a.fastopen = ActiveFastOpen::None;
        }
    }

    /// Arm the active Fast Open blackhole-recovery check.
    #[inline]
    pub fn arm_blackhole_check(&mut self) {
        debug_assert!(matches!(self.role, OpenRole::Active(_)));
        if let OpenRole::Active(a) = &mut self.role {
            a.blackhole_check = true;
        }
    }

    /// Record that the active SYN carried a Fast Open option.
    #[inline]
    pub fn mark_active_fastopen_opt(&mut self, exp: bool) {
        debug_assert!(matches!(self.role, OpenRole::Active(_)));
        let opt = if exp {
            FastOpenOpt::Experimental
        } else {
            FastOpenOpt::Standard
        };
        if let OpenRole::Active(a) = &mut self.role {
            let data = match a.fastopen {
                ActiveFastOpen::Sent { data, .. } => data,
                ActiveFastOpen::None | ActiveFastOpen::Deferred => SynData::None,
            };
            a.fastopen = ActiveFastOpen::Sent { opt, data };
        }
    }

    /// Record that the active SYN carried payload data.
    #[inline]
    pub fn mark_active_syn_data(&mut self) {
        debug_assert!(matches!(self.role, OpenRole::Active(_)));
        if let OpenRole::Active(a) = &mut self.role {
            let opt = match a.fastopen {
                ActiveFastOpen::Sent { opt, .. } => opt,
                ActiveFastOpen::None | ActiveFastOpen::Deferred => FastOpenOpt::None,
            };
            a.fastopen = ActiveFastOpen::Sent {
                opt,
                data: SynData::Sent,
            };
        }
    }

    /// Record that the peer's SYN-ACK acknowledged our active SYN payload.
    #[inline]
    pub fn mark_active_syn_data_acked(&mut self) {
        if let OpenRole::Active(ActiveHandshake {
            fastopen: ActiveFastOpen::Sent { data, .. },
            ..
        }) = &mut self.role
            && *data == SynData::Sent
        {
            *data = SynData::Acked;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl HandshakeState {
        /// True if the peer's SYN-ACK acknowledged our SYN payload
        /// (Linux `syn_data_acked`)
        pub(crate) const fn syn_data_acked(&self) -> bool {
            matches!(
                self.role,
                OpenRole::Active(ActiveHandshake {
                    fastopen: ActiveFastOpen::Sent {
                        data: SynData::Acked,
                        ..
                    },
                    ..
                })
            )
        }
    }

    #[test]
    fn handshake_state_compact_size() {
        assert!(
            core::mem::size_of::<HandshakeState>() <= 16,
            "HandshakeState grew to {} bytes",
            core::mem::size_of::<HandshakeState>()
        );
    }

    #[test]
    fn active_fastopen_transitions() {
        let mut h = HandshakeState::default();
        assert!(!h.is_passive());
        assert!(!h.is_passive_tfo());
        assert!(!h.is_tfo_reset());
        assert!(!h.is_deferred());
        assert!(!h.syn_fastopen());
        assert!(!h.syn_data());
        assert!(!h.syn_data_acked());
        assert!(!h.blackhole_check());

        // TCP_FASTOPEN_CONNECT defers the SYN while preserving blackhole check
        h.arm_blackhole_check();
        h.set_deferred();
        assert!(h.is_deferred());
        assert!(h.blackhole_check());
        assert!(!h.active_fastopen_sent());

        // Sending SYN+data clears Deferred and transitions to Sent
        h.clear_deferred();
        assert!(!h.is_deferred());
        assert!(h.blackhole_check());
        h.mark_active_fastopen_opt(true);
        h.mark_active_syn_data();
        assert!(h.syn_fastopen());
        assert!(h.syn_fastopen_exp());
        assert!(h.syn_data());
        assert!(!h.syn_data_acked());
        assert!(h.active_fastopen_sent());

        // Calling clear_deferred after Sent must not clobber Sent state
        h.clear_deferred();
        assert!(h.syn_fastopen());
        assert!(h.syn_data());

        // SYN-ACK acknowledges SYN payload
        h.mark_active_syn_data_acked();
        assert!(h.syn_data_acked());
        assert!(h.blackhole_check());
    }

    #[test]
    fn active_no_cookie_syn_data() {
        let mut h = HandshakeState::default();
        h.mark_active_syn_data();
        assert!(!h.syn_fastopen());
        assert!(!h.syn_fastopen_exp());
        assert!(h.syn_data());
        assert!(!h.syn_data_acked());
        assert!(h.active_fastopen_sent());
        h.mark_active_syn_data_acked();
        assert!(h.syn_data_acked());
    }

    #[test]
    fn passive_fastopen_transitions() {
        let mut h = HandshakeState::default();
        h.set_passive();
        assert!(h.is_passive());
        assert!(!h.is_passive_tfo());
        assert!(!h.is_tfo_reset());
        assert!(!h.is_deferred());

        // Pending -> Acked
        h.enter_passive_fastopen();
        assert!(h.is_passive());
        assert!(h.is_passive_tfo());
        assert!(!h.is_tfo_reset());
        h.ack_passive_fastopen();
        assert!(h.is_passive());
        assert!(!h.is_passive_tfo());
        assert!(!h.is_tfo_reset());

        // Pending -> Reset
        let mut r = HandshakeState::default();
        r.enter_passive_fastopen();
        r.reset_passive_fastopen();
        assert!(r.is_passive());
        assert!(!r.is_passive_tfo());
        assert!(r.is_tfo_reset());
        // Ack after reset is a no-op
        r.ack_passive_fastopen();
        assert!(r.is_tfo_reset());
    }
}
