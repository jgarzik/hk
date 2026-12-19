//! xHCI rings, commands, and interrupt/event handling (Linux `drivers/usb/host/xhci-ring.c`).

use crate::transfer::CompletionCode as Cc;

const MAX_SOFT_RETRY: u32 = 3;

pub fn soft_retry(count: &mut u32, off: bool) -> bool {
    if off {
        return false;
    }
    let c = *count;
    *count += 1;
    c <= MAX_SOFT_RETRY
}

pub fn spurious_success(quirks: crate::xhci::XhciQuirks, old_cc: u8) -> bool {
    old_cc == Cc::SHORT_PACKET && quirks.contains(crate::xhci::XhciQuirks::SPURIOUS_SUCCESS)
}

#[cfg(not(test))]
pub mod imp {
    use alloc::sync::Arc;
    use alloc::vec::Vec;
    use core::sync::atomic::Ordering;

    use hk_mod::irq::IrqReturn;
    use hk_mod::sync::{IrqSpinlockGuard, monotonic_ns, with_gfp_atomic};
    use hk_mod::try_arc;
    use hk_usb_abi::{
        EndpointType, HkUsbUrb, HkUsbUrbReq, SetupPacket, UsbError, hk_usb_hcd_giveback_urb,
        hk_usb_urb_get, hk_usb_urb_mark_unlinked,
    };

    use super::{soft_retry, spurious_success};
    use crate::context::{endpoint_to_dci, ep_ctx_state};
    use crate::transfer::{CompletionCode as Cc, Trb, TrbType, bulk_trbs, td_remainder};
    use crate::xhci::XhciQuirks;
    use crate::xhci::imp::{
        CmdRingState, Td, TdCancel, VirtEp, Xhci, XhciCommand, XhciState, ep_state, ir, op,
        poll_until, slot_trb, trb_type, usbsts, xhc_state, xhci_trace,
    };

    const XHCI_CMD_DEFAULT_TIMEOUT_MS: u64 = 5000;
    const CMD_RING_ABORT: u64 = 1 << 2;
    const CMD_RING_RUNNING: u32 = 1 << 3;
    const TRB_TSP: u32 = 1 << 9;

    fn req_dci(ep_type: EndpointType, ep_addr: u8) -> u8 {
        match ep_type {
            EndpointType::Control => 1,
            _ => endpoint_to_dci(ep_addr),
        }
    }

    fn tx_status(cc: u8) -> Option<Result<(), UsbError>> {
        Some(match cc {
            Cc::SUCCESS
            | Cc::SHORT_PACKET
            | Cc::STOPPED
            | Cc::STOPPED_LENGTH_INVALID
            | Cc::STOPPED_SHORT_PACKET => Ok(()),
            Cc::STALL_ERROR => Err(UsbError::Stall),
            Cc::USB_TRANSACTION_ERROR | Cc::TRB_ERROR | Cc::INCOMPATIBLE_DEVICE => {
                Err(UsbError::BusError)
            }
            Cc::BABBLE_DETECTED => Err(UsbError::Overflow),
            Cc::DATA_BUFFER_ERROR => Err(UsbError::BufferError),
            _ => return None,
        })
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Reset {
        Hard,
        Soft,
    }

    fn halted_host_endpoint(ctx_state: u8, cc: u8) -> bool {
        cc == Cc::STALL_ERROR
            || (matches!(cc, Cc::USB_TRANSACTION_ERROR | Cc::BABBLE_DETECTED)
                && ctx_state == ep_ctx_state::HALTED)
    }

    fn is_stopped(cc: u8) -> bool {
        matches!(
            cc,
            Cc::STOPPED | Cc::STOPPED_LENGTH_INVALID | Cc::STOPPED_SHORT_PACKET
        )
    }

    fn td_cleanup(mut td: Td) {
        let code = match td.status {
            Ok(()) => 0,
            Err(e) => e.to_code(),
        };
        xhci_trace!(
            4,
            "slot={} ep={:#04x} len={} status={:?}",
            td.slot_id,
            td.ep_addr,
            td.actual_length,
            td.status
        );
        let urb = core::mem::replace(&mut td.urb, core::ptr::null_mut());
        if !urb.is_null() {
            // SAFETY: transfers ownership of `urb` (from `hk_usb_urb_get`) to `usbcore`.
            unsafe { hk_usb_hcd_giveback_urb(urb, code, td.actual_length) };
        }
    }

    pub fn kill_ep_tds(ep: &mut VirtEp, status: Result<(), UsbError>) {
        while let Some(mut td) = ep.tds.pop_front() {
            td.status = status;
            td_cleanup(td);
        }
        ep.ep_state = 0;
        ep.queued_deq = None;
    }

    impl Xhci {
        pub fn xhci_irq(&self) -> IrqReturn {
            let mut st = self.lock.lock();
            let status = self.read_op(op::USBSTS);
            if status == !0 {
                self.hc_died(&mut st);
                return IrqReturn::Handled;
            }
            if status & usbsts::EINT == 0 {
                return IrqReturn::None;
            }
            if status & (usbsts::HCE | usbsts::HSE) != 0 {
                hk_mod::printkln!("xHCI: WARNING: Host Controller Error, status {:#x}", status);
                let _ = self.halt();
                st.xhc_state |= xhc_state::HALTED;
                st.cmd_ring_state = CmdRingState::Stopped;
                return IrqReturn::Handled;
            }
            self.write_op(op::USBSTS, usbsts::EINT);
            self.handle_events(&mut st);
            IrqReturn::Handled
        }

        fn handle_events(&self, st: &mut XhciState) {
            let iman = self.regs.rt.read32(ir::IMAN);
            self.regs.rt.write32(ir::IMAN, iman | ir::IMAN_IP);
            if st.xhc_state & (xhc_state::DYING | xhc_state::HALTED) != 0 {
                let erdp = self.regs.rt.read64(ir::ERDP);
                self.regs.rt.write64(ir::ERDP, erdp | ir::ERDP_EHB);
                return;
            }
            let mut n = 0;
            while let Some(ev) = st.event_ring.dequeue() {
                self.handle_event_trb(st, &ev);
                n += 1;
                if n > 32 {
                    self.regs
                        .rt
                        .write64(ir::ERDP, st.event_ring.dequeue_dma().raw());
                    n = 0;
                }
            }
            self.regs
                .rt
                .write64(ir::ERDP, st.event_ring.dequeue_dma().raw() | ir::ERDP_EHB);
        }

        fn handle_event_trb(&self, st: &mut XhciState, ev: &Trb) {
            let ty = ev.get_type();
            xhci_trace!(
                0,
                "type={} ctrl=0x{:08x} status=0x{:08x}",
                ty,
                ev.control,
                ev.status
            );
            match ty {
                trb_type::TRANSFER_EVENT => self.handle_tx_event(st, ev),
                trb_type::COMMAND_COMPLETION => self.handle_cmd_completion(st, ev),
                trb_type::PORT_STATUS_CHANGE => {
                    let hw_port = ((ev.parameter >> 24) & 0xFF) as u8;
                    let idx = usize::from(self.usb3_ports.contains(&hw_port));
                    if let Some(ref notify) = st.rh_notify[idx] {
                        notify.call();
                    }
                }
                _ => {}
            }
        }

        pub fn queue_command(
            &self,
            st: &mut XhciState,
            cmd: Arc<XhciCommand>,
        ) -> Result<(), UsbError> {
            if st.xhc_state & (xhc_state::DYING | xhc_state::HALTED) != 0 {
                return Err(UsbError::Shutdown);
            }
            if !st.cmd_ring.has_room() || st.cmd_list.len() >= st.cmd_list.capacity() {
                return Err(UsbError::NoResources);
            }
            let dma = st.cmd_ring.enqueue(cmd.trb);
            cmd.trb_dma.store(dma, Ordering::Release);
            let first = st.cmd_list.is_empty();
            st.cmd_list.push_back(cmd);
            if first {
                self.mod_cmd_timer(st);
            }
            self.ring_cmd_db(st);
            Ok(())
        }

        fn ring_cmd_db(&self, st: &XhciState) {
            if st.cmd_ring_state == CmdRingState::Running {
                self.ring_doorbell(0, 0);
            }
        }

        fn mod_cmd_timer(&self, st: &XhciState) {
            let Some(c) = st.cmd_list.front() else {
                return;
            };
            let deadline = monotonic_ns() + XHCI_CMD_DEFAULT_TIMEOUT_MS * 1_000_000;
            c.deadline.store(deadline, Ordering::Release);
            if let Some(t) = self.cmd_timer_ref() {
                t.mod_system_ms(XHCI_CMD_DEFAULT_TIMEOUT_MS);
            }
        }

        fn complete_cmd(cmd: Arc<XhciCommand>, cc: u8) {
            cmd.status.store(cc, Ordering::Release);
            if let Some(ref c) = cmd.completion {
                c.complete();
            }
        }

        fn cleanup_command_queue(st: &mut XhciState) {
            while let Some(c) = st.cmd_list.pop_front() {
                Self::complete_cmd(c, Cc::COMMAND_ABORTED);
            }
        }

        fn handle_cmd_completion(&self, st: &mut XhciState, ev: &Trb) {
            let slot_id = (ev.control >> 24) as u8;
            let mut cc = (ev.status >> 24) as u8;
            let cmd_dma = ev.parameter;
            if cc == Cc::COMMAND_RING_STOPPED {
                self.cmd_ring_stop.complete_all();
                return;
            }
            let (cmd_trb, deq_dma) = st.cmd_ring.dequeue_trb();
            if st.cmd_ring.is_empty() || cmd_dma != deq_dma {
                hk_mod::printkln!("xHCI: ERROR mismatched command completion event");
                return;
            }
            let Some(cmd) = st.cmd_list.front().cloned() else {
                return;
            };
            if cmd.trb_dma.load(Ordering::Acquire) != cmd_dma {
                hk_mod::printkln!("xHCI: Command completion event does not match command");
                return;
            }
            if let Some(t) = self.cmd_timer_ref() {
                t.cancel_system();
            }
            let marked = cmd.status.load(Ordering::Acquire) == Cc::COMMAND_ABORTED;
            if cc == Cc::COMMAND_ABORTED {
                st.cmd_ring_state = CmdRingState::Stopped;
            }
            if !(cc == Cc::COMMAND_ABORTED && marked) {
                match cmd_trb.get_type() {
                    trb_type::ENABLE_SLOT => {
                        let s = if cc == Cc::SUCCESS { slot_id } else { 0 };
                        cmd.slot_id.store(s, Ordering::Release);
                    }
                    trb_type::RESET_ENDPOINT => self.handle_cmd_reset_ep(st, &cmd_trb),
                    trb_type::SET_TR_DEQUEUE => self.handle_cmd_set_deq(st, &cmd_trb, cc),
                    trb_type::STOP_ENDPOINT if cmd.completion.is_none() => {
                        self.handle_cmd_stop_ep(st, &cmd_trb, cc)
                    }
                    trb_type::CMD_NOOP
                        if cmd.status.load(Ordering::Acquire) == Cc::COMMAND_RING_STOPPED =>
                    {
                        cc = Cc::COMMAND_RING_STOPPED;
                    }
                    _ => {}
                }
            }
            st.cmd_list.pop_front();
            self.mod_cmd_timer(st);
            Self::complete_cmd(cmd, cc);
            st.cmd_ring.inc_deq();
        }

        pub fn handle_command_timeout(&self) {
            let mut st = self.lock.lock();
            let Some(cur) = st.cmd_list.front().cloned() else {
                return;
            };
            if monotonic_ns() < cur.deadline.load(Ordering::Acquire) {
                return;
            }
            if cur.ty() == trb_type::STOP_ENDPOINT {
                hk_mod::printkln!("xHCI: host not responding to stop endpoint command");
                let (slot, dci) = (
                    (cur.trb.control >> 24) as u8,
                    ((cur.trb.control >> 16) & 0x1f) as u8,
                );
                if let Some(ep) = st.ep(slot, dci) {
                    ep.ep_state &= !ep_state::EP_STOP_CMD_PENDING;
                }
                let _ = self.halt();
                st.xhc_state |= xhc_state::HALTED;
                self.hc_died(&mut st);
                return;
            }
            cur.status.store(Cc::COMMAND_ABORTED, Ordering::Release);
            let crcr = self.regs.op.read64(op::CRCR);
            if crcr == !0 {
                self.hc_died(&mut st);
                return;
            }
            if st.cmd_ring_state == CmdRingState::Running && crcr as u32 & CMD_RING_RUNNING != 0 {
                hk_mod::printkln!("xHCI: command timeout, aborting the command ring");
                st.cmd_ring_state = CmdRingState::Aborted;
                self.abort_cmd_ring(st);
                return;
            }
            if st.xhc_state & xhc_state::REMOVING != 0 {
                Self::cleanup_command_queue(&mut st);
                return;
            }
            self.handle_stopped_cmd_ring(&mut st);
        }

        fn abort_cmd_ring(&self, st: IrqSpinlockGuard<'_, alloc::boxed::Box<XhciState>>) {
            self.cmd_ring_stop.reinit();
            let crcr = st.cmd_ring.next_dma() | CMD_RING_ABORT;
            self.regs.op.write64(op::CRCR, crcr);
            drop(st);
            let stopped = poll_until(5_000_000, 100, || {
                self.read_op(op::CRCR) & CMD_RING_RUNNING == 0
            });
            let completed = stopped && self.cmd_ring_stop.wait_timeout_ms(2000);
            let mut st = self.lock.lock();
            if !stopped {
                hk_mod::printkln!("xHCI: Abort failed to stop command ring");
                let _ = self.halt();
                st.xhc_state |= xhc_state::HALTED;
                self.hc_died(&mut st);
            } else if !completed {
                Self::cleanup_command_queue(&mut st);
            } else {
                self.handle_stopped_cmd_ring(&mut st);
            }
        }

        fn handle_stopped_cmd_ring(&self, st: &mut XhciState) {
            let XhciState {
                cmd_list, cmd_ring, ..
            } = st;
            for c in cmd_list.iter() {
                if c.status.load(Ordering::Acquire) == Cc::COMMAND_ABORTED {
                    c.status.store(Cc::COMMAND_RING_STOPPED, Ordering::Release);
                    cmd_ring.noop_at(c.trb_dma.load(Ordering::Acquire));
                }
            }
            st.cmd_ring_state = CmdRingState::Running;
            if !st.cmd_ring.is_empty() && st.xhc_state & xhc_state::DYING == 0 {
                self.mod_cmd_timer(st);
                self.ring_cmd_db(st);
            }
        }

        pub fn hc_died(&self, st: &mut XhciState) {
            if st.xhc_state & xhc_state::DYING != 0 {
                return;
            }
            st.xhc_state |= xhc_state::DYING;
            Self::cleanup_command_queue(st);
            for dev in st.devs.iter_mut().flatten() {
                for ep in dev.eps.iter_mut() {
                    kill_ep_tds(ep, Err(UsbError::Shutdown));
                }
            }
        }

        pub(crate) fn xhci_urb_enqueue(
            &self,
            urb: *const HkUsbUrb,
            req: &HkUsbUrbReq,
        ) -> Result<(), UsbError> {
            let slot = req.slot_id;
            let dci = req_dci(req.ep_type, req.ep_addr);
            let len = req.len;
            xhci_trace!(
                2,
                "slot={} ep={:#04x} dci={} len={}",
                slot,
                req.ep_addr,
                dci,
                len
            );
            let maxp = self
                .lock
                .lock()
                .ep(slot, dci)
                .filter(|e| e.ring.is_some())
                .ok_or(UsbError::NoDevice)?
                .maxp;
            let trbs = match (req.ep_type, req.has_setup) {
                (EndpointType::Control, true) => {
                    let sp = SetupPacket::from_bytes(req.setup);
                    self.ctrl_trbs(req.dma_addr, &sp, len, maxp)
                }
                (EndpointType::Bulk | EndpointType::Interrupt, false) => bulk_trbs(
                    req.dma_addr,
                    len,
                    (req.ep_addr & 0x80) != 0,
                    maxp,
                    self.hci_version,
                ),
                _ => return Err(UsbError::InvalidParam),
            }
            .ok_or(UsbError::NoResources)?;

            let mut st = self.lock.lock();
            if st.xhc_state & (xhc_state::DYING | xhc_state::HALTED) != 0 {
                return Err(UsbError::Shutdown);
            }
            let ep = st.ep(slot, dci).ok_or(UsbError::NoDevice)?;
            if ep.ep_state & ep_state::EP_SOFT_CLEAR_TOGGLE != 0 {
                hk_mod::printkln!("xHCI: Can't enqueue URB while manually clearing toggle");
                return Err(UsbError::InvalidParam);
            }
            self.prepare_ring(ep, trbs.len())?;
            let ring = ep.ring.as_mut().ok_or(UsbError::NoDevice)?;
            let span = ring.enqueue_td(&trbs);
            xhci_trace!(
                3,
                "slot={} dci={} trb@{:#x} n={}",
                slot,
                dci,
                ring.dma_of(span.start),
                span.n
            );
            // SAFETY: bump URB refcount for the TD on the ring; consumed by `td_cleanup`.
            let owned_urb = unsafe { hk_usb_urb_get(urb) };
            ep.tds.push_back(Td {
                urb: owned_urb,
                slot_id: slot,
                ep_addr: req.ep_addr,
                ep_type: req.ep_type,
                requested: len,
                actual_length: 0,
                span,
                cancel: TdCancel::None,
                status: Ok(()),
                urb_length_set: false,
            });
            let ep_st = ep.ep_state;
            self.ring_ep_doorbell(ep_st, slot, dci);
            Ok(())
        }

        fn prepare_ring(&self, ep: &mut VirtEp, n: usize) -> Result<(), UsbError> {
            let ring = ep.ring.as_mut().ok_or(UsbError::NoDevice)?;
            let need = ring.segs_needed(n);
            if need > 0 {
                let shift = ring.expand_atomic(self.dma_mask, need).ok_or_else(|| {
                    hk_mod::printkln!("xHCI: Ring expansion failed");
                    UsbError::NoResources
                })?;
                for td in ep.tds.iter_mut() {
                    td.span.start = shift.apply(td.span.start);
                }
                ep.queued_deq = ep.queued_deq.map(|i| shift.apply(i));
            }
            if ep.tds.len() == ep.tds.capacity() {
                let more = ep.tds.len().max(1);
                with_gfp_atomic(|| ep.tds.try_reserve(more)).map_err(|_| UsbError::NoResources)?;
            }
            Ok(())
        }

        fn ctrl_trbs(
            &self,
            dma_addr: u64,
            setup: &SetupPacket,
            len: usize,
            maxp: u16,
        ) -> Option<Vec<Trb>> {
            let is_in = setup.is_in();
            let trt = match (self.hci_version >= 0x100, len > 0, is_in) {
                (true, true, true) => 3,
                (true, true, false) => 2,
                _ => 0,
            };
            let mut trbs = Vec::new();
            trbs.try_reserve_exact(3).ok()?;
            trbs.push(Trb::setup_stage(&setup.bytes(), trt));
            if len > 0 {
                let mut d = Trb::data_stage(dma_addr, len as u32, is_in);
                d.set_td_size(td_remainder(self.hci_version, 0, len, len, maxp, true));
                trbs.push(d);
            }
            trbs.push(Trb::status_stage(!(len > 0 && is_in)));
            Some(trbs)
        }

        fn ring_ep_doorbell(&self, ep_st: u32, slot: u8, dci: u8) {
            let busy =
                ep_state::EP_STOP_CMD_PENDING | ep_state::SET_DEQ_PENDING | ep_state::EP_HALTED;
            if ep_st & busy == 0 {
                self.ring_doorbell(slot, dci);
            }
        }

        fn ring_doorbell_for_active_rings(&self, st: &mut XhciState, slot: u8, dci: u8) {
            if let Some(ep) = st.ep(slot, dci)
                && ep.ring.is_some()
                && !ep.tds.is_empty()
            {
                let s = ep.ep_state;
                self.ring_ep_doorbell(s, slot, dci);
            }
        }

        pub(crate) fn xhci_urb_dequeue(
            &self,
            urb: *const HkUsbUrb,
            status_code: i32,
        ) -> Result<(), UsbError> {
            let mut st = self.lock.lock();
            let dying = st.xhc_state & (xhc_state::DYING | xhc_state::HALTED) != 0;
            // Locate `(slot, dci, td_index)` matching `urb` pointer identity.
            let mut found = None;
            'outer: for (slot_idx, dev_opt) in st.devs.iter().enumerate() {
                let Some(dev) = dev_opt else { continue };
                for (ep_idx, ep) in dev.eps.iter().enumerate() {
                    if let Some(ti) = ep.tds.iter().position(|t| t.urb.cast_const() == urb) {
                        found = Some((slot_idx as u8, (ep_idx + 1) as u8, ti));
                        break 'outer;
                    }
                }
            }
            let (slot, dci, ti) = found.ok_or(UsbError::Idle)?;
            // SAFETY: `urb` is live while on `ep.tds`.
            let mark_rc = unsafe { hk_usb_urb_mark_unlinked(urb, status_code) };
            UsbError::from_code(mark_rc)?;

            let ep = st.ep(slot, dci).ok_or(UsbError::Idle)?;
            if let Some(r) = ep.ring.as_ref() {
                xhci_trace!(
                    5,
                    "Cancel URB slot {} ep {:#04x} at {:#x}",
                    slot,
                    ep.tds[ti].ep_addr,
                    r.dma_of(ep.tds[ti].span.start)
                );
            }
            if dying {
                if let Some(td) = ep.tds.remove(ti) {
                    td_cleanup(td);
                }
                return Ok(());
            }
            if ep.tds[ti].cancel == TdCancel::None {
                ep.tds[ti].cancel = TdCancel::Dirty;
            }
            let busy =
                ep_state::EP_STOP_CMD_PENDING | ep_state::EP_HALTED | ep_state::SET_DEQ_PENDING;
            if ep.ep_state & busy != 0 {
                return Ok(());
            }
            self.queue_stop_endpoint(&mut st, slot, dci)
        }

        fn alloc_nowait_cmd_atomic(trb: Trb) -> Result<Arc<XhciCommand>, UsbError> {
            with_gfp_atomic(|| try_arc(XhciCommand::new_nowait(trb)))
                .map_err(|_| UsbError::NoResources)
        }

        fn queue_stop_endpoint(
            &self,
            st: &mut XhciState,
            slot: u8,
            dci: u8,
        ) -> Result<(), UsbError> {
            let trb = slot_trb(trb_type::STOP_ENDPOINT, slot, dci, 0);
            let cmd = Self::alloc_nowait_cmd_atomic(trb)?;
            self.queue_command(st, cmd)?;
            if let Some(ep) = st.ep(slot, dci) {
                ep.ep_state |= ep_state::EP_STOP_CMD_PENDING;
                ep.stop_time = monotonic_ns();
            }
            Ok(())
        }

        fn handle_cmd_stop_ep(&self, st: &mut XhciState, trb: &Trb, cc: u8) {
            let (slot, dci) = (
                (trb.control >> 24) as u8,
                ((trb.control >> 16) & 0x1f) as u8,
            );
            let ctx_size = self.ctx_size;
            let Some(dev) = st.dev(slot) else {
                return;
            };
            let ctx_state = dev.out_ctx.ep_state(ctx_size, dci);
            let hw = dev.out_ctx.ep_deq(ctx_size, dci) & !0xf;
            let Some(ep) = usize::from(dci)
                .checked_sub(1)
                .and_then(|i| dev.eps.get_mut(i))
            else {
                return;
            };
            if cc == Cc::CONTEXT_STATE_ERROR {
                match ctx_state {
                    ep_ctx_state::HALTED => {
                        if ep.ep_state & ep_state::EP_HALTED == 0 {
                            let ti = ep.ring.as_ref().and_then(|r| {
                                let h = r.index_of(hw)?;
                                let first = ep.tds.iter().position(Td::on_ring)?;
                                r.td_contains(ep.tds[first].span, h).then_some(first)
                            });
                            if let Some(i) = ti {
                                ep.tds[i].status = Err(UsbError::BusError);
                            }
                            self.handle_halted_endpoint(st, slot, dci, ti, Reset::Hard);
                        }
                        if let Some(ep) = st.ep(slot, dci) {
                            ep.ep_state &= !ep_state::EP_STOP_CMD_PENDING;
                        }
                        return;
                    }
                    ep_ctx_state::STOPPED
                        if ep.ep_state & ep_state::EP_HALTED == 0
                            && monotonic_ns() < ep.stop_time + 100_000_000 =>
                    {
                        self.requeue_stop_endpoint(st, slot, dci);
                        return;
                    }
                    ep_ctx_state::RUNNING => {
                        self.requeue_stop_endpoint(st, slot, dci);
                        return;
                    }
                    _ => {}
                }
            }
            self.invalidate_cancelled_tds(st, slot, dci);
            if let Some(ep) = st.ep(slot, dci) {
                ep.ep_state &= !ep_state::EP_STOP_CMD_PENDING;
            }
            self.giveback_invalidated_tds(st, slot, dci);
            self.ring_doorbell_for_active_rings(st, slot, dci);
        }

        fn requeue_stop_endpoint(&self, st: &mut XhciState, slot: u8, dci: u8) {
            let trb = slot_trb(trb_type::STOP_ENDPOINT, slot, dci, 0);
            let queued =
                Self::alloc_nowait_cmd_atomic(trb).and_then(|cmd| self.queue_command(st, cmd));
            if queued.is_err()
                && let Some(ep) = st.ep(slot, dci)
            {
                ep.ep_state &= !ep_state::EP_STOP_CMD_PENDING;
            }
        }

        fn handle_tx_event(&self, st: &mut XhciState, ev: &Trb) {
            let slot = (ev.control >> 24) as u8;
            let dci = ((ev.control >> 16) & 0x1f) as u8;
            let mut cc = (ev.status >> 24) as u8;
            let remaining = (ev.status & 0xff_ffff) as usize;
            xhci_trace!(
                1,
                "slot={} dci={} cc={} residue={} trb@{:#x}",
                slot,
                dci,
                cc,
                remaining,
                ev.parameter
            );
            let ctx_size = self.ctx_size;
            let Some(dev) = st.dev(slot) else {
                return;
            };
            let ctx_state = dev.out_ctx.ep_state(ctx_size, dci);
            if ctx_state == ep_ctx_state::DISABLED {
                return;
            }
            let Some(ep) = usize::from(dci)
                .checked_sub(1)
                .and_then(|i| dev.eps.get_mut(i))
            else {
                return;
            };
            let Some(ring) = ep.ring.as_ref() else {
                return;
            };
            let Some(status) = tx_status(cc) else {
                hk_mod::printkln!(
                    "xHCI: unknown event condition {} for slot {} ep {}",
                    cc,
                    slot,
                    dci
                );
                return;
            };
            if cc == Cc::SUCCESS && remaining != 0 {
                cc = Cc::SHORT_PACKET;
            }
            let Some(idx) = ring.index_of(ev.parameter) else {
                if halted_host_endpoint(ctx_state, cc) {
                    self.handle_halted_endpoint(st, slot, dci, None, Reset::Hard);
                }
                return;
            };
            let found = ep
                .tds
                .iter()
                .position(|t| t.on_ring() && ring.td_contains(t.span, idx));
            let noop = ring.trb(idx).get_type() == TrbType::NO_OP;
            let Some(ti) = found else {
                if !is_stopped(cc) && halted_host_endpoint(ctx_state, cc) {
                    self.handle_halted_endpoint(st, slot, dci, None, Reset::Hard);
                } else if is_stopped(cc) || !ep.tds.iter().any(Td::on_ring) {
                } else if spurious_success(self.quirks, ep.old_cc) {
                    ep.old_cc = 0;
                } else {
                    hk_mod::printkln!(
                        "xHCI: event trb@{:#x} for slot {} ep {} not part of a TD",
                        ev.parameter,
                        slot,
                        dci
                    );
                }
                return;
            };
            ep.old_cc = cc;
            if noop {
                if halted_host_endpoint(ctx_state, cc) {
                    self.handle_halted_endpoint(st, slot, dci, Some(ti), Reset::Hard);
                }
                return;
            }
            ep.tds[ti].status = status;
            let event = TxEvent {
                idx,
                cc,
                remaining,
                ctx_state,
            };
            if ep.tds[ti].ep_type != EndpointType::Control {
                let off = self.quirks.contains(XhciQuirks::NO_SOFT_RETRY);
                match cc {
                    Cc::SUCCESS | Cc::SHORT_PACKET => ep.err_count = 0,
                    Cc::USB_TRANSACTION_ERROR if soft_retry(&mut ep.err_count, off) => {
                        ep.tds[ti].status = Ok(());
                        self.handle_halted_endpoint(st, slot, dci, Some(ti), Reset::Soft);
                        return;
                    }
                    _ => {}
                }
            }
            let finish = if ep.tds[ti].ep_type == EndpointType::Control {
                process_ctrl_td(ep, ti, &event)
            } else {
                process_bulk_intr_td(ep, ti, &event)
            };
            if finish {
                self.finish_td(st, slot, dci, ti, &event);
            }
        }

        fn finish_td(&self, st: &mut XhciState, slot: u8, dci: u8, ti: usize, ev: &TxEvent) {
            if is_stopped(ev.cc) {
                return;
            }
            if halted_host_endpoint(ev.ctx_state, ev.cc) {
                self.handle_halted_endpoint(st, slot, dci, Some(ti), Reset::Hard);
                return;
            }
            let Some(ep) = st.ep(slot, dci) else {
                return;
            };
            let Some(td) = ep.tds.remove(ti) else {
                return;
            };
            if let Some(r) = ep.ring.as_mut() {
                r.dequeue_past(td.span);
            }
            td_cleanup(td);
        }

        fn handle_halted_endpoint(
            &self,
            st: &mut XhciState,
            slot: u8,
            dci: u8,
            ti: Option<usize>,
            reset: Reset,
        ) {
            let Some(ep) = st.ep(slot, dci) else {
                return;
            };
            if reset == Reset::Hard {
                ep.ep_state |= ep_state::EP_HARD_CLEAR_TOGGLE;
            }
            if reset == Reset::Hard
                && let Some(td) = ti.and_then(|i| ep.tds.get_mut(i))
                && td.cancel == TdCancel::None
            {
                td.cancel = TdCancel::Halted;
            }
            if ep.ep_state & ep_state::EP_HALTED != 0 {
                return;
            }
            let mut trb = slot_trb(trb_type::RESET_ENDPOINT, slot, dci, 0);
            if reset == Reset::Soft {
                trb.control |= TRB_TSP;
            }
            let Ok(cmd) = Self::alloc_nowait_cmd_atomic(trb) else {
                hk_mod::printkln!(
                    "xHCI: ERROR queuing reset endpoint for slot {} ep {}",
                    slot,
                    dci
                );
                return;
            };
            if self.queue_command(st, cmd).is_ok()
                && let Some(ep) = st.ep(slot, dci)
            {
                ep.ep_state |= ep_state::EP_HALTED;
            }
        }

        fn handle_cmd_reset_ep(&self, st: &mut XhciState, trb: &Trb) {
            let (slot, dci) = (
                (trb.control >> 24) as u8,
                ((trb.control >> 16) & 0x1f) as u8,
            );
            self.invalidate_cancelled_tds(st, slot, dci);
            if let Some(ep) = st.ep(slot, dci) {
                ep.ep_state &= !ep_state::EP_HALTED;
            }
            self.giveback_invalidated_tds(st, slot, dci);
            if trb.control & TRB_TSP != 0 {
                self.ring_doorbell_for_active_rings(st, slot, dci);
            }
        }

        fn invalidate_cancelled_tds(&self, st: &mut XhciState, slot: u8, dci: u8) {
            let ctx_size = self.ctx_size;
            let Some(dev) = st.dev(slot) else {
                return;
            };
            let hw = dev.out_ctx.ep_deq(ctx_size, dci);
            let Some(ep) = usize::from(dci)
                .checked_sub(1)
                .and_then(|i| dev.eps.get_mut(i))
            else {
                return;
            };
            if ep.ep_state & ep_state::SET_DEQ_PENDING != 0 {
                return;
            }
            let Some(ring) = ep.ring.as_mut() else {
                return;
            };
            let hw_idx = ring.index_of(hw & !0xf);
            let mut cached: Option<usize> = None;
            for i in 0..ep.tds.len() {
                let (span, cancel) = (ep.tds[i].span, ep.tds[i].cancel);
                if !matches!(cancel, TdCancel::Dirty | TdCancel::Halted) {
                    continue;
                }
                xhci_trace!(
                    5,
                    "Removing canceled TD at {:#x} (slot {} ep {})",
                    ring.dma_of(span.start),
                    slot,
                    dci
                );
                ring.td_to_noop(span);
                if cancel == TdCancel::Halted || hw_idx.is_some_and(|h| ring.td_contains(span, h)) {
                    if let Some(c) = cached.replace(i) {
                        ep.tds[c].cancel = TdCancel::Cleared;
                    }
                    ep.tds[i].cancel = TdCancel::ClearingCache;
                } else {
                    ep.tds[i].cancel = TdCancel::Cleared;
                }
            }
            let Some(c) = cached else {
                return;
            };
            if self.move_dequeue_past_td(st, slot, dci, c).is_err()
                && let Some(ep) = st.ep(slot, dci)
            {
                for td in ep.tds.iter_mut() {
                    if td.cancel == TdCancel::ClearingCache {
                        td.cancel = TdCancel::Cleared;
                    }
                }
            }
        }

        fn move_dequeue_past_td(
            &self,
            st: &mut XhciState,
            slot: u8,
            dci: u8,
            ti: usize,
        ) -> Result<(), UsbError> {
            let ep = st.ep(slot, dci).ok_or(UsbError::NoDevice)?;
            let ring = ep.ring.as_ref().ok_or(UsbError::NoDevice)?;
            let span = ep.tds.get(ti).ok_or(UsbError::NoDevice)?.span;
            let (to, cycle) = ring.deq_past_td(span);
            let addr = ring.dma_of(to) | u64::from(cycle);
            let trb = slot_trb(trb_type::SET_TR_DEQUEUE, slot, dci, addr);
            let cmd = Self::alloc_nowait_cmd_atomic(trb)?;
            xhci_trace!(5, "Set TR Deq ptr slot {} ep {} to {:#x}", slot, dci, addr);
            self.queue_command(st, cmd)?;
            let ep = st.ep(slot, dci).ok_or(UsbError::NoDevice)?;
            ep.queued_deq = Some(to);
            ep.ep_state |= ep_state::SET_DEQ_PENDING;
            Ok(())
        }

        fn giveback_invalidated_tds(&self, st: &mut XhciState, slot: u8, dci: u8) {
            let Some(ep) = st.ep(slot, dci) else {
                return;
            };
            while let Some(i) = ep.tds.iter().position(|t| t.cancel == TdCancel::Cleared) {
                if let Some(td) = ep.tds.remove(i) {
                    td_cleanup(td);
                }
            }
        }

        fn handle_cmd_set_deq(&self, st: &mut XhciState, trb: &Trb, cc: u8) {
            let (slot, dci) = (
                (trb.control >> 24) as u8,
                ((trb.control >> 16) & 0x1f) as u8,
            );
            let ctx_size = self.ctx_size;
            let Some(dev) = st.dev(slot) else {
                return;
            };
            let deq = dev.out_ctx.ep_deq(ctx_size, dci) & !0xf;
            let Some(ep) = usize::from(dci)
                .checked_sub(1)
                .and_then(|i| dev.eps.get_mut(i))
            else {
                return;
            };
            if cc != Cc::SUCCESS {
                hk_mod::printkln!(
                    "xHCI: WARN Set TR Deq Ptr cmd failed for slot {} ep {}: code {}",
                    slot,
                    dci,
                    cc
                );
            } else if let (Some(ring), Some(to)) = (ep.ring.as_mut(), ep.queued_deq) {
                if ring.dma_of(to) == deq {
                    ring.set_dequeue(to);
                } else {
                    hk_mod::printkln!(
                        "xHCI: Mismatch between completed Set TR Deq Ptr command & xHCI internal state."
                    );
                }
            }
            for td in ep.tds.iter_mut() {
                if td.cancel == TdCancel::ClearingCache {
                    td.cancel = TdCancel::Cleared;
                }
            }
            ep.ep_state &= !ep_state::SET_DEQ_PENDING;
            ep.queued_deq = None;
            let more = ep
                .tds
                .iter()
                .any(|t| matches!(t.cancel, TdCancel::Dirty | TdCancel::Halted));
            self.giveback_invalidated_tds(st, slot, dci);
            if more {
                self.invalidate_cancelled_tds(st, slot, dci);
                self.ring_doorbell_for_active_rings(st, slot, dci);
                self.giveback_invalidated_tds(st, slot, dci);
            } else {
                self.ring_doorbell_for_active_rings(st, slot, dci);
            }
        }
    }

    struct TxEvent {
        idx: usize,
        cc: u8,
        remaining: usize,
        ctx_state: u8,
    }

    fn process_ctrl_td(ep: &mut VirtEp, ti: usize, ev: &TxEvent) -> bool {
        let Some(ring) = ep.ring.as_ref() else {
            return false;
        };
        let ty = ring.trb(ev.idx).get_type();
        let td = &mut ep.tds[ti];
        let requested = td.requested;
        let in_data = matches!(ty, TrbType::DATA_STAGE | TrbType::NORMAL);
        match ev.cc {
            Cc::SUCCESS if ty != TrbType::STATUS_STAGE => {
                td.status = Err(UsbError::Shutdown);
                return true;
            }
            Cc::SUCCESS | Cc::SHORT_PACKET => td.status = Ok(()),
            Cc::STOPPED_SHORT_PACKET => {
                if in_data {
                    td.actual_length = ev.remaining;
                }
                return true;
            }
            Cc::STOPPED => {
                td.actual_length = match ty {
                    TrbType::SETUP_STAGE => 0,
                    TrbType::STATUS_STAGE => requested,
                    _ => requested.saturating_sub(ev.remaining),
                };
                return true;
            }
            Cc::STOPPED_LENGTH_INVALID => return true,
            cc if cc == Cc::STALL_ERROR || halted_host_endpoint(ev.ctx_state, cc) => {
                if in_data {
                    td.actual_length = requested.saturating_sub(ev.remaining);
                } else if !td.urb_length_set {
                    td.actual_length = 0;
                }
                return true;
            }
            _ => {}
        }
        if ty == TrbType::SETUP_STAGE {
            return true;
        }
        if in_data {
            td.urb_length_set = true;
            td.actual_length = requested.saturating_sub(ev.remaining);
            return false;
        }
        if !td.urb_length_set {
            td.actual_length = requested;
        }
        true
    }

    fn process_bulk_intr_td(ep: &mut VirtEp, ti: usize, ev: &TxEvent) -> bool {
        let Some(ring) = ep.ring.as_ref() else {
            return false;
        };
        let td = &mut ep.tds[ti];
        let requested = td.requested;
        let trb_len = ring.trb(ev.idx).get_transfer_length() as usize;
        let n = match ev.cc {
            Cc::STOPPED_SHORT_PACKET => ev.remaining,
            Cc::STOPPED_LENGTH_INVALID => ring.sum_trb_lengths(td.span, ev.idx),
            _ if ev.idx == ring.td_end(td.span) => requested.saturating_sub(ev.remaining),
            _ => ring.sum_trb_lengths(td.span, ev.idx) + trb_len.saturating_sub(ev.remaining),
        };
        if matches!(ev.cc, Cc::SUCCESS | Cc::SHORT_PACKET) {
            td.status = Ok(());
        }
        td.actual_length = if ev.remaining > requested { 0 } else { n };
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xhci::XhciQuirks;

    #[test]
    fn soft_retry_and_spurious_success() {
        let mut n = 0;
        let tries: alloc::vec::Vec<bool> = (0..6).map(|_| soft_retry(&mut n, false)).collect();
        assert_eq!(tries, [true, true, true, true, false, false]);
        let mut q = 0;
        assert!(!soft_retry(&mut q, true));
        assert_eq!(q, 0);

        let sp = XhciQuirks::SPURIOUS_SUCCESS;
        assert!(spurious_success(sp, Cc::SHORT_PACKET));
        assert!(!spurious_success(XhciQuirks::EMPTY, Cc::SHORT_PACKET));
        assert!(!spurious_success(sp, Cc::SUCCESS));
    }
}
