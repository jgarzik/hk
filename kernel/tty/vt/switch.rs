//! Virtual terminal switching, `VT_PROCESS` handshake, `VT_EVENT` notifications,
//! blanking, `VT_DISALLOCATE`, and `VT_RESIZE` (Linux `drivers/tty/vt/vt_ioctl.c`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicUsize, Ordering};

use crate::signal::{PidType, SendInfo, Signal, kill_pid_info_type};
use crate::sync::IrqSpinlock;
use crate::sync::waitqueue::WaitQueue;
use crate::task::pid::Pid;
use crate::task::workqueue::{SYSTEM_WQ, Work};
use crate::tty::Winsize;
use crate::util::error::KernelError;
use crate::util::kfifo::Kfifo;

use super::consw::BlankMode;
use super::vc::{DEFAULT_PALETTE, KD_GRAPHICS, KD_TEXT, VT_PROCESS, Vc, VcState, VtMode};
use super::{
    CONSOLE_SEM, FG_CONSOLE, MAX_NR_CONSOLES, VC_TABLE, VtGlobal, tty0_active_changed,
    vc_allocate_locked, vcs, vt_busy, vt_tty_ptr,
};

// Linux uapi constants (include/uapi/linux/vt.h, kd.h)

pub const VT_ACKACQ: u64 = 0x02;

pub const VT_EVENT_SWITCH: u32 = 0x0001;
pub const VT_EVENT_BLANK: u32 = 0x0002;
pub const VT_EVENT_UNBLANK: u32 = 0x0004;
pub const VT_EVENT_RESIZE: u32 = 0x0008;
pub const VT_MAX_EVENT: u32 = 0x000f;

pub const KD_TEXT0: u64 = 0x02;
pub const KD_TEXT1: u64 = 0x03;

/// Linux `struct vt_event` (include/uapi/linux/vt.h).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct VtEvent {
    pub event: u32,
    pub oldev: u32,
    pub newev: u32,
    pub pad: [u32; 4],
}

crate::pod!(VtEvent {
    event,
    oldev,
    newev,
    pad,
});

// Allocation-free VT event ring (`VT_WAITEVENT` / `VT_WAITACTIVE`)

const EVENT_RING_CAP: usize = 32;

/// The last `EVENT_RING_CAP` VT events, numbered: a waiter remembers
/// the number it has seen up to and takes nothing out
struct VtEvents {
    recent: Kfifo<VtEvent, EVENT_RING_CAP>,
    /// Events ever posted: the number of the next one
    seq: u64,
}

impl VtEvents {
    const fn new() -> Self {
        Self {
            recent: Kfifo::new(VtEvent {
                event: 0,
                oldev: 0,
                newev: 0,
                pad: [0; 4],
            }),
            seq: 0,
        }
    }

    fn push(&mut self, ev: VtEvent) {
        if self.recent.is_full() {
            self.recent.skip();
        }
        self.recent.put(ev);
        self.seq = self.seq.wrapping_add(1);
    }

    /// Find the earliest event with sequence `>= from_seq` matching `mask`.
    fn find_since(&self, from_seq: u64, mask: u32) -> Option<(u64, VtEvent)> {
        let first = self.seq - self.recent.len() as u64;
        (first..)
            .zip(self.recent.iter())
            .find(|&(s, ev)| s >= from_seq && (ev.event & mask) != 0)
            .map(|(s, ev)| (s + 1, ev))
    }
}

/// Leaf lock protecting the recent VT events.
static VT_EVENT_LOCK: IrqSpinlock<VtEvents> = IrqSpinlock::new(VtEvents::new());
/// Wait queue woken on every posted VT event.
static VT_EVENT_WQ: WaitQueue = WaitQueue::new();

/// Post a VT event (`oldev`/`newev` are biased to 1-based user console numbers).
pub fn vt_event_post(event: u32, old_vc: usize, new_vc: usize) {
    let ev = VtEvent {
        event,
        oldev: (old_vc + 1) as u32,
        newev: (new_vc + 1) as u32,
        pad: [0; 4],
    };
    VT_EVENT_LOCK.lock().push(ev);
    VT_EVENT_WQ.wake_all();
}

/// Wait interruptibly for any VT event matching `mask` (Linux `vt_event_wait_ioctl`).
pub fn vt_event_wait(mask: u32) -> Result<VtEvent, KernelError> {
    if (mask & !VT_MAX_EVENT) != 0 {
        return Err(KernelError::InvalidArgument);
    }
    let start_seq = VT_EVENT_LOCK.lock().seq;
    let mut found: Option<VtEvent> = None;
    VT_EVENT_WQ.wait_event_interruptible(|| {
        if let Some((_, ev)) = VT_EVENT_LOCK.lock().find_since(start_seq, mask) {
            found = Some(ev);
            true
        } else {
            false
        }
    })?;
    found.ok_or(KernelError::Interrupted)
}

/// Wait interruptibly until 1-based console `n` (`1..=63`) becomes active
/// (Linux `vt_waitactive`).
pub fn vt_waitactive(n: usize) -> Result<(), KernelError> {
    if n == 0 || n > MAX_NR_CONSOLES {
        return Err(KernelError::NoDeviceOrAddress);
    }
    let mut cursor = VT_EVENT_LOCK.lock().seq;
    if FG_CONSOLE.load(Ordering::Acquire) + 1 == n {
        return Ok(());
    }
    VT_EVENT_WQ.wait_event_interruptible(|| {
        if FG_CONSOLE.load(Ordering::Acquire) + 1 == n {
            return true;
        }
        let ring = VT_EVENT_LOCK.lock();
        while let Some((next, ev)) = ring.find_since(cursor, VT_EVENT_SWITCH) {
            cursor = next;
            if ev.newev as usize == n {
                return true;
            }
        }
        FG_CONSOLE.load(Ordering::Acquire) + 1 == n
    })
}

// Blanking state

static CONSOLE_BLANKED: AtomicBool = AtomicBool::new(false);
static VESA_BLANK_MODE: AtomicU8 = AtomicU8::new(0);

#[inline]
pub fn is_blanked() -> bool {
    CONSOLE_BLANKED.load(Ordering::Acquire)
}

pub fn set_vesa_blank_mode(mode: u8) -> Result<(), KernelError> {
    if mode > 3 {
        return Err(KernelError::InvalidArgument);
    }
    VESA_BLANK_MODE.store(mode, Ordering::Release);
    Ok(())
}

/// Blank the foreground screen under `CONSOLE_SEM`.
pub fn do_blank_screen_locked(g: &VtGlobal, entering_gfx: bool) {
    let fg = FG_CONSOLE.load(Ordering::Acquire);
    let Some(vc) = VC_TABLE.lock()[fg].clone() else {
        return;
    };
    let mode = if entering_gfx {
        BlankMode::Normal
    } else {
        match VESA_BLANK_MODE.load(Ordering::Acquire) {
            1 => BlankMode::VsyncSuspend,
            2 => BlankMode::HsyncSuspend,
            3 => BlankMode::PowerDown,
            _ => BlankMode::Normal,
        }
    };
    let sw = vc.ctl(g).sw;
    {
        let st = vc.draw.lock();
        sw.con_cursor(&st, false);
        let _ = sw.con_blank(&st, mode);
    }
    CONSOLE_BLANKED.store(true, Ordering::Release);
    vt_event_post(VT_EVENT_BLANK, fg, fg);
}

/// Unblank and redraw the foreground screen under `CONSOLE_SEM`.
pub fn do_unblank_screen_locked(g: &VtGlobal) {
    let fg = FG_CONSOLE.load(Ordering::Acquire);
    let Some(vc) = VC_TABLE.lock()[fg].clone() else {
        return;
    };
    let sw = vc.ctl(g).sw;
    {
        let mut st = vc.draw.lock();
        if st.kd_graphics {
            return;
        }
        if sw.con_blank(&st, BlankMode::Unblank) {
            st.mark_dirty_all();
        }
        st.mark_dirty_all();
        st.flush_to(sw);
    }
    CONSOLE_BLANKED.store(false, Ordering::Release);
    vt_event_post(VT_EVENT_UNBLANK, fg, fg);
}

// Deferred console switch (`set_console` -> `CONSOLE_WORK` on `SYSTEM_WQ`)

/// Pending switch target (`-1` = none, `0..63` = VC index).
static WANT_CONSOLE: AtomicIsize = AtomicIsize::new(-1);
/// Previous foreground console index (lock-free mirror for `fn_lastcons`).
static LAST_CONSOLE: AtomicUsize = AtomicUsize::new(0);
/// Pending unblank request from keyboard input (Linux `do_poke_blanked_console`).
static POKE_BLANKED: AtomicBool = AtomicBool::new(false);
/// Deferred switch work item queued on `SYSTEM_WQ`.
static CONSOLE_WORK: spin::Once<Arc<IrqSpinlock<Work>>> = spin::Once::new();

/// Initialize the deferred VT switch work item (called from `vt::con_init`).
pub fn init() {
    CONSOLE_WORK.call_once(|| {
        crate::util::kalloc::arc_nofail(IrqSpinlock::new(Work::new(console_callback)))
    });
}

/// Return the previous foreground VC index (IRQ-safe).
#[inline]
pub fn last_console() -> usize {
    LAST_CONSOLE.load(Ordering::Acquire)
}

/// Return the pending switch target if any, else the current foreground VC index (IRQ-safe).
#[inline]
pub fn want_console_or_fg() -> usize {
    let w = WANT_CONSOLE.load(Ordering::Acquire);
    if w >= 0 && (w as usize) < MAX_NR_CONSOLES {
        w as usize
    } else {
        FG_CONSOLE.load(Ordering::Acquire).min(MAX_NR_CONSOLES - 1)
    }
}

/// Schedule unblanking if the console is currently blanked (IRQ-safe).
pub fn poke_blanked_console() {
    if !CONSOLE_BLANKED.load(Ordering::Acquire) {
        return;
    }
    POKE_BLANKED.store(true, Ordering::Release);
    if let Some(w) = CONSOLE_WORK.get() {
        SYSTEM_WQ.queue_work(Arc::clone(w));
    }
}

/// Request a foreground switch to 0-based VC `vc_idx` (IRQ-safe, Linux `set_console`).
pub fn set_console(vc_idx: usize) {
    if vc_idx >= MAX_NR_CONSOLES {
        return;
    }
    WANT_CONSOLE.store(vc_idx as isize, Ordering::Release);
    if let Some(w) = CONSOLE_WORK.get() {
        SYSTEM_WQ.queue_work(Arc::clone(w));
    }
}

/// Workqueue callback executing deferred console switches (Linux `console_callback`).
fn console_callback() {
    loop {
        let want = WANT_CONSOLE.swap(-1, Ordering::AcqRel);
        let poke = POKE_BLANKED.swap(false, Ordering::AcqRel);
        if want < 0 && !poke {
            break;
        }
        let mut g = CONSOLE_SEM.lock();
        if want >= 0 {
            let target = want as usize;
            if target < MAX_NR_CONSOLES {
                g.want_console = None;
                change_console_locked(target, &mut g);
            }
        }
        if poke && CONSOLE_BLANKED.load(Ordering::Acquire) {
            do_unblank_screen_locked(&g);
        }
    }
}

/// Deliver a VT handshake signal (`relsig` / `acqsig`) to `pid`.
/// Returns `true` if the target process is alive (and signal was accepted),
/// `false` if the process has exited or the signal number is invalid.
fn send_vt_signal(pid: &Pid, sig: i16) -> bool {
    let ksig = if sig == 0 {
        Ok(None)
    } else if sig > 0 && sig <= 64 {
        match Signal::new(sig as u32) {
            Some(s) => Ok(Some(s)),
            None => return false,
        }
    } else {
        return false;
    };
    kill_pid_info_type(pid, ksig, SendInfo::Kernel, PidType::Pid, |_, _| Ok(())).is_ok()
}

/// Reset a VC whose `VT_PROCESS` owner has died back to `VT_AUTO` + `KD_TEXT`
/// (Linux `reset_vc`). Caller holds `CONSOLE_SEM`.
pub fn reset_vc_locked(vc: &Vc, g: &mut VtGlobal) {
    let ctl = vc.ctl_mut(g);
    ctl.vt_mode = VtMode::default();
    ctl.vt_pid = None;
    ctl.vt_newvt = None;
    vc.kd_mode.store(KD_TEXT, Ordering::Release);
    super::keyboard::vt_reset_unicode(vc.num);
    let mut st = vc.draw.lock();
    st.kd_graphics = false;
    st.palette = DEFAULT_PALETTE;
    st.mark_dirty_all();
}

/// Front-end of a VT switch (Linux `change_console`). Caller holds `CONSOLE_SEM`.
pub fn change_console_locked(new_vc_idx: usize, g: &mut VtGlobal) {
    if new_vc_idx >= MAX_NR_CONSOLES || g.lock_switch {
        return;
    }
    let old_idx = FG_CONSOLE.load(Ordering::Acquire);
    if new_vc_idx == old_idx {
        return;
    }
    if VC_TABLE.lock()[new_vc_idx].is_none() {
        return;
    }
    let Some(old_vc) = VC_TABLE.lock()[old_idx].clone() else {
        return;
    };

    // Check `VT_PROCESS` release handshake on outgoing VC.
    let (is_process, relsig, pid) = {
        let ctl = old_vc.ctl_mut(g);
        if ctl.vt_mode.mode == VT_PROCESS {
            ctl.vt_newvt = Some(new_vc_idx);
            (true, ctl.vt_mode.relsig, ctl.vt_pid.clone())
        } else {
            (false, 0, None)
        }
    };

    if is_process {
        if let Some(ref p) = pid
            && send_vt_signal(p, relsig)
        {
            // Wait for owning process to call `VT_RELDISP`.
            return;
        }
        // Controlling process died: revert to `VT_AUTO` + `KD_TEXT` and switch.
        reset_vc_locked(&old_vc, g);
    }

    // Linux ignores switches out of `KD_GRAPHICS` in `VT_AUTO` mode.
    if old_vc.kd_mode.load(Ordering::Acquire) == KD_GRAPHICS {
        return;
    }

    complete_change_console_locked(new_vc_idx, g);
}

/// Back-end of a VT switch (Linux `complete_change_console`). Caller holds `CONSOLE_SEM`.
pub fn complete_change_console_locked(new_vc_idx: usize, g: &mut VtGlobal) {
    if new_vc_idx >= MAX_NR_CONSOLES {
        return;
    }
    let old_idx = FG_CONSOLE.load(Ordering::Acquire);
    if old_idx == new_vc_idx {
        return;
    }
    let Some(new_vc) = VC_TABLE.lock()[new_vc_idx].clone() else {
        return;
    };
    let old_vc = VC_TABLE.lock()[old_idx].clone();
    let old_vc_mode = old_vc
        .as_ref()
        .map_or(KD_TEXT, |v| v.kd_mode.load(Ordering::Acquire));

    // Hide cursor on outgoing VC before swapping foreground.
    if let Some(ref ovc) = old_vc {
        let old_sw = ovc.ctl(g).sw;
        let st = ovc.draw.lock();
        if !st.kd_graphics {
            old_sw.con_cursor(&st, false);
        }
    }

    g.last_console = old_idx;
    LAST_CONSOLE.store(old_idx, Ordering::Release);
    FG_CONSOLE.store(new_vc_idx, Ordering::Release);

    // Activate renderer for incoming VC.
    let new_was_graphics = {
        let new_sw = new_vc.ctl(g).sw;
        let mut st = new_vc.draw.lock();
        if !st.kd_graphics {
            CONSOLE_BLANKED.store(false, Ordering::Release);
            let _ = new_sw.con_blank(&st, BlankMode::Unblank);
            if new_sw.con_switch(&st) {
                st.mark_dirty_all();
            }
            st.flush_to(new_sw);
            false
        } else {
            true
        }
    };
    if !new_was_graphics {
        crate::gfx::fbcon::request_scanout_restore();
    }

    // Notify incoming VC's `VT_PROCESS` owner (or reset if it died).
    let (new_is_proc, acqsig, new_pid) = {
        let ctl = new_vc.ctl(g);
        if ctl.vt_mode.mode == VT_PROCESS {
            (true, ctl.vt_mode.acqsig, ctl.vt_pid.clone())
        } else {
            (false, 0, None)
        }
    };
    if new_is_proc {
        let alive = new_pid.as_ref().is_some_and(|p| send_vt_signal(p, acqsig));
        if !alive {
            reset_vc_locked(&new_vc, g);
            let cur_mode = new_vc.kd_mode.load(Ordering::Acquire);
            if new_was_graphics || old_vc_mode != cur_mode {
                if cur_mode == KD_TEXT {
                    let new_sw = new_vc.ctl(g).sw;
                    {
                        let mut st = new_vc.draw.lock();
                        let _ = new_sw.con_switch(&st);
                        st.mark_dirty_all();
                    }
                    do_unblank_screen_locked(g);
                    crate::gfx::fbcon::request_scanout_restore();
                } else {
                    do_blank_screen_locked(g, true);
                }
            }
        }
    }

    super::keyboard::vt_set_leds_compute_shiftstate();
    vt_event_post(VT_EVENT_SWITCH, old_idx, new_vc_idx);
    tty0_active_changed();
}

/// Handle `VT_RELDISP` ioctl under `CONSOLE_SEM` (Linux `vt_reldisp`).
pub fn vt_reldisp_locked(vc_idx: usize, arg: u64, g: &mut VtGlobal) -> Result<(), KernelError> {
    let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
        return Err(KernelError::NoDeviceOrAddress);
    };
    let pending_newvt = {
        let ctl = vc.ctl_mut(g);
        if ctl.vt_mode.mode != VT_PROCESS {
            return Err(KernelError::InvalidArgument);
        }
        if ctl.vt_newvt.is_none() {
            // Switched-to response: only `VT_ACKACQ` is valid.
            return if arg == VT_ACKACQ {
                Ok(())
            } else {
                Err(KernelError::InvalidArgument)
            };
        }
        if arg == 0 {
            // Switch refused by owning process.
            ctl.vt_newvt = None;
            return Ok(());
        }
        ctl.vt_newvt.take()
    };

    if let Some(newvt) = pending_newvt {
        let _ = vc_allocate_locked(newvt, g)?;
        complete_change_console_locked(newvt, g);
    }
    Ok(())
}

/// Handle `KDSETMODE` ioctl under `CONSOLE_SEM` (Linux `vt_kdsetmode`).
pub fn vt_kdsetmode_locked(vc_idx: usize, arg: u64, g: &VtGlobal) -> Result<(), KernelError> {
    let mode = match arg {
        x if x == u64::from(KD_GRAPHICS) => KD_GRAPHICS,
        x if x == u64::from(KD_TEXT) || x == KD_TEXT0 || x == KD_TEXT1 => KD_TEXT,
        _ => return Err(KernelError::InvalidArgument),
    };
    let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
        return Err(KernelError::NoDeviceOrAddress);
    };
    if vc.kd_mode.load(Ordering::Acquire) == mode {
        return Ok(());
    }
    vc.kd_mode.store(mode, Ordering::Release);
    vc.draw.lock().kd_graphics = mode == KD_GRAPHICS;

    if vc_idx == FG_CONSOLE.load(Ordering::Acquire) {
        if mode == KD_TEXT {
            do_unblank_screen_locked(g);
            crate::gfx::fbcon::request_scanout_restore();
        } else {
            do_blank_screen_locked(g, true);
        }
    }
    Ok(())
}

/// Handle `VT_DISALLOCATE` ioctl (Linux `vt_disallocate` / `vt_disallocate_all`).
pub fn vt_disallocate(arg: usize) -> Result<(), KernelError> {
    if arg > MAX_NR_CONSOLES {
        return Err(KernelError::NoDeviceOrAddress);
    }
    let g = CONSOLE_SEM.lock();
    if arg == 0 {
        for i in 1..MAX_NR_CONSOLES {
            if !vt_busy(i) {
                let taken = VC_TABLE.lock()[i].take();
                if let Some(vc) = taken {
                    let sw = vc.ctl(&g).sw;
                    sw.con_deinit(&mut vc.draw.lock());
                    // Remove `/dev/vcs{i+1}` under `CONSOLE_SEM` so a concurrent
                    // `vc_allocate_locked` cannot recreate the VC before removal.
                    vcs::vcs_remove_sysfs(i);
                }
            }
        }
    } else {
        let idx = arg - 1;
        if vt_busy(idx) {
            return Err(KernelError::Busy);
        }
        if idx > 0 {
            let taken = VC_TABLE.lock()[idx].take();
            if let Some(vc) = taken {
                let sw = vc.ctl(&g).sw;
                sw.con_deinit(&mut vc.draw.lock());
                vcs::vcs_remove_sysfs(idx);
            }
        }
    }
    Ok(())
}

/// Resize all allocated VCs to `(cols, rows)` (`VT_RESIZE` / `VT_RESIZEX`).
/// A `0` dimension preserves each VC's current width or height (matching Linux
/// `vc_resize`). Pre-allocates screen buffers outside `Vc.draw` and notifies
/// all resized ttys after dropping `CONSOLE_SEM`.
pub fn vt_resize_all(cols: usize, rows: usize) -> Result<(), KernelError> {
    if cols == 0 && rows == 0 {
        return Ok(());
    }
    let mut resized: [Option<(u16, u16)>; MAX_NR_CONSOLES] = [None; MAX_NR_CONSOLES];
    let mut err: Option<KernelError> = None;
    let fg;
    {
        let g = CONSOLE_SEM.lock();
        fg = FG_CONSOLE.load(Ordering::Acquire);
        for (i, slot) in resized.iter_mut().enumerate() {
            let Some(vc) = VC_TABLE.lock()[i].clone() else {
                continue;
            };
            let (cur_cols, cur_rows) = {
                let st = vc.draw.lock();
                (st.cols, st.rows)
            };
            let target_cols = if cols == 0 { cur_cols } else { cols };
            let target_rows = if rows == 0 { cur_rows } else { rows };
            let (max_cols, max_rows) = vc.ctl(&g).sw.default_size();
            if target_cols > max_cols || target_rows > max_rows {
                err = Some(KernelError::InvalidArgument);
                break;
            }
            let (ns, nu) = match VcState::alloc_buffers(target_cols, target_rows) {
                Ok(b) => b,
                Err(e) => {
                    err = Some(e);
                    break;
                }
            };
            let old_bufs = {
                let sw = vc.ctl(&g).sw;
                let mut st = vc.draw.lock();
                let old = st.resize_with_buffers(target_cols, target_rows, ns, nu);
                let _ = sw.con_resize(&mut st, target_cols, target_rows);
                if i == fg && !st.kd_graphics {
                    st.flush_to(sw);
                }
                old
            };
            drop(old_bufs);
            *slot = Some((target_cols as u16, target_rows as u16));
        }
    }
    let mut any_resized = false;
    for (i, slot) in resized.iter().enumerate() {
        if let Some((c, r)) = *slot {
            any_resized = true;
            if let Some(tty) = vt_tty_ptr(i) {
                tty.do_resize(Winsize {
                    ws_row: r,
                    ws_col: c,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                });
            }
        }
    }
    if any_resized {
        vt_event_post(VT_EVENT_RESIZE, fg, fg);
    }
    if let Some(e) = err { Err(e) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::{EVENT_RING_CAP, VT_EVENT_RESIZE, VT_EVENT_SWITCH, VtEvent, VtEvents};

    fn ev(event: u32, n: u32) -> VtEvent {
        VtEvent {
            event,
            oldev: 0,
            newev: n,
            pad: [0; 4],
        }
    }

    /// A waiter's cursor finds each matching event once, in order
    #[test]
    fn finds_events_after_the_cursor() {
        let mut r = VtEvents::new();
        assert!(r.find_since(0, VT_EVENT_SWITCH).is_none());
        r.push(ev(VT_EVENT_SWITCH, 1));
        r.push(ev(VT_EVENT_RESIZE, 2));
        r.push(ev(VT_EVENT_SWITCH, 3));
        let (next, e) = r.find_since(0, VT_EVENT_SWITCH).unwrap();
        assert_eq!((next, e.newev), (1, 1));
        let (next, e) = r.find_since(next, VT_EVENT_SWITCH).unwrap();
        assert_eq!((next, e.newev), (3, 3));
        assert!(r.find_since(next, VT_EVENT_SWITCH).is_none());
        // A cursor taken now sees only what comes later
        assert!(
            r.find_since(r.seq, VT_EVENT_SWITCH | VT_EVENT_RESIZE)
                .is_none()
        );
    }

    /// A full ring keeps the newest events, and their numbers
    #[test]
    fn old_events_fall_out() {
        let mut r = VtEvents::new();
        let n = EVENT_RING_CAP as u32 + 5;
        for i in 0..n {
            r.push(ev(VT_EVENT_SWITCH, i));
        }
        let (next, e) = r.find_since(0, VT_EVENT_SWITCH).unwrap();
        assert_eq!((next, e.newev), (6, 5));
        let (next, e) = r.find_since(u64::from(n) - 1, VT_EVENT_SWITCH).unwrap();
        assert_eq!((next, e.newev), (u64::from(n), n - 1));
    }
}
