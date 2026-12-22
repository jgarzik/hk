//! VT kernel console driver (`vt_console_driver`, Linux `drivers/tty/vt/vt.c`).
//!
//! Renders kernel `printk` lines onto `fg_console` (or `kmsg_redirect` VC)
//! when `KD_TEXT` is active, interpreting only `\n`, `\r`, `\b`, `\t`, and
//! printable bytes (no escape sequence parsing, matching Linux `vt_console_print`).
//! When `CONSOLE_SEM` is contended (e.g., IRQ-context `printk`), bytes queue
//! into a 4 KiB lock-protected ring and drain on `CONSOLE_SEM` release.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::console::ConsoleDriver;
use crate::sync::IrqSpinlock;
use crate::tty::Tty;

use super::{CONSOLE_SEM, FG_CONSOLE, MAX_NR_CONSOLES, VC_TABLE, VtGlobal, vt_tty_get_or_alloc};

/// Pending printk ring size when `CONSOLE_SEM` is contended.
const PENDING_CAP: usize = 4096;

struct PendingRing {
    buf: [u8; PENDING_CAP],
    head: usize,
    len: usize,
    dropped: usize,
}

impl PendingRing {
    const fn new() -> Self {
        Self {
            buf: [0; PENDING_CAP],
            head: 0,
            len: 0,
            dropped: 0,
        }
    }

    fn push(&mut self, data: &[u8]) {
        for &b in data {
            if self.len < PENDING_CAP {
                let tail = (self.head + self.len) % PENDING_CAP;
                self.buf[tail] = b;
                self.len += 1;
            } else {
                self.dropped += 1;
            }
        }
    }

    fn pop_chunk(&mut self, dst: &mut [u8]) -> (usize, usize) {
        let dropped = core::mem::take(&mut self.dropped);
        let n = self.len.min(dst.len());
        for slot in dst.iter_mut().take(n) {
            *slot = self.buf[self.head];
            self.head = (self.head + 1) % PENDING_CAP;
        }
        self.len -= n;
        (n, dropped)
    }

    fn is_empty(&self) -> bool {
        self.len == 0 && self.dropped == 0
    }
}

static VT_PRINTK_PENDING: IrqSpinlock<PendingRing> = IrqSpinlock::new(PendingRing::new());

/// Console index matched via `console=ttyN` (`0` = follow `fg_console`,
/// `1..=63` = pinned to VC `index - 1`).
static VT_CONSOLE_INDEX: AtomicUsize = AtomicUsize::new(0);

/// Static console name strings `"tty0"`..`"tty63"` for `ConsoleDriver::name()`.
const VT_CONSOLE_NAMES: [&str; 64] = [
    "tty0", "tty1", "tty2", "tty3", "tty4", "tty5", "tty6", "tty7", "tty8", "tty9", "tty10",
    "tty11", "tty12", "tty13", "tty14", "tty15", "tty16", "tty17", "tty18", "tty19", "tty20",
    "tty21", "tty22", "tty23", "tty24", "tty25", "tty26", "tty27", "tty28", "tty29", "tty30",
    "tty31", "tty32", "tty33", "tty34", "tty35", "tty36", "tty37", "tty38", "tty39", "tty40",
    "tty41", "tty42", "tty43", "tty44", "tty45", "tty46", "tty47", "tty48", "tty49", "tty50",
    "tty51", "tty52", "tty53", "tty54", "tty55", "tty56", "tty57", "tty58", "tty59", "tty60",
    "tty61", "tty62", "tty63",
];

/// Record the `console=ttyN` index matched during `con_init`.
pub(super) fn set_console_index(idx: usize) {
    VT_CONSOLE_INDEX.store(idx.min(MAX_NR_CONSOLES), Ordering::Release);
}

/// Render `data` directly to the active/redirected VC under `CONSOLE_SEM`.
///
/// Returns `true` if the bytes were rendered (or intentionally dropped because
/// the target VC is in `KD_GRAPHICS` or unallocated), or `false` if a
/// `try_lock` contended so the caller can queue `data` in `VT_PRINTK_PENDING`.
pub(super) fn render_printk_locked(g: &VtGlobal, data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    let target = if g.kmsg_redirect > 0 && g.kmsg_redirect <= MAX_NR_CONSOLES {
        g.kmsg_redirect - 1
    } else {
        FG_CONSOLE.load(Ordering::Acquire)
    };
    let Some(tbl) = VC_TABLE.try_lock() else {
        return false;
    };
    let Some(vc) = tbl[target].clone() else {
        return true;
    };
    drop(tbl);
    let sw = vc.ctl(g).sw;
    let Some(mut st) = vc.draw.try_lock() else {
        return false;
    };
    if st.kd_graphics {
        return true;
    }
    for &b in data {
        st.write_basic_byte(b, Some(sw), true);
    }
    st.flush_to(sw);
    true
}

/// Drain any printk bytes queued while `CONSOLE_SEM` was busy.
pub(super) fn drain_pending_locked(g: &VtGlobal) {
    let mut buf = [0u8; 256];
    loop {
        let (n, dropped) = VT_PRINTK_PENDING.lock().pop_chunk(&mut buf);
        if dropped > 0 {
            let _ = render_printk_locked(g, b"\n** printk messages dropped **\n");
        }
        if n == 0 {
            break;
        }
        if !render_printk_locked(g, &buf[..n]) {
            VT_PRINTK_PENDING.lock().push(&buf[..n]);
            break;
        }
    }
}

/// True if queued printk bytes are waiting to drain.
#[inline]
pub(super) fn has_pending() -> bool {
    !VT_PRINTK_PENDING.lock().is_empty()
}

/// Panic-path direct write to the active foreground VC without acquiring `CONSOLE_SEM`.
///
/// Uses `try_lock` on `VC_TABLE`, `vc.draw`, and the active `Consw` with zero
/// heap allocation so kernel panics always reach VGA/fbcon screens even if the
/// panicking CPU held `OUTPUT_LOCK` or `CONSOLE_SEM`.
pub(super) fn console_flush_on_panic(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let fg = FG_CONSOLE.load(Ordering::Acquire);
    let Some(vc) = VC_TABLE.try_lock().and_then(|t| t[fg].clone()) else {
        return;
    };
    let Some(mut st) = vc.draw.try_lock() else {
        return;
    };
    let sw = st.sw;
    if st.kd_graphics {
        return;
    }
    if sw.con_blank(&st, super::consw::BlankMode::Unblank) {
        st.mark_dirty_all();
    }
    for &b in data {
        st.write_basic_byte(b, Some(sw), true);
    }
    st.flush_to(sw);
}

/// Kernel VT console driver (Linux `vt_console_driver`).
pub struct VtConsole;

/// Global VT console driver instance.
pub static VT_CONSOLE: VtConsole = VtConsole;

impl ConsoleDriver for VtConsole {
    fn name(&self) -> &str {
        let idx = VT_CONSOLE_INDEX.load(Ordering::Acquire);
        VT_CONSOLE_NAMES[idx.min(MAX_NR_CONSOLES)]
    }

    fn write(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        if let Some(g) = CONSOLE_SEM.try_lock() {
            // Drain older queued bytes first to preserve chronological printk order.
            drain_pending_locked(&g);
            if !render_printk_locked(&g, data) {
                VT_PRINTK_PENDING.lock().push(data);
            }
            drop(g);
        } else if crate::printk::oops_in_progress() {
            console_flush_on_panic(data);
        } else {
            VT_PRINTK_PENDING.lock().push(data);
        }
    }

    fn has_tty(&self) -> bool {
        true
    }

    fn tty(&self) -> Option<Arc<Tty>> {
        let idx = VT_CONSOLE_INDEX.load(Ordering::Acquire);
        let vc_idx = if idx == 0 {
            FG_CONSOLE.load(Ordering::Acquire)
        } else {
            (idx - 1).min(MAX_NR_CONSOLES - 1)
        };
        vt_tty_get_or_alloc(vc_idx).ok()
    }
}
