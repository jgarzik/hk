//! Safe dynamic tracepoint system wrappers for `.ko` modules.

use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::drv_abi::{
    HkTraceEvent, HkTraceSystem, hk_trace_emit, hk_trace_event_enabled, hk_trace_register_system,
    hk_trace_unregister_system,
};
use crate::err::{ENOMEM, ModResult};

/// Handle to one trace event registered inside a [`TraceSystemHandle`].
#[derive(Clone, Copy)]
pub struct TraceEventHandle {
    raw: *const HkTraceEvent,
}

// SAFETY: `TraceEvent` is read lock-free via `AtomicBool` in the kernel.
unsafe impl Send for TraceEventHandle {}
// SAFETY: same as Send.
unsafe impl Sync for TraceEventHandle {}

impl TraceEventHandle {
    pub const fn null() -> Self {
        Self {
            raw: core::ptr::null(),
        }
    }

    #[inline]
    pub fn enabled(self) -> bool {
        if self.raw.is_null() {
            return false;
        }
        // SAFETY: `self.raw` is live until its owning `TraceSystemHandle` drops.
        unsafe { hk_trace_event_enabled(self.raw) }
    }

    /// Format and emit a trace event only if enabled.
    pub fn emit(self, args: fmt::Arguments<'_>) {
        if !self.enabled() {
            return;
        }
        struct Cut<'a> {
            buf: &'a mut [u8],
            len: usize,
        }
        impl Write for Cut<'_> {
            fn write_str(&mut self, s: &str) -> fmt::Result {
                let rem = self.buf.len().saturating_sub(self.len);
                let n = s.len().min(rem);
                self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
                self.len += n;
                Ok(())
            }
        }
        let mut buf = [0u8; 256];
        let mut w = Cut {
            buf: &mut buf,
            len: 0,
        };
        let _ = w.write_fmt(args);
        let len = w.len;
        // SAFETY: `self.raw` is live; `buf[..len]` is valid UTF-8.
        unsafe { hk_trace_emit(self.raw, buf.as_ptr(), len) };
    }
}

/// Registered dynamic trace system; unregisters and removes its tracefs subtree on `Drop`.
pub struct TraceSystemHandle {
    raw: *mut HkTraceSystem,
    events: Vec<TraceEventHandle>,
}

// SAFETY: `HkTraceSystem` is kernel-managed and synchronized under `EVENT_MUTEX`.
unsafe impl Send for TraceSystemHandle {}
// SAFETY: same as Send.
unsafe impl Sync for TraceSystemHandle {}

impl TraceSystemHandle {
    pub fn register(name: &str, event_names: &[&str]) -> ModResult<Self> {
        let mut ptrs = Vec::new();
        let mut lens = Vec::new();
        let mut out = Vec::new();
        ptrs.try_reserve_exact(event_names.len())
            .map_err(|_| ENOMEM)?;
        lens.try_reserve_exact(event_names.len())
            .map_err(|_| ENOMEM)?;
        out.try_reserve_exact(event_names.len())
            .map_err(|_| ENOMEM)?;
        for &en in event_names {
            ptrs.push(en.as_ptr());
            lens.push(en.len());
            out.push(core::ptr::null::<HkTraceEvent>());
        }
        let mut events = Vec::new();
        events
            .try_reserve_exact(event_names.len())
            .map_err(|_| ENOMEM)?;
        // SAFETY: all slices have length `event_names.len()` and remain valid during the call.
        let raw = unsafe {
            hk_trace_register_system(
                name.as_ptr(),
                name.len(),
                ptrs.as_ptr(),
                lens.as_ptr(),
                event_names.len(),
                out.as_mut_ptr(),
            )
        };
        if raw.is_null() {
            return Err(ENOMEM);
        }
        for p in out {
            events.push(TraceEventHandle { raw: p });
        }
        Ok(Self { raw, events })
    }

    #[inline]
    pub fn event(&self, idx: usize) -> TraceEventHandle {
        self.events
            .get(idx)
            .copied()
            .unwrap_or(TraceEventHandle::null())
    }
}

impl Drop for TraceSystemHandle {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            // SAFETY: `self.raw` came from `hk_trace_register_system`.
            unsafe { hk_trace_unregister_system(self.raw) };
        }
    }
}
