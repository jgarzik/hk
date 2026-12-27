//! Trace ring buffer and its tracefs files (Linux kernel/trace:
//! ring_buffer.c, trace.c's `trace` file, trace_events.c's enable
//! files; the filesystem is `fs::filesystems::tracefs`)
//!
//! Trace events (`emit`) are formatted at the call into a per-CPU ring
//! of records, overwriting the oldest when full (Linux's default
//! overwrite mode); they never reach printk or the consoles, so a
//! console driver's own code paths may be traced. tracefs (mounted at
//! /sys/kernel/tracing) shows the rings, merged by timestamp, in its
//! `trace` file in Linux's format.
//!
//! Events belong to systems (`TraceSystem`, Linux TRACE_SYSTEM), each
//! registered with its events at init; an event records only while
//! enabled, through tracefs's `events/[<system>/[<event>/]]enable` or
//! the `trace_event=` boot parameter (Linux kernel/trace/
//! trace_events.c).
//!
//! The buffers are allocated when an event is first enabled, at boot
//! for `trace_event=` (Linux keeps them minimal until tracing is used:
//! tracing_update_buffers).
//!
//! ## Locking
//!
//! Each CPU's ring is an `IrqSpinlock` leaf (`emit` runs in any
//! context: hardirq, under any lock). A reader copies each ring out
//! under its lock into a buffer allocated before taking it, then
//! formats with no lock held. `EVENT_MUTEX` (sleeping, Linux
//! event_mutex) holds the registered systems and serializes enabling,
//! which allocates the rings under it; an event's flag is an atomic
//! the emitters read lock-free. A system's tracefs directories are made
//! under it (`EVENT_MUTEX` -> the tracefs directory's i_rwsem); an
//! enable file's write takes it under that file's i_rwsem.

use crate::util::string::until_nul;
use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use spin::Once;

use crate::fs::KernelError;
use crate::fs::dentry::DentryRef;
use crate::fs::filesystems::tracefs::{self, TraceFops};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::libfs;
use crate::sync::{IrqSpinlock, Mutex};
use crate::util::kalloc::{arc_nofail, try_arc};
use crate::util::kmem::try_vec;

/// Bytes of each CPU's ring
const RING_SIZE: usize = 64 * 1024;
/// Longest event text kept (the rest is cut)
const TEXT_MAX: usize = 256;
/// Record header: length u16, pid u32, timestamp u64, comm [u8; 16];
/// the text ("event: ...") follows
const HDR: usize = 2 + 4 + 8 + 16;

/// A CPU's ring of records (Linux ring_buffer_per_cpu): bytes from
/// `head` (oldest) for `used`, wrapping
struct Ring {
    buf: Vec<u8>,
    head: usize,
    used: usize,
    /// Records written, and those overwritten (Linux entries/overrun)
    written: u64,
    overrun: u64,
}

impl Ring {
    fn put(&mut self, at: usize, b: &[u8]) {
        let n = self.buf.len();
        for (i, &x) in b.iter().enumerate() {
            self.buf[(at + i) % n] = x;
        }
    }

    fn get(&self, at: usize, b: &mut [u8]) {
        let n = self.buf.len();
        for (i, x) in b.iter_mut().enumerate() {
            *x = self.buf[(at + i) % n];
        }
    }

    /// Length of the oldest record
    fn first_len(&self) -> usize {
        let mut l = [0u8; 2];
        self.get(self.head, &mut l);
        usize::from(u16::from_le_bytes(l))
    }

    /// Append one record, dropping the oldest ones for room
    fn push(&mut self, hdr: &[u8; HDR], text: &[u8]) {
        let len = HDR + text.len();
        while self.buf.len() - self.used < len {
            let l = self.first_len();
            self.head = (self.head + l) % self.buf.len();
            self.used -= l;
            self.overrun += 1;
        }
        let at = (self.head + self.used) % self.buf.len();
        self.put(at, hdr);
        self.put(at + HDR, text);
        self.used += len;
        self.written += 1;
    }

    /// Copy the records out, oldest first, into `out` (sized
    /// `RING_SIZE` by the caller)
    fn copy_out(&self, out: &mut Vec<u8>) {
        out.resize(self.used, 0);
        self.get(self.head, out);
    }
}

crate::percpu! {
    /// Each CPU's ring, once allocated
    static RINGS: Once<Box<IrqSpinlock<Ring>>> = Once::new();
}

crate::percpu! {
    /// Recursion guard for `tp_printk`: a tracepoint emitted inside
    /// printk/console skips the printk mirror
    static IN_TP_PRINTK: AtomicBool = AtomicBool::new(false);
}

/// Mirror trace events to printk (Linux `tp_printk` boot parameter)
static TP_PRINTK: AtomicBool = AtomicBool::new(false);

/// Comma-separated `trace_event=` specifications collected during
/// `cmdline::parse_cmdline` (Linux `bootup_event_buf`). Sized to
/// `COMMAND_LINE_SIZE` under a spin leaf so early boot does no heap
/// allocation, never truncates real command lines, and never nests with
/// `EVENT_MUTEX`. Intentionally not `Copy`/`Clone` so callers cannot put a
/// 2 KiB stack copy on the 16 KiB kernel stack.
struct BootEventBuf {
    buf: [u8; crate::cmdline::COMMAND_LINE_SIZE],
    len: usize,
}

impl BootEventBuf {
    const fn new() -> Self {
        Self {
            buf: [0; crate::cmdline::COMMAND_LINE_SIZE],
            len: 0,
        }
    }

    fn push_list(&mut self, list: &str) {
        for spec in list.split(',').filter(|s| !s.is_empty()) {
            let need = spec.len() + usize::from(self.len > 0);
            if self.len + need > self.buf.len() {
                crate::printkln!(
                    "WARN: trace: trace_event= buffer full ({} bytes), dropping '{}'",
                    self.buf.len(),
                    spec
                );
                break;
            }
            if self.len > 0 {
                self.buf[self.len] = b',';
                self.len += 1;
            }
            self.buf[self.len..self.len + spec.len()].copy_from_slice(spec.as_bytes());
            self.len += spec.len();
        }
    }

    #[cfg(test)]
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }
}

static BOOT_EVENTS: crate::sync::Spinlock<BootEventBuf> =
    crate::sync::Spinlock::new(BootEventBuf::new());

/// Interpret a `tp_printk` boot parameter value (Linux `set_tracepoint_printk`:
/// bare `tp_printk` or any value other than `0` / `off` enables it).
fn parse_tp_printk_val(val: Option<&str>) -> bool {
    val.is_none_or(|v| v != "0" && v != "off")
}

/// Boot parameter handler for `tp_printk[=<val>]`.
pub fn setup_tp_printk(val: Option<&str>) {
    TP_PRINTK.store(parse_tp_printk_val(val), Ordering::Relaxed);
}

/// Boot parameter handler for `trace_event=<system>[:<event>][,...]`.
pub fn setup_trace_event(val: Option<&str>) {
    if let Some(list) = val
        && !list.is_empty()
    {
        BOOT_EVENTS.lock().push_list(list);
    }
}

/// Snapshot the boot-time `trace_event=` buffer onto the heap without placing
/// a `COMMAND_LINE_SIZE` copy on the 16 KiB kernel stack and without
/// allocating under `BOOT_EVENTS`.
fn snapshot_boot_events() -> Result<Option<Vec<u8>>, KernelError> {
    loop {
        let len = BOOT_EVENTS.lock().len;
        if len == 0 {
            return Ok(None);
        }
        let mut out = try_vec(len, 0u8)?;
        let guard = BOOT_EVENTS.lock();
        if guard.len == len {
            out.copy_from_slice(&guard.buf[..len]);
            return Ok(Some(out));
        }
    }
}

/// Events dropped for lack of a ring
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// Allocate every CPU's ring not allocated yet (Linux
/// tracing_update_buffers); thread context, under `EVENT_MUTEX`
fn update_buffers() -> Result<(), KernelError> {
    for cpu in 0..crate::cpu::nr_cpu_ids() {
        let slot = RINGS.get(cpu);
        if slot.get().is_some() {
            continue;
        }
        let ring = IrqSpinlock::new(Ring {
            buf: try_vec(RING_SIZE, 0u8)?,
            head: 0,
            used: 0,
            written: 0,
            overrun: 0,
        });
        let b = crate::util::kalloc::try_box(ring)?;
        slot.call_once(|| b);
    }
    Ok(())
}

/// A trace event (Linux trace_event_call and its trace_event_file's
/// enable flag)
pub struct TraceEvent {
    name: Cow<'static, str>,
    enabled: AtomicBool,
}

impl TraceEvent {
    pub const fn new(name: &'static str) -> Self {
        Self {
            name: Cow::Borrowed(name),
            enabled: AtomicBool::new(false),
        }
    }

    fn new_owned(name: String) -> Self {
        Self {
            name: Cow::Owned(name),
            enabled: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Recording (lock-free: the tracepoint's static key; Acquire pairs
    /// with Release in `enable_event` so ring init is visible first)
    #[inline]
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }
}

/// Static compile-time descriptor for a built-in trace system.
pub struct StaticTraceSystem {
    pub name: &'static str,
    pub events: &'static [&'static TraceEvent],
}

enum TraceEvents {
    Static(&'static [&'static TraceEvent]),
    Owned(Box<[TraceEvent]>),
}

/// A trace system and its events (Linux TRACE_SYSTEM), owned by an `Arc`
/// so open tracefs `enable` inodes keep dynamic systems alive until closed.
pub struct TraceSystem {
    pub name: Cow<'static, str>,
    events: TraceEvents,
}

impl TraceSystem {
    fn from_static(sys: &'static StaticTraceSystem) -> Self {
        Self {
            name: Cow::Borrowed(sys.name),
            events: TraceEvents::Static(sys.events),
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        match &self.events {
            TraceEvents::Static(s) => s.len(),
            TraceEvents::Owned(b) => b.len(),
        }
    }

    pub fn event(&self, idx: usize) -> Option<&TraceEvent> {
        match &self.events {
            TraceEvents::Static(s) => s.get(idx).copied(),
            TraceEvents::Owned(b) => b.get(idx),
        }
    }

    fn iter_events(&self) -> TraceEventIter<'_> {
        TraceEventIter { sys: self, idx: 0 }
    }
}

struct TraceEventIter<'a> {
    sys: &'a TraceSystem,
    idx: usize,
}

impl<'a> Iterator for TraceEventIter<'a> {
    type Item = &'a TraceEvent;

    fn next(&mut self) -> Option<Self::Item> {
        let ev = self.sys.event(self.idx)?;
        self.idx += 1;
        Some(ev)
    }
}

/// RAII registration guard for a dynamically registered [`TraceSystem`];
/// dropping unregisters the system and tears down its tracefs subtree.
pub struct TraceSystemReg(Option<Arc<TraceSystem>>);

impl TraceSystemReg {
    pub fn system(&self) -> &Arc<TraceSystem> {
        self.0.as_ref().expect("TraceSystemReg active")
    }

    /// Transfer ownership into a raw `*mut TraceSystem` for FFI handles.
    pub fn into_raw(mut self) -> *mut TraceSystem {
        Arc::into_raw(self.0.take().expect("TraceSystemReg active")).cast_mut()
    }

    /// Reclaim a `TraceSystemReg` previously converted with [`Self::into_raw`].
    ///
    /// # Safety
    /// `ptr` must have been returned by [`Self::into_raw`] and not yet reclaimed.
    pub unsafe fn from_raw(ptr: *mut TraceSystem) -> Self {
        // SAFETY: caller guarantees `ptr` came from `TraceSystemReg::into_raw`.
        Self(Some(unsafe { Arc::from_raw(ptr) }))
    }
}

impl Drop for TraceSystemReg {
    fn drop(&mut self) {
        if let Some(sys) = self.0.take() {
            unregister_system(&sys);
        }
    }
}

struct RegisteredSystem {
    sys: Arc<TraceSystem>,
    dir: Option<DentryRef>,
}

/// The registered systems and their tracefs directories (Linux event_mutex)
static EVENT_MUTEX: Mutex<Vec<RegisteredSystem>> = Mutex::new(Vec::new());

/// Turn `ev` on or off (Linux ftrace_event_enable_disable), the rings
/// allocated first; under `EVENT_MUTEX`
fn enable_event(ev: &TraceEvent, on: bool) -> Result<(), KernelError> {
    if on {
        update_buffers()?;
    }
    ev.enabled.store(on, Ordering::Release);
    Ok(())
}

/// Set or clear the events of `systems` that `spec` names (Linux
/// ftrace_set_clr_event): `<system>:<event>`, either side empty or `*`
/// for any, or a bare name matching an event or a system. EINVAL if it
/// names none
fn set_clr(systems: &[&TraceSystem], spec: &str, on: bool) -> Result<(), KernelError> {
    let any = |s: &str| s.is_empty() || s == "*";
    let (matches, sub, event) = match spec.split_once(':') {
        Some((sub, ev)) => (None, (!any(sub)).then_some(sub), (!any(ev)).then_some(ev)),
        None => (Some(spec), None, None),
    };
    let (mut matched, mut err) = (false, None);
    for sys in systems {
        let sys_name = &*sys.name;
        for ev in sys.iter_events() {
            let ev_name = ev.name();
            if matches.is_some_and(|m| m != ev_name && m != sys_name)
                || sub.is_some_and(|s| s != sys_name)
                || event.is_some_and(|e| e != ev_name)
            {
                continue;
            }
            matched = true;
            // The first error is returned, the rest still set (Linux eret)
            if let Err(e) = enable_event(ev, on) {
                err.get_or_insert(e);
            }
        }
    }
    match (matched, err) {
        (false, _) => Err(KernelError::InvalidArgument),
        (true, Some(e)) => Err(e),
        (true, None) => Ok(()),
    }
}

/// Register a built-in static trace system (thread context, after `init`): its
/// tracefs directories, then the boot parameter's events among them
/// (Linux trace_module_add_events, early_enable_events)
pub fn register_system(sys: &'static StaticTraceSystem) {
    let sys = arc_nofail(TraceSystem::from_static(sys));
    let _ = register_system_inner(sys);
}

fn register_system_inner(sys: Arc<TraceSystem>) -> Result<(), KernelError> {
    // Snapshot boot-time `trace_event=` specs before locking `EVENT_MUTEX`
    // so `BOOT_EVENTS` stays an isolated spin leaf.
    let boot_events = snapshot_boot_events()?;
    let mut systems = EVENT_MUTEX.lock();
    systems
        .try_reserve(1)
        .map_err(|_| KernelError::OutOfMemory)?;
    let dir = if let Some(events) = EVENTS_DIR.get()
        && let Ok(d) = tracefs::create_dir(sys.name.as_bytes(), Some(events))
    {
        if let Ok(f) = try_arc(SystemEnable { sys: sys.clone() }) {
            let _ = tracefs::create_file(b"enable", 0o640, Some(&d), f);
        }
        for (idx, ev) in sys.iter_events().enumerate() {
            if let Ok(e) = tracefs::create_dir(ev.name().as_bytes(), Some(&d))
                && let Ok(f) = try_arc(EventEnable {
                    sys: sys.clone(),
                    idx,
                })
            {
                let _ = tracefs::create_file(b"enable", 0o640, Some(&e), f);
            }
        }
        Some(d)
    } else {
        None
    };
    let sys_ref = sys.clone();
    systems.push(RegisteredSystem { sys, dir });
    if let Some(ref raw) = boot_events
        && let Ok(list) = core::str::from_utf8(raw)
    {
        for spec in list.split(',').filter(|s| !s.is_empty()) {
            let _ = set_clr(&[&*sys_ref], spec, true);
        }
    }
    Ok(())
}

/// Unregister a previously registered trace system (Linux
/// `trace_module_remove_events`): disables every event, removes the system
/// from `EVENT_MUTEX`, and removes its tracefs subtree outside `EVENT_MUTEX`.
fn unregister_system(sys: &Arc<TraceSystem>) {
    let removed = {
        let mut systems = EVENT_MUTEX.lock();
        for ev in sys.iter_events() {
            ev.enabled.store(false, Ordering::Release);
        }
        systems
            .iter()
            .position(|r| Arc::ptr_eq(&r.sys, sys))
            .map(|pos| systems.remove(pos))
    };
    if let Some(reg) = removed {
        if let Some(d) = reg.dir {
            tracefs::remove(&d);
        }
        drop(reg.sys);
    }
}

/// Dynamically allocate and register a trace system for a loadable `.ko` module.
pub fn register_dynamic_system(
    name: String,
    event_names: &[&str],
) -> Result<TraceSystemReg, KernelError> {
    let mut events: Vec<TraceEvent> = Vec::new();
    events
        .try_reserve_exact(event_names.len())
        .map_err(|_| KernelError::OutOfMemory)?;
    for &en in event_names {
        let mut s = String::new();
        s.try_reserve_exact(en.len())
            .map_err(|_| KernelError::OutOfMemory)?;
        s.push_str(en);
        events.push(TraceEvent::new_owned(s));
    }
    let sys = try_arc(TraceSystem {
        name: Cow::Owned(name),
        events: TraceEvents::Owned(events.into_boxed_slice()),
    })?;
    register_system_inner(sys.clone())?;
    Ok(TraceSystemReg(Some(sys)))
}

/// An enable file's write: 0 or 1, else EINVAL (Linux
/// kstrtoul_from_user, then the 0/1 switch)
fn parse_enable(data: &[u8]) -> Result<bool, KernelError> {
    let d = data.strip_suffix(b"\n").unwrap_or(data);
    match d {
        b"0" => Ok(false),
        b"1" => Ok(true),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// The value an enable file's write gives (Linux kstrtoul_from_user:
/// the write's first bytes, as many as a long's digits can need, then
/// parsed) and the write's length, all of it taken once applied
fn enable_write(from: &mut IovSource<'_>) -> Result<(bool, usize), KernelError> {
    let len = from.len();
    let mut buf = [0u8; 1 + 64 + 1];
    let n = len.min(buf.len());
    from.copy_from_full(&mut buf[..n])?;
    Ok((parse_enable(&buf[..n])?, len))
}

/// '0' all off, '1' all on, 'X' mixed (Linux system_enable_read)
fn enable_char<'a>(events: impl Iterator<Item = &'a TraceEvent>) -> u8 {
    let mut set = 0u8;
    for ev in events {
        set |= if ev.enabled() { 2 } else { 1 };
    }
    b"001X"[usize::from(set)]
}

/// events/<system>/<event>/enable (Linux event_enable_fops)
struct EventEnable {
    sys: Arc<TraceSystem>,
    idx: usize,
}

impl TraceFops for EventEnable {
    /// Linux event_enable_read
    fn read(&self, to: &mut IovDest<'_>, pos: &mut u64) -> Result<usize, KernelError> {
        let ev = self.sys.event(self.idx).ok_or(KernelError::NoDevice)?;
        let s: &[u8] = if ev.enabled() { b"1\n" } else { b"0\n" };
        libfs::simple_read_from_buffer(to, pos, s)
    }

    /// Linux event_enable_write
    fn write(&self, from: &mut IovSource<'_>, pos: &mut u64) -> Result<usize, KernelError> {
        let ev = self.sys.event(self.idx).ok_or(KernelError::NoDevice)?;
        let (on, n) = enable_write(from)?;
        let _g = EVENT_MUTEX.lock();
        enable_event(ev, on)?;
        *pos += n as u64;
        Ok(n)
    }
}

/// events/<system>/enable (Linux system_enable_fops)
struct SystemEnable {
    sys: Arc<TraceSystem>,
}

impl TraceFops for SystemEnable {
    /// Linux system_enable_read
    fn read(&self, to: &mut IovDest<'_>, pos: &mut u64) -> Result<usize, KernelError> {
        let s = [enable_char(self.sys.iter_events()), b'\n'];
        libfs::simple_read_from_buffer(to, pos, &s)
    }

    /// Linux system_enable_write
    fn write(&self, from: &mut IovSource<'_>, pos: &mut u64) -> Result<usize, KernelError> {
        let (on, n) = enable_write(from)?;
        let _g = EVENT_MUTEX.lock();
        for ev in self.sys.iter_events() {
            enable_event(ev, on)?;
        }
        *pos += n as u64;
        Ok(n)
    }
}

/// events/enable: every system's events (Linux the top-level
/// system_enable_fops, dir->subsystem NULL)
struct AllEnable;

impl TraceFops for AllEnable {
    fn read(&self, to: &mut IovDest<'_>, pos: &mut u64) -> Result<usize, KernelError> {
        let systems = EVENT_MUTEX.lock();
        let c = enable_char(systems.iter().flat_map(|r| r.sys.iter_events()));
        drop(systems);
        libfs::simple_read_from_buffer(to, pos, &[c, b'\n'])
    }

    fn write(&self, from: &mut IovSource<'_>, pos: &mut u64) -> Result<usize, KernelError> {
        let (on, n) = enable_write(from)?;
        let systems = EVENT_MUTEX.lock();
        for ev in systems.iter().flat_map(|r| r.sys.iter_events()) {
            enable_event(ev, on)?;
        }
        *pos += n as u64;
        Ok(n)
    }
}

/// tracefs's events directory
static EVENTS_DIR: Once<DentryRef> = Once::new();

/// A writer into a fixed buffer that cuts what does not fit
struct Cut<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Write for Cut<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Record event `ev`, if enabled, with text `args` on this CPU's ring
/// (Linux trace_event_buffer_commit), in any context; nothing allocated
pub fn emit(ev: &TraceEvent, args: fmt::Arguments<'_>) {
    if !ev.enabled() {
        return;
    }
    let cpu = crate::cpu::this_id();
    let Some(ring) = RINGS.get(cpu).get() else {
        DROPPED.fetch_add(1, Ordering::Relaxed);
        return;
    };
    let mut text = [0u8; TEXT_MAX];
    let mut w = Cut {
        buf: &mut text,
        len: 0,
    };
    let _ = write!(w, "{}: ", ev.name);
    let _ = w.write_fmt(args);
    let tlen = w.len;
    let cur = crate::task::current::current();
    let mut hdr = [0u8; HDR];
    let len = (HDR + tlen) as u16;
    hdr[0..2].copy_from_slice(&len.to_le_bytes());
    hdr[2..6].copy_from_slice(&(cur.tid() as u32).to_le_bytes());
    hdr[6..14].copy_from_slice(&crate::time::monotonic_ns().to_le_bytes());
    hdr[14..30].copy_from_slice(&cur.comm());
    ring.lock().push(&hdr, &text[..tlen]);
    if TP_PRINTK.load(Ordering::Relaxed) && !IN_TP_PRINTK.get(cpu).swap(true, Ordering::Acquire) {
        let cb = cur.comm();
        let comm = core::str::from_utf8(until_nul(&cb)).unwrap_or("?");
        let msg = core::str::from_utf8(&text[..tlen]).unwrap_or("?");
        crate::printkln!("{}-{} [{:03}] {}", comm, cur.tid(), cpu, msg);
        IN_TP_PRINTK.get(cpu).store(false, Ordering::Release);
    }
}

/// One record copied out of a ring
struct Rec<'a> {
    cpu: u32,
    pid: u32,
    ts: u64,
    comm: &'a [u8],
    text: &'a [u8],
}

/// The record at the start of `b` and its length
fn parse(cpu: u32, b: &[u8]) -> Option<(Rec<'_>, usize)> {
    let len = usize::from(u16::from_le_bytes(b.get(0..2)?.try_into().ok()?));
    let rec = b.get(..len).filter(|r| r.len() >= HDR)?;
    let comm = &rec[14..30];
    let comm = until_nul(comm);
    Some((
        Rec {
            cpu,
            pid: u32::from_le_bytes(rec[2..6].try_into().ok()?),
            ts: u64::from_le_bytes(rec[6..14].try_into().ok()?),
            comm,
            text: &rec[HDR..],
        },
        len,
    ))
}

/// The `trace` file's text (Linux print_trace_header and the default
/// event output, merged across CPUs by timestamp)
fn trace_text() -> Result<Vec<u8>, KernelError> {
    let mut copies: Vec<(u32, Vec<u8>)> = Vec::new();
    let (mut entries, mut written) = (0u64, 0u64);
    for (cpu, slot) in RINGS.for_each_possible() {
        let Some(ring) = slot.get() else {
            continue;
        };
        let mut b = try_vec(RING_SIZE, 0u8)?;
        b.clear();
        {
            let r = ring.lock();
            r.copy_out(&mut b);
            written += r.written;
            entries += r.written - r.overrun;
        }
        copies
            .try_reserve(1)
            .map_err(|_| KernelError::OutOfMemory)?;
        copies.push((cpu, b));
    }
    crate::fs::seq_file::try_generate(|out| {
        let _ = write!(
            out,
            "# tracer: nop\n#\n# entries-in-buffer/entries-written: {}/{}   #P:{}\n#\n\
         #           TASK-PID     CPU#     TIMESTAMP  FUNCTION\n\
         #              | |         |         |         |\n",
            entries,
            written,
            crate::cpu::num_online_cpus()
        );
        let mut pos: Vec<usize> = try_vec(copies.len(), 0)?;
        loop {
            let mut best: Option<(usize, Rec<'_>, usize)> = None;
            for (i, (cpu, b)) in copies.iter().enumerate() {
                if let Some((r, l)) = parse(*cpu, &b[pos[i]..])
                    && best.as_ref().is_none_or(|(_, x, _)| r.ts < x.ts)
                {
                    best = Some((i, r, l));
                }
            }
            let Some((i, r, l)) = best else {
                break;
            };
            // Too small: the caller runs this again with more room
            if out.has_overflowed() {
                break;
            }
            let comm = core::str::from_utf8(r.comm).unwrap_or("?");
            let _ = write!(
                out,
                "{:>16}-{:<7} [{:03}] {:5}.{:06}: ",
                comm,
                r.pid,
                r.cpu,
                r.ts / 1_000_000_000,
                r.ts % 1_000_000_000 / 1000
            );
            let _ = out.write_bytes(r.text);
            let _ = out.write_char('\n');
            pos[i] += l;
        }
        Ok(())
    })
}

/// /sys/kernel/tracing/trace (Linux tracing_fops)
struct TraceFile;

impl TraceFops for TraceFile {
    /// Linux tracing_open: an open for writing with O_TRUNC empties
    /// every CPU's ring (tracing_reset_online_cpus)
    fn open(&self, writable: bool, flags: u32) -> Result<(), KernelError> {
        if writable && flags & crate::fs::file::flags::O_TRUNC != 0 {
            reset();
        }
        Ok(())
    }

    /// The text from `*pos` on (Linux seq_read of the trace iterator)
    fn read(&self, to: &mut IovDest<'_>, pos: &mut u64) -> Result<usize, KernelError> {
        libfs::simple_read_from_buffer(to, pos, &trace_text()?)
    }

    /// Writes are accepted and dropped (Linux tracing_write_stub), so
    /// `echo > trace` clears through its O_TRUNC open
    fn write(&self, from: &mut IovSource<'_>, _pos: &mut u64) -> Result<usize, KernelError> {
        Ok(from.len())
    }
}

/// Empty every CPU's ring, its counts too (Linux tracing_reset_online_cpus)
fn reset() {
    for (_, slot) in RINGS.for_each_possible() {
        if let Some(ring) = slot.get() {
            let mut r = ring.lock();
            r.head = 0;
            r.used = 0;
            r.written = 0;
            r.overrun = 0;
        }
    }
}

/// Linux tracer_init_tracefs (the `trace` file) and event_trace_init
/// (the events directory); the rings now if `trace_event=` asks for
/// events (Linux setup_trace_event expands the ring buffer)
pub fn init() {
    if !BOOT_EVENTS.lock().is_empty() {
        let _g = EVENT_MUTEX.lock();
        let _ = update_buffers();
    }
    let _ = tracefs::create_file(b"trace", 0o640, None, arc_nofail(TraceFile));
    if let Ok(events) = tracefs::create_dir(b"events", None) {
        let f = arc_nofail(AllEnable);
        let _ = tracefs::create_file(b"enable", 0o640, Some(&events), f);
        EVENTS_DIR.call_once(|| events);
    }
}

/// Compatibility miss ledger (`trace_event=compat`, mirrored to serial
/// with `tp_printk`): one event per "not implemented" refusal so
/// userland bring-up measures exact gaps in ledger order.
pub mod compat {
    use super::{StaticTraceSystem, TraceEvent, emit};

    static ENOSYS: TraceEvent = TraceEvent::new("compat_enosys");
    static IOCTL: TraceEvent = TraceEvent::new("compat_ioctl");
    static SOCKOPT: TraceEvent = TraceEvent::new("compat_sockopt");
    static SOCKFAM: TraceEvent = TraceEvent::new("compat_sockfam");
    static NETLINK: TraceEvent = TraceEvent::new("compat_netlink");
    static FSTYPE: TraceEvent = TraceEvent::new("compat_fstype");
    static MNTFLAG: TraceEvent = TraceEvent::new("compat_mntflag");
    static CMD: TraceEvent = TraceEvent::new("compat_cmd");
    static ENOENT: TraceEvent = TraceEvent::new("compat_enoent");

    pub static TRACE_SYSTEM: StaticTraceSystem = StaticTraceSystem {
        name: "compat",
        events: &[
            &ENOSYS, &IOCTL, &SOCKOPT, &SOCKFAM, &NETLINK, &FSTYPE, &MNTFLAG, &CMD, &ENOENT,
        ],
    };

    #[inline]
    pub fn enosys(nr: u64) {
        if ENOSYS.enabled() {
            emit(&ENOSYS, format_args!("nr={nr}"));
        }
    }

    #[inline]
    pub fn ioctl(kind: &'static str, cmd: u32, errno: i32) {
        if IOCTL.enabled() {
            emit(
                &IOCTL,
                format_args!("kind={kind} cmd=0x{cmd:x} errno={errno}"),
            );
        }
    }

    #[inline]
    pub fn sockopt(set: bool, level: i32, opt: i32) {
        if SOCKOPT.enabled() {
            let dir = if set { "set" } else { "get" };
            emit(&SOCKOPT, format_args!("dir={dir} level={level} opt={opt}"));
        }
    }

    #[inline]
    pub fn sockfam(domain: i32, stype: i32, proto: i32) {
        if SOCKFAM.enabled() {
            emit(
                &SOCKFAM,
                format_args!("family={domain} type={stype} proto={proto}"),
            );
        }
    }

    #[inline]
    pub fn netlink(proto: i32, msg_type: u16) {
        if NETLINK.enabled() {
            emit(&NETLINK, format_args!("family={proto} type={msg_type}"));
        }
    }

    #[inline]
    pub fn fstype(name: &str) {
        if FSTYPE.enabled() {
            emit(&FSTYPE, format_args!("name={name}"));
        }
    }

    #[inline]
    pub fn mntflag(unknown: u64) {
        if MNTFLAG.enabled() {
            emit(&MNTFLAG, format_args!("flags=0x{unknown:x}"));
        }
    }

    #[inline]
    pub fn cmd(op: &'static str, cmd: i32) {
        if CMD.enabled() {
            emit(&CMD, format_args!("op={op} cmd={cmd}"));
        }
    }

    #[inline]
    pub fn enoent(path: &[u8]) {
        if ENOENT.enabled()
            && (path.starts_with(b"/proc/")
                || path.starts_with(b"/sys/")
                || path.starts_with(b"/dev/"))
        {
            let s = core::str::from_utf8(path).unwrap_or("?");
            emit(&ENOENT, format_args!("path={s}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static A: TraceEvent = TraceEvent::new("a_ev");
    static B: TraceEvent = TraceEvent::new("b_ev");
    static C: TraceEvent = TraceEvent::new("a_ev");
    static S1: StaticTraceSystem = StaticTraceSystem {
        name: "sys1",
        events: &[&A, &B],
    };
    static S2: StaticTraceSystem = StaticTraceSystem {
        name: "sys2",
        events: &[&C],
    };

    fn all_on() {
        for e in [&A, &B, &C] {
            e.enabled.store(true, Ordering::Relaxed);
        }
    }

    fn state() -> [bool; 3] {
        [A.enabled(), B.enabled(), C.enabled()]
    }

    /// Linux ftrace_parse_event_string's forms, clearing (no buffers);
    /// one test, as the events are shared statics
    #[test]
    fn event_specs() {
        let t1 = TraceSystem::from_static(&S1);
        let t2 = TraceSystem::from_static(&S2);
        let sys = [&t1, &t2];
        all_on();
        assert!(set_clr(&sys, "sys1:b_ev", false).is_ok());
        assert_eq!(state(), [true, false, true]);
        assert_eq!(enable_char(t1.iter_events()), b'X');
        all_on();
        assert!(set_clr(&sys, "sys1:", false).is_ok());
        assert_eq!(state(), [false, false, true]);
        assert_eq!(enable_char(t1.iter_events()), b'0');
        all_on();
        assert!(set_clr(&sys, "*:a_ev", false).is_ok());
        assert_eq!(state(), [false, true, false]);
        all_on();
        // A bare name: an event or a system of that name
        assert!(set_clr(&sys, "sys2", false).is_ok());
        assert_eq!(state(), [true, true, false]);
        assert_eq!(enable_char(t1.iter_events()), b'1');
        all_on();
        assert!(set_clr(&sys, "a_ev", false).is_ok());
        assert_eq!(state(), [false, true, false]);
        assert!(matches!(
            set_clr(&sys, "nope", false),
            Err(KernelError::InvalidArgument)
        ));
        assert!(matches!(
            set_clr(&sys, "sys1:nope", false),
            Err(KernelError::InvalidArgument)
        ));
    }

    #[test]
    fn dynamic_system_arc_outlives_unregister() {
        let reg = register_dynamic_system(String::from("dyn_test_sys"), &["ev_a", "ev_b"])
            .expect("register dynamic trace system");
        let sys = Arc::clone(reg.system());
        assert_eq!(&*sys.name, "dyn_test_sys");
        assert_eq!(sys.len(), 2);
        assert_eq!(sys.event(0).unwrap().name(), "ev_a");
        assert_eq!(sys.event(1).unwrap().name(), "ev_b");

        // Mark enabled directly (skipping ring alloc in host test), then drop `reg`.
        sys.event(0).unwrap().enabled.store(true, Ordering::Release);
        assert!(sys.event(0).unwrap().enabled());

        drop(reg);
        // Unregister disabled all events, while `sys` remains safely readable via `Arc`.
        assert!(!sys.event(0).unwrap().enabled());
        assert!(!sys.event(1).unwrap().enabled());
        assert_eq!(sys.event(0).unwrap().name(), "ev_a");
    }

    #[test]
    fn enable_values() {
        assert!(matches!(parse_enable(b"1\n"), Ok(true)));
        assert!(matches!(parse_enable(b"0"), Ok(false)));
        assert!(parse_enable(b"2").is_err());
        assert!(parse_enable(b"x").is_err());
    }

    #[test]
    fn tp_printk_and_boot_events() {
        assert!(parse_tp_printk_val(None));
        assert!(parse_tp_printk_val(Some("1")));
        assert!(parse_tp_printk_val(Some("on")));
        assert!(!parse_tp_printk_val(Some("0")));
        assert!(!parse_tp_printk_val(Some("off")));

        let mut buf = BootEventBuf::new();
        assert!(buf.is_empty());
        buf.push_list("compat,sched:sched_switch,,");
        buf.push_list("net");
        assert!(!buf.is_empty());
        assert_eq!(buf.as_str(), "compat,sched:sched_switch,net");

        // Entries past the old 256-byte limit must be retained up to
        // COMMAND_LINE_SIZE (2048 bytes).
        let mut big = BootEventBuf::new();
        for i in 0..40 {
            let entry = alloc::format!("subsys{i:02}:event_name_{i:02}");
            big.push_list(&entry);
        }
        assert!(big.len > 512 && big.len <= crate::cmdline::COMMAND_LINE_SIZE);
        assert!(big.as_str().contains("subsys39:event_name_39"));
    }
}
