//! Console Framework (Linux kernel/printk/printk.c)
//!
//! Manages kernel console drivers, `console=` / DT `stdout-path` selection,
//! `CON_CONSDEV` preferred-console head ordering, `CON_BOOT` earlycon /
//! earlyprintk lifecycle, per-console log replay via `CON_PRINTBUFFER`,
//! `console_device()` for `/dev/console`, and `/proc/consoles`.
//!
//! ## Early Boot
//!
//! Fixed-size arrays avoid heap allocation so consoles can register before
//! the heap is initialized.
//!
//! ## Locking
//!
//! `CONSOLE_REGISTRY` is an `IrqSpinlock` leaf beneath `printk::OUTPUT_LOCK`
//! (order: `OUTPUT_LOCK` -> `PRINTK` -> `CONSOLE_REGISTRY` -> driver `write`).
//! Console I/O (`write`, `flush`, `kick`) always runs after releasing
//! `CONSOLE_REGISTRY`.

use crate::arch::{CurrentArch, EarlyConOps};
use crate::cmdline::{self, ConsoleMatch};
use crate::sync::IrqSpinlock;
use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Maximum number of console drivers that can be registered
const MAX_CONSOLES: usize = 8;

/// Console driver trait - devices that can display kernel output
pub trait ConsoleDriver: Send + Sync {
    /// Console name for identification (e.g., "ttyS0", "ttyAMA0", "ttyUSB0")
    fn name(&self) -> &str;

    /// Write bytes to the console (raw output, panic-safe)
    fn write(&self, data: &[u8]);

    /// Flush any buffered output
    fn flush(&self) {}

    /// Start sending what `write` queued for a thread to send: the
    /// scheduler tick after `console_defer_kick` (interrupt context, no
    /// lock held), so it may queue work
    fn kick(&self) {}

    /// The tty behind the console, if it is one (Linux console->device)
    fn tty(&'static self) -> Option<&'static crate::tty::Tty> {
        None
    }

    /// Dynamic or static tty reference behind the console (used for loadable
    /// module ttys such as `ttyUSB0`).
    fn tty_ref(&self) -> Option<crate::tty::TtyRef> {
        None
    }
}

fn entry_tty(c: &'static dyn ConsoleDriver) -> Option<crate::tty::TtyRef> {
    c.tty_ref()
        .or_else(|| c.tty().map(crate::tty::TtyRef::Static))
}

bitflags::bitflags! {
    /// Console flags (matches Linux CON_* flags in include/linux/console.h)
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct ConsoleFlags: u16 {
        /// Console is enabled and can print (CON_ENABLED)
        const ENABLED = 1 << 0;
        /// Boot console - auto-unregister when real console arrives (CON_BOOT)
        const BOOT = 1 << 1;
        /// Replay kernel log buffer to this console on registration (CON_PRINTBUFFER)
        const PRINTBUFFER = 1 << 2;
        /// This is the primary console (/dev/console target, head of list) (CON_CONSDEV)
        const CONSDEV = 1 << 3;
    }
}

/// Console registration entry
#[derive(Clone, Copy)]
struct ConsoleEntry {
    console: Option<&'static dyn ConsoleDriver>,
    flags: ConsoleFlags,
    /// Per-console byte sequence cursor in `printk`'s ring buffer (Linux `con->seq`)
    seq: u64,
    /// True while `register_console` is replaying `CON_PRINTBUFFER` in chunks.
    /// Live `console_write_at` skips replaying entries so live writes never
    /// interleave with or overwrite the replay cursor.
    replaying: bool,
    /// Monotonic registration generation to distinguish re-registrations of
    /// the same console name during chunked replay.
    generation: u64,
}

impl ConsoleEntry {
    const fn empty() -> Self {
        Self {
            console: None,
            flags: ConsoleFlags::empty(),
            seq: 0,
            replaying: false,
            generation: 0,
        }
    }
}

/// Outcome of `ConsoleRegistry::register`
struct RegisterOutcome {
    registered: bool,
    became_primary: bool,
    #[cfg(test)]
    replay_from: Option<u64>,
    replay_gen: Option<u64>,
    boot_to_unregister: [Option<&'static str>; MAX_CONSOLES],
}

impl RegisterOutcome {
    const fn rejected() -> Self {
        Self {
            registered: false,
            became_primary: false,
            #[cfg(test)]
            replay_from: None,
            replay_gen: None,
            boot_to_unregister: [None; MAX_CONSOLES],
        }
    }
}

/// Global console registry (Linux `console_list`)
///
/// The preferred (`CON_CONSDEV`) console always sits at index 0.
pub struct ConsoleRegistry {
    consoles: [ConsoleEntry; MAX_CONSOLES],
    count: usize,
    /// A console was ever registered (early pre-console phase is over)
    registered: bool,
    /// Next registration generation id
    next_gen: u64,
}

impl ConsoleRegistry {
    /// Create a new empty registry
    pub const fn new() -> Self {
        Self {
            consoles: [ConsoleEntry::empty(); MAX_CONSOLES],
            count: 0,
            registered: false,
            next_gen: 1,
        }
    }

    /// Register a console driver following Linux `register_console()` rules:
    /// - Reject duplicates and reject `CON_BOOT` once a real console is present.
    /// - Match against `console=` / DT `stdout-path`; if none configured, the
    ///   first console (and later the first console with a tty binding or first
    ///   real console replacing a boot console) becomes `CON_CONSDEV`.
    /// - Clear `CON_PRINTBUFFER` when a real `CON_CONSDEV` takes over from an
    ///   active `CON_BOOT` console so early boot lines are not printed twice.
    /// - Keep `CON_CONSDEV` at index 0 (clearing `CON_CONSDEV` from the old
    ///   head); insert non-`CON_CONSDEV` consoles right behind index 0.
    /// - Return any `CON_BOOT` consoles to unregister unless `keep_bootcon`.
    fn register(
        &mut self,
        console: &'static dyn ConsoleDriver,
        req_flags: ConsoleFlags,
        match_res: ConsoleMatch,
        next_seq: u64,
        keep_bootcon: bool,
    ) -> RegisterOutcome {
        let mut bootcon_registered = false;
        let mut realcon_registered = false;

        for entry in &self.consoles[..self.count] {
            if let Some(existing) = entry.console
                && existing.name() == console.name()
            {
                return RegisterOutcome::rejected();
            }
            if entry.flags.contains(ConsoleFlags::BOOT) {
                bootcon_registered = true;
            } else {
                realcon_registered = true;
            }
        }

        // Linux register_console: do not register boot consoles once a real one exists
        if req_flags.contains(ConsoleFlags::BOOT) && realcon_registered {
            return RegisterOutcome::rejected();
        }

        if self.count >= MAX_CONSOLES {
            return RegisterOutcome::rejected();
        }

        let mut flags = req_flags;
        match match_res {
            ConsoleMatch::NoPreference => {
                // Linux: enable by default if list is empty, head has no tty
                // binding, or head is a CON_BOOT console
                let head_has_tty =
                    self.count > 0 && self.consoles[0].console.and_then(entry_tty).is_some();
                let head_is_boot =
                    self.count > 0 && self.consoles[0].flags.contains(ConsoleFlags::BOOT);
                if self.count == 0 || !head_has_tty || head_is_boot {
                    flags |= ConsoleFlags::ENABLED;
                    if entry_tty(console).is_some() {
                        flags |= ConsoleFlags::CONSDEV;
                    }
                }
            }
            ConsoleMatch::Matched { preferred } => {
                flags |= ConsoleFlags::ENABLED;
                if preferred {
                    flags |= ConsoleFlags::CONSDEV;
                }
            }
            ConsoleMatch::NotMatched => {
                // Only stays enabled if caller pre-set CON_ENABLED (e.g. CON_BOOT earlycon)
            }
        }

        if !flags.contains(ConsoleFlags::ENABLED) {
            return RegisterOutcome::rejected();
        }

        // Linux register_console: avoid replaying the whole log buffer when a
        // real CON_CONSDEV takes over from a CON_BOOT console
        let is_real_consdev =
            (flags & (ConsoleFlags::CONSDEV | ConsoleFlags::BOOT)) == ConsoleFlags::CONSDEV;
        if bootcon_registered && is_real_consdev {
            flags.remove(ConsoleFlags::PRINTBUFFER);
        }

        let init_seq = if flags.contains(ConsoleFlags::PRINTBUFFER) {
            // Start at 0 so the first `read_ring_line_from` detects ring overflow
            // (`0 < oldest_seq`) and emits the overflow notice before clamping
            // to `oldest_seq`.
            0
        } else {
            next_seq
        };

        let will_replay = flags.contains(ConsoleFlags::PRINTBUFFER) && init_seq < next_seq;
        let generation = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1);

        let entry = ConsoleEntry {
            console: Some(console),
            flags,
            seq: init_seq,
            replaying: will_replay,
            generation,
        };

        if self.count == 0 {
            let mut first = entry;
            first.flags |= ConsoleFlags::CONSDEV;
            self.consoles[0] = first;
            self.count = 1;
        } else if entry.flags.contains(ConsoleFlags::CONSDEV) {
            // Only the new head keeps CON_CONSDEV
            self.consoles[0].flags.remove(ConsoleFlags::CONSDEV);
            for i in (0..self.count).rev() {
                self.consoles[i + 1] = self.consoles[i];
            }
            self.consoles[0] = entry;
            self.count += 1;
        } else {
            // Insert behind head (Linux hlist_add_behind_rcu)
            for i in (1..self.count).rev() {
                self.consoles[i + 1] = self.consoles[i];
            }
            self.consoles[1] = entry;
            self.count += 1;
        }

        self.registered = true;

        let became_primary = self.consoles[0]
            .console
            .is_some_and(|c| c.name() == console.name());
        let boot_to_unregister = if bootcon_registered && is_real_consdev && !keep_bootcon {
            self.boot_console_names()
        } else {
            [None; MAX_CONSOLES]
        };

        RegisterOutcome {
            registered: true,
            became_primary,
            #[cfg(test)]
            replay_from: will_replay.then_some(init_seq),
            replay_gen: will_replay.then_some(generation),
            boot_to_unregister,
        }
    }

    /// Return the current replay sequence cursor if `(name, generation)` is
    /// still registered and actively replaying.
    fn replay_cursor(&self, name: &str, generation: u64) -> Option<u64> {
        for entry in &self.consoles[..self.count] {
            if entry.generation == generation
                && entry.replaying
                && let Some(c) = entry.console
                && c.name() == name
            {
                return Some(entry.seq);
            }
        }
        None
    }

    /// Advance a replaying console's sequence cursor (and clear `replaying`
    /// once caught up). Returns true if `(name, generation)` is still registered.
    fn advance_replay(&mut self, name: &str, generation: u64, seq: u64, done: bool) -> bool {
        for entry in &mut self.consoles[..self.count] {
            if entry.generation == generation
                && let Some(c) = entry.console
                && c.name() == name
            {
                entry.seq = seq;
                if done {
                    entry.replaying = false;
                }
                return true;
            }
        }
        false
    }

    /// Find a console by name
    fn find(&self, name: &str) -> Option<&'static dyn ConsoleDriver> {
        self.consoles[..self.count]
            .iter()
            .find_map(|e| e.console.filter(|c| c.name() == name))
    }

    /// Unregister a console driver by name (Linux `unregister_console_locked`).
    /// Promotes the new head to `CON_CONSDEV` if the removed head had it.
    fn unregister(&mut self, name: &str) -> bool {
        let mut removed_consdev = false;
        let mut found = false;
        let mut write_idx = 0;

        for read_idx in 0..self.count {
            if let Some(console) = self.consoles[read_idx].console
                && console.name() == name
            {
                found = true;
                removed_consdev = self.consoles[read_idx]
                    .flags
                    .contains(ConsoleFlags::CONSDEV);
                continue;
            }
            if write_idx != read_idx {
                self.consoles[write_idx] = self.consoles[read_idx];
            }
            write_idx += 1;
        }

        if found {
            self.count = write_idx;
            for entry in &mut self.consoles[write_idx..] {
                *entry = ConsoleEntry::empty();
            }
            if self.count > 0 && removed_consdev {
                self.consoles[0].flags |= ConsoleFlags::CONSDEV;
            }
        }

        found
    }

    /// Get the primary (`CON_CONSDEV`) console at head
    pub fn primary(&self) -> Option<&'static dyn ConsoleDriver> {
        if self.count > 0 {
            self.consoles[0].console
        } else {
            None
        }
    }

    /// Check if any consoles are registered
    pub fn has_console(&self) -> bool {
        self.count > 0
    }

    /// Collect names of all registered `CON_BOOT` consoles
    fn boot_console_names(&self) -> [Option<&'static str>; MAX_CONSOLES] {
        let mut names = [None; MAX_CONSOLES];
        let mut idx = 0;
        for entry in &self.consoles[..self.count] {
            if entry.flags.contains(ConsoleFlags::BOOT)
                && let Some(console) = entry.console
            {
                names[idx] = Some(console.name());
                idx += 1;
            }
        }
        names
    }

    /// Snapshot enabled consoles for writing outside the lock
    pub fn enabled_consoles_snapshot(&self) -> [Option<&'static dyn ConsoleDriver>; MAX_CONSOLES] {
        let mut snapshot = [None; MAX_CONSOLES];
        for (i, entry) in self.consoles.iter().take(self.count).enumerate() {
            if entry.flags.contains(ConsoleFlags::ENABLED) {
                snapshot[i] = entry.console;
            }
        }
        snapshot
    }

    /// Snapshot enabled consoles and advance each one's `seq` to `next_seq`.
    /// Consoles actively replaying `CON_PRINTBUFFER` are skipped during normal
    /// output so live writes do not interleave with or overwrite their replay
    /// cursor (during an oops, `include_replaying` is true so panic output is
    /// still delivered immediately).
    fn snapshot_and_advance(
        &mut self,
        next_seq: u64,
        include_replaying: bool,
    ) -> [Option<&'static dyn ConsoleDriver>; MAX_CONSOLES] {
        let mut snapshot = [None; MAX_CONSOLES];
        for (i, entry) in self.consoles.iter_mut().take(self.count).enumerate() {
            if entry.flags.contains(ConsoleFlags::ENABLED)
                && (!entry.replaying || include_replaying)
            {
                entry.seq = next_seq;
                snapshot[i] = entry.console;
            }
        }
        snapshot
    }
}

/// Global console registry
static CONSOLE_REGISTRY: IrqSpinlock<ConsoleRegistry> = IrqSpinlock::new(ConsoleRegistry::new());

/// Maximum bytes replayed per `OUTPUT_LOCK` hold (at most one line)
const REPLAY_CHUNK_BYTES: usize = 128;

/// Replay missed `printk` ring bytes to `console` one line/chunk at a time,
/// releasing `OUTPUT_LOCK` (and re-enabling IRQs) between chunks so slow
/// consoles (e.g. 115200 baud UART, WC framebuffer scroll) cannot starve timer
/// ticks, IPIs, or other CPUs' `printk` calls.
fn replay_console(console: &'static dyn ConsoleDriver, replay_gen: u64) {
    enum Step {
        More(usize),
        Done,
    }

    let mut replayed_bytes = 0usize;
    let mut chunk = [0u8; REPLAY_CHUNK_BYTES];

    loop {
        let step = crate::printk::with_output_lock(|| {
            let Some(mut seq) = CONSOLE_REGISTRY
                .lock()
                .replay_cursor(console.name(), replay_gen)
            else {
                return Step::Done;
            };

            if replayed_bytes >= crate::printk::REPLAY_MAX_BYTES {
                let cur = crate::printk::next_seq();
                console.write(b"\n*** printk replay throttled - some messages skipped ***\n");
                CONSOLE_REGISTRY
                    .lock()
                    .advance_replay(console.name(), replay_gen, cur, true);
                return Step::Done;
            }

            let (n, dropped) = crate::printk::read_ring_line_from(&mut seq, &mut chunk);
            if dropped {
                console.write(b"\n*** printk buffer overflow - some messages lost ***\n");
            }
            if n == 0 {
                // Caught up atomically under OUTPUT_LOCK: clear `replaying`
                // so the very next live `printk` delivers straight to `console`.
                CONSOLE_REGISTRY
                    .lock()
                    .advance_replay(console.name(), replay_gen, seq, true);
                return Step::Done;
            }

            console.write(&chunk[..n]);
            if CONSOLE_REGISTRY
                .lock()
                .advance_replay(console.name(), replay_gen, seq, false)
            {
                Step::More(n)
            } else {
                Step::Done
            }
        });

        match step {
            Some(Step::More(n)) => {
                replayed_bytes += n;
                // OUTPUT_LOCK is dropped and IRQs are restored; give pending
                // interrupts and other CPUs a window before the next chunk.
                core::hint::spin_loop();
                #[cfg(not(test))]
                if crate::task::percpu::can_sleep()
                    && !crate::sync::in_atomic()
                    && !crate::sync::irqs_disabled()
                {
                    crate::task::percpu::cond_resched();
                }
            }
            Some(Step::Done) | None => break,
        }
    }
}

/// Register a console driver globally (Linux `register_console`).
///
/// Selection and ordering follow `console=` / DT `stdout-path` rules:
/// - Returns true if this console became the primary (`CON_CONSDEV`) console.
/// - Replays missed `printk` buffer bytes in bounded line chunks if
///   `CON_PRINTBUFFER` remains set, releasing `OUTPUT_LOCK` between chunks.
/// - Automatically unregisters `CON_BOOT` consoles when a real `CON_CONSDEV`
///   registers (unless `keep_bootcon` was passed).
pub fn register_console(console: &'static dyn ConsoleDriver, flags: ConsoleFlags) -> bool {
    let match_res = cmdline::match_console(console.name());
    let keep = cmdline::keep_bootcon();

    let outcome = crate::printk::with_output_lock(|| {
        let next_seq = crate::printk::next_seq();
        let outcome = CONSOLE_REGISTRY
            .lock()
            .register(console, flags, match_res, next_seq, keep);

        // Unregister superseded CON_BOOT consoles while still holding OUTPUT_LOCK
        // so no concurrent printk or IRQ sees both boot and real consoles enabled.
        for name in outcome.boot_to_unregister.into_iter().flatten() {
            let con = CONSOLE_REGISTRY.lock().find(name);
            if let Some(c) = con {
                c.flush();
            }
            CONSOLE_REGISTRY.lock().unregister(name);
        }

        outcome
    })
    .unwrap_or_else(RegisterOutcome::rejected);

    if let Some(replay_gen) = outcome.replay_gen {
        replay_console(console, replay_gen);
    }

    if outcome.registered {
        crate::tty::console_active_changed();
    }

    outcome.became_primary
}

/// Active `tick()` invocations holding a console snapshot (drained before
/// freeing a dynamically unregistered console).
static IN_TICK: AtomicUsize = AtomicUsize::new(0);

/// Unregister a console driver by name (Linux `unregister_console`).
/// Flushes the console before removal and notifies `console/active`.
pub fn unregister_console(name: &str) -> bool {
    let removed = crate::printk::with_output_lock(|| {
        let con = CONSOLE_REGISTRY.lock().find(name);
        if let Some(c) = con {
            c.flush();
        }
        CONSOLE_REGISTRY.lock().unregister(name)
    })
    .unwrap_or(false);

    if removed {
        // Wait for any in-flight `tick()` IRQ holding a snapshot pointer to finish.
        while IN_TICK.load(Ordering::Acquire) != 0 {
            core::hint::spin_loop();
        }
        crate::tty::console_active_changed();
    }
    removed
}

/// Register a heap-allocated console driver (for loadable `.ko` modules).
/// Returns `(raw_ptr, became_primary)`. Pass `raw_ptr` to
/// [`unregister_dynamic_console`] on teardown.
pub fn register_dynamic_console(
    console: Box<dyn ConsoleDriver>,
    flags: ConsoleFlags,
) -> (*const dyn ConsoleDriver, bool) {
    let leaked: &'static dyn ConsoleDriver = Box::leak(console);
    let became_primary = register_console(leaked, flags);
    (core::ptr::from_ref(leaked), became_primary)
}

/// Unregister and free a console registered by [`register_dynamic_console`].
///
/// # Safety
/// `ptr` must have been returned by [`register_dynamic_console`] and not yet
/// freed.
pub unsafe fn unregister_dynamic_console(ptr: *const dyn ConsoleDriver) {
    // SAFETY: `ptr` is live until reclaimed below.
    let name = unsafe { (*ptr).name() };
    let res = crate::printk::with_output_lock(|| {
        let con = CONSOLE_REGISTRY.lock().find(name);
        if let Some(c) = con {
            c.flush();
        }
        CONSOLE_REGISTRY.lock().unregister(name)
    });
    // Free `ptr` whenever `OUTPUT_LOCK` succeeded (whether `ptr` was removed
    // from `CONSOLE_REGISTRY` or was never registered into it, e.g. a module
    // tty not named on `console=`). During oops (`None`), leak rather than UAF.
    if let Some(removed) = res {
        if removed {
            while IN_TICK.load(Ordering::Acquire) != 0 {
                core::hint::spin_loop();
            }
            crate::tty::console_active_changed();
        }
        // SAFETY: `ptr` is no longer in `CONSOLE_REGISTRY` and any in-flight
        // `tick()` snapshot has drained.
        unsafe { drop(Box::from_raw(ptr.cast_mut())) };
    }
}

/// Write `data` (at ring position `next_seq`) to all enabled consoles.
/// Called from `printk` with `OUTPUT_LOCK` held.
pub(crate) fn console_write_at(data: &[u8], next_seq: u64) {
    let oops = crate::printk::oops_in_progress();
    let snapshot = {
        let mut registry = if oops {
            // Panic path: CONSOLE_REGISTRY is acquired without OUTPUT_LOCK
            // by tick()/proc_consoles()/etc.; never block on it during oops.
            let Some(reg) = CONSOLE_REGISTRY.try_lock() else {
                CurrentArch::early_write(data);
                crate::tty::vt::console::console_flush_on_panic(data);
                return;
            };
            reg
        } else {
            CONSOLE_REGISTRY.lock()
        };
        if !registry.has_console() {
            // Panic before any console registered: fall back to direct early UART
            if oops {
                CurrentArch::early_write(data);
            }
            return;
        }
        registry.snapshot_and_advance(next_seq, oops)
    };

    for console in snapshot.into_iter().flatten() {
        console.write(data);
    }
}

/// A console's write queued output for a thread to send
static KICK_PENDING: AtomicBool = AtomicBool::new(false);

/// From a console's write (any context, any lock held, run-queue locks
/// included): the next scheduler tick kicks the enabled consoles
/// (`ConsoleDriver::kick`).
pub fn console_defer_kick() {
    // Unconditional Release store pairs with tick()'s AcqRel swap so a
    // concurrent tick() draining an empty FIFO cannot strand newly
    // queued bytes.
    KICK_PENDING.store(true, Ordering::Release);
}

/// Kick the consoles if a write asked for it (scheduler tick: interrupt
/// context, no lock held)
pub fn tick() {
    if !(KICK_PENDING.load(Ordering::Relaxed) && KICK_PENDING.swap(false, Ordering::AcqRel)) {
        return;
    }
    IN_TICK.fetch_add(1, Ordering::AcqRel);
    let snapshot = CONSOLE_REGISTRY.lock().enabled_consoles_snapshot();
    for console in snapshot.into_iter().flatten() {
        console.kick();
    }
    IN_TICK.fetch_sub(1, Ordering::Release);
}

/// The ttys of the enabled consoles, in `CON_CONSDEV`-first list order
/// (Linux `show_cons_active` reverses this so the preferred console is last).
pub fn console_ttys() -> [Option<crate::tty::TtyRef>; MAX_CONSOLES] {
    let reg = CONSOLE_REGISTRY.lock();
    let mut out = [const { None }; MAX_CONSOLES];
    let mut idx = 0;
    for entry in reg.consoles.iter().take(reg.count) {
        if entry.flags.contains(ConsoleFlags::ENABLED)
            && let Some(c) = entry.console
            && let Some(tty) = entry_tty(c)
        {
            out[idx] = Some(tty);
            idx += 1;
        }
    }
    out
}

/// The tty of the first enabled console with a tty binding: `/dev/console`'s
/// target (Linux `console_device`).
pub fn console_device() -> Option<crate::tty::TtyRef> {
    let reg = CONSOLE_REGISTRY.lock();
    for entry in reg.consoles.iter().take(reg.count) {
        if entry.flags.contains(ConsoleFlags::ENABLED)
            && let Some(c) = entry.console
            && let Some(tty) = entry_tty(c)
        {
            return Some(tty);
        }
    }
    None
}

/// Alias for [`console_device`]
pub fn console_tty() -> Option<crate::tty::TtyRef> {
    console_device()
}

/// Check if any consoles are registered
pub fn has_console() -> bool {
    CONSOLE_REGISTRY.lock().has_console()
}

/// Get primary console name (if any); owned copy so dynamic console
/// unregistration cannot leave a dangling `&'static str`.
pub fn primary_console_name() -> Option<alloc::string::String> {
    CONSOLE_REGISTRY
        .lock()
        .primary()
        .map(|c| alloc::string::String::from(c.name()))
}

/// Early boot console (`CON_BOOT`) registered only when `earlycon` or
/// `earlyprintk` is passed on the kernel command line.
struct EarlyConsole;

impl ConsoleDriver for EarlyConsole {
    fn name(&self) -> &str {
        "earlycon0"
    }

    fn write(&self, data: &[u8]) {
        CurrentArch::early_write(data);
    }
}

static EARLY_CONSOLE: EarlyConsole = EarlyConsole;

/// Register `CON_BOOT` early console if `earlycon`/`earlyprintk` was passed.
/// Call immediately after `cmdline::parse_cmdline()`.
pub fn init_earlycon() {
    if cmdline::earlycon_requested() {
        register_console(
            &EARLY_CONSOLE,
            ConsoleFlags::BOOT | ConsoleFlags::ENABLED | ConsoleFlags::PRINTBUFFER,
        );
    }
}

/// Register `ttynull` if `console=null` or `console=` was passed on the command
/// line (Linux `ttynull_init`). Called after early boot so `earlycon console=null`
/// keeps `earlycon0` alive until real console initialization finishes.
pub fn init_null_console() {
    if matches!(
        cmdline::match_console(NULL_CONSOLE.name()),
        ConsoleMatch::Matched { .. }
    ) {
        register_console(&NULL_CONSOLE, ConsoleFlags::empty());
    }
}

/// Format `/proc/consoles` (Linux fs/proc/consoles.c `show_console_dev`)
pub fn proc_consoles() -> alloc::vec::Vec<u8> {
    use core::fmt::Write;
    #[derive(Clone, Copy)]
    struct Snap {
        name: [u8; 32],
        name_len: usize,
        flags: ConsoleFlags,
        dev: Option<crate::fs::chardev::DevId>,
    }
    let mut snap: [Option<Snap>; MAX_CONSOLES] = [None; MAX_CONSOLES];
    let mut n = 0usize;
    {
        let reg = CONSOLE_REGISTRY.lock();
        for entry in &reg.consoles[..reg.count] {
            if let Some(con) = entry.console {
                let bytes = con.name().as_bytes();
                let mut name = [0u8; 32];
                let name_len = bytes.len().min(name.len());
                name[..name_len].copy_from_slice(&bytes[..name_len]);
                snap[n] = Some(Snap {
                    name,
                    name_len,
                    flags: entry.flags,
                    dev: entry_tty(con).map(|t| t.dev()),
                });
                n += 1;
            }
        }
    }
    let mut out = alloc::string::String::new();
    for item in snap[..n].iter().flatten() {
        let name = core::str::from_utf8(&item.name[..item.name_len]).unwrap_or("?");
        let flags = item.flags;
        let dev = item.dev;
        let f_en = if flags.contains(ConsoleFlags::ENABLED) {
            'E'
        } else {
            ' '
        };
        let f_cd = if flags.contains(ConsoleFlags::CONSDEV) {
            'C'
        } else {
            ' '
        };
        let f_bt = if flags.contains(ConsoleFlags::BOOT) {
            'B'
        } else {
            ' '
        };
        let f_pb = if flags.contains(ConsoleFlags::PRINTBUFFER) {
            'p'
        } else {
            ' '
        };
        if let Some(d) = dev {
            let _ = writeln!(
                out,
                "{:<20} -W- ({}{}{} {} a) {:4}:{}",
                name, f_en, f_cd, f_bt, f_pb, d.major, d.minor
            );
        } else {
            let _ = writeln!(
                out,
                "{:<20} -W- ({}{}{} {} a)",
                name, f_en, f_cd, f_bt, f_pb
            );
        }
    }
    out.into_bytes()
}

/// Null console (`ttynull`, selected by `console=null` or `console=`)
pub struct NullConsole;

impl ConsoleDriver for NullConsole {
    fn name(&self) -> &str {
        "ttynull"
    }

    fn write(&self, _data: &[u8]) {}
}

/// Static null console instance
pub static NULL_CONSOLE: NullConsole = NullConsole;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmdline::ConsoleCmdline;
    use crate::fs::chardev::DevId;
    use crate::tty::{Tty, TtyDriver};
    use crate::util::error::KernelError;

    struct DummyDrv;
    impl TtyDriver for DummyDrv {
        fn write(&self, _tty: &Tty, data: &[u8]) -> Result<usize, KernelError> {
            Ok(data.len())
        }
        fn send_xchar(&self, _tty: &Tty, _ch: u8) {}
        fn console_write(&self, _data: &[u8]) {}
    }

    struct PlainCon(&'static str);
    impl ConsoleDriver for PlainCon {
        fn name(&self) -> &str {
            self.0
        }
        fn write(&self, _data: &[u8]) {}
    }

    static DRV: DummyDrv = DummyDrv;
    static TTY0: Tty = Tty::new("ttyS0", DevId::new(4, 64), &DRV);
    static TTY1: Tty = Tty::new("ttyS1", DevId::new(4, 65), &DRV);
    static VGA: PlainCon = PlainCon("vga0");
    static BOOT: PlainCon = PlainCon("earlycon0");

    #[test]
    fn cmdline_preferred_and_consdev_order() {
        let mut cmd = ConsoleCmdline::new();
        cmd.add("ttyS0", None, true);
        cmd.add("ttyS1", None, true); // preferred (last)

        let mut reg = ConsoleRegistry::new();
        // Unlisted console is rejected
        let r_vga = reg.register(
            &VGA,
            ConsoleFlags::PRINTBUFFER,
            cmd.match_console(VGA.name()),
            100,
            false,
        );
        assert!(!r_vga.registered);

        // Non-preferred console registers first (temporarily becomes head CONSDEV)
        let r0 = reg.register(
            &TTY0,
            ConsoleFlags::PRINTBUFFER,
            cmd.match_console(TTY0.name()),
            100,
            false,
        );
        assert!(r0.registered);
        assert_eq!(r0.replay_from, Some(0));
        assert_eq!(reg.primary().map(|c| c.name()), Some("ttyS0"));

        // Preferred console registers second -> takes head (CON_CONSDEV) and
        // demotes ttyS0 behind it (ttyS0 stays enabled without CON_CONSDEV)
        let r1 = reg.register(
            &TTY1,
            ConsoleFlags::PRINTBUFFER,
            cmd.match_console(TTY1.name()),
            150,
            false,
        );
        assert!(r1.registered && r1.became_primary);
        assert_eq!(r1.replay_from, Some(0));
        assert_eq!(reg.consoles[0].console.map(|c| c.name()), Some("ttyS1"));
        assert!(reg.consoles[0].flags.contains(ConsoleFlags::CONSDEV));
        assert_eq!(reg.consoles[1].console.map(|c| c.name()), Some("ttyS0"));
        assert!(!reg.consoles[1].flags.contains(ConsoleFlags::CONSDEV));
        assert!(reg.consoles[1].flags.contains(ConsoleFlags::ENABLED));

        // Unregistering head promotes next console to CON_CONSDEV
        assert!(reg.unregister("ttyS1"));
        assert_eq!(reg.primary().map(|c| c.name()), Some("ttyS0"));
        assert!(reg.consoles[0].flags.contains(ConsoleFlags::CONSDEV));
    }

    #[test]
    fn bootcon_handoff_suppresses_duplicate_replay_and_unregisters() {
        let mut cmd = ConsoleCmdline::new();
        cmd.add("ttyS0", None, true);

        let mut reg = ConsoleRegistry::new();
        // Register CON_BOOT earlycon0 -> replays 0..50
        let rb = reg.register(
            &BOOT,
            ConsoleFlags::BOOT | ConsoleFlags::ENABLED | ConsoleFlags::PRINTBUFFER,
            cmd.match_console(BOOT.name()),
            50,
            false,
        );
        assert!(rb.registered);
        assert_eq!(rb.replay_from, Some(0));

        // Real CON_CONSDEV ttyS0 arrives -> PRINTBUFFER cleared (no duplicate replay!)
        // and earlycon0 scheduled for unregistration
        let r0 = reg.register(
            &TTY0,
            ConsoleFlags::PRINTBUFFER,
            cmd.match_console(TTY0.name()),
            120,
            false,
        );
        assert!(r0.registered && r0.became_primary);
        assert_eq!(r0.replay_from, None);
        assert_eq!(r0.boot_to_unregister[0], Some("earlycon0"));

        // Late CON_BOOT registration after a real console is rejected
        assert!(reg.unregister("earlycon0"));
        let rlate = reg.register(
            &BOOT,
            ConsoleFlags::BOOT | ConsoleFlags::ENABLED,
            ConsoleMatch::NoPreference,
            130,
            false,
        );
        assert!(!rlate.registered);
    }

    #[test]
    fn keep_bootcon_and_default_tty_takeover() {
        let mut reg = ConsoleRegistry::new();
        // Without console=: vga0 (no tty) registers first, then ttyS0 (has tty)
        // takes CON_CONSDEV while vga0 stays enabled behind it
        let rv = reg.register(
            &VGA,
            ConsoleFlags::PRINTBUFFER,
            ConsoleMatch::NoPreference,
            10,
            true,
        );
        assert!(rv.registered && rv.became_primary);
        let rs = reg.register(
            &TTY0,
            ConsoleFlags::PRINTBUFFER,
            ConsoleMatch::NoPreference,
            20,
            true,
        );
        assert!(rs.registered && rs.became_primary);
        assert_eq!(reg.consoles[0].console.map(|c| c.name()), Some("ttyS0"));
        assert_eq!(reg.consoles[1].console.map(|c| c.name()), Some("vga0"));

        // With keep_bootcon = true, boot console is not returned for unregistration
        let mut reg2 = ConsoleRegistry::new();
        let _ = reg2.register(
            &BOOT,
            ConsoleFlags::BOOT | ConsoleFlags::ENABLED,
            ConsoleMatch::NoPreference,
            10,
            true,
        );
        let r = reg2.register(
            &TTY0,
            ConsoleFlags::PRINTBUFFER,
            ConsoleMatch::NoPreference,
            20,
            true,
        );
        assert!(r.registered);
        assert!(r.boot_to_unregister[0].is_none());
    }

    #[test]
    fn earlycon_vga_ttys0_no_duplicate_replay() {
        // Boot with `earlycon` and NO `console=`:
        // 1. earlycon0 (CON_BOOT) registers at head
        // 2. vga0 (no tty) registers behind head (keeps PRINTBUFFER, does NOT
        //    unregister earlycon0 because it has no tty binding)
        // 3. ttyS0 (has tty) registers at head as real CON_CONSDEV, clears
        //    PRINTBUFFER (no duplicate COM1 replay), and unregisters earlycon0
        let mut reg = ConsoleRegistry::new();
        let rb = reg.register(
            &BOOT,
            ConsoleFlags::BOOT | ConsoleFlags::ENABLED | ConsoleFlags::PRINTBUFFER,
            ConsoleMatch::NoPreference,
            40,
            false,
        );
        assert!(rb.registered && rb.became_primary);
        assert_eq!(rb.replay_from, Some(0));

        let rv = reg.register(
            &VGA,
            ConsoleFlags::PRINTBUFFER,
            ConsoleMatch::NoPreference,
            80,
            false,
        );
        assert!(rv.registered && !rv.became_primary);
        assert_eq!(rv.replay_from, Some(0));
        assert!(rv.boot_to_unregister[0].is_none());

        let rs = reg.register(
            &TTY0,
            ConsoleFlags::PRINTBUFFER,
            ConsoleMatch::NoPreference,
            120,
            false,
        );
        assert!(rs.registered && rs.became_primary);
        assert_eq!(rs.replay_from, None);
        assert_eq!(rs.boot_to_unregister[0], Some("earlycon0"));
    }

    #[test]
    fn replaying_console_skipped_until_caught_up_and_gen_guards_unregister() {
        let mut reg = ConsoleRegistry::new();
        // Register ttyS0 with no replay (already caught up at seq 50)
        let r0 = reg.register(
            &TTY0,
            ConsoleFlags::empty(),
            ConsoleMatch::NoPreference,
            50,
            false,
        );
        assert!(r0.registered && r0.replay_gen.is_none());

        // Register vga0 with PRINTBUFFER at seq 50 -> starts replaying from 0
        let rv = reg.register(
            &VGA,
            ConsoleFlags::ENABLED | ConsoleFlags::PRINTBUFFER,
            ConsoleMatch::NoPreference,
            50,
            false,
        );
        let gen1 = rv.replay_gen.expect("vga0 should enter replay");
        assert_eq!(reg.replay_cursor("vga0", gen1), Some(0));

        // Normal live snapshot skips vga0 (keeps its replay cursor intact) while
        // still advancing ttyS0; enabled_consoles_snapshot still includes both.
        let live = reg.snapshot_and_advance(60, false);
        assert_eq!(live[0].map(|c| c.name()), Some("ttyS0"));
        assert!(live[1].is_none());
        assert_eq!(reg.replay_cursor("vga0", gen1), Some(0));
        let all = reg.enabled_consoles_snapshot();
        assert_eq!(all[0].map(|c| c.name()), Some("ttyS0"));
        assert_eq!(all[1].map(|c| c.name()), Some("vga0"));

        // Oops snapshot includes replaying consoles so panic messages still emit
        let oops = reg.snapshot_and_advance(65, true);
        assert_eq!(oops[1].map(|c| c.name()), Some("vga0"));

        // Advance chunk and complete replay
        assert!(reg.advance_replay("vga0", gen1, 30, false));
        assert_eq!(reg.replay_cursor("vga0", gen1), Some(30));
        assert!(reg.advance_replay("vga0", gen1, 65, true));
        assert_eq!(reg.replay_cursor("vga0", gen1), None);

        // Once caught up, live snapshot includes vga0 again
        let live2 = reg.snapshot_and_advance(70, false);
        assert_eq!(live2[0].map(|c| c.name()), Some("ttyS0"));
        assert_eq!(live2[1].map(|c| c.name()), Some("vga0"));

        // Unregister + re-register gets a new generation so stale gen1 cannot touch it
        assert!(reg.unregister("vga0"));
        let rv2 = reg.register(
            &VGA,
            ConsoleFlags::ENABLED | ConsoleFlags::PRINTBUFFER,
            ConsoleMatch::NoPreference,
            70,
            false,
        );
        let gen2 = rv2.replay_gen.expect("vga0 re-register should replay");
        assert_ne!(gen1, gen2);
        assert_eq!(reg.replay_cursor("vga0", gen1), None);
        assert!(!reg.advance_replay("vga0", gen1, 70, true));
        assert_eq!(reg.replay_cursor("vga0", gen2), Some(0));
    }
}
