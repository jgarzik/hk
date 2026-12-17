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
use core::sync::atomic::{AtomicBool, Ordering};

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
}

impl ConsoleEntry {
    const fn empty() -> Self {
        Self {
            console: None,
            flags: ConsoleFlags::empty(),
            seq: 0,
        }
    }
}

/// Outcome of `ConsoleRegistry::register`
struct RegisterOutcome {
    registered: bool,
    became_primary: bool,
    replay_from: Option<u64>,
    boot_to_unregister: [Option<&'static str>; MAX_CONSOLES],
}

impl RegisterOutcome {
    const fn rejected() -> Self {
        Self {
            registered: false,
            became_primary: false,
            replay_from: None,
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
}

impl ConsoleRegistry {
    /// Create a new empty registry
    pub const fn new() -> Self {
        Self {
            consoles: [ConsoleEntry::empty(); MAX_CONSOLES],
            count: 0,
            registered: false,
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
                    self.count > 0 && self.consoles[0].console.and_then(|c| c.tty()).is_some();
                let head_is_boot =
                    self.count > 0 && self.consoles[0].flags.contains(ConsoleFlags::BOOT);
                if self.count == 0 || !head_has_tty || head_is_boot {
                    flags |= ConsoleFlags::ENABLED;
                    if console.tty().is_some() {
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
            // Start at 0 so the first `read_ring_from` detects ring overflow
            // (`0 < oldest_seq`) and emits the overflow notice before clamping
            // to `oldest_seq`.
            0
        } else {
            next_seq
        };

        let entry = ConsoleEntry {
            console: Some(console),
            flags,
            seq: init_seq,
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
            replay_from: (flags.contains(ConsoleFlags::PRINTBUFFER) && init_seq < next_seq)
                .then_some(init_seq),
            boot_to_unregister,
        }
    }

    /// Update a registered console's sequence cursor
    fn set_seq(&mut self, name: &str, seq: u64) {
        for entry in &mut self.consoles[..self.count] {
            if let Some(c) = entry.console
                && c.name() == name
            {
                entry.seq = seq;
                break;
            }
        }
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

    /// Snapshot enabled consoles and advance each one's `seq` to `next_seq`
    fn snapshot_and_advance(
        &mut self,
        next_seq: u64,
    ) -> [Option<&'static dyn ConsoleDriver>; MAX_CONSOLES] {
        let mut snapshot = [None; MAX_CONSOLES];
        for (i, entry) in self.consoles.iter_mut().take(self.count).enumerate() {
            if entry.flags.contains(ConsoleFlags::ENABLED) {
                entry.seq = next_seq;
                snapshot[i] = entry.console;
            }
        }
        snapshot
    }
}

/// Global console registry
static CONSOLE_REGISTRY: IrqSpinlock<ConsoleRegistry> = IrqSpinlock::new(ConsoleRegistry::new());

/// Register a console driver globally (Linux `register_console`).
///
/// Selection and ordering follow `console=` / DT `stdout-path` rules:
/// - Returns true if this console became the primary (`CON_CONSDEV`) console.
/// - Replays missed `printk` buffer bytes if `CON_PRINTBUFFER` remains set.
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

        if let Some(mut seq) = outcome.replay_from {
            let mut chunk = [0u8; 256];
            let mut first = true;
            loop {
                let (n, dropped) = crate::printk::read_ring_from(&mut seq, &mut chunk);
                if first && dropped {
                    console.write(b"\n*** printk buffer overflow - some messages lost ***\n");
                }
                first = false;
                if n == 0 {
                    break;
                }
                console.write(&chunk[..n]);
            }
            CONSOLE_REGISTRY.lock().set_seq(console.name(), seq);
        }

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

    if outcome.registered {
        crate::tty::console_active_changed();
    }

    outcome.became_primary
}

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
        crate::tty::console_active_changed();
    }
    removed
}

/// Write `data` (at ring position `next_seq`) to all enabled consoles.
/// Called from `printk` with `OUTPUT_LOCK` held.
pub(crate) fn console_write_at(data: &[u8], next_seq: u64) {
    let snapshot = {
        let mut registry = CONSOLE_REGISTRY.lock();
        if !registry.has_console() {
            // Panic before any console registered: fall back to direct early UART
            if crate::printk::oops_in_progress() {
                CurrentArch::early_write(data);
            }
            return;
        }
        registry.snapshot_and_advance(next_seq)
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
    if !KICK_PENDING.load(Ordering::Relaxed) {
        KICK_PENDING.store(true, Ordering::Release);
    }
}

/// Kick the consoles if a write asked for it (scheduler tick: interrupt
/// context, no lock held)
pub fn tick() {
    if !(KICK_PENDING.load(Ordering::Relaxed) && KICK_PENDING.swap(false, Ordering::AcqRel)) {
        return;
    }
    let snapshot = CONSOLE_REGISTRY.lock().enabled_consoles_snapshot();
    for console in snapshot.into_iter().flatten() {
        console.kick();
    }
}

/// The ttys of the enabled consoles, in `CON_CONSDEV`-first list order
/// (Linux `show_cons_active` reverses this so the preferred console is last).
pub fn console_ttys() -> [Option<&'static crate::tty::Tty>; MAX_CONSOLES] {
    let snapshot = CONSOLE_REGISTRY.lock().enabled_consoles_snapshot();
    let mut out = [None; MAX_CONSOLES];
    let mut idx = 0;
    for c in snapshot.into_iter().flatten() {
        if let Some(tty) = c.tty() {
            out[idx] = Some(tty);
            idx += 1;
        }
    }
    out
}

/// The tty of the first enabled console with a tty binding: `/dev/console`'s
/// target (Linux `console_device`).
pub fn console_device() -> Option<&'static crate::tty::Tty> {
    let snapshot = CONSOLE_REGISTRY.lock().enabled_consoles_snapshot();
    snapshot.into_iter().flatten().find_map(|c| c.tty())
}

/// Alias for [`console_device`]
pub fn console_tty() -> Option<&'static crate::tty::Tty> {
    console_device()
}

/// Check if any consoles are registered
pub fn has_console() -> bool {
    CONSOLE_REGISTRY.lock().has_console()
}

/// Get primary console name (if any)
pub fn primary_console_name() -> Option<&'static str> {
    CONSOLE_REGISTRY.lock().primary().map(|c| c.name())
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
    let mut snap: [Option<(
        &'static str,
        ConsoleFlags,
        Option<crate::fs::chardev::DevId>,
    )>; MAX_CONSOLES] = [None; MAX_CONSOLES];
    let mut n = 0usize;
    {
        let reg = CONSOLE_REGISTRY.lock();
        for entry in &reg.consoles[..reg.count] {
            if let Some(con) = entry.console {
                snap[n] = Some((con.name(), entry.flags, con.tty().map(|t| t.dev())));
                n += 1;
            }
        }
    }
    let mut out = alloc::string::String::new();
    for item in snap[..n].iter().flatten() {
        let (name, flags, dev) = *item;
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
}
