use super::*;
use crate::cmdline::ConsoleCmdline;
use crate::fs::chardev::DevId;
use crate::tty::{Tty, TtyConsole, TtyDriver};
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

fn tty_con(name: &'static str, minor: u16) -> ConsoleRef {
    let tty = Tty::new_arc(name, DevId::new(4, minor), Arc::new(DummyDrv));
    ConsoleRef::Dynamic(Arc::new(TtyConsole(tty)))
}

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
        ConsoleRef::Static(&VGA),
        ConsoleFlags::PRINTBUFFER,
        cmd.match_console(VGA.name()),
        100,
        false,
    );
    assert!(!r_vga.registered);

    // Non-preferred console registers first (temporarily becomes head CONSDEV)
    let tty0 = tty_con("ttyS0", 64);
    let r0 = reg.register(
        tty0.clone(),
        ConsoleFlags::PRINTBUFFER,
        cmd.match_console(tty0.name()),
        100,
        false,
    );
    assert!(r0.registered);
    assert_eq!(r0.replay_from, Some(0));
    assert_eq!(reg.primary().map(|c| c.name()), Some("ttyS0"));

    // Preferred console registers second -> takes head (CON_CONSDEV) and
    // demotes ttyS0 behind it (ttyS0 stays enabled without CON_CONSDEV)
    let tty1 = tty_con("ttyS1", 65);
    let r1 = reg.register(
        tty1.clone(),
        ConsoleFlags::PRINTBUFFER,
        cmd.match_console(tty1.name()),
        150,
        false,
    );
    assert!(r1.registered && r1.became_primary);
    assert_eq!(r1.replay_from, Some(0));
    assert_eq!(
        reg.consoles[0].console.as_ref().map(|c| c.name()),
        Some("ttyS1")
    );
    assert!(reg.consoles[0].flags.contains(ConsoleFlags::CONSDEV));
    assert_eq!(
        reg.consoles[1].console.as_ref().map(|c| c.name()),
        Some("ttyS0")
    );
    assert!(!reg.consoles[1].flags.contains(ConsoleFlags::CONSDEV));
    assert!(reg.consoles[1].flags.contains(ConsoleFlags::ENABLED));

    // Unregistering head promotes next console to CON_CONSDEV
    assert!(reg.unregister("ttyS1").is_some());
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
        ConsoleRef::Static(&BOOT),
        ConsoleFlags::BOOT | ConsoleFlags::ENABLED | ConsoleFlags::PRINTBUFFER,
        cmd.match_console(BOOT.name()),
        50,
        false,
    );
    assert!(rb.registered);
    assert_eq!(rb.replay_from, Some(0));

    // Real CON_CONSDEV ttyS0 arrives -> PRINTBUFFER cleared (no duplicate replay!)
    // and earlycon0 scheduled for unregistration
    let tty0 = tty_con("ttyS0", 64);
    let r0 = reg.register(
        tty0.clone(),
        ConsoleFlags::PRINTBUFFER,
        cmd.match_console(tty0.name()),
        120,
        false,
    );
    assert!(r0.registered && r0.became_primary);
    assert_eq!(r0.replay_from, None);
    assert_eq!(
        r0.boot_to_unregister[0].as_ref().map(|c| c.name()),
        Some("earlycon0")
    );

    // Late CON_BOOT registration after a real console is rejected
    assert!(reg.unregister("earlycon0").is_some());
    let rlate = reg.register(
        ConsoleRef::Static(&BOOT),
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
        ConsoleRef::Static(&VGA),
        ConsoleFlags::PRINTBUFFER,
        ConsoleMatch::NoPreference,
        10,
        true,
    );
    assert!(rv.registered && rv.became_primary);
    let rs = reg.register(
        tty_con("ttyS0", 64),
        ConsoleFlags::PRINTBUFFER,
        ConsoleMatch::NoPreference,
        20,
        true,
    );
    assert!(rs.registered && rs.became_primary);
    assert_eq!(
        reg.consoles[0].console.as_ref().map(|c| c.name()),
        Some("ttyS0")
    );
    assert_eq!(
        reg.consoles[1].console.as_ref().map(|c| c.name()),
        Some("vga0")
    );

    // With keep_bootcon = true, boot console is not returned for unregistration
    let mut reg2 = ConsoleRegistry::new();
    let _ = reg2.register(
        ConsoleRef::Static(&BOOT),
        ConsoleFlags::BOOT | ConsoleFlags::ENABLED,
        ConsoleMatch::NoPreference,
        10,
        true,
    );
    let r = reg2.register(
        tty_con("ttyS0", 64),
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
        ConsoleRef::Static(&BOOT),
        ConsoleFlags::BOOT | ConsoleFlags::ENABLED | ConsoleFlags::PRINTBUFFER,
        ConsoleMatch::NoPreference,
        40,
        false,
    );
    assert!(rb.registered && rb.became_primary);
    assert_eq!(rb.replay_from, Some(0));

    let rv = reg.register(
        ConsoleRef::Static(&VGA),
        ConsoleFlags::PRINTBUFFER,
        ConsoleMatch::NoPreference,
        80,
        false,
    );
    assert!(rv.registered && !rv.became_primary);
    assert_eq!(rv.replay_from, Some(0));
    assert!(rv.boot_to_unregister[0].is_none());

    let rs = reg.register(
        tty_con("ttyS0", 64),
        ConsoleFlags::PRINTBUFFER,
        ConsoleMatch::NoPreference,
        120,
        false,
    );
    assert!(rs.registered && rs.became_primary);
    assert_eq!(rs.replay_from, None);
    assert_eq!(
        rs.boot_to_unregister[0].as_ref().map(|c| c.name()),
        Some("earlycon0")
    );
}

#[test]
fn replaying_console_skipped_until_caught_up_and_gen_guards_unregister() {
    let mut reg = ConsoleRegistry::new();
    // Register ttyS0 with no replay (already caught up at seq 50)
    let r0 = reg.register(
        tty_con("ttyS0", 64),
        ConsoleFlags::empty(),
        ConsoleMatch::NoPreference,
        50,
        false,
    );
    assert!(r0.registered && r0.replay_gen.is_none());

    // Register vga0 with PRINTBUFFER at seq 50 -> starts replaying from 0
    let rv = reg.register(
        ConsoleRef::Static(&VGA),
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
    assert_eq!(live[0].as_ref().map(|c| c.name()), Some("ttyS0"));
    assert!(live[1].is_none());
    assert_eq!(reg.replay_cursor("vga0", gen1), Some(0));
    let all = reg.enabled_consoles_snapshot();
    assert_eq!(all[0].as_ref().map(|c| c.name()), Some("ttyS0"));
    assert_eq!(all[1].as_ref().map(|c| c.name()), Some("vga0"));

    // Oops snapshot includes replaying consoles so panic messages still emit
    let oops = reg.snapshot_and_advance(65, true);
    assert_eq!(oops[1].as_ref().map(|c| c.name()), Some("vga0"));

    // Advance chunk and complete replay
    assert!(reg.advance_replay("vga0", gen1, 30, false));
    assert_eq!(reg.replay_cursor("vga0", gen1), Some(30));
    assert!(reg.advance_replay("vga0", gen1, 65, true));
    assert_eq!(reg.replay_cursor("vga0", gen1), None);

    // Once caught up, live snapshot includes vga0 again
    let live2 = reg.snapshot_and_advance(70, false);
    assert_eq!(live2[0].as_ref().map(|c| c.name()), Some("ttyS0"));
    assert_eq!(live2[1].as_ref().map(|c| c.name()), Some("vga0"));

    // Unregister + re-register gets a new generation so stale gen1 cannot touch it
    assert!(reg.unregister("vga0").is_some());
    let rv2 = reg.register(
        ConsoleRef::Static(&VGA),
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

#[test]
fn dynamic_console_arc_unregister_returns_ref() {
    let mut reg = ConsoleRegistry::new();
    let dyn_con: Arc<dyn ConsoleDriver> =
        crate::util::kalloc::try_arc(PlainCon("ttyUSB0")).unwrap();
    let r = reg.register(
        ConsoleRef::Dynamic(dyn_con.clone()),
        ConsoleFlags::ENABLED,
        ConsoleMatch::NoPreference,
        0,
        false,
    );
    assert!(r.registered);
    assert_eq!(Arc::strong_count(&dyn_con), 2);
    assert_eq!(reg.primary().map(|c| c.name()), Some("ttyUSB0"));

    let removed = reg.unregister("ttyUSB0").expect("removed dynamic console");
    assert_eq!(Arc::strong_count(&dyn_con), 2);
    drop(removed);
    assert_eq!(Arc::strong_count(&dyn_con), 1);
}
