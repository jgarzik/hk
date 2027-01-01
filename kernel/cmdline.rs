//! Kernel command line parsing
//!
//! Parses kernel command line options and applies them to kernel subsystems.
//!
//! ## Supported Options
//!
//! - `trace_event=<system>[:<event>][,...]` - Enable trace events at
//!   boot (`trace`; Linux kernel/trace/trace_events.c)
//! - `tp_printk[=0|off|1]` - Mirror trace events to printk
//! - `console=<device>[,<options>]` - Set kernel console device(s);
//!   all matching consoles are enabled, and the last one specified is
//!   the preferred (`CON_CONSDEV`) console (`console=null` or `console=`
//!   selects `ttynull`)
//! - `earlycon[=<spec>]` / `earlyprintk[=<spec>]` - Register an early
//!   `CON_BOOT` console before real consoles arrive: `vga` (VGA text),
//!   `efifb` or `efi` (the firmware's framebuffer), else the serial port
//! - `keep_bootcon` - Do not unregister `CON_BOOT` consoles when a real
//!   console registers

use crate::sync::Spinlock;
use crate::util::kstrtox::kstrtouint;
use core::sync::atomic::{AtomicBool, Ordering};

/// Maximum number of console specifications (Linux MAX_CMDLINECONSOLES)
const MAX_CONSOLE_SPECS: usize = 8;

/// Match result against `console_cmdline[]` (Linux `register_console`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleMatch {
    /// No `console=` or platform default (`stdout-path`) was configured
    NoPreference,
    /// Matched an entry; `preferred` is true iff it is the preferred (last) entry
    Matched { preferred: bool },
    /// Entries exist and this console did not match any of them
    NotMatched,
}

/// Console specification from command line or platform firmware (`stdout-path`)
#[derive(Clone, Copy)]
pub struct ConsoleSpec {
    /// Device name (e.g., "ttyS0", "ttyAMA0", "ttyUSB0", "ttynull")
    pub device: [u8; 16],
    /// Device name length
    pub device_len: usize,
    /// Options string after `,` or `:` (e.g., "115200n8")
    pub options: [u8; 32],
    /// Options length
    pub options_len: usize,
    /// True if specified via kernel command line `console=`, false for platform
    /// defaults like DT `/chosen/stdout-path` (Linux `user_specified`)
    pub user_specified: bool,
}

impl ConsoleSpec {
    /// Create a new empty console spec
    const fn empty() -> Self {
        Self {
            device: [0; 16],
            device_len: 0,
            options: [0; 32],
            options_len: 0,
            user_specified: false,
        }
    }

    /// Get device name as str
    fn device_name(&self) -> &str {
        core::str::from_utf8(&self.device[..self.device_len]).unwrap_or("")
    }

    /// Check if this spec matches a device name
    pub fn matches(&self, name: &str) -> bool {
        self.device_name() == name
    }
}

/// Ordered table of preferred consoles (Linux `console_cmdline[]` + `preferred_console`)
pub struct ConsoleCmdline {
    specs: [ConsoleSpec; MAX_CONSOLE_SPECS],
    count: usize,
    preferred: Option<usize>,
}

impl ConsoleCmdline {
    pub const fn new() -> Self {
        Self {
            specs: [ConsoleSpec::empty(); MAX_CONSOLE_SPECS],
            count: 0,
            preferred: None,
        }
    }

    /// Add or update a preferred console entry (Linux `__add_preferred_console`).
    /// Firmware defaults (`user_specified = false`) never override or hijack
    /// user-specified `console=` entries.
    pub fn add(&mut self, name: &str, options: Option<&str>, user_specified: bool) {
        if name.is_empty() || (!user_specified && self.has_user_specified()) {
            return;
        }
        for i in 0..self.count {
            if self.specs[i].matches(name) {
                self.preferred = Some(i);
                if user_specified {
                    self.specs[i].user_specified = true;
                }
                return;
            }
        }
        if self.count >= MAX_CONSOLE_SPECS {
            return;
        }
        let mut spec = ConsoleSpec::empty();
        let nb = name.as_bytes();
        let nlen = nb.len().min(spec.device.len());
        spec.device[..nlen].copy_from_slice(&nb[..nlen]);
        spec.device_len = nlen;
        if let Some(opts) = options {
            let ob = opts.as_bytes();
            let olen = ob.len().min(spec.options.len());
            spec.options[..olen].copy_from_slice(&ob[..olen]);
            spec.options_len = olen;
        }
        spec.user_specified = user_specified;
        let idx = self.count;
        self.specs[idx] = spec;
        self.count += 1;
        self.preferred = Some(idx);
    }

    /// True if any entry came from `console=` on the kernel command line
    fn has_user_specified(&self) -> bool {
        self.specs[..self.count].iter().any(|s| s.user_specified)
    }

    /// Match a registering console name against the table (Linux
    /// `try_enable_preferred_console`: user-specified entries take precedence
    /// over firmware defaults).
    pub fn match_console(&self, name: &str) -> ConsoleMatch {
        let Some(pref) = self.preferred else {
            return ConsoleMatch::NoPreference;
        };
        let has_user = self.has_user_specified();
        for (i, spec) in self.specs[..self.count].iter().enumerate() {
            if has_user && !spec.user_specified {
                continue;
            }
            if spec.matches(name) {
                return ConsoleMatch::Matched {
                    preferred: i == pref,
                };
            }
        }
        // Linux `try_enable_default_console`: when only firmware defaults
        // (e.g. arm64 DT `stdout-path`) are present with no user `console=`,
        // `tty0` is still enabled as a secondary console behind the preferred serial port.
        if !has_user && name == "tty0" {
            return ConsoleMatch::Matched { preferred: false };
        }
        ConsoleMatch::NotMatched
    }

    /// Return the VT index (`0..=63`) if `console=ttyN` was configured.
    pub fn vt_console_index(&self) -> Option<usize> {
        let has_user = self.has_user_specified();
        let mut matched = None;
        for spec in &self.specs[..self.count] {
            if has_user && !spec.user_specified {
                continue;
            }
            let name = spec.device_name();
            if let Some(rest) = name.strip_prefix("tty")
                && !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit())
                && let Ok(n) = kstrtouint(rest.as_bytes(), 10)
                && n <= 63
            {
                matched = Some(n as usize);
            }
        }
        matched
    }
}

static CMDLINE_CONSOLE: Spinlock<ConsoleCmdline> = Spinlock::new(ConsoleCmdline::new());
static EARLYCON_REQUESTED: AtomicBool = AtomicBool::new(false);
static EARLYPRINTK_VGA: AtomicBool = AtomicBool::new(false);
/// `earlycon=efifb` was passed
static EARLYCON_EFIFB: AtomicBool = AtomicBool::new(false);
static KEEP_BOOTCON: AtomicBool = AtomicBool::new(false);

/// Longest command line kept (Linux COMMAND_LINE_SIZE on x86)
pub(crate) const COMMAND_LINE_SIZE: usize = 2048;

/// Static command-line backing buffer initialized once at early boot without
/// placing a 2048 B array on the boot stack.
struct SavedCmdlineBuf(core::cell::UnsafeCell<[u8; COMMAND_LINE_SIZE]>);
// SAFETY: written once inside `SAVED_LEN.call_once(...)` before readers see a
// published length; immutable thereafter.
unsafe impl Sync for SavedCmdlineBuf {}

static SAVED_BUF: SavedCmdlineBuf =
    SavedCmdlineBuf(core::cell::UnsafeCell::new([0; COMMAND_LINE_SIZE]));
static SAVED_LEN: spin::Once<usize> = spin::Once::new();

/// The saved command line (empty before it is parsed)
pub fn saved() -> &'static str {
    SAVED_LEN.get().map_or("", |&n| {
        // SAFETY: `SAVED_LEN` is published only after `SAVED_BUF[..n]` is written.
        let b = unsafe { core::slice::from_raw_parts(SAVED_BUF.0.get().cast::<u8>(), n) };
        // Cut at a character boundary: a long line is truncated in bytes
        match core::str::from_utf8(b) {
            Ok(s) => s,
            Err(e) => core::str::from_utf8(&b[..e.valid_up_to()]).unwrap_or(""),
        }
    })
}

/// One entry in the unified kernel boot-parameter table (Linux `__setup` /
/// `obs_kernel_param`): both [`parse_cmdline`] dispatch and [`init_args`]
/// filtering read this single table so no handled parameter can leak to init.
struct BootParam {
    name: &'static str,
    handler: Option<fn(Option<&str>)>,
}

const fn param(name: &'static str, handler: fn(Option<&str>)) -> BootParam {
    BootParam {
        name,
        handler: Some(handler),
    }
}

const fn reserved(name: &'static str) -> BootParam {
    BootParam {
        name,
        handler: None,
    }
}

/// Every kernel boot parameter (handled or recognized-reserved).
const BOOT_PARAMS: &[BootParam] = &[
    param("console", setup_console),
    param("earlycon", setup_earlycon),
    param("earlyprintk", setup_earlycon),
    param("keep_bootcon", setup_keep_bootcon),
    param("swiotlb", setup_swiotlb),
    param("watchdog_thresh", setup_watchdog_thresh),
    param("trace_event", crate::trace::setup_trace_event),
    param("tp_printk", crate::trace::setup_tp_printk),
    param("hk.r0_test", setup_r0_test),
    param("hk.bench_r0", setup_bench_r0),
    reserved("root"),
    reserved("rootfstype"),
    reserved("rootwait"),
    reserved("ro"),
    reserved("rw"),
    reserved("quiet"),
    reserved("debug"),
    reserved("loglevel"),
    reserved("panic"),
    reserved("init"),
    reserved("rdinit"),
    reserved("nokaslr"),
];

fn lookup_param(name: &str) -> Option<&'static BootParam> {
    BOOT_PARAMS.iter().find(|p| p.name == name)
}

fn setup_console(val: Option<&str>) {
    if let Some(arg) = val {
        parse_console_option(arg);
    }
}

fn setup_earlycon(val: Option<&str>) {
    match val {
        Some(v) => {
            let first = v.split(',').next().unwrap_or("");
            if first == "vga" {
                EARLYPRINTK_VGA.store(true, Ordering::Release);
            } else if first == "efifb" || first == "efi" {
                EARLYCON_EFIFB.store(true, Ordering::Release);
            } else {
                EARLYCON_REQUESTED.store(true, Ordering::Release);
            }
        }
        None => EARLYCON_REQUESTED.store(true, Ordering::Release),
    }
}

fn setup_keep_bootcon(val: Option<&str>) {
    if val.is_none() {
        KEEP_BOOTCON.store(true, Ordering::Release);
    }
}

fn setup_swiotlb(val: Option<&str>) {
    if let Some(arg) = val {
        crate::mm::dma::swiotlb::setup(arg);
    }
}

fn setup_watchdog_thresh(val: Option<&str>) {
    if let Some(s) = val
        && let Ok(s) = kstrtouint(s.as_bytes(), 0)
    {
        crate::time::watchdog::set_thresh(s);
    }
}

static R0_TEST: AtomicBool = AtomicBool::new(false);

fn setup_r0_test(_val: Option<&str>) {
    R0_TEST.store(true, Ordering::Release);
}

/// True when `hk.r0_test` was passed on the kernel command line (fast Ring 0
/// verification mode for `tools/mutants.py`).
pub fn r0_test() -> bool {
    R0_TEST.load(Ordering::Acquire)
}

static BENCH_R0: AtomicBool = AtomicBool::new(false);

fn setup_bench_r0(_val: Option<&str>) {
    BENCH_R0.store(true, Ordering::Release);
}

/// True when `hk.bench_r0` was passed on the kernel command line (Ring 0
/// microbenchmark and pathological-flow suite for `tools/bench_r0.py`).
pub fn bench_r0() -> bool {
    BENCH_R0.load(Ordering::Acquire)
}

/// Compare two kernel/module parameter names treating `-` and `_` as
/// equivalent (Linux `parameq` / `module_name_eq`).
pub fn param_name_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes().zip(b.bytes()).all(|(x, y)| {
        let nx = if x == b'-' { b'_' } else { x };
        let ny = if y == b'-' { b'_' } else { y };
        nx == ny
    })
}

/// Find the last `<key>=<val>` assignment in a whitespace-separated argument
/// string; if `module` is `Some(m)`, matches `<m>.<key>=<val>` and stops at
/// `"--"` (everything after `"--"` belongs to init).
pub fn find_param<'a>(src: &'a str, module: Option<&str>, param: &str) -> Option<&'a str> {
    let mut found = None;
    for tok in src.split_whitespace() {
        if module.is_some() && tok == "--" {
            break;
        }
        let Some((lhs, rhs)) = tok.split_once('=') else {
            continue;
        };
        let matched = match module {
            Some(m) => lhs
                .split_once('.')
                .is_some_and(|(lm, lp)| param_name_eq(lm, m) && param_name_eq(lp, param)),
            None => param_name_eq(lhs, param),
        };
        if matched {
            found = Some(rhs);
        }
    }
    found
}

/// Look up `<modname>.<param>=<val>` on the saved kernel command line.
pub fn module_param(modname: &str, param: &str) -> Option<&'static str> {
    find_param(saved(), Some(modname), param)
}

/// What init gets from the command line (Linux init/main.c
/// unknown_bootoption): `rdinit=`, `init=`, words the kernel does not
/// know and without '=' as extra argv, `name=value` ones without a '.'
/// (module parameters) as extra envp; everything after `--` is argv
#[derive(Default)]
pub struct InitArgs {
    pub rdinit: Option<alloc::string::String>,
    pub init: Option<alloc::string::String>,
    pub argv: alloc::vec::Vec<alloc::string::String>,
    pub envp: alloc::vec::Vec<alloc::string::String>,
}

/// Split a command line into init's arguments (see [`InitArgs`])
pub fn init_args(cmdline: &str) -> InitArgs {
    use alloc::string::ToString;
    let mut a = InitArgs::default();
    let mut words = cmdline.split_whitespace();
    for w in words.by_ref() {
        if w == "--" {
            break;
        }
        let (name, value) = match w.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (w, None),
        };
        match (name, value) {
            ("rdinit", Some(v)) => a.rdinit = Some(v.to_string()),
            ("init", Some(v)) => a.init = Some(v.to_string()),
            _ if lookup_param(name).is_some() || name.contains('.') => {}
            (_, Some(_)) => a.envp.push(w.to_string()),
            (_, None) => a.argv.push(w.to_string()),
        }
    }
    a.argv.extend(words.map(|w| w.to_string()));
    a
}

/// Parse kernel command line and dispatch each token through [`BOOT_PARAMS`]
/// (stopping at `"--"`, as Linux `parse_args`).
pub fn parse_cmdline(cmdline: &str) {
    SAVED_LEN.call_once(|| {
        let n = cmdline.len().min(COMMAND_LINE_SIZE);
        // SAFETY: serialized by `SAVED_LEN.call_once`; no reader observes `SAVED_BUF`
        // until `call_once` publishes `n`, and `n <= COMMAND_LINE_SIZE`.
        unsafe {
            core::ptr::copy_nonoverlapping(cmdline.as_ptr(), SAVED_BUF.0.get().cast::<u8>(), n);
        }
        n
    });
    for option in cmdline.split_whitespace() {
        if option == "--" {
            break;
        }
        let (name, val) = match option.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (option, None),
        };
        if let Some(p) = lookup_param(name)
            && let Some(handler) = p.handler
        {
            handler(val);
        }
    }
}

/// Parse a `console=` option (Linux `console_setup`):
/// - `console=` or `console=null` selects `ttynull`
/// - `console=<device>[,<options>]` adds `<device>` as preferred console
fn parse_console_option(arg: &str) {
    if arg.is_empty() || arg == "null" {
        add_preferred_console("ttynull", None, true);
        return;
    }
    let (device, opts) = match arg.find(',') {
        Some(pos) => (&arg[..pos], Some(&arg[pos + 1..])),
        None => (arg, None),
    };
    add_preferred_console(device, opts, true);
}

/// Register a preferred console from cmdline (`user_specified = true`) or
/// platform firmware like DT `/chosen/stdout-path` (`user_specified = false`).
pub fn add_preferred_console(name: &str, options: Option<&str>, user_specified: bool) {
    CMDLINE_CONSOLE.lock().add(name, options, user_specified);
}

/// True if at least one `console=` parameter was given on the kernel command line
#[cfg_attr(
    target_arch = "x86_64",
    expect(dead_code, reason = "used by the aarch64 DT stdout-path default")
)]
pub fn has_user_console() -> bool {
    CMDLINE_CONSOLE.lock().has_user_specified()
}

/// Match `name` against the preferred console table
pub fn match_console(name: &str) -> ConsoleMatch {
    CMDLINE_CONSOLE.lock().match_console(name)
}

/// Return the VT index (`0..=63`) if `console=ttyN` was requested on cmdline.
pub fn vt_console_index() -> Option<usize> {
    CMDLINE_CONSOLE.lock().vt_console_index()
}

/// True if `earlycon` or `earlyprintk` (non-vga) was requested on the command line
pub fn earlycon_requested() -> bool {
    EARLYCON_REQUESTED.load(Ordering::Acquire)
}

/// True if `earlyprintk=vga` or `earlycon=vga` was requested on the command line
#[cfg_attr(
    target_arch = "aarch64",
    expect(dead_code, reason = "used by the x86-64 vgacon boot console")
)]
pub fn earlyprintk_vga() -> bool {
    EARLYPRINTK_VGA.load(Ordering::Acquire)
}

/// True if `earlycon=efifb` was passed: a boot console on the firmware
/// framebuffer (`gfx::earlyfb`)
pub fn earlycon_efifb() -> bool {
    EARLYCON_EFIFB.load(Ordering::Acquire)
}

/// True if `keep_bootcon` was passed on the command line
pub fn keep_bootcon() -> bool {
    KEEP_BOOTCON.load(Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_args_split() {
        let a = init_args(
            "console=ttyS0 earlyprintk=serial keep_bootcon tp_printk tp_printk=1 trace_event=compat root=/dev/ram0 rdinit=/bin/init single FOO=bar mod.p=1 quiet -- -x y=z tp_printk=0",
        );
        assert_eq!(a.rdinit.as_deref(), Some("/bin/init"));
        assert_eq!(a.init, None);
        assert_eq!(a.argv, ["single", "-x", "y=z", "tp_printk=0"]);
        assert_eq!(a.envp, ["FOO=bar"]);
    }

    #[test]
    fn find_param_handles_dash_underscore_and_stop_marker() {
        assert!(param_name_eq("virtio-blk", "virtio_blk"));
        assert!(!param_name_eq("virtio_blk", "virtio_net"));
        assert_eq!(
            find_param(
                "console=ttyS0 virtio-blk.poll_queues=1 virtio_blk.poll-queues=2 -- virtio_blk.poll_queues=9",
                Some("virtio_blk"),
                "poll_queues",
            ),
            Some("2")
        );
        assert_eq!(
            find_param("rd_nr=4 rd_size=8192", None, "rd_size"),
            Some("8192")
        );
        assert_eq!(find_param("rd_nr=4", None, "missing"), None);
    }

    #[test]
    fn console_cmdline_matching() {
        let mut list = ConsoleCmdline::new();
        assert_eq!(list.match_console("ttyS0"), ConsoleMatch::NoPreference);

        // Firmware default (stdout-path)
        list.add("ttyAMA0", Some("115200n8"), false);
        assert!(!list.has_user_specified());
        assert_eq!(
            list.match_console("ttyAMA0"),
            ConsoleMatch::Matched { preferred: true }
        );
        assert_eq!(list.match_console("ttyS0"), ConsoleMatch::NotMatched);

        // User console= overrides firmware default; last console= is preferred
        list.add("ttyS0", Some("115200"), true);
        list.add("ttyS1", None, true);
        assert!(list.has_user_specified());
        assert_eq!(list.match_console("ttyAMA0"), ConsoleMatch::NotMatched);
        assert_eq!(
            list.match_console("ttyS0"),
            ConsoleMatch::Matched { preferred: false }
        );
        assert_eq!(
            list.match_console("ttyS1"),
            ConsoleMatch::Matched { preferred: true }
        );

        // Duplicate entry updates preferred_console to that entry
        list.add("ttyS0", None, true);
        assert_eq!(
            list.match_console("ttyS0"),
            ConsoleMatch::Matched { preferred: true }
        );
        assert_eq!(
            list.match_console("ttyS1"),
            ConsoleMatch::Matched { preferred: false }
        );

        // Late firmware default after user console= must not hijack preferred
        list.add("ttyAMA0", None, false);
        assert_eq!(
            list.match_console("ttyS0"),
            ConsoleMatch::Matched { preferred: true }
        );
        assert_eq!(list.match_console("ttyAMA0"), ConsoleMatch::NotMatched);
    }
}
