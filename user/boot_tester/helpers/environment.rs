use core::sync::atomic::{AtomicBool, Ordering};

use hk_syscall::{UtsName, Zeroable, sys_uname};

static HOST_MODE: AtomicBool = AtomicBool::new(false);
/// Detect whether we run on hk or on a real Linux host (differential testing)
pub fn init_host_mode() {
    let mut uts = UtsName::zeroed();
    let on_hk = sys_uname(&mut uts) == 0 && cstr_ends_with(&uts.release, b"-hk");
    HOST_MODE.store(!on_hk, Ordering::Relaxed);
}

fn cstr_ends_with(buf: &[u8], suffix: &[u8]) -> bool {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    len >= suffix.len() && &buf[len - suffix.len()..len] == suffix
}

/// True when running on a non-hk kernel; hk-only or host-unsafe tests skip
pub fn host_mode() -> bool {
    HOST_MODE.load(Ordering::Relaxed)
}

/// Whether the kernel has Linux `major.minor` semantics where Linux
/// changed behavior: hk follows current Linux; a host kernel by its
/// release ("7.0.0-42-generic"), so the reference matches CI's older
/// Linux and a new one alike
pub fn linux_at_least(major: u32, minor: u32) -> bool {
    if !host_mode() {
        return true;
    }
    let mut uts = UtsName::zeroed();
    if sys_uname(&mut uts) != 0 {
        return true;
    }
    let mut v = [0u32; 2];
    let mut parts = uts.release.split(|&c| c == b'.');
    for n in v.iter_mut() {
        let p = parts.next().unwrap_or(b"");
        for &c in p.iter().take_while(|c| c.is_ascii_digit()) {
            *n = *n * 10 + u32::from(c - b'0');
        }
    }
    (v[0], v[1]) >= (major, minor)
}
