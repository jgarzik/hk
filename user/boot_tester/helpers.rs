//! Shared test utilities for boot_tester modules

use crate::path::Path;
use core::ffi::CStr;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use hk_syscall::{
    AF_INET, O_DIRECTORY, O_RDONLY, SIGKILL, SIOCGIFFLAGS, SIOCSIFFLAGS, SOCK_DGRAM, Timespec,
    UtsName, Zeroable, sys_close, sys_execve, sys_exit, sys_finit_module, sys_fork, sys_getdents64,
    sys_ioctl, sys_kill, sys_mkdir, sys_mount, sys_nanosleep, sys_open, sys_read, sys_socket,
    sys_uname, sys_wait4, sys_write,
};

pub const STDOUT: u64 = 1;

static HOST_MODE: AtomicBool = AtomicBool::new(false);
static FAIL_COUNT: AtomicU32 = AtomicU32::new(0);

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

/// Pseudo-filesystems are init's to mount, on both kernels
pub fn fs_setup() {
    sys_mkdir(c"/proc", 0o555);
    sys_mount(Some(c"proc"), c"/proc", Some(c"proc"), 0, None);
    sys_mkdir(c"/sys", 0o555);
    sys_mount(Some(c"sysfs"), c"/sys", Some(c"sysfs"), 0, None);
    sys_mkdir(c"/tmp", 0o1777);
}

/// devtmpfs on /dev, as init does on both kernels (device nodes of
/// every registered device, block devices included)
pub fn dev_setup() {
    sys_mkdir(c"/dev", 0o755);
    let r = sys_mount(Some(c"devtmpfs"), c"/dev", Some(c"devtmpfs"), 0, None);
    if r != 0 {
        print(b"DEVTMPFS_MOUNT:FAIL ");
        print_num(r);
        println(b"");
    }
    // Load reference Linux modules staged by tools/linux-boot-tester.sh
    // so USB/SCSI/SG/usbfs tests run on Linux too.
    if host_mode() {
        for (path, params) in [
            (c"/lib/modules/xhci-pci-renesas.ko", c""),
            (c"/lib/modules/xhci-pci.ko", c""),
            (c"/lib/modules/usb-storage.ko", c"delay_use=0"),
        ] {
            let fd = sys_open(path, O_RDONLY, 0);
            if fd >= 0 {
                let _ = sys_finit_module(fd as i32, params, 0);
                let _ = sys_close(fd as u64);
            }
        }
    } else {
        coldplug_modules();
    }
    wait_usb_disks();
}

/// Invoke `/sbin/modprobe -q -- <arg>`; returns true on exit 0.
pub fn run_modprobe(arg: &CStr) -> bool {
    let pid = sys_fork();
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        let prog = c"/sbin/modprobe";
        let _ = sys_execve(prog, &[prog, c"-q", c"--", arg], &[c"PATH=/sbin:/bin"]);
        sys_exit(127);
    }
    let mut st: i32 = 0;
    let _ = sys_wait4(pid, Some(&mut st), 0, None);
    st == 0
}

fn proc_modules_lines() -> usize {
    let mut buf = [0u8; 4096];
    let n = read_file(c"/proc/modules", &mut buf);
    if n <= 0 {
        return 0;
    }
    buf[..n as usize].iter().filter(|&&b| b == b'\n').count()
}

/// Standard userspace modalias coldplug pass (no udevd in boot_tester PID 1):
/// reads `/sys/bus/{pci,virtio,usb,scsi,platform}/devices/*/modalias` and
/// invokes `/sbin/modprobe -q -- <modalias>` until no new modules load, then
/// loads `sg` if a SCSI bus is present (matching Linux udev's `80-drivers.rules`).
pub fn coldplug_modules() {
    const BUS_DIRS: [&[u8]; 5] = [
        b"/sys/bus/pci/devices",
        b"/sys/bus/virtio/devices",
        b"/sys/bus/usb/devices",
        b"/sys/bus/scsi/devices",
        b"/sys/bus/platform/devices",
    ];
    let mut seen = [[0u8; 128]; 48];
    let mut seen_len = [0usize; 48];
    let mut seen_n = 0usize;

    for _pass in 0..5 {
        let before = proc_modules_lines();
        for dir in BUS_DIRS {
            let dpath: Path = Path::new().with(dir);
            let fd = sys_open(&dpath, O_RDONLY | O_DIRECTORY, 0);
            if fd < 0 {
                continue;
            }
            let mut dbuf = [0u8; 2048];
            loop {
                let r = sys_getdents64(fd as u64, &mut dbuf);
                if r <= 0 {
                    break;
                }
                let mut off = 0usize;
                while off < r as usize {
                    let reclen = u16::from_ne_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
                    if reclen == 0 {
                        break;
                    }
                    let raw = &dbuf[off + 19..off + reclen];
                    let nlen = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    let name = &raw[..nlen];
                    off += reclen;
                    if name == b"." || name == b".." || name.is_empty() {
                        continue;
                    }
                    let tail = b"/modalias";
                    if dir.len() + 1 + name.len() + tail.len() >= 192 {
                        continue;
                    }
                    let mpath = Path::<192>::new()
                        .with(dir)
                        .with(b"/")
                        .with(name)
                        .with(tail);
                    let mut alias = [0u8; 128];
                    let n = read_file(&mpath, &mut alias[..127]);
                    if n <= 0 {
                        continue;
                    }
                    let mut alen = n as usize;
                    while alen > 0 && (alias[alen - 1] == b'\n' || alias[alen - 1] == b'\r') {
                        alen -= 1;
                    }
                    if alen == 0 {
                        continue;
                    }
                    let mut dup = false;
                    for i in 0..seen_n {
                        if seen_len[i] == alen && seen[i][..alen] == alias[..alen] {
                            dup = true;
                            break;
                        }
                    }
                    if dup {
                        continue;
                    }
                    if seen_n < seen.len() {
                        seen[seen_n][..alen].copy_from_slice(&alias[..alen]);
                        seen_len[seen_n] = alen;
                        seen_n += 1;
                    }
                    // Defer `virtio_gpu` (device ID 0x10) to the dedicated `VIRTIO_GPU`
                    // lifecycle test so initial `VT_P8` matches Linux 6.8 (vgacon / dummycon).
                    if alias[..alen].starts_with(b"virtio:d00000010") {
                        continue;
                    }
                    // Defer PCI AHCI (`bc01sc06i01`) to the dedicated `AHCI_E2E`
                    // lifecycle test so `/dev/sda` stays deterministically USB storage
                    // for existing USB/sysfs/tracefs tests.
                    if alias[..alen].ends_with(b"bc01sc06i01") {
                        continue;
                    }
                    let _ = run_modprobe(&Path::<128>::new().with(&alias[..alen]));
                }
            }
            let _ = sys_close(fd as u64);
        }
        let after = proc_modules_lines();
        if after == before {
            break;
        }
    }

    let scsi_fd = sys_open(c"/sys/bus/scsi/devices", O_RDONLY | O_DIRECTORY, 0);
    if scsi_fd >= 0 {
        let _ = sys_close(scsi_fd as u64);
        // Disks may show up later than this pass (usb-storage's delayed
        // scan), with no udevd here to load their driver then
        let drivers: &[&CStr] = if host_mode() {
            &[c"sd_mod", c"sg"]
        } else {
            // One module with the midlayer
            &[c"scsi"]
        };
        for m in drivers {
            let _ = run_modprobe(m);
        }
    }

    // Legacy x86 ISA input modules (no PCI/VirtIO/USB bus modalias).
    #[cfg(target_arch = "x86_64")]
    {
        let _ = run_modprobe(c"atkbd");
        let _ = run_modprobe(c"pcspkr");
    }
}

/// The USB disks (`sda`, `sdb`) are scanned a while after their devices
/// bind (usb-storage's `delay_use`), on hk as on Linux: wait for both and
/// their sg nodes, 5 seconds at most; false if they did not come or there
/// is no usb-storage
pub fn wait_usb_disks() -> bool {
    let there = |p: &CStr| hk_syscall::sys_stat(p, &mut hk_syscall::Stat::default()) == 0;
    if !there(c"/sys/bus/usb/drivers/usb-storage") {
        return false;
    }
    let tick = hk_syscall::Timespec {
        tv_sec: 0,
        tv_nsec: 20_000_000,
    };
    for _ in 0..250 {
        if there(c"/dev/sda") && there(c"/dev/sdb") && there(c"/dev/sg1") {
            return true;
        }
        hk_syscall::sys_nanosleep(&tick, None);
    }
    false
}

/// Read all of `path` into `buf`; bytes read or
/// a negative errno
pub fn read_file(path: &CStr, buf: &mut [u8]) -> i64 {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return fd;
    }
    let mut n = 0;
    while n < buf.len() {
        let r = sys_read(fd as u64, &mut buf[n..]);
        if r <= 0 {
            break;
        }
        n += r as usize;
    }
    sys_close(fd as u64);
    n as i64
}

/// A block device from /proc/partitions
#[derive(Clone, Copy)]
pub struct BlkDev {
    pub major: u32,
    pub minor: u32,
    /// Size in KiB
    pub blocks: u64,
    pub name: [u8; 32],
    pub len: usize,
}

impl BlkDev {
    pub fn name(&self) -> &[u8] {
        &self.name[..self.len]
    }

    /// "/dev/<name>"
    pub fn path(&self) -> Path {
        Path::new().with(b"/dev/").with(self.name())
    }
}

fn parse_num(f: &[u8]) -> u64 {
    f.iter()
        .take_while(|c| c.is_ascii_digit())
        .fold(0, |n, &c| n * 10 + u64::from(c - b'0'))
}

/// One data line of /proc/partitions ("major minor #blocks name")
fn parse_part_line(line: &[u8]) -> Option<BlkDev> {
    let mut f = line.split(|&c| c == b' ').filter(|s| !s.is_empty());
    let (ma, mi, bl, nm) = (f.next()?, f.next()?, f.next()?, f.next()?);
    if !ma[0].is_ascii_digit() || nm.len() > 31 {
        return None;
    }
    let mut d = BlkDev {
        major: parse_num(ma) as u32,
        minor: parse_num(mi) as u32,
        blocks: parse_num(bl),
        name: [0; 32],
        len: nm.len(),
    };
    d.name[..nm.len()].copy_from_slice(nm);
    Some(d)
}

/// Find a block device in /proc/partitions: the first whose name
/// starts with `prefix` and whose size is `blocks` KiB (0: any size)
pub fn find_blkdev(prefix: &[u8], blocks: u64) -> Option<BlkDev> {
    let mut buf = [0u8; 4096];
    let n = read_file(c"/proc/partitions", &mut buf);
    if n <= 0 {
        return None;
    }
    buf[..n as usize]
        .split(|&c| c == b'\n')
        .filter_map(parse_part_line)
        .find(|d| starts_with(d.name(), prefix) && (blocks == 0 || d.blocks == blocks))
}

/// Major and minor of a user dev_t (glibc gnu_dev_major/minor)
pub fn dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32
}

pub fn dev_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
}

/// Bring up `lo` (both kernels start it down; up assigns 127.0.0.1/8)
pub fn loopback_up() {
    const IFF_UP: u16 = 0x1;

    // struct ifreq: char ifr_name[16]; union { short ifr_flags; ... } (24 bytes)
    let mut ifr = [0u8; 40];
    ifr[..2].copy_from_slice(b"lo");
    let fd = sys_socket(AF_INET, SOCK_DGRAM, 0);
    if fd < 0 {
        return;
    }
    if sys_ioctl(fd as i32, SIOCGIFFLAGS, &mut ifr) == 0 {
        let flags = u16::from_ne_bytes([ifr[16], ifr[17]]) | IFF_UP;
        ifr[16..18].copy_from_slice(&flags.to_ne_bytes());
        sys_ioctl(fd as i32, SIOCSIFFLAGS, &mut ifr);
    }
    sys_close(fd as u64);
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

/// Number of printed chunks containing "FAIL" in this process
pub fn fail_count() -> u32 {
    FAIL_COUNT.load(Ordering::Relaxed)
}

/// Count failures reported by a child process
pub fn add_fails(n: u32) {
    FAIL_COUNT.store(FAIL_COUNT.load(Ordering::Relaxed) + n, Ordering::Relaxed);
}

/// Print a skip verdict: `NAME:SKIP (reason)`
pub fn skip(name: &[u8], reason: &[u8]) {
    print(name);
    print(b":SKIP (");
    print(reason);
    println(b")");
}

/// Print a byte slice to stdout
pub fn print(s: &[u8]) {
    if s.windows(4).any(|w| w == b"FAIL") {
        // load+store, not fetch_add: RMW atomics on aarch64 need libc's getauxval
        FAIL_COUNT.store(FAIL_COUNT.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
    }
    sys_write(STDOUT, s);
}

/// Print a byte slice followed by newline
pub fn println(s: &[u8]) {
    print(s);
    print(b"\n");
}

/// Say where a panic was: as a failure, since the tests that would have
/// followed in the process print nothing
pub fn print_panic(info: &PanicInfo<'_>) {
    print(b"PANIC:FAIL at ");
    if let Some(l) = info.location() {
        print(l.file().as_bytes());
        print(b":");
        print_num(i64::from(l.line()));
    }
    println(b"");
}

/// Print a number in decimal
pub fn print_num(n: i64) {
    if n < 0 {
        print(b"-");
        print_num(-n);
        return;
    }
    if n >= 10 {
        print_num(n / 10);
    }
    let digit = b'0' + (n % 10) as u8;
    sys_write(STDOUT, &digit);
}

/// Print a NUL-terminated C string (stops at first NUL byte)
pub fn print_cstr(s: &[u8]) {
    let len = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    sys_write(STDOUT, &s[..len]);
}

/// Check if slice starts with prefix
pub fn starts_with(slice: &[u8], prefix: &[u8]) -> bool {
    if slice.len() < prefix.len() {
        return false;
    }
    let mut i = 0;
    while i < prefix.len() {
        if slice[i] != prefix[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// A kB field of a /proc file (e.g. b"SwapFree:" of /proc/meminfo,
/// b"VmSwap:" of /proc/self/status), -1 if missing
pub fn proc_kb(path: &CStr, key: &[u8]) -> i64 {
    let mut buf = [0u8; 4096];
    let n = read_file(path, &mut buf);
    if n <= 0 {
        return -1;
    }
    let Some(l) = buf[..n as usize]
        .split(|&c| c == b'\n')
        .find(|l| l.starts_with(key))
    else {
        return -1;
    };

    l[key.len()..]
        .iter()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .fold(0i64, |n, &c| n * 10 + i64::from(c - b'0'))
}

/// swapon(2) of `path`, no flags
pub fn swap_on(path: &CStr) -> i64 {
    hk_syscall::sys_swapon(path, 0)
}

/// swapoff(2) of `path`
pub fn swap_off(path: &CStr) -> i64 {
    hk_syscall::sys_swapoff(path)
}

/// SwapFree comes within `tol` kB of `want` kB, waiting up to 2 s for
/// frees still in flight; the last value seen
pub fn freeswap_within(want: i64, tol: i64) -> Result<i64, i64> {
    let ts = hk_syscall::Timespec {
        tv_sec: 0,
        tv_nsec: 10_000_000,
    };
    let mut got = -1;
    for _ in 0..200 {
        got = proc_kb(c"/proc/meminfo", b"SwapFree:");
        if (got - want).abs() <= tol {
            return Ok(got);
        }
        hk_syscall::sys_nanosleep(&ts, None);
    }
    Err(got)
}

/// Sleep `ms` milliseconds
pub fn msleep(ms: u64) {
    let ts = Timespec {
        tv_sec: (ms / 1000) as i64,
        tv_nsec: ((ms % 1000) * 1_000_000) as i64,
    };
    sys_nanosleep(&ts, None);
}

/// Sleep `ms` milliseconds
pub fn sleep_ms(ms: i64) {
    let ts = Timespec {
        tv_sec: ms / 1000,
        tv_nsec: (ms % 1000) * 1_000_000,
    };
    sys_nanosleep(&ts, None);
}

/// SIGKILL `pid` and reap it
pub fn reap(pid: i64) {
    sys_kill(pid, SIGKILL);
    let mut st = 0;
    sys_wait4(pid, Some(&mut st), 0, None);
}

/// Compare-and-swap on a futex word: the value found (no atomic RMW
/// from core: on arm64 it needs a libc helper boot_tester lacks)
pub fn cas(word: &AtomicU32, old: u32, new: u32) -> u32 {
    let p = word.as_ptr();
    let found: u32;
    // SAFETY: an atomic operation on a live atomic
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::asm!(
            "lock cmpxchg dword ptr [{p}], {new:e}",
            p = in(reg) p,
            new = in(reg) new,
            inout("eax") old => found,
            options(nostack),
        );
    }
    // SAFETY: as above
    #[cfg(target_arch = "aarch64")]
    unsafe {
        core::arch::asm!(
            "1: ldaxr {f:w}, [{p}]",
            "   cmp {f:w}, {old:w}",
            "   b.ne 2f",
            "   stlxr {t:w}, {new:w}, [{p}]",
            "   cbnz {t:w}, 1b",
            "2: clrex",
            p = in(reg) p,
            old = in(reg) old,
            new = in(reg) new,
            f = out(reg) found,
            t = out(reg) _,
            options(nostack),
        );
    }
    found
}
