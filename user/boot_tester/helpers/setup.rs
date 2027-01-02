use crate::path::Path;
use core::ffi::CStr;

use hk_syscall::{
    AF_INET, O_DIRECTORY, O_RDONLY, SIOCGIFFLAGS, SIOCSIFFLAGS, SOCK_DGRAM, sys_close, sys_execve,
    sys_exit, sys_finit_module, sys_fork, sys_getdents64, sys_ioctl, sys_mkdir, sys_mount,
    sys_open, sys_socket, sys_wait4,
};

use super::{host_mode, print, print_num, println, read_file};
use crate::proc::sysfs::write_str;

/// Pseudo-filesystems are init's to mount, on both kernels
pub fn fs_setup() {
    sys_mkdir(c"/proc", 0o555);
    sys_mount(Some(c"proc"), c"/proc", Some(c"proc"), 0, None);
    sys_mkdir(c"/sys", 0o555);
    sys_mount(Some(c"sysfs"), c"/sys", Some(c"sysfs"), 0, None);
    sys_mkdir(c"/tmp", 0o1777);
}

/// 2MB pages where madvise asks for them, hk's policy and the default of
/// Linux, which turns them off at boot with less than 512MB of memory
pub fn thp_setup() {
    if host_mode() {
        write_str(c"/sys/kernel/mm/transparent_hugepage/enabled", b"madvise");
    }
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

/// Ensure loadable module `name` is loaded on both `hk` (`modprobe`) and
/// reference Linux (staged `/lib/modules/<name>.order` + `.ko` files).
pub fn ensure_module(name: &CStr) -> bool {
    if !host_mode() {
        return run_modprobe(name);
    }
    let name_b = name.to_bytes();
    let order_path: Path<128> = Path::new()
        .with(b"/lib/modules/")
        .with(name_b)
        .with(b".order");
    let mut buf = [0u8; 1024];
    let n = read_file(&order_path, &mut buf);
    let load_one = |m: &[u8]| -> bool {
        let kp: Path<128> = Path::new().with(b"/lib/modules/").with(m).with(b".ko");
        let fd = sys_open(&kp, O_RDONLY, 0);
        if fd < 0 {
            return false;
        }
        let r = sys_finit_module(fd as i32, c"", 0);
        let _ = sys_close(fd as u64);
        // 0 = loaded, -17 (EEXIST) = already loaded
        r == 0 || r == -17
    };
    if n > 0 {
        for line in buf[..n as usize].split(|&b| b == b'\n') {
            if !line.is_empty() && !load_one(line) {
                return false;
            }
        }
        return true;
    }
    load_one(name_b)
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
