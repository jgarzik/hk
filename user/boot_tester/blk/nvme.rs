//! End-to-end NVMe PCIe driver tests (`nvme.ko`, x86-64 & aarch64):
//! - Verifies `/dev/nvme0n1` exists (autoloaded via PCI modalias on hk; skips
//!   cleanly when absent on Linux hosts without an attached NVMe disk)
//! - Checks `/sys/block/nvme0n1/size`, `queue/logical_block_size`, `queue/rotational`
//! - Reads FAT32 sector 0 and mounts VFAT read-only to read `HELLO.TXT` and
//!   `TESTDIR/NESTED.TXT`
//! - Performs 512 B (1-page PRP1), 8 KiB (2-page direct PRP2), and 16 KiB
//!   (4-page PRP list) block read/write/`fsync`/readback round-trips with restore
//! - On hk: verifies module refcount pinning (`-EAGAIN`), clean `rmmod nvme`
//!   (normal shutdown + IRQ teardown), and PCI modalias reload

use hk_syscall::{
    O_RDONLY, O_RDWR, Stat, sys_close, sys_delete_module, sys_fsync, sys_mkdir, sys_mount,
    sys_open, sys_pread64, sys_pwrite64, sys_rmdir, sys_stat, sys_umount2,
};

use crate::harness::{fail_why, pass};
use crate::helpers::{host_mode, println, read_file, run_modprobe, skip};

const EAGAIN: i64 = 11;
const MS_RDONLY: u64 = 1;
const DEV_PATH: &[u8] = b"/dev/nvme0n1\0";
const SYS_DIR: &[u8] = b"/sys/block/nvme0n1\0";
const SYS_SIZE: &[u8] = b"/sys/block/nvme0n1/size\0";
const SYS_LBS: &[u8] = b"/sys/block/nvme0n1/queue/logical_block_size\0";
const SYS_ROT: &[u8] = b"/sys/block/nvme0n1/queue/rotational\0";

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn stat_exists(p: &[u8]) -> bool {
    let mut st = Stat::default();
    sys_stat(p.as_ptr(), &mut st) == 0
}

fn read_sys_u64(path: &[u8]) -> Option<u64> {
    let mut buf = [0u8; 32];
    let n = read_file(path, &mut buf);
    if n <= 0 {
        return None;
    }
    let mut val = 0u64;
    let mut digits = 0usize;
    for &b in &buf[..n as usize] {
        if b.is_ascii_digit() {
            val = val.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
            digits += 1;
        } else if b == b'\n' || b == b'\r' {
            break;
        } else {
            return None;
        }
    }
    (digits > 0).then_some(val)
}

fn verify_sysfs() -> Result<(), (&'static [u8], i64)> {
    let Some(size) = read_sys_u64(SYS_SIZE) else {
        return Err((b"read /sys/block/nvme0n1/size", -1));
    };
    if size != 2048 {
        return Err((b"nvme0n1 size != 2048", size as i64));
    }
    let Some(lbs) = read_sys_u64(SYS_LBS) else {
        return Err((b"read logical_block_size", -1));
    };
    if lbs != 512 {
        return Err((b"nvme0n1 lbs != 512", lbs as i64));
    }
    let Some(rot) = read_sys_u64(SYS_ROT) else {
        return Err((b"read rotational", -1));
    };
    if rot != 0 {
        return Err((b"nvme0n1 rotational != 0", rot as i64));
    }
    Ok(())
}

fn verify_sector0_and_vfat() -> Result<(), (&'static [u8], i64)> {
    let fd = sys_open(DEV_PATH.as_ptr(), O_RDONLY, 0);
    if fd < 0 {
        return Err((b"open nvme0n1 ro", fd));
    }
    let mut sec0 = [0u8; 512];
    let n = sys_pread64(fd as i32, sec0.as_mut_ptr(), 512, 0);
    let _ = sys_close(fd as u64);
    if n != 512 || sec0[510] != 0x55 || sec0[511] != 0xAA || !contains(&sec0, b"VFAT_TEST") {
        return Err((b"nvme MBR/FAT32 sector0", n));
    }

    const MP: &[u8] = b"/tmp/nvme_vfat\0";
    let _ = sys_mkdir(MP.as_ptr(), 0o755);
    let m = sys_mount(
        DEV_PATH.as_ptr(),
        MP.as_ptr(),
        b"vfat\0".as_ptr(),
        MS_RDONLY,
        0,
    );
    if m != 0 {
        let _ = sys_rmdir(MP.as_ptr());
        return Err((b"mount vfat on nvme0n1", m));
    }
    let mut fbuf = [0u8; 64];
    let hn = read_file(b"/tmp/nvme_vfat/HELLO.TXT\0", &mut fbuf);
    let hello_ok = hn > 0 && contains(&fbuf[..hn as usize], b"Hello from FAT32!");
    let nn = read_file(b"/tmp/nvme_vfat/TESTDIR/NESTED.TXT\0", &mut fbuf);
    let nested_ok = nn > 0 && contains(&fbuf[..nn as usize], b"Nested file content");
    let um = sys_umount2(MP.as_ptr(), 0);
    let _ = sys_rmdir(MP.as_ptr());
    if !hello_ok || !nested_ok || um != 0 {
        return Err((b"vfat files on nvme0n1", um));
    }
    Ok(())
}

fn rw_roundtrip(fd: i32, off: i64, len: usize, seed: u8) -> Result<(), (&'static [u8], i64)> {
    const MAX_LEN: usize = 16 * 1024;
    if len > MAX_LEN {
        return Err((b"rw_roundtrip len", len as i64));
    }
    let mut orig = [0u8; MAX_LEN];
    let mut buf = [0u8; MAX_LEN];

    let r0 = sys_pread64(fd, orig.as_mut_ptr(), len as u64, off);
    if r0 != len as i64 {
        return Err((b"pread orig", r0));
    }
    for (i, b) in buf[..len].iter_mut().enumerate() {
        *b = ((i * 13).wrapping_add(usize::from(seed)) & 0xff) as u8;
    }
    let w = sys_pwrite64(fd, buf.as_ptr(), len as u64, off);
    if w != len as i64 {
        return Err((b"pwrite pattern", w));
    }
    let fs = sys_fsync(fd);
    if fs != 0 {
        return Err((b"fsync nvme0n1", fs));
    }

    // Overwrite `buf` with readback and verify every byte matches the pattern.
    buf[..len].fill(0);
    let r1 = sys_pread64(fd, buf.as_mut_ptr(), len as u64, off);
    if r1 != len as i64 {
        return Err((b"pread verify", r1));
    }
    for (i, &b) in buf[..len].iter().enumerate() {
        let exp = ((i * 13).wrapping_add(usize::from(seed)) & 0xff) as u8;
        if b != exp {
            return Err((b"readback data mismatch", i as i64));
        }
    }

    // Restore original snapshot contents and flush.
    let w2 = sys_pwrite64(fd, orig.as_ptr(), len as u64, off);
    if w2 != len as i64 {
        return Err((b"restore orig", w2));
    }
    let fs2 = sys_fsync(fd);
    if fs2 != 0 {
        return Err((b"fsync restore", fs2));
    }
    Ok(())
}

fn verify_rw_flush() -> Result<(), (&'static [u8], i64)> {
    let fd = sys_open(DEV_PATH.as_ptr(), O_RDWR, 0);
    if fd < 0 {
        return Err((b"open nvme0n1 rw", fd));
    }
    let res = (|| -> Result<(), (&'static [u8], i64)> {
        // 1. 512 B single-page (PRP1 only, PRP2 = 0)
        rw_roundtrip(fd as i32, 928 * 1024, 512, 0x31)?;
        // 2. 8 KiB two-page (direct PRP1 + PRP2)
        rw_roundtrip(fd as i32, 944 * 1024, 8 * 1024, 0x5A)?;
        // 3. 16 KiB four-page (PRP1 + PRP list page)
        rw_roundtrip(fd as i32, 960 * 1024, 16 * 1024, 0xA7)?;
        Ok(())
    })();
    let _ = sys_close(fd as u64);
    res
}

fn verify_module_lifecycle() -> Result<(), (&'static [u8], i64)> {
    let mut mods = [0u8; 4096];
    let n = read_file(b"/proc/modules\0", &mut mods);
    if n <= 0 || !contains(&mods[..n as usize], b"nvme ") {
        return Err((b"nvme missing in /proc/modules", n));
    }

    // Open device pins nvme.ko -> rmmod must return -EAGAIN.
    let pin_fd = sys_open(DEV_PATH.as_ptr(), O_RDONLY, 0);
    if pin_fd < 0 {
        return Err((b"open nvme0n1 for refcnt", pin_fd));
    }
    let busy = sys_delete_module(b"nvme\0".as_ptr(), 0);
    let _ = sys_close(pin_fd as u64);
    if busy != -EAGAIN {
        return Err((b"nvme open refcnt", busy));
    }

    // Clean rmmod nvme exercises DELETE_IO_SQ/CQ, CC.SHN normal shutdown, IRQ teardown.
    let rm = sys_delete_module(b"nvme\0".as_ptr(), 0);
    if rm != 0 {
        return Err((b"rmmod nvme", rm));
    }
    if stat_exists(DEV_PATH) || stat_exists(SYS_DIR) {
        return Err((b"nvme0n1 remained after rmmod", 0));
    }
    let n = read_file(b"/proc/modules\0", &mut mods);
    if n < 0 || contains(&mods[..n as usize], b"nvme ") {
        return Err((b"nvme remained in /proc/modules", n));
    }

    // Reload via PCI class modalias and verify /dev/nvme0n1 reads cleanly again.
    if !run_modprobe(b"pci:v00001B36d00000010sv00001AF4sd00001100bc01sc08i02\0") {
        return Err((b"modprobe nvme modalias reload", -1));
    }
    if !stat_exists(DEV_PATH) || !stat_exists(SYS_DIR) {
        return Err((b"nvme0n1 missing after reload", 0));
    }
    let fd = sys_open(DEV_PATH.as_ptr(), O_RDONLY, 0);
    if fd < 0 {
        return Err((b"open nvme0n1 after reload", fd));
    }
    let mut sec = [0u8; 512];
    let nr = sys_pread64(fd as i32, sec.as_mut_ptr(), 512, 0);
    let _ = sys_close(fd as u64);
    if nr != 512 || sec[510] != 0x55 || sec[511] != 0xAA {
        return Err((b"read nvme0n1 sector0 after reload", nr));
    }
    Ok(())
}

pub fn run_tests() {
    const N: &[u8] = b"NVME_E2E";

    if !stat_exists(DEV_PATH) {
        if host_mode() {
            return skip(N, b"no /dev/nvme0n1");
        }
        return fail_why(N, b"missing /dev/nvme0n1", 0);
    }

    println(b"=== NVMe PCIe E2E Tests ===");

    if let Err((why, v)) = verify_sysfs() {
        return fail_why(N, why, v);
    }
    if let Err((why, v)) = verify_sector0_and_vfat() {
        return fail_why(N, why, v);
    }
    if let Err((why, v)) = verify_rw_flush() {
        return fail_why(N, why, v);
    }
    if !host_mode() {
        if let Err((why, v)) = verify_module_lifecycle() {
            return fail_why(N, why, v);
        }
    }

    pass(N);
}
