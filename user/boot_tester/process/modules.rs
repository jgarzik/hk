//! Loadable `.ko` kernel module tests (`init_module`, `finit_module`,
//! `delete_module`, `/proc/modules`, `/sys/module/`, DWARF symbol CRCs,
//! `vermagic`, inter-module dependencies, and `CAP_SYS_MODULE`).

use hk_syscall::{
    O_RDONLY, O_RDWR, sys_close, sys_delete_module, sys_execve, sys_exit, sys_finit_module,
    sys_fork, sys_init_module, sys_mkdir, sys_mount, sys_open, sys_pread64, sys_pwrite64,
    sys_rmdir, sys_setuid, sys_umount2, sys_wait4,
};

use crate::harness::{R, check, report_r};
use crate::helpers::{host_mode, read_file, skip};

const EPERM: i64 = 1;
const ENOENT: i64 = 2;
const ENOEXEC: i64 = 8;
const EBADF: i64 = 9;
const EAGAIN: i64 = 11;
const EEXIST: i64 = 17;

const DEP_PATH: &[u8] = b"/lib/modules/6.12.0-hk/kernel/test/hk_modtest_dep.ko\0";
const MOD_PATH: &[u8] = b"/lib/modules/6.12.0-hk/kernel/test/hk_modtest.ko\0";
const BRD_PATH: &[u8] = b"/lib/modules/6.12.0-hk/kernel/drivers/block/brd.ko\0";

fn finit_path_params(path: &[u8], params: &[u8], flags: u32) -> i64 {
    let fd = sys_open(path.as_ptr(), O_RDONLY, 0);
    if fd < 0 {
        return fd;
    }
    let r = sys_finit_module(fd as i32, params.as_ptr(), flags);
    sys_close(fd as u64);
    r
}

fn finit_path(path: &[u8], flags: u32) -> i64 {
    finit_path_params(path, b"\0", flags)
}

fn test_syscall_errors() -> R {
    let r = sys_delete_module(b"nonexistent_hk_mod\0".as_ptr(), 0);
    check(b"delete_enoent", r == -ENOENT, r)?;

    let r = sys_finit_module(9999, b"\0".as_ptr(), 0);
    check(b"finit_ebadf", r == -EBADF, r)?;

    let garbage = [0xdeu8; 16];
    let r = sys_init_module(garbage.as_ptr(), garbage.len(), b"\0".as_ptr());
    check(b"init_garbage_enoexec", r == -ENOEXEC, r)?;

    // Unprivileged child lacks CAP_SYS_MODULE -> EPERM.
    let pid = sys_fork();
    check(b"fork", pid >= 0, pid)?;
    if pid == 0 {
        if sys_setuid(1000) != 0 {
            sys_exit(10);
        }
        let r1 = sys_delete_module(b"nonexistent_hk_mod\0".as_ptr(), 0);
        let r2 = sys_init_module(garbage.as_ptr(), garbage.len(), b"\0".as_ptr());
        let r3 = sys_finit_module(9999, b"\0".as_ptr(), 0);
        if r1 != -EPERM || r2 != -EPERM || r3 != -EPERM {
            sys_exit(11);
        }
        sys_exit(0);
    }
    let mut status: i32 = 0;
    let w = sys_wait4(pid, &mut status, 0, 0);
    check(b"wait4", w == pid, w)?;
    check(b"unpriv_eperm", status == 0, status as i64)?;

    // /proc/sys/kernel/modprobe exists and is non-empty on both hk and Linux.
    let mut mp = [0u8; 256];
    let n = read_file(b"/proc/sys/kernel/modprobe\0", &mut mp);
    check(b"proc_sys_modprobe", n > 0, n)?;

    // /sys/class/block/vda1/uevent carries DISKSEQ= and PARTN= on both hk and Linux.
    let n = read_file(b"/sys/class/block/vda1/uevent\0", &mut mp);
    if n > 0 {
        check(
            b"part_uevent_diskseq",
            find_subslice(&mp[..n as usize], b"DISKSEQ=").is_some()
                && find_subslice(&mp[..n as usize], b"PARTN=1").is_some(),
            n,
        )?;
    }

    Ok(())
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

fn test_hk_ko_lifecycle() -> R {
    // 1. Consumer cannot load before its dependency (missing hk_modtest_add).
    let r = finit_path(MOD_PATH, 0);
    check(b"missing_dep_enoent", r == -ENOENT, r)?;

    // 2. Read dep .ko into memory and test tampered vermagic & tampered CRC.
    let mut img = [0u8; 64 * 1024];
    let n = read_file(DEP_PATH, &mut img);
    check(b"read_dep_ko", n > 64 && (n as usize) < img.len(), n)?;
    let len = n as usize;

    // 2a. Tamper vermagic arch suffix -> ENOEXEC.
    if let Some(pos) = find_subslice(&img[..len], b"vermagic=6.12.0-hk") {
        let arch_pos = find_subslice(&img[pos..len], b"SMP ").map(|p| pos + p + 4);
        check(b"find_vermagic_arch", arch_pos.is_some(), 0)?;
        let ap = arch_pos.unwrap();
        let orig_a = img[ap];
        img[ap] ^= 0x01;
        let r = sys_init_module(img.as_ptr(), len, b"\0".as_ptr());
        img[ap] = orig_a;
        check(b"bad_vermagic_enoexec", r == -ENOEXEC, r)?;
    } else {
        return Err((b"vermagic_missing", 0));
    }

    // 2b. Tamper module_layout CRC in __versions -> ENOEXEC.
    if let Some(pos) = find_subslice(&img[..len], b"module_layout\0") {
        // In struct modversion_info: crc (8 bytes) immediately precedes name[56].
        check(b"crc_off", pos >= 8, pos as i64)?;
        let crc_off = pos - 8;
        img[crc_off] ^= 0xff;
        let r = sys_init_module(img.as_ptr(), len, b"\0".as_ptr());
        img[crc_off] ^= 0xff;
        check(b"bad_crc_enoexec", r == -ENOEXEC, r)?;
    } else {
        return Err((b"versions_missing", 0));
    }

    // 3. Load dep via finit_module(2) -> visible in /proc/modules and /sys/module.
    let r = finit_path(DEP_PATH, 0);
    check(b"load_dep", r == 0, r)?;

    // Duplicate load -> EEXIST.
    let r = finit_path(DEP_PATH, 0);
    check(b"dup_eexist", r == -EEXIST, r)?;

    let mut buf = [0u8; 2048];
    let n = read_file(b"/sys/module/hk_modtest_dep/initstate\0", &mut buf);
    check(
        b"sysfs_initstate",
        n > 0 && &buf[..n as usize] == b"live\n",
        n,
    )?;

    // 4. Load consumer depending on hk_modtest_dep -> executes hk_modtest_add(21, 21) == 42.
    let r = finit_path(MOD_PATH, 0);
    check(b"load_mod", r == 0, r)?;

    let n = read_file(b"/proc/modules\0", &mut buf);
    check(b"read_proc_modules", n > 0, n)?;
    let pmods = &buf[..n as usize];
    check(
        b"proc_has_dep",
        find_subslice(pmods, b"hk_modtest_dep ").is_some(),
        0,
    )?;
    check(
        b"proc_has_holder",
        find_subslice(pmods, b"hk_modtest,").is_some(),
        0,
    )?;
    check(
        b"proc_has_mod",
        find_subslice(pmods, b"hk_modtest ").is_some(),
        0,
    )?;

    // 5. Unloading dep while consumer is loaded fails with EAGAIN/EWOULDBLOCK.
    let r = sys_delete_module(b"hk_modtest_dep\0".as_ptr(), 0);
    check(b"dep_busy", r == -EAGAIN, r)?;

    // 6. Unload consumer, then dep.
    let r = sys_delete_module(b"hk_modtest\0".as_ptr(), 0);
    check(b"unload_mod", r == 0, r)?;
    let r = sys_delete_module(b"hk_modtest_dep\0".as_ptr(), 0);
    check(b"unload_dep", r == 0, r)?;

    // 7. Reload dep via init_module(2) from memory buffer and unload again.
    let r = sys_init_module(img.as_ptr(), len, b"\0".as_ptr());
    check(b"reload_init_module", r == 0, r)?;
    let r = sys_delete_module(b"hk_modtest_dep\0".as_ptr(), 0);
    check(b"unload_reloaded", r == 0, r)?;

    let n = read_file(b"/proc/modules\0", &mut buf);
    check(
        b"proc_clean_after_unload",
        n >= 0 && find_subslice(&buf[..n as usize], b"hk_modtest").is_none(),
        n,
    )?;

    // 8. Verify standard /sbin/modprobe resolves inter-module dependencies from
    //    depmod's modules.dep (loading hk_modtest automatically pulls hk_modtest_dep).
    let pid = sys_fork();
    check(b"fork_modprobe", pid >= 0, pid)?;
    if pid == 0 {
        let prog = b"/sbin/modprobe\0";
        let arg1 = b"hk_modtest\0";
        let argv = [prog.as_ptr(), arg1.as_ptr(), core::ptr::null()];
        let envp = [b"PATH=/sbin:/bin\0".as_ptr(), core::ptr::null()];
        let _ = sys_execve(prog.as_ptr(), argv.as_ptr(), envp.as_ptr());
        sys_exit(127);
    }
    let mut st: i32 = 0;
    let _ = sys_wait4(pid, &mut st as *mut i32, 0, 0);
    check(b"modprobe_dep_status", st == 0, i64::from(st))?;
    let n = read_file(b"/proc/modules\0", &mut buf);
    check(
        b"modprobe_loaded_both",
        n > 0
            && find_subslice(&buf[..n as usize], b"hk_modtest ").is_some()
            && find_subslice(&buf[..n as usize], b"hk_modtest_dep ").is_some(),
        n,
    )?;
    let r = sys_delete_module(b"hk_modtest\0".as_ptr(), 0);
    check(b"modprobe_unload_mod", r == 0, r)?;
    let r = sys_delete_module(b"hk_modtest_dep\0".as_ptr(), 0);
    check(b"modprobe_unload_dep", r == 0, r)?;

    // 9. Verify loadable vfat.ko pins refcount while mounted, refuses unload with
    //    EAGAIN, unloads cleanly once unmounted, and autoloads on demand via
    //    request_module("fs-vfat") -> /sbin/modprobe on the next mount(2).
    let n = read_file(b"/proc/modules\0", &mut buf);
    check(
        b"vfat_in_proc_modules",
        n > 0 && find_subslice(&buf[..n as usize], b"vfat ").is_some(),
        n,
    )?;
    let mnt = b"/tmp/mod_vfat_pin\0";
    let _ = sys_mkdir(mnt.as_ptr(), 0o755);
    // Try /dev/vda1 (FAT32 disk partition) or /dev/sda (USB vfat) if present.
    let mut mounted_dev: Option<&[u8]> = None;
    for dev in [&b"/dev/vda1\0"[..], &b"/dev/sda\0"[..]] {
        if sys_mount(dev.as_ptr(), mnt.as_ptr(), b"vfat\0".as_ptr(), 0, 0) == 0 {
            mounted_dev = Some(dev);
            break;
        }
    }
    if mounted_dev.is_some() {
        let r = sys_delete_module(b"vfat\0".as_ptr(), 0);
        check(b"vfat_busy_while_mounted", r == -EAGAIN, r)?;
        let r = sys_umount2(mnt.as_ptr(), 0);
        check(b"vfat_umount", r == 0, r)?;
    }
    let r = sys_delete_module(b"vfat\0".as_ptr(), 0);
    check(b"vfat_unload", r == 0, r)?;
    let n = read_file(b"/proc/filesystems\0", &mut buf);
    check(
        b"vfat_gone_from_filesystems",
        n > 0 && find_subslice(&buf[..n as usize], b"\tvfat\n").is_none(),
        n,
    )?;
    // Mounting vfat while unloaded must trigger request_module("fs-vfat").
    let dev = mounted_dev.unwrap_or(b"/dev/vda1\0");
    let r = sys_mount(dev.as_ptr(), mnt.as_ptr(), b"vfat\0".as_ptr(), 0, 0);
    check(b"vfat_autoload_mount", r == 0, r)?;
    let r = sys_umount2(mnt.as_ptr(), 0);
    check(b"vfat_autoload_umount", r == 0, r)?;
    let _ = sys_rmdir(mnt.as_ptr());
    let n = read_file(b"/proc/filesystems\0", &mut buf);
    check(
        b"vfat_back_in_filesystems",
        n > 0 && find_subslice(&buf[..n as usize], b"\tvfat\n").is_some(),
        n,
    )?;
    Ok(())
}

fn test_hk_driver_modules() -> R {
    // 1. Verify modular virtio + NIC stack loaded via coldplug in /proc/modules.
    let mut buf = [0u8; 4096];
    let n = read_file(b"/proc/modules\0", &mut buf);
    check(b"proc_modules_read", n > 0, n)?;
    let pmods = &buf[..n as usize];
    check(
        b"virtio_loaded",
        find_subslice(pmods, b"virtio ").is_some()
            && find_subslice(pmods, b"virtio_pci ").is_some()
            && find_subslice(pmods, b"virtio_blk ").is_some(),
        0,
    )?;
    check(
        b"nic_mod_loaded",
        find_subslice(pmods, b"virtio_net ").is_some()
            || find_subslice(pmods, b"e1000 ").is_some()
            || find_subslice(pmods, b"e1000e ").is_some(),
        0,
    )?;

    // 2. Load brd.ko with module parameters, verify /dev/ram0 RW + readback,
    //    busy refcount (-EAGAIN while open), and clean unload.
    let r = finit_path_params(BRD_PATH, b"rd_nr=1 rd_size=1024\0", 0);
    check(b"brd_load", r == 0, r)?;
    let fd = sys_open(b"/dev/ram0\0".as_ptr(), O_RDWR, 0);
    check(b"brd_open_ram0", fd >= 0, fd)?;

    let mut wbuf = [0u8; 4096];
    for (i, b) in wbuf.iter_mut().enumerate() {
        *b = ((i * 37) ^ 0x5a) as u8;
    }
    let wn = sys_pwrite64(fd as i32, wbuf.as_ptr(), wbuf.len() as u64, 4096);
    check(b"brd_pwrite", wn == 4096, wn)?;

    let mut rbuf = [0u8; 4096];
    let rn = sys_pread64(fd as i32, rbuf.as_mut_ptr(), rbuf.len() as u64, 4096);
    check(b"brd_pread", rn == 4096 && rbuf == wbuf, rn)?;

    // Unload must be refused with -EAGAIN while /dev/ram0 is open.
    let r = sys_delete_module(b"brd\0".as_ptr(), 0);
    check(b"brd_busy_while_open", r == -EAGAIN, r)?;

    let r = sys_close(fd as u64);
    check(b"brd_close", r == 0, r)?;

    let r = sys_delete_module(b"brd\0".as_ptr(), 0);
    check(b"brd_unload", r == 0, r)?;

    let fd2 = sys_open(b"/dev/ram0\0".as_ptr(), O_RDONLY, 0);
    check(b"brd_gone_after_unload", fd2 == -ENOENT, fd2)?;
    Ok(())
}

pub fn run_tests() {
    report_r(b"MODULE_SYSCALL_ERRORS", test_syscall_errors());
    if host_mode() {
        skip(b"MODULE_KO_LIFECYCLE", b"hk-only .ko");
        skip(b"MODULE_DRIVERS_BRD", b"hk-only .ko");
    } else {
        report_r(b"MODULE_KO_LIFECYCLE", test_hk_ko_lifecycle());
        report_r(b"MODULE_DRIVERS_BRD", test_hk_driver_modules());
    }
}
