//! End-to-end loadable AHCI/ata SATA module tests (x86-64 & arm64):
//! - `modprobe ahci` loads `ata`, `ahci` over `scsi`
//! - Discovers the ICH9 AHCI SCSI host (`proc_name == "ahci"`), `/dev/sdX`, `/dev/sgN`
//! - Reads MBR/FAT32 sector 0 and mounts VFAT read-only to verify `HELLO.TXT`
//! - Multi-sector (8 KiB) write + `fsync` (`SYNCHRONIZE CACHE` -> `FLUSH CACHE EXT`)
//!   + readback + restore
//! - `SG_IO` SAT-2/SAT-3 commands (`INQUIRY` std + VPD 00/80/83/89, `TEST UNIT READY`,
//!   `READ CAPACITY (10/16)`, `MODE SENSE (6)`, `ATA PASS-THROUGH (16)` `IDENTIFY DEVICE`
//!   with `CK_COND` descriptor sense, and invalid CDB `CHECK CONDITION`)
//! - Module refcount checks (`-EAGAIN`) + clean `rmmod` (`ahci` -> `ata`)
//!   + PCI modalias reload + final clean `rmmod`
//! - On Linux too: a passthrough read that moves less than it declares

use hk_syscall::{
    O_RDONLY, O_RDWR, Stat, Timespec, sys_close, sys_delete_module, sys_finit_module, sys_fsync,
    sys_ioctl, sys_mkdir, sys_mount, sys_nanosleep, sys_open, sys_pread64, sys_pwrite64,
    sys_readlink, sys_rmdir, sys_stat, sys_umount2,
};

use crate::harness::{fail_why, pass};
use crate::helpers::{host_mode, println, read_file, run_modprobe, skip};
use crate::proc::sysfs::each_entry;

const DT_LNK: u8 = 10;
const EAGAIN: i64 = 11;
const MS_RDONLY: u64 = 1;

const SG_IO: u64 = 0x2285;
const SG_DXFER_NONE: i32 = -1;
const SG_DXFER_FROM_DEV: i32 = -3;

#[repr(C)]
#[derive(Default)]
struct SgIoHdr {
    interface_id: i32,
    dxfer_direction: i32,
    cmd_len: u8,
    mx_sb_len: u8,
    iovec_count: u16,
    dxfer_len: u32,
    dxferp: u64,
    cmdp: u64,
    sbp: u64,
    timeout: u32,
    flags: u32,
    pack_id: i32,
    _pad0: u32,
    usr_ptr: u64,
    status: u8,
    masked_status: u8,
    msg_status: u8,
    sb_len_wr: u8,
    host_status: u16,
    driver_status: u16,
    resid: i32,
    duration: u32,
    info: u32,
    _pad1: u32,
}

fn path<'a>(buf: &'a mut [u8; 256], parts: &[&[u8]]) -> &'a [u8] {
    let mut n = 0;
    for p in parts {
        buf[n..n + p.len()].copy_from_slice(p);
        n += p.len();
    }
    buf[n] = 0;
    &buf[..=n]
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn stat_exists(p: &[u8]) -> bool {
    let mut st = Stat::default();
    sys_stat(p.as_ptr(), &mut st) == 0
}

/// Find the first AHCI SCSI host with a disk (a chipset's own AHCI may
/// have none): its `/sys/class/scsi_host/` name and the disk's `sdX`,
/// and their lengths
fn find_ahci_disk(host: &mut [u8; 32], sd: &mut [u8; 32]) -> Option<(usize, usize)> {
    let mut found = None;
    each_entry(b"/sys/class/scsi_host\0", &mut |name, ty| {
        if found.is_some() || ty != DT_LNK || name.len() >= host.len() {
            return;
        }
        let mut pb = [0u8; 256];
        let mut val = [0u8; 32];
        let n = read_file(
            path(&mut pb, &[b"/sys/class/scsi_host/", name, b"/proc_name"]),
            &mut val,
        );
        if n > 0
            && &val[..n as usize] == b"ahci\n"
            && let Some(sd_len) = find_ahci_sd(name, sd)
        {
            host[..name.len()].copy_from_slice(name);
            found = Some((name.len(), sd_len));
        }
    });
    found
}

/// Find the `sdX` block device name under `/sys/block/` belonging to `host_name` (e.g. `"host2"`).
fn find_ahci_sd(host_name: &[u8], out: &mut [u8; 32]) -> Option<usize> {
    let mut needle_buf = [0u8; 40];
    needle_buf[0] = b'/';
    needle_buf[1..1 + host_name.len()].copy_from_slice(host_name);
    needle_buf[1 + host_name.len()] = b'/';
    let needle = &needle_buf[..2 + host_name.len()];

    let mut found_len = 0usize;
    each_entry(b"/sys/block\0", &mut |name, ty| {
        if found_len != 0 || ty != DT_LNK || !name.starts_with(b"sd") || name.len() >= out.len() {
            return;
        }
        let mut pb = [0u8; 256];
        let mut lk = [0u8; 256];
        let n = sys_readlink(
            path(&mut pb, &[b"/sys/block/", name]).as_ptr(),
            lk.as_mut_ptr(),
            lk.len() as u64,
        );
        if n > 0 && contains(&lk[..n as usize], needle) {
            out[..name.len()].copy_from_slice(name);
            found_len = name.len();
        }
    });
    (found_len > 0).then_some(found_len)
}

/// Resolve `/dev/sgN` for block device `blk` via `/sys/block/<blk>/device/generic`.
fn find_sg_for_blk<'a>(blk: &[u8], out: &'a mut [u8; 64]) -> Option<&'a [u8]> {
    let mut pb = [0u8; 256];
    let mut lk = [0u8; 256];
    let n = sys_readlink(
        path(&mut pb, &[b"/sys/block/", blk, b"/device/generic"]).as_ptr(),
        lk.as_mut_ptr(),
        lk.len() as u64,
    );
    if n <= 0 {
        return None;
    }
    let base = lk[..n as usize].rsplit(|&c| c == b'/').next()?;
    if !base.starts_with(b"sg") || base.len() > 16 {
        return None;
    }
    out[..5].copy_from_slice(b"/dev/");
    out[5..5 + base.len()].copy_from_slice(base);
    out[5 + base.len()] = 0;
    Some(&out[..=5 + base.len()])
}

fn sg_exec(
    fd: i32,
    cdb: &[u8],
    dir: i32,
    data: &mut [u8],
    sense: &mut [u8],
) -> Result<SgIoHdr, i64> {
    let mut hdr = SgIoHdr {
        interface_id: b'S' as i32,
        dxfer_direction: dir,
        cmd_len: cdb.len() as u8,
        mx_sb_len: sense.len() as u8,
        dxfer_len: data.len() as u32,
        dxferp: if data.is_empty() {
            0
        } else {
            data.as_mut_ptr() as u64
        },
        cmdp: cdb.as_ptr() as u64,
        sbp: sense.as_mut_ptr() as u64,
        timeout: 5000,
        ..Default::default()
    };
    let r = sys_ioctl(fd, SG_IO, &raw mut hdr as u64);
    if r != 0 {
        return Err(r);
    }
    Ok(hdr)
}

fn verify_sat_sg_io(sg_path: &[u8]) -> Result<(), (&'static [u8], i64)> {
    let fd = sys_open(sg_path.as_ptr(), O_RDWR, 0);
    if fd < 0 {
        return Err((b"open ahci sg", fd));
    }
    let res = (|| -> Result<(), (&'static [u8], i64)> {
        let mut sense = [0u8; 64];

        // 1. TEST UNIT READY
        let hdr = sg_exec(
            fd as i32,
            &[0x00, 0, 0, 0, 0, 0],
            SG_DXFER_NONE,
            &mut [],
            &mut sense,
        )
        .map_err(|e| (&b"SG_IO TUR ioctl"[..], e))?;
        if hdr.status != 0 || hdr.host_status != 0 {
            return Err((b"SG_IO TUR status", i64::from(hdr.status)));
        }

        // 2. Standard INQUIRY (36 bytes): SAT vendor must be "ATA     "
        let mut inq = [0u8; 36];
        let hdr = sg_exec(
            fd as i32,
            &[0x12, 0, 0, 0, 36, 0],
            SG_DXFER_FROM_DEV,
            &mut inq,
            &mut sense,
        )
        .map_err(|e| (&b"SG_IO INQUIRY ioctl"[..], e))?;
        if hdr.status != 0 || inq[0] != 0 || &inq[8..16] != b"ATA     " {
            return Err((b"SG_IO SAT INQUIRY vendor", i64::from(hdr.status)));
        }

        // 3. VPD INQUIRY pages: 0x00, 0x80, 0x83, 0x89
        let mut vpd = [0u8; 572];
        let hdr = sg_exec(
            fd as i32,
            &[0x12, 0x01, 0x00, 0, 16, 0],
            SG_DXFER_FROM_DEV,
            &mut vpd[..16],
            &mut sense,
        )
        .map_err(|e| (&b"SG_IO VPD 00"[..], e))?;
        if hdr.status != 0 || vpd[1] != 0x00 || vpd[3] < 4 {
            return Err((b"SG_IO VPD 00 data", i64::from(vpd[3])));
        }

        let hdr = sg_exec(
            fd as i32,
            &[0x12, 0x01, 0x80, 0, 24, 0],
            SG_DXFER_FROM_DEV,
            &mut vpd[..24],
            &mut sense,
        )
        .map_err(|e| (&b"SG_IO VPD 80"[..], e))?;
        if hdr.status != 0 || vpd[1] != 0x80 || vpd[3] != 20 {
            return Err((b"SG_IO VPD 80 data", i64::from(vpd[3])));
        }

        let hdr = sg_exec(
            fd as i32,
            &[0x12, 0x01, 0x83, 0, 128, 0],
            SG_DXFER_FROM_DEV,
            &mut vpd[..128],
            &mut sense,
        )
        .map_err(|e| (&b"SG_IO VPD 83"[..], e))?;
        if hdr.status != 0 || vpd[1] != 0x83 || vpd[3] < 8 {
            return Err((b"SG_IO VPD 83 data", i64::from(vpd[3])));
        }

        let hdr = sg_exec(
            fd as i32,
            &[0x12, 0x01, 0x89, 0x02, 0x3C, 0],
            SG_DXFER_FROM_DEV,
            &mut vpd,
            &mut sense,
        )
        .map_err(|e| (&b"SG_IO VPD 89"[..], e))?;
        // Verify VPD 0x89 header, ATA Device Signature FIS (byte 36 == 0x34), and
        // ATA command code (byte 56 == 0xEC IDENTIFY DEVICE).
        if hdr.status != 0 || vpd[1] != 0x89 || vpd[36] != 0x34 || vpd[56] != 0xEC {
            return Err((b"SG_IO VPD 89 data", i64::from(vpd[56])));
        }

        // 4. READ CAPACITY (10) & READ CAPACITY (16)
        let mut cap10 = [0u8; 8];
        let hdr = sg_exec(
            fd as i32,
            &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            SG_DXFER_FROM_DEV,
            &mut cap10,
            &mut sense,
        )
        .map_err(|e| (&b"SG_IO READ_CAP_10"[..], e))?;
        let last10 = u32::from_be_bytes([cap10[0], cap10[1], cap10[2], cap10[3]]);
        let blksz10 = u32::from_be_bytes([cap10[4], cap10[5], cap10[6], cap10[7]]);
        if hdr.status != 0 || last10 != 2047 || blksz10 != 512 {
            return Err((b"SG_IO READ_CAP_10 val", i64::from(last10)));
        }

        let mut cap16 = [0u8; 32];
        let hdr = sg_exec(
            fd as i32,
            &[0x9E, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0],
            SG_DXFER_FROM_DEV,
            &mut cap16,
            &mut sense,
        )
        .map_err(|e| (&b"SG_IO READ_CAP_16"[..], e))?;
        let last16 = u64::from_be_bytes([
            cap16[0], cap16[1], cap16[2], cap16[3], cap16[4], cap16[5], cap16[6], cap16[7],
        ]);
        let blksz16 = u32::from_be_bytes([cap16[8], cap16[9], cap16[10], cap16[11]]);
        if hdr.status != 0 || last16 != 2047 || blksz16 != 512 {
            return Err((b"SG_IO READ_CAP_16 val", last16 as i64));
        }

        // 5. MODE SENSE (6) caching page (0x08)
        let mut ms = [0u8; 64];
        let hdr = sg_exec(
            fd as i32,
            &[0x1A, 0x08, 0x08, 0, 64, 0],
            SG_DXFER_FROM_DEV,
            &mut ms,
            &mut sense,
        )
        .map_err(|e| (&b"SG_IO MODE_SENSE_6"[..], e))?;
        if hdr.status != 0 || ms[4] != 0x08 {
            return Err((b"SG_IO MODE_SENSE_6 page", i64::from(ms[4])));
        }

        // 6. ATA PASS-THROUGH (16): IDENTIFY DEVICE (0xEC) with CK_COND=1
        let mut id_buf = [0u8; 512];
        sense.fill(0);
        let pt16 = [
            0x85,
            4 << 1, // PIO Data-In
            0x2E,   // CK_COND=1, T_DIR=1, BYT_BLOK=1, T_LENGTH=2
            0,
            0,
            0,
            1, // count = 1 sector (512 B)
            0,
            0,
            0,
            0,
            0,
            0,
            0x40,
            0xEC, // ATA IDENTIFY DEVICE
            0,
        ];
        let hdr = sg_exec(fd as i32, &pt16, SG_DXFER_FROM_DEV, &mut id_buf, &mut sense)
            .map_err(|e| (&b"SG_IO ATA_PT_16"[..], e))?;
        let lba28_lo = u16::from_le_bytes([id_buf[120], id_buf[121]]);
        let lba28_hi = u16::from_le_bytes([id_buf[122], id_buf[123]]);
        let lba28 = u32::from(lba28_lo) | (u32::from(lba28_hi) << 16);
        if hdr.status != 0x02
            || hdr.sb_len_wr < 22
            || sense[0] != 0x72
            || (sense[1] & 0x0F) != 0x01
            || sense[8] != 0x09
            || (sense[21] & 0x40) == 0
            || lba28 != 2048
        {
            return Err((
                b"SG_IO ATA_PT_16 sense/id",
                i64::from(hdr.status) * 10000 + i64::from(sense[0]) * 100 + i64::from(lba28),
            ));
        }

        // 7. Invalid opcode 0xFF -> CHECK_CONDITION + ILLEGAL REQUEST (0x05)
        sense.fill(0);
        let hdr = sg_exec(
            fd as i32,
            &[0xFF, 0, 0, 0, 0, 0],
            SG_DXFER_NONE,
            &mut [],
            &mut sense,
        )
        .map_err(|e| (&b"SG_IO invalid CDB"[..], e))?;
        if hdr.status != 0x02 || hdr.sb_len_wr < 14 || (sense[2] & 0x0F) != 0x05 {
            return Err((b"SG_IO invalid CDB sense", i64::from(hdr.status)));
        }

        // 8. ATA PASS-THROUGH (16) invalid ATA command (0xFF) -> device ERR / TFES
        //    -> CHECK_CONDITION + ATA descriptor sense (0x72/0x09 with ERR bit set),
        //    followed by a clean IDENTIFY proving `kick_engine` recovered the port.
        sense.fill(0);
        let bad_ata = [
            0x85,
            3 << 1, // Non-data
            0x00,   // CK_COND=0, T_LENGTH=0
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0x40,
            0xFF, // Invalid ATA command -> ABRT / TFES
            0,
        ];
        let hdr = sg_exec(fd as i32, &bad_ata, SG_DXFER_NONE, &mut [], &mut sense)
            .map_err(|e| (&b"SG_IO ATA_PT_16 bad cmd"[..], e))?;
        if hdr.status != 0x02
            || hdr.sb_len_wr < 22
            || sense[0] != 0x72
            || sense[8] != 0x09
            || (sense[21] & 0x01) == 0
        {
            return Err((
                b"SG_IO ATA_PT_16 bad cmd sense",
                i64::from(hdr.status) * 1000 + i64::from(sense[21]),
            ));
        }

        id_buf.fill(0);
        sense.fill(0);
        let hdr = sg_exec(fd as i32, &pt16, SG_DXFER_FROM_DEV, &mut id_buf, &mut sense)
            .map_err(|e| (&b"SG_IO ATA_PT_16 post-err"[..], e))?;
        let lba28_after = u32::from(u16::from_le_bytes([id_buf[120], id_buf[121]]))
            | (u32::from(u16::from_le_bytes([id_buf[122], id_buf[123]])) << 16);
        if hdr.status != 0x02 || lba28_after != 2048 {
            return Err((b"SG_IO post-TFES recovery", i64::from(lba28_after)));
        }

        Ok(())
    })();
    let _ = sys_close(fd as u64);
    res
}

fn verify_disk_io_and_vfat(dev_path: &[u8]) -> Result<(), (&'static [u8], i64)> {
    // 1. Read MBR / FAT32 boot sector (sector 0)
    let fd = sys_open(dev_path.as_ptr(), O_RDONLY, 0);
    if fd < 0 {
        return Err((b"open ahci disk ro", fd));
    }
    let mut sec0 = [0u8; 512];
    let n = sys_pread64(fd as i32, sec0.as_mut_ptr(), 512, 0);
    let _ = sys_close(fd as u64);
    if n != 512 || sec0[510] != 0x55 || sec0[511] != 0xAA || !contains(&sec0, b"VFAT_TEST") {
        return Err((b"ahci MBR/FAT32 sector0", n));
    }

    // 2. Mount VFAT read-only and read HELLO.TXT + TESTDIR/NESTED.TXT
    const MP: &[u8] = b"/tmp/ahci_vfat\0";
    let _ = sys_mkdir(MP.as_ptr(), 0o755);
    let m = sys_mount(
        dev_path.as_ptr(),
        MP.as_ptr(),
        b"vfat\0".as_ptr(),
        MS_RDONLY,
        0,
    );
    if m != 0 {
        let _ = sys_rmdir(MP.as_ptr());
        return Err((b"mount vfat on ahci", m));
    }
    let mut fbuf = [0u8; 64];
    let hn = read_file(b"/tmp/ahci_vfat/HELLO.TXT\0", &mut fbuf);
    let hello_ok = hn > 0 && contains(&fbuf[..hn as usize], b"Hello from FAT32!");
    let nn = read_file(b"/tmp/ahci_vfat/TESTDIR/NESTED.TXT\0", &mut fbuf);
    let nested_ok = nn > 0 && contains(&fbuf[..nn as usize], b"Nested file content");
    let um = sys_umount2(MP.as_ptr(), 0);
    let _ = sys_rmdir(MP.as_ptr());
    if !hello_ok || !nested_ok || um != 0 {
        return Err((b"vfat files on ahci", um));
    }

    // 3. Multi-sector (8 KiB = 16 sectors -> 2 PRDT scatter-gather pages) write +
    //    fsync (SYNCHRONIZE CACHE -> FLUSH CACHE EXT) + readback + restore.
    const TEST_OFF: i64 = 960 * 1024;
    let rw_fd = sys_open(dev_path.as_ptr(), O_RDWR, 0);
    if rw_fd < 0 {
        return Err((b"open ahci disk rw", rw_fd));
    }
    let rw_res = (|| -> Result<(), (&'static [u8], i64)> {
        let mut orig = [0u8; 8192];
        let r = sys_pread64(rw_fd as i32, orig.as_mut_ptr(), orig.len() as u64, TEST_OFF);
        if r != orig.len() as i64 {
            return Err((b"pread 8K orig", r));
        }

        let mut pat = [0u8; 8192];
        for (i, b) in pat.iter_mut().enumerate() {
            *b = ((i * 7 + 0x5A) & 0xFF) as u8;
        }
        let w = sys_pwrite64(rw_fd as i32, pat.as_ptr(), pat.len() as u64, TEST_OFF);
        if w != pat.len() as i64 {
            return Err((b"pwrite 8K pattern", w));
        }
        let fs = sys_fsync(rw_fd as i32);
        if fs != 0 {
            return Err((b"fsync ahci disk", fs));
        }

        let mut verify = [0u8; 8192];
        let r2 = sys_pread64(
            rw_fd as i32,
            verify.as_mut_ptr(),
            verify.len() as u64,
            TEST_OFF,
        );
        if r2 != verify.len() as i64 || verify != pat {
            return Err((b"readback 8K mismatch", r2));
        }

        // Restore original bytes and flush.
        let w2 = sys_pwrite64(rw_fd as i32, orig.as_ptr(), orig.len() as u64, TEST_OFF);
        if w2 != orig.len() as i64 {
            return Err((b"restore 8K orig", w2));
        }
        let fs2 = sys_fsync(rw_fd as i32);
        if fs2 != 0 {
            return Err((b"fsync after restore", fs2));
        }
        Ok(())
    })();
    let _ = sys_close(rw_fd as u64);
    rw_res
}

fn unload_ahci_stack() -> Result<(), (&'static [u8], i64)> {
    for (m, label) in [
        (b"ahci\0".as_slice(), b"rmmod ahci".as_slice()),
        (b"ata\0".as_slice(), b"rmmod ata".as_slice()),
    ] {
        let r = sys_delete_module(m.as_ptr(), 0);
        if r != 0 {
            return Err((label, r));
        }
    }
    Ok(())
}

/// Load `ahci`: on Linux from the files that its boot script stages
fn load_ahci() -> bool {
    if !host_mode() {
        return run_modprobe(b"ahci\0");
    }
    let load = |m: &[u8]| {
        let fd = sys_open(m.as_ptr(), O_RDONLY, 0);
        if fd < 0 {
            return false;
        }
        let r = sys_finit_module(fd as i32, b"\0".as_ptr(), 0);
        let _ = sys_close(fd as u64);
        r == 0
    };
    // Built in on arm64 (Ubuntu), for the platform drivers
    let _ = load(b"/lib/modules/libahci.ko\0");
    load(b"/lib/modules/ahci.ko\0")
}

fn unload_ahci() {
    if !host_mode() {
        let _ = unload_ahci_stack();
        return;
    }
    let _ = sys_delete_module(b"ahci\0".as_ptr(), 0);
    let _ = sys_delete_module(b"libahci\0".as_ptr(), 0);
}

/// The sg node of the AHCI disk; Linux looks for disks in the background,
/// so wait for it, 5 seconds at most
fn wait_ahci_sg(out: &mut [u8; 64]) -> Option<&[u8]> {
    let tick = Timespec {
        tv_sec: 0,
        tv_nsec: 20_000_000,
    };
    let (mut host, mut sd) = ([0u8; 32], [0u8; 32]);
    for _ in 0..250 {
        if let Some((_, n)) = find_ahci_disk(&mut host, &mut sd)
            && let Some(len) = find_sg_for_blk(&sd[..n], out).map(<[u8]>::len)
        {
            return Some(&out[..len]);
        }
        sys_nanosleep(&tick, core::ptr::null_mut());
    }
    None
}

/// One command on an open of its own (Linux's sg keeps a buffer per open)
fn sg_once(sg: &[u8], cdb: &[u8], data: &mut [u8]) -> Result<SgIoHdr, i64> {
    let fd = sys_open(sg.as_ptr(), O_RDWR, 0);
    if fd < 0 {
        return Err(fd);
    }
    let r = sg_exec(fd as i32, cdb, SG_DXFER_FROM_DEV, data, &mut [0u8; 64]);
    let _ = sys_close(fd as u64);
    r
}

/// ATA PASS-THROUGH (16) that declares 8 sectors of data-in
fn passthru_in(proto: u8, command: u8) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = 0x85;
    cdb[1] = proto << 1;
    cdb[2] = 0x0E; // T_DIR=in, BYT_BLOK, T_LENGTH=count
    cdb[6] = 8;
    cdb[13] = 0x40;
    cdb[14] = command;
    cdb
}

/// A passthrough command whose opcode moves less data than it declares, or
/// none, leaves the rest of the buffer as it was or zero: never the data
/// of an earlier command
fn check_passthru_short(sg: &[u8]) -> Result<(), (&'static [u8], i64)> {
    const CHECK_POWER_MODE: u8 = 0xE5;
    const IDENTIFY: u8 = 0xEC;
    const PIO_IN: u8 = 4;
    const DMA: u8 = 6;
    const MARK: u8 = 0xEE;
    for (proto, command, moved, why) in [
        (PIO_IN, CHECK_POWER_MODE, 0, b"PIO-in, no data".as_slice()),
        (DMA, CHECK_POWER_MODE, 0, b"DMA-in, no data"),
        (PIO_IN, IDENTIFY, 512, b"PIO-in, short"),
    ] {
        // READ (10): 8 sectors, the disk's first, which are not all zero
        let mut old = [0u8; 4096];
        let h = sg_once(sg, &[0x28, 0, 0, 0, 0, 0, 0, 0, 8, 0], &mut old)
            .map_err(|e| (&b"READ (10)"[..], e))?;
        if h.status != 0 || old[moved..].iter().all(|&b| b == 0) {
            return Err((b"READ (10) data", i64::from(h.status)));
        }
        let mut buf = [MARK; 4096];
        let h = sg_once(sg, &passthru_in(proto, command), &mut buf).map_err(|e| (why, e))?;
        if h.status != 0 || h.host_status != 0 {
            return Err((why, i64::from(h.status)));
        }
        if let Some(i) = buf[moved..].iter().position(|&b| b != 0 && b != MARK) {
            return Err((why, (moved + i) as i64));
        }
    }
    Ok(())
}

fn test_passthru_short() {
    const N: &[u8] = b"AHCI_PASSTHRU_SHORT";
    if !load_ahci() {
        unload_ahci();
        return if host_mode() {
            skip(N, b"no ahci module")
        } else {
            fail_why(N, b"modprobe ahci", -1)
        };
    }
    let mut sg = [0u8; 64];
    let r = match wait_ahci_sg(&mut sg) {
        Some(p) => check_passthru_short(p),
        None => Err((&b"no sgN for ahci disk"[..], 0)),
    };
    unload_ahci();
    match r {
        Ok(()) => pass(N),
        Err((why, v)) => fail_why(N, why, v),
    }
}

pub fn run_tests() {
    test_passthru_short();
    test_e2e();
}

fn test_e2e() {
    const N: &[u8] = b"AHCI_E2E";
    if host_mode() {
        return skip(N, b"hk loadable AHCI module stack");
    }

    println(b"=== AHCI / ata E2E Tests ===");

    // 1. Load AHCI stack via `modprobe ahci` (resolves ahci -> ata -> scsi)
    if !run_modprobe(b"ahci\0") {
        return fail_why(N, b"modprobe ahci", -1);
    }

    let mut mods = [0u8; 4096];
    let n = read_file(b"/proc/modules\0", &mut mods);
    if n <= 0 {
        let _ = unload_ahci_stack();
        return fail_why(N, b"read /proc/modules", n);
    }
    let mtxt = &mods[..n as usize];
    for req in [b"scsi ".as_slice(), b"ata ".as_slice(), b"ahci ".as_slice()] {
        if !contains(mtxt, req) {
            let _ = unload_ahci_stack();
            return fail_why(N, b"missing loaded module", req.len() as i64);
        }
    }

    // 2. Discover AHCI SCSI host, `/dev/sdX`, and `/dev/sgN`
    let mut host_buf = [0u8; 32];
    let mut sd_buf = [0u8; 32];
    let Some((hlen, sd_len)) = find_ahci_disk(&mut host_buf, &mut sd_buf) else {
        let _ = unload_ahci_stack();
        return fail_why(N, b"no ahci scsi_host with a disk", 0);
    };
    let host_name = &host_buf[..hlen];
    let sd_name = &sd_buf[..sd_len];

    let mut dev_pb = [0u8; 256];
    let dev_path = path(&mut dev_pb, &[b"/dev/", sd_name]);

    let mut sg_buf = [0u8; 64];
    let Some(sg_path) = find_sg_for_blk(sd_name, &mut sg_buf) else {
        let _ = unload_ahci_stack();
        return fail_why(N, b"no sgN for ahci disk", 0);
    };

    // 3. Sector read, VFAT mount/read, 8 KiB write + fsync + readback
    if let Err((why, v)) = verify_disk_io_and_vfat(dev_path) {
        let _ = unload_ahci_stack();
        return fail_why(N, why, v);
    }

    // 4. SG_IO SAT-2/SAT-3 tests (INQUIRY, VPD, READ CAPACITY 10/16, MODE SENSE, ATA PT 16)
    if let Err((why, v)) = verify_sat_sg_io(sg_path) {
        let _ = unload_ahci_stack();
        return fail_why(N, why, v);
    }

    // 5. Module refcount pinning checks (-EAGAIN)
    let r = sys_delete_module(b"ata\0".as_ptr(), 0);
    if r != -EAGAIN {
        let _ = unload_ahci_stack();
        return fail_why(N, b"ata dep refcnt", r);
    }
    let pin_fd = sys_open(dev_path.as_ptr(), O_RDONLY, 0);
    if pin_fd < 0 {
        let _ = unload_ahci_stack();
        return fail_why(N, b"open ahci disk for refcnt", pin_fd);
    }
    // An open disk pins its host's driver (Linux scsi_device_get)
    let r = sys_delete_module(b"ahci\0".as_ptr(), 0);
    let _ = sys_close(pin_fd as u64);
    if r != -EAGAIN {
        let _ = unload_ahci_stack();
        return fail_why(N, b"ahci open refcnt", r);
    }

    // 6. Clean rmmod: ahci -> ata
    if let Err((why, v)) = unload_ahci_stack() {
        return fail_why(N, why, v);
    }

    let mut host_pb = [0u8; 256];
    let host_sys = path(&mut host_pb, &[b"/sys/class/scsi_host/", host_name]);
    if stat_exists(host_sys) || stat_exists(dev_path) {
        return fail_why(N, b"ahci sysfs/dev remained after rmmod", 0);
    }

    let n = read_file(b"/proc/modules\0", &mut mods);
    if n < 0 {
        return fail_why(N, b"read /proc/modules after rmmod", n);
    }
    let mtxt = &mods[..n as usize];
    for gone in [b"ahci ".as_slice(), b"ata ".as_slice()] {
        if contains(mtxt, gone) {
            return fail_why(N, b"ahci module remained", gone.len() as i64);
        }
    }

    // 7. Reload via PCI class modalias, verify disk reads cleanly, then final clean rmmod
    if !run_modprobe(b"pci:v00008086d00002922sv00001AF4sd00001100bc01sc06i01\0") {
        return fail_why(N, b"modprobe ahci modalias reload", -1);
    }
    let mut host2_buf = [0u8; 32];
    let mut sd2_buf = [0u8; 32];
    let Some((_, sd2_len)) = find_ahci_disk(&mut host2_buf, &mut sd2_buf) else {
        let _ = unload_ahci_stack();
        return fail_why(N, b"no ahci disk after reload", 0);
    };
    let mut dev2_pb = [0u8; 256];
    let dev2_path = path(&mut dev2_pb, &[b"/dev/", &sd2_buf[..sd2_len]]);
    let fd2 = sys_open(dev2_path.as_ptr(), O_RDONLY, 0);
    if fd2 < 0 {
        let _ = unload_ahci_stack();
        return fail_why(N, b"open ahci disk after reload", fd2);
    }
    let mut sec = [0u8; 512];
    let nr = sys_pread64(fd2 as i32, sec.as_mut_ptr(), 512, 0);
    let _ = sys_close(fd2 as u64);
    if nr != 512 || sec[510] != 0x55 || sec[511] != 0xAA {
        let _ = unload_ahci_stack();
        return fail_why(N, b"read ahci sector after reload", nr);
    }

    if let Err((why, v)) = unload_ahci_stack() {
        return fail_why(N, why, v);
    }

    pass(N);
}
