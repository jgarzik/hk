//! Device topology differential tests (hk and Linux):
//! - T1: SCSI midlayer (`/sys/bus/scsi`, `/sys/class/scsi_{host,disk,generic}`,
//!   `/sys/block/sdX/device` topology) and `/dev/sgN` + `/dev/sdX` `SG_IO`
//!   (flat, scatter-gather, `CHECK CONDITION` sense return).
//! - T2: Dual xHCI root hubs (`1d6b:0002` + `1d6b:0003`), USB `"hub"` driver
//!   + port devices + external hub (`B-P.P` / route strings) + SCSI I/O
//!   through an external hub, and full `usbfs` (`/dev/bus/usb/BBB/DDD` char
//!   major 189, `read()`/`lseek()`, sync `USBDEVFS_CONTROL`, async
//!   `USBDEVFS_SUBMITURB` + `poll(POLLOUT)` + `USBDEVFS_REAPURB`).
//! - T3: ARM64 `/sys/bus/amba` (`uart-pl011`, `rtc-pl031`, `id`/`AMBA_ID`/
//!   `MODALIAS`) and `/sys/class/rtc/rtc0` + `/dev/rtc0` (`RTC_RD_TIME`).

use hk_syscall::{
    O_NONBLOCK, O_RDONLY, O_RDWR, POLLOUT, PollFd, Stat, sys_close, sys_delete_module, sys_ioctl,
    sys_lseek, sys_mkdir, sys_mount, sys_open, sys_poll, sys_pread64, sys_read, sys_readlink,
    sys_rmdir, sys_stat, sys_umount2,
};

use crate::harness::{fail_why, pass};
use crate::helpers::{
    coldplug_modules, dev_major, dev_minor, host_mode, println, read_file, run_modprobe, skip,
    wait_usb_disks,
};
use crate::proc::sysfs::each_entry;

const S_IFMT: u32 = 0o170000;
const S_IFCHR: u32 = 0o020000;
const DT_LNK: u8 = 10;
const EAGAIN: i64 = 11;

pub fn run_tests() {
    println(b"=== Device Topology Tests ===");
    wait_usb_disks();
    test_bus_scsi();
    test_scsi_sg_io();
    test_usb_topology();
    test_usbfs_devio();
    test_bus_amba();
    test_rtc_class();
    test_removable_disk();
    test_module_usb_scsi_lifecycle();
}

/// Up to 32 directory entry names of at most 63 bytes
struct Names {
    n: usize,
    len: [u8; 32],
    buf: [[u8; 63]; 32],
}

impl Names {
    fn of(path: &[u8], want: u8) -> Self {
        let mut s = Self {
            n: 0,
            len: [0; 32],
            buf: [[0; 63]; 32],
        };
        each_entry(path, &mut |name, ty| {
            if ty == want && s.n < 32 && name.len() < 63 {
                s.buf[s.n][..name.len()].copy_from_slice(name);
                s.len[s.n] = name.len() as u8;
                s.n += 1;
            }
        });
        s
    }

    fn get(&self, i: usize) -> &[u8] {
        &self.buf[i][..self.len[i] as usize]
    }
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

fn stat(p: &[u8]) -> Result<Stat, i64> {
    let mut st = Stat::default();
    let r = sys_stat(p.as_ptr(), &mut st);
    if r < 0 { Err(r) } else { Ok(st) }
}

fn dec(b: &[u8]) -> u64 {
    b.iter()
        .take_while(|c| c.is_ascii_digit())
        .fold(0u64, |acc, &c| acc * 10 + u64::from(c - b'0'))
}

fn hex4(b: &[u8]) -> Option<u16> {
    let v = b.strip_suffix(b"\n")?;
    if v.len() != 4 {
        return None;
    }
    let mut out = 0u16;
    for &c in v {
        let d = (c as char).to_digit(16)? as u16;
        out = (out << 4) | d;
    }
    Some(out)
}

fn uevent_var<'a>(u: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    u.split(|&c| c == b'\n').find_map(|l| l.strip_prefix(key))
}

fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn fmt_dec3(v: u32, out: &mut [u8; 3]) {
    out[0] = b'0' + ((v / 100) % 10) as u8;
    out[1] = b'0' + ((v / 10) % 10) as u8;
    out[2] = b'0' + (v % 10) as u8;
}

// ============================================================================
// T1: SCSI midlayer sysfs + external-hub disk I/O
// ============================================================================

fn test_bus_scsi() {
    const N: &[u8] = b"SYSFS_BUS_SCSI";
    let hosts = Names::of(b"/sys/class/scsi_host\0", DT_LNK);
    if hosts.n < 2 {
        return fail_why(N, b"expected >=2 scsi hosts", hosts.n as i64);
    }
    for i in 0..hosts.n {
        let h = hosts.get(i);
        let mut pb = [0u8; 256];
        let mut v = [0u8; 64];
        let n = read_file(
            path(&mut pb, &[b"/sys/class/scsi_host/", h, b"/proc_name"]),
            &mut v,
        );
        if n <= 1 {
            return fail_why(N, b"host proc_name", i as i64);
        }
        let n = read_file(
            path(&mut pb, &[b"/sys/class/scsi_host/", h, b"/can_queue"]),
            &mut v,
        );
        if n <= 1 || dec(&v[..n as usize]) == 0 {
            return fail_why(N, b"host can_queue", i as i64);
        }
        let n = read_file(
            path(&mut pb, &[b"/sys/class/scsi_host/", h, b"/state"]),
            &mut v,
        );
        if n <= 1 || &v[..n as usize] != b"running\n" {
            return fail_why(N, b"host state", i as i64);
        }
    }

    let devs = Names::of(b"/sys/bus/scsi/devices\0", DT_LNK);
    let mut disk_devs = 0usize;
    for i in 0..devs.n {
        let d = devs.get(i);
        // Linux puts hostN/targetH:C:I/H:C:I:L on scsi bus; filter to H:C:I:L
        // (3 colons) which are the scsi_device entries.
        let colons = d.iter().filter(|&&c| c == b':').count();
        if colons != 3 {
            continue;
        }
        let mut pb = [0u8; 256];
        let mut v = [0u8; 128];
        for attr in [&b"vendor"[..], b"model", b"rev"] {
            let n = read_file(
                path(&mut pb, &[b"/sys/bus/scsi/devices/", d, b"/", attr]),
                &mut v,
            );
            if n <= 1 {
                return fail_why(N, attr, i as i64);
            }
        }
        let n = read_file(
            path(&mut pb, &[b"/sys/bus/scsi/devices/", d, b"/type"]),
            &mut v,
        );
        if n <= 1 {
            return fail_why(N, b"scsi type", i as i64);
        }
        // Skip non-disk SCSI devices (e.g. QEMU PC's default ATAPI CD-ROM, type 5)
        if &v[..n as usize] != b"0\n" {
            continue;
        }
        let n = read_file(
            path(&mut pb, &[b"/sys/bus/scsi/devices/", d, b"/scsi_level"]),
            &mut v,
        );
        if n <= 1 || dec(&v[..n as usize]) == 0 {
            return fail_why(N, b"scsi_level", i as i64);
        }
        let n = read_file(
            path(&mut pb, &[b"/sys/bus/scsi/devices/", d, b"/state"]),
            &mut v,
        );
        if n <= 1 || &v[..n as usize] != b"running\n" {
            return fail_why(N, b"scsi state", i as i64);
        }
        let n = read_file(
            path(&mut pb, &[b"/sys/bus/scsi/devices/", d, b"/modalias"]),
            &mut v,
        );
        if n <= 1 || !v[..n as usize].starts_with(b"scsi:t-0x00") {
            return fail_why(N, b"scsi modalias", i as i64);
        }
        let mut u = [0u8; 512];
        let un = read_file(
            path(&mut pb, &[b"/sys/bus/scsi/devices/", d, b"/uevent"]),
            &mut u,
        );
        let u = &u[..un.max(0) as usize];
        if uevent_var(u, b"DEVTYPE=") != Some(b"scsi_device")
            || uevent_var(u, b"MODALIAS=") != Some(b"scsi:t-0x00")
        {
            return fail_why(N, b"scsi uevent", i as i64);
        }
        let mut dl = [0u8; 256];
        let dn = sys_readlink(
            path(&mut pb, &[b"/sys/bus/scsi/devices/", d, b"/driver"]).as_ptr(),
            dl.as_mut_ptr(),
            dl.len() as u64,
        );
        if dn <= 0 || !dl[..dn as usize].ends_with(b"/sd") {
            return fail_why(N, b"sd driver link", i as i64);
        }
        let gn = sys_readlink(
            path(&mut pb, &[b"/sys/bus/scsi/devices/", d, b"/generic"]).as_ptr(),
            dl.as_mut_ptr(),
            dl.len() as u64,
        );
        if gn <= 0 || !contains_subslice(&dl[..gn as usize], b"scsi_generic/sg") {
            return fail_why(N, b"generic symlink", i as i64);
        }
        disk_devs += 1;
    }
    if disk_devs < 2 {
        return fail_why(N, b"expected >=2 scsi disks", disk_devs as i64);
    }

    let sdisks = Names::of(b"/sys/class/scsi_disk\0", DT_LNK);
    let sgens = Names::of(b"/sys/class/scsi_generic\0", DT_LNK);
    if sdisks.n < 2 || sgens.n < 2 {
        return fail_why(
            N,
            b"scsi_disk/scsi_generic count",
            (sdisks.n * 10 + sgens.n) as i64,
        );
    }

    // Verify both sda and sdb sit under real SCSI host/target/device paths
    // (not /sys/devices/virtual) and both can be read.
    for dev in [&b"sda"[..], b"sdb"] {
        let mut pb = [0u8; 256];
        let mut lk = [0u8; 256];
        let n = sys_readlink(
            path(&mut pb, &[b"/sys/block/", dev]).as_ptr(),
            lk.as_mut_ptr(),
            lk.len() as u64,
        );
        if n <= 0 {
            return fail_why(N, b"block symlink", n);
        }
        let t = &lk[..n as usize];
        if !contains_subslice(t, b"/host") || !contains_subslice(t, b"/target") {
            return fail_why(N, b"block not under scsi host/target", 0);
        }
        let fd = sys_open(path(&mut pb, &[b"/dev/", dev]).as_ptr(), O_RDONLY, 0);
        if fd < 0 {
            return fail_why(N, b"open sd", fd);
        }
        let mut sec = [0u8; 512];
        let r = sys_pread64(fd as i32, sec.as_mut_ptr(), 512, 0);
        sys_close(fd as u64);
        if r != 512 || sec[510] != 0x55 || sec[511] != 0xAA {
            return fail_why(N, b"read sd boot sector", r);
        }
    }

    pass(N);
}

// ============================================================================
// T1: /dev/sgN and /dev/sda SG_IO passthrough
// ============================================================================

const SG_GET_SCSI_ID: u64 = 0x2276;
const SG_GET_SG_TABLESIZE: u64 = 0x227F;
const SG_GET_VERSION_NUM: u64 = 0x2282;
const SG_IO: u64 = 0x2285;
const SG_DXFER_NONE: i32 = -1;
const SG_DXFER_FROM_DEV: i32 = -3;

#[repr(C)]
#[derive(Default)]
struct SgIovec {
    iov_base: u64,
    iov_len: u64,
}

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

#[repr(C)]
#[derive(Default)]
struct SgScsiId {
    host_no: i32,
    channel: i32,
    scsi_id: i32,
    lun: i32,
    scsi_type: i32,
    h_cmd_per_lun: i16,
    d_queue_depth: i16,
    unused: [i32; 2],
}

fn sg_inquiry(fd: i32, out: &mut [u8; 36]) -> Result<(), (&'static [u8], i64)> {
    let cdb: [u8; 6] = [0x12, 0, 0, 0, 36, 0];
    let mut sense = [0u8; 32];
    let mut hdr = SgIoHdr {
        interface_id: b'S' as i32,
        dxfer_direction: SG_DXFER_FROM_DEV,
        cmd_len: 6,
        mx_sb_len: sense.len() as u8,
        dxfer_len: 36,
        dxferp: out.as_mut_ptr() as u64,
        cmdp: cdb.as_ptr() as u64,
        sbp: sense.as_mut_ptr() as u64,
        timeout: 5000,
        ..Default::default()
    };
    let r = sys_ioctl(fd, SG_IO, &mut hdr as *mut SgIoHdr as u64);
    if r != 0 {
        return Err((b"SG_IO INQUIRY ioctl", r));
    }
    if hdr.status != 0 || hdr.host_status != 0 || hdr.driver_status != 0 {
        return Err((
            b"SG_IO INQUIRY status",
            i64::from(hdr.status) + i64::from(hdr.host_status) * 256,
        ));
    }
    if out[0] & 0x1f != 0 {
        return Err((b"INQUIRY peripheral type", i64::from(out[0])));
    }
    if !out[8..16].iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return Err((b"INQUIRY vendor ASCII", 0));
    }
    Ok(())
}

/// Resolve `/dev/sgN` for block device `blk` (`sda`/`sdb`) via
/// `/sys/block/<blk>/device/generic`.
fn sg_path_for_blk<'a>(blk: &[u8], out: &'a mut [u8; 64]) -> Option<&'a [u8]> {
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
    let t = &lk[..n as usize];
    let base = t.rsplit(|&c| c == b'/').next()?;
    if !base.starts_with(b"sg") || base.len() > 16 {
        return None;
    }
    out[..5].copy_from_slice(b"/dev/");
    out[5..5 + base.len()].copy_from_slice(base);
    out[5 + base.len()] = 0;
    Some(&out[..=5 + base.len()])
}

fn test_scsi_sg_io() {
    const N: &[u8] = b"SCSI_SG_IO";
    let mut sg0_buf = [0u8; 64];
    let Some(sg0_path) = sg_path_for_blk(b"sda", &mut sg0_buf) else {
        return fail_why(N, b"resolve sg for sda", 0);
    };
    let mut sg1_buf = [0u8; 64];
    let Some(sg1_path) = sg_path_for_blk(b"sdb", &mut sg1_buf) else {
        return fail_why(N, b"resolve sg for sdb", 0);
    };

    // sda's sg node must be char major 21
    match stat(sg0_path) {
        Ok(st) if (st.st_mode & S_IFMT) == S_IFCHR && dev_major(st.st_rdev) == 21 => {}
        Ok(st) => return fail_why(N, b"sg mode/major", i64::from(dev_major(st.st_rdev))),
        Err(e) => return fail_why(N, b"stat sg", e),
    }

    let fd = sys_open(sg0_path.as_ptr(), O_RDWR, 0);
    if fd < 0 {
        return fail_why(N, b"open sg for sda", fd);
    }
    let r = (|| -> Result<(), (&'static [u8], i64)> {
        let mut ver: i32 = 0;
        let r = sys_ioctl(fd as i32, SG_GET_VERSION_NUM, &mut ver as *mut i32 as u64);
        if r != 0 || ver < 30000 {
            return Err((
                b"SG_GET_VERSION_NUM",
                if r != 0 { r } else { i64::from(ver) },
            ));
        }
        let mut sid = SgScsiId::default();
        let r = sys_ioctl(fd as i32, SG_GET_SCSI_ID, &mut sid as *mut SgScsiId as u64);
        if r != 0 || sid.host_no < 0 || sid.scsi_type != 0 || sid.lun != 0 {
            return Err((b"SG_GET_SCSI_ID", r));
        }
        let mut tbl: i32 = 0;
        let r = sys_ioctl(fd as i32, SG_GET_SG_TABLESIZE, &mut tbl as *mut i32 as u64);
        if r != 0 || tbl <= 0 {
            return Err((
                b"SG_GET_SG_TABLESIZE",
                if r != 0 { r } else { i64::from(tbl) },
            ));
        }

        // 1. Flat INQUIRY(36)
        let mut inq = [0u8; 36];
        sg_inquiry(fd as i32, &mut inq)?;

        // 2. Scatter-gather INQUIRY(36) split into 16 + 20 bytes
        let mut sg_a = [0u8; 16];
        let mut sg_b = [0u8; 20];
        let iov = [
            SgIovec {
                iov_base: sg_a.as_mut_ptr() as u64,
                iov_len: sg_a.len() as u64,
            },
            SgIovec {
                iov_base: sg_b.as_mut_ptr() as u64,
                iov_len: sg_b.len() as u64,
            },
        ];
        let cdb_inq: [u8; 6] = [0x12, 0, 0, 0, 36, 0];
        let mut sense = [0u8; 32];
        let mut hdr = SgIoHdr {
            interface_id: b'S' as i32,
            dxfer_direction: SG_DXFER_FROM_DEV,
            cmd_len: 6,
            mx_sb_len: sense.len() as u8,
            iovec_count: 2,
            dxfer_len: 36,
            dxferp: iov.as_ptr() as u64,
            cmdp: cdb_inq.as_ptr() as u64,
            sbp: sense.as_mut_ptr() as u64,
            timeout: 5000,
            ..Default::default()
        };
        let r = sys_ioctl(fd as i32, SG_IO, &mut hdr as *mut SgIoHdr as u64);
        if r != 0 || hdr.status != 0 || sg_a != inq[..16] || sg_b != inq[16..36] {
            return Err((b"SG_IO scatter-gather INQUIRY", r));
        }

        // 3. READ CAPACITY(10)
        let cdb_cap: [u8; 10] = [0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut cap = [0u8; 8];
        let mut hdr = SgIoHdr {
            interface_id: b'S' as i32,
            dxfer_direction: SG_DXFER_FROM_DEV,
            cmd_len: 10,
            mx_sb_len: sense.len() as u8,
            dxfer_len: 8,
            dxferp: cap.as_mut_ptr() as u64,
            cmdp: cdb_cap.as_ptr() as u64,
            sbp: sense.as_mut_ptr() as u64,
            timeout: 5000,
            ..Default::default()
        };
        let r = sys_ioctl(fd as i32, SG_IO, &mut hdr as *mut SgIoHdr as u64);
        let last_lba = u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]);
        let blk_sz = u32::from_be_bytes([cap[4], cap[5], cap[6], cap[7]]);
        if r != 0 || hdr.status != 0 || last_lba == 0 || blk_sz != 512 {
            return Err((b"SG_IO READ CAPACITY(10)", i64::from(blk_sz)));
        }

        // 4. Invalid opcode (0xFF) -> ioctl() returns 0, status == CHECK_CONDITION (0x02),
        //    and sense buffer reports ILLEGAL REQUEST (sense key 0x05).
        let cdb_bad: [u8; 6] = [0xFF, 0, 0, 0, 0, 0];
        sense.fill(0);
        let mut hdr = SgIoHdr {
            interface_id: b'S' as i32,
            dxfer_direction: SG_DXFER_NONE,
            cmd_len: 6,
            mx_sb_len: sense.len() as u8,
            dxfer_len: 0,
            dxferp: 0,
            cmdp: cdb_bad.as_ptr() as u64,
            sbp: sense.as_mut_ptr() as u64,
            timeout: 5000,
            ..Default::default()
        };
        let r = sys_ioctl(fd as i32, SG_IO, &mut hdr as *mut SgIoHdr as u64);
        if r != 0 {
            return Err((b"SG_IO invalid CDB ioctl", r));
        }
        if hdr.status != 0x02 || hdr.sb_len_wr < 3 || (sense[2] & 0x0f) != 0x05 {
            return Err((
                b"SG_IO CHECK_CONDITION sense",
                i64::from(hdr.status) * 1000
                    + i64::from(hdr.sb_len_wr) * 16
                    + i64::from(sense[2] & 0x0f),
            ));
        }

        // 5. SG_IO INQUIRY on sdb's sg node (disk behind external USB hub)
        let fd1 = sys_open(sg1_path.as_ptr(), O_RDWR, 0);
        if fd1 < 0 {
            return Err((b"open sg for sdb", fd1));
        }
        let mut inq1 = [0u8; 36];
        let r1 = sg_inquiry(fd1 as i32, &mut inq1);
        sys_close(fd1 as u64);
        r1?;

        // 6. SG_IO INQUIRY on /dev/sda (block device passthrough)
        let fda = sys_open(b"/dev/sda\0".as_ptr(), O_RDONLY, 0);
        if fda < 0 {
            return Err((b"open /dev/sda", fda));
        }
        let mut inqa = [0u8; 36];
        let ra = sg_inquiry(fda as i32, &mut inqa);
        sys_close(fda as u64);
        ra
    })();
    sys_close(fd as u64);
    match r {
        Ok(()) => pass(N),
        Err((why, v)) => fail_why(N, why, v),
    }
}

// ============================================================================
// T2: Dual xHCI root hubs + "hub" driver + external hub (B-P.P)
// ============================================================================

fn test_usb_topology() {
    const N: &[u8] = b"USB_TOPOLOGY";
    let base: &[u8] = b"/sys/bus/usb/devices/";
    let devs = Names::of(b"/sys/bus/usb/devices\0", DT_LNK);
    if devs.n == 0 {
        return fail_why(N, b"no usb devices", 0);
    }

    let mut rh_usb2 = 0usize;
    let mut rh_usb3 = 0usize;
    let mut hub_ifaces = 0usize;
    let mut ext_hub = false;
    let mut ext_child = false;
    let mut port_dev_seen = false;

    for i in 0..devs.n {
        let d = devs.get(i);
        let mut pb = [0u8; 256];
        let mut u = [0u8; 1024];
        let un = read_file(path(&mut pb, &[base, d, b"/uevent"]), &mut u).max(0) as usize;
        let u = &u[..un];

        match uevent_var(u, b"DEVTYPE=") {
            Some(b"usb_device") => {
                let mut v = [0u8; 32];
                let vn = read_file(path(&mut pb, &[base, d, b"/idVendor"]), &mut v).max(0) as usize;
                let vendor = hex4(&v[..vn]).unwrap_or(0);
                let pn =
                    read_file(path(&mut pb, &[base, d, b"/idProduct"]), &mut v).max(0) as usize;
                let product = hex4(&v[..pn]).unwrap_or(0);
                let mn = read_file(path(&mut pb, &[base, d, b"/maxchild"]), &mut v).max(0) as usize;
                let maxchild = dec(&v[..mn]);
                let cn =
                    read_file(path(&mut pb, &[base, d, b"/bDeviceClass"]), &mut v).max(0) as usize;
                let is_hub_class = &v[..cn] == b"09\n";
                let dn = read_file(path(&mut pb, &[base, d, b"/devpath"]), &mut v).max(0) as usize;
                let devpath = v[..dn].strip_suffix(b"\n").unwrap_or(&v[..dn]);

                if d.starts_with(b"usb") {
                    if vendor == 0x1d6b && product == 0x0002 {
                        rh_usb2 += 1;
                    } else if vendor == 0x1d6b && product == 0x0003 {
                        rh_usb3 += 1;
                    }
                    if maxchild == 0 {
                        return fail_why(N, b"root hub maxchild==0", i as i64);
                    }
                } else {
                    if is_hub_class {
                        if maxchild == 0 {
                            return fail_why(N, b"ext hub maxchild==0", i as i64);
                        }
                        ext_hub = true;
                    }
                    if devpath.contains(&b'.') && d.contains(&b'.') {
                        ext_child = true;
                    }
                }
            }
            Some(b"usb_interface") => {
                let mut lk = [0u8; 256];
                let ln = sys_readlink(
                    path(&mut pb, &[base, d, b"/driver"]).as_ptr(),
                    lk.as_mut_ptr(),
                    lk.len() as u64,
                );
                if ln > 0 && lk[..ln as usize].ends_with(b"/hub") {
                    hub_ifaces += 1;
                    // Check for `<hub>-port1` under this hub interface.
                    let mut pbuf = [0u8; 256];
                    if d.ends_with(b"-0:1.0") {
                        let bus_bytes = &d[..d.len() - 6];
                        let p = path(&mut pbuf, &[base, d, b"/usb", bus_bytes, b"-port1"]);
                        if stat(p).is_ok() {
                            port_dev_seen = true;
                        }
                    }
                }
            }
            _ => {}
        }
    }

    if rh_usb2 < 2 || rh_usb3 < 2 {
        return fail_why(N, b"dual root hubs", (rh_usb2 * 10 + rh_usb3) as i64);
    }
    if hub_ifaces < 5 {
        // 4 root hub interfaces + 1 external hub interface
        return fail_why(N, b"hub driver interfaces", hub_ifaces as i64);
    }
    if !port_dev_seen {
        return fail_why(N, b"no usbN-port1 port device", 0);
    }
    if !ext_hub {
        return fail_why(N, b"no external hub device", 0);
    }
    if !ext_child {
        return fail_why(N, b"no B-P.P child behind external hub", 0);
    }
    pass(N);
}

// ============================================================================
// T2: usbfs (/dev/bus/usb/BBB/DDD, read/lseek, sync CONTROL, async URB + poll)
// ============================================================================

const USBDEVFS_CONTROL: u64 = 0xC018_5500;
const USBDEVFS_SUBMITURB: u64 = 0x8038_550A;
const USBDEVFS_REAPURB: u64 = 0x4008_550C;
const USBDEVFS_CONNECTINFO: u64 = 0x4008_5511;
const USBDEVFS_GET_CAPABILITIES: u64 = 0x8004_551A;
const USBDEVFS_GET_SPEED: u64 = 0x0000_551F;
const USBDEVFS_URB_TYPE_CONTROL: u8 = 2;

#[repr(C)]
#[derive(Default)]
struct UsbdevfsCtrlTransfer {
    b_request_type: u8,
    b_request: u8,
    w_value: u16,
    w_index: u16,
    w_length: u16,
    timeout: u32,
    _pad: u32,
    data: u64,
}

#[repr(C)]
#[derive(Default)]
struct UsbdevfsConnectInfo {
    devnum: u32,
    slow: u8,
    _pad: [u8; 3],
}

#[repr(C)]
#[derive(Default)]
struct UsbdevfsUrb {
    urb_type: u8,
    endpoint: u8,
    _pad0: u16,
    status: i32,
    flags: u32,
    _pad1: u32,
    buffer: u64,
    buffer_length: i32,
    actual_length: i32,
    start_frame: i32,
    number_of_packets: u32,
    error_count: i32,
    signr: u32,
    usercontext: u64,
}

fn exercise_usbfs_node(
    dev_path: &[u8],
    want_bus: u32,
    want_dev: u32,
    want_vid: u16,
    want_pid: u16,
) -> Result<(), (&'static [u8], i64)> {
    let st = stat(dev_path).map_err(|e| (&b"stat /dev/bus/usb"[..], e))?;
    let want_minor = (want_bus - 1) * 128 + (want_dev - 1);
    if (st.st_mode & S_IFMT) != S_IFCHR
        || dev_major(st.st_rdev) != 189
        || dev_minor(st.st_rdev) != want_minor
    {
        return Err((b"usbfs major/minor", i64::from(dev_minor(st.st_rdev))));
    }

    let fd = sys_open(dev_path.as_ptr(), O_RDWR, 0);
    if fd < 0 {
        return Err((b"open usbfs", fd));
    }
    let r = (|| -> Result<(), (&'static [u8], i64)> {
        // 1. Positional read() returns 18-byte device descriptor + config descriptor
        let mut raw = [0u8; 128];
        let n = sys_read(fd as u64, raw.as_mut_ptr(), raw.len() as u64);
        if n < 27 || raw[0] != 18 || raw[1] != 1 || raw[18] != 9 || raw[19] != 2 {
            return Err((b"read descriptors", n));
        }
        let vid = u16::from_le_bytes([raw[8], raw[9]]);
        let pid = u16::from_le_bytes([raw[10], raw[11]]);
        if vid != want_vid || pid != want_pid {
            return Err((b"descriptor vid/pid", i64::from(vid)));
        }
        // lseek(0) + re-read matches
        if sys_lseek(fd as i32, 0, 0) != 0 {
            return Err((b"lseek 0", -1));
        }
        let mut raw2 = [0u8; 18];
        if sys_read(fd as u64, raw2.as_mut_ptr(), 18) != 18 || raw2 != raw[..18] {
            return Err((b"re-read after lseek", -1));
        }

        // 2. GET_CAPABILITIES, CONNECTINFO, GET_SPEED
        let mut caps: u32 = 0;
        let rc = sys_ioctl(
            fd as i32,
            USBDEVFS_GET_CAPABILITIES,
            &mut caps as *mut u32 as u64,
        );
        if rc != 0 || caps == 0 {
            return Err((b"GET_CAPABILITIES", rc));
        }
        let mut ci = UsbdevfsConnectInfo::default();
        let rc = sys_ioctl(
            fd as i32,
            USBDEVFS_CONNECTINFO,
            &mut ci as *mut UsbdevfsConnectInfo as u64,
        );
        if rc != 0 || ci.devnum != want_dev {
            return Err((
                b"CONNECTINFO",
                if rc != 0 { rc } else { i64::from(ci.devnum) },
            ));
        }
        let sp = sys_ioctl(fd as i32, USBDEVFS_GET_SPEED, 0);
        if !(1..=6).contains(&sp) {
            return Err((b"GET_SPEED", sp));
        }

        // 3. Synchronous USBDEVFS_CONTROL: GET_DESCRIPTOR(DEVICE)
        let mut ctrl_buf = [0u8; 18];
        let mut ctrl = UsbdevfsCtrlTransfer {
            b_request_type: 0x80,
            b_request: 6,
            w_value: 0x0100,
            w_index: 0,
            w_length: 18,
            timeout: 5000,
            _pad: 0,
            data: ctrl_buf.as_mut_ptr() as u64,
        };
        let rc = sys_ioctl(
            fd as i32,
            USBDEVFS_CONTROL,
            &mut ctrl as *mut UsbdevfsCtrlTransfer as u64,
        );
        if rc != 18 || ctrl_buf != raw[..18] {
            return Err((b"USBDEVFS_CONTROL", rc));
        }

        // 4. Async USBDEVFS_SUBMITURB (CONTROL GET_DESCRIPTOR) + poll(POLLOUT) + REAPURB
        let mut urb_buf = [0u8; 8 + 18];
        // 8-byte USB setup packet: IN|Std|Dev, GET_DESCRIPTOR, DEVICE(0x0100), idx 0, len 18
        urb_buf[0] = 0x80;
        urb_buf[1] = 6;
        urb_buf[2..4].copy_from_slice(&0x0100u16.to_le_bytes());
        urb_buf[4..6].copy_from_slice(&0u16.to_le_bytes());
        urb_buf[6..8].copy_from_slice(&18u16.to_le_bytes());

        let mut urb = UsbdevfsUrb {
            urb_type: USBDEVFS_URB_TYPE_CONTROL,
            endpoint: 0x80,
            buffer: urb_buf.as_mut_ptr() as u64,
            buffer_length: urb_buf.len() as i32,
            usercontext: 0x1234_5678,
            ..Default::default()
        };
        let urb_ptr = &mut urb as *mut UsbdevfsUrb as u64;
        let rc = sys_ioctl(fd as i32, USBDEVFS_SUBMITURB, urb_ptr);
        if rc != 0 {
            return Err((b"USBDEVFS_SUBMITURB", rc));
        }

        let mut pfd = PollFd {
            fd: fd as i32,
            events: POLLOUT,
            revents: 0,
        };
        let pr = sys_poll(&mut pfd, 1, 5000);
        if pr != 1 || (pfd.revents & POLLOUT) == 0 {
            return Err((b"usbfs poll(POLLOUT)", pr));
        }

        let mut reaped: u64 = 0;
        let rc = sys_ioctl(fd as i32, USBDEVFS_REAPURB, &mut reaped as *mut u64 as u64);
        if rc != 0 || reaped != urb_ptr {
            return Err((b"USBDEVFS_REAPURB", rc));
        }
        if urb.status != 0 || urb.actual_length != 18 || urb_buf[8..26] != raw[..18] {
            return Err((
                b"reaped URB result",
                i64::from(urb.status) * 1000 + i64::from(urb.actual_length),
            ));
        }
        Ok(())
    })();
    sys_close(fd as u64);
    r
}

fn test_usbfs_devio() {
    const N: &[u8] = b"USBFS_DEVIO";
    let base: &[u8] = b"/sys/bus/usb/devices/";
    let devs = Names::of(b"/sys/bus/usb/devices\0", DT_LNK);

    let mut tested_root = false;
    let mut tested_real = false;

    for i in 0..devs.n {
        let d = devs.get(i);
        let mut pb = [0u8; 256];
        let mut u = [0u8; 1024];
        let un = read_file(path(&mut pb, &[base, d, b"/uevent"]), &mut u).max(0) as usize;
        let u = &u[..un];
        if uevent_var(u, b"DEVTYPE=") != Some(b"usb_device") {
            continue;
        }
        // Every usb_device uevent must advertise MAJOR=189, MINOR=, DEVNAME=bus/usb/BBB/DDD
        if uevent_var(u, b"MAJOR=") != Some(b"189") || uevent_var(u, b"MINOR=").is_none() {
            return fail_why(N, b"usb_device uevent MAJOR/MINOR", i as i64);
        }
        let Some(devname) = uevent_var(u, b"DEVNAME=") else {
            return fail_why(N, b"usb_device uevent DEVNAME", i as i64);
        };
        if !devname.starts_with(b"bus/usb/") {
            return fail_why(N, b"DEVNAME prefix", i as i64);
        }

        let is_root = d == b"usb1";
        let is_real = !d.starts_with(b"usb");
        if (is_root && tested_root) || (is_real && tested_real) || (!is_root && !is_real) {
            continue;
        }

        let mut v = [0u8; 32];
        let bn = read_file(path(&mut pb, &[base, d, b"/busnum"]), &mut v).max(0) as usize;
        let busnum = dec(&v[..bn]) as u32;
        let dn = read_file(path(&mut pb, &[base, d, b"/devnum"]), &mut v).max(0) as usize;
        let devnum = dec(&v[..dn]) as u32;
        let vn = read_file(path(&mut pb, &[base, d, b"/idVendor"]), &mut v).max(0) as usize;
        let Some(vid) = hex4(&v[..vn]) else {
            return fail_why(N, b"idVendor", i as i64);
        };
        let pn = read_file(path(&mut pb, &[base, d, b"/idProduct"]), &mut v).max(0) as usize;
        let Some(pid) = hex4(&v[..pn]) else {
            return fail_why(N, b"idProduct", i as i64);
        };

        let mut b3 = [0u8; 3];
        let mut d3 = [0u8; 3];
        fmt_dec3(busnum, &mut b3);
        fmt_dec3(devnum, &mut d3);
        let mut devp = [0u8; 256];
        let node = path(&mut devp, &[b"/dev/bus/usb/", &b3, b"/", &d3]);

        if let Err((why, val)) = exercise_usbfs_node(node, busnum, devnum, vid, pid) {
            return fail_why(N, why, val);
        }
        if is_root {
            tested_root = true;
        } else {
            tested_real = true;
        }
    }

    if !tested_root || !tested_real {
        return fail_why(
            N,
            b"tested root/real",
            i64::from(tested_root) * 10 + i64::from(tested_real),
        );
    }
    pass(N);
}

// ============================================================================
// T3: ARM64 /sys/bus/amba (PL011 UART + PL031 RTC)
// ============================================================================

fn test_bus_amba() {
    const N: &[u8] = b"SYSFS_BUS_AMBA";
    #[cfg(not(target_arch = "aarch64"))]
    {
        return crate::helpers::skip(N, b"ARM PrimeCell AMBA bus is aarch64-only");
    }
    #[cfg(target_arch = "aarch64")]
    {
        let base: &[u8] = b"/sys/bus/amba/devices/";
        let devs = Names::of(b"/sys/bus/amba/devices\0", DT_LNK);
        if devs.n == 0 {
            return fail_why(N, b"no AMBA devices", 0);
        }
        let mut saw_pl011 = false;
        let mut saw_pl031 = false;

        for i in 0..devs.n {
            let d = devs.get(i);
            let mut pb = [0u8; 256];
            let mut v = [0u8; 64];
            let n = read_file(path(&mut pb, &[base, d, b"/id"]), &mut v);
            // Linux amba id format: "%08x\n" (8 lowercase hex digits + newline)
            if n != 9
                || v[8] != b'\n'
                || !v[..8]
                    .iter()
                    .all(|&c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            {
                return fail_why(N, b"amba id format", n);
            }
            let id_lo = &v[..8];
            let mut id_up = [0u8; 8];
            for (k, &c) in id_lo.iter().enumerate() {
                id_up[k] = c.to_ascii_uppercase();
            }

            let mut u = [0u8; 512];
            let un = read_file(path(&mut pb, &[base, d, b"/uevent"]), &mut u).max(0) as usize;
            let u = &u[..un];
            if uevent_var(u, b"AMBA_ID=") != Some(id_lo) {
                return fail_why(N, b"uevent AMBA_ID", i as i64);
            }
            let mut want_mod = *b"amba:dXXXXXXXX";
            want_mod[6..14].copy_from_slice(&id_up);
            if uevent_var(u, b"MODALIAS=") != Some(&want_mod[..]) {
                return fail_why(N, b"uevent MODALIAS", i as i64);
            }

            let mut lk = [0u8; 256];
            let ln = sys_readlink(
                path(&mut pb, &[base, d, b"/driver"]).as_ptr(),
                lk.as_mut_ptr(),
                lk.len() as u64,
            );
            if id_lo.ends_with(b"41011") {
                if ln <= 0 || !lk[..ln as usize].ends_with(b"/uart-pl011") {
                    return fail_why(N, b"pl011 driver link", ln);
                }
                saw_pl011 = true;
            }
            if id_lo.ends_with(b"41031") {
                // On Ubuntu arm64 reference Linux, rtc-pl031.ko lives in
                // linux-modules-extra (not staged), so the AMBA device is
                // present with id/AMBA_ID/MODALIAS but unbound unless loaded.
                if (!host_mode() || ln > 0)
                    && (ln <= 0 || !lk[..ln as usize].ends_with(b"/rtc-pl031"))
                {
                    return fail_why(N, b"pl031 driver link", ln);
                }
                saw_pl031 = true;
            }
        }

        if !saw_pl011 || !saw_pl031 {
            return fail_why(
                N,
                b"missing pl011/pl031",
                i64::from(saw_pl011) * 10 + i64::from(saw_pl031),
            );
        }
        pass(N);
    }
}

// ============================================================================
// T3: /sys/class/rtc/rtc0 + /dev/rtc0 (RTC_RD_TIME)
// ============================================================================

const RTC_RD_TIME: u64 = 0x8024_7009;

#[repr(C)]
#[derive(Default)]
struct RtcTime {
    tm_sec: i32,
    tm_min: i32,
    tm_hour: i32,
    tm_mday: i32,
    tm_mon: i32,
    tm_year: i32,
    tm_wday: i32,
    tm_yday: i32,
    tm_isdst: i32,
}

fn test_rtc_class() {
    const N: &[u8] = b"RTC_CLASS";
    if host_mode() && stat(b"/sys/class/rtc/rtc0\0").is_err() {
        return crate::helpers::skip(N, b"no rtc0 driver built into reference kernel");
    }
    let mut v = [0u8; 128];

    let n = read_file(b"/sys/class/rtc/rtc0/name\0", &mut v);
    if n <= 1 {
        return fail_why(N, b"rtc0/name", n);
    }
    let n = read_file(b"/sys/class/rtc/rtc0/date\0", &mut v);
    // "YYYY-MM-DD\n"
    if n != 11 || v[4] != b'-' || v[7] != b'-' || v[10] != b'\n' {
        return fail_why(N, b"rtc0/date", n);
    }
    let n = read_file(b"/sys/class/rtc/rtc0/time\0", &mut v);
    // "HH:MM:SS\n"
    if n != 9 || v[2] != b':' || v[5] != b':' || v[8] != b'\n' {
        return fail_why(N, b"rtc0/time", n);
    }
    let n = read_file(b"/sys/class/rtc/rtc0/since_epoch\0", &mut v);
    let epoch = dec(&v[..n.max(0) as usize]);
    if n <= 1 || epoch < 1_577_836_800 {
        return fail_why(N, b"rtc0/since_epoch", epoch as i64);
    }
    let n = read_file(b"/sys/class/rtc/rtc0/hctosys\0", &mut v);
    if n != 2 || (v[0] != b'0' && v[0] != b'1') || v[1] != b'\n' {
        return fail_why(N, b"rtc0/hctosys", n);
    }
    let n = read_file(b"/sys/class/rtc/rtc0/dev\0", &mut v);
    let Some(colon) = v[..n.max(0) as usize].iter().position(|&c| c == b':') else {
        return fail_why(N, b"rtc0/dev", n);
    };
    let want_maj = dec(&v[..colon]) as u32;
    let want_min = dec(&v[colon + 1..n as usize]) as u32;

    match stat(b"/dev/rtc0\0") {
        Ok(st)
            if (st.st_mode & S_IFMT) == S_IFCHR
                && dev_major(st.st_rdev) == want_maj
                && dev_minor(st.st_rdev) == want_min => {}
        Ok(st) => {
            return fail_why(
                N,
                b"/dev/rtc0 major/minor",
                i64::from(dev_major(st.st_rdev)),
            );
        }
        Err(e) => return fail_why(N, b"stat /dev/rtc0", e),
    }

    let fd = sys_open(b"/dev/rtc0\0".as_ptr(), O_RDONLY, 0);
    if fd < 0 {
        return fail_why(N, b"open /dev/rtc0", fd);
    }
    let mut tm = RtcTime::default();
    let r = sys_ioctl(fd as i32, RTC_RD_TIME, &mut tm as *mut RtcTime as u64);
    sys_close(fd as u64);
    if r != 0 {
        return fail_why(N, b"RTC_RD_TIME", r);
    }
    if tm.tm_year < 120
        || !(0..=11).contains(&tm.tm_mon)
        || !(1..=31).contains(&tm.tm_mday)
        || !(0..=23).contains(&tm.tm_hour)
        || !(0..=59).contains(&tm.tm_min)
        || !(0..=60).contains(&tm.tm_sec)
    {
        return fail_why(N, b"RTC_RD_TIME range", i64::from(tm.tm_year));
    }
    pass(N);
}

fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Modular USB & SCSI `.ko` lifecycle test (`hk` only):
/// - Verifies the loadable modules (`scsi`, `usbcore`, `xhci_hcd`,
///   `usb_storage`, and `ftdi_sio` on x86_64) are live in `/proc/modules`,
///   that `scsi` is the `sd` driver's module, and that the names of its
///   parts in Linux (`scsi_mod`, `sd_mod`, `sg`) are no modules here.
/// - Verifies `delete_module(2)` refuses unload (`-EAGAIN`) while dependents
///   are loaded or while `/dev/sg0`, `/dev/sda`, `/dev/ttyUSB0`, or
///   `/dev/bus/usb/001/001` (even after `xhci_hcd` unloads) are held open.
/// - Unloads the modules in reverse dependency order, verifies `/sys/bus/usb`,
///   `/sys/bus/scsi`, and dynamic tracefs `events/xhci-hcd` disappear cleanly.
/// - Reloads via userspace modalias coldplug (`coldplug_modules()`) and verifies
///   `/dev/sda`, `/dev/sdb`, `/dev/sg0`, `/dev/bus/usb/001/001`, and
///   `events/xhci-hcd` are operational again.
fn test_module_usb_scsi_lifecycle() {
    const N: &[u8] = b"MODULE_USB_SCSI_LIFECYCLE";
    if host_mode() {
        return skip(N, b"hk modular USB/SCSI lifecycle");
    }

    let mut mods = [0u8; 4096];
    let n = read_file(b"/proc/modules\0", &mut mods);
    if n <= 0 {
        return fail_why(N, b"read /proc/modules", n);
    }
    let mtxt = &mods[..n as usize];
    for req in [
        b"scsi ".as_slice(),
        b"usbcore ".as_slice(),
        b"xhci_hcd ".as_slice(),
        b"usb_storage ".as_slice(),
    ] {
        if !contains_bytes(mtxt, req) {
            return fail_why(N, b"missing module", req.len() as i64);
        }
    }
    if stat(b"/sys/module/scsi/drivers/scsi:sd\0").is_err() {
        return fail_why(N, b"sd driver not scsi's", 0);
    }
    for old in [
        b"scsi_mod\0".as_slice(),
        b"sd_mod\0".as_slice(),
        b"sg\0".as_slice(),
    ] {
        if run_modprobe(old) {
            return fail_why(N, b"old module name loads", old.len() as i64);
        }
    }
    let has_ftdi = contains_bytes(mtxt, b"ftdi_sio ");
    let has_usbhid = contains_bytes(mtxt, b"usbhid ");
    #[cfg(target_arch = "x86_64")]
    if !has_ftdi {
        return fail_why(N, b"missing ftdi_sio on x86_64", 0);
    }

    // Mount a private tracefs instance to verify dynamic `xhci-hcd` tracepoint
    // system registration/unregistration without disturbing `/sys/kernel/tracing`.
    const TRACE_MP: &[u8] = b"/tmp/trace_modtest\0";
    const TRACE_XHCI: &[u8] = b"/tmp/trace_modtest/events/xhci-hcd\0";
    let _ = sys_mkdir(TRACE_MP.as_ptr(), 0o755);
    let tr_mounted = sys_mount(
        b"tracefs\0".as_ptr(),
        TRACE_MP.as_ptr(),
        b"tracefs\0".as_ptr(),
        0,
        0,
    ) == 0;
    if !tr_mounted || stat(TRACE_XHCI).is_err() {
        if tr_mounted {
            let _ = sys_umount2(TRACE_MP.as_ptr(), 0);
        }
        let _ = sys_rmdir(TRACE_MP.as_ptr());
        return fail_why(N, b"tracefs xhci-hcd before unload", 0);
    }

    let cleanup_trace = || {
        let _ = sys_umount2(TRACE_MP.as_ptr(), 0);
        let _ = sys_rmdir(TRACE_MP.as_ptr());
    };

    // 1. Dependents block unload of `usbcore` and `scsi` with `-EAGAIN`.
    let r = sys_delete_module(b"usbcore\0".as_ptr(), 0);
    if r != -EAGAIN {
        cleanup_trace();
        return fail_why(N, b"usbcore dep refcnt", r);
    }
    let r = sys_delete_module(b"scsi\0".as_ptr(), 0);
    if r != -EAGAIN {
        cleanup_trace();
        return fail_why(N, b"scsi dep refcnt", r);
    }

    // 2. Open device nodes pin their owning modules (`-EAGAIN` on delete_module),
    //    a SCSI device its host's driver (Linux scsi_device_get).
    let sg_fd = sys_open(b"/dev/sg0\0".as_ptr(), O_RDONLY, 0);
    if sg_fd < 0 {
        cleanup_trace();
        return fail_why(N, b"open /dev/sg0", sg_fd);
    }
    let r = sys_delete_module(b"usb_storage\0".as_ptr(), 0);
    let _ = sys_close(sg_fd as u64);
    if r != -EAGAIN {
        cleanup_trace();
        return fail_why(N, b"sg open refcnt", r);
    }

    let sd_fd = sys_open(b"/dev/sda\0".as_ptr(), O_RDONLY, 0);
    if sd_fd < 0 {
        cleanup_trace();
        return fail_why(N, b"open /dev/sda", sd_fd);
    }
    let r = sys_delete_module(b"usb_storage\0".as_ptr(), 0);
    let _ = sys_close(sd_fd as u64);
    if r != -EAGAIN {
        cleanup_trace();
        return fail_why(N, b"sd open refcnt", r);
    }

    if has_ftdi {
        let tty_fd = sys_open(b"/dev/ttyUSB0\0".as_ptr(), O_RDONLY | O_NONBLOCK, 0);
        if tty_fd < 0 {
            cleanup_trace();
            return fail_why(N, b"open /dev/ttyUSB0", tty_fd);
        }
        let r = sys_delete_module(b"ftdi_sio\0".as_ptr(), 0);
        let _ = sys_close(tty_fd as u64);
        if r != -EAGAIN {
            cleanup_trace();
            return fail_why(N, b"ftdi_sio open refcnt", r);
        }
    }

    // 3. Unload the modules in reverse dependency order, also verifying an open
    //    `/dev/bus/usb/001/001` fd survives `xhci_hcd` teardown and still pins
    //    `usbcore` until closed.
    let r = sys_delete_module(b"usb_storage\0".as_ptr(), 0);
    if r != 0 {
        cleanup_trace();
        return fail_why(N, b"rmmod usb_storage", r);
    }
    if has_ftdi {
        let r = sys_delete_module(b"ftdi_sio\0".as_ptr(), 0);
        if r != 0 {
            cleanup_trace();
            return fail_why(N, b"rmmod ftdi_sio", r);
        }
    }
    if has_usbhid {
        let r = sys_delete_module(b"usbhid\0".as_ptr(), 0);
        if r != 0 {
            cleanup_trace();
            return fail_why(N, b"rmmod usbhid", r);
        }
    }

    let usbfs_fd = sys_open(b"/dev/bus/usb/001/001\0".as_ptr(), O_RDONLY, 0);
    if usbfs_fd < 0 {
        cleanup_trace();
        return fail_why(N, b"open /dev/bus/usb/001/001", usbfs_fd);
    }
    let r = sys_delete_module(b"xhci_hcd\0".as_ptr(), 0);
    if r != 0 {
        let _ = sys_close(usbfs_fd as u64);
        cleanup_trace();
        return fail_why(N, b"rmmod xhci_hcd", r);
    }
    let r = sys_delete_module(b"usbcore\0".as_ptr(), 0);
    let _ = sys_close(usbfs_fd as u64);
    if r != -EAGAIN {
        cleanup_trace();
        return fail_why(N, b"usbcore usbfs refcnt", r);
    }
    let r = sys_delete_module(b"usbcore\0".as_ptr(), 0);
    if r != 0 {
        cleanup_trace();
        return fail_why(N, b"rmmod usbcore", r);
    }
    let r = sys_delete_module(b"scsi\0".as_ptr(), 0);
    if r != 0 {
        cleanup_trace();
        return fail_why(N, b"rmmod scsi", r);
    }

    // 4. Verify complete sysfs, tracefs, and /proc/modules teardown.
    if stat(b"/sys/bus/usb\0").is_ok() {
        cleanup_trace();
        return fail_why(N, b"/sys/bus/usb remained", 0);
    }
    if stat(b"/sys/bus/scsi\0").is_ok() {
        cleanup_trace();
        return fail_why(N, b"/sys/bus/scsi remained", 0);
    }
    if stat(TRACE_XHCI).is_ok() {
        cleanup_trace();
        return fail_why(N, b"tracefs xhci-hcd remained", 0);
    }
    let n = read_file(b"/proc/modules\0", &mut mods);
    if n < 0 {
        cleanup_trace();
        return fail_why(N, b"read /proc/modules after unload", n);
    }
    let mtxt = &mods[..n as usize];
    for gone in [
        b"scsi ".as_slice(),
        b"usbcore ".as_slice(),
        b"xhci_hcd ".as_slice(),
        b"usb_storage ".as_slice(),
        b"ftdi_sio ".as_slice(),
        b"usbhid ".as_slice(),
    ] {
        if contains_bytes(mtxt, gone) {
            cleanup_trace();
            return fail_why(N, b"module remained in /proc/modules", gone.len() as i64);
        }
    }

    // 5. Reload entire stack via modalias coldplug and verify end-to-end I/O.
    coldplug_modules();
    if !wait_usb_disks() {
        cleanup_trace();
        return fail_why(N, b"USB disks after reload", 0);
    }

    if stat(TRACE_XHCI).is_err() {
        cleanup_trace();
        return fail_why(N, b"tracefs xhci-hcd after reload", 0);
    }
    cleanup_trace();

    for p in [
        b"/sys/bus/usb/devices/usb1\0".as_slice(),
        b"/sys/bus/scsi/devices\0".as_slice(),
        b"/dev/sda\0".as_slice(),
        b"/dev/sdb\0".as_slice(),
        b"/dev/sg0\0".as_slice(),
        b"/dev/bus/usb/001/001\0".as_slice(),
    ] {
        if stat(p).is_err() {
            return fail_why(N, b"path missing after reload", p.len() as i64);
        }
    }

    let fd = sys_open(b"/dev/sda\0".as_ptr(), O_RDONLY, 0);
    if fd < 0 {
        return fail_why(N, b"reopen /dev/sda", fd);
    }
    let mut sec = [0u8; 512];
    let n = sys_pread64(fd as i32, sec.as_mut_ptr(), 512, 0);
    let _ = sys_close(fd as u64);
    if n != 512 {
        return fail_why(N, b"pread /dev/sda after reload", n);
    }

    let sg_fd = sys_open(b"/dev/sg0\0".as_ptr(), O_RDONLY, 0);
    if sg_fd < 0 {
        return fail_why(N, b"reopen /dev/sg0", sg_fd);
    }
    let _ = sys_close(sg_fd as u64);

    pass(N);
}

/// One of the two USB disks is removable (its INQUIRY says so), and opens
/// and reads like the other: an open asks it for its medium first
fn test_removable_disk() {
    const N: &[u8] = b"SYSFS_BLK_REMOVABLE";
    if !wait_usb_disks() {
        return skip(N, b"no USB disks");
    }
    let mut removable = 0;
    for (attr, dev) in [
        (
            b"/sys/block/sda/removable\0".as_slice(),
            b"/dev/sda\0".as_slice(),
        ),
        (b"/sys/block/sdb/removable\0", b"/dev/sdb\0"),
    ] {
        let mut b = [0u8; 8];
        let n = read_file(attr, &mut b);
        if n != 2 || !matches!(&b[..2], b"0\n" | b"1\n") {
            return fail_why(N, b"removable attribute", n);
        }
        removable += i64::from(b[0] == b'1');
        // Twice: the second open finds the same medium
        for _ in 0..2 {
            let fd = sys_open(dev.as_ptr(), O_RDONLY, 0);
            if fd < 0 {
                return fail_why(N, b"open", fd);
            }
            let mut sec = [0u8; 512];
            let n = sys_pread64(fd as i32, sec.as_mut_ptr(), 512, 0);
            let _ = sys_close(fd as u64);
            if n != 512 || sec[510..] != [0x55, 0xaa] {
                return fail_why(N, b"read the boot sector", n);
            }
        }
    }
    if removable != 1 {
        return fail_why(N, b"removable disks", removable);
    }
    pass(N);
}
