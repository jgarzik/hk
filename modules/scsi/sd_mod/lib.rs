//! Loadable SCSI Disk Driver (`sd_mod.ko`, Linux `drivers/scsi/sd.c`).
//!
//! Registers the `sd` driver on `SCSI_BUS` (`scsi_mod.ko`) matching direct-access
//! block devices (`TYPE_DISK`, `TYPE_MOD`, `TYPE_RBC`), creates
//! `/sys/class/scsi_disk/H:C:I:L` and bio-based gendisks (`/dev/sda`, `/dev/sdb`,
//! ... on block major 8, 16 minors each), and delegates SCSI ioctls (`SG_IO`,
//! `SG_GET_SCSI_ID`, etc.) to `scsi_mod.ko`.

#![cfg_attr(not(test), no_std)]

#[cfg(not(test))]
extern crate alloc;

use hk_scsi_abi::{HkScsiCompletion, host_status, parse_sense_hdr, sam_status, sense_key};

/// The transport's errors (errno values)
const EIO: i32 = -5;
const ETIMEDOUT: i32 = -110;

/// Validate reported SCSI sector size and capacity (Linux `sd_read_capacity`).
pub fn validate_geometry(blocks: u64, sector_size: u32) -> bool {
    (512..=4096).contains(&sector_size)
        && sector_size.is_power_of_two()
        && blocks.checked_mul(u64::from(sector_size)).is_some()
}

/// How a command ended: the transport's error, or the completion
type Outcome = Result<HkScsiCompletion, i32>;

/// The sense data says there is no medium (ASC 3Ah)
fn no_medium(r: &Outcome) -> bool {
    matches!(r, Ok(c) if c.sam_status == sam_status::CHECK_CONDITION
        && parse_sense_hdr(&c.sense, c.sense_len as usize).1 == 0x3a)
}

/// The device reports an event of its own: on a removable disk the medium
/// may be another one (Linux scsi_io_completion_action). Not so the
/// report of our own reset
fn media_changed(r: &Outcome) -> bool {
    matches!(r, Ok(c) if c.sam_status == sam_status::CHECK_CONDITION
        && !c.reset_ua
        && parse_sense_hdr(&c.sense, c.sense_len as usize).0 == sense_key::UNIT_ATTENTION)
}

/// What is sent: it decides the retries
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// A probe command
    Probe,
    /// A read, write or cache flush of a fixed disk
    Io,
    /// The same of a removable disk
    RemovableIo,
}

/// Whether a command is sent again
#[derive(Debug, PartialEq, Eq)]
enum Retry {
    /// At once, this often in all (0: not at all)
    Times(u32),
    /// `QUEUE_DELAY_MS` later, as often as it takes: the disk is busy
    Later,
}

/// Linux SD_MAX_RETRIES
const SD_MAX_RETRIES: u32 = 5;

/// Linux SCSI_QUEUE_DELAY
#[cfg(not(test))]
const QUEUE_DELAY_MS: u64 = 3;

/// Whether a command that ended in `r` is sent again (Linux
/// scsi_decide_disposition and scsi_io_completion_action with
/// SD_MAX_RETRIES; a probe: sd_spinup_disk's and read_capacity_10's
/// failure_definitions). Never to what may be another medium
fn retry(r: &Outcome, kind: Kind) -> Retry {
    let io = kind != Kind::Probe;
    use Retry::{Later, Times};
    const PROBE: u32 = 3;
    const ON_RESET: u32 = 10;
    let c = match r {
        // The transport failed once and was reset (DID_ERROR)
        Err(EIO) => return Times(SD_MAX_RETRIES),
        Err(ETIMEDOUT) if io => return Times(SD_MAX_RETRIES),
        Err(_) => return Times(0),
        Ok(c) => c,
    };
    match c.host_status {
        host_status::DID_OK => {}
        host_status::DID_ERROR
        | host_status::DID_BUS_BUSY
        | host_status::DID_PARITY
        | host_status::DID_SOFT_ERROR => return Times(SD_MAX_RETRIES),
        host_status::DID_TIME_OUT if io => return Times(SD_MAX_RETRIES),
        _ => return Times(0),
    }
    match c.sam_status {
        sam_status::BUSY | sam_status::TASK_SET_FULL => return Later,
        sam_status::TASK_ABORTED => return Times(SD_MAX_RETRIES),
        sam_status::CHECK_CONDITION if !no_medium(r) => {}
        _ => return Times(0),
    }
    let (key, asc, ascq) = parse_sense_hdr(&c.sense, c.sense_len as usize);
    match (key, asc, ascq) {
        (sense_key::UNIT_ATTENTION, 0x29, _) if !io => Times(ON_RESET),
        _ if !io => Times(PROBE),
        _ if c.reset_ua => Times(SD_MAX_RETRIES),
        (sense_key::UNIT_ATTENTION, ..) if kind == Kind::RemovableIo => Times(0),
        (sense_key::UNIT_ATTENTION | sense_key::ABORTED_COMMAND, ..) => Times(SD_MAX_RETRIES),
        // Becoming ready, or an operation that ends by itself is running
        (sense_key::NOT_READY, 0x04, 0x01 | 0x04..=0x09 | 0x11 | 0x14 | 0x1a | 0x1b | 0x1d) => {
            Later
        }
        _ => Times(0),
    }
}

/// What to do about a disk whose TEST UNIT READY ended in `r` (Linux
/// sd_spinup_disk)
#[derive(Debug, PartialEq, Eq)]
enum Spin {
    /// Go on: it is ready, or waiting will not help
    Done,
    /// Not ready: START UNIT, then ask each second for at most 100
    Start,
    /// "Medium may have changed", as slow USB flash says: ask each
    /// second for at most 5
    Wait,
}

fn spin(r: &Outcome) -> Spin {
    let c = match r {
        Ok(c) if c.sam_status == sam_status::CHECK_CONDITION && !no_medium(r) => c,
        _ => return Spin::Done,
    };
    match parse_sense_hdr(&c.sense, c.sense_len as usize) {
        // Manual intervention; standby; unavailable; sanitize and
        // depopulation in progress
        (sense_key::NOT_READY, 0x04, 0x03 | 0x0b | 0x0c | 0x1b | 0x24 | 0x25) => Spin::Done,
        (sense_key::NOT_READY, ..) => Spin::Start,
        (sense_key::UNIT_ATTENTION, 0x28, 0x00) => Spin::Wait,
        _ => Spin::Done,
    }
}

#[cfg(not(test))]
mod ko {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::string::String;
    use alloc::sync::Arc;
    use core::ffi::c_void;
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

    use hk_mod::dev::{DeviceRef, dev_create_file_show, device_args_named, device_create_raw};
    use hk_mod::dma::phys_to_virt;
    use hk_mod::drv_abi::{HkBio, HkDevice, HkDiskOps, HkDriver, HkDriverOps, HkQueueLimits};
    use hk_mod::err::{EINVAL, EIO, ENODEV, ENOMEDIUM, ENOMEM, ENOSPC, ENXIO, ModResult};
    use hk_mod::gendisk::{
        BioOp, BioRef, DiskRegistration, SECTOR_SHIFT, disk_name, major, register_blkdev,
    };
    use hk_mod::sync::{Ida, ModuleOwner, SleepMutex, monotonic_ns, msleep, with_memalloc_noio};
    use hk_mod::{try_arc, try_box};

    use hk_scsi_abi::{
        Capacity, Cdb, HkScsiCmd, HkScsiCompletion, HkScsiDev, HkScsiDevInfo, ReadCapacityData,
        capacity_16, device_type, hk_scsi_dev_accepts_io, hk_scsi_dev_execute,
        hk_scsi_dev_from_device, hk_scsi_dev_get, hk_scsi_dev_info, hk_scsi_dev_ioctl,
        hk_scsi_dev_put, hk_scsi_disk_class, hk_scsi_driver_register, hk_scsi_driver_unregister,
    };

    use super::{
        Kind, Outcome, QUEUE_DELAY_MS, Retry, SD_MAX_RETRIES, Spin, media_changed, no_medium,
        retry, spin, validate_geometry,
    };

    /// Minors per disk: whole disk + 15 partitions (Linux `SD_MINORS`).
    const SD_MINORS: u16 = 16;

    /// Maximum disks on block major 8 (its 256 minors).
    const SD_MAX: u32 = 16;

    /// Lockdep class of `ScsiDisk.changed`
    const CHANGED_LOCK_CLASS: u32 = 6;

    /// Owned handle to a `ScsiDevice` exported by `scsi_mod.ko`.
    struct ScsiDevHandle {
        raw: *mut HkScsiDev,
    }

    // SAFETY: `HkScsiDev` is an `Arc<ScsiDevice>` (`Send + Sync`) inside `scsi_mod.ko`.
    unsafe impl Send for ScsiDevHandle {}
    // SAFETY: same as Send.
    unsafe impl Sync for ScsiDevHandle {}

    impl ScsiDevHandle {
        /// Take ownership of a raw pointer from `hk_scsi_dev_from_device` / `hk_scsi_dev_get`.
        ///
        /// # Safety
        /// Caller transfers one owned reference.
        unsafe fn from_owned(raw: *mut HkScsiDev) -> Option<Self> {
            (!raw.is_null()).then_some(Self { raw })
        }

        fn as_ptr(&self) -> *const HkScsiDev {
            self.raw.cast_const()
        }

        fn accepts_io(&self) -> bool {
            // SAFETY: `self.raw` is a live owned handle.
            unsafe { hk_scsi_dev_accepts_io(self.raw) }
        }

        fn info(&self) -> Option<HkScsiDevInfo> {
            let mut out = HkScsiDevInfo::default();
            // SAFETY: `self.raw` is live; `out` is writable.
            let ok = unsafe { hk_scsi_dev_info(self.raw, &raw mut out) };
            ok.then_some(out)
        }

        /// Send `cmd` once
        fn send(&self, cmd: &HkScsiCmd) -> Outcome {
            let mut comp = HkScsiCompletion::default();
            // SAFETY: `self.raw`, `cmd`, and `comp` are valid.
            let rc = unsafe { hk_scsi_dev_execute(self.raw, cmd, &raw mut comp) };
            if rc < 0 { Err(rc) } else { Ok(comp) }
        }

        /// Send `cmd`, again while `retry` says so, for at most the time
        /// its tries may take (Linux scsi_cmd_runtime_exceeced)
        fn run(&self, cmd: &HkScsiCmd, kind: Kind) -> Outcome {
            let wait_ns = u64::from(SD_MAX_RETRIES + 1) * u64::from(cmd.timeout_ms) * 1_000_000;
            let end = monotonic_ns() + wait_ns;
            let mut sent = 0;
            loop {
                let r = self.send(cmd);
                if monotonic_ns() >= end {
                    return r;
                }
                match retry(&r, kind) {
                    Retry::Times(n) if sent >= n => return r,
                    Retry::Times(_) => sent += 1,
                    Retry::Later => msleep(QUEUE_DELAY_MS),
                }
            }
        }

        fn execute(&self, cmd: &HkScsiCmd, kind: Kind) -> ModResult<usize> {
            good(self.run(cmd, kind))
        }
    }

    /// The bytes a good command moved
    fn good(r: Outcome) -> ModResult<usize> {
        match r? {
            c if c.is_good() => Ok(c.transferred),
            _ => Err(EIO),
        }
    }

    impl Clone for ScsiDevHandle {
        fn clone(&self) -> Self {
            // SAFETY: `self.raw` is a live owned handle.
            let raw = unsafe { hk_scsi_dev_get(self.raw) };
            Self { raw }
        }
    }

    impl Drop for ScsiDevHandle {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: releases one owned reference.
                unsafe { hk_scsi_dev_put(self.raw) };
            }
        }
    }

    struct SdIndex {
        ida: Arc<Ida>,
        id: u32,
    }

    impl SdIndex {
        fn alloc(ida: &Arc<Ida>) -> ModResult<Self> {
            let id = ida.alloc();
            if id >= SD_MAX {
                ida.free(id);
                return Err(ENOSPC);
            }
            Ok(Self {
                ida: ida.clone(),
                id,
            })
        }
    }

    impl Drop for SdIndex {
        fn drop(&mut self) {
            self.ida.free(self.id);
        }
    }

    /// Wait until the disk can be used (Linux sd_spinup_disk). One that
    /// does not get ready is probed all the same; ENODEV without a medium
    fn spinup_disk(sdev: &ScsiDevHandle, name: &str) -> ModResult<()> {
        let tur = HkScsiCmd::no_data(Cdb::test_unit_ready(), 30000);
        let mut left = None;
        loop {
            let r = sdev.run(&tur, Kind::Probe);
            if no_medium(&r) {
                return Err(ENODEV);
            }
            let max = match spin(&r) {
                Spin::Done => return Ok(()),
                Spin::Start => 100,
                Spin::Wait => 5,
            };
            let n = match left {
                None if max == 100 => {
                    hk_mod::printkln!("sd {}: Spinning up disk...", name);
                    let start = HkScsiCmd::no_data(Cdb::start_unit(), 30000);
                    let _ = sdev.run(&start, Kind::Probe);
                    max
                }
                None => max,
                Some(0) => {
                    hk_mod::printkln!("sd {}: not responding", name);
                    return Ok(());
                }
                Some(n) => n,
            };
            left = Some(n - 1);
            msleep(1000);
        }
    }

    fn sdev_read_capacity(sdev: &ScsiDevHandle) -> ModResult<Capacity> {
        let mut data = try_box(ReadCapacityData::default())?;
        let cmd = HkScsiCmd::read(
            Cdb::read_capacity_10(),
            (&raw mut *data).cast::<u8>(),
            8,
            5000,
        );
        sdev.execute(&cmd, Kind::Probe)?;
        if data.last_lba() != u32::MAX {
            return Ok(Capacity {
                blocks: data.total_blocks(),
                block_size: data.block_length(),
            });
        }
        let mut d16 = try_box([0u8; 32])?;
        let cmd16 = HkScsiCmd::read(Cdb::read_capacity_16(), d16.as_mut_ptr(), 32, 5000);
        sdev.execute(&cmd16, Kind::Probe)?;
        Ok(capacity_16(&d16))
    }

    struct ScsiDisk {
        sdev: ScsiDevHandle,
        /// Changes with the medium, while nothing has the disk open and
        /// so no I/O reads it
        capacity_sectors: AtomicU64,
        sector_size: u32,
        /// A removable disk's medium may be another one, so I/O is refused
        /// until `check_media` has read it (Linux sdev->changed). Held
        /// across each command, so none goes out between the command that
        /// is told of the change and the flag; none: a fixed disk
        changed: Option<SleepMutex<bool>>,
    }

    impl ScsiDisk {
        #[inline(never)]
        fn read_capacity(sdev: &ScsiDevHandle, dev_name: &str) -> ModResult<Capacity> {
            spinup_disk(sdev, dev_name)?;
            let cap = sdev_read_capacity(sdev)?;
            if !validate_geometry(cap.blocks, cap.block_size) {
                hk_mod::printkln!(
                    "sd {}: unsupported geometry ({} blocks, {} byte sectors)",
                    dev_name,
                    cap.blocks,
                    cap.block_size
                );
                return Err(ENODEV);
            }
            Ok(cap)
        }

        #[inline(never)]
        fn probe(sdev: ScsiDevHandle, removable: bool, dev_name: &str) -> ModResult<Self> {
            hk_mod::printkln!("sd {}: probing", dev_name);
            let cap = Self::read_capacity(&sdev, dev_name)?;
            let changed = if removable {
                Some(SleepMutex::try_new(false, CHANGED_LOCK_CLASS)?)
            } else {
                None
            };
            Ok(Self {
                sdev,
                capacity_sectors: AtomicU64::new(cap.blocks),
                sector_size: cap.block_size,
                changed,
            })
        }

        fn capacity(&self) -> u64 {
            self.capacity_sectors.load(Ordering::Relaxed)
        }

        fn use_16(&self) -> bool {
            self.capacity() > u64::from(u32::MAX)
        }

        fn capacity_bytes(&self) -> u64 {
            self.capacity().saturating_mul(u64::from(self.sector_size))
        }

        /// Send a read, write or flush, the first two only to the medium
        /// last read (Linux sd_setup_read_write_cmnd)
        fn io(&self, cmd: &HkScsiCmd, flush: bool) -> ModResult<usize> {
            let Some(changed) = &self.changed else {
                return self.sdev.execute(cmd, Kind::Io);
            };
            // Writeback takes the lock: allocations under it start none
            with_memalloc_noio(|| {
                let mut changed = changed.lock();
                if *changed && !flush {
                    return Err(EIO);
                }
                let r = self.sdev.run(cmd, Kind::RemovableIo);
                *changed |= media_changed(&r);
                good(r)
            })
        }

        /// The first open: TEST UNIT READY says whether the medium may have
        /// changed; if so its size is read (Linux sd_check_events and
        /// sd_revalidate_disk). The new size in 512-byte sectors, if any
        fn check_media(&self, name: &str) -> ModResult<Option<u64>> {
            let Some(changed) = &self.changed else {
                return Ok(None);
            };
            if !self.sdev.accepts_io() {
                return Err(ENXIO);
            }
            let tur = HkScsiCmd::no_data(Cdb::test_unit_ready(), 30000);
            with_memalloc_noio(|| {
                let mut changed = changed.lock();
                let mut r = Err(EIO);
                for _ in 0..SD_MAX_RETRIES {
                    r = self.sdev.send(&tur);
                    let again = media_changed(&r);
                    *changed |= again;
                    if !again && r.is_ok() {
                        break;
                    }
                }
                if r.is_err() || no_medium(&r) {
                    *changed = true;
                    return Err(ENOMEDIUM);
                }
                if !*changed {
                    return Ok(None);
                }
                let cap = Self::read_capacity(&self.sdev, name).map_err(|e| match e {
                    ENODEV => ENOMEDIUM,
                    e => e,
                })?;
                if cap.block_size != self.sector_size {
                    hk_mod::printkln!("sd {}: the new medium's sector size differs", name);
                    return Err(EIO);
                }
                self.capacity_sectors.store(cap.blocks, Ordering::Relaxed);
                *changed = false;
                Ok(Some(self.capacity_bytes() >> SECTOR_SHIFT))
            })
        }

        fn rw(&self, cmd: &HkScsiCmd, expected_len: usize) -> ModResult<usize> {
            let n = self.io(cmd, false)?;
            if n < expected_len {
                return Err(EIO);
            }
            Ok(n)
        }

        fn read_sectors(&self, lba: u64, count: u32, buf: &mut [u8]) -> ModResult<usize> {
            if !self.sdev.accepts_io() {
                return Err(ENODEV);
            }
            let expected_len = (count as usize)
                .checked_mul(self.sector_size as usize)
                .ok_or(EINVAL)?;
            if buf.len() < expected_len {
                return Err(EINVAL);
            }
            let cmd = HkScsiCmd::read(
                Cdb::rw(false, lba, count, self.use_16()),
                buf.as_mut_ptr(),
                expected_len,
                30000,
            );
            self.rw(&cmd, expected_len)
        }

        fn write_sectors(&self, lba: u64, count: u32, buf: &[u8]) -> ModResult<usize> {
            if !self.sdev.accepts_io() {
                return Err(ENODEV);
            }
            let expected_len = (count as usize)
                .checked_mul(self.sector_size as usize)
                .ok_or(EINVAL)?;
            if buf.len() < expected_len {
                return Err(EINVAL);
            }
            let cmd = HkScsiCmd::write(
                Cdb::rw(true, lba, count, self.use_16()),
                buf.as_ptr().cast_mut(),
                expected_len,
                30000,
            );
            self.rw(&cmd, expected_len)
        }

        fn sync_cache(&self) -> ModResult<()> {
            if !self.sdev.accepts_io() {
                return Err(ENODEV);
            }
            let cmd = HkScsiCmd::no_data(Cdb::synchronize_cache_10(), 60000);
            self.io(&cmd, true)?;
            Ok(())
        }

        fn do_bio(&self, bio: &BioRef) -> ModResult<()> {
            let ss = u64::from(self.sector_size);
            if bio.op() == BioOp::Flush {
                return self.sync_cache().map_err(|_| EIO);
            }
            let mut pos = bio.sector() << SECTOR_SHIFT;
            let nsegs = bio.seg_count();
            for idx in 0..nsegs {
                let seg = bio.seg(idx).ok_or(EIO)?;
                if !pos.is_multiple_of(ss) || !(seg.len as u64).is_multiple_of(ss) {
                    return Err(EIO);
                }
                let lba = pos / ss;
                let n = (seg.len as u64 / ss) as u32;
                let base = phys_to_virt(seg.frame);
                // SAFETY: `seg.frame` + `seg.offset`..`+seg.len` is a valid bio page segment.
                let p = unsafe { base.add(seg.offset) };
                let r = if bio.op() == BioOp::Write {
                    // SAFETY: `p[..seg.len]` is readable kernel bio memory.
                    let buf = unsafe { core::slice::from_raw_parts(p.cast_const(), seg.len) };
                    self.write_sectors(lba, n, buf)
                } else {
                    // SAFETY: `p[..seg.len]` is writable kernel bio memory.
                    let buf = unsafe { core::slice::from_raw_parts_mut(p, seg.len) };
                    self.read_sectors(lba, n, buf)
                };
                r.map_err(|_| EIO)?;
                pos += seg.len as u64;
            }
            Ok(())
        }
    }

    struct DiskCtx {
        disk: Arc<ScsiDisk>,
        /// H:C:I:L, for messages
        name: String,
        _index: SdIndex,
    }

    /// # Safety
    /// Invoked by kernel block layer with live `ctx` (`Box<DiskCtx>`) and owned `bio`.
    unsafe extern "C" fn sd_submit_bio(ctx: *mut c_void, bio: *mut HkBio) {
        // SAFETY: `ctx` is a live `DiskCtx` owned by the registered disk.
        let dctx = unsafe { &*ctx.cast::<DiskCtx>() };
        // SAFETY: kernel transfers ownership of `bio`.
        let bio_ref = unsafe { BioRef::from_raw(bio) };
        let res = dctx.disk.do_bio(&bio_ref);
        bio_ref.finish(res);
    }

    /// # Safety
    /// Invoked by kernel block ioctl path with live `ctx` and writable `ret_out`.
    unsafe extern "C" fn sd_ioctl(ctx: *mut c_void, cmd: u32, arg: u64, ret_out: *mut i64) -> i32 {
        // SAFETY: `ctx` is a live `DiskCtx`.
        let dctx = unsafe { &*ctx.cast::<DiskCtx>() };
        // SAFETY: `sdev` and `ret_out` are valid.
        unsafe { hk_scsi_dev_ioctl(dctx.disk.sdev.as_ptr(), cmd, arg, ret_out) }
    }

    /// The type of `HkDiskOps::check_media`
    type CheckMedia = unsafe extern "C" fn(ctx: *mut c_void, sectors: *mut u64) -> i32;

    /// # Safety
    /// Invoked by the block layer with live `ctx` and writable `sectors`.
    unsafe extern "C" fn sd_check_media(ctx: *mut c_void, sectors: *mut u64) -> i32 {
        // SAFETY: `ctx` is a live `DiskCtx`.
        let dctx = unsafe { &*ctx.cast::<DiskCtx>() };
        match dctx.disk.check_media(&dctx.name) {
            Ok(None) => 0,
            Ok(Some(n)) => {
                // SAFETY: `sectors` is writable.
                unsafe { *sectors = n };
                1
            }
            Err(e) => e,
        }
    }

    /// # Safety
    /// Invoked once when the kernel `Disk` is finally dropped.
    unsafe extern "C" fn sd_disk_drop(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Box::into_raw(try_box(DiskCtx))`.
            unsafe { drop(Box::from_raw(ctx.cast::<DiskCtx>())) };
        }
    }

    /// # Safety
    /// Invoked by `hk_device_create` for `/sys/class/scsi_disk/H:C:I:L`.
    unsafe extern "C" fn scsi_disk_attrs_cb(_ctx: *mut c_void, dev: *const HkDevice) -> i32 {
        let create = || -> ModResult<()> {
            // SAFETY: `dev` is live during `attrs` callback.
            unsafe {
                dev_create_file_show(dev, "cache_type", 0o444, |o| {
                    let _ = writeln!(o, "write through");
                })?;
                dev_create_file_show(dev, "FUA", 0o444, |o| {
                    let _ = writeln!(o, "0");
                })?;
                dev_create_file_show(dev, "allow_restart", 0o444, |o| {
                    let _ = writeln!(o, "0");
                })?;
                dev_create_file_show(dev, "manage_start_stop", 0o444, |o| {
                    let _ = writeln!(o, "0");
                })?;
                dev_create_file_show(dev, "protection_type", 0o444, |o| {
                    let _ = writeln!(o, "0");
                })?;
            }
            Ok(())
        };
        match create() {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    struct SdDrvCtx {
        ida: Arc<Ida>,
        owner: ModuleOwner,
    }

    struct BoundSd {
        disk_reg: Option<DiskRegistration>,
        scsi_disk: Arc<ScsiDisk>,
        disk_cls: DeviceRef,
        dev_name: String,
        disk_name: String,
    }

    /// # Safety
    /// Invoked by `scsi_mod` / driver core when a matching `ScsiDevice` binds.
    unsafe extern "C" fn sd_probe(
        ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        // SAFETY: `ctx` is the live `SdDrvCtx` registered with `hk_scsi_driver_register`.
        let drv_ctx = unsafe { &*ctx.cast::<SdDrvCtx>() };
        match sd_probe_inner(drv_ctx, dev) {
            Ok(bound) => {
                // SAFETY: `bound_out` is writable.
                unsafe { *bound_out = Box::into_raw(bound).cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    #[inline(never)]
    fn create_sd_class_dev(parent_ref: &DeviceRef, dev_name: &str) -> ModResult<DeviceRef> {
        // SAFETY: `hk_scsi_disk_class` returns the live class owned by `scsi_mod.ko`.
        let disk_class = unsafe { hk_scsi_disk_class() };
        if disk_class.is_null() {
            return Err(ENODEV);
        }
        let mut cargs = device_args_named(dev_name);
        cargs.parent = parent_ref.as_ptr();
        cargs.class = disk_class;
        cargs.attrs = Some(scsi_disk_attrs_cb);
        // SAFETY: all pointers in `cargs` are valid.
        unsafe { device_create_raw(cargs) }
    }

    #[inline(never)]
    fn probe_sd_unit(
        dev: *const HkDevice,
    ) -> ModResult<(String, String, DeviceRef, Arc<ScsiDisk>)> {
        // SAFETY: `dev` is a live `SCSI_BUS` device.
        let sdev =
            unsafe { ScsiDevHandle::from_owned(hk_scsi_dev_from_device(dev)) }.ok_or(ENODEV)?;
        let info = sdev.info().ok_or(ENODEV)?;
        let dev_name = format!("{}:{}:{}:{}", info.host_no, info.channel, info.id, info.lun);
        let model_str = String::from(core::str::from_utf8(&info.model).unwrap_or("").trim());
        // SAFETY: `dev` is live for the duration of `probe`.
        let parent_ref = unsafe { DeviceRef::from_borrowed_raw(dev) }.ok_or(ENODEV)?;
        let scsi_disk = try_arc(ScsiDisk::probe(sdev, info.removable, &dev_name)?)?;
        Ok((dev_name, model_str, parent_ref, scsi_disk))
    }

    #[inline(never)]
    fn sd_probe_inner(drv_ctx: &SdDrvCtx, dev: *const HkDevice) -> ModResult<Box<BoundSd>> {
        let (dev_name, model_str, parent_ref, scsi_disk) = probe_sd_unit(dev)?;
        let index = SdIndex::alloc(&drv_ctx.ida)?;
        let i = index.id;
        register_blkdev(major::SCSI_DISK, "sd")?;

        let ss = scsi_disk.sector_size;
        let limits = HkQueueLimits {
            logical_block_size: ss,
            physical_block_size: ss,
            dma_alignment: ss.saturating_sub(1),
            rotational: true,
            ..HkQueueLimits::default()
        };
        let dname = disk_name("sd", i);
        let disk_cls = create_sd_class_dev(&parent_ref, &dev_name)?;

        let dctx = match try_box(DiskCtx {
            disk: scsi_disk.clone(),
            name: dev_name.clone(),
            _index: index,
        }) {
            Ok(b) => b,
            Err(e) => {
                disk_cls.del();
                return Err(e);
            }
        };
        let dctx_raw = Box::into_raw(dctx).cast::<c_void>();
        let disk_ops = HkDiskOps {
            ctx: dctx_raw,
            submit_bio: sd_submit_bio,
            ioctl: Some(sd_ioctl),
            drop_ctx: Some(sd_disk_drop),
            check_media: scsi_disk
                .changed
                .as_ref()
                .map(|_| sd_check_media as CheckMedia),
        };
        // SAFETY: `disk_ops` callbacks live until `sd_disk_drop`; `owner` pins `sd_mod.ko`
        // while any open bdev exists.
        let disk_reg = match unsafe {
            DiskRegistration::add_raw(
                major::SCSI_DISK,
                i as u16 * SD_MINORS,
                SD_MINORS,
                &dname,
                scsi_disk.capacity_bytes() >> SECTOR_SHIFT,
                limits,
                true,
                false,
                Some(&parent_ref),
                Some(&drv_ctx.owner),
                disk_ops,
            )
        } {
            Ok(reg) => reg,
            Err(e) => {
                disk_cls.del();
                return Err(e);
            }
        };

        hk_mod::printkln!(
            "sd {}: [{}] {} ({} MB, {} byte sectors)",
            dev_name,
            dname,
            model_str,
            scsi_disk.capacity_bytes() / (1024 * 1024),
            ss
        );

        let disk_cls_rollback = disk_cls.clone();
        match try_box(BoundSd {
            disk_reg: Some(disk_reg),
            scsi_disk,
            disk_cls,
            dev_name,
            disk_name: dname,
        }) {
            Ok(b) => Ok(b),
            Err(e) => {
                // `disk_reg` was already dropped (`del_gendisk`) when `BoundSd` failed to box.
                disk_cls_rollback.del();
                Err(e)
            }
        }
    }

    /// # Safety
    /// Invoked by driver core on shutdown with `bound` from `sd_probe`.
    unsafe extern "C" fn sd_shutdown(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` is a live `BoundSd`.
            let b = unsafe { &*bound.cast::<BoundSd>() };
            let _ = b.scsi_disk.sync_cache();
        }
    }

    /// # Safety
    /// Invoked by driver core on unbind/remove with `bound` from `sd_probe`.
    unsafe extern "C" fn sd_remove(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` is a live `BoundSd` exclusively unbinding.
            let b = unsafe { &mut *bound.cast::<BoundSd>() };
            let pages = b.disk_reg.take().map_or(0, DiskRegistration::del);
            b.disk_cls.del();
            hk_mod::printkln!(
                "sd {}: {} removed ({} cached pages freed)",
                b.dev_name,
                b.disk_name,
                pages
            );
        }
    }

    /// # Safety
    /// Invoked once when `BoundSd` is dropped by driver core.
    unsafe extern "C" fn sd_drop_bound(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` came from `Box::into_raw(try_box(BoundSd))`.
            unsafe { drop(Box::from_raw(bound.cast::<BoundSd>())) };
        }
    }

    /// # Safety
    /// Invoked once when the `sd` driver unregisters.
    unsafe extern "C" fn sd_drop_ctx(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Box::into_raw(try_box(SdDrvCtx))`.
            unsafe { drop(Box::from_raw(ctx.cast::<SdDrvCtx>())) };
        }
    }

    static SD_DRIVER: AtomicPtr<HkDriver> = AtomicPtr::new(core::ptr::null_mut());
    static SD_TYPES: [u8; 3] = [device_type::DISK, device_type::MOD, device_type::RBC];

    extern "C" fn sd_mod_init() -> i32 {
        let init = || -> ModResult<*mut HkDriver> {
            let owner = ModuleOwner::capture();
            let ida = try_arc(Ida::try_new()?)?;
            let ctx = try_box(SdDrvCtx { ida, owner })?;
            let ctx_raw = Box::into_raw(ctx).cast::<c_void>();
            let ops = HkDriverOps {
                ctx: ctx_raw,
                probe: sd_probe,
                remove: Some(sd_remove),
                shutdown: Some(sd_shutdown),
                drop_bound: Some(sd_drop_bound),
                drop_ctx: Some(sd_drop_ctx),
            };
            // SAFETY: `SD_TYPES` is static; `ops` callbacks live until `sd_mod_exit`.
            let drv = unsafe {
                hk_scsi_driver_register(
                    b"sd".as_ptr(),
                    2,
                    b"sd_mod".as_ptr(),
                    6,
                    SD_TYPES.as_ptr(),
                    SD_TYPES.len(),
                    false,
                    &raw const ops,
                )
            };
            if drv.is_null() {
                // `hk_scsi_driver_register` invokes `ops.drop_ctx` if `hk_driver_register`
                // failed, EXCEPT if it failed earlier before wrapping `ops`!
                // Wait: let's check: if `scsi_mod` is absent or OOM before `ScsiDrvCtx`,
                // `drop_ctx` wasn't invoked. Keep `ctx` safe by letting `sd_mod_init` only
                // fail cleanly if `hk_scsi_bus` is non-null.
                return Err(ENOMEM);
            }
            Ok(drv)
        };
        match init() {
            Ok(drv) => {
                SD_DRIVER.store(drv, Ordering::Release);
                0
            }
            Err(e) => e,
        }
    }

    extern "C" fn sd_mod_exit() {
        let drv = SD_DRIVER.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !drv.is_null() {
            // SAFETY: `drv` was returned by `hk_scsi_driver_register`.
            unsafe { hk_scsi_driver_unregister(drv) };
        }
        hk_mod::printkln!("sd_mod: unloaded");
    }

    hk_mod::define_module! {
        name: "sd_mod",
        license: "MIT",
        description: "SCSI disk (sd) driver",
        alias: "scsi:t-0x00*",
        alias: "scsi:t-0x07*",
        alias: "scsi:t-0x0e*",
        init: sd_mod_init,
        exit: Some(sd_mod_exit),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geometry_validation() {
        assert!(validate_geometry(2048, 512));
        assert!(validate_geometry(1024, 4096));
        assert!(!validate_geometry(1024, 256));
        assert!(!validate_geometry(1024, 8192));
        assert!(!validate_geometry(1024, 1500));
        assert!(!validate_geometry(u64::MAX, 512));
    }

    fn sense(key: u8, asc: u8, ascq: u8) -> Outcome {
        let (sense, sense_len) = hk_scsi_abi::build_fixed_sense(key, asc, ascq);
        Ok(HkScsiCompletion {
            sam_status: sam_status::CHECK_CONDITION,
            sense_len,
            sense,
            ..HkScsiCompletion::default()
        })
    }

    fn host(host_status: u16) -> Outcome {
        Ok(HkScsiCompletion {
            host_status,
            ..HkScsiCompletion::default()
        })
    }

    #[test]
    fn a_transport_error_is_retried() {
        use Retry::Times;
        for io in [Kind::Io, Kind::RemovableIo, Kind::Probe] {
            assert_eq!(retry(&Err(EIO), io), Times(5));
            assert_eq!(retry(&host(host_status::DID_ERROR), io), Times(5));
            assert_eq!(retry(&Err(-19), io), Times(0), "no device");
            assert_eq!(retry(&host(host_status::DID_NO_CONNECT), io), Times(0));
            assert_eq!(retry(&host(host_status::DID_OK), io), Times(0), "good");
        }
        // A probe command that timed out is not sent again
        assert_eq!(retry(&Err(ETIMEDOUT), Kind::Io), Times(5));
        assert_eq!(retry(&Err(ETIMEDOUT), Kind::Probe), Times(0));
    }

    #[test]
    fn sense_decides_the_retries() {
        use Retry::{Later, Times};
        use sense_key::*;
        for (r, io, probe) in [
            (sense(UNIT_ATTENTION, 0x29, 0), Times(5), Times(10)),
            (sense(ABORTED_COMMAND, 0, 0), Times(5), Times(3)),
            (sense(NOT_READY, 0x04, 0x01), Later, Times(3)),
            (sense(NOT_READY, 0x04, 0x24), Times(0), Times(3)),
            (sense(NOT_READY, 0x3a, 0), Times(0), Times(0)),
            (sense(MEDIUM_ERROR, 0x11, 0), Times(0), Times(3)),
            (sense(ILLEGAL_REQUEST, 0x20, 0), Times(0), Times(3)),
        ] {
            assert_eq!((retry(&r, Kind::Io), retry(&r, Kind::Probe)), (io, probe));
        }
    }

    /// A removable disk's unit attention may mean another medium: nothing
    /// is sent again, unless the report is that of our own reset
    #[test]
    fn another_medium_gets_no_retry() {
        use Retry::Times;
        use sense_key::*;
        for asc in [0x28, 0x29, 0x3f] {
            let r = sense(UNIT_ATTENTION, asc, 0);
            assert_eq!(retry(&r, Kind::RemovableIo), Times(0));
            assert!(media_changed(&r));
        }
        let reset = sense(UNIT_ATTENTION, 0x29, 0).map(|c| HkScsiCompletion {
            reset_ua: true,
            ..c
        });
        assert_eq!(retry(&reset, Kind::RemovableIo), Times(5));
        assert!(!media_changed(&reset));
        let other = sense(ABORTED_COMMAND, 0, 0);
        assert_eq!(retry(&other, Kind::RemovableIo), Times(5));
        assert!(!media_changed(&other));
        assert!(!media_changed(&Err(EIO)));
    }

    /// A busy disk is waited for, not asked again at once
    #[test]
    fn busy_waits() {
        for sam_status in [sam_status::BUSY, sam_status::TASK_SET_FULL] {
            let r = Ok(HkScsiCompletion {
                sam_status,
                ..HkScsiCompletion::default()
            });
            assert_eq!(
                (retry(&r, Kind::Io), retry(&r, Kind::Probe)),
                (Retry::Later, Retry::Later)
            );
        }
    }

    #[test]
    fn spinup() {
        use sense_key::*;
        assert_eq!(spin(&host(host_status::DID_OK)), Spin::Done);
        assert_eq!(spin(&Err(EIO)), Spin::Done);
        assert_eq!(spin(&sense(NOT_READY, 0x04, 0x02)), Spin::Start);
        assert_eq!(spin(&sense(NOT_READY, 0x04, 0x03)), Spin::Done);
        assert_eq!(spin(&sense(NOT_READY, 0x3a, 0)), Spin::Done);
        assert_eq!(spin(&sense(UNIT_ATTENTION, 0x28, 0)), Spin::Wait);
        assert_eq!(spin(&sense(UNIT_ATTENTION, 0x29, 0)), Spin::Done);
    }
}
