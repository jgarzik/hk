//! The SCSI disk driver (Linux `drivers/scsi/sd.c`)
//!
//! The `sd` driver of `/sys/bus/scsi` binds direct-access block devices
//! (`TYPE_DISK`, `TYPE_MOD`, `TYPE_RBC`): `/sys/class/scsi_disk/H:C:I:L`
//! and a bio-based disk each (`/dev/sda`, `/dev/sdb`, ... on block major
//! 8, 16 minors each). The ioctls that are not a disk's own (`SG_IO`,
//! `SG_GET_SCSI_ID`, ...) are `ioctl.rs`'s.

use crate::cache::Answer;
use crate::state::CmdClass;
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
    /// A question the disk need not know the answer to
    Query,
    /// A read, write or cache flush of a fixed disk
    Io,
    /// The same of a removable disk
    RemovableIo,
    /// The cache flush before the disk goes away
    Shutdown,
}

impl Kind {
    fn class(self) -> CmdClass {
        match self {
            Self::Shutdown => CmdClass::Pm,
            Self::Probe | Self::Query | Self::Io | Self::RemovableIo => CmdClass::Normal,
        }
    }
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
/// failure_definitions; a query: scsi_mode_sense's; a shutdown:
/// sd_sync_cache's, whatever the failure). Never to what may be another
/// medium
fn retry(r: &Outcome, kind: Kind) -> Retry {
    let io = matches!(kind, Kind::Io | Kind::RemovableIo);
    use Retry::{Later, Times};
    const PROBE: u32 = 3;
    const ON_RESET: u32 = 10;
    const SHUTDOWN: u32 = 3;
    let c = match r {
        Err(EIO | ETIMEDOUT) if kind == Kind::Shutdown => return Times(SHUTDOWN),
        // The transport failed once and was reset (DID_ERROR)
        Err(EIO) => return Times(SD_MAX_RETRIES),
        Err(ETIMEDOUT) if io => return Times(SD_MAX_RETRIES),
        Err(_) => return Times(0),
        Ok(c) => c,
    };
    let busy = matches!(c.sam_status, sam_status::BUSY | sam_status::TASK_SET_FULL);
    if kind == Kind::Shutdown && !busy {
        return Times(if c.is_good() { 0 } else { SHUTDOWN });
    }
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
        (sense_key::UNIT_ATTENTION, ..) if kind == Kind::Query => Times(SD_MAX_RETRIES),
        _ if kind == Kind::Query => Times(0),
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

/// How a MODE SENSE ended, for `cache::read`
fn answer(r: &Outcome) -> Answer {
    match r {
        Ok(c) if c.is_good() => Answer::Good,
        Ok(c)
            if c.sam_status == sam_status::CHECK_CONDITION
                && matches!(
                    parse_sense_hdr(&c.sense, c.sense_len as usize),
                    (sense_key::ILLEGAL_REQUEST, 0x20, _)
                ) =>
        {
            Answer::NoSuchCommand
        }
        _ => Answer::Failed,
    }
}

#[cfg(not(test))]
pub(crate) mod ko {
    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::sync::Arc;
    use core::ffi::c_void;
    use core::fmt::Write as _;
    use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

    use hk_mod::abi::CAP_SYS_RAWIO;
    use hk_mod::dev::{
        Bus, Class, DeviceRef, Driver, dev_create_file_show, device_args_named, device_create_raw,
    };
    use hk_mod::dma::phys_to_virt;
    use hk_mod::drv_abi::{
        BdevOpen, Extent, HkBio, HkDevice, HkDiskOps, HkDriverOps, HkQueueLimits, Medium,
    };
    use hk_mod::err::{EINVAL, EIO, ENODEV, ENOMEDIUM, ENOTTY, ENXIO, ModResult};
    use hk_mod::gendisk::{
        BioOp, BioRef, DiskRegistration, SECTOR_SHIFT, disk_name, major, register_blkdev,
        unregister_blkdev,
    };
    use hk_mod::sync::{Ida, SleepMutex, capable, monotonic_ns, msleep, with_memalloc_noio};
    use hk_mod::{try_arc, try_box, try_vec};
    use hk_scsi_abi::{Capacity, Cdb, ModeSense, capacity_10, capacity_16, device_type};

    use super::{
        CmdClass, Kind, Outcome, QUEUE_DELAY_MS, Retry, SD_MAX_RETRIES, Spin, answer,
        media_changed, no_medium, retry, spin, validate_geometry,
    };
    use crate::Index;
    use crate::bus::sdev_from_hk_device;
    use crate::cache::{self, Cache};
    use crate::cmd::ScsiCmd;
    use crate::device::ScsiDevice;
    use crate::ioctl::{Filter, scsi_ioctl};

    /// Minors per disk: whole disk + 15 partitions (Linux `SD_MINORS`).
    const SD_MINORS: u16 = 16;

    /// Maximum disks on block major 8 (its 256 minors).
    const SD_MAX: u32 = 16;

    /// Lockdep class of `ScsiDisk.changed`
    const CHANGED_LOCK_CLASS: u32 = 6;

    /// Send `cmd`, again while `retry` says so, for at most the time
    /// its tries may take (Linux scsi_cmd_runtime_exceeced)
    fn run(sdev: &ScsiDevice, cmd: &ScsiCmd<'_>, kind: Kind) -> Outcome {
        let wait_ns = u64::from(SD_MAX_RETRIES + 1) * u64::from(cmd.timeout_ms()) * 1_000_000;
        let end = monotonic_ns() + wait_ns;
        let mut sent = 0;
        loop {
            let r = sdev.execute_cmd(cmd, kind.class());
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

    /// The bytes a good command moved
    fn good(r: Outcome) -> ModResult<usize> {
        match r? {
            c if c.is_good() => Ok(c.transferred),
            _ => Err(EIO),
        }
    }

    /// Wait until the disk can be used (Linux sd_spinup_disk). One that
    /// does not get ready is probed all the same; ENODEV without a medium
    fn spinup_disk(sdev: &ScsiDevice, name: &str) -> ModResult<()> {
        let tur = ScsiCmd::no_data(Cdb::test_unit_ready(), 30000);
        let mut left = None;
        loop {
            let r = run(sdev, &tur, Kind::Probe);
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
                    let start = ScsiCmd::no_data(Cdb::start_unit(), 30000);
                    let _ = run(sdev, &start, Kind::Probe);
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

    fn sdev_read_capacity(sdev: &ScsiDevice) -> ModResult<Capacity> {
        let mut data = try_box([0u8; 8])?;
        let cmd = ScsiCmd::read(Cdb::read_capacity_10(), &mut *data, 5000);
        good(run(sdev, &cmd, Kind::Probe))?;
        if let Some(cap) = capacity_10(&data) {
            return Ok(cap);
        }
        let mut d16 = try_box([0u8; 32])?;
        let cmd16 = ScsiCmd::read(Cdb::read_capacity_16(), &mut *d16, 5000);
        good(run(sdev, &cmd16, Kind::Probe))?;
        Ok(capacity_16(&d16))
    }

    /// Linux SD_TIMEOUT
    const SD_TIMEOUT_MS: u32 = 30000;

    /// Some USB disks report generic values until the medium has been read
    /// (Linux sd_read_block_zero); what it ends in does not matter
    fn read_block_zero(sdev: &ScsiDevice, sector_size: u32) -> ModResult<()> {
        let mut buf = try_vec(sector_size as usize, 0u8)?;
        let cmd = ScsiCmd::read(Cdb::read_10(0, 1), &mut buf, SD_TIMEOUT_MS);
        let _ = run(sdev, &cmd, Kind::Query);
        Ok(())
    }

    struct ScsiDisk {
        sdev: Arc<ScsiDevice>,
        /// Changes with the medium, while nothing has the disk open and
        /// so no I/O reads it
        capacity_sectors: AtomicU64,
        sector_size: u32,
        /// `Cache::bits`; changes with the medium, as the size does
        cache: AtomicU8,
        /// A removable disk's medium may be another one, so I/O is refused
        /// until `check_media` has read it (Linux sdev->changed). Held
        /// across each command, so none goes out between the command that
        /// is told of the change and the flag; none: a fixed disk
        changed: Option<SleepMutex<bool>>,
    }

    impl ScsiDisk {
        #[inline(never)]
        fn read_capacity(sdev: &ScsiDevice, dev_name: &str) -> ModResult<Capacity> {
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

        /// What caches the disk has (Linux sd_read_cache_type)
        #[inline(never)]
        fn read_cache(sdev: &ScsiDevice, dev_name: &str, sector_size: u32) -> ModResult<Cache> {
            let style = sdev.host().mode_sense;
            if style == ModeSense::Usb && sdev.dev_type == device_type::DISK {
                read_block_zero(sdev, sector_size)?;
            }
            let mut buf = try_box([0u8; cache::BUF_LEN])?;
            let got = cache::read(style, sdev.dev_type, &mut buf, |cdb, data| {
                let cmd = ScsiCmd::read(cdb, data, SD_TIMEOUT_MS);
                answer(&run(sdev, &cmd, Kind::Query))
            });
            let Some(c) = got else {
                hk_mod::printkln!("sd {}: Assuming drive cache: write through", dev_name);
                return Ok(Cache::default());
            };
            hk_mod::printkln!(
                "sd {}: Write cache: {}, read cache: {}, {}",
                dev_name,
                if c.wce { "enabled" } else { "disabled" },
                if c.rcd { "disabled" } else { "enabled" },
                if c.dpofua {
                    "supports DPO and FUA"
                } else {
                    "doesn't support DPO or FUA"
                }
            );
            Ok(c)
        }

        #[inline(never)]
        fn probe(sdev: Arc<ScsiDevice>, dev_name: &str) -> ModResult<Self> {
            hk_mod::printkln!("sd {}: probing", dev_name);
            let cap = Self::read_capacity(&sdev, dev_name)?;
            let cache = Self::read_cache(&sdev, dev_name, cap.block_size)?;
            let changed = if sdev.removable {
                Some(SleepMutex::try_new(false, CHANGED_LOCK_CLASS)?)
            } else {
                None
            };
            Ok(Self {
                sdev,
                capacity_sectors: AtomicU64::new(cap.blocks),
                sector_size: cap.block_size,
                cache: AtomicU8::new(cache.bits()),
                changed,
            })
        }

        fn cache(&self) -> Cache {
            Cache::from_bits(self.cache.load(Ordering::Relaxed))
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
        fn io(&self, cmd: &ScsiCmd<'_>, flush: bool) -> ModResult<usize> {
            let Some(changed) = &self.changed else {
                return good(run(&self.sdev, cmd, Kind::Io));
            };
            // Writeback takes the lock: allocations under it start none
            with_memalloc_noio(|| {
                let mut changed = changed.lock();
                if *changed && !flush {
                    return Err(EIO);
                }
                let r = run(&self.sdev, cmd, Kind::RemovableIo);
                *changed |= media_changed(&r);
                good(r)
            })
        }

        /// The first open: TEST UNIT READY says whether the medium may have
        /// changed; if so its size and cache are read (Linux
        /// sd_check_events and sd_revalidate_disk), and returned
        fn check_media(&self, name: &str) -> ModResult<Option<Medium>> {
            let Some(changed) = &self.changed else {
                return Ok(None);
            };
            if !self.sdev.accepts_io() {
                return Err(ENXIO);
            }
            let tur = ScsiCmd::no_data(Cdb::test_unit_ready(), 30000);
            with_memalloc_noio(|| {
                let mut changed = changed.lock();
                let mut r = Err(EIO);
                for _ in 0..SD_MAX_RETRIES {
                    r = self.sdev.execute_cmd(&tur, CmdClass::Normal);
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
                let cache = Self::read_cache(&self.sdev, name, cap.block_size)?;
                self.capacity_sectors.store(cap.blocks, Ordering::Relaxed);
                self.cache.store(cache.bits(), Ordering::Relaxed);
                *changed = false;
                Ok(Some(Medium {
                    sectors: self.capacity_bytes() >> SECTOR_SHIFT,
                    cache: cache.queue(),
                }))
            })
        }

        fn rw(&self, cmd: &ScsiCmd<'_>, expected_len: usize) -> ModResult<usize> {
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
            let buf = buf.get_mut(..expected_len).ok_or(EINVAL)?;
            let cmd = ScsiCmd::read(Cdb::rw(false, lba, count, self.use_16()), buf, 30000);
            self.rw(&cmd, expected_len)
        }

        fn write_sectors(&self, lba: u64, count: u32, buf: &[u8], fua: bool) -> ModResult<usize> {
            if !self.sdev.accepts_io() {
                return Err(ENODEV);
            }
            let expected_len = (count as usize)
                .checked_mul(self.sector_size as usize)
                .ok_or(EINVAL)?;
            let buf = buf.get(..expected_len).ok_or(EINVAL)?;
            let cdb = Cdb::rw(true, lba, count, self.use_16());
            let cdb = if fua { cdb.with_fua() } else { cdb };
            let cmd = ScsiCmd::write(cdb, buf, SD_TIMEOUT_MS);
            self.rw(&cmd, expected_len)
        }

        fn sync_cache(&self) -> ModResult<()> {
            if !self.sdev.accepts_io() {
                return Err(ENODEV);
            }
            let cmd = ScsiCmd::no_data(Cdb::synchronize_cache_10(), 60000);
            self.io(&cmd, true)?;
            Ok(())
        }

        /// Flush the cache before the disk goes away: no I/O is sent any
        /// more, and nobody is told of a failure but the log (Linux
        /// sd_shutdown, sd_sync_cache)
        fn shutdown(&self, dev_name: &str, disk_name: &str) {
            if !self.cache().wce || !self.sdev.state().online() {
                return;
            }
            hk_mod::printkln!("sd {}: [{}] Synchronizing SCSI cache", dev_name, disk_name);
            let cmd = ScsiCmd::no_data(Cdb::synchronize_cache_10(), 60000);
            let flush = || run(&self.sdev, &cmd, Kind::Shutdown);
            let r = match &self.changed {
                None => flush(),
                Some(changed) => with_memalloc_noio(|| {
                    let _g = changed.lock();
                    flush()
                }),
            };
            // Without a medium there was nothing to flush
            if !no_medium(&r) && good(r).is_err() {
                hk_mod::printkln!(
                    "sd {}: [{}] Synchronize Cache(10) failed",
                    dev_name,
                    disk_name
                );
            }
        }

        fn do_bio(&self, bio: &BioRef) -> ModResult<()> {
            let ss = u64::from(self.sector_size);
            if bio.op() == BioOp::Flush {
                return self.sync_cache().map_err(|_| EIO);
            }
            let mut pos = bio.sector() << SECTOR_SHIFT;
            let nsegs = bio.nr_segs();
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
                    self.write_sectors(lba, n, buf, bio.fua())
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
        _index: Index,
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
    unsafe extern "C" fn sd_ioctl(
        ctx: *mut c_void,
        from: BdevOpen,
        cmd: u32,
        arg: u64,
        ret_out: *mut i64,
    ) -> i32 {
        // SAFETY: `ctx` is a live `DiskCtx`.
        let dctx = unsafe { &*ctx.cast::<DiskCtx>() };
        let sdev = &dctx.disk.sdev;
        // A command reaches all of the disk, not the partition alone
        if from.extent == Extent::Partition && !capable(CAP_SYS_RAWIO) {
            return ENOTTY;
        }
        if !sdev.state().online() {
            return ENODEV;
        }
        match scsi_ioctl(sdev, Filter::By(from.access), cmd, arg) {
            Ok(v) => {
                // SAFETY: `ret_out` is writable.
                unsafe { *ret_out = v };
                0
            }
            Err(e) => e,
        }
    }

    /// The type of `HkDiskOps::check_media`
    type CheckMedia = unsafe extern "C" fn(ctx: *mut c_void, medium: *mut Medium) -> i32;

    /// # Safety
    /// Invoked by the block layer with live `ctx` and writable `medium`.
    unsafe extern "C" fn sd_check_media(ctx: *mut c_void, medium: *mut Medium) -> i32 {
        // SAFETY: `ctx` is a live `DiskCtx`.
        let dctx = unsafe { &*ctx.cast::<DiskCtx>() };
        match dctx.disk.check_media(&dctx.name) {
            Ok(None) => 0,
            Ok(Some(m)) => {
                // SAFETY: `medium` is writable.
                unsafe { *medium = m };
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
    /// Invoked by `hk_device_create` for `/sys/class/scsi_disk/H:C:I:L`,
    /// `ctx` a live `Arc<ScsiDisk>`.
    unsafe extern "C" fn scsi_disk_attrs_cb(ctx: *mut c_void, dev: *const HkDevice) -> i32 {
        // SAFETY: the caller's contract.
        let disk = unsafe { &*ctx.cast::<Arc<ScsiDisk>>() };
        let create = || -> ModResult<()> {
            let cache_type = Arc::downgrade(disk);
            let fua = Arc::downgrade(disk);
            // SAFETY: `dev` is live during `attrs` callback.
            unsafe {
                dev_create_file_show(dev, "cache_type", 0o444, move |o| {
                    if let Some(d) = cache_type.upgrade() {
                        let _ = writeln!(o, "{}", d.cache().as_str());
                    }
                })?;
                dev_create_file_show(dev, "FUA", 0o444, move |o| {
                    if let Some(d) = fua.upgrade() {
                        let _ = writeln!(o, "{}", u8::from(d.cache().dpofua));
                    }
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
        /// `/sys/class/scsi_disk`
        class: Class,
        index: Arc<Ida>,
        /// Dropped after the class (Linux exit_sd)
        _major: SdMajor,
    }

    /// The disks' major number, the driver's while it is registered
    struct SdMajor;

    impl SdMajor {
        fn register() -> ModResult<Self> {
            register_blkdev(major::SCSI_DISK, "sd")?;
            Ok(Self)
        }
    }

    impl Drop for SdMajor {
        fn drop(&mut self) {
            unregister_blkdev(major::SCSI_DISK, "sd");
        }
    }

    struct BoundSd {
        disk_reg: Option<DiskRegistration>,
        scsi_disk: Arc<ScsiDisk>,
        disk_cls: DeviceRef,
        dev_name: String,
        disk_name: String,
    }

    /// # Safety
    /// Invoked by driver core when a matching `ScsiDevice` binds.
    unsafe extern "C" fn sd_probe(
        ctx: *mut c_void,
        dev: *const HkDevice,
        bound_out: *mut *mut c_void,
    ) -> i32 {
        // SAFETY: `ctx` is the live `SdDrvCtx` registered with the driver.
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
    fn create_sd_class_dev(
        class: &Class,
        parent: &DeviceRef,
        dev_name: &str,
        disk: &Arc<ScsiDisk>,
    ) -> ModResult<DeviceRef> {
        let mut cargs = device_args_named(dev_name);
        cargs.parent = parent.as_ptr();
        cargs.class = class.as_ptr();
        cargs.attrs = Some(scsi_disk_attrs_cb);
        cargs.attrs_ctx = core::ptr::from_ref(disk).cast_mut().cast::<c_void>();
        // SAFETY: all pointers in `cargs` are valid.
        unsafe { device_create_raw(cargs) }
    }

    #[inline(never)]
    fn probe_sd_unit(
        dev: *const HkDevice,
    ) -> ModResult<(String, String, DeviceRef, Arc<ScsiDisk>)> {
        let sdev = sdev_from_hk_device(dev).ok_or(ENODEV)?;
        if !SD_TYPES.contains(&sdev.dev_type) {
            return Err(ENODEV);
        }
        let dev_name = sdev.name();
        let model = core::str::from_utf8(&sdev.inquiry[16..32]).unwrap_or("");
        let model_str = String::from(model.trim());
        // SAFETY: `dev` is live for the duration of `probe`.
        let parent_ref = unsafe { DeviceRef::from_borrowed_raw(dev) }.ok_or(ENODEV)?;
        let scsi_disk = try_arc(ScsiDisk::probe(sdev, &dev_name)?)?;
        Ok((dev_name, model_str, parent_ref, scsi_disk))
    }

    #[inline(never)]
    fn sd_probe_inner(drv_ctx: &SdDrvCtx, dev: *const HkDevice) -> ModResult<Box<BoundSd>> {
        let (dev_name, model_str, parent_ref, scsi_disk) = probe_sd_unit(dev)?;
        let index = Index::alloc(&drv_ctx.index, SD_MAX)?;
        let i = index.id();

        let ss = scsi_disk.sector_size;
        let limits = HkQueueLimits {
            logical_block_size: ss,
            physical_block_size: ss,
            dma_alignment: ss.saturating_sub(1),
            rotational: true,
            ..HkQueueLimits::default()
        };
        let dname = disk_name("sd", i);
        let disk_cls = create_sd_class_dev(&drv_ctx.class, &parent_ref, &dev_name, &scsi_disk)?;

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
            submit_bio: Some(sd_submit_bio),
            getgeo: None,
            ioctl: Some(sd_ioctl),
            drop_ctx: Some(sd_disk_drop),
            check_media: scsi_disk
                .changed
                .as_ref()
                .map(|_| sd_check_media as CheckMedia),
        };
        // SAFETY: `disk_ops` callbacks live until `sd_disk_drop`; the host's owner
        // pins its module, and so this one, while any open bdev exists.
        let disk_reg = match unsafe {
            DiskRegistration::add_raw(
                major::SCSI_DISK,
                i as u16 * SD_MINORS,
                SD_MINORS,
                &dname,
                scsi_disk.capacity_bytes() >> SECTOR_SHIFT,
                limits,
                scsi_disk.cache().queue(),
                false,
                Some(&parent_ref),
                Some(&scsi_disk.sdev.host.owner),
                None,
                Some(disk_ops),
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
            b.scsi_disk.shutdown(&b.dev_name, &b.disk_name);
        }
    }

    /// # Safety
    /// Invoked by driver core on unbind/remove with `bound` from `sd_probe`.
    unsafe extern "C" fn sd_remove(bound: *mut c_void) {
        if !bound.is_null() {
            // SAFETY: `bound` is a live `BoundSd` exclusively unbinding.
            let b = unsafe { &mut *bound.cast::<BoundSd>() };
            b.disk_cls.del();
            let pages = b.disk_reg.take().map_or(0, DiskRegistration::del);
            b.scsi_disk.shutdown(&b.dev_name, &b.disk_name);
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

    /// The types the driver binds
    const SD_TYPES: [u8; 3] = [device_type::DISK, device_type::MOD, device_type::RBC];

    /// Register the driver on `bus`, until the result drops
    ///
    /// # Safety
    /// `bus` outlives the result.
    pub(crate) unsafe fn register(bus: &Bus) -> ModResult<Driver> {
        let major = SdMajor::register()?;
        let ctx = try_box(SdDrvCtx {
            // SAFETY: default class with no callbacks.
            class: unsafe { Class::register_raw("scsi_disk", None) }?,
            index: try_arc(Ida::try_new()?)?,
            _major: major,
        })?;
        let ops = HkDriverOps {
            ctx: Box::into_raw(ctx).cast::<c_void>(),
            probe: sd_probe,
            remove: Some(sd_remove),
            shutdown: Some(sd_shutdown),
            drop_bound: Some(sd_drop_bound),
            drop_ctx: Some(sd_drop_ctx),
        };
        // SAFETY: `bus` outlives the result, as the caller warrants; the
        // callbacks live as long as the module.
        unsafe { Driver::register_raw("sd", bus.as_ptr(), Some("scsi"), ops) }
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

    /// A disk is asked once for what it does not know, and the command it
    /// does not know is told from the rest
    #[test]
    fn queries() {
        use Retry::Times;
        use sense_key::*;
        let no_command = sense(ILLEGAL_REQUEST, 0x20, 0);
        let no_page = sense(ILLEGAL_REQUEST, 0x24, 0);
        assert_eq!(retry(&no_command, Kind::Query), Times(0));
        assert_eq!(retry(&no_page, Kind::Query), Times(0));
        let ua = sense(UNIT_ATTENTION, 0x29, 0);
        assert_eq!(retry(&ua, Kind::Query), Times(5));
        assert_eq!(retry(&Err(ETIMEDOUT), Kind::Query), Times(0));
        assert_eq!(answer(&no_command), Answer::NoSuchCommand);
        assert_eq!(answer(&no_page), Answer::Failed);
        assert_eq!(answer(&Err(EIO)), Answer::Failed);
        assert_eq!(answer(&host(host_status::DID_OK)), Answer::Good);
        assert_eq!(answer(&host(host_status::DID_ERROR)), Answer::Failed);
    }

    /// The last flush is sent again whatever it failed with, but not to a
    /// device that is gone
    #[test]
    fn the_last_flush() {
        use Retry::{Later, Times};
        use sense_key::*;
        let k = Kind::Shutdown;
        assert_eq!(k.class(), CmdClass::Pm);
        assert_eq!(Kind::Io.class(), CmdClass::Normal);
        assert_eq!(retry(&host(host_status::DID_OK), k), Times(0));
        assert_eq!(retry(&Err(-19), k), Times(0));
        for r in [
            Err(EIO),
            Err(ETIMEDOUT),
            host(host_status::DID_BAD_TARGET),
            sense(UNIT_ATTENTION, 0x29, 0),
            sense(ILLEGAL_REQUEST, 0x20, 0),
        ] {
            assert_eq!(retry(&r, k), Times(3));
        }
        let busy = Ok(HkScsiCompletion {
            sam_status: sam_status::BUSY,
            ..HkScsiCompletion::default()
        });
        assert_eq!(retry(&busy, k), Later);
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
