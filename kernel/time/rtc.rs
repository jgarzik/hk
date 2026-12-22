//! Real-Time Clock (RTC) Subsystem (Linux `drivers/rtc/class.c`, `dev.c`, `sysfs.c`)
//!
//! Exposes `/sys/class/rtc/rtcN` (`name`, `date`, `time`, `since_epoch`,
//! `hctosys`) and `/dev/rtcN` (char major 254) supporting `RTC_RD_TIME`
//! (`0x80247009`) and `RTC_SET_TIME` (`0x4024700a`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write;

use spin::Once;

use crate::base::{Class, ClassOps, ClassReg, DevNode, Device, DeviceInfo, device_create};
use crate::fs::File;
use crate::fs::chardev::{
    CharDevice, DevId, major as chr_major, register_chardev, unregister_chardev,
};
use crate::fs::filesystems::kernfs;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::uaccess::{ioctl_read, ioctl_write};
use crate::util::error::KernelError;
use crate::util::ida::Ida;
use crate::util::kalloc::try_arc;

/// Linux `include/uapi/linux/rtc.h` ioctl numbers
pub mod ioc {
    use super::RtcTime;
    use crate::fs::IoctlCmd;

    /// `_IOR('p', 0x09, struct rtc_time)`
    pub const RTC_RD_TIME: IoctlCmd = IoctlCmd::ior::<RtcTime>(b'p', 0x09);
    /// `_IOW('p', 0x0a, struct rtc_time)`
    pub const RTC_SET_TIME: IoctlCmd = IoctlCmd::iow::<RtcTime>(b'p', 0x0a);
}

/// Linux `struct rtc_time` (36 bytes)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtcTime {
    pub tm_sec: i32,
    pub tm_min: i32,
    pub tm_hour: i32,
    pub tm_mday: i32,
    /// Months since January (0..=11)
    pub tm_mon: i32,
    /// Years since 1900
    pub tm_year: i32,
    /// Days since Sunday (0..=6)
    pub tm_wday: i32,
    /// Days since January 1 (0..=365)
    pub tm_yday: i32,
    pub tm_isdst: i32,
}

crate::pod!(
    RtcTime {
        tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst
    };
);

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month0: usize) -> i64 {
    const DAYS: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    DAYS[month0] + i64::from(month0 == 1 && is_leap(year))
}

/// O(1) Gregorian days since 1970-01-01 (Howard Hinnant's `days_from_civil`).
/// `month` is 1..=12 and `day` is 1..=31.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let m_adj = if month > 2 { month - 3 } else { month + 9 }; // [0, 11]
    let doy = (153 * m_adj + 2) / 5 + day - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// O(1) inverse of [`days_from_civil`]: returns `(year, month0 0..=11, day 1..=31)`.
fn civil_from_days(days: i64) -> (i64, usize, i64) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, (m - 1) as usize, d)
}

/// Convert Unix epoch seconds to [`RtcTime`] (Linux `rtc_time64_to_tm`).
pub fn unix_to_rtc_time(secs: i64) -> RtcTime {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let tm_hour = (rem / 3600) as i32;
    let tm_min = ((rem % 3600) / 60) as i32;
    let tm_sec = (rem % 60) as i32;
    // 1970-01-01 was a Thursday (4)
    let tm_wday = (days + 4).rem_euclid(7) as i32;

    let (year, month0, day) = civil_from_days(days);
    let tm_yday = (days - days_from_civil(year, 1, 1)) as i32;

    RtcTime {
        tm_sec,
        tm_min,
        tm_hour,
        tm_mday: day as i32,
        tm_mon: month0 as i32,
        tm_year: (year - 1900) as i32,
        tm_wday,
        tm_yday,
        tm_isdst: 0,
    }
}

/// Validate a Gregorian civil date/time (year `1970..=9999`, month `1..=12`,
/// day `1..=days_in_month`, hour `0..=23`, min `0..=59`, sec `0..=59`) and
/// convert to Unix epoch seconds in O(1).
pub fn ymd_hms_to_unix(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    min: i64,
    sec: i64,
) -> Result<i64, KernelError> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return Err(KernelError::InvalidArgument);
    }
    let md = days_in_month(year, (month - 1) as usize);
    if !(1..=md).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=59).contains(&sec)
    {
        return Err(KernelError::InvalidArgument);
    }

    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)
        .and_then(|s| s.checked_add(hour * 3600))
        .and_then(|s| s.checked_add(min * 60))
        .and_then(|s| s.checked_add(sec))
        .ok_or(KernelError::InvalidArgument)
}

/// Validate [`RtcTime`] and convert to Unix epoch seconds in O(1) (Linux
/// `rtc_valid_tm` + `rtc_tm_to_time64`).
pub fn rtc_time_to_unix(tm: &RtcTime) -> Result<i64, KernelError> {
    ymd_hms_to_unix(
        i64::from(tm.tm_year) + 1900,
        i64::from(tm.tm_mon) + 1,
        i64::from(tm.tm_mday),
        i64::from(tm.tm_hour),
        i64::from(tm.tm_min),
        i64::from(tm.tm_sec),
    )
}

/// Hardware operations implemented by an RTC driver (e.g. PL031, CMOS RTC).
pub trait RtcOps: Send + Sync {
    /// Read current wall-clock time as Unix epoch seconds.
    fn read_time(&self) -> Result<i64, KernelError>;

    /// Set wall-clock time to Unix epoch seconds (default: unsupported).
    fn set_time(&self, _secs: i64) -> Result<(), KernelError> {
        Err(KernelError::OperationNotSupported)
    }
}

struct RtcClassOps;

impl ClassOps for RtcClassOps {
    fn devnode(&self, dev: &Device) -> Option<DevNode> {
        rtc_devnode(dev)
    }
}

/// `/sys/class/rtc` (Linux `rtc_class`).
static RTC_CLASS: Once<ClassReg> = Once::new();

fn rtc_class() -> &'static Arc<Class> {
    RTC_CLASS.get().expect("rtc_init").class()
}

fn rtc_devnode(dev: &Device) -> Option<DevNode> {
    Some(DevNode {
        name: String::from(dev.name().as_ref()),
        mode: 0o600,
    })
}

/// Initialize `/sys/class/rtc` (Linux `rtc_init`).
pub fn rtc_init() {
    RTC_CLASS.call_once(|| {
        Class::register(
            "rtc",
            crate::util::kalloc::box_nofail(RtcClassOps),
            false,
            None,
        )
        .expect("rtc class")
    });
}

static RTC_INDEX: Ida = Ida::new();
const RTC_MAX_DEVS: u32 = 16;

struct RtcIndex(u32);

impl RtcIndex {
    fn alloc() -> Result<Self, KernelError> {
        let id = RTC_INDEX.alloc();
        if id >= RTC_MAX_DEVS {
            RTC_INDEX.free(id);
            return Err(KernelError::NoSpace);
        }
        Ok(Self(id))
    }
}

impl Drop for RtcIndex {
    fn drop(&mut self) {
        RTC_INDEX.free(self.0);
    }
}

struct RtcData {
    id: u32,
    display_name: String,
    ops: Arc<dyn RtcOps>,
}

struct RtcCharDev {
    ops: Arc<dyn RtcOps>,
}

impl CharDevice for RtcCharDev {
    fn name(&self) -> &str {
        "rtc"
    }

    fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn write(&self, _file: &File, _from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn ioctl(&self, _file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        match cmd {
            ioc::RTC_RD_TIME => {
                let secs = self.ops.read_time()?;
                ioctl_read(arg, || Ok(unix_to_rtc_time(secs)))
            }
            ioc::RTC_SET_TIME => {
                if !crate::task::capable(crate::task::CAP_SYS_TIME) {
                    return Err(KernelError::PermissionDenied);
                }
                ioctl_write::<RtcTime>(arg, |tm| {
                    let secs = rtc_time_to_unix(&tm)?;
                    self.ops.set_time(secs)
                })
            }
            _ => Err(KernelError::NotTty),
        }
    }
}

fn rtc_attrs(dev: &Arc<Device>) -> Result<(), KernelError> {
    let data = dev.data_arc::<RtcData>().ok_or(KernelError::NoDevice)?;
    let dname = data.display_name.clone();
    dev.create_file(
        b"name",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{dname}");
        }),
    )?;
    let hctosys = u8::from(data.id == 0);
    dev.create_file(
        b"hctosys",
        0o444,
        kernfs::show(move |o| {
            let _ = writeln!(o, "{hctosys}");
        }),
    )?;
    let ops = data.ops.clone();
    dev.create_file(
        b"date",
        0o444,
        kernfs::show(move |o| {
            if let Ok(secs) = ops.read_time() {
                let tm = unix_to_rtc_time(secs);
                let _ = writeln!(
                    o,
                    "{:04}-{:02}-{:02}",
                    tm.tm_year + 1900,
                    tm.tm_mon + 1,
                    tm.tm_mday
                );
            }
        }),
    )?;
    let ops = data.ops.clone();
    dev.create_file(
        b"time",
        0o444,
        kernfs::show(move |o| {
            if let Ok(secs) = ops.read_time() {
                let tm = unix_to_rtc_time(secs);
                let _ = writeln!(o, "{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec);
            }
        }),
    )?;
    let ops = data.ops.clone();
    dev.create_file(
        b"since_epoch",
        0o444,
        kernfs::show(move |o| {
            if let Ok(secs) = ops.read_time() {
                let _ = writeln!(o, "{secs}");
            }
        }),
    )?;
    Ok(())
}

/// Handle returned by [`rtc_device_register`]; unregisters the RTC device on
/// [`remove`](Self::remove).
pub struct RtcDevice {
    _index: RtcIndex,
    devt: DevId,
    cls_dev: Arc<Device>,
}

impl RtcDevice {
    pub fn remove(&self) {
        self.cls_dev.del();
        unregister_chardev(self.devt);
    }
}

/// Register an RTC device as `/sys/class/rtc/rtcN` and `/dev/rtcN` (Linux
/// `devm_rtc_register_device`).
pub fn rtc_device_register(
    parent: &Arc<Device>,
    drv_name: &str,
    ops: Arc<dyn RtcOps>,
) -> Result<RtcDevice, KernelError> {
    let index = RtcIndex::alloc()?;
    let id = index.0;
    let devt = DevId::new(chr_major::RTC, id as u16);
    let dev_name = format!("rtc{id}");
    let display_name = format!("{drv_name} {}", parent.name());

    let cdev = try_arc(RtcCharDev { ops: ops.clone() })?;
    let data = try_arc(RtcData {
        id,
        display_name,
        ops,
    })?;
    register_chardev(devt, cdev)?;

    let cls_dev = match device_create(DeviceInfo {
        name: dev_name,
        parent: Some(parent),
        class: Some(rtc_class().clone()),
        devt: Some(devt),
        data: Some(data),
        attrs: Some(rtc_attrs),
        ..Default::default()
    }) {
        Ok(d) => d,
        Err(e) => {
            unregister_chardev(devt);
            return Err(e);
        }
    };

    Ok(RtcDevice {
        _index: index,
        devt,
        cls_dev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtc_time_conversions_and_abi() {
        assert_eq!(core::mem::size_of::<RtcTime>(), 36);
        assert_eq!(ioc::RTC_RD_TIME.size(), 36);
        assert_eq!(ioc::RTC_SET_TIME.size(), 36);
        assert_eq!(ioc::RTC_RD_TIME.raw(), 0x8024_7009);
        assert_eq!(ioc::RTC_SET_TIME.raw(), 0x4024_700a);

        let epoch = unix_to_rtc_time(0);
        assert_eq!(
            (epoch.tm_year, epoch.tm_mon, epoch.tm_mday, epoch.tm_wday),
            (70, 0, 1, 4)
        );
        assert_eq!(rtc_time_to_unix(&epoch).unwrap(), 0);

        // 2024-02-29 12:34:56 UTC (leap day)
        let leap = 1_709_210_096i64;
        let tm = unix_to_rtc_time(leap);
        assert_eq!(
            (
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min,
                tm.tm_sec
            ),
            (2024, 2, 29, 12, 34, 56)
        );
        assert_eq!(rtc_time_to_unix(&tm).unwrap(), leap);

        // Invalid date (2025-02-29) rejected
        let mut bad = tm;
        bad.tm_year = 125;
        assert!(rtc_time_to_unix(&bad).is_err());

        // Extreme tm_year rejected in O(1) without overflow or hang
        let mut huge = tm;
        huge.tm_year = i32::MAX;
        assert!(rtc_time_to_unix(&huge).is_err());

        // Century / leap-year / max-year round-trips
        for &ts in &[
            951_782_400i64,     // 2000-02-29 00:00:00 UTC (divisible by 400: leap)
            4_107_542_400i64,   // 2100-03-01 00:00:00 UTC (2100 is not leap)
            253_402_300_799i64, // 9999-12-31 23:59:59 UTC
        ] {
            let t = unix_to_rtc_time(ts);
            assert_eq!(rtc_time_to_unix(&t).unwrap(), ts);
        }

        // Direct ymd_hms_to_unix validation and edge cases
        assert_eq!(ymd_hms_to_unix(1970, 1, 1, 0, 0, 0).unwrap(), 0);
        assert_eq!(ymd_hms_to_unix(2000, 3, 1, 0, 0, 0).unwrap(), 951_868_800);
        assert!(ymd_hms_to_unix(2026, 2, 28, 23, 59, 59).is_ok());
        assert!(ymd_hms_to_unix(2026, 2, 29, 0, 0, 0).is_err());
        assert!(ymd_hms_to_unix(2028, 2, 29, 0, 0, 0).is_ok());
        assert!(ymd_hms_to_unix(2026, 13, 1, 0, 0, 0).is_err());
        assert!(ymd_hms_to_unix(2026, 0, 1, 0, 0, 0).is_err());
        assert!(ymd_hms_to_unix(2026, 1, 32, 0, 0, 0).is_err());
        assert!(ymd_hms_to_unix(2026, 1, 1, 24, 0, 0).is_err());
    }
}
