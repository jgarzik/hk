//! Real-Time Clock (RTC) Subsystem (Linux `drivers/rtc/class.c`, `dev.c`, `sysfs.c`)
//!
//! Exposes `/sys/class/rtc/rtcN` (`name`, `date`, `time`, `since_epoch`,
//! `hctosys`) and `/dev/rtcN` (char major 254) supporting `RTC_RD_TIME`
//! (`0x80247009`) and `RTC_SET_TIME` (`0x4024700a`).

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::fmt::Write;

use crate::base::{Class, DevNode, Device, DeviceInfo, device_create};
use crate::fs::File;
use crate::fs::chardev::{
    CharDevice, DevId, major as chr_major, register_chardev, unregister_chardev,
};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::fs::kernfs;
use crate::uaccess::{ioctl_read, ioctl_write};
use crate::util::error::KernelError;
use crate::util::ida::Ida;
use crate::util::kalloc::try_arc;

/// Linux `include/uapi/linux/rtc.h` ioctl numbers
pub mod ioc {
    /// `_IOR('p', 0x09, struct rtc_time)`
    pub const RTC_RD_TIME: u32 = 0x8024_7009;
    /// `_IOW('p', 0x0a, struct rtc_time)`
    pub const RTC_SET_TIME: u32 = 0x4024_700a;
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

/// Convert Unix epoch seconds to [`RtcTime`] (Linux `rtc_time64_to_tm`).
pub fn unix_to_rtc_time(secs: i64) -> RtcTime {
    let mut days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let tm_hour = (rem / 3600) as i32;
    let tm_min = ((rem % 3600) / 60) as i32;
    let tm_sec = (rem % 60) as i32;
    // 1970-01-01 was a Thursday (4)
    let tm_wday = (days + 4).rem_euclid(7) as i32;

    let mut year = 1970i64;
    if days >= 0 {
        loop {
            let yd = if is_leap(year) { 366 } else { 365 };
            if days < yd {
                break;
            }
            days -= yd;
            year += 1;
        }
    } else {
        while days < 0 {
            year -= 1;
            let yd = if is_leap(year) { 366 } else { 365 };
            days += yd;
        }
    }

    let tm_yday = days as i32;
    let mut month0 = 0usize;
    while month0 < 12 {
        let md = days_in_month(year, month0);
        if days < md {
            break;
        }
        days -= md;
        month0 += 1;
    }

    RtcTime {
        tm_sec,
        tm_min,
        tm_hour,
        tm_mday: (days + 1) as i32,
        tm_mon: month0 as i32,
        tm_year: (year - 1900) as i32,
        tm_wday,
        tm_yday,
        tm_isdst: 0,
    }
}

/// Validate [`RtcTime`] and convert to Unix epoch seconds (Linux
/// `rtc_valid_tm` + `rtc_tm_to_time64`).
pub fn rtc_time_to_unix(tm: &RtcTime) -> Result<i64, KernelError> {
    let year = i64::from(tm.tm_year) + 1900;
    if year < 1970 || !(0..=11).contains(&tm.tm_mon) {
        return Err(KernelError::InvalidArgument);
    }
    let md = days_in_month(year, tm.tm_mon as usize);
    if !(1..=md).contains(&i64::from(tm.tm_mday))
        || !(0..=23).contains(&tm.tm_hour)
        || !(0..=59).contains(&tm.tm_min)
        || !(0..=59).contains(&tm.tm_sec)
    {
        return Err(KernelError::InvalidArgument);
    }

    let mut days = 0i64;
    for y in 1970..year {
        days += if is_leap(y) { 366 } else { 365 };
    }
    for m in 0..(tm.tm_mon as usize) {
        days += days_in_month(year, m);
    }
    days += i64::from(tm.tm_mday) - 1;
    Ok(days * 86_400
        + i64::from(tm.tm_hour) * 3600
        + i64::from(tm.tm_min) * 60
        + i64::from(tm.tm_sec))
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

/// `/sys/class/rtc` (Linux `rtc_class`).
pub static RTC_CLASS: Class = Class::new("rtc", Some(rtc_devnode));

fn rtc_devnode(dev: &Device) -> Option<DevNode> {
    Some(DevNode {
        name: String::from(dev.name().as_ref()),
        mode: 0o600,
    })
}

/// Initialize `/sys/class/rtc` (Linux `rtc_init`).
pub fn rtc_init() {
    RTC_CLASS.register();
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
    dev_name: String,
    ops: Arc<dyn RtcOps>,
}

impl CharDevice for RtcCharDev {
    fn name(&self) -> &str {
        &self.dev_name
    }

    fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn write(&self, _file: &File, _from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Err(KernelError::OperationNotSupported)
    }

    fn ioctl(&self, _file: &File, cmd: u32, arg: u64) -> Result<i64, KernelError> {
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

    let cdev = try_arc(RtcCharDev {
        dev_name: dev_name.clone(),
        ops: ops.clone(),
    })?;
    register_chardev(devt, cdev)?;

    let data = try_arc(RtcData {
        id,
        display_name,
        ops,
    })?;
    let cls_dev = match device_create(DeviceInfo {
        name: dev_name,
        parent: Some(parent),
        class: Some(&RTC_CLASS),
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
        assert_eq!((ioc::RTC_RD_TIME >> 16) & 0x3FFF, 36);
        assert_eq!((ioc::RTC_SET_TIME >> 16) & 0x3FFF, 36);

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
    }
}
