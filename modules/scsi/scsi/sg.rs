//! The SCSI generic character devices (Linux `drivers/scsi/sg.c`)
//!
//! `/dev/sgN` (character major 21), `/sys/class/scsi_generic/sgN` and a
//! `generic` symlink for every SCSI device. `SG_GET_TIMEOUT` and
//! `SG_SET_TIMEOUT` are answered here, `SG_IO` and the other ioctls it has
//! in common with the disks in `ioctl.rs`.

/// Local `sg` character device ioctl commands (Linux `include/scsi/sg.h`).
pub const SG_SET_TIMEOUT: u32 = 0x2201;
pub const SG_GET_TIMEOUT: u32 = 0x2202;

/// Default command timeout in `USER_HZ` (100 Hz) jiffies: 60 seconds.
pub const SG_DEFAULT_TIMEOUT_USER_HZ: i32 = 60 * 100;

#[cfg(not(test))]
pub(crate) mod ko {
    use alloc::format;
    use alloc::string::String;
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicI32, Ordering};

    use hk_mod::chardev::{CharDevOps, CharDevRegistration, FileRef, O_ACCMODE, O_RDWR, major};
    use hk_mod::dev::{Class, ClassOps, DeviceBuilder, DeviceRef};
    use hk_mod::err::{EINVAL, ENODEV, ModResult};
    use hk_mod::sync::Ida;
    use hk_mod::try_arc;
    use hk_mod::uaccess::ioctl_write;
    use hk_scsi_abi::device_type;

    use super::{SG_DEFAULT_TIMEOUT_USER_HZ, SG_GET_TIMEOUT, SG_SET_TIMEOUT};
    use crate::device::ScsiDevice;
    use crate::ioctl::{Filter, scsi_ioctl};
    use crate::{Index, globals};

    const SG_MAX_DEVS: u32 = 256;

    struct SgCharState {
        sdev: Arc<ScsiDevice>,
        timeout_user_hz: AtomicI32,
    }

    /// What `file` may send: an open for reading and writing anything, as
    /// in Linux (sg_new_write's read_only, sg_allow_access), where the
    /// device node's mode is all that keeps users out
    fn filter(sdev: &ScsiDevice, file: &FileRef) -> Filter {
        if file.flags() & O_ACCMODE == O_RDWR || sdev.dev_type == device_type::SCANNER {
            Filter::Any
        } else {
            Filter::By(file.access())
        }
    }

    impl CharDevOps for SgCharState {
        type FileState = ();

        fn open(&self, _file: &FileRef) -> ModResult<()> {
            Ok(())
        }

        fn ioctl(&self, file: &FileRef, _state: &(), cmd: u32, arg: u64) -> ModResult<i64> {
            if !self.sdev.accepts_io() {
                return Err(ENODEV);
            }
            match cmd {
                SG_GET_TIMEOUT => Ok(i64::from(self.timeout_user_hz.load(Ordering::Acquire))),
                SG_SET_TIMEOUT => ioctl_write::<i32>(arg, |val| {
                    if val < 0 {
                        return Err(EINVAL);
                    }
                    self.timeout_user_hz.store(val, Ordering::Release);
                    Ok(())
                }),
                _ => scsi_ioctl(&self.sdev, filter(&self.sdev, file), cmd, arg),
            }
        }
    }

    struct SgClassOps;

    impl ClassOps for SgClassOps {
        fn devnode(&self, dev: &DeviceRef) -> Option<(String, u16)> {
            Some((dev.name(), 0o660))
        }
    }

    /// The driver: its class and the numbers in use
    pub(crate) struct Sg {
        class: Class,
        index: Arc<Ida>,
    }

    impl Sg {
        pub(crate) fn new(owner: Option<&hk_mod::sync::ModuleOwner>) -> ModResult<Self> {
            Ok(Self {
                class: Class::register("scsi_generic", owner, SgClassOps)?,
                index: try_arc(Ida::try_new()?)?,
            })
        }
    }

    /// What a SCSI device has here
    pub(crate) struct SgAttachment {
        // `_cdev` MUST precede `_index`, so the device number is
        // unregistered before its minor is free again
        _cdev: CharDevRegistration,
        _index: Index,
        cls_dev: DeviceRef,
        gendev: DeviceRef,
    }

    impl SgAttachment {
        pub(crate) fn detach(self) {
            self.gendev.remove_child("generic");
            self.cls_dev.del();
        }
    }

    /// Make `/dev/sgN` and its class device for `sdev`
    #[inline(never)]
    pub(crate) fn attach(sdev: &Arc<ScsiDevice>) -> ModResult<SgAttachment> {
        let g = globals().ok_or(ENODEV)?;
        let gendev = sdev.gendev().ok_or(ENODEV)?;
        let index = Index::alloc(&g.sg.index, SG_MAX_DEVS)?;
        let minor = index.id() as u16;
        let name = format!("sg{minor}");

        let cstate = SgCharState {
            sdev: sdev.clone(),
            timeout_user_hz: AtomicI32::new(SG_DEFAULT_TIMEOUT_USER_HZ),
        };
        let cdev = CharDevRegistration::register(
            major::SCSI_GENERIC,
            minor,
            &name,
            Some(&sdev.host.owner),
            cstate,
        )?;

        let cls_dev = DeviceBuilder::new(&name)
            .parent(&gendev)
            .class(&g.sg.class)
            .devt(major::SCSI_GENERIC, minor)
            .create()?;
        let _ = gendev.create_link("generic", &cls_dev);
        Ok(SgAttachment {
            _cdev: cdev,
            _index: index,
            cls_dev,
            gendev,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sg_constants() {
        assert_eq!(SG_SET_TIMEOUT, 0x2201);
        assert_eq!(SG_GET_TIMEOUT, 0x2202);
        assert_eq!(SG_DEFAULT_TIMEOUT_USER_HZ, 6000);
    }
}
