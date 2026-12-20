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
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::sync::Arc;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicI32, Ordering};

    use hk_mod::abi::HkFile;
    use hk_mod::chardev::{CharDevRegistration, FileRef, O_ACCMODE, O_RDWR, major};
    use hk_mod::dev::{Class, DeviceRef, device_args_named, device_create_raw, device_name_raw};
    use hk_mod::drv_abi::{HkCharDevOps, HkClassOps, HkDevice, HkIovDest, HkIovSource};
    use hk_mod::err::{EINVAL, ENODEV, EOPNOTSUPP, ModResult};
    use hk_mod::sync::Ida;
    use hk_mod::uaccess::ioctl_write;
    use hk_mod::{try_arc, try_box};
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

    /// # Safety
    /// Invoked by kernel chardev VFS on `read(/dev/sgN)`.
    unsafe extern "C" fn sg_read(
        _ctx: *mut c_void,
        _file: *const HkFile,
        _dst: *mut HkIovDest,
        _has_pos: bool,
        _pos: u64,
        _read_out: *mut usize,
    ) -> i32 {
        EOPNOTSUPP
    }

    /// # Safety
    /// Invoked by kernel chardev VFS on `write(/dev/sgN)`.
    unsafe extern "C" fn sg_write(
        _ctx: *mut c_void,
        _file: *const HkFile,
        _src: *mut HkIovSource,
        _has_pos: bool,
        _pos: u64,
        _written_out: *mut usize,
    ) -> i32 {
        EOPNOTSUPP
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

    /// # Safety
    /// Invoked by kernel chardev VFS on `ioctl(/dev/sgN, cmd, arg)`.
    unsafe extern "C" fn sg_ioctl(
        ctx: *mut c_void,
        file: *const HkFile,
        cmd: u32,
        arg: u64,
        ret_out: *mut i64,
    ) -> i32 {
        // SAFETY: `ctx` is a live `SgCharState` owned by the registered `ModCharDev`.
        let st = unsafe { &*ctx.cast::<SgCharState>() };
        // SAFETY: the file is live during the call.
        let file = unsafe { FileRef::from_raw(file) };
        if !st.sdev.accepts_io() {
            return ENODEV;
        }
        match cmd {
            SG_GET_TIMEOUT => {
                // SAFETY: `ret_out` is writable.
                unsafe { *ret_out = i64::from(st.timeout_user_hz.load(Ordering::Acquire)) };
                0
            }
            SG_SET_TIMEOUT => match ioctl_write::<i32>(arg, |val| {
                if val < 0 {
                    return Err(EINVAL);
                }
                st.timeout_user_hz.store(val, Ordering::Release);
                Ok(())
            }) {
                Ok(v) => {
                    // SAFETY: `ret_out` is writable.
                    unsafe { *ret_out = v };
                    0
                }
                Err(e) => e,
            },
            _ => match scsi_ioctl(&st.sdev, filter(&st.sdev, &file), cmd, arg) {
                Ok(v) => {
                    // SAFETY: `ret_out` is writable.
                    unsafe { *ret_out = v };
                    0
                }
                Err(e) => e,
            },
        }
    }

    /// # Safety
    /// Invoked once when the last open fd and chardev registration for `/dev/sgN` drop.
    unsafe extern "C" fn sg_char_drop(ctx: *mut c_void) {
        if !ctx.is_null() {
            // SAFETY: `ctx` came from `Box::into_raw(try_box(SgCharState))`.
            unsafe { drop(Box::from_raw(ctx.cast::<SgCharState>())) };
        }
    }

    /// The driver: its class and the numbers in use
    pub(crate) struct Sg {
        class: Class,
        index: Arc<Ida>,
    }

    impl Sg {
        pub(crate) fn new() -> ModResult<Self> {
            let ops = HkClassOps {
                ctx: core::ptr::null_mut(),
                devnode: Some(sg_devnode),
                uevent: None,
                drop_ctx: None,
                is_block: false,
                _pad: [0; 7],
            };
            Ok(Self {
                // SAFETY: `sg_devnode` lives for the module's lifetime.
                class: unsafe { Class::register_raw("scsi_generic", Some(ops)) }?,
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

        let cstate = try_box(SgCharState {
            sdev: sdev.clone(),
            timeout_user_hz: AtomicI32::new(SG_DEFAULT_TIMEOUT_USER_HZ),
        })?;
        let cops = HkCharDevOps {
            ctx: Box::into_raw(cstate).cast::<c_void>(),
            open: None,
            release: None,
            read: Some(sg_read),
            write: Some(sg_write),
            llseek: None,
            ioctl: Some(sg_ioctl),
            poll: None,
            drop_ctx: Some(sg_char_drop),
            can_poll: false,
            positional: false,
            _pad: [0; 6],
        };
        // SAFETY: `cops` callbacks live until `sg_char_drop`; the host's
        // owner pins its module, and so this one, while any fd is open.
        let cdev = unsafe {
            CharDevRegistration::register_raw(
                major::SCSI_GENERIC,
                minor,
                &name,
                Some(&sdev.host.owner),
                cops,
            )
        }?;

        let mut cargs = device_args_named(&name);
        cargs.parent = gendev.as_ptr();
        cargs.class = g.sg.class.as_ptr();
        cargs.major = major::SCSI_GENERIC;
        cargs.minor = minor;
        cargs.has_devt = true;
        // SAFETY: all pointers in `cargs` are valid.
        let cls_dev = unsafe { device_create_raw(cargs) }?;
        let _ = gendev.create_link("generic", &cls_dev);
        Ok(SgAttachment {
            _cdev: cdev,
            _index: index,
            cls_dev,
            gendev,
        })
    }

    /// # Safety
    /// Invoked by kernel `Class::devnode` for `scsi_generic` (`/dev/sgN`, mode `0o660`).
    unsafe extern "C" fn sg_devnode(
        _ctx: *mut c_void,
        dev: *const HkDevice,
        buf: *mut u8,
        cap: usize,
        len_out: *mut usize,
        mode_out: *mut u16,
    ) -> bool {
        // SAFETY: `dev` is live.
        let name = unsafe { device_name_raw(dev) };
        let bytes = name.as_bytes();
        let n = bytes.len().min(cap);
        if n > 0 && !buf.is_null() {
            // SAFETY: `buf` is writable for `cap` bytes.
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, n) };
        }
        // SAFETY: `len_out` and `mode_out` are writable.
        unsafe {
            *len_out = n;
            *mode_out = 0o660;
        }
        true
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
