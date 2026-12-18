//! Loadable SCSI Generic (`sg.ko`, Linux `drivers/scsi/sg.c`) character driver.
//!
//! Registers a class-interface hook with `scsi_mod.ko` (`hk_scsi_register_sg_ops`)
//! that creates `/dev/sgN` (character major 21), `/sys/class/scsi_generic/sgN`,
//! and a `generic` symlink on every `ScsiDevice` — both already-scanned devices
//! (retroactively on `modprobe sg`) and subsequently discovered devices.
//! Handles `SG_GET_TIMEOUT` / `SG_SET_TIMEOUT` locally and delegates `SG_IO` and
//! shared `SG_GET_*` ioctls to `hk_scsi_dev_ioctl` in `scsi_mod.ko`.

#![cfg_attr(not(test), no_std)]

#[cfg(not(test))]
extern crate alloc;

/// Local `sg` character device ioctl commands (Linux `include/scsi/sg.h`).
pub const SG_SET_TIMEOUT: u32 = 0x2201;
pub const SG_GET_TIMEOUT: u32 = 0x2202;

/// Default command timeout in `USER_HZ` (100 Hz) jiffies: 60 seconds.
pub const SG_DEFAULT_TIMEOUT_USER_HZ: i32 = 60 * 100;

#[cfg(not(test))]
mod ko {
    use alloc::boxed::Box;
    use alloc::format;
    use alloc::sync::Arc;
    use core::ffi::c_void;
    use core::sync::atomic::{AtomicI32, AtomicPtr, Ordering};

    use hk_mod::abi::HkFile;
    use hk_mod::chardev::{CharDevRegistration, major};
    use hk_mod::dev::{DeviceRef, device_args_named, device_create_raw};
    use hk_mod::drv_abi::{HkCharDevOps, HkDevice, HkIovDest, HkIovSource};
    use hk_mod::err::{EINVAL, ENODEV, ENOSPC, EOPNOTSUPP, ModResult, check};
    use hk_mod::sync::{Ida, ModuleOwner};
    use hk_mod::uaccess::ioctl_write;
    use hk_mod::{try_arc, try_box};

    use hk_scsi_abi::{
        HkScsiDev, HkScsiSgOps, hk_scsi_dev_accepts_io, hk_scsi_dev_get, hk_scsi_dev_ioctl,
        hk_scsi_dev_put, hk_scsi_generic_class, hk_scsi_register_sg_ops, hk_scsi_unregister_sg_ops,
    };

    use super::{SG_DEFAULT_TIMEOUT_USER_HZ, SG_GET_TIMEOUT, SG_SET_TIMEOUT};

    const SG_MAX_DEVS: u32 = 256;

    /// Owned handle to a `ScsiDevice` exported by `scsi_mod.ko`.
    struct ScsiDevHandle {
        raw: *mut HkScsiDev,
    }

    // SAFETY: `HkScsiDev` is an `Arc<ScsiDevice>` (`Send + Sync`) inside `scsi_mod.ko`.
    unsafe impl Send for ScsiDevHandle {}
    // SAFETY: same as Send.
    unsafe impl Sync for ScsiDevHandle {}

    impl ScsiDevHandle {
        /// Bump the refcount on a borrowed `*const HkScsiDev` into an owned handle.
        ///
        /// # Safety
        /// `raw` must be a valid live `*const HkScsiDev`.
        unsafe fn from_borrowed(raw: *const HkScsiDev) -> Option<Self> {
            if raw.is_null() {
                return None;
            }
            // SAFETY: caller contract.
            let owned = unsafe { hk_scsi_dev_get(raw) };
            (!owned.is_null()).then_some(Self { raw: owned })
        }

        fn as_ptr(&self) -> *const HkScsiDev {
            self.raw.cast_const()
        }

        fn accepts_io(&self) -> bool {
            // SAFETY: `self.raw` is a live owned handle.
            unsafe { hk_scsi_dev_accepts_io(self.raw) }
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

    struct SgIndex {
        ida: Arc<Ida>,
        id: u32,
    }

    impl SgIndex {
        fn alloc(ida: &Arc<Ida>) -> ModResult<Self> {
            let id = ida.alloc();
            if id >= SG_MAX_DEVS {
                ida.free(id);
                return Err(ENOSPC);
            }
            Ok(Self {
                ida: ida.clone(),
                id,
            })
        }
    }

    impl Drop for SgIndex {
        fn drop(&mut self) {
            self.ida.free(self.id);
        }
    }

    struct SgCharState {
        sdev: ScsiDevHandle,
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

    /// # Safety
    /// Invoked by kernel chardev VFS on `ioctl(/dev/sgN, cmd, arg)`.
    unsafe extern "C" fn sg_ioctl(
        ctx: *mut c_void,
        _file: *const HkFile,
        cmd: u32,
        arg: u64,
        ret_out: *mut i64,
    ) -> i32 {
        // SAFETY: `ctx` is a live `SgCharState` owned by the registered `ModCharDev`.
        let st = unsafe { &*ctx.cast::<SgCharState>() };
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
            // SAFETY: `st.sdev` and `ret_out` are valid.
            _ => unsafe { hk_scsi_dev_ioctl(st.sdev.as_ptr(), cmd, arg, ret_out) },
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

    struct SgDrvCtx {
        ida: Arc<Ida>,
        owner: ModuleOwner,
    }

    struct SgAttachment {
        // `_cdev` MUST precede `_index` so `hk_unregister_chardev(21, minor)` runs
        // before the minor number is returned to `drv.ida`.
        _cdev: CharDevRegistration,
        _index: SgIndex,
        cls_dev: DeviceRef,
        gendev: Option<DeviceRef>,
    }

    /// # Safety
    /// Invoked by `scsi_mod` for every live or newly discovered `ScsiDevice`.
    unsafe extern "C" fn sg_attach(
        ctx: *mut c_void,
        sdev: *const HkScsiDev,
        gendev: *const HkDevice,
        sg_out: *mut *mut c_void,
    ) -> i32 {
        if ctx.is_null() || sdev.is_null() || sg_out.is_null() {
            return EINVAL;
        }
        // SAFETY: `ctx` is the live `SgDrvCtx` stored in `SG_CTX`.
        let drv = unsafe { &*ctx.cast::<SgDrvCtx>() };
        match sg_attach_inner(drv, sdev, gendev) {
            Ok(att) => {
                // SAFETY: `sg_out` is writable.
                unsafe { *sg_out = Box::into_raw(att).cast::<c_void>() };
                0
            }
            Err(e) => e,
        }
    }

    #[inline(never)]
    fn sg_attach_inner(
        drv: &SgDrvCtx,
        sdev: *const HkScsiDev,
        gendev: *const HkDevice,
    ) -> ModResult<Box<SgAttachment>> {
        // SAFETY: `sdev` is live for the duration of `sg_attach`.
        let sdev_handle = unsafe { ScsiDevHandle::from_borrowed(sdev) }.ok_or(ENODEV)?;
        // SAFETY: `gendev` is null or live for the duration of `sg_attach`.
        let parent = unsafe { DeviceRef::from_borrowed_raw(gendev) };
        let index = SgIndex::alloc(&drv.ida)?;
        let minor = index.id as u16;
        let name = format!("sg{}", index.id);

        let cstate = try_box(SgCharState {
            sdev: sdev_handle,
            timeout_user_hz: AtomicI32::new(SG_DEFAULT_TIMEOUT_USER_HZ),
        })?;
        let cstate_raw = Box::into_raw(cstate).cast::<c_void>();
        let cops = HkCharDevOps {
            ctx: cstate_raw,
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
        // SAFETY: `cops` callbacks live until `sg_char_drop`; `drv.owner` pins `sg.ko`
        // while any `/dev/sgN` fd is open.
        let cdev = unsafe {
            CharDevRegistration::register_raw(
                major::SCSI_GENERIC,
                minor,
                &name,
                Some(&drv.owner),
                cops,
            )
        }?;

        // SAFETY: `hk_scsi_generic_class` returns the live class owned by `scsi_mod.ko`.
        let sg_class = unsafe { hk_scsi_generic_class() };
        if sg_class.is_null() {
            return Err(ENODEV);
        }
        let mut cargs = device_args_named(&name);
        cargs.parent = parent.as_ref().map_or(core::ptr::null(), DeviceRef::as_ptr);
        cargs.class = sg_class;
        cargs.major = major::SCSI_GENERIC;
        cargs.minor = minor;
        cargs.has_devt = true;
        // SAFETY: all pointers in `cargs` are valid.
        let cls_dev = unsafe { device_create_raw(cargs) }?;

        if let Some(ref gd) = parent {
            let _ = gd.create_link("generic", &cls_dev);
        }

        match try_box(SgAttachment {
            _index: index,
            _cdev: cdev,
            cls_dev: cls_dev.clone(),
            gendev: parent.clone(),
        }) {
            Ok(att) => Ok(att),
            Err(e) => {
                if let Some(ref gd) = parent {
                    gd.remove_child("generic");
                }
                cls_dev.del();
                Err(e)
            }
        }
    }

    /// # Safety
    /// Invoked once per attached `SgAttachment` on device teardown or `rmmod sg`.
    unsafe extern "C" fn sg_detach(sg_handle: *mut c_void) {
        if !sg_handle.is_null() {
            // SAFETY: `sg_handle` came from `Box::into_raw(try_box(SgAttachment))`.
            let att = unsafe { Box::from_raw(sg_handle.cast::<SgAttachment>()) };
            if let Some(ref gd) = att.gendev {
                gd.remove_child("generic");
            }
            att.cls_dev.del();
            // Dropping `att` drops `_cdev` (`hk_unregister_chardev`) and `_index`.
        }
    }

    static SG_CTX: AtomicPtr<SgDrvCtx> = AtomicPtr::new(core::ptr::null_mut());

    extern "C" fn sg_init() -> i32 {
        let init = || -> ModResult<()> {
            let owner = ModuleOwner::capture();
            let ida = try_arc(Ida::try_new()?)?;
            let ctx = Box::into_raw(try_box(SgDrvCtx { ida, owner })?);
            SG_CTX.store(ctx, Ordering::Release);
            let ops = HkScsiSgOps {
                ctx: ctx.cast::<c_void>(),
                attach: sg_attach,
                detach: sg_detach,
            };
            // SAFETY: `ops` callbacks and `ctx` remain valid until `sg_exit`.
            let rc = unsafe { hk_scsi_register_sg_ops(&raw const ops) };
            if rc != 0 {
                let p = SG_CTX.swap(core::ptr::null_mut(), Ordering::AcqRel);
                if !p.is_null() {
                    // SAFETY: registration failed; reclaim `ctx`.
                    unsafe { drop(Box::from_raw(p)) };
                }
                return check(rc);
            }
            Ok(())
        };
        match init() {
            Ok(()) => 0,
            Err(e) => e,
        }
    }

    extern "C" fn sg_exit() {
        // Detach all live `/dev/sgN` attachments BEFORE freeing `SG_CTX`.
        // SAFETY: `sg_init` succeeded; no open `/dev/sgN` fds exist (pinned by `owner`).
        unsafe { hk_scsi_unregister_sg_ops() };
        let p = SG_CTX.swap(core::ptr::null_mut(), Ordering::AcqRel);
        if !p.is_null() {
            // SAFETY: `p` came from `Box::into_raw` in `sg_init`.
            unsafe { drop(Box::from_raw(p)) };
        }
        hk_mod::printkln!("sg: unloaded");
    }

    hk_mod::define_module! {
        name: "sg",
        license: "MIT",
        description: "SCSI generic (/dev/sgN) character driver",
        alias: "char-major-21-*",
        init: sg_init,
        exit: Some(sg_exit),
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
