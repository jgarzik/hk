//! Direct Rendering Manager (DRM) Subsystem
//!
//! This module implements a minimal DRM/KMS subsystem for Linux userland ABI
//! compatibility. It provides the infrastructure for graphics drivers to expose
//! display hardware to userspace via /dev/dri/cardX.
//!
//! ## Architecture
//!
//! ```text
//! Firmware (GRUB/DTB) → FramebufferInfo → fbcon / simple-framebuffer platform device
//!                                               ↓
//! Userspace (libdrm) → /dev/dri/cardX ← loadable .ko DRM drivers (simpledrm, virtio_gpu)
//! ```
//!
//! ## Minimum ioctls for dumb buffer path
//!
//! - DRM_IOCTL_VERSION
//! - DRM_IOCTL_GET_CAP
//! - DRM_IOCTL_MODE_GETRESOURCES
//! - DRM_IOCTL_MODE_GETCONNECTOR
//! - DRM_IOCTL_MODE_GETENCODER
//! - DRM_IOCTL_MODE_GETCRTC
//! - DRM_IOCTL_MODE_SETCRTC
//! - DRM_IOCTL_MODE_ADDFB
//! - DRM_IOCTL_MODE_RMFB
//! - DRM_IOCTL_MODE_DIRTYFB
//! - DRM_IOCTL_MODE_CREATE_DUMB
//! - DRM_IOCTL_MODE_MAP_DUMB
//! - DRM_IOCTL_MODE_DESTROY_DUMB

use crate::util::kmem::TryReserveExt;
extern crate alloc;

pub mod core;
pub mod earlyfb;
pub mod fb;
pub mod fbcon;
pub mod font;
pub mod ioctl;
pub mod mode;

pub use self::core::{
    DrmConfig, DrmCore, DrmFbInfo, DrmOps, DrmPlaneUpdate, DrmRect, DrmRegistration, DrmSgEntry,
    register_drm_device,
};

use self::fb::{FramebufferInfo, get_boot_framebuffer};

use crate::base::{Class, ClassOps, ClassReg, DevNode, Device, DeviceInfo, device_create};
use crate::fs::File;
use crate::fs::chardev::{CharDevice, DevId};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::sync::RwSem;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use ::core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// DRM major device number (Linux convention)
const DRM_MAJOR: u16 = 226;

/// Monotonic per-open DRM file identifier (`0` is reserved for kernel/boot objects).
static NEXT_DRM_FILE_ID: AtomicU64 = AtomicU64::new(1);

/// Per-open-file binding to a specific [`DrmCharDevice`] instance (Linux `drm_file`).
///
/// Stored in `File::private` so `ioctl`, `mmap`, and `Drop` (per-file resource
/// release + `lastclose`) always target the exact card instance and client file
/// that was opened, even if that card unregisters and a new card reuses its minor.
struct DrmFile {
    file_id: u64,
    driver: Arc<DrmCore>,
    open_count: Arc<AtomicUsize>,
    armed: AtomicBool,
}

impl Drop for DrmFile {
    fn drop(&mut self) {
        if self.armed.load(Ordering::Acquire) {
            self.driver.file_close(self.file_id);
            if self.open_count.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.driver.lastclose();
            }
        }
    }
}

/// DRM character device wrapper
///
/// Implements CharDevice for a [`DrmCore`] instance, providing ioctl dispatch.
struct DrmCharDevice {
    /// The underlying DRM core device
    driver: Arc<DrmCore>,
    /// Device minor number
    minor: u32,
    /// Active open file count shared with [`DrmFile`] so `lastclose()` fires
    /// only when the last fd opened on THIS card instance closes.
    open_count: Arc<AtomicUsize>,
    /// Sysfs `/sys/class/drm/cardN` and devtmpfs `/dev/dri/cardN` device.
    sysfs_dev: crate::sync::Mutex<Option<Arc<Device>>>,
}

impl DrmCharDevice {
    /// Create a new DRM character device
    fn new(driver: Arc<DrmCore>, minor: u32) -> Result<Self, KernelError> {
        let open_count = try_arc(AtomicUsize::new(0))?;
        Ok(Self {
            driver,
            minor,
            open_count,
            sysfs_dev: crate::sync::Mutex::new(None),
        })
    }

    /// Resolve the `(driver, file_id)` bound to `file` during `open()`.
    fn bound_file(file: &File) -> Option<(&DrmCore, u64)> {
        file.private_ref::<DrmFile>()
            .map(|h| (h.driver.as_ref(), h.file_id))
    }
}

impl CharDevice for DrmCharDevice {
    fn open(&self, file: &File) -> Result<(), KernelError> {
        let file_id = NEXT_DRM_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let handle = try_arc(DrmFile {
            file_id,
            driver: Arc::clone(&self.driver),
            open_count: Arc::clone(&self.open_count),
            armed: AtomicBool::new(false),
        })
        .map_err(|_| KernelError::OutOfMemory)?;
        let mut installed = false;
        file.private.call_once(|| {
            self.open_count.fetch_add(1, Ordering::AcqRel);
            handle.armed.store(true, Ordering::Release);
            installed = true;
            handle as Arc<dyn ::core::any::Any + Send + Sync>
        });
        if !installed {
            return Err(KernelError::Busy);
        }
        Ok(())
    }

    fn release(&self, _file: &File) {
        // `DrmFile::drop` handles per-file resource release, `open_count`,
        // and `lastclose()` deterministically on `File::drop`.
    }

    /// drm_fops has drm_poll
    fn can_poll(&self) -> bool {
        true
    }

    fn mmap(
        &self,
        file: &File,
        req: &crate::fs::MmapReq,
    ) -> Result<crate::fs::MmapSpec, KernelError> {
        let (drv, fid) = Self::bound_file(file).ok_or(KernelError::NoDeviceOrAddress)?;
        drv.mmap(fid, req)
    }

    fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        // DRM devices don't support read
        Err(KernelError::OperationNotSupported)
    }

    fn write(&self, _file: &File, _from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        // DRM devices don't support write
        Err(KernelError::OperationNotSupported)
    }

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let (drv, fid) = Self::bound_file(file).ok_or(KernelError::NoDeviceOrAddress)?;
        ioctl::dispatch_ioctl(drv, fid, cmd.raw(), arg)
    }

    /// Readable only with a DRM event queued (Linux drm_poll); no
    /// driver queues one
    fn poll(&self, _file: &File, _pt: Option<&mut crate::io::poll::PollTable<'_>>) -> u16 {
        0
    }
}

fn drm_devnode(d: &Device) -> Option<DevNode> {
    let _ = d.devt?;
    Some(DevNode {
        name: format!("dri/{}", &*d.name()),
        mode: 0o660,
    })
}

struct DrmClassOps;

impl ClassOps for DrmClassOps {
    fn devnode(&self, d: &Arc<Device>) -> Option<DevNode> {
        drm_devnode(d)
    }
}

/// `/sys/class/drm` class creating `/dev/dri/cardN` nodes.
static DRM_CLASS: spin::Once<ClassReg> = spin::Once::new();

fn drm_class() -> &'static Arc<Class> {
    DRM_CLASS.get().expect("gfx::init").class()
}

/// Global DRM device registry (thread-only sleeping lock)
static DRM_DEVICES: RwSem<Vec<Arc<DrmCharDevice>>> = RwSem::new(Vec::new());

/// Register a DRM character device
///
/// Allocates the lowest unused DRM minor, creates character device
/// `/dev/dri/cardN` (`226:N`), and returns the minor number.
pub(crate) fn register_drm_chardev(driver: Arc<DrmCore>) -> Result<u32, KernelError> {
    let mut devs = DRM_DEVICES.write();
    let minor = (0u32..u32::from(u16::MAX))
        .find(|&m| !devs.iter().any(|d| d.minor == m))
        .ok_or(KernelError::OutOfMemory)?;

    let chardev = try_arc(DrmCharDevice::new(driver, minor)?)?;
    let dev_id = DevId::new(DRM_MAJOR, minor);

    devs.ktry_reserve(1)?;
    // Register with character device subsystem
    crate::fs::chardev::register_chardev(dev_id, chardev.clone())?;

    // Create `/sys/class/drm/cardN` and devtmpfs `/dev/dri/cardN` node.
    let card_name = format!("card{}", minor);
    let sys_dev = match device_create(DeviceInfo {
        class: Some(drm_class().clone()),
        devt: Some(dev_id),
        ..DeviceInfo::named(&card_name)
    }) {
        Ok(d) => d,
        Err(e) => {
            crate::fs::chardev::unregister_chardev(dev_id);
            return Err(e);
        }
    };
    *chardev.sysfs_dev.lock() = Some(sys_dev);

    // Add to our registry
    let drv_name = chardev.driver.name();
    devs.push(chardev.clone());
    drop(devs);

    crate::printkln!("drm: registered {} (card{})", drv_name, minor);

    Ok(minor)
}

/// Unregister a DRM character device by minor number, removing `/dev/dri/cardN` and chardev entry.
pub(crate) fn unregister_drm_chardev(minor: u32) {
    // Keep `minor` reserved in `DRM_DEVICES` until chardev + sysfs/devtmpfs
    // teardown complete so a concurrent `register_drm_chardev` cannot reuse it early.
    let target = {
        let devs = DRM_DEVICES.read();
        devs.iter().find(|d| d.minor == minor).cloned()
    };
    let dev_id = DevId::new(DRM_MAJOR, minor);
    crate::fs::chardev::unregister_chardev(dev_id);
    if let Some(ch) = target {
        let sys_dev = ch.sysfs_dev.lock().take();
        if let Some(d) = sys_dev {
            d.del();
        }
        let mut devs = DRM_DEVICES.write();
        if let Some(idx) = devs.iter().position(|d| Arc::ptr_eq(d, &ch)) {
            devs.remove(idx);
        }
        drop(devs);
        crate::printkln!("drm: unregistered card{}", minor);
    }
}

/// Publish the `simple-framebuffer` platform device with a `modalias` sysfs
/// attribute (`platform:simple-framebuffer`) so userspace coldplug / `udev`
/// autoloads `simpledrm.ko` when firmware provided a linear framebuffer.
fn register_simple_framebuffer_device(fb: &FramebufferInfo) {
    use crate::base::platform::{PlatformDevice, platform_device_register};
    use crate::fs::filesystems::kernfs;
    use ::core::fmt::Write as _;

    let Ok(dev) = platform_device_register(PlatformDevice {
        name: "simple-framebuffer",
        compatible: &[],
        base: Some(fb.phys_addr),
        irq: None,
    }) else {
        return;
    };
    let _ = dev.create_file(
        b"modalias",
        0o444,
        kernfs::show(|o| {
            let _ = writeln!(o, "platform:simple-framebuffer");
        }),
    );
}

/// Initialize the DRM subsystem
pub fn init() {
    DRM_CLASS.call_once(|| {
        Class::register(
            "drm",
            crate::util::kalloc::box_nofail(DrmClassOps),
            false,
            None,
        )
        .expect("drm class")
    });
    if let Some(fb) = get_boot_framebuffer() {
        register_simple_framebuffer_device(fb);
    }
    crate::printkln!("drm: subsystem initialized");
}
