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
//! - GFX_IOCTL_VERSION
//! - GFX_IOCTL_GET_CAP
//! - GFX_IOCTL_MODE_GETRESOURCES
//! - GFX_IOCTL_MODE_GETCONNECTOR
//! - GFX_IOCTL_MODE_GETENCODER
//! - GFX_IOCTL_MODE_GETCRTC
//! - GFX_IOCTL_MODE_SETCRTC
//! - GFX_IOCTL_MODE_ADDFB
//! - GFX_IOCTL_MODE_RMFB
//! - GFX_IOCTL_MODE_CREATE_DUMB
//! - GFX_IOCTL_MODE_MAP_DUMB
//! - GFX_IOCTL_MODE_DESTROY_DUMB

extern crate alloc;

pub mod core;
pub mod dumb;
pub mod earlyfb;
pub mod fb;
pub mod fbcon;
pub mod font;
pub mod ioctl;
pub mod mode;

pub use self::core::{DrmConfig, DrmCore, DrmRegistration, ScanoutOps, SgRun, register_drm_device};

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
pub const GFX_MAJOR: u16 = 226;

/// Monotonic per-open DRM file identifier (`0` is reserved for kernel/boot objects).
static NEXT_DRM_FILE_ID: AtomicU64 = AtomicU64::new(1);

/// Per-open-file binding to a specific [`GfxCharDevice`] instance (Linux `drm_file`).
///
/// Stored in `File::private` so `ioctl`, `mmap`, and `Drop` (per-file resource
/// release + `lastclose`) always target the exact card instance and client file
/// that was opened, even if that card unregisters and a new card reuses its minor.
struct GfxOpenFile {
    file_id: u64,
    driver: Arc<DrmCore>,
    open_count: Arc<AtomicUsize>,
    armed: AtomicBool,
}

impl Drop for GfxOpenFile {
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
pub struct GfxCharDevice {
    /// The underlying DRM core device
    driver: Arc<DrmCore>,
    /// Device minor number
    minor: u32,
    /// Active open file count shared with [`GfxOpenFile`] so `lastclose()` fires
    /// only when the last fd opened on THIS card instance closes.
    open_count: Arc<AtomicUsize>,
    /// Sysfs `/sys/class/drm/cardN` and devtmpfs `/dev/dri/cardN` device.
    sysfs_dev: crate::sync::Mutex<Option<Arc<Device>>>,
}

impl GfxCharDevice {
    /// Create a new DRM character device
    pub fn new(driver: Arc<DrmCore>, minor: u32) -> Result<Self, KernelError> {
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
        file.private_ref::<GfxOpenFile>()
            .map(|h| (h.driver.as_ref(), h.file_id))
    }
}

impl CharDevice for GfxCharDevice {
    fn open(&self, file: &File) -> Result<(), KernelError> {
        let file_id = NEXT_DRM_FILE_ID.fetch_add(1, Ordering::Relaxed);
        let handle = try_arc(GfxOpenFile {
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
        // `GfxOpenFile::drop` handles per-file resource release, `open_count`,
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
static GFX_DEVICES: RwSem<Vec<Arc<GfxCharDevice>>> = RwSem::new(Vec::new());

/// Register a DRM device
///
/// Allocates the lowest unused DRM minor, creates character device
/// `/dev/dri/cardN` (`226:N`), and returns the minor number.
pub fn register_gfx_device(driver: Arc<DrmCore>) -> Result<u32, KernelError> {
    let mut devs = GFX_DEVICES.write();
    let minor = (0u32..u32::from(u16::MAX))
        .find(|&m| !devs.iter().any(|d| d.minor == m))
        .ok_or(KernelError::OutOfMemory)?;

    let chardev = try_arc(GfxCharDevice::new(driver, minor)?)?;
    let dev_id = DevId::new(GFX_MAJOR, minor);

    devs.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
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

    crate::printkln!("gfx: registered {} (card{})", drv_name, minor);

    Ok(minor)
}

/// Unregister a DRM driver by minor number, removing `/dev/dri/cardN` and chardev entry.
pub fn unregister_gfx_device(minor: u32) {
    // Keep `minor` reserved in `GFX_DEVICES` until chardev + sysfs/devtmpfs
    // teardown complete so a concurrent `register_gfx_device` cannot reuse it early.
    let target = {
        let devs = GFX_DEVICES.read();
        devs.iter().find(|d| d.minor == minor).cloned()
    };
    let dev_id = DevId::new(GFX_MAJOR, minor);
    crate::fs::chardev::unregister_chardev(dev_id);
    if let Some(ch) = target {
        let sys_dev = ch.sysfs_dev.lock().take();
        if let Some(d) = sys_dev {
            d.del();
        }
        let mut devs = GFX_DEVICES.write();
        if let Some(idx) = devs.iter().position(|d| Arc::ptr_eq(d, &ch)) {
            devs.remove(idx);
        }
        drop(devs);
        crate::printkln!("gfx: unregistered card{}", minor);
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
    crate::printkln!("gfx: subsystem initialized");
}

// Framebuffer Types

/// Pixel format enumeration
///
/// Describes the byte order and bit layout of pixels in the framebuffer.
/// These match common firmware framebuffer formats from UEFI GOP and
/// device tree simple-framebuffer nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelFormat {
    /// 32-bit XRGB: 0x00RRGGBB (X ignored, then R, G, B)
    /// Most common format from UEFI GOP
    Xrgb8888,
    /// 32-bit XBGR: 0x00BBGGRR (X ignored, then B, G, R)
    Xbgr8888,
    /// 24-bit RGB888 (3 bytes per pixel in memory: B, G, R; common VBE mode)
    Rgb888,
    /// 16-bit RGB565: RRRRRGGGGGGBBBBB
    Rgb565,
}

impl PixelFormat {
    /// Get bytes per pixel for this format
    pub const fn bytes_per_pixel(&self) -> u32 {
        match self {
            PixelFormat::Xrgb8888 | PixelFormat::Xbgr8888 => 4,
            PixelFormat::Rgb888 => 3,
            PixelFormat::Rgb565 => 2,
        }
    }
}

/// Framebuffer information descriptor
///
/// Platform-agnostic representation of a firmware-provided framebuffer.
/// Can be populated from:
/// - Multiboot2 framebuffer tag (x86-64)
/// - Device tree simple-framebuffer node (aarch64)
#[derive(Debug, Clone, Copy)]
pub struct FramebufferInfo {
    /// Physical base address of framebuffer memory
    pub phys_addr: u64,
    /// Total size in bytes
    pub size: u64,
    /// Width in pixels
    pub width: u32,
    /// Height in pixels
    pub height: u32,
    /// Pitch (bytes per scanline)
    /// NOTE: Never assume pitch == width * bytes_per_pixel
    pub pitch: u32,
    /// Pixel format
    pub format: PixelFormat,
}

impl FramebufferInfo {
    /// Create a new framebuffer info descriptor
    pub const fn new(
        phys_addr: u64,
        size: u64,
        width: u32,
        height: u32,
        pitch: u32,
        format: PixelFormat,
    ) -> Self {
        Self {
            phys_addr,
            size,
            width,
            height,
            pitch,
            format,
        }
    }
}

/// Global boot framebuffer info
///
/// Set during early boot when parsing multiboot2 (x86-64) or device tree (aarch64).
/// Used by SimpleDRM and graphics console initialization.
pub static BOOT_FRAMEBUFFER: spin::Once<FramebufferInfo> = spin::Once::new();

/// Check if a boot framebuffer is available
#[cfg_attr(target_arch = "aarch64", expect(dead_code, reason = "x86-64 only"))]
pub fn has_boot_framebuffer() -> bool {
    BOOT_FRAMEBUFFER.get().is_some()
}

/// Get the boot framebuffer info if available
pub fn get_boot_framebuffer() -> Option<&'static FramebufferInfo> {
    BOOT_FRAMEBUFFER.get()
}

/// RGB color representation
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Color {
    pub const fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }

    /// Standard VGA colors
    pub const BLACK: Color = Color::new(0, 0, 0);
    pub const WHITE: Color = Color::new(255, 255, 255);

    /// Convert to pixel value for given format
    pub const fn to_pixel(self, format: PixelFormat) -> u32 {
        match format {
            PixelFormat::Xrgb8888 | PixelFormat::Rgb888 => {
                ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
            }
            PixelFormat::Xbgr8888 => {
                ((self.b as u32) << 16) | ((self.g as u32) << 8) | (self.r as u32)
            }
            PixelFormat::Rgb565 => {
                (((self.r as u32) >> 3) << 11)
                    | (((self.g as u32) >> 2) << 5)
                    | ((self.b as u32) >> 3)
            }
        }
    }
}
