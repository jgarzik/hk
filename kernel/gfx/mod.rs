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

pub mod dumb;
pub mod earlyfb;
pub mod fb;
pub mod fbcon;
pub mod font;
pub mod ioctl;
pub mod mod_drm;
pub mod mode;

use crate::base::{Class, DevNode, Device, DeviceInfo, device_create};
use crate::fs::File;
use crate::fs::chardev::{CharDevice, DevId};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::sync::RwSem;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// DRM major device number (Linux convention)
pub const GFX_MAJOR: u16 = 226;

// Add DRI to chardev major module
pub mod gfx_major {
    /// DRI (Direct Rendering Infrastructure) major number
    pub const DRI: u16 = 226;
}

/// DRM driver error types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GfxError {
    /// Invalid argument
    InvalidArg,
    /// Resource not found
    NotFound,
    /// Out of memory
    NoMemory,
    /// Operation not supported
    NotSupported,
    /// Device busy
    Busy,
    /// Permission denied
    PermissionDenied,
    /// Invalid ioctl
    InvalidIoctl,
    /// No such connector/crtc/encoder/framebuffer
    NoSuchObject,
    /// Bad user pointer (EFAULT)
    Fault,
}

/// The errno of each (Linux drm_ioctl and the mode-object lookups)
impl From<GfxError> for KernelError {
    fn from(e: GfxError) -> Self {
        match e {
            GfxError::InvalidArg => KernelError::InvalidArgument,
            GfxError::NotFound | GfxError::NoSuchObject => KernelError::NotFound,
            GfxError::NoMemory => KernelError::OutOfMemory,
            GfxError::NotSupported => KernelError::OperationNotSupported,
            GfxError::Busy => KernelError::Busy,
            GfxError::PermissionDenied => KernelError::PermissionDenied,
            GfxError::InvalidIoctl => KernelError::NotTty,
            GfxError::Fault => KernelError::BadAddress,
        }
    }
}

/// DRM driver trait
///
/// Drivers implement this trait to provide hardware-specific functionality.
/// The core DRM subsystem handles ioctl dispatch and object management.
pub trait GfxDriver: Send + Sync {
    /// Driver name (e.g., "simpledrm", "virtio_gpu")
    fn name(&self) -> &str;

    /// Driver description
    fn desc(&self) -> &str;

    /// Driver version (major, minor, patchlevel)
    fn version(&self) -> (u32, u32, u32);

    /// Driver date string (e.g., "20231201")
    fn date(&self) -> &str;

    /// Get driver capabilities
    fn get_cap(&self, cap: u64) -> Result<u64, GfxError>;

    /// Get mode resources (connectors, crtcs, encoders, and framebuffers
    /// visible to `file_id`): a snapshot, as driver state may change under lock.
    fn get_resources(&self, file_id: u64) -> mode::GfxModeResources;

    /// Get connector info by ID (a snapshot)
    fn get_connector(&self, id: u32) -> Result<mode::GfxConnector, GfxError>;

    /// Get encoder info by ID (a snapshot)
    fn get_encoder(&self, id: u32) -> Result<mode::GfxEncoder, GfxError>;

    /// Get CRTC info by ID (a snapshot)
    fn get_crtc(&self, id: u32) -> Result<mode::GfxCrtc, GfxError>;

    /// Set CRTC mode and framebuffer
    #[allow(clippy::too_many_arguments)]
    fn set_crtc(
        &self,
        file_id: u64,
        crtc_id: u32,
        fb_id: u32,
        x: u32,
        y: u32,
        connectors: &[u32],
        mode: Option<&mode::GfxModeInfo>,
    ) -> Result<(), GfxError>;

    /// Add a framebuffer owned by `file_id`
    #[allow(clippy::too_many_arguments)]
    fn add_fb(
        &self,
        file_id: u64,
        width: u32,
        height: u32,
        pitch: u32,
        bpp: u32,
        depth: u32,
        handle: u32,
    ) -> Result<u32, GfxError>;

    /// Remove a framebuffer owned by `file_id`
    fn rm_fb(&self, file_id: u64, fb_id: u32) -> Result<(), GfxError>;

    /// Create a dumb buffer owned by `file_id`
    fn create_dumb(
        &self,
        file_id: u64,
        width: u32,
        height: u32,
        bpp: u32,
    ) -> Result<dumb::DumbBuffer, GfxError>;

    /// Map a dumb buffer owned by `file_id` (returns offset for mmap)
    fn map_dumb(&self, file_id: u64, handle: u32) -> Result<u64, GfxError>;

    /// Destroy a dumb buffer owned by `file_id`
    fn destroy_dumb(&self, file_id: u64, handle: u32) -> Result<(), GfxError>;

    /// True if framebuffer `fb_id` exists and is accessible to `file_id`.
    fn has_fb(&self, _file_id: u64, _fb_id: u32) -> bool {
        true
    }

    /// Flush dirty framebuffer regions (`DRM_IOCTL_MODE_DIRTYFB`; empty `clips` = full FB).
    fn dirty_fb(
        &self,
        _file_id: u64,
        _fb_id: u32,
        _clips: &[(u32, u32, u32, u32)],
    ) -> Result<(), GfxError> {
        Ok(())
    }

    /// True if dumb buffers are RAM-backed and mapped via `map_dumb_page` (`VM_MIXEDMAP`).
    fn maps_driver_pages(&self) -> bool {
        false
    }

    /// Validate byte `(offset, len)` passed to `mmap` on `/dev/dri/cardN` by `file_id`.
    fn validate_mmap_range(
        &self,
        _file_id: u64,
        _offset: u64,
        _len: u64,
    ) -> Result<(), KernelError> {
        Ok(())
    }

    /// Return the refcounted RAM frame PA for page `idx` of `file_id`'s dumb buffer at `offset`.
    fn map_dumb_page(&self, _file_id: u64, _offset: u64, _idx: u64) -> Option<u64> {
        None
    }

    /// Release all per-open resources (FBs, dumb buffers) owned by `file_id` on close.
    fn file_close(&self, _file_id: u64) {}

    /// Invoked on last open file close (`drm_lastclose` / fbcon restore hook).
    fn lastclose(&self) {}
}

/// Monotonic per-open DRM file identifier (`0` is reserved for kernel/boot objects).
static NEXT_DRM_FILE_ID: AtomicU64 = AtomicU64::new(1);

/// Per-open-file binding to a specific [`GfxCharDevice`] instance (Linux `drm_file`).
///
/// Stored in `File::private` so `ioctl`, `mmap`, and `Drop` (per-file resource
/// release + `lastclose`) always target the exact card instance and client file
/// that was opened, even if that card unregisters and a new card reuses its minor.
struct GfxOpenFile {
    file_id: u64,
    driver: Arc<dyn GfxDriver>,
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
/// Implements CharDevice for a DRM driver, providing ioctl dispatch.
pub struct GfxCharDevice {
    /// The underlying DRM driver
    driver: Arc<dyn GfxDriver>,
    /// Device minor number
    minor: u32,
    /// Device name (e.g., "card0")
    name: String,
    /// Active open file count shared with [`GfxOpenFile`] so `lastclose()` fires
    /// only when the last fd opened on THIS card instance closes.
    open_count: Arc<AtomicUsize>,
    /// Sysfs `/sys/class/drm/cardN` and devtmpfs `/dev/dri/cardN` device.
    sysfs_dev: crate::sync::Mutex<Option<Arc<Device>>>,
}

impl GfxCharDevice {
    /// Create a new DRM character device
    pub fn new(driver: Arc<dyn GfxDriver>, minor: u32) -> Result<Self, GfxError> {
        let open_count = try_arc(AtomicUsize::new(0)).map_err(|_| GfxError::NoMemory)?;
        Ok(Self {
            driver,
            minor,
            name: format!("card{}", minor),
            open_count,
            sysfs_dev: crate::sync::Mutex::new(None),
        })
    }

    /// Get the minor number
    pub fn minor(&self) -> u32 {
        self.minor
    }

    /// Resolve the `(driver, file_id)` bound to `file` during `open()`.
    fn bound_file(file: &File) -> Option<(&dyn GfxDriver, u64)> {
        file.private_ref::<GfxOpenFile>()
            .map(|h| (h.driver.as_ref(), h.file_id))
    }
}

impl CharDevice for GfxCharDevice {
    fn name(&self) -> &str {
        &self.name
    }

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
            handle as Arc<dyn core::any::Any + Send + Sync>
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

    fn mmap_ok(&self) -> bool {
        true
    }

    fn mmap_check(&self, file: &File, shared: bool) -> Result<(), KernelError> {
        let (drv, _) = Self::bound_file(file).ok_or(KernelError::NoDeviceOrAddress)?;
        if drv.maps_driver_pages() && !shared {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    fn maps_driver_pages(&self, file: &File) -> bool {
        Self::bound_file(file).is_some_and(|(drv, _)| drv.maps_driver_pages())
    }

    fn mmap_range(&self, file: &File, offset: u64, len: u64) -> Result<(), KernelError> {
        let (drv, fid) = Self::bound_file(file).ok_or(KernelError::NoDeviceOrAddress)?;
        drv.validate_mmap_range(fid, offset, len)
    }

    unsafe fn map_page(&self, file: &File, off: u64, idx: u64) -> Option<Result<u64, KernelError>> {
        let (drv, fid) = Self::bound_file(file)?;
        drv.map_dumb_page(fid, off, idx).map(Ok)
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
        ioctl::dispatch_ioctl(drv, fid, cmd.raw(), arg).map_err(|e| e.into())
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

/// `/sys/class/drm` class creating `/dev/dri/cardN` nodes.
pub static DRM_CLASS: Class = Class::new("drm", Some(drm_devnode));

/// Global DRM device registry (thread-only sleeping lock)
static GFX_DEVICES: RwSem<Vec<Arc<GfxCharDevice>>> = RwSem::new(Vec::new());

/// Register a DRM driver
///
/// Allocates the lowest unused DRM minor, creates character device
/// `/dev/dri/cardN` (`226:N`), and returns the minor number.
pub fn register_gfx_device(driver: Arc<dyn GfxDriver>) -> Result<u32, GfxError> {
    let mut devs = GFX_DEVICES.write();
    let minor = (0u32..u32::from(u16::MAX))
        .find(|&m| !devs.iter().any(|d| d.minor == m))
        .ok_or(GfxError::NoMemory)?;

    let chardev = try_arc(GfxCharDevice::new(driver, minor)?).map_err(|_| GfxError::NoMemory)?;
    let dev_id = DevId::new(GFX_MAJOR, minor as u16);

    devs.try_reserve(1).map_err(|_| GfxError::NoMemory)?;
    // Register with character device subsystem
    crate::fs::chardev::register_chardev(dev_id, chardev.clone())
        .map_err(|_| GfxError::NoMemory)?;

    // Create `/sys/class/drm/cardN` and devtmpfs `/dev/dri/cardN` node.
    let card_name = format!("card{}", minor);
    let Ok(sys_dev) = device_create(DeviceInfo {
        class: Some(&DRM_CLASS),
        devt: Some(dev_id),
        ..DeviceInfo::named(&card_name)
    }) else {
        crate::fs::chardev::unregister_chardev(dev_id);
        return Err(GfxError::NoMemory);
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
    let dev_id = DevId::new(GFX_MAJOR, minor as u16);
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

/// Get a DRM device by minor number
pub fn get_gfx_device(minor: u32) -> Option<Arc<GfxCharDevice>> {
    GFX_DEVICES
        .read()
        .iter()
        .find(|d| d.minor == minor)
        .cloned()
}

/// Publish the `simple-framebuffer` platform device with a `modalias` sysfs
/// attribute (`platform:simple-framebuffer`) so userspace coldplug / `udev`
/// autoloads `simpledrm.ko` when firmware provided a linear framebuffer.
fn register_simple_framebuffer_device(fb: &FramebufferInfo) {
    use crate::base::platform::{PlatformDevice, platform_device_register};
    use crate::fs::kernfs;
    use core::fmt::Write as _;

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
    DRM_CLASS.register();
    if let Some(fb) = get_boot_framebuffer() {
        register_simple_framebuffer_device(fb);
    }
    crate::printkln!("gfx: subsystem initialized");
}

// ============================================================================
// Framebuffer Types (from graphics module)
// ============================================================================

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

    /// Calculate console dimensions in characters for a given font size
    pub const fn console_dimensions(&self, font_width: u32, font_height: u32) -> (u32, u32) {
        let cols = self.width / font_width;
        let rows = self.height / font_height;
        (cols, rows)
    }
}

/// Global boot framebuffer info
///
/// Set during early boot when parsing multiboot2 (x86-64) or device tree (aarch64).
/// Used by SimpleDRM and graphics console initialization.
pub static BOOT_FRAMEBUFFER: spin::Once<FramebufferInfo> = spin::Once::new();

/// Check if a boot framebuffer is available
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
    pub const RED: Color = Color::new(255, 0, 0);
    pub const GREEN: Color = Color::new(0, 255, 0);
    pub const BLUE: Color = Color::new(0, 0, 255);
    pub const CYAN: Color = Color::new(0, 255, 255);
    pub const MAGENTA: Color = Color::new(255, 0, 255);
    pub const YELLOW: Color = Color::new(255, 255, 0);

    /// Light variants for bright colors
    pub const BRIGHT_BLACK: Color = Color::new(85, 85, 85);
    pub const BRIGHT_WHITE: Color = Color::new(255, 255, 255);
    pub const BRIGHT_RED: Color = Color::new(255, 85, 85);
    pub const BRIGHT_GREEN: Color = Color::new(85, 255, 85);
    pub const BRIGHT_BLUE: Color = Color::new(85, 85, 255);
    pub const BRIGHT_CYAN: Color = Color::new(85, 255, 255);
    pub const BRIGHT_MAGENTA: Color = Color::new(255, 85, 255);
    pub const BRIGHT_YELLOW: Color = Color::new(255, 255, 85);

    /// Convert to pixel value for given format
    pub const fn to_pixel(&self, format: PixelFormat) -> u32 {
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
