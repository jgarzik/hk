//! Character Device Framework (Linux `fs/char_dev.c`)
//!
//! This module provides the character device abstraction layer and registry
//! following Linux conventions with major/minor device numbers and minor-range
//! registration (`register_chardev_region`).
//!
//! ## Architecture
//!
//! ```text
//! Lowest layer: chrdev framework (VFS integration, read/write/ioctl).
//! Middle:       tty framework (interactive terminals implemented as chrdevs).
//! Top:          console framework (kernel log + active console(s)).
//! ```

use crate::fs::File;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::sync::RwSem;
use crate::util::error::KernelError;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Major device number (Linux MAJOR of a dev_t: 12 bits)
pub type DevMajor = u16;

/// Minor device number (Linux MINOR of a dev_t: 20 bits)
pub type DevMinor = u32;

/// The bits of a dev_t that hold the minor (Linux MINORBITS)
pub const MINORBITS: u32 = 20;
/// Linux MINORMASK
const MINORMASK: u32 = (1 << MINORBITS) - 1;

/// A device number (Linux dev_t): the major (which driver or device
/// class) in the upper 12 bits, the minor (which of its instances) in
/// the lower 20, as Linux MKDEV lays them out, so every 32-bit value is
/// one. A user dev_t (st_rdev, mknod's dev) is another encoding:
/// [`Self::to_user`], [`Self::from_user`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevId(u32);

impl DevId {
    /// The device `major`:`minor` of numbers the kernel chose; one a
    /// dev_t has no room for is a kernel bug
    pub const fn new(major: DevMajor, minor: DevMinor) -> Self {
        match Self::try_new(major, minor) {
            Some(d) => d,
            None => panic!("DevId::new: not a dev_t"),
        }
    }

    /// The device `major`:`minor` of numbers a module gave: None if a
    /// dev_t has no room for them
    pub const fn try_new(major: DevMajor, minor: DevMinor) -> Option<Self> {
        if major as u32 > u32::MAX >> MINORBITS || minor > MINORMASK {
            return None;
        }
        Some(Self::mkdev(major as u32, minor))
    }

    /// Linux MKDEV, of numbers from outside the kernel (an archive):
    /// what a dev_t has no room for is cut off the major, and a minor
    /// too wide spills into it
    pub const fn mkdev(major: u32, minor: u32) -> Self {
        Self((major << MINORBITS) | minor)
    }

    /// Create a null device ID (0, 0)
    pub const fn null() -> Self {
        Self(0)
    }

    /// Linux MAJOR
    pub const fn major(self) -> DevMajor {
        // 12 bits are left
        (self.0 >> MINORBITS) as DevMajor
    }

    /// Linux MINOR
    pub const fn minor(self) -> DevMinor {
        self.0 & MINORMASK
    }

    /// The dev_t as a number (Linux's kernel-internal dev_t)
    pub const fn encode(self) -> u32 {
        self.0
    }

    /// The device of a kernel-internal dev_t number
    pub const fn decode(dev: u32) -> Self {
        Self(dev)
    }

    /// Encode as a user dev_t (st_rdev; Linux new_encode_dev)
    pub const fn to_user(self) -> u32 {
        let (ma, mi) = (self.0 >> MINORBITS, self.minor());
        (mi & 0xff) | (ma << 8) | ((mi & !0xff) << 12)
    }

    /// Decode a user dev_t (Linux new_decode_dev): the major is bits
    /// 8..20, the minor bits 0..8 and 20..32
    pub const fn from_user(dev: u32) -> Self {
        let major = (dev & 0xfff00) >> 8;
        let minor = (dev & 0xff) | ((dev >> 12) & 0xfff00);
        Self::mkdev(major, minor)
    }
}

/// Well-known major device numbers (following Linux conventions)
pub mod major {
    use super::DevMajor;

    /// Unnamed/null device
    pub const UNNAMED: DevMajor = 0;
    /// Memory devices (/dev/null, /dev/zero, /dev/random)
    pub const MEM: DevMajor = 1;
    /// TTY devices (ttyS*)
    pub const TTY: DevMajor = 4;
    /// Serial ports (ttyS*)
    #[cfg_attr(
        all(not(test), target_arch = "aarch64"),
        expect(dead_code, reason = "x86-64 only")
    )]
    pub const TTYS: DevMajor = 4;
    /// TTY special devices (/dev/tty, /dev/console, /dev/ptmx)
    pub const TTYAUX: DevMajor = 5;
    /// Virtual console capture devices (/dev/vcs*, /dev/vcsu*, /dev/vcsa*, Linux VCS_MAJOR)
    pub const VCS: DevMajor = 7;
    /// Miscellaneous character devices (/dev/autofs, /dev/uinput, Linux MISC_MAJOR)
    pub const MISC: DevMajor = 10;
    /// Input event devices (/dev/input/event*, Linux INPUT_MAJOR)
    pub const INPUT: DevMajor = 13;
    /// Unix98 pty slave devices (/dev/pts/*)
    pub const UNIX98_PTY_SLAVE_MAJOR: DevMajor = 136;
    /// AMBA serial ports (ttyAMA*, the arm64 PL011)
    #[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
    pub const AMBA: DevMajor = 204;
    /// Real-Time Clocks (/dev/rtc*, Linux dynamic RTC major)
    pub const RTC: DevMajor = 254;
}

/// Character device trait (Linux file_operations of a cdev)
///
/// Implementations provide the file operations of a character device;
/// `CharDevFileOps` routes the VFS ones here. Errors are the errno the
/// syscall returns.
pub trait CharDevice: core::any::Any + Send + Sync {
    /// Open (Linux f_op->open): `file` carries the open flags and may
    /// take per-open state in `file.private`
    fn open(&self, _file: &File) -> Result<(), KernelError> {
        Ok(())
    }

    /// Last close of `file` (Linux f_op->release)
    fn release(&self, _file: &File) {}

    /// Read from the device into `to` (Linux f_op->read_iter; `file`'s
    /// O_NONBLOCK says whether it may sleep). Never copy to `to` under a
    /// spin lock. Data already copied wins over a later error.
    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError>;

    /// Write `from` to the device (Linux f_op->write_iter)
    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError>;

    /// pread/pwrite reach `read`/`write`, which ignore the position
    /// (Linux: FMODE_PREAD/PWRITE kept, no stream_open). Default no:
    /// ESPIPE, as a stream.
    fn positional(&self) -> bool {
        false
    }

    /// lseek (Linux f_op->llseek). Default none: ESPIPE.
    fn llseek(&self, file: &File, offset: i64, whence: i32) -> Result<u64, KernelError> {
        let _ = (file, offset, whence);
        Err(KernelError::OperationNotSupported)
    }

    /// The device has an `llseek` (Linux FMODE_LSEEK). Default no.
    fn seekable(&self) -> bool {
        false
    }

    /// Validate an `mmap` request and return its [`MmapSpec`] (Linux
    /// `f_op->mmap`). Default: no mmap (`ENODEV`).
    fn mmap(
        &self,
        _file: &File,
        _req: &crate::fs::file::MmapReq,
    ) -> Result<crate::fs::file::MmapSpec, KernelError> {
        Err(KernelError::NoDevice)
    }

    /// SIGIO list membership (Linux f_op->fasync; see
    /// `FileOps::fasync`). Default none.
    fn fasync(&self, _file: &File, _fd: i32, _on: bool) -> Option<Result<(), KernelError>> {
        None
    }

    /// Device-specific control operations
    fn ioctl(
        &self,
        _file: &File,
        _cmd: crate::fs::IoctlCmd,
        _arg: u64,
    ) -> Result<i64, KernelError> {
        Err(KernelError::NotTty)
    }

    /// File operations of its own (Linux chrdev_open installs the
    /// cdev's fops): None uses the generic ones over the methods here
    fn fops(&self) -> Option<&'static dyn crate::fs::FileOps> {
        None
    }

    /// Ready events (Linux f_op->poll): register on wait queues through
    /// `pt`, then return the mask. `file.f_cdev` pins the device for the open
    /// file's lifetime, while a queue registered with `pt` must still outlive
    /// `file` (`'f` from the file's private data, a static, or via
    /// `poll_wait_owned`). Default: always ready.
    fn poll<'f>(&self, _file: &'f File, _pt: Option<&mut PollTable<'f>>) -> u16 {
        POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM
    }

    /// Its fops have a poll (Linux file_can_poll): epoll accepts it.
    /// Default no (/dev/null, /dev/zero: EPERM from epoll_ctl)
    fn can_poll(&self) -> bool {
        false
    }

    /// Owning loadable module (Linux `cdev->owner`), pinned while any file
    /// opened on this chardev stays alive so `rmmod` returns `EBUSY`.
    fn owner(&self) -> Option<Arc<crate::module::Module>> {
        None
    }
}

struct CharDevRegion {
    first: DevId,
    count: u32,
    device: Arc<dyn CharDevice>,
}

impl CharDevRegion {
    fn contains(&self, id: DevId) -> bool {
        let first = self.first.encode();
        let val = id.encode();
        val >= first && (val - first) < self.count
    }

    fn overlaps(&self, first: DevId, count: u32) -> bool {
        let a0 = u64::from(self.first.encode());
        let a1 = a0 + u64::from(self.count);
        let b0 = u64::from(first.encode());
        let b1 = b0 + u64::from(count);
        a0 < b1 && b0 < a1
    }
}

/// Global character device registry
///
/// Maps single `DevId`s and contiguous minor ranges (`CharDevRegion`) to
/// character device instances.
pub struct CharDeviceRegistry {
    devices: BTreeMap<DevId, Arc<dyn CharDevice>>,
    regions: Vec<CharDevRegion>,
}

impl CharDeviceRegistry {
    /// Create a new empty registry
    pub const fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
            regions: Vec::new(),
        }
    }

    /// Register a single character device
    pub fn register(&mut self, id: DevId, device: Arc<dyn CharDevice>) -> Result<(), KernelError> {
        if self.devices.contains_key(&id) || self.regions.iter().any(|r| r.contains(id)) {
            return Err(KernelError::AlreadyExists);
        }
        self.devices.insert(id, device);
        Ok(())
    }

    /// Register a contiguous range `[first, first + count)` of character device
    /// numbers backed by `device` (Linux `register_chrdev_region` + `cdev_add`).
    pub fn register_region(
        &mut self,
        first: DevId,
        count: u32,
        device: Arc<dyn CharDevice>,
    ) -> Result<(), KernelError> {
        let end = u64::from(first.encode()) + u64::from(count);
        if count == 0 || end > u64::from(u32::MAX) + 1 {
            return Err(KernelError::InvalidArgument);
        }
        if self.regions.iter().any(|r| r.overlaps(first, count))
            || self
                .devices
                .range(first..)
                .next()
                .is_some_and(|(&k, _)| u64::from(k.encode()) < end)
        {
            return Err(KernelError::AlreadyExists);
        }
        self.regions
            .try_reserve(1)
            .map_err(|_| KernelError::OutOfMemory)?;
        self.regions.push(CharDevRegion {
            first,
            count,
            device,
        });
        Ok(())
    }

    /// Unregister a single character device
    pub fn unregister(&mut self, id: DevId) -> Option<Arc<dyn CharDevice>> {
        self.devices.remove(&id)
    }

    /// Unregister a previously registered minor range
    pub fn unregister_region(&mut self, first: DevId, count: u32) -> Option<Arc<dyn CharDevice>> {
        let idx = self
            .regions
            .iter()
            .position(|r| r.first == first && r.count == count)?;
        Some(self.regions.swap_remove(idx).device)
    }

    /// Look up a character device by ID
    pub fn get(&self, id: DevId) -> Option<Arc<dyn CharDevice>> {
        if let Some(dev) = self.devices.get(&id) {
            return Some(dev.clone());
        }
        self.regions
            .iter()
            .find(|r| r.contains(id))
            .map(|r| r.device.clone())
    }
}

/// Global character device registry instance (Linux chrdevs and
/// cdev_map, each under a mutex: chrdevs_lock, cdev_map->lock):
/// registration at probe, lookup at open only, all thread context
pub static CHARDEV_REGISTRY: RwSem<CharDeviceRegistry> = RwSem::new(CharDeviceRegistry::new());

/// Register a character device globally
pub fn register_chardev(id: DevId, device: Arc<dyn CharDevice>) -> Result<(), KernelError> {
    CHARDEV_REGISTRY.write().register(id, device)
}

/// Register a contiguous character device number range globally
/// (Linux `register_chrdev_region` + `cdev_add`).
pub fn register_chardev_region(
    first: DevId,
    count: u32,
    device: Arc<dyn CharDevice>,
) -> Result<(), KernelError> {
    CHARDEV_REGISTRY
        .write()
        .register_region(first, count, device)
}

/// Unregister a character device globally
pub fn unregister_chardev(id: DevId) -> Option<Arc<dyn CharDevice>> {
    CHARDEV_REGISTRY.write().unregister(id)
}

/// Unregister a character device range globally
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "symmetry with register_chardev_region")
)]
pub fn unregister_chardev_region(first: DevId, count: u32) -> Option<Arc<dyn CharDevice>> {
    CHARDEV_REGISTRY.write().unregister_region(first, count)
}

/// Look up a character device by ID
pub fn get_chardev(id: DevId) -> Option<Arc<dyn CharDevice>> {
    CHARDEV_REGISTRY.read().get(id)
}

#[cfg(test)]
mod tests {
    use super::{CharDevice, CharDeviceRegistry, DevId, MINORBITS};
    use crate::fs::File;
    use crate::fs::iov_iter::{IovDest, IovSource};
    use crate::util::error::KernelError;
    use alloc::sync::Arc;

    struct DummyCharDev;

    impl CharDevice for DummyCharDev {
        fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
            Ok(0)
        }

        fn write(&self, _file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
            Ok(from.len())
        }
    }

    #[test]
    fn chardev_region_lookup_overlap_and_unregister() {
        let mut reg = CharDeviceRegistry::new();
        let dev_a: Arc<dyn CharDevice> = Arc::new(DummyCharDev);
        let dev_b: Arc<dyn CharDevice> = Arc::new(DummyCharDev);

        // Invalid count / overflow rejected
        assert!(matches!(
            reg.register_region(DevId::new(136, 0), 0, dev_a.clone()),
            Err(KernelError::InvalidArgument)
        ));
        assert!(matches!(
            reg.register_region(DevId::new(0xfff, 0xfffff), 2, dev_a.clone()),
            Err(KernelError::InvalidArgument)
        ));

        // Full major range (e.g. UNIX98_PTY_SLAVE_MAJOR)
        let first = DevId::new(136, 0);
        let count = 1u32 << MINORBITS;
        reg.register_region(first, count, dev_a.clone()).unwrap();
        assert!(reg.get(DevId::new(136, 0)).is_some());
        assert!(reg.get(DevId::new(136, 42)).is_some());
        assert!(reg.get(DevId::new(136, count - 1)).is_some());
        assert!(reg.get(DevId::new(135, count - 1)).is_none());
        assert!(reg.get(DevId::new(137, 0)).is_none());

        // Overlapping single or region registration rejected
        assert!(matches!(
            reg.register(DevId::new(136, 7), dev_b.clone()),
            Err(KernelError::AlreadyExists)
        ));
        assert!(matches!(
            reg.register_region(DevId::new(136, 10), 4, dev_b.clone()),
            Err(KernelError::AlreadyExists)
        ));

        // Existing single device blocks overlapping region registration
        reg.register(DevId::new(200, 5), dev_b.clone()).unwrap();
        assert!(matches!(
            reg.register_region(DevId::new(200, 0), 10, dev_a.clone()),
            Err(KernelError::AlreadyExists)
        ));
        // Non-overlapping adjacent ranges succeed
        reg.register_region(DevId::new(200, 0), 5, dev_a.clone())
            .unwrap();
        reg.register_region(DevId::new(200, 6), 4, dev_a.clone())
            .unwrap();

        // Unregister frees range for reuse
        assert!(reg.unregister_region(first, count).is_some());
        assert!(reg.get(DevId::new(136, 0)).is_none());
        reg.register(DevId::new(136, 0), dev_b).unwrap();
    }

    #[test]
    fn dev_t_layout_is_linux() {
        // MKDEV: 12 bits of major over 20 of minor
        let d = DevId::new(259, 65537);
        assert_eq!(d.encode(), (259 << 20) | 65537);
        assert_eq!((d.major(), d.minor()), (259, 65537));
        assert_eq!(DevId::decode(d.encode()), d);
        assert_eq!(DevId::new(0xfff, 0xfffff).encode(), u32::MAX);
        assert_eq!(DevId::try_new(0x1000, 0), None);
        assert_eq!(DevId::try_new(0, 0x10_0000), None);
        // MKDEV keeps no bound: a wide minor reaches the major
        assert_eq!(DevId::mkdev(1, 0x20_0003), DevId::new(3, 3));
    }

    #[test]
    fn user_dev_t_is_new_encode_dev() {
        // new_encode_dev: minor 0..8, major 8..20, minor's rest 20..32
        assert_eq!(DevId::new(1, 3).to_user(), 0x103);
        assert_eq!(DevId::new(200, 65536).to_user(), 0x1000_c800);
        assert_eq!(DevId::new(0xfff, 0xfffff).to_user(), u32::MAX);
        for u in [0, 0x103, 0x1000_c800, 0xabcd_e123, u32::MAX] {
            assert_eq!(DevId::from_user(u).to_user(), u);
        }
        let d = DevId::from_user(0xabcd_e123);
        assert_eq!((d.major(), d.minor()), (0xde1, 0xabc23));
    }
}
