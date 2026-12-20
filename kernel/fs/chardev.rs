//! Character Device Framework
//!
//! This module provides the character device abstraction layer following
//! Linux conventions with major/minor device numbers.
//!
//! ## Architecture (per tty.txt)
//!
//! ```text
//! Lowest layer: chrdev framework (VFS integration, read/write/ioctl).
//! Middle:       tty framework (interactive terminals implemented as chrdevs).
//! Top:          console framework (kernel log + active console(s)).
//! ```

use crate::base::{Class, DevNode, Device, DeviceInfo, device_create};
use crate::fs::File;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::sync::RwSem;
use crate::util::error::KernelError;
use crate::util::kalloc::arc_nofail;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;

/// Major device number type
pub type DevMajor = u16;

/// Minor device number type
pub type DevMinor = u16;

/// Device ID combining major and minor numbers
///
/// Following Linux conventions:
/// - major = which driver (or device class)
/// - minor = which instance handled by that driver
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevId {
    pub major: DevMajor,
    pub minor: DevMinor,
}

impl DevId {
    /// Create a new device ID
    pub const fn new(major: DevMajor, minor: DevMinor) -> Self {
        Self { major, minor }
    }

    /// Create a null device ID (0, 0)
    pub const fn null() -> Self {
        Self { major: 0, minor: 0 }
    }

    /// Check if this is the null device
    pub const fn is_null(&self) -> bool {
        self.major == 0 && self.minor == 0
    }

    /// Encode as a single u32 (Linux dev_t style: 12-bit major, 20-bit minor)
    pub const fn encode(&self) -> u32 {
        ((self.major as u32) << 20) | (self.minor as u32 & 0xFFFFF)
    }

    /// Encode as a user dev_t (st_rdev; Linux new_encode_dev)
    pub const fn to_user(&self) -> u64 {
        let (ma, mi) = (self.major as u64, self.minor as u64);
        (mi & 0xff) | (ma << 8) | ((mi & !0xff) << 12)
    }

    /// Decode a user dev_t (Linux new_decode_dev / huge_decode_dev)
    pub const fn from_user(dev: u64) -> Self {
        Self {
            major: (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u16,
            minor: ((dev & 0xff) | ((dev >> 12) & !0xff)) as u16,
        }
    }

    /// Decode from a single u32
    pub const fn decode(dev: u32) -> Self {
        Self {
            major: ((dev >> 20) & 0xFFF) as u16,
            minor: (dev & 0xFFFFF) as u16,
        }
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
    pub const TTYS: DevMajor = 4;
    /// TTY special devices (/dev/tty, /dev/console, /dev/ptmx)
    pub const TTYAUX: DevMajor = 5;
    /// Virtual console capture devices (/dev/vcs*, /dev/vcsu*, /dev/vcsa*, Linux VCS_MAJOR)
    pub const VCS: DevMajor = 7;
    /// Miscellaneous character devices (/dev/autofs, /dev/uinput, Linux MISC_MAJOR)
    pub const MISC: DevMajor = 10;
    /// Input event devices (/dev/input/event*, Linux INPUT_MAJOR)
    pub const INPUT: DevMajor = 13;
    /// SCSI generic devices (/dev/sg*, Linux SCSI_GENERIC_MAJOR)
    pub const SCSI_GENERIC: DevMajor = 21;
    /// Unix98 pty slave devices (/dev/pts/*, majors 136..=143)
    pub const UNIX98_PTY_SLAVE_MAJOR: DevMajor = 136;
    /// USB serial ports (ttyUSB*)
    pub const TTYUSB: DevMajor = 188;
    /// USB device nodes (/dev/bus/usb/BBB/DDD, Linux USB_DEVICE_MAJOR)
    pub const USB_DEVICE: DevMajor = 189;
    /// AMBA serial ports (ttyAMA*, the arm64 PL011)
    pub const AMBA: DevMajor = 204;
    /// Real-Time Clocks (/dev/rtc*, Linux dynamic RTC major)
    pub const RTC: DevMajor = 254;
    /// Block device placeholder (for future)
    pub const BLOCK: DevMajor = 0;
}

/// Device type enumeration
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceType {
    /// No device (regular file, directory, etc.)
    None,
    /// Character device
    Char,
    /// Block device (placeholder for future)
    Block,
}

impl DeviceType {
    /// Check if this is a device type (char or block)
    pub const fn is_device(&self) -> bool {
        matches!(self, DeviceType::Char | DeviceType::Block)
    }
}

/// Character device trait (Linux file_operations of a cdev)
///
/// Implementations provide the file operations of a character device;
/// `CharDevFileOps` routes the VFS ones here. Errors are the errno the
/// syscall returns.
pub trait CharDevice: Send + Sync {
    /// Device name for identification
    fn name(&self) -> &str;

    /// Open (Linux f_op->open): `file` carries the open flags and may
    /// take per-open state in `file.private`
    fn open(&self, _file: &File) -> Result<(), KernelError> {
        Ok(())
    }

    /// Bind this exact `Arc<dyn CharDevice>` to `file` during `open()` right
    /// after pinning `owner()` into `file.mod_ref`, before `f_op.open()`
    /// runs (avoids a second registry lookup that could race module reuse).
    fn prepare_file(self: Arc<Self>, _file: &File) -> Result<(), KernelError> {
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

    /// The device can be mapped (Linux: its fops have mmap)
    fn mmap_ok(&self) -> bool {
        false
    }

    /// Check whether `mmap` (`shared` vs `MAP_PRIVATE`) is allowed on this device.
    fn mmap_check(&self, _file: &File, _shared: bool) -> Result<(), KernelError> {
        if self.mmap_ok() {
            Ok(())
        } else {
            Err(KernelError::NoDevice)
        }
    }

    /// The device maps driver-owned RAM frames via `map_page` (`VM_MIXEDMAP`).
    fn maps_driver_pages(&self, _file: &File) -> bool {
        false
    }

    /// Validate byte `(offset, len)` for an `mmap` request on this device.
    fn mmap_range(&self, _file: &File, _offset: u64, _len: u64) -> Result<(), KernelError> {
        Ok(())
    }

    /// Return the physical RAM frame (with a refcount taken for the PTE) for
    /// page `idx` of a mapping at byte `off`, or `None` past the end.
    ///
    /// # Safety
    /// Same contract as [`crate::fs::FileOps::map_page`].
    unsafe fn map_page(
        &self,
        _file: &File,
        _off: u64,
        _idx: u64,
    ) -> Option<Result<u64, KernelError>> {
        None
    }

    /// A shared mapping of it is shared anonymous memory (Linux
    /// mmap_zero -> shmem_zero_setup)
    fn shared_anon(&self) -> bool {
        false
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

    /// Ready events (Linux f_op->poll): register on the device's wait
    /// queues through `pt`, then return the mask. Default: always ready
    fn poll(&self, _file: &File, _pt: Option<&mut PollTable<'_>>) -> u16 {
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

/// Global character device registry
///
/// Maps DevId to character device instances.
pub struct CharDeviceRegistry {
    devices: BTreeMap<DevId, Arc<dyn CharDevice>>,
}

impl CharDeviceRegistry {
    /// Create a new empty registry
    pub const fn new() -> Self {
        Self {
            devices: BTreeMap::new(),
        }
    }

    /// Register a character device
    pub fn register(&mut self, id: DevId, device: Arc<dyn CharDevice>) -> Result<(), KernelError> {
        if self.devices.contains_key(&id) {
            return Err(KernelError::InvalidArgument);
        }
        self.devices.insert(id, device);
        Ok(())
    }

    /// Unregister a character device
    pub fn unregister(&mut self, id: DevId) -> Option<Arc<dyn CharDevice>> {
        self.devices.remove(&id)
    }

    /// Look up a character device by ID
    pub fn get(&self, id: DevId) -> Option<Arc<dyn CharDevice>> {
        self.devices.get(&id).cloned()
    }

    /// Check if a device is registered
    pub fn contains(&self, id: DevId) -> bool {
        self.devices.contains_key(&id)
    }

    /// Get number of registered devices
    pub fn len(&self) -> usize {
        self.devices.len()
    }

    /// Check if registry is empty
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }
}

/// Global character device registry instance (Linux chrdevs and
/// cdev_map, each under a mutex: chrdevs_lock, cdev_map->lock):
/// registration at probe, lookup at open and mmap, all thread context
pub static CHARDEV_REGISTRY: RwSem<CharDeviceRegistry> = RwSem::new(CharDeviceRegistry::new());

/// Register a character device globally
pub fn register_chardev(id: DevId, device: Arc<dyn CharDevice>) -> Result<(), KernelError> {
    CHARDEV_REGISTRY.write().register(id, device)
}

/// Unregister a character device globally
pub fn unregister_chardev(id: DevId) -> Option<Arc<dyn CharDevice>> {
    CHARDEV_REGISTRY.write().unregister(id)
}

/// A shared mapping of `file` is shared anonymous memory instead (a
/// character device such as /dev/zero; Linux shmem_zero_setup)
pub fn maps_shared_anon(file: &crate::fs::File) -> bool {
    file.get_inode()
        .filter(|i| i.mode().is_chrdev())
        .and_then(|i| get_chardev(i.rdev))
        .is_some_and(|d| d.shared_anon())
}

/// Look up a character device by ID
pub fn get_chardev(id: DevId) -> Option<Arc<dyn CharDevice>> {
    if (major::UNIX98_PTY_SLAVE_MAJOR..major::UNIX98_PTY_SLAVE_MAJOR + 8).contains(&id.major) {
        return Some(crate::tty::pty::pts_chardev());
    }
    CHARDEV_REGISTRY.read().get(id)
}

/// Null character device - discards writes, returns EOF on read
pub struct NullCharDevice;

impl CharDevice for NullCharDevice {
    fn name(&self) -> &str {
        "null"
    }

    fn positional(&self) -> bool {
        true
    }

    /// Linux null_lseek: the position is always 0
    fn llseek(&self, file: &File, _offset: i64, _whence: i32) -> Result<u64, KernelError> {
        file.set_pos(0);
        Ok(0)
    }

    fn read(&self, _file: &File, _to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        Ok(0) // EOF
    }

    fn write(&self, _file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Ok(from.len()) // Discard
    }
}

/// Zeros to fill `to` (Linux read_iter_zero): a page at a time, ending
/// early at a signal
fn read_zero(to: &mut IovDest<'_>) -> Result<usize, KernelError> {
    let mut done = 0;
    while !to.is_empty() {
        if done > 0 {
            if crate::sync::waitqueue::signal_pending() {
                break;
            }
            crate::task::percpu::cond_resched();
        }
        let n = to.len().min(4096);
        match to.zero(n) {
            Ok(c) if c == n => done += c,
            Ok(c) => return Ok(done + c),
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done)
}

/// Zero character device - returns zeros on read, discards writes
pub struct ZeroCharDevice;

impl CharDevice for ZeroCharDevice {
    fn name(&self) -> &str {
        "zero"
    }

    fn positional(&self) -> bool {
        true
    }

    /// Linux null_lseek: the position is always 0
    fn llseek(&self, file: &File, _offset: i64, _whence: i32) -> Result<u64, KernelError> {
        file.set_pos(0);
        Ok(0)
    }

    /// Linux mmap_zero: private zero pages, or shared anonymous memory
    fn mmap_ok(&self) -> bool {
        true
    }

    fn shared_anon(&self) -> bool {
        true
    }

    fn read(&self, _file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        read_zero(to)
    }

    fn write(&self, _file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Ok(from.len()) // Discard
    }
}

/// /dev/full (Linux drivers/char/mem.c): reads zeros, every write fails
/// with ENOSPC
pub struct FullCharDevice;

impl CharDevice for FullCharDevice {
    fn name(&self) -> &str {
        "full"
    }

    fn positional(&self) -> bool {
        true
    }

    /// Linux null_lseek: the position is always 0
    fn llseek(&self, file: &File, _offset: i64, _whence: i32) -> Result<u64, KernelError> {
        file.set_pos(0);
        Ok(0)
    }

    fn read(&self, _file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        read_zero(to)
    }

    fn write(&self, _file: &File, _from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        Err(KernelError::NoSpace)
    }
}

/// /dev/random and /dev/urandom (Linux random_fops/urandom_fops): reads
/// come from the CRNG, which is ready from boot, so neither blocks (as
/// on Linux once the CRNG is initialized); writes are mixed into it
pub struct RandomCharDevice(&'static str);

impl CharDevice for RandomCharDevice {
    fn name(&self) -> &str {
        self.0
    }

    /// random_fops has random_poll, urandom_fops none
    fn can_poll(&self) -> bool {
        self.0 == "random"
    }

    fn positional(&self) -> bool {
        true
    }

    /// Linux noop_llseek: the position stays
    fn llseek(&self, file: &File, _offset: i64, _whence: i32) -> Result<u64, KernelError> {
        Ok(file.get_pos())
    }

    /// Straight from the CRNG stream (no lock held) to `to`
    fn read(&self, _file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        let mut got = 0;
        let mut fault = None;
        crate::random::stream(to.len(), |_, b| match to.copy_to(b) {
            Ok(c) => {
                got += c;
                c == b.len()
            }
            Err(e) => {
                fault = Some(e);
                false
            }
        });
        match fault {
            Some(e) if got == 0 => Err(e),
            _ => Ok(got),
        }
    }

    /// Mixed in a block at a time (Linux write_pool_user)
    fn write(&self, _file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        let mut block = [0u8; 64];
        let mut done = 0;
        while !from.is_empty() {
            let c = match from.copy_from(&mut block) {
                Ok(c) => c,
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            };
            crate::random::add_device_randomness(&block[..c]);
            done += c;
        }
        block.fill(0);
        Ok(done)
    }
}

/// Static null device instance
pub static NULL_CHARDEV: NullCharDevice = NullCharDevice;

/// Static zero device instance
pub static ZERO_CHARDEV: ZeroCharDevice = ZeroCharDevice;

/// The mem class (Linux drivers/char/mem.c mem_class)
pub static MEM_CLASS: Class = Class::new("mem", Some(mem_devnode));

/// Name and minor of each mem device, and its node mode (Linux devlist)
const MEM_DEVS: [(&str, u16, u16); 6] = [
    ("null", 3, 0o666),
    ("zero", 5, 0o666),
    ("full", 7, 0o666),
    ("random", 8, 0o666),
    ("urandom", 9, 0o666),
    ("kmsg", 11, 0o644),
];

fn mem_devnode(d: &Device) -> Option<DevNode> {
    let minor = d.devt?.minor;
    let &(name, _, mode) = MEM_DEVS.iter().find(|m| m.1 == minor)?;
    Some(DevNode {
        name: name.into(),
        mode,
    })
}

/// The misc class (Linux drivers/char/misc.c misc_class)
pub static MISC_CLASS: Class = Class::new("misc", Some(misc_devnode));

fn misc_devnode(d: &Device) -> Option<DevNode> {
    let minor = d.devt?.minor;
    let mode = match minor {
        // /dev/autofs (Linux AUTOFS_MINOR = 235)
        235 => 0o600,
        _ => 0o660,
    };
    Some(DevNode {
        name: alloc::string::String::from(&*d.name()),
        mode,
    })
}

/// Register a miscellaneous character device (major 10, Linux `misc_register`),
/// creating both `/dev/<name>` and `/sys/class/misc/<name>`.
pub fn register_misc_device(
    name: &str,
    minor: DevMinor,
    dev: Arc<dyn CharDevice>,
) -> Result<(), KernelError> {
    let devt = DevId::new(major::MISC, minor);
    register_chardev(devt, dev)?;
    let _ = device_create(DeviceInfo {
        class: Some(&MISC_CLASS),
        devt: Some(devt),
        ..DeviceInfo::named(name)
    });
    Ok(())
}

/// Register the mem character devices (Linux chr_dev_init): the
/// drivers, the class and its devices
pub fn register_builtin_chardevs() {
    // /dev/null = major 1 (MEM), minor 3 (Linux convention)
    let null_dev = arc_nofail(NullCharDevice);
    let _ = register_chardev(DevId::new(major::MEM, 3), null_dev);

    // /dev/zero = major 1 (MEM), minor 5 (Linux convention)
    let zero_dev = arc_nofail(ZeroCharDevice);
    let _ = register_chardev(DevId::new(major::MEM, 5), zero_dev);

    // /dev/full (1,7), /dev/random (1,8), /dev/urandom (1,9)
    let _ = register_chardev(DevId::new(major::MEM, 7), arc_nofail(FullCharDevice));
    let random = arc_nofail(RandomCharDevice("random"));
    let _ = register_chardev(DevId::new(major::MEM, 8), random);
    let urandom = arc_nofail(RandomCharDevice("urandom"));
    let _ = register_chardev(DevId::new(major::MEM, 9), urandom);
    // /dev/kmsg (1,11)
    let kmsg = arc_nofail(crate::kmsg::KmsgCharDevice);
    let _ = register_chardev(DevId::new(major::MEM, 11), kmsg);

    MEM_CLASS.register();
    for (name, minor, _) in MEM_DEVS {
        let _ = device_create(DeviceInfo {
            class: Some(&MEM_CLASS),
            devt: Some(DevId::new(major::MEM, minor)),
            ..DeviceInfo::named(name)
        });
    }
    MISC_CLASS.register();
    crate::fs::autofs::init_autofs_dev();
}
