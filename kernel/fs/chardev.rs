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

use crate::base::{Class, ClassOps, ClassReg, DevNode, Device, DeviceInfo, device_create};
use crate::fs::File;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::{POLLIN, POLLOUT, POLLRDNORM, POLLWRNORM, PollTable};
use crate::sync::RwSem;
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, box_nofail};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use spin::Once;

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
    /// SCSI generic devices (/dev/sg*, Linux SCSI_GENERIC_MAJOR)
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const SCSI_GENERIC: DevMajor = 21;
    /// Unix98 pty slave devices (/dev/pts/*)
    pub const UNIX98_PTY_SLAVE_MAJOR: DevMajor = 136;
    /// USB serial ports (ttyUSB*)
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const TTYUSB: DevMajor = 188;
    /// USB device nodes (/dev/bus/usb/BBB/DDD, Linux USB_DEVICE_MAJOR)
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const USB_DEVICE: DevMajor = 189;
    /// AMBA serial ports (ttyAMA*, the arm64 PL011)
    #[cfg_attr(target_arch = "x86_64", expect(dead_code, reason = "aarch64 only"))]
    pub const AMBA: DevMajor = 204;
    /// Real-Time Clocks (/dev/rtc*, Linux dynamic RTC major)
    pub const RTC: DevMajor = 254;
    /// Block device placeholder (for future)
    #[expect(dead_code, reason = "Linux uapi constant")]
    pub const BLOCK: DevMajor = 0;
}

/// Character device trait (Linux file_operations of a cdev)
///
/// Implementations provide the file operations of a character device;
/// `CharDevFileOps` routes the VFS ones here. Errors are the errno the
/// syscall returns.
pub trait CharDevice: Send + Sync {
    /// Device name for identification
    #[expect(
        dead_code,
        reason = "implemented by character device drivers outside fs/"
    )]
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

/// Look up a character device by ID
pub fn get_chardev(id: DevId) -> Option<Arc<dyn CharDevice>> {
    if id.major() == major::UNIX98_PTY_SLAVE_MAJOR {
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
            crate::task::sched::cond_resched();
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
    fn mmap(
        &self,
        _file: &File,
        req: &crate::fs::file::MmapReq,
    ) -> Result<crate::fs::file::MmapSpec, KernelError> {
        Ok(if req.shared {
            crate::fs::file::MmapSpec::shared_anon()
        } else {
            crate::fs::file::MmapSpec::page_cache()
        })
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

struct MemClassOps;

impl ClassOps for MemClassOps {
    fn devnode(&self, d: &Device) -> Option<DevNode> {
        mem_devnode(d)
    }
}

/// The mem class (Linux drivers/char/mem.c mem_class)
static MEM_CLASS: Once<ClassReg> = Once::new();

fn mem_class() -> &'static Arc<Class> {
    MEM_CLASS.get().expect("register_builtin_chardevs").class()
}

/// Name and minor of each mem device, and its node mode (Linux devlist)
const MEM_DEVS: [(&str, DevMinor, u16); 6] = [
    ("null", 3, 0o666),
    ("zero", 5, 0o666),
    ("full", 7, 0o666),
    ("random", 8, 0o666),
    ("urandom", 9, 0o666),
    ("kmsg", 11, 0o644),
];

fn mem_devnode(d: &Device) -> Option<DevNode> {
    let minor = d.devt?.minor();
    let &(name, _, mode) = MEM_DEVS.iter().find(|m| m.1 == minor)?;
    Some(DevNode {
        name: name.into(),
        mode,
    })
}

struct MiscClassOps;

impl ClassOps for MiscClassOps {
    fn devnode(&self, d: &Device) -> Option<DevNode> {
        misc_devnode(d)
    }
}

/// The misc class (Linux drivers/char/misc.c misc_class)
static MISC_CLASS: Once<ClassReg> = Once::new();

fn misc_class() -> &'static Arc<Class> {
    MISC_CLASS.get().expect("register_builtin_chardevs").class()
}

fn misc_devnode(d: &Device) -> Option<DevNode> {
    let minor = d.devt?.minor();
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
        class: Some(misc_class().clone()),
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

    MEM_CLASS.call_once(|| {
        Class::register("mem", box_nofail(MemClassOps), false, None).expect("mem class")
    });
    for (name, minor, _) in MEM_DEVS {
        let _ = device_create(DeviceInfo {
            class: Some(mem_class().clone()),
            devt: Some(DevId::new(major::MEM, minor)),
            ..DeviceInfo::named(name)
        });
    }
    MISC_CLASS.call_once(|| {
        Class::register("misc", box_nofail(MiscClassOps), false, None).expect("misc class")
    });
    crate::fs::filesystems::autofs::init_autofs_dev();
}

#[cfg(test)]
mod tests {
    use super::DevId;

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
