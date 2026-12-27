//! Memory character devices (Linux `drivers/char/mem.c`):
//! `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`,
//! `/dev/kmsg`, and `/sys/class/mem`.

use alloc::sync::Arc;
use spin::Once;

use crate::base::{Class, ClassOps, ClassReg, DevNode, Device, DeviceInfo, device_create};
use crate::fs::File;
use crate::fs::chardev::{CharDevice, DevId, DevMinor, major, register_chardev};
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, box_nofail};

/// Null character device - discards writes, returns EOF on read
pub struct NullCharDevice;

impl CharDevice for NullCharDevice {
    fn positional(&self) -> bool {
        true
    }

    /// Linux null_lseek: the position is always 0
    fn llseek(&self, file: &File, _offset: i64, _whence: i32) -> Result<u64, KernelError> {
        file.set_pos(0);
        Ok(0)
    }

    fn seekable(&self) -> bool {
        true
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
        let n = to.len().min(crate::mm::PAGE_SIZE as usize);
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
    fn positional(&self) -> bool {
        true
    }

    /// Linux null_lseek: the position is always 0
    fn llseek(&self, file: &File, _offset: i64, _whence: i32) -> Result<u64, KernelError> {
        file.set_pos(0);
        Ok(0)
    }

    fn seekable(&self) -> bool {
        true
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
    fn positional(&self) -> bool {
        true
    }

    /// Linux null_lseek: the position is always 0
    fn llseek(&self, file: &File, _offset: i64, _whence: i32) -> Result<u64, KernelError> {
        file.set_pos(0);
        Ok(0)
    }

    fn seekable(&self) -> bool {
        true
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

    fn seekable(&self) -> bool {
        true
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
    fn devnode(&self, d: &Arc<Device>) -> Option<DevNode> {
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

/// Register the mem character devices and `/sys/class/mem`.
pub(super) fn init() {
    // /dev/null = major 1 (MEM), minor 3 (Linux convention)
    let _ = register_chardev(DevId::new(major::MEM, 3), arc_nofail(NullCharDevice));

    // /dev/zero = major 1 (MEM), minor 5 (Linux convention)
    let _ = register_chardev(DevId::new(major::MEM, 5), arc_nofail(ZeroCharDevice));

    // /dev/full (1,7), /dev/random (1,8), /dev/urandom (1,9)
    let _ = register_chardev(DevId::new(major::MEM, 7), arc_nofail(FullCharDevice));
    let _ = register_chardev(
        DevId::new(major::MEM, 8),
        arc_nofail(RandomCharDevice("random")),
    );
    let _ = register_chardev(
        DevId::new(major::MEM, 9),
        arc_nofail(RandomCharDevice("urandom")),
    );
    // /dev/kmsg (1,11)
    let _ = register_chardev(
        DevId::new(major::MEM, 11),
        arc_nofail(crate::kmsg::KmsgCharDevice),
    );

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
}
