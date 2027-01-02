//! I/O port resources (Linux kernel/resource.c: ioport_resource,
//! request_region, release_region, /proc/ioports)
//!
//! A tree of ranges under the root `PCI IO` [0, 0xffff]: each child
//! lies within its parent, siblings are disjoint and in address order.
//! A driver claims the registers it drives with [`request_region`] (a
//! busy range); one that overlaps a busy range is refused (EBUSY),
//! one inside a range that is not busy (a bus window) goes below it.
//! The architecture claims the legacy ranges at boot (x86
//! reserve_standard_io_resources).
//!
//! Locking: `IOPORT` is a spin SpinRwLock leaf (Linux resource_lock), thread
//! context only; a new range is allocated before it is taken, and the
//! tree is relinked or copied out under it, nothing allocated or freed
//! there.

use crate::util::kmem::TryReserveExt;
use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::sync::SpinRwLock;
use crate::util::error::KernelError;

bitflags::bitflags! {
    /// I/O resource flags (Linux `IORESOURCE_*`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct ResourceFlags: u32 {
        /// Linux `IORESOURCE_BUSY`: a driver drives this range.
        const BUSY = 1 << 31;
    }
}

/// One range (Linux struct resource: child and sibling links, so
/// inserting and removing under the lock only relinks)
struct Resource {
    start: u64,
    end: u64,
    name: &'static str,
    #[cfg_attr(
        all(target_arch = "aarch64", not(test)),
        expect(dead_code, reason = "x86-64 only")
    )]
    flags: ResourceFlags,
    /// First sub-range; they are disjoint and by start
    child: Option<Box<Resource>>,
    /// Next range at this level
    sibling: Option<Box<Resource>>,
}

impl Resource {
    const fn root(name: &'static str, end: u64) -> Self {
        Self {
            start: 0,
            end,
            name,
            flags: ResourceFlags::empty(),
            child: None,
            sibling: None,
        }
    }

    /// Insert `new` somewhere below this range (Linux __request_region's
    /// loop over __request_resource): into the first child it overlaps
    /// that is not busy and contains it, else among the children if it
    /// overlaps none; a busy overlap refuses it (handed back)
    #[cfg_attr(
        all(target_arch = "aarch64", not(test)),
        expect(dead_code, reason = "x86-64 only")
    )]
    fn insert(&mut self, mut new: Box<Resource>) -> Result<(), Box<Resource>> {
        // Where, found by reading, then linked
        let (mut at, mut into) = (0, false);
        let mut cur = self.child.as_deref();
        while let Some(c) = cur {
            if c.end < new.start {
                at += 1;
                cur = c.sibling.as_deref();
                continue;
            }
            if c.start <= new.end {
                // Overlaps `c`: only a container that holds it takes it
                if c.flags.contains(ResourceFlags::BUSY) || c.start > new.start || new.end > c.end {
                    return Err(new);
                }
                into = true;
            }
            break;
        }
        let link = self.link_at(at);
        match link {
            Some(c) if into => c.insert(new),
            _ => {
                new.sibling = link.take();
                *link = Some(new);
                Ok(())
            }
        }
    }

    /// The link to the `n`th child (`child` for 0); there are at least
    /// `n` children
    #[cfg_attr(
        all(target_arch = "aarch64", not(test)),
        expect(dead_code, reason = "x86-64 only")
    )]
    fn link_at(&mut self, n: usize) -> &mut Option<Box<Resource>> {
        let mut link = &mut self.child;
        for _ in 0..n {
            link = &mut link.as_mut().expect("resource: fewer children").sibling;
        }
        link
    }

    /// Unlink the busy range exactly [start, end] below this one (Linux
    /// __release_region)
    #[cfg_attr(
        all(target_arch = "aarch64", not(test)),
        expect(dead_code, reason = "x86-64 only")
    )]
    fn remove(&mut self, start: u64, end: u64) -> Option<Box<Resource>> {
        let (mut at, mut exact) = (0, false);
        let mut cur = self.child.as_deref();
        while let Some(c) = cur {
            if c.start == start && c.end == end && c.flags.contains(ResourceFlags::BUSY) {
                exact = true;
                break;
            }
            if c.start <= start && end <= c.end {
                break;
            }
            at += 1;
            cur = c.sibling.as_deref();
        }
        cur?;
        let link = self.link_at(at);
        if exact {
            let mut gone = link.take()?;
            *link = gone.sibling.take();
            Some(gone)
        } else {
            link.as_mut()?.remove(start, end)
        }
    }

    /// The ranges below this one
    fn count(&self) -> usize {
        let mut n = 0;
        let mut c = self.child.as_deref();
        while let Some(r) = c {
            n += 1 + r.count();
            c = r.sibling.as_deref();
        }
        n
    }

    /// The ranges below this one, `depth` deep, in /proc/ioports order,
    /// into `out` while it has room (it never grows: the caller holds
    /// IOPORT); false if some did not fit
    fn snapshot(&self, depth: usize, out: &mut Vec<Line>) -> bool {
        let mut c = self.child.as_deref();
        while let Some(r) = c {
            if out.len() == out.capacity() {
                return false;
            }
            out.push(Line {
                start: r.start,
                end: r.end,
                name: r.name,
                depth,
            });
            if !r.snapshot(depth + 1, out) {
                return false;
            }
            c = r.sibling.as_deref();
        }
        true
    }
}

/// One /proc/ioports line, copied out of the tree
struct Line {
    start: u64,
    end: u64,
    name: &'static str,
    depth: usize,
}

impl Resource {}

/// Linux ioport_resource
static IOPORT: SpinRwLock<Resource> = SpinRwLock::new(Resource::root("PCI IO", 0xffff));

/// Claim the I/O ports [start, start + n) for `name` (Linux
/// request_region); EBUSY if a busy range overlaps them or they lie
/// outside the root (Linux __request_region's NULL), ENOMEM
#[cfg_attr(target_arch = "aarch64", expect(dead_code, reason = "x86-64 only"))]
pub fn request_region(start: u64, n: u64, name: &'static str) -> Result<(), KernelError> {
    if n == 0 || start.checked_add(n - 1).is_none_or(|e| e > 0xffff) {
        return Err(KernelError::Busy);
    }
    let new = crate::util::kalloc::try_box(Resource {
        start,
        end: start + n - 1,
        name,
        flags: ResourceFlags::BUSY,
        child: None,
        sibling: None,
    })?;
    let r = IOPORT.write().insert(new);
    // A refused range goes after the lock
    r.map_err(|_| KernelError::Busy)
}

/// Give back the I/O ports [start, start + n) a [`request_region`]
/// claimed (Linux release_region)
#[cfg_attr(target_arch = "aarch64", expect(dead_code, reason = "x86-64 only"))]
pub fn release_region(start: u64, n: u64) {
    let gone = IOPORT.write().remove(start, start + n - 1);
    drop(gone);
}

/// /proc/ioports (Linux ioports_proc_show, r_show): two spaces a
/// level, four hex digits, the ranges shown only if the file's opener
/// had CAP_SYS_ADMIN (file_ns_capable), else zero. The tree is copied
/// out under IOPORT into room allocated before, then formatted
fn proc_ioports(file: &crate::fs::File) -> Vec<u8> {
    use core::fmt::Write;
    let admin = file.f_cred.cap_effective.has(crate::task::CAP_SYS_ADMIN);
    let lines = loop {
        let n = IOPORT.read().count();
        let mut v = Vec::new();
        if v.ktry_reserve_exact(n + 8).is_err() {
            return Vec::new();
        }
        // A tree grown past the room meanwhile: again
        if IOPORT.read().snapshot(0, &mut v) {
            break v;
        }
    };
    let mut out = alloc::string::String::new();
    for l in &lines {
        let (s, e) = if admin { (l.start, l.end) } else { (0, 0) };
        let _ = writeln!(
            out,
            "{:indent$}{s:04x}-{e:04x} : {}",
            "",
            l.name,
            indent = l.depth * 2
        );
    }
    out.into_bytes()
}

/// `/proc/ioports` backed by `ProcFileOps` (`proc_create_file`): reads the
/// opener's credentials from `file` (Linux `file_ns_capable(m->file, ...)`).
struct IoportsProcOps;

impl crate::fs::filesystems::proc::ProcFileOps for IoportsProcOps {
    fn open(&self, file: &crate::fs::File) -> Result<(), KernelError> {
        let sf = crate::util::kalloc::try_arc(crate::fs::seq_file::SeqFile::new())?;
        file.private.call_once(|| sf);
        Ok(())
    }

    fn read_iter(
        &self,
        file: &crate::fs::File,
        to: &mut crate::fs::iov_iter::IovDest<'_>,
        at: Option<u64>,
        rw: crate::fs::RwFlags,
    ) -> Result<usize, KernelError> {
        let sf = file
            .private_arc::<crate::fs::seq_file::SeqFile>()
            .ok_or(KernelError::Io)?;
        sf.read_iter(file, to, at, rw, || Ok(proc_ioports(file)))
    }
}

static IOPORTS_PROC_OPS: IoportsProcOps = IoportsProcOps;

/// Register `/proc/ioports` (Linux `ioresources_init`).
pub fn proc_init() {
    if let Err(e) =
        crate::fs::filesystems::proc::proc_create_file("ioports", 0o444, &IOPORTS_PROC_OPS)
    {
        crate::printkln!("ERR: procfs: ioports: {:?}", e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn res(start: u64, end: u64, flags: ResourceFlags) -> Box<Resource> {
        Box::new(Resource {
            start,
            end,
            name: "t",
            flags,
            child: None,
            sibling: None,
        })
    }

    fn starts(r: &Resource) -> Vec<u64> {
        let mut v = Vec::new();
        let mut c = r.child.as_deref();
        while let Some(x) = c {
            v.push(x.start);
            c = x.sibling.as_deref();
        }
        v
    }

    /// A busy overlap refuses, a container takes a range inside it, and
    /// a released range frees its place
    #[test]
    fn insert_and_release() {
        let mut root = Resource::root("io", 0xffff);
        assert!(root.insert(res(0x3f8, 0x3ff, ResourceFlags::BUSY)).is_ok());
        assert!(root.insert(res(0x3f0, 0x3f8, ResourceFlags::BUSY)).is_err());
        assert!(root.insert(res(0x2f8, 0x2ff, ResourceFlags::BUSY)).is_ok());
        assert!(
            root.insert(res(0x1000, 0x1fff, ResourceFlags::empty()))
                .is_ok()
        );
        assert_eq!(starts(&root), [0x2f8, 0x3f8, 0x1000]);
        assert!(
            root.insert(res(0x1100, 0x110f, ResourceFlags::BUSY))
                .is_ok()
        );
        assert_eq!(starts(&root), [0x2f8, 0x3f8, 0x1000]);
        assert!(root.remove(0x3f8, 0x3ff).is_some());
        assert!(root.insert(res(0x3f0, 0x3f8, ResourceFlags::BUSY)).is_ok());
        assert!(root.remove(0x1100, 0x110f).is_some());
        assert!(root.remove(0x1100, 0x110f).is_none());
    }
}
