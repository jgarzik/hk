//! Kernel firmware loader (`firmware_class`, Linux `drivers/base/firmware_loader/`).
//!
//! Loads immutable binary firmware blobs from standard Linux firmware paths
//! (including release-specific updates and base directories) in the
//! initial mount namespace (`init_mnt_ns`) via VFS.
//!
//! Locking: none of its own; sleeps on VFS lookup and file reads (thread
//! context only, never under a spinlock).

use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::fs::flags::O_RDONLY;
use crate::fs::namei::{LookupFlags, filename_lookup_from};
use crate::fs::open::file_open_root;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_arc;
use crate::util::kmem::KVec;

/// Standard Linux firmware search directories (relative to `init_mnt_ns` root).
const SEARCH_PATHS: &[&str] = &["lib/firmware/updates", "lib/firmware"];

/// Maximum firmware image size accepted (64 MiB).
const MAX_FIRMWARE_SIZE: usize = 64 << 20;

/// Maximum firmware name length (matches Linux `PATH_MAX` component budget).
const MAX_NAME_LEN: usize = 255;

/// Owned, refcounted, immutable firmware image returned by `request_firmware`
/// (Linux `struct firmware`).
#[derive(Clone, Debug)]
pub struct Firmware {
    data: Arc<Vec<u8>>,
}

impl Firmware {
    /// Wrap an immutable byte vector as a `Firmware` handle without copying.
    fn from_bytes(bytes: Vec<u8>) -> KernelResult<Self> {
        Ok(Self {
            data: try_arc(bytes)?,
        })
    }

    /// Raw firmware image bytes.
    pub fn data(&self) -> &[u8] {
        self.data.as_slice()
    }

    /// Size of the firmware image in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// True if the firmware image is zero bytes long.
    #[cfg_attr(not(test), expect(dead_code, reason = "paired with len()"))]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Pointer to the start of the firmware image bytes (non-null even if empty).
    pub fn as_ptr(&self) -> *const u8 {
        self.data.as_ptr()
    }
}

impl AsRef<[u8]> for Firmware {
    fn as_ref(&self) -> &[u8] {
        self.data()
    }
}

/// Validate a firmware relative path (e.g. `"rtl_nic/rtl8168g-2.fw"`).
///
/// Rejects empty names, leading/trailing `/`, NUL bytes, excessive length,
/// and `.` or `..` path traversal components.
fn validate_name(name: &str) -> KernelResult<()> {
    if name.is_empty()
        || name.len() > MAX_NAME_LEN
        || name.starts_with('/')
        || name.ends_with('/')
        || name.bytes().any(|b| b == 0)
    {
        return Err(KernelError::InvalidArgument);
    }
    for comp in name.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(KernelError::InvalidArgument);
        }
    }
    Ok(())
}

fn build_rel_path(dir: &str, versioned: bool, name: &str) -> KernelResult<Vec<u8>> {
    let release = crate::ns::uts::UTS_RELEASE;
    let mut out = KVec::try_with_capacity(dir.len() + release.len() + name.len() + 2)?;
    out.try_extend_from_slice(dir.as_bytes())?;
    out.try_push(b'/')?;
    if versioned {
        out.try_extend_from_slice(release.as_bytes())?;
        out.try_push(b'/')?;
    }
    out.try_extend_from_slice(name.as_bytes())?;
    Ok(out.into_vec())
}

fn read_image(
    size: usize,
    mut read: impl FnMut(&mut [u8], u64) -> KernelResult<usize>,
) -> KernelResult<Firmware> {
    if size == 0 {
        return Err(KernelError::InvalidArgument);
    }
    if size > MAX_FIRMWARE_SIZE {
        return Err(KernelError::FileTooLarge);
    }
    let mut buf = KVec::try_filled(size, 0u8)?;
    let mut off = 0;
    while off < size {
        let n = read(&mut buf[off..], off as u64)?;
        if n == 0 || n > size - off {
            return Err(KernelError::Io);
        }
        off += n;
    }
    Firmware::from_bytes(buf.into_vec())
}

fn load_candidate(root: &crate::fs::Path, rel: &[u8]) -> KernelResult<Firmware> {
    let path = filename_lookup_from(Some(root.clone()), rel, LookupFlags::open())?;
    let inode = path.get_inode().ok_or(KernelError::NotFound)?;
    if !inode.mode().is_file() {
        return Err(KernelError::InvalidArgument);
    }
    let file = file_open_root(&path, O_RDONLY)?;
    let size = usize::try_from(inode.get_size()).map_err(|_| KernelError::InvalidArgument)?;
    read_image(size, |buf, offset| file.pread(buf, offset))
}

/// Load firmware `name` from the initial mount namespace's VFS.
fn load_firmware(name: &str, warn: bool) -> KernelResult<Firmware> {
    crate::sync::might_sleep();
    validate_name(name)?;

    let root = crate::ns::init_mnt_ns()
        .root_path()
        .ok_or(KernelError::NotFound)?;

    let mut error = KernelError::NotFound;
    for dir in SEARCH_PATHS {
        for versioned in [true, false] {
            let rel = build_rel_path(dir, versioned, name)?;
            match load_candidate(&root, &rel) {
                Ok(fw) => return Ok(fw),
                Err(KernelError::NotFound | KernelError::NotDirectory) => (),
                Err(KernelError::OutOfMemory) => return Err(KernelError::OutOfMemory),
                Err(e) => error = e,
            }
        }
    }

    if warn {
        crate::printkln!(
            "firmware: Direct firmware load for {} failed with error {}",
            name,
            error.to_errno_neg()
        );
    }
    Err(error)
}

/// Request firmware image `name` (Linux `request_firmware`).
///
/// Search updates before the base tree, preferring release-specific files in each.
/// Logs a diagnostic message on lookup or read failure. Thread context only.
pub fn request_firmware(name: &str) -> KernelResult<Firmware> {
    load_firmware(name, true)
}

/// Request optional firmware image `name` without logging if missing
/// (Linux `firmware_request_nowarn`). Thread context only.
pub fn firmware_request_nowarn(name: &str) -> KernelResult<Firmware> {
    load_firmware(name, false)
}

/// Release a firmware image returned by `request_firmware` (Linux
/// `release_firmware`).
pub fn release_firmware(fw: Firmware) {
    drop(fw);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_names() {
        assert!(validate_name("rtl_nic/rtl8168g-2.fw").is_ok());
        assert!(validate_name("intel/ibt-12-16.sfi").is_ok());
        assert!(validate_name("test.bin").is_ok());
        assert!(validate_name("a/b/c/fw-1.2.3.bin").is_ok());
    }

    #[test]
    fn rejects_invalid_names() {
        for bad in [
            "",
            "/etc/passwd",
            "rtl_nic/",
            "../secret",
            "rtl_nic/../secret",
            "rtl_nic/./fw.bin",
            "rtl_nic//fw.bin",
            ".",
            "..",
            "bad\0name.fw",
        ] {
            assert_eq!(
                validate_name(bad),
                Err(KernelError::InvalidArgument),
                "expected EINVAL for {bad:?}"
            );
        }
        let too_long = "a".repeat(MAX_NAME_LEN + 1);
        assert_eq!(validate_name(&too_long), Err(KernelError::InvalidArgument));
    }

    #[test]
    fn rejects_empty_oversize_and_truncated_images() {
        for (size, err) in [
            (0, KernelError::InvalidArgument),
            (MAX_FIRMWARE_SIZE + 1, KernelError::FileTooLarge),
        ] {
            assert_eq!(read_image(size, |_, _| unreachable!()).unwrap_err(), err);
        }
        assert_eq!(
            read_image(2, |_, off| Ok(usize::from(off == 0))).unwrap_err(),
            KernelError::Io
        );
        let fw = read_image(3, |dst, off| {
            dst[0] = off as u8;
            Ok(1)
        })
        .unwrap();
        assert_eq!(fw.data(), &[0, 1, 2]);
    }

    #[test]
    fn builds_search_paths() {
        let versioned = build_rel_path(SEARCH_PATHS[0], true, "test.bin").unwrap();
        assert_eq!(
            versioned,
            alloc::format!(
                "lib/firmware/updates/{}/test.bin",
                crate::ns::uts::UTS_RELEASE
            )
            .as_bytes()
        );
        let p0 = build_rel_path(SEARCH_PATHS[0], false, "rtl_nic/rtl8168g-2.fw").unwrap();
        let p1 = build_rel_path(SEARCH_PATHS[1], false, "rtl_nic/rtl8168g-2.fw").unwrap();
        assert_eq!(p0, b"lib/firmware/updates/rtl_nic/rtl8168g-2.fw");
        assert_eq!(p1, b"lib/firmware/rtl_nic/rtl8168g-2.fw");
    }

    #[test]
    fn firmware_buffer_accessors() {
        let fw = Firmware::from_bytes(alloc::vec![0xDE, 0xAD, 0xBE, 0xEF]).unwrap();
        assert_eq!(fw.len(), 4);
        assert!(!fw.is_empty());
        assert_eq!(fw.data(), &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(fw.as_ref(), &[0xDE, 0xAD, 0xBE, 0xEF]);
        let cloned = fw.clone();
        assert_eq!(cloned.as_ptr(), fw.as_ptr());
        release_firmware(fw);
        assert_eq!(cloned.data(), &[0xDE, 0xAD, 0xBE, 0xEF]);

        let empty = Firmware::from_bytes(Vec::new()).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.data(), &[]);
    }
}
