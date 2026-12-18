//! Kernel firmware loader (`firmware_class`, Linux `drivers/base/firmware_loader/`).
//!
//! Loads immutable binary firmware blobs from standard Linux firmware paths
//! (`/lib/firmware/updates/<name>`, then `/lib/firmware/<name>`) in the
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

/// Build `<dir>/<name>` as a byte vector without panicking on OOM.
fn build_rel_path(dir: &str, name: &str) -> KernelResult<Vec<u8>> {
    let total = dir
        .len()
        .checked_add(1)
        .and_then(|n| n.checked_add(name.len()))
        .ok_or(KernelError::InvalidArgument)?;
    let mut out = KVec::try_with_capacity(total)?;
    out.try_extend_from_slice(dir.as_bytes())?;
    out.try_push(b'/')?;
    out.try_extend_from_slice(name.as_bytes())?;
    Ok(out.into_vec())
}

/// Load firmware `name` from the initial mount namespace's VFS.
fn load_firmware(name: &str, warn: bool) -> KernelResult<Firmware> {
    crate::sync::might_sleep();
    validate_name(name)?;

    let root = crate::ns::init_mnt_ns()
        .root_path()
        .ok_or(KernelError::NotFound)?;

    for dir in SEARCH_PATHS {
        let rel = build_rel_path(dir, name)?;
        let path = match filename_lookup_from(Some(root.clone()), &rel, LookupFlags::open()) {
            Ok(p) => p,
            Err(KernelError::NotFound | KernelError::NotDirectory) => continue,
            Err(e) => return Err(e),
        };
        let inode = path.get_inode().ok_or(KernelError::NotFound)?;
        if !inode.mode().is_file() {
            return Err(KernelError::InvalidArgument);
        }
        let file = file_open_root(&path, O_RDONLY)?;
        let size = usize::try_from(inode.get_size()).map_err(|_| KernelError::InvalidArgument)?;
        if size > MAX_FIRMWARE_SIZE {
            return Err(KernelError::FileTooLarge);
        }
        let mut buf = KVec::try_filled(size, 0u8)?;
        let mut off = 0usize;
        while off < size {
            let n = file.pread(&mut buf[off..], off as u64)?;
            if n == 0 {
                break;
            }
            off += n;
        }
        let mut vec = buf.into_vec();
        vec.truncate(off);
        return Firmware::from_bytes(vec);
    }

    if warn {
        crate::printkln!(
            "firmware: Direct firmware load for {} failed with error {}",
            name,
            KernelError::NotFound.to_errno_neg()
        );
    }
    Err(KernelError::NotFound)
}

/// Request firmware image `name` (Linux `request_firmware`).
///
/// Searches `/lib/firmware/updates/<name>` and `/lib/firmware/<name>`.
/// Logs a diagnostic message on `-ENOENT`. Thread context only.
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
    fn builds_search_paths() {
        let p0 = build_rel_path(SEARCH_PATHS[0], "rtl_nic/rtl8168g-2.fw").unwrap();
        let p1 = build_rel_path(SEARCH_PATHS[1], "rtl_nic/rtl8168g-2.fw").unwrap();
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
