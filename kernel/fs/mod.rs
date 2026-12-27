//! Virtual filesystem and filesystem implementations
//!
//! This module provides the VFS layer and filesystem implementations
//! including CPIO (initramfs), ramfs, and procfs.

// Core VFS objects and path resolution
pub mod dentry;
pub mod file;
pub mod fs_parse;
pub mod fsstruct;
pub mod icache;
pub mod inode;
pub mod libfs;
pub mod mount;
pub mod name;
pub mod namei;
pub mod path_ref;
pub mod seq_file;
pub mod superblock;
pub mod uapi;

// Devices, permissions, file locks, and I/O helpers
pub mod chardev;
pub mod dac;
pub mod direct_io;
pub mod flock;
pub mod ioctl;
pub mod iov_iter;
pub mod locks;
pub mod pageio;
pub mod posix_lock;
pub mod splice;

// Syscall implementation modules
pub mod dir;
pub mod fd;
pub mod fhandle;
pub mod io;
pub mod iov;
pub mod link;
pub mod nav;
pub mod open;
pub mod perm;
pub mod stat;
pub mod syscall;
pub mod xattr;

// Concrete and pseudo filesystem implementations
pub mod filesystems;

// Re-exports for convenience
pub use crate::util::error::KernelError;
pub use dac::{MAY_EXEC, MAY_READ, MAY_WRITE};
pub use dentry::{Dentry, DentryRef, is_subdir};
pub use file::{
    DirContext, DirEntry, DriverPages, FMode, File, FileOps, FileRef, MmapKind, MmapReq, MmapSpec,
    RwFlags, file_count, flags,
};
pub use filesystems::ramfs::{ramfs_create_chrdev, ramfs_create_dir};
pub use fsstruct::{FsStruct, exit_task_fs, get_task_fs, init_task_fs};
pub use inode::{DevId, FileType, Inode, InodeMode, InodeRef};
pub use ioctl::IoctlCmd;
pub use namei::{LookupFlags, kern_path, lookup_excl, lookup_one};
pub use path_ref::Path;
pub use superblock::{LinuxStatFs, SuperBlock, init_fs_registry};
