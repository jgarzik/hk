//! Typed ioctl command numbers and generic VFS ioctl constants
//! (Linux `include/uapi/asm-generic/ioctl.h`, `asm-generic/ioctls.h`).
//!
//! [`IoctlCmd`] wraps a Linux 32-bit ioctl request number and exposes its
//! `_IOC` components (`dir`, `ty`, `nr`, `size`) alongside const builders
//! (`io`, `ior`, `iow`, `iowr`) so drivers inspect typed commands instead
//! of hand-rolling bit shifts or duplicating generic ABI constants.

use core::fmt;
use core::mem::size_of;

use crate::util::error::KernelError;

/// Linux `_IOC` transfer direction bits (`cmd >> 30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum IocDir {
    /// `_IOC_NONE` (0): no data transfer.
    None = 0,
    /// `_IOC_WRITE` (1): user -> kernel.
    Write = 1,
    /// `_IOC_READ` (2): kernel -> user.
    Read = 2,
    /// `_IOC_READ | _IOC_WRITE` (3): bidirectional.
    ReadWrite = 3,
}

impl IocDir {
    /// Decode the 2-bit direction field.
    #[inline]
    pub const fn from_bits(bits: u32) -> Self {
        match bits & 0x3 {
            0 => Self::None,
            1 => Self::Write,
            2 => Self::Read,
            _ => Self::ReadWrite,
        }
    }

    /// True if the command reads data from kernel to user (`_IOC_READ`).
    #[cfg(test)]
    #[inline]
    pub const fn is_read(self) -> bool {
        matches!(self, Self::Read | Self::ReadWrite)
    }

    /// True if the command writes data from user to kernel (`_IOC_WRITE`).
    #[cfg(test)]
    #[inline]
    pub const fn is_write(self) -> bool {
        matches!(self, Self::Write | Self::ReadWrite)
    }
}

/// Typed 32-bit Linux ioctl command number (`_IOC(dir, type, nr, size)`).
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct IoctlCmd(u32);

impl IoctlCmd {
    const NR_BITS: u32 = 8;
    const TYPE_BITS: u32 = 8;
    const SIZE_BITS: u32 = 14;

    const NR_SHIFT: u32 = 0;
    const TYPE_SHIFT: u32 = Self::NR_SHIFT + Self::NR_BITS;
    const SIZE_SHIFT: u32 = Self::TYPE_SHIFT + Self::TYPE_BITS;
    const DIR_SHIFT: u32 = Self::SIZE_SHIFT + Self::SIZE_BITS;

    const NR_MASK: u32 = (1 << Self::NR_BITS) - 1;
    const TYPE_MASK: u32 = (1 << Self::TYPE_BITS) - 1;
    const SIZE_MASK: u32 = (1 << Self::SIZE_BITS) - 1;

    /// Construct from a raw 32-bit ABI command number.
    #[inline]
    pub const fn from_raw(raw: u32) -> Self {
        Self(raw)
    }

    /// Return the raw 32-bit ABI command number.
    #[inline]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Encode a Linux `_IOC(dir, type, nr, size)` command number.
    #[inline]
    pub const fn ioc(dir: IocDir, ty: u8, nr: u8, size: usize) -> Self {
        debug_assert!(size <= Self::SIZE_MASK as usize);
        Self(
            ((dir as u32) << Self::DIR_SHIFT)
                | (((size as u32) & Self::SIZE_MASK) << Self::SIZE_SHIFT)
                | ((ty as u32) << Self::TYPE_SHIFT)
                | ((nr as u32) << Self::NR_SHIFT),
        )
    }

    /// Encode Linux `_IO(ty, nr)`.
    #[cfg(test)]
    #[inline]
    pub const fn io(ty: u8, nr: u8) -> Self {
        Self::ioc(IocDir::None, ty, nr, 0)
    }

    /// Encode Linux `_IOR(ty, nr, T)`.
    #[inline]
    pub const fn ior<T>(ty: u8, nr: u8) -> Self {
        Self::ioc(IocDir::Read, ty, nr, size_of::<T>())
    }

    /// Encode Linux `_IOW(ty, nr, T)`.
    #[inline]
    pub const fn iow<T>(ty: u8, nr: u8) -> Self {
        Self::ioc(IocDir::Write, ty, nr, size_of::<T>())
    }

    /// Encode Linux `_IOWR(ty, nr, T)`.
    #[inline]
    pub const fn iowr<T>(ty: u8, nr: u8) -> Self {
        Self::ioc(IocDir::ReadWrite, ty, nr, size_of::<T>())
    }

    /// Direction bits (`_IOC_DIR`).
    #[inline]
    pub const fn dir(self) -> IocDir {
        IocDir::from_bits(self.0 >> Self::DIR_SHIFT)
    }

    /// Magic type byte (`_IOC_TYPE`).
    #[inline]
    pub const fn ty(self) -> u8 {
        ((self.0 >> Self::TYPE_SHIFT) & Self::TYPE_MASK) as u8
    }

    /// Ordinal command number (`_IOC_NR`).
    #[inline]
    pub const fn nr(self) -> u8 {
        ((self.0 >> Self::NR_SHIFT) & Self::NR_MASK) as u8
    }

    /// Encoded argument size in bytes (`_IOC_SIZE`).
    #[inline]
    pub const fn size(self) -> usize {
        ((self.0 >> Self::SIZE_SHIFT) & Self::SIZE_MASK) as usize
    }
}

impl fmt::Debug for IoctlCmd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IoctlCmd({:#010x})", self.0)
    }
}

impl fmt::LowerHex for IoctlCmd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

// =============================================================================
// Generic VFS ioctl constants (include/uapi/asm-generic/ioctls.h)
// =============================================================================

/// Bytes ready to read (Linux `FIONREAD` / `TIOCINQ` / `SIOCINQ`).
pub const FIONREAD: IoctlCmd = IoctlCmd::from_raw(0x541B);
/// Set/clear non-blocking mode (`O_NONBLOCK`, Linux `FIONBIO`).
pub const FIONBIO: IoctlCmd = IoctlCmd::from_raw(0x5421);
/// Clear close-on-exec flag (`FD_CLOEXEC`, Linux `FIONCLEX`).
pub const FIONCLEX: IoctlCmd = IoctlCmd::from_raw(0x5450);
/// Set close-on-exec flag (`FD_CLOEXEC`, Linux `FIOCLEX`).
pub const FIOCLEX: IoctlCmd = IoctlCmd::from_raw(0x5451);
/// Enable/disable async I/O notification (`O_ASYNC`, Linux `FIOASYNC`).
pub const FIOASYNC: IoctlCmd = IoctlCmd::from_raw(0x5452);

/// Answer `FIONREAD` with `n` as the user's `int` (Linux `put_user` to
/// `int __user *`, truncating).
pub fn put_fionread(arg: u64, n: i64) -> Result<i64, KernelError> {
    crate::uaccess::ioctl_read(arg, || Ok(n as i32))
}

/// sys_ioctl - device control
///
/// Performs device-specific control operations.
///
/// # Arguments
/// * `fd` - File descriptor
/// * `cmd` - Ioctl command number
/// * `arg` - Command-specific argument (often a pointer)
///
/// # Returns
/// The command's value (0 for most)
pub fn sys_ioctl(fd: crate::task::Fd, cmd: u32, arg: u64) -> crate::util::error::KernelResult<i64> {
    let cmd = IoctlCmd::from_raw(cmd);
    let file = super::io::fget(fd)?;

    // Handle generic ioctls first (work on any fd type)
    match cmd {
        FIONBIO => {
            return crate::uaccess::ioctl_write::<i32>(arg, |enable| {
                let current_flags = file.get_flags();
                if enable != 0 {
                    file.set_status_flags(current_flags | crate::fs::flags::O_NONBLOCK);
                } else {
                    file.set_status_flags(current_flags & !crate::fs::flags::O_NONBLOCK);
                }
                Ok(())
            });
        }
        // Linux ioctl_fioasync: a change of O_ASYNC goes through
        // ->fasync, ENOTTY without one
        FIOASYNC => {
            return crate::uaccess::ioctl_write::<i32>(arg, |enable| {
                let on = enable != 0;
                let async_now = file.get_flags() & crate::fs::flags::O_ASYNC != 0;
                if on == async_now {
                    return Ok(());
                }
                file.fasync(fd.raw(), on).ok_or(KernelError::NotTty)??;
                Ok(())
            });
        }
        FIOCLEX => {
            // Set close-on-exec flag
            super::syscall::current_fd_table()
                .lock()
                .set_fd_flags(fd, crate::task::FD_CLOEXEC);
            return Ok(0);
        }
        FIONCLEX => {
            // Clear close-on-exec flag
            super::syscall::current_fd_table()
                .lock()
                .set_fd_flags(fd, 0);
            return Ok(0);
        }
        // A regular file: size - position (Linux do_vfs_ioctl); the
        // rest is the file's own (pipes, sockets, ttys, inotify), ENOTTY
        // without
        FIONREAD => {
            if let Some(i) = file.get_inode().filter(|i| i.mode().is_file()) {
                let n = i.get_size() as i64 - file.get_pos() as i64;
                return put_fionread(arg, n);
            }
        }
        _ => {} // Fall through to device-specific handling
    }

    // Everything else is the file's own (Linux vfs_ioctl ->
    // f_op->unlocked_ioctl): devices, sockets, ...
    let res = file.ops().ioctl(&file, cmd, arg);
    if let Err(
        e
        @ (KernelError::NotTty | KernelError::OperationNotSupported | KernelError::NotImplemented),
    ) = res
    {
        let kind = match file.get_inode().and_then(|i| i.mode().file_type()) {
            Some(crate::fs::inode::FileType::CharDev) => "chr",
            Some(crate::fs::inode::FileType::BlockDev) => "blk",
            Some(crate::fs::inode::FileType::Socket) => "sock",
            Some(crate::fs::inode::FileType::Fifo) => "pipe",
            Some(crate::fs::inode::FileType::Regular) => "reg",
            Some(crate::fs::inode::FileType::Directory) => "dir",
            _ => "other",
        };
        crate::trace::compat::ioctl(kind, cmd.raw(), e.errno());
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioc_encode_and_decode_matches_linux_abi() {
        // RTC_RD_TIME = _IOR('p', 0x09, [i32; 9]) = 0x8024_7009
        let rtc_rd = IoctlCmd::ior::<[i32; 9]>(b'p', 0x09);
        assert_eq!(rtc_rd.raw(), 0x8024_7009);
        assert_eq!(rtc_rd.dir(), IocDir::Read);
        assert_eq!(rtc_rd.ty(), b'p');
        assert_eq!(rtc_rd.nr(), 0x09);
        assert_eq!(rtc_rd.size(), 36);
        assert!(rtc_rd.dir().is_read());
        assert!(!rtc_rd.dir().is_write());

        // TIOCSPTLCK = _IOW('T', 0x31, i32) = 0x4004_5431
        let sptlck = IoctlCmd::iow::<i32>(b'T', 0x31);
        assert_eq!(sptlck.raw(), 0x4004_5431);
        assert_eq!(sptlck.dir(), IocDir::Write);
        assert!(sptlck.dir().is_write());
        assert!(!sptlck.dir().is_read());

        // DRM _IOWR('d', 0x00, [u64; 9]) (72 bytes) = 0xc048_6400
        let drm = IoctlCmd::iowr::<[u64; 9]>(b'd', 0x00);
        assert_eq!(drm.raw(), 0xc048_6400);
        assert_eq!(drm.dir(), IocDir::ReadWrite);
        assert!(drm.dir().is_read() && drm.dir().is_write());

        // _IO('T', 0x41) = 0x5441
        let peer = IoctlCmd::io(b'T', 0x41);
        assert_eq!(peer.raw(), 0x5441);
        assert_eq!(peer.dir(), IocDir::None);
        assert_eq!(peer.size(), 0);

        // Generic constants
        assert_eq!(FIONREAD.raw(), 0x541B);
        assert_eq!(FIONBIO.raw(), 0x5421);
        assert_eq!(FIONCLEX.raw(), 0x5450);
        assert_eq!(FIOCLEX.raw(), 0x5451);
        assert_eq!(FIOASYNC.raw(), 0x5452);
    }
}
