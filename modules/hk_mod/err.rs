//! Linux negative errno values and `Result<T, i32>` helpers for `.ko` modules.

pub const EPERM: i32 = -1;
pub const ENOENT: i32 = -2;
pub const EINTR: i32 = -4;
pub const EIO: i32 = -5;
pub const ENXIO: i32 = -6;
pub const ENOEXEC: i32 = -8;
pub const EBADF: i32 = -9;
pub const ECHILD: i32 = -10;
pub const EAGAIN: i32 = -11;
pub const ENOMEM: i32 = -12;
pub const EACCES: i32 = -13;
pub const EFAULT: i32 = -14;
pub const ENOTBLK: i32 = -15;
pub const EBUSY: i32 = -16;
pub const EEXIST: i32 = -17;
pub const EXDEV: i32 = -18;
pub const ENODEV: i32 = -19;
pub const ENOTDIR: i32 = -20;
pub const EISDIR: i32 = -21;
pub const EINVAL: i32 = -22;
pub const ENOTTY: i32 = -25;
pub const EFBIG: i32 = -27;
pub const ENOSPC: i32 = -28;
pub const ESPIPE: i32 = -29;
pub const EROFS: i32 = -30;
pub const EMLINK: i32 = -31;
pub const EPIPE: i32 = -32;
pub const ERANGE: i32 = -34;
pub const ENAMETOOLONG: i32 = -36;
pub const ENOSYS: i32 = -38;
pub const ENOTEMPTY: i32 = -39;
pub const ELOOP: i32 = -40;
pub const ENODATA: i32 = -61;
pub const ETIME: i32 = -62;
pub const ECOMM: i32 = -70;
pub const EPROTO: i32 = -71;
pub const EBADMSG: i32 = -74;
pub const EOVERFLOW: i32 = -75;
pub const EILSEQ: i32 = -84;
pub const EMSGSIZE: i32 = -90;
pub const EOPNOTSUPP: i32 = -95;
pub const ECONNRESET: i32 = -104;
pub const ENOBUFS: i32 = -105;
pub const ESHUTDOWN: i32 = -108;
pub const ETIMEDOUT: i32 = -110;
pub const ESTALE: i32 = -116;
pub const EFSCORRUPTED: i32 = -117; // EUCLEAN
pub const ENOMEDIUM: i32 = -123;
pub const ERESTARTSYS: i32 = -512;

pub type ModResult<T> = Result<T, i32>;

/// Convert a C return code (`0` = Ok, `< 0` = Err(rc)) to `ModResult<()>`.
#[inline]
pub fn check(rc: i32) -> ModResult<()> {
    if rc == 0 { Ok(()) } else { Err(rc) }
}
