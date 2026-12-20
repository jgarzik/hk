//! /dev/tty (5, 0): the caller's controlling terminal
//!
//! Open fails with ENXIO without one (Linux tty_open_current_tty); the
//! file then works on that tty (Linux points the file at it), even
//! once the session gives it up.

use crate::fs::File;
use crate::fs::chardev::CharDevice;
use crate::fs::iov_iter::{IovDest, IovSource};
use crate::io::poll::PollTable;
use crate::util::error::KernelError;

use super::{Redirect, Via, jobctrl};

/// /dev/tty character device
pub struct TtyCharDevice;

impl CharDevice for TtyCharDevice {
    fn name(&self) -> &str {
        "tty"
    }

    /// tty_fops has tty_poll
    fn can_poll(&self) -> bool {
        true
    }

    fn open(&self, file: &File) -> Result<(), KernelError> {
        let tty = jobctrl::current_tty().ok_or(KernelError::NoDeviceOrAddress)?;
        Redirect::open(file, tty, Via::Current)
    }

    fn release(&self, file: &File) {
        Redirect::release(file);
    }

    fn read(&self, file: &File, to: &mut IovDest<'_>) -> Result<usize, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::read(&*tty, file, to)
    }

    fn write(&self, file: &File, from: &mut IovSource<'_>) -> Result<usize, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::write(&*tty, file, from)
    }

    fn ioctl(&self, file: &File, cmd: crate::fs::IoctlCmd, arg: u64) -> Result<i64, KernelError> {
        let tty = Redirect::tty(file)?;
        CharDevice::ioctl(&*tty, file, cmd, arg)
    }

    fn fasync(&self, file: &File, fd: i32, on: bool) -> Option<Result<(), KernelError>> {
        match Redirect::tty(file) {
            Ok(t) => CharDevice::fasync(&*t, file, fd, on),
            Err(e) => Some(Err(e)),
        }
    }

    fn poll(&self, file: &File, pt: Option<&mut PollTable<'_>>) -> u16 {
        match Redirect::tty(file) {
            Ok(t) => CharDevice::poll(&*t, file, pt),
            Err(_) => crate::io::poll::POLLERR,
        }
    }
}
