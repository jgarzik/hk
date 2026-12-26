//! Per-file TTY binding (`tty_file_private` / `Redirect`) and hangup status.

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use crate::fs::File;
use crate::io::fasync::fasync_helper;
use crate::util::error::KernelError;
use crate::util::kalloc::try_arc;

use super::core::Tty;

/// How a file reached its tty (Linux `tty_open`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Via {
    /// The tty's own node (`tty_open_by_driver`): it may become the
    /// controlling tty.
    Node,
    /// `/dev/console` (`tty_open_by_driver` via `console_device`): a hangup
    /// leaves the file be.
    Console,
    /// `/dev/tty`, the controlling tty (`tty_open_current_tty`).
    Current,
    /// `/dev/ptmx`, Unix98 pty master (never becomes a controlling tty).
    Master,
}

/// An open file of a tty, stored as its private data (Linux `tty_file_private`):
/// listed on the tty (`TtyFiles`) from its open to its release.
pub(crate) struct Redirect {
    pub(super) tty: Arc<Tty>,
    /// Opened through `/dev/console` (Linux `redirected_tty_write`): a
    /// hangup leaves it be.
    pub(super) console: bool,
    /// Hung up (Linux `f_op = hung_up_tty_fops`): set under `Tty.files`.
    pub(super) hung: AtomicBool,
    /// The file, recorded by its first `fasync` call (the file is in its
    /// final place by then), for a hangup to take it off the `O_ASYNC`
    /// list; null if it never armed.
    pub(super) file: AtomicPtr<File>,
    /// Pins the owning `.ko` module while this tty file stays open (including
    /// opens via `/dev/console` or `/dev/tty`).
    _mod_ref: Option<crate::module::ModuleRef>,
}

impl Redirect {
    /// The tty `file` was pointed at.
    pub(crate) fn tty(file: &File) -> Result<Arc<Tty>, KernelError> {
        file.private_ref::<Redirect>()
            .map(|r| r.tty.clone())
            .ok_or(KernelError::Io)
    }

    /// The tty `file` was pointed at, borrowed from the file (which
    /// holds it for as long as it lives).
    pub(crate) fn tty_ref(file: &File) -> Option<&Tty> {
        file.private_ref::<Redirect>().map(|r| &*r.tty)
    }

    /// Open `tty` through `file`: list the file on the tty and point
    /// it there (Linux `tty->count`, `tty_add_file`), reached `via` its
    /// node, `/dev/console`, `/dev/tty`, or `/dev/ptmx`. The release of a
    /// file whose open failed before it was listed finds nothing to drop;
    /// one that failed later drops it as any release.
    pub(crate) fn open(file: &File, tty: Arc<Tty>, via: Via) -> Result<(), KernelError> {
        let mod_ref = match tty.owner() {
            Some(m) => Some(crate::module::try_module_get(&m).ok_or(KernelError::NoDevice)?),
            None => None,
        };
        let r = try_arc(Redirect {
            tty: tty.clone(),
            console: via == Via::Console,
            hung: AtomicBool::new(false),
            file: AtomicPtr::new(core::ptr::null_mut()),
            _mod_ref: mod_ref,
        })?;
        tty.opened(r, file, via)
    }

    /// The release of a file opened by `open` (Linux `tty_release`).
    pub(crate) fn release(file: &File) {
        if let Some(r) = file.private_arc::<Redirect>() {
            r.tty.release(&r);
        }
    }

    /// Take the file off `tty`'s `O_ASYNC` list (Linux `__tty_hangup`'s
    /// `__tty_fasync(-1, filp, 0)`), under `Tty.files`.
    pub(super) fn fasync_off(&self, tty: &Tty) {
        let p = self.file.load(Ordering::Acquire);
        if p.is_null() {
            return;
        }
        // SAFETY: `p` is this file's address, taken in its `fasync` call
        // (made on the file in its final allocation); the file's
        // release unlists this `Redirect` under `Tty.files`, which the
        // caller holds with it listed, so the file is not yet released
        // and its memory is live.
        let file = unsafe { &*p };
        let _ = fasync_helper(&tty.fasync, file, -1, false);
    }
}

/// The file was hung up (Linux `tty_hung_up_p`).
pub(crate) fn tty_hung_up_p(file: &File) -> bool {
    file.private_ref::<Redirect>()
        .is_some_and(|r| r.hung.load(Ordering::Acquire))
}
