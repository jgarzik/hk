//! TTY Subsystem
//!
//! This module implements the TTY (teletype) layer, which sits between
//! the character device layer and hardware drivers.
//!
//! ## Architecture
//!
//! ```text
//! User space read/write
//!        ↓
//! Character device (/dev/ttyS0, /dev/ttyUSB0, /dev/console, /dev/tty, /dev/ptmx)
//!        ↓
//! TTY core (`core`, `chardev`, `redirect`) - manages Tty struct, termios
//!        ↓
//! Line discipline (`n_tty`) - transforms byte streams (echo, editing)
//!        ↓
//! TTY driver (`driver`, `serial_core`, `pty`, `vt`) - talks to hardware/virtual backend
//!        ↓
//! Hardware
//! ```
//!
//! ## Submodules
//!
//! - `core`: `Tty`, `TtyPort`, `CharDevice` I/O, hangup, `vhangup(2)`
//! - `driver`: `TtyDriver` trait
//! - `chardev`: unified `TtyCharNode<P>` / `TtyOpenPolicy`, `/dev/tty`, `/dev/console`, `/sys/class/tty`
//! - `redirect`: per-file `Redirect` binding (`tty_file_private`) and hangup checks
//! - `console`: `TtyConsole` adapter and `/sys/class/tty/console/active`
//! - `n_tty`: N_TTY line discipline (cooked/raw input, echo, flow control)
//! - `flip`: IRQ-safe flip ring buffers and `SYSTEM_UNBOUND_WQ` drain work
//! - `jobctrl`: controlling terminals and job control
//! - `ioctl`: TTY ioctl dispatch
//! - `serial_core`: UART core (`UartPort`, `UartOps`, `UartDevice`, `UartTty`)
//! - `pty`: Unix98 pseudo-terminals (`/dev/ptmx`, `/dev/pts/*`)
//! - `vt`: virtual consoles (`/dev/tty0..63`, `Consw`, keyboard)

pub mod chardev;
pub mod console;
pub mod core;
pub mod driver;
pub mod flip;
pub mod ioctl;
pub mod jobctrl;
pub mod n_tty;
pub mod pty;
pub mod redirect;
pub mod serial_core;
pub mod termios;
pub mod vt;

pub use chardev::{
    TtyCharNode, TtyOpenPolicy, init_tty_chardevs, tty_chardev, tty_class, tty_register_device,
};
pub use console::{TtyConsole, console_active_changed};
pub use core::{Tty, TtyPort, sys_vhangup};
pub use driver::TtyDriver;
pub(crate) use redirect::{Redirect, Via, tty_hung_up_p};
pub use serial_core::SerialStruct;
pub use termios::{Termios, Winsize};
