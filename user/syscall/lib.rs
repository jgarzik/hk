//! Linux syscall wrappers for hk kernel testing
//!
//! `arch/` holds what differs between x86-64 and aarch64: the one `unsafe`
//! entry (`syscall6`), the syscall numbers, a few structures, and the legacy
//! calls (open, fork, dup2, ...), which aarch64 makes through their modern
//! counterparts (openat, clone, dup3). Every other wrapper exists once, in
//! the file of its subsystem.

#![no_std]

#[macro_use]
mod arg;
mod arch;
mod buf;
mod cmd;
mod types;

mod aio;
mod fs;
mod io;
mod ipc;
mod map;
mod mm;
mod mount;
mod net;
mod process;
mod sched;
mod signal;
mod space;
mod sys;
mod time;

pub use arch::*;
pub use buf::*;
pub use cmd::*;
pub use types::*;

pub use aio::*;
pub use fs::*;
pub use io::*;
pub use ipc::*;
pub use map::*;
pub use mm::*;
pub use mount::*;
pub use net::*;
pub use process::*;
pub use sched::*;
pub use signal::*;
pub use space::*;
pub use sys::*;
pub use time::*;
