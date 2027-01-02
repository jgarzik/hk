//! Cgroup subsystem (controller) traits and types
//!
//! This module defines the interface that all cgroup controllers must implement.

use alloc::sync::Arc;
use core::any::Any;

use crate::fs::seq_file::SeqBuf;
use crate::task::Pid;
use crate::util::error::KernelError;

use super::CgroupSubsysState;

/// Controller type identifier
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum ControllerType {
    Pids = 0,
    Freezer = 1,
    Cpu = 2,
    Memory = 3,
    Io = 4,
}

impl ControllerType {
    /// Total number of registered controllers (for fixed-size arrays).
    pub const COUNT: usize = 5;

    /// Fixed array index for this controller (`0..Self::COUNT`).
    pub const fn idx(self) -> usize {
        self as usize
    }

    /// Get the controller name for cgroupfs
    pub fn name(&self) -> &'static str {
        match self {
            ControllerType::Pids => "pids",
            ControllerType::Freezer => "freezer",
            ControllerType::Cpu => "cpu",
            ControllerType::Memory => "memory",
            ControllerType::Io => "io",
        }
    }

    /// Parse controller name
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "pids" => Some(ControllerType::Pids),
            "freezer" => Some(ControllerType::Freezer),
            "cpu" => Some(ControllerType::Cpu),
            "memory" => Some(ControllerType::Memory),
            "io" => Some(ControllerType::Io),
            _ => None,
        }
    }

    /// Get all controller types
    pub fn all() -> &'static [ControllerType] {
        &[
            ControllerType::Pids,
            ControllerType::Freezer,
            ControllerType::Cpu,
            ControllerType::Memory,
            ControllerType::Io,
        ]
    }
}

/// Trait for controller-specific CSS private data
///
/// Each controller stores its per-cgroup state in a struct implementing this trait.
pub trait CssPrivate: Send + Sync + Any {
    /// Downcast Arc to concrete type
    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync>;
}

/// Cgroup subsystem (controller) operations
///
/// Each resource controller implements this trait to provide its specific behavior.
pub trait CgroupSubsysOps: Send + Sync {
    /// Allocate CSS private data for a new cgroup
    ///
    /// Called when a cgroup enables this controller.
    /// `parent_css` is the parent's CSS (None for root cgroup).
    fn css_alloc(
        &self,
        parent_css: Option<&Arc<CgroupSubsysState>>,
    ) -> Result<Arc<dyn CssPrivate>, KernelError>;

    /// Free CSS private data
    ///
    /// Called when controller is disabled or cgroup is removed.
    fn css_free(&self, css: &CgroupSubsysState);

    /// Check if a task can be attached to this cgroup
    ///
    /// Called before task migration. Return Err to reject.
    fn can_attach(&self, _css: &CgroupSubsysState, _pid: Pid) -> Result<(), KernelError> {
        Ok(())
    }

    /// Commit a task's move into a cgroup (Linux ss->attach, void):
    /// cannot fail, since the threads before it have already moved;
    /// refusing belongs in `can_attach`. Called under a spin lock (the
    /// task's `Task.cgroup` in a migration, the cgroup's `tasks` when
    /// subtree_control enables the controller): it neither sleeps nor
    /// allocates.
    fn attach(&self, _css: &CgroupSubsysState, _pid: Pid) {}

    /// A task leaves a cgroup, or the controller is disabled for the
    /// cgroup it is in; called as `attach` is
    fn detach(&self, _css: &CgroupSubsysState, _pid: Pid) {}

    /// Admit a new task into this cgroup before it exists (Linux
    /// ->can_fork, on the child's target css): take what it will hold,
    /// or Err (EAGAIN past a limit)
    fn can_fork(&self, _css: &CgroupSubsysState) -> Result<(), KernelError> {
        Ok(())
    }

    /// The fork failed after `can_fork` admitted it: give back what it
    /// took (Linux ->cancel_fork)
    fn cancel_fork(&self, _css: &CgroupSubsysState) {}

    /// Called when a task exits
    fn exit(&self, _css: &CgroupSubsysState, _pid: Pid) {}

    /// Get control files exposed by this controller
    fn control_files(&self) -> &'static [ControlFile];
}

/// Type alias for control file read callback
pub type ControlFileReadFn = fn(&CgroupSubsysState, &mut SeqBuf) -> Result<(), KernelError>;

/// Type alias for control file write callback
pub type ControlFileWriteFn = fn(&CgroupSubsysState, &[u8]) -> Result<(), KernelError>;

/// Control file descriptor for cgroupfs
///
/// Defines a readable/writable control file in the cgroup directory.
pub struct ControlFile {
    /// Filename (e.g., "pids.max", "cpu.weight")
    pub name: &'static str,

    /// File mode (typically 0o644 for writable, 0o444 for read-only)
    pub mode: u16,

    /// Omit on the root cgroup (Linux `CFTYPE_NOT_ON_ROOT`)
    pub not_on_root: bool,

    /// Read callback: generate file content
    pub read: Option<ControlFileReadFn>,

    /// Write callback: handle file write
    pub write: Option<ControlFileWriteFn>,
}
