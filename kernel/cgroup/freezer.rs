//! Freezer controller - the `cgroup.freeze` state
//!
//! Linux's freezer stops and resumes every task of a cgroup. Here the
//! frozen flag is stored and reported; no task is stopped by it (BUGS.md,
//! "cgroup controller application gaps").
//!
//! # Control Files
//!
//! - `cgroup.freeze`: Write 1 to freeze, 0 to thaw
//! - `cgroup.events` (core): shows whether it is frozen

use crate::util::kalloc::try_arc;
use alloc::sync::Arc;
use core::any::Any;
use core::fmt::Write;

use crate::fs::seq_file::SeqBuf;
use crate::util::error::KernelError;

use super::CgroupSubsysState;
use super::subsys::{CgroupSubsysOps, ControlFile, CssPrivate};

/// Per-cgroup freezer state: none of its own. The one frozen flag is
/// the cgroup's (`Cgroup::frozen`, set by cgroup.freeze under
/// CGROUP_MUTEX); no task is stopped by it yet (BUGS "cgroup
/// controller application")
#[derive(Default)]
struct FreezerState;

impl CssPrivate for FreezerState {
    fn as_any_arc(self: Arc<Self>) -> Arc<dyn Any + Send + Sync> {
        self
    }
}

/// Freezer controller implementation
pub struct FreezerController;

impl CgroupSubsysOps for FreezerController {
    fn css_alloc(
        &self,
        parent_css: Option<&Arc<CgroupSubsysState>>,
    ) -> Result<Arc<dyn CssPrivate>, KernelError> {
        let _ = parent_css;
        Ok(try_arc(FreezerState)?)
    }

    fn css_free(&self, _css: &CgroupSubsysState) {
        // Nothing to clean up
    }

    fn control_files(&self) -> &'static [ControlFile] {
        &FREEZER_FILES
    }
}

/// Static freezer controller instance
pub static FREEZER_CONTROLLER: FreezerController = FreezerController;

/// Control files for freezer controller (cgroup.events is the core
/// file, which reports the frozen state)
static FREEZER_FILES: [ControlFile; 1] = [ControlFile {
    name: "cgroup.freeze",
    mode: 0o644,
    not_on_root: true,
    read: Some(freeze_read),
    write: Some(freeze_write),
}];

/// Read cgroup.freeze: this cgroup's own setting (Linux
/// cgrp->freezer.freeze, ancestors aside)
fn freeze_read(css: &CgroupSubsysState, out: &mut SeqBuf) -> Result<(), KernelError> {
    let cgroup = css.cgroup().ok_or(KernelError::Io)?;
    let _ = writeln!(out, "{}", u8::from(cgroup.self_frozen()));
    Ok(())
}

/// Write cgroup.freeze ("0" or "1"); the cgroupfs write holds
/// CGROUP_MUTEX, as Linux cgroup_freeze_write under cgroup_mutex
fn freeze_write(css: &CgroupSubsysState, data: &[u8]) -> Result<(), KernelError> {
    let stripped = crate::util::string::strim(crate::util::string::until_nul(data));
    let v = crate::util::kstrtox::kstrtoint(stripped, 0)?;
    let freeze = match v {
        0 => false,
        1 => true,
        _ => return Err(KernelError::Range),
    };
    css.cgroup().ok_or(KernelError::Io)?.set_frozen(freeze)?;
    Ok(())
}
