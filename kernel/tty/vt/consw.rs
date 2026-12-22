//! Console renderer backend trait (`Consw`, Linux `struct consw`).
//!
//! Every `Consw` method except `con_startup` is invoked with `Vc.draw` held
//! (and `CONSOLE_SEM` held except on the panic path), so renderer methods must
//! never sleep or allocate.

use crate::util::error::KernelError;

use super::font::{FontSetResult, VtFont};
use super::vc::VcState;

/// Direction for [`Consw::con_scroll`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrollDir {
    Up,
    Down,
}

/// Blank mode passed to [`Consw::con_blank`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlankMode {
    Unblank,
    Normal,
    VsyncSuspend,
    HsyncSuspend,
    PowerDown,
}

/// Text attribute inputs passed to [`Consw::con_build_attr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CellAttrSpec {
    pub color: u8,
    pub intensity: u8,
    pub blink: bool,
    pub underline: bool,
    pub reverse: bool,
    pub italic: bool,
}

/// Virtual console screen renderer backend (Linux `struct consw`).
pub trait Consw: Send + Sync {
    /// Short backend name (e.g. `"dummy device"`, `"VGA+"`, `"frame buffer device"`).
    #[expect(dead_code, reason = "Consw trait method implemented by vgacon")]
    fn name(&self) -> &'static str;

    /// Native character grid geometry `(cols, rows)` for this renderer.
    fn default_size(&self) -> (usize, usize) {
        (super::dummycon::DUMMY_COLS, super::dummycon::DUMMY_ROWS)
    }

    /// One-time backend startup (called under `CONSOLE_SEM`). Returns `true` if
    /// hardware/backing is available.
    fn con_startup(&self) -> bool {
        true
    }

    /// Initialize a VC's dimensions and renderer state.
    /// When `init` is true, sets `vc.cols`/`vc.rows` to the renderer's native
    /// geometry and allocates/resizes the screen buffer.
    fn con_init(&self, vc: &mut VcState, init: bool);

    /// Tear down per-VC renderer state.
    fn con_deinit(&self, vc: &mut VcState) {
        let _ = vc;
    }

    /// Clear a rectangle `(sy, sx)` of size `(height, width)` with `vc.erase_char`.
    #[expect(dead_code, reason = "Consw trait method implemented by vgacon")]
    fn con_clear(&self, vc: &VcState, sy: usize, sx: usize, height: usize, width: usize) {
        let _ = (vc, sy, sx, height, width);
    }

    /// Draw `cells` starting at row `ypos`, column `xpos`.
    fn con_putcs(&self, vc: &VcState, cells: &[u16], ypos: usize, xpos: usize) {
        let _ = (vc, cells, ypos, xpos);
    }

    /// Show (`enable == true`) or hide (`enable == false`) the hardware/drawn cursor.
    fn con_cursor(&self, vc: &VcState, enable: bool) {
        let _ = (vc, enable);
    }

    /// True if [`con_scroll`](Self::con_scroll) copies renderer memory directly
    /// (e.g. `vgacon`), requiring pending dirty rows to be flushed beforehand.
    fn supports_hw_scroll(&self) -> bool {
        false
    }

    /// Scroll lines `top..bottom` by `lines` in `dir`.
    /// Returns `true` if the renderer updated the visible display; returns `false`
    /// to ask the VT core to redraw dirty rows via `con_putcs`.
    fn con_scroll(
        &self,
        vc: &VcState,
        top: usize,
        bottom: usize,
        dir: ScrollDir,
        lines: usize,
    ) -> bool {
        let _ = (vc, top, bottom, dir, lines);
        false
    }

    /// Switch the visible display to `vc`. Returns `true` if the VT core should
    /// perform a full redraw of `vc`.
    fn con_switch(&self, vc: &VcState) -> bool {
        let _ = vc;
        false
    }

    /// Blank or unblank the display. Returns `true` if the core should redraw on unblank.
    fn con_blank(&self, vc: &VcState, mode: BlankMode) -> bool {
        let _ = (vc, mode);
        false
    }

    /// Notify renderer of a resize to `(cols, rows)`.
    fn con_resize(&self, vc: &mut VcState, cols: usize, rows: usize) -> bool {
        let _ = (vc, cols, rows);
        false
    }

    /// Update hardware palette from `vc.palette`.
    fn con_set_palette(&self, vc: &VcState) {
        let _ = vc;
    }

    /// Hardware scrollback delta (VGA RAM only; no-op elsewhere).
    fn con_scrolldelta(&self, vc: &VcState, lines: i32) {
        let _ = (vc, lines);
    }

    /// Build a 16-bit screen cell attribute byte from `VcState` attributes.
    /// Returns `None` to use the VT core's standard VGA attribute builder.
    fn con_build_attr(&self, vc: &VcState, spec: CellAttrSpec) -> Option<u8> {
        let _ = (vc, spec);
        None
    }

    /// Read the active console font (called under `CONSOLE_SEM`, NOT `Vc.draw`).
    fn con_font_get(
        &self,
        _vc_num: usize,
        _vpitch: u32,
        _want_data: bool,
    ) -> Result<VtFont, KernelError> {
        Err(KernelError::NotImplemented)
    }

    /// Load a console font (called under `CONSOLE_SEM`, NOT `Vc.draw`).
    fn con_font_set(
        &self,
        _vc_num: usize,
        _font: &VtFont,
        _flags: u32,
    ) -> Result<FontSetResult, KernelError> {
        Err(KernelError::NotImplemented)
    }

    /// Restore the default console font (called under `CONSOLE_SEM`, NOT `Vc.draw`).
    fn con_font_default(
        &self,
        _vc_num: usize,
        _name: Option<&str>,
    ) -> Result<FontSetResult, KernelError> {
        Err(KernelError::NotImplemented)
    }
}
