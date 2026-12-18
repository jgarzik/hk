//! VT font loading (`KDFONTOP`), Unicode maps (`GIO_UNIMAP`/`PIO_UNIMAP`/
//! `PIO_UNIMAPCLR`), screen maps (`GIO_SCRNMAP`/`PIO_SCRNMAP`/
//! `GIO_UNISCRNMAP`/`PIO_UNISCRNMAP`), and palette colormap (`GIO_CMAP`/`PIO_CMAP`)
//! (Linux `drivers/tty/vt/vt.c`, `consolemap.c`).

use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::Ordering;

use crate::uaccess::{copy_from_user, copy_to_user, get_user, put_user};
use crate::util::error::KernelError;

use super::consolemap::{
    UNI_DIRECT_BASE, default_unimap_pairs, get_user_uniscrnmap, set_user_scrnmap,
    set_user_uniscrnmap, uni_to_glyph_with,
};
use super::switch::{VT_EVENT_RESIZE, vt_event_post};
use super::vc::VcState;
use super::{CONSOLE_SEM, FG_CONSOLE, MAX_NR_CONSOLES, VC_TABLE, vt_tty_ptr};

// =============================================================================
// Linux uapi constants & structs (include/uapi/linux/kd.h)
// =============================================================================

pub const KD_FONT_OP_SET: u32 = 0;
pub const KD_FONT_OP_GET: u32 = 1;
pub const KD_FONT_OP_SET_DEFAULT: u32 = 2;
pub const KD_FONT_OP_COPY: u32 = 3;
pub const KD_FONT_OP_SET_TALL: u32 = 4;
pub const KD_FONT_OP_GET_TALL: u32 = 5;

pub const KD_FONT_FLAG_DONT_RECALC: u32 = 1;

pub const MAX_FONT_WIDTH: u32 = 64;
pub const MAX_FONT_HEIGHT: u32 = 128;
pub const MAX_FONT_GLYPHS: u32 = 512;
const MAX_FONT_NAME: usize = 32;

/// Linux `struct console_font_op` (LP64: 32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ConsoleFontOp {
    pub op: u32,
    pub flags: u32,
    pub width: u32,
    pub height: u32,
    pub charcount: u32,
    pub _pad: u32,
    pub data: u64,
}

/// Linux `struct unipair` (4 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unipair {
    pub unicode: u16,
    pub fontpos: u16,
}

/// Linux `struct unimapdesc` (LP64: 16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UnimapDesc {
    pub entry_ct: u16,
    pub _pad: [u8; 6],
    pub entries: u64,
}

crate::pod!(
    ConsoleFontOp { op, flags, width, height, charcount, _pad, data };
    Unipair { unicode, fontpos };
    UnimapDesc { entry_ct, _pad, entries };
);

/// In-kernel console font transfer descriptor exchanged with [`super::consw::Consw`].
pub struct VtFont {
    pub width: u32,
    pub height: u32,
    pub charcount: u32,
    pub vpitch: u32,
    pub data: Vec<u8>,
}

/// Outcome returned by `Consw::con_font_set` / `con_font_default`.
pub struct FontSetResult {
    pub width: u32,
    pub height: u32,
    pub hi_font_mask: u16,
    pub new_size: Option<(usize, usize)>,
}

// =============================================================================
// Colormap (`GIO_CMAP` / `PIO_CMAP`)
// =============================================================================

/// Read the global 16-color VGA palette (48 RGB bytes, Linux `con_get_cmap`).
pub fn con_get_cmap(arg: u64) -> Result<(), KernelError> {
    let cmap = CONSOLE_SEM.lock().default_cmap;
    copy_to_user(arg, &cmap)?;
    Ok(())
}

/// Set the global 16-color VGA palette and update all allocated VCs (Linux `con_set_cmap`).
pub fn con_set_cmap(arg: u64, perm: bool) -> Result<(), KernelError> {
    if !perm {
        return Err(KernelError::NotPermitted);
    }
    let mut cmap = [0u8; 48];
    copy_from_user(&mut cmap, arg, 48)?;

    let mut vcs: Vec<(usize, alloc::sync::Arc<super::vc::Vc>)> = Vec::new();
    vcs.try_reserve_exact(MAX_NR_CONSOLES)
        .map_err(|_| KernelError::OutOfMemory)?;
    let mut g = CONSOLE_SEM.lock();
    g.default_cmap = cmap;
    let fg = FG_CONSOLE.load(Ordering::Acquire);
    {
        let tbl = VC_TABLE.lock();
        for (i, slot) in tbl.iter().enumerate() {
            if let Some(vc) = slot {
                vcs.push((i, alloc::sync::Arc::clone(vc)));
            }
        }
    }
    for (i, vc) in &vcs {
        // SAFETY: `CONSOLE_SEM` is held.
        let sw = unsafe { vc.ctl() }.sw;
        let mut st = vc.draw.lock();
        st.palette = cmap;
        if *i == fg && !st.kd_graphics {
            sw.con_set_palette(&st);
            st.mark_dirty_all();
            st.flush_to(sw);
        }
    }
    Ok(())
}

// =============================================================================
// Screen maps (`GIO_SCRNMAP` / `PIO_SCRNMAP` / `GIO_UNISCRNMAP` / `PIO_UNISCRNMAP`)
// =============================================================================

pub fn con_get_scrnmap(arg: u64) -> Result<(), KernelError> {
    let fg = FG_CONSOLE.load(Ordering::Acquire);
    let mut umap = crate::util::kalloc::try_box_array(|| 0u16)?;
    *umap = get_user_uniscrnmap();
    let mut out = [0u8; 256];
    {
        let _g = CONSOLE_SEM.lock();
        let vc = VC_TABLE.lock()[fg].clone();
        if let Some(vc) = vc {
            let st = vc.draw.lock();
            let custom = st.unimap.as_deref().map(Vec::as_slice);
            for (i, &u) in umap.iter().enumerate() {
                let g = uni_to_glyph_with(u32::from(u), custom, false);
                out[i] = if g <= 0xff { g as u8 } else { 0 };
            }
        } else {
            for (i, &u) in umap.iter().enumerate() {
                out[i] = if (u & !0xff) == UNI_DIRECT_BASE {
                    (u & 0xff) as u8
                } else {
                    0
                };
            }
        }
    }
    copy_to_user(arg, &out)?;
    Ok(())
}

pub fn con_set_scrnmap(arg: u64, perm: bool) -> Result<(), KernelError> {
    if !perm {
        return Err(KernelError::NotPermitted);
    }
    let mut inbuf = [0u8; 256];
    copy_from_user(&mut inbuf, arg, 256)?;
    let _g = CONSOLE_SEM.lock();
    set_user_scrnmap(&inbuf);
    Ok(())
}

pub fn con_get_uniscrnmap(arg: u64) -> Result<(), KernelError> {
    let mut umap = crate::util::kalloc::try_box_array(|| 0u16)?;
    {
        let _g = CONSOLE_SEM.lock();
        *umap = get_user_uniscrnmap();
    }
    // SAFETY: `[u16; 256]` is 512 initialized native-endian bytes with no padding.
    let bytes = unsafe { core::slice::from_raw_parts(umap.as_ptr().cast::<u8>(), 512) };
    copy_to_user(arg, bytes)?;
    Ok(())
}

pub fn con_set_uniscrnmap(arg: u64, perm: bool) -> Result<(), KernelError> {
    if !perm {
        return Err(KernelError::NotPermitted);
    }
    let mut umap = crate::util::kalloc::try_box_array(|| 0u16)?;
    // SAFETY: `[u16; 256]` is 512 writable bytes with no padding.
    let bytes = unsafe { core::slice::from_raw_parts_mut(umap.as_mut_ptr().cast::<u8>(), 512) };
    copy_from_user(bytes, arg, 512)?;
    let _g = CONSOLE_SEM.lock();
    set_user_uniscrnmap(*umap);
    Ok(())
}

// =============================================================================
// Unicode-to-font maps (`GIO_UNIMAP` / `PIO_UNIMAP` / `PIO_UNIMAPCLR`)
// =============================================================================

type SharedUnimap = alloc::sync::Arc<Vec<(u16, u16)>>;

pub fn con_clear_unimap(vc_idx: usize, arg: u64, perm: bool) -> Result<(), KernelError> {
    if !perm {
        return Err(KernelError::NotPermitted);
    }
    // Linux `do_unimap_ioctl(PIO_UNIMAPCLR)` validates the `struct unimapinit` (6 bytes) pointer.
    let mut ui = [0u8; 6];
    copy_from_user(&mut ui, arg, 6)?;
    let empty = crate::util::kalloc::try_arc(Vec::new())?;
    // Pre-reserve outside spinlocks so `old_maps.push` never allocates atomically.
    let mut old_maps: Vec<SharedUnimap> = Vec::new();
    old_maps
        .try_reserve_exact(super::MAX_NR_CONSOLES)
        .map_err(|_| KernelError::OutOfMemory)?;
    let old_global = {
        let mut g = CONSOLE_SEM.lock();
        if VC_TABLE.lock()[vc_idx].is_none() {
            return Err(KernelError::NoDeviceOrAddress);
        }
        let prev_g = g.unimap.replace(alloc::sync::Arc::clone(&empty));
        for i in 0..super::MAX_NR_CONSOLES {
            let Some(vc) = VC_TABLE.lock()[i].clone() else {
                continue;
            };
            if let Some(prev) = vc
                .draw
                .lock()
                .unimap
                .replace(alloc::sync::Arc::clone(&empty))
            {
                old_maps.push(prev);
            }
        }
        prev_g
    };
    drop(old_global);
    drop(old_maps);
    Ok(())
}

pub fn con_set_unimap(vc_idx: usize, arg: u64, perm: bool) -> Result<(), KernelError> {
    if !perm {
        return Err(KernelError::NotPermitted);
    }
    let desc: UnimapDesc = get_user(arg)?;
    let ct = usize::from(desc.entry_ct);
    let mut user_pairs: Vec<Unipair> = Vec::new();
    if ct > 0 {
        user_pairs
            .try_reserve_exact(ct)
            .map_err(|_| KernelError::OutOfMemory)?;
        let byte_len = ct * size_of::<Unipair>();
        let mut raw = Vec::new();
        raw.try_reserve_exact(byte_len)
            .map_err(|_| KernelError::OutOfMemory)?;
        raw.resize(byte_len, 0u8);
        copy_from_user(&mut raw, desc.entries, byte_len)?;
        for chunk in raw.as_chunks::<{ size_of::<Unipair>() }>().0 {
            user_pairs.push(Unipair {
                unicode: u16::from_ne_bytes([chunk[0], chunk[1]]),
                fontpos: u16::from_ne_bytes([chunk[2], chunk[3]]),
            });
        }
    }

    // Pre-reserve outside spinlocks so `old_maps.push` never allocates atomically.
    let mut old_maps: Vec<SharedUnimap> = Vec::new();
    old_maps
        .try_reserve_exact(super::MAX_NR_CONSOLES)
        .map_err(|_| KernelError::OutOfMemory)?;
    let old_global = {
        let mut g = CONSOLE_SEM.lock();
        if VC_TABLE.lock()[vc_idx].is_none() {
            return Err(KernelError::NoDeviceOrAddress);
        }
        let base_pairs: Vec<(u16, u16)> = match g.unimap.as_deref() {
            Some(v) => {
                let mut copy = Vec::new();
                copy.try_reserve_exact(v.len())
                    .map_err(|_| KernelError::OutOfMemory)?;
                copy.extend_from_slice(v);
                copy
            }
            None => default_unimap_pairs()?,
        };
        // O(N log N) merge: pack (unicode:16, seq:32, fontpos:16) into u64 so
        // sorting uses minimal stack and half the memory; keep last entry per unicode.
        let mut merged: Vec<u64> = Vec::new();
        let total_cap = base_pairs.len().saturating_add(user_pairs.len());
        merged
            .try_reserve_exact(total_cap)
            .map_err(|_| KernelError::OutOfMemory)?;
        for &(u, f) in &base_pairs {
            merged.push((u64::from(u) << 48) | u64::from(f));
        }
        for (i, p) in user_pairs.into_iter().enumerate() {
            if p.fontpos < MAX_FONT_GLYPHS as u16 {
                let seq = (i as u64 + 1) & 0xffff_ffff;
                merged.push((u64::from(p.unicode) << 48) | (seq << 16) | u64::from(p.fontpos));
            }
        }
        merged.sort_unstable();
        let mut new_pairs: Vec<(u16, u16)> = Vec::new();
        new_pairs
            .try_reserve_exact(merged.len())
            .map_err(|_| KernelError::OutOfMemory)?;
        for packed in merged {
            let u = (packed >> 48) as u16;
            let f = (packed & 0xffff) as u16;
            if let Some(last) = new_pairs.last_mut()
                && last.0 == u
            {
                last.1 = f;
            } else {
                new_pairs.push((u, f));
            }
        }
        let shared = crate::util::kalloc::try_arc(new_pairs)?;
        let prev_g = g.unimap.replace(alloc::sync::Arc::clone(&shared));
        for i in 0..super::MAX_NR_CONSOLES {
            let Some(vc) = VC_TABLE.lock()[i].clone() else {
                continue;
            };
            if let Some(prev) = vc
                .draw
                .lock()
                .unimap
                .replace(alloc::sync::Arc::clone(&shared))
            {
                old_maps.push(prev);
            }
        }
        prev_g
    };
    drop(old_global);
    drop(old_maps);
    Ok(())
}

pub fn con_get_unimap(vc_idx: usize, arg: u64, perm: bool) -> Result<(), KernelError> {
    if !perm && FG_CONSOLE.load(Ordering::Acquire) != vc_idx {
        return Err(KernelError::NotPermitted);
    }
    let desc: UnimapDesc = get_user(arg)?;
    let ct = usize::from(desc.entry_ct);

    let pairs: Vec<(u16, u16)> = {
        let g = CONSOLE_SEM.lock();
        if VC_TABLE.lock()[vc_idx].is_none() {
            return Err(KernelError::NoDeviceOrAddress);
        }
        match g.unimap.as_deref() {
            Some(v) => {
                let mut copy = Vec::new();
                copy.try_reserve_exact(v.len())
                    .map_err(|_| KernelError::OutOfMemory)?;
                copy.extend_from_slice(v);
                copy
            }
            None => default_unimap_pairs()?,
        }
    };

    let ect = pairs.len().min(usize::from(u16::MAX));
    let to_copy = ect.min(ct);
    if to_copy > 0 {
        let byte_len = to_copy * size_of::<Unipair>();
        let mut raw = Vec::new();
        raw.try_reserve_exact(byte_len)
            .map_err(|_| KernelError::OutOfMemory)?;
        for &(unicode, fontpos) in pairs.iter().take(to_copy) {
            raw.extend_from_slice(&unicode.to_ne_bytes());
            raw.extend_from_slice(&fontpos.to_ne_bytes());
        }
        copy_to_user(desc.entries, &raw)?;
    }
    put_user(arg, ect as u16)?;
    if ect > ct {
        return Err(KernelError::OutOfMemory);
    }
    Ok(())
}

// =============================================================================
// Font operations (`KDFONTOP`)
// =============================================================================

pub fn con_font_op(vc_idx: usize, arg: u64, perm: bool) -> Result<(), KernelError> {
    let mut op: ConsoleFontOp = get_user(arg)?;
    if !perm && op.op != KD_FONT_OP_GET {
        return Err(KernelError::NotPermitted);
    }
    match op.op {
        KD_FONT_OP_SET | KD_FONT_OP_SET_TALL => con_font_set(vc_idx, &op),
        KD_FONT_OP_GET | KD_FONT_OP_GET_TALL => {
            con_font_get(vc_idx, &mut op)?;
            put_user(arg, op)?;
            Ok(())
        }
        KD_FONT_OP_SET_DEFAULT => {
            con_font_default(vc_idx, &mut op)?;
            put_user(arg, op)?;
            Ok(())
        }
        KD_FONT_OP_COPY => Err(KernelError::InvalidArgument),
        _ => Err(KernelError::NotImplemented),
    }
}

fn con_font_get(vc_idx: usize, op: &mut ConsoleFontOp) -> Result<(), KernelError> {
    let vpitch = if op.op == KD_FONT_OP_GET_TALL {
        op.height
    } else {
        32
    };
    if vpitch > MAX_FONT_HEIGHT {
        return Err(KernelError::InvalidArgument);
    }
    let want_data = op.data != 0;

    let font = {
        let _g = CONSOLE_SEM.lock();
        let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
            return Err(KernelError::NoDeviceOrAddress);
        };
        if vc.draw.lock().kd_graphics {
            return Err(KernelError::InvalidArgument);
        }
        // SAFETY: `CONSOLE_SEM` is held.
        let sw = unsafe { vc.ctl() }.sw;
        sw.con_font_get(vc_idx, vpitch, want_data)?
    };

    if want_data && font.charcount > op.charcount {
        return Err(KernelError::NoSpace);
    }
    if font.width > op.width || font.height > op.height {
        return Err(KernelError::NoSpace);
    }

    op.width = font.width;
    op.height = font.height;
    op.charcount = font.charcount;

    if want_data {
        let expected = (font.width.div_ceil(8) as usize)
            .saturating_mul(vpitch as usize)
            .saturating_mul(font.charcount as usize);
        let len = expected.min(font.data.len());
        if len > 0 {
            copy_to_user(op.data, &font.data[..len])?;
        }
    }
    Ok(())
}

fn con_font_set(vc_idx: usize, op: &ConsoleFontOp) -> Result<(), KernelError> {
    let vpitch = if op.op == KD_FONT_OP_SET_TALL {
        op.height
    } else {
        32
    };
    if op.data == 0
        || op.charcount == 0
        || op.charcount > MAX_FONT_GLYPHS
        || op.width == 0
        || op.width > MAX_FONT_WIDTH
        || op.height == 0
        || op.height > MAX_FONT_HEIGHT
        || vpitch < op.height
    {
        return Err(KernelError::InvalidArgument);
    }
    let size = (op.width.div_ceil(8) as usize)
        .checked_mul(vpitch as usize)
        .and_then(|v| v.checked_mul(op.charcount as usize))
        .ok_or(KernelError::NoSpace)?;
    let max_size = (MAX_FONT_GLYPHS * MAX_FONT_WIDTH * MAX_FONT_HEIGHT) as usize;
    if size > max_size {
        return Err(KernelError::NoSpace);
    }

    let mut data = Vec::new();
    data.try_reserve_exact(size)
        .map_err(|_| KernelError::OutOfMemory)?;
    data.resize(size, 0u8);
    copy_from_user(&mut data, op.data, size)?;

    let font = VtFont {
        width: op.width,
        height: op.height,
        charcount: op.charcount,
        vpitch,
        data,
    };

    let recalc = (op.flags & KD_FONT_FLAG_DONT_RECALC) == 0;
    let (fg, resized) = {
        let g = CONSOLE_SEM.lock();
        let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
            return Err(KernelError::NoDeviceOrAddress);
        };
        // SAFETY: `CONSOLE_SEM` is held.
        let sw = unsafe { vc.ctl() }.sw;
        {
            let st = vc.draw.lock();
            if st.kd_graphics {
                return Err(KernelError::InvalidArgument);
            }
            if vc_idx == FG_CONSOLE.load(Ordering::Acquire) {
                sw.con_cursor(&st, false);
            }
        }
        let r = sw.con_font_set(vc_idx, &font, op.flags)?;
        apply_font_result_locked(&g, sw, &r, recalc)
    };
    notify_font_resize(fg, &resized);
    Ok(())
}

fn con_font_default(vc_idx: usize, op: &mut ConsoleFontOp) -> Result<(), KernelError> {
    let mut name_buf = [0u8; MAX_FONT_NAME];
    let name_opt = if op.data != 0 {
        let mut len = 0usize;
        while len + 1 < name_buf.len() {
            let b: u8 = get_user(op.data.wrapping_add(len as u64))?;
            if b == 0 {
                break;
            }
            name_buf[len] = b;
            len += 1;
        }
        Some(core::str::from_utf8(&name_buf[..len]).unwrap_or(""))
    } else {
        None
    };

    let (r, fg, resized) = {
        let g = CONSOLE_SEM.lock();
        let Some(vc) = VC_TABLE.lock()[vc_idx].clone() else {
            return Err(KernelError::NoDeviceOrAddress);
        };
        // SAFETY: `CONSOLE_SEM` is held.
        let sw = unsafe { vc.ctl() }.sw;
        {
            let st = vc.draw.lock();
            if st.kd_graphics {
                return Err(KernelError::InvalidArgument);
            }
            if vc_idx == FG_CONSOLE.load(Ordering::Acquire) {
                sw.con_cursor(&st, false);
            }
        }
        let r = sw.con_font_default(vc_idx, name_opt)?;
        let (fg, resized) = apply_font_result_locked(&g, sw, &r, true);
        (r, fg, resized)
    };
    notify_font_resize(fg, &resized);
    op.width = r.width;
    op.height = r.height;
    Ok(())
}

/// Apply updated `hi_font_mask`, optional resize, and foreground redraw for all
/// VCs bound to `sw` while `CONSOLE_SEM` remains held continuously.
fn apply_font_result_locked(
    _g: &super::VtGlobal,
    sw: &'static dyn super::consw::Consw,
    r: &FontSetResult,
    recalc: bool,
) -> (usize, [Option<(u16, u16)>; MAX_NR_CONSOLES]) {
    let mut resized: [Option<(u16, u16)>; MAX_NR_CONSOLES] = [None; MAX_NR_CONSOLES];
    let fg = FG_CONSOLE.load(Ordering::Acquire);
    for (i, slot) in resized.iter_mut().enumerate() {
        let Some(vc) = VC_TABLE.lock()[i].clone() else {
            continue;
        };
        // SAFETY: `CONSOLE_SEM` is held.
        let vc_sw = unsafe { vc.ctl() }.sw;
        if !core::ptr::eq(
            core::ptr::from_ref(vc_sw).cast::<()>(),
            core::ptr::from_ref(sw).cast::<()>(),
        ) {
            continue;
        }
        if recalc
            && let Some((cols, rows)) = r.new_size
            && let Ok((ns, nu)) = VcState::alloc_buffers(cols, rows)
        {
            let old_bufs = {
                let mut st = vc.draw.lock();
                let old = st.resize_with_buffers(cols, rows, ns, nu);
                let _ = sw.con_resize(&mut st, cols, rows);
                old
            };
            drop(old_bufs);
            *slot = Some((cols as u16, rows as u16));
        }
        let mut st = vc.draw.lock();
        st.set_hi_font_mask(r.hi_font_mask);
        if i == fg && !st.kd_graphics {
            st.mark_dirty_all();
            st.flush_to(sw);
        }
    }
    (fg, resized)
}

/// Update TTY winsizes and post `VT_EVENT_RESIZE` after releasing `CONSOLE_SEM`.
fn notify_font_resize(fg: usize, resized: &[Option<(u16, u16)>; MAX_NR_CONSOLES]) {
    let mut any_resized = false;
    for (i, slot) in resized.iter().enumerate() {
        if let Some((c, r_rows)) = *slot {
            any_resized = true;
            if let Some(tty) = vt_tty_ptr(i) {
                tty.do_resize(crate::tty::Winsize {
                    ws_row: r_rows,
                    ws_col: c,
                    ws_xpixel: 0,
                    ws_ypixel: 0,
                });
            }
        }
    }
    if any_resized {
        vt_event_post(VT_EVENT_RESIZE, fg, fg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_font_unimap_layouts() {
        assert_eq!(size_of::<ConsoleFontOp>(), 32);
        assert_eq!(size_of::<Unipair>(), 4);
        assert_eq!(size_of::<UnimapDesc>(), 16);
    }
}
