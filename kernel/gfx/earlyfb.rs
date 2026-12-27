//! Boot console on the firmware framebuffer (`earlycon=efifb`, Linux
//! drivers/firmware/efi/earlycon.c): shows printk output, and a panic,
//! from `ioremap` up to the takeover by the `tty0` console. A machine
//! booted by UEFI without a serial port has no other output that early.
//!
//! Keeps the text in a shadow array: framebuffer reads are uncached and
//! very slow, so scrolling redraws the cells that changed.

use crate::gfx::fb::FbSurface;
use crate::gfx::fb::{BOOT_FRAMEBUFFER, Color};
use crate::gfx::font::DEFAULT_FONT;
use crate::mm::pgtable::mmio::IoMem;
use crate::printk::console::{ConsoleDriver, ConsoleFlags, register_console};
use crate::sync::IrqSpinlock;

/// Text size limits; a larger screen is used in part
const MAX_COLS: usize = 160;
const MAX_ROWS: usize = 64;

const FG: Color = Color::new(170, 170, 170);

struct EarlyFb {
    surface: Option<FbSurface>,
    cols: usize,
    rows: usize,
    x: usize,
    y: usize,
    text: [[u8; MAX_COLS]; MAX_ROWS],
}

impl EarlyFb {
    const fn new() -> Self {
        Self {
            surface: None,
            cols: 0,
            rows: 0,
            x: 0,
            y: 0,
            text: [[b' '; MAX_COLS]; MAX_ROWS],
        }
    }

    /// Start on a cleared `surface`; false if it is smaller than a cell
    fn attach(&mut self, surface: FbSurface) -> bool {
        self.cols = (surface.width() as usize / usize::from(DEFAULT_FONT.width)).min(MAX_COLS);
        self.rows = (surface.height() as usize / usize::from(DEFAULT_FONT.height)).min(MAX_ROWS);
        if self.cols == 0 || self.rows == 0 {
            return false;
        }
        surface.clear(Color::BLACK);
        self.surface = Some(surface);
        true
    }

    /// Show `c` in a cell, unless it is there already
    fn set(&mut self, x: usize, y: usize, c: u8) {
        if self.text[y][x] == c {
            return;
        }
        self.text[y][x] = c;
        if let Some(s) = &self.surface {
            let glyph = DEFAULT_FONT.glyph(c);
            s.blit_glyph(x as u32, y as u32, &DEFAULT_FONT, glyph, FG, Color::BLACK);
        }
    }

    fn newline(&mut self) {
        self.x = 0;
        if self.y + 1 < self.rows {
            self.y += 1;
            return;
        }
        for y in 0..self.rows {
            for x in 0..self.cols {
                let below = if y + 1 < self.rows {
                    self.text[y + 1][x]
                } else {
                    b' '
                };
                self.set(x, y, below);
            }
        }
    }

    fn put_byte(&mut self, c: u8) {
        match c {
            b'\n' => self.newline(),
            b'\r' => self.x = 0,
            b'\t' => {
                self.x = (self.x + 8) & !7;
                if self.x >= self.cols {
                    self.newline();
                }
            }
            0x20..=0x7e => {
                // Wrap before a character, not after the last column, so
                // a full line and its newline take one row
                if self.x >= self.cols {
                    self.newline();
                }
                self.set(self.x, self.y, c);
                self.x += 1;
            }
            _ => {}
        }
    }
}

struct EarlyFbConsole {
    state: IrqSpinlock<EarlyFb>,
}

impl ConsoleDriver for EarlyFbConsole {
    fn name(&self) -> &str {
        "efifb0"
    }

    fn write(&self, data: &[u8]) {
        // Busy: a panic interrupted the holder on this CPU
        let Some(mut st) = self.state.try_lock() else {
            return;
        };
        if st.surface.is_some() {
            for &b in data {
                st.put_byte(b);
            }
        }
    }
}

static EARLY_FB: EarlyFbConsole = EarlyFbConsole {
    state: IrqSpinlock::new(EarlyFb::new()),
};

/// Register the console if `earlycon=efifb` was passed and the firmware
/// left a framebuffer. Lines already in the log are replayed on it.
///
/// # Safety
/// Once, at boot, after `ioremap::init` and with the boot framebuffer
/// reserved from the frame allocator
pub unsafe fn init() {
    if !crate::cmdline::earlycon_efifb() {
        return;
    }
    let Some(info) = BOOT_FRAMEBUFFER.get() else {
        return;
    };
    // SAFETY: firmware framebuffer, not allocator RAM (caller contract)
    let Some(io) = (unsafe { IoMem::ioremap_wc(info.phys_addr, info.size as usize) }) else {
        crate::printkln!("earlycon: cannot map the framebuffer");
        return;
    };
    if EARLY_FB.state.lock().attach(FbSurface::new(info, io)) {
        register_console(
            &EARLY_FB,
            ConsoleFlags::BOOT | ConsoleFlags::ENABLED | ConsoleFlags::PRINTBUFFER,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gfx::fb::{FramebufferInfo, PixelFormat};
    use alloc::vec;
    use core::ptr::NonNull;

    fn row(st: &EarlyFb, y: usize) -> &[u8] {
        &st.text[y][..st.cols]
    }

    #[test]
    fn wraps_scrolls_and_draws() {
        // 4 columns by 2 rows of 8x16 cells
        let (w, h) = (32u32, 32u32);
        let mut px = vec![0u32; (w * h) as usize];
        let len = px.len() * 4;
        let info = FramebufferInfo::new(0, len as u64, w, h, w * 4, PixelFormat::Xrgb8888);
        // SAFETY: `px` outlives `io` and is only read after the writes
        let io = unsafe { IoMem::new(NonNull::new(px.as_mut_ptr().cast::<u8>()).unwrap(), len) };
        let mut st = EarlyFb::new();
        assert!(st.attach(FbSurface::new(&info, io)));
        assert_eq!((st.cols, st.rows), (4, 2));

        // A full line plus its newline takes one row
        b"abcd\nef".iter().for_each(|&b| st.put_byte(b));
        assert_eq!(row(&st, 0), b"abcd");
        assert_eq!(row(&st, 1), b"ef  ");
        // Scrolling blanks what the line above no longer covers
        b"\nXYZWV".iter().for_each(|&b| st.put_byte(b));
        assert_eq!(row(&st, 0), b"XYZW");
        assert_eq!(row(&st, 1), b"V   ");
        // Cell (0, 1) holds pixels, cell (3, 1) none
        let lit = |cx: usize| {
            (16..32)
                .flat_map(|y| (0..8).map(move |x| (x, y)))
                .any(|(x, y)| io.read32((y * 32 + cx * 8 + x) * 4) != 0)
        };
        assert!(lit(0) && !lit(3));
    }

    #[test]
    fn refuses_a_tiny_surface() {
        let mut px = vec![0u32; 16];
        let info = FramebufferInfo::new(0, 64, 4, 4, 16, PixelFormat::Xrgb8888);
        // SAFETY: `px` outlives `io`
        let io = unsafe { IoMem::new(NonNull::new(px.as_mut_ptr().cast::<u8>()).unwrap(), 64) };
        assert!(!EarlyFb::new().attach(FbSurface::new(&info, io)));
    }
}
