//! VGA Text Console Driver
//!
//! A simple VGA text-mode console for early boot debugging on x86-64.
//! This implements the ConsoleDriver trait and provides output to the
//! standard VGA text buffer at 0xB8000.
//!
//! ## Hardware Interface
//!
//! - VGA text buffer: 0xB8000 (80x25 characters, 2 bytes per cell)
//! - CRT Controller: I/O ports 0x3D4 (index) and 0x3D5 (data)
//! - Cursor position: CRT registers 14 (high) and 15 (low)

use core::ptr::NonNull;

use crate::console::{ConsoleDriver, ConsoleFlags, ConsolePriority, register_console};
use crate::hw::mmio::IoMem;
use crate::sync::IrqSpinlock;

use super::io::outb;

/// VGA text buffer physical address
const VGA_BUFFER_PHYS: u64 = 0xB8000;

/// Display dimensions
const VGA_WIDTH: usize = 80;
const VGA_HEIGHT: usize = 25;
const VGA_BUFFER_BYTES: usize = VGA_WIDTH * VGA_HEIGHT * 2;

/// CRT Controller ports (color mode)
const VGA_CRTC_INDEX: u16 = 0x3D4;
const VGA_CRTC_DATA: u16 = 0x3D5;

/// CRT Controller register indices
const CRTC_CURSOR_START: u8 = 0x0A;
const CRTC_CURSOR_END: u8 = 0x0B;
const CRTC_CURSOR_HI: u8 = 0x0E;
const CRTC_CURSOR_LO: u8 = 0x0F;

/// Default text attribute: light gray on black
const DEFAULT_ATTR: u8 = 0x07;

/// Probe VGA buffer to verify hardware presence and wake it up
///
/// Uses complementary test patterns (Linux-style) to verify the VGA
/// buffer responds correctly. This also serves to "wake up" VGA
/// hardware that may be in a low-power state on some systems.
///
/// Returns true if VGA buffer is present and responsive.
fn probe_vga_buffer(io: &IoMem) -> bool {
    let saved1 = io.read16(0);
    let saved2 = io.read16(2);

    io.write16(0, 0xAA55);
    io.write16(2, 0x55AA);
    let ok1 = io.read16(0) == 0xAA55 && io.read16(2) == 0x55AA;

    io.write16(0, 0x55AA);
    io.write16(2, 0xAA55);
    let ok2 = io.read16(0) == 0x55AA && io.read16(2) == 0xAA55;

    io.write16(0, saved1);
    io.write16(2, saved2);

    ok1 && ok2
}

/// VGA text console state
struct VgaConState {
    /// VGA text buffer window (direct map, like Linux VGA_MAP_MEM)
    io: Option<IoMem>,
    /// Current cursor column (0-79)
    cursor_x: usize,
    /// Current cursor row (0-24)
    cursor_y: usize,
    /// Current text attribute
    attribute: u8,
    /// Whether the console is initialized
    initialized: bool,
}

impl VgaConState {
    /// Create uninitialized state
    const fn new() -> Self {
        Self {
            io: None,
            cursor_x: 0,
            cursor_y: 0,
            attribute: DEFAULT_ATTR,
            initialized: false,
        }
    }

    /// Initialize the VGA console state
    fn init(&mut self) {
        let Some(base) = NonNull::new(super::paging::phys_to_virt(VGA_BUFFER_PHYS)) else {
            return;
        };
        // SAFETY: 0xB8000 is the legacy VGA text MMIO aperture (4000 bytes for
        // 80x25 cells), permanently reachable via the kernel direct map (Linux
        // VGA_MAP_MEM).
        let io = unsafe { IoMem::new(base, VGA_BUFFER_BYTES) };
        self.attribute = DEFAULT_ATTR;

        // Probe VGA buffer - this also "wakes up" VGA hardware that may
        // be in a low-power state on some systems (like Dell Optiplex 3020)
        if !probe_vga_buffer(&io) {
            // VGA not present or not responding - don't initialize
            return;
        }
        self.io = Some(io);

        // Initialize cursor hardware (scan lines for visibility)
        self.init_cursor_hardware();

        // Clear screen to known state
        self.clear_screen();

        // Set cursor to top-left
        self.cursor_x = 0;
        self.cursor_y = 0;
        self.update_cursor();

        self.initialized = true;
    }

    /// Initialize cursor hardware registers for visibility
    fn init_cursor_hardware(&self) {
        // Set cursor start scan line (register 0x0A)
        // Bit 5: cursor disabled (0 = enabled)
        // Bits 0-4: start scan line (14 for underline cursor)
        outb(VGA_CRTC_INDEX, CRTC_CURSOR_START);
        outb(VGA_CRTC_DATA, 0x0E);

        // Set cursor end scan line (register 0x0B)
        // Bits 0-4: end scan line (15 for underline cursor)
        outb(VGA_CRTC_INDEX, CRTC_CURSOR_END);
        outb(VGA_CRTC_DATA, 0x0F);
    }

    /// Clear the entire screen
    fn clear_screen(&mut self) {
        let Some(io) = self.io else { return };
        let blank = u16::from(self.attribute) << 8 | 0x20u16;
        io.fill16(0, blank, VGA_WIDTH * VGA_HEIGHT);
    }

    /// Write a character at the current cursor position
    fn put_char(&mut self, c: u8) {
        if !self.initialized {
            return;
        }

        match c {
            b'\n' => {
                self.cursor_x = 0;
                self.cursor_y += 1;
            }
            b'\r' => {
                self.cursor_x = 0;
            }
            b'\t' => {
                self.cursor_x = (self.cursor_x + 8) & !7;
                if self.cursor_x >= VGA_WIDTH {
                    self.cursor_x = 0;
                    self.cursor_y += 1;
                }
            }
            0x08 => {
                if self.cursor_x > 0 {
                    self.cursor_x -= 1;
                }
            }
            _ => {
                if let Some(io) = self.io {
                    let byte_off = (self.cursor_y * VGA_WIDTH + self.cursor_x) * 2;
                    let cell = u16::from(self.attribute) << 8 | u16::from(c);
                    io.write16(byte_off, cell);
                }

                self.cursor_x += 1;
                if self.cursor_x >= VGA_WIDTH {
                    self.cursor_x = 0;
                    self.cursor_y += 1;
                }
            }
        }

        if self.cursor_y >= VGA_HEIGHT {
            self.scroll_up();
            self.cursor_y = VGA_HEIGHT - 1;
        }
    }

    /// Scroll the screen up by one line
    fn scroll_up(&mut self) {
        let Some(io) = self.io else { return };
        if !self.initialized {
            return;
        }
        let row_bytes = VGA_WIDTH * 2;
        let move_bytes = row_bytes * (VGA_HEIGHT - 1);
        io.copy_within(row_bytes, 0, move_bytes);
        let blank = u16::from(self.attribute) << 8 | u16::from(b' ');
        io.fill16(move_bytes, blank, VGA_WIDTH);
    }

    /// Update the hardware cursor position
    fn update_cursor(&self) {
        if !self.initialized {
            return;
        }

        let pos = (self.cursor_y * VGA_WIDTH + self.cursor_x) as u16;
        write_cursor_position(pos);
    }
}

/// Write cursor position to CRT controller
fn write_cursor_position(pos: u16) {
    // Write high byte (register 14)
    outb(VGA_CRTC_INDEX, CRTC_CURSOR_HI);
    outb(VGA_CRTC_DATA, (pos >> 8) as u8);

    // Write low byte (register 15)
    outb(VGA_CRTC_INDEX, CRTC_CURSOR_LO);
    outb(VGA_CRTC_DATA, (pos & 0xFF) as u8);
}

/// VGA console driver
///
/// Implements ConsoleDriver for VGA text mode output.
pub struct VgaCon {
    state: IrqSpinlock<VgaConState>,
}

impl VgaCon {
    /// Create a new VGA console (uninitialized)
    pub const fn new() -> Self {
        Self {
            state: IrqSpinlock::new(VgaConState::new()),
        }
    }

    /// Initialize the VGA console hardware
    pub fn init(&self) {
        let mut state = self.state.lock();
        state.init();
        state.update_cursor();
    }
}

impl ConsoleDriver for VgaCon {
    fn name(&self) -> &str {
        "vga0"
    }

    fn write(&self, data: &[u8]) {
        let mut state = self.state.lock();

        for &byte in data {
            state.put_char(byte);
        }

        state.update_cursor();
    }

    fn flush(&self) {
        // VGA writes are immediate, no buffering
    }
}

/// Static VGA console instance
pub static VGACON: VgaCon = VgaCon::new();

/// Initialize and register the VGA console
///
/// This should be called early in the x86-64 boot sequence.
/// The console preserves existing screen content and continues
/// from the current cursor position.
pub fn init_vgacon() {
    VGACON.init();

    register_console(
        &VGACON,
        ConsolePriority::Normal,
        ConsoleFlags::BOOT | ConsoleFlags::ENABLED,
    );
}
