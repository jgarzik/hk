//! Linux-Compatible Termios Definitions
//!
//! This module provides exact Linux ABI-compatible termios structures
//! and constants. All values are taken directly from Linux kernel headers:
//! - include/uapi/asm-generic/termbits.h
//! - include/uapi/asm-generic/termbits-common.h
//!
//! IMPORTANT: Do not modify these values - they must match Linux exactly.

/// Number of control characters (Linux NCCS)
pub const NCCS: usize = 19;

/// Termios structure - terminal I/O settings (Linux ABI-compatible)
///
/// This struct matches the Linux `struct termios` exactly.
/// Size: 4 + 4 + 4 + 4 + 1 + 19 = 36 bytes (no padding needed)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Termios {
    /// Input mode flags
    pub c_iflag: u32,
    /// Output mode flags
    pub c_oflag: u32,
    /// Control mode flags
    pub c_cflag: u32,
    /// Local mode flags
    pub c_lflag: u32,
    /// Line discipline
    pub c_line: u8,
    /// Control characters
    pub c_cc: [u8; NCCS],
}
crate::pod!(Termios {
    c_iflag,
    c_oflag,
    c_cflag,
    c_lflag,
    c_line,
    c_cc
});

impl Termios {
    /// Create default termios settings (raw mode)
    pub const fn new() -> Self {
        let mut c_cc = [0u8; NCCS];
        // Set default control characters (Linux defaults)
        c_cc[VINTR] = 0x03; // Ctrl-C
        c_cc[VQUIT] = 0x1C; // Ctrl-\
        c_cc[VERASE] = 0x7F; // DEL
        c_cc[VKILL] = 0x15; // Ctrl-U
        c_cc[VEOF] = 0x04; // Ctrl-D
        c_cc[VTIME] = 0;
        c_cc[VMIN] = 1;
        c_cc[VSTART] = 0x11; // Ctrl-Q (XON)
        c_cc[VSTOP] = 0x13; // Ctrl-S (XOFF)
        c_cc[VSUSP] = 0x1A; // Ctrl-Z
        c_cc[VREPRINT] = 0x12; // Ctrl-R
        c_cc[VWERASE] = 0x17; // Ctrl-W
        c_cc[VLNEXT] = 0x16; // Ctrl-V

        Self {
            c_iflag: 0,
            c_oflag: OPOST | ONLCR,         // Output processing, NL -> CR-NL
            c_cflag: CS8 | CREAD | B115200, // 8 bits, enable receiver, 115200 baud
            c_lflag: 0,                     // Raw mode by default
            c_line: 0,                      // N_TTY
            c_cc,
        }
    }

    /// Create cooked (canonical) mode settings
    pub const fn cooked() -> Self {
        let mut t = Self::new();
        t.c_iflag = ICRNL | IXON;
        t.c_oflag = OPOST | ONLCR;
        t.c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOCTL | ECHOKE | IEXTEN;
        t
    }

    /// Initial termios for a serial UART tty (Linux serial_core init_termios:
    /// cooked mode with HUPCL | CLOCAL so carrier-loss hangup is opt-in)
    pub const fn serial() -> Self {
        let mut t = Self::cooked();
        t.c_cflag |= HUPCL | CLOCAL;
        t
    }

    /// All-zero termios (initial `termios_locked` mask: nothing locked)
    pub const fn zero() -> Self {
        Self {
            c_iflag: 0,
            c_oflag: 0,
            c_cflag: 0,
            c_lflag: 0,
            c_line: 0,
            c_cc: [0; NCCS],
        }
    }

    /// Initial termios for a Unix98 pty master (Linux ptm_driver init_termios:
    /// raw pass-through, no input/output/local processing)
    pub const fn pty_master() -> Self {
        let mut t = Self::new();
        t.c_iflag = 0;
        t.c_oflag = 0;
        t.c_cflag = B38400 | CS8 | CREAD;
        t.c_lflag = 0;
        t
    }
}

/// The kernel's termios, with the speeds (Linux struct ktermios). On
/// asm-generic (x86-64, arm64) it is also the layout of the user's
/// struct termios2 (TCGETS2, TCSETS2: Linux copies one to the other
/// whole); its first fields are a struct termios (TCGETS, TCSETS copy
/// those). Size: 36 + 4 + 4 = 44 bytes
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KTermios {
    /// Input mode flags
    pub c_iflag: u32,
    /// Output mode flags
    pub c_oflag: u32,
    /// Control mode flags
    pub c_cflag: u32,
    /// Local mode flags
    pub c_lflag: u32,
    /// Line discipline
    pub c_line: u8,
    /// Control characters
    pub c_cc: [u8; NCCS],
    /// Input speed
    pub c_ispeed: u32,
    /// Output speed
    pub c_ospeed: u32,
}
crate::pod!(KTermios {
    c_iflag,
    c_oflag,
    c_cflag,
    c_lflag,
    c_line,
    c_cc,
    c_ispeed,
    c_ospeed
});

impl KTermios {
    /// `t` with the speeds its baud bits name
    pub const fn from_termios(t: Termios) -> Self {
        let mut k = Self {
            c_iflag: t.c_iflag,
            c_oflag: t.c_oflag,
            c_cflag: t.c_cflag,
            c_lflag: t.c_lflag,
            c_line: t.c_line,
            c_cc: t.c_cc,
            c_ispeed: 0,
            c_ospeed: 0,
        };
        k.set_speeds();
        k
    }

    /// The struct termios part (Linux kernel_termios_to_user_termios_1)
    pub const fn termios(&self) -> Termios {
        Termios {
            c_iflag: self.c_iflag,
            c_oflag: self.c_oflag,
            c_cflag: self.c_cflag,
            c_lflag: self.c_lflag,
            c_line: self.c_line,
            c_cc: self.c_cc,
        }
    }

    /// Take a struct termios, keeping the speeds (Linux
    /// user_termios_to_kernel_termios_1)
    pub const fn set_termios(&mut self, t: &Termios) {
        self.c_iflag = t.c_iflag;
        self.c_oflag = t.c_oflag;
        self.c_cflag = t.c_cflag;
        self.c_lflag = t.c_lflag;
        self.c_line = t.c_line;
        self.c_cc = t.c_cc;
    }

    /// The old struct termio: the flags' low halves and the first NCC
    /// control characters (Linux kernel_termios_to_user_termio)
    pub const fn termio(&self) -> Termio {
        let mut c_cc = [0u8; NCC];
        let mut i = 0;
        while i < NCC {
            c_cc[i] = self.c_cc[i];
            i += 1;
        }
        Termio {
            c_iflag: self.c_iflag as u16,
            c_oflag: self.c_oflag as u16,
            c_cflag: self.c_cflag as u16,
            c_lflag: self.c_lflag as u16,
            c_line: self.c_line,
            c_cc,
            _pad: 0,
        }
    }

    /// Take a struct termio: its flags replace the low halves (Linux
    /// user_termio_to_kernel_termios)
    pub const fn set_termio(&mut self, v: &Termio) {
        self.c_iflag = lo(self.c_iflag, v.c_iflag);
        self.c_oflag = lo(self.c_oflag, v.c_oflag);
        self.c_cflag = lo(self.c_cflag, v.c_cflag);
        self.c_lflag = lo(self.c_lflag, v.c_lflag);
        self.c_line = v.c_line;
        let mut i = 0;
        while i < NCC {
            self.c_cc[i] = v.c_cc[i];
            i += 1;
        }
    }

    /// Load the speeds from the baud bits, so they are usable whichever
    /// way they were set (Linux set_termios: tty_termios_input_baud_rate,
    /// tty_termios_baud_rate)
    pub const fn set_speeds(&mut self) {
        self.c_ispeed = self.input_baud();
        self.c_ospeed = self.baud();
    }

    /// The output speed (Linux tty_termios_baud_rate): BOTHER names
    /// c_ospeed
    pub const fn baud(&self) -> u32 {
        match self.c_cflag & CBAUD {
            BOTHER => self.c_ospeed,
            b => baud_rate(b),
        }
    }

    /// The input speed (Linux tty_termios_input_baud_rate): B0 in
    /// CIBAUD is the output speed, BOTHER names c_ispeed
    pub const fn input_baud(&self) -> u32 {
        match (self.c_cflag >> IBSHIFT) & CBAUD {
            B0 => self.baud(),
            BOTHER => self.c_ispeed,
            b => baud_rate(b),
        }
    }

    /// Encode input/output baud rates into `c_cflag` and `c_ispeed`/`c_ospeed`
    /// (Linux `tty_termios_encode_baud_rate` in `drivers/tty/tty_baudrate.c`).
    pub fn encode_baud_rate(&mut self, mut ibaud: u32, obaud: u32) {
        if obaud == 0 {
            ibaud = 0;
        }

        self.c_ispeed = ibaud;
        self.c_ospeed = obaud;

        let ibinput = ((self.c_cflag >> IBSHIFT) & CBAUD) != B0;
        let mut iclose = ibaud / 50;
        let mut oclose = obaud / 50;

        if (self.c_cflag & CBAUD) == BOTHER {
            oclose = 0;
            if !ibinput {
                iclose = 0;
            }
        }
        if ((self.c_cflag >> IBSHIFT) & CBAUD) == BOTHER {
            iclose = 0;
        }

        self.c_cflag &= !CBAUD;
        self.c_cflag &= !(CBAUD << IBSHIFT);

        let mut ofound: Option<usize> = None;
        let mut ifound: Option<usize> = None;

        for i in 0..BAUD_TABLE.len() {
            let b = BAUD_TABLE[i];
            if obaud.saturating_sub(oclose) <= b && obaud.saturating_add(oclose) >= b {
                self.c_cflag |= BAUD_BITS[i];
                ofound = Some(i);
            }
            if ibaud.saturating_sub(iclose) <= b && ibaud.saturating_add(iclose) >= b {
                if ofound == Some(i) && !ibinput {
                    ifound = Some(i);
                } else {
                    ifound = Some(i);
                    self.c_cflag |= BAUD_BITS[i] << IBSHIFT;
                }
            }
        }

        if ofound.is_none() {
            self.c_cflag |= BOTHER;
        }
        if ifound.is_none() && (ibaud != obaud || ibinput) {
            self.c_cflag |= BOTHER << IBSHIFT;
        }
    }

    /// Propagate hardware-specific settings from `old` into `self` for drivers
    /// without a custom `set_termios` (Linux `tty_termios_copy_hw`).
    pub const fn copy_hw(&mut self, old: &Self) {
        self.c_cflag &= HUPCL | CREAD | CLOCAL;
        self.c_cflag |= old.c_cflag & !(HUPCL | CREAD | CLOCAL);
        self.c_ispeed = old.c_ispeed;
        self.c_ospeed = old.c_ospeed;
    }

    /// Preserve bits locked by `TIOCSLCKTRMIOS` from `old` (Linux
    /// `unset_locked_termios`).
    pub fn unset_locked(&mut self, old: &Self, locked: &Termios) {
        self.c_iflag = (self.c_iflag & !locked.c_iflag) | (old.c_iflag & locked.c_iflag);
        self.c_oflag = (self.c_oflag & !locked.c_oflag) | (old.c_oflag & locked.c_oflag);
        self.c_cflag = (self.c_cflag & !locked.c_cflag) | (old.c_cflag & locked.c_cflag);
        self.c_lflag = (self.c_lflag & !locked.c_lflag) | (old.c_lflag & locked.c_lflag);
        if locked.c_line != 0 {
            self.c_line = old.c_line;
        }
        for i in 0..NCCS {
            if locked.c_cc[i] != 0 {
                self.c_cc[i] = old.c_cc[i];
            }
        }
    }
}

/// `old` with its low half replaced by `new`
const fn lo(old: u32, new: u16) -> u32 {
    (old & 0xffff_0000) | new as u32
}

/// Speeds of the Bfoo values (Linux baud_table), CBAUDEX ones from 16
const BAUD_TABLE: [u32; 31] = [
    0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600,
    115200, 230400, 460800, 500000, 576000, 921600, 1000000, 1152000, 1500000, 2000000, 2500000,
    3000000, 3500000, 4000000,
];

/// Matching `Bfoo` c_cflag bits (Linux `baud_bits`)
const BAUD_BITS: [u32; 31] = [
    B0, B50, B75, B110, B134, B150, B200, B300, B600, B1200, B1800, B2400, B4800, B9600, B19200,
    B38400, B57600, B115200, B230400, B460800, B500000, B576000, B921600, B1000000, B1152000,
    B1500000, B2000000, B2500000, B3000000, B3500000, B4000000,
];

/// The speed a Bfoo value names, 0 for none (Linux
/// tty_termios_baud_rate's table lookup)
const fn baud_rate(cbaud: u32) -> u32 {
    let i = if cbaud & CBAUDEX != 0 {
        (cbaud & !CBAUDEX) + 15
    } else {
        cbaud
    } as usize;
    if i < BAUD_TABLE.len() {
        BAUD_TABLE[i]
    } else {
        0
    }
}

/// Number of control characters in a struct termio (Linux NCC)
pub const NCC: usize = 8;

/// The old System V terminal settings (Linux struct termio, TCGETA,
/// TCSETA): 16-bit flags. Size 18: one byte of tail padding, explicit
/// here, which TCGETA writes as zero (Linux kernel_termios_to_user_termio
/// clears the struct)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Termio {
    /// Input mode flags
    pub c_iflag: u16,
    /// Output mode flags
    pub c_oflag: u16,
    /// Control mode flags
    pub c_cflag: u16,
    /// Local mode flags
    pub c_lflag: u16,
    /// Line discipline
    pub c_line: u8,
    /// Control characters
    pub c_cc: [u8; NCC],
    /// Tail padding
    pub _pad: u8,
}
crate::pod!(Termio {
    c_iflag,
    c_oflag,
    c_cflag,
    c_lflag,
    c_line,
    c_cc,
    _pad
});

/// Window size structure (Linux ABI-compatible)
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Winsize {
    /// Number of rows
    pub ws_row: u16,
    /// Number of columns
    pub ws_col: u16,
    /// Horizontal pixels (unused)
    pub ws_xpixel: u16,
    /// Vertical pixels (unused)
    pub ws_ypixel: u16,
}
crate::pod!(Winsize {
    ws_row,
    ws_col,
    ws_xpixel,
    ws_ypixel
});

impl Winsize {
    /// Default 80x25 terminal size
    pub const fn default_console() -> Self {
        Self {
            ws_row: 25,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }
}

// =============================================================================
// c_cc indices (control characters)
// From: include/uapi/asm-generic/termbits.h
// =============================================================================

/// Interrupt character (Ctrl-C -> SIGINT)
pub const VINTR: usize = 0;
/// Quit character (Ctrl-\ -> SIGQUIT)
pub const VQUIT: usize = 1;
/// Erase character (backspace)
pub const VERASE: usize = 2;
/// Kill line character (Ctrl-U)
pub const VKILL: usize = 3;
/// End-of-file character (Ctrl-D)
pub const VEOF: usize = 4;
/// Read timeout (in 0.1s units)
pub const VTIME: usize = 5;
/// Minimum characters for read
pub const VMIN: usize = 6;
/// Switch character (unused)
#[cfg_attr(not(test), expect(dead_code, reason = "Linux uapi constant"))]
pub const VSWTC: usize = 7;
/// Start character (Ctrl-Q, XON)
pub const VSTART: usize = 8;
/// Stop character (Ctrl-S, XOFF)
pub const VSTOP: usize = 9;
/// Suspend character (Ctrl-Z -> SIGTSTP)
pub const VSUSP: usize = 10;
/// End-of-line character
pub const VEOL: usize = 11;
/// Reprint character (Ctrl-R)
pub const VREPRINT: usize = 12;
/// Discard character (Ctrl-O)
#[expect(dead_code, reason = "Linux uapi constant")]
pub const VDISCARD: usize = 13;
/// Word erase character (Ctrl-W)
pub const VWERASE: usize = 14;
/// Literal next character (Ctrl-V)
pub const VLNEXT: usize = 15;
/// Second end-of-line character
pub const VEOL2: usize = 16;

// =============================================================================
// c_iflag bits (input modes)
// From: include/uapi/asm-generic/termbits-common.h and termbits.h
// =============================================================================

/// Ignore break condition
pub const IGNBRK: u32 = 0x001;
/// Signal interrupt on break
pub const BRKINT: u32 = 0x002;
/// Ignore characters with parity errors
pub const IGNPAR: u32 = 0x004;
/// Mark parity and framing errors
pub const PARMRK: u32 = 0x008;
/// Enable input parity check
pub const INPCK: u32 = 0x010;
/// Strip 8th bit off characters
pub const ISTRIP: u32 = 0x020;
/// Map NL to CR on input
pub const INLCR: u32 = 0x040;
/// Ignore CR
pub const IGNCR: u32 = 0x080;
/// Map CR to NL on input
pub const ICRNL: u32 = 0x100;
/// Map uppercase to lowercase on input
#[expect(dead_code, reason = "Linux uapi constant")]
pub const IUCLC: u32 = 0x200;
/// Enable XON/XOFF flow control on output
pub const IXON: u32 = 0x400;
/// Any character will restart after stop
pub const IXANY: u32 = 0x800;
/// Enable XON/XOFF flow control on input
pub const IXOFF: u32 = 0x1000;
/// Ring bell when input queue is full
#[expect(dead_code, reason = "Linux uapi constant")]
pub const IMAXBEL: u32 = 0x2000;
/// Input is UTF-8
pub const IUTF8: u32 = 0x4000;

// =============================================================================
// c_oflag bits (output modes)
// From: include/uapi/asm-generic/termbits-common.h and termbits.h
// =============================================================================

/// Perform output processing
pub const OPOST: u32 = 0x01;
/// Map lowercase to uppercase on output
#[expect(dead_code, reason = "Linux uapi constant")]
pub const OLCUC: u32 = 0x02;
/// Map NL to CR-NL on output
pub const ONLCR: u32 = 0x04;
/// Map CR to NL on output
#[expect(dead_code, reason = "Linux uapi constant")]
pub const OCRNL: u32 = 0x08;
/// Don't output CR at column 0
#[expect(dead_code, reason = "Linux uapi constant")]
pub const ONOCR: u32 = 0x10;
/// Don't output CR
#[expect(dead_code, reason = "Linux uapi constant")]
pub const ONLRET: u32 = 0x20;
/// Use fill characters for delay
#[expect(dead_code, reason = "Linux uapi constant")]
pub const OFILL: u32 = 0x40;
/// Fill character is DEL (else NUL)
#[expect(dead_code, reason = "Linux uapi constant")]
pub const OFDEL: u32 = 0x80;

/// Newline delay mask
#[expect(dead_code, reason = "Linux uapi constant")]
pub const NLDLY: u32 = 0x100;
/// Newline delay type 0
#[expect(dead_code, reason = "Linux uapi constant")]
pub const NL0: u32 = 0x000;
/// Newline delay type 1
#[expect(dead_code, reason = "Linux uapi constant")]
pub const NL1: u32 = 0x100;

/// Carriage return delay mask
#[expect(dead_code, reason = "Linux uapi constant")]
pub const CRDLY: u32 = 0x600;
/// CR delay type 0
#[expect(dead_code, reason = "Linux uapi constant")]
pub const CR0: u32 = 0x000;
/// CR delay type 1
#[expect(dead_code, reason = "Linux uapi constant")]
pub const CR1: u32 = 0x200;
/// CR delay type 2
#[expect(dead_code, reason = "Linux uapi constant")]
pub const CR2: u32 = 0x400;
/// CR delay type 3
#[expect(dead_code, reason = "Linux uapi constant")]
pub const CR3: u32 = 0x600;

/// Tab delay mask
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TABDLY: u32 = 0x1800;
/// Tab delay type 0
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TAB0: u32 = 0x0000;
/// Tab delay type 1
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TAB1: u32 = 0x0800;
/// Tab delay type 2
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TAB2: u32 = 0x1000;
/// Tab delay type 3 (expand tabs to spaces)
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TAB3: u32 = 0x1800;
/// Expand tabs to spaces
#[expect(dead_code, reason = "Linux uapi constant")]
pub const XTABS: u32 = 0x1800;

/// Backspace delay mask
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BSDLY: u32 = 0x2000;
/// Backspace delay type 0
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BS0: u32 = 0x0000;
/// Backspace delay type 1
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BS1: u32 = 0x2000;

/// Vertical tab delay mask
#[expect(dead_code, reason = "Linux uapi constant")]
pub const VTDLY: u32 = 0x4000;
/// VT delay type 0
#[expect(dead_code, reason = "Linux uapi constant")]
pub const VT0: u32 = 0x0000;
/// VT delay type 1
#[expect(dead_code, reason = "Linux uapi constant")]
pub const VT1: u32 = 0x4000;

/// Form feed delay mask
#[expect(dead_code, reason = "Linux uapi constant")]
pub const FFDLY: u32 = 0x8000;
/// FF delay type 0
#[expect(dead_code, reason = "Linux uapi constant")]
pub const FF0: u32 = 0x0000;
/// FF delay type 1
#[expect(dead_code, reason = "Linux uapi constant")]
pub const FF1: u32 = 0x8000;

// =============================================================================
// c_cflag bits (control modes)
// From: include/uapi/asm-generic/termbits-common.h and termbits.h
// =============================================================================

/// Baud rate mask
pub const CBAUD: u32 = 0x100f;
/// Character size mask
pub const CSIZE: u32 = 0x30;
/// 5 bits per character
pub const CS5: u32 = 0x00;
/// 6 bits per character
pub const CS6: u32 = 0x10;
/// 7 bits per character
pub const CS7: u32 = 0x20;
/// 8 bits per character
pub const CS8: u32 = 0x30;
/// Two stop bits (else one)
pub const CSTOPB: u32 = 0x40;
/// Enable receiver
pub const CREAD: u32 = 0x80;
/// Enable parity generation/checking
pub const PARENB: u32 = 0x100;
/// Odd parity (else even)
pub const PARODD: u32 = 0x200;
/// Hang up on last close
pub const HUPCL: u32 = 0x400;
/// Ignore modem control lines
pub const CLOCAL: u32 = 0x800;
/// Extra baud rate mask
pub const CBAUDEX: u32 = 0x1000;
/// Use custom baud rate
pub const BOTHER: u32 = 0x1000;

// Baud rates (standard)
/// Hang up (0 baud)
pub const B0: u32 = 0x00;
/// 50 baud
pub const B50: u32 = 0x01;
/// 75 baud
pub const B75: u32 = 0x02;
/// 110 baud
pub const B110: u32 = 0x03;
/// 134 baud
pub const B134: u32 = 0x04;
/// 150 baud
pub const B150: u32 = 0x05;
/// 200 baud
pub const B200: u32 = 0x06;
/// 300 baud
pub const B300: u32 = 0x07;
/// 600 baud
pub const B600: u32 = 0x08;
/// 1200 baud
pub const B1200: u32 = 0x09;
/// 1800 baud
pub const B1800: u32 = 0x0a;
/// 2400 baud
pub const B2400: u32 = 0x0b;
/// 4800 baud
pub const B4800: u32 = 0x0c;
/// 9600 baud
pub const B9600: u32 = 0x0d;
/// 19200 baud
pub const B19200: u32 = 0x0e;
/// 38400 baud
pub const B38400: u32 = 0x0f;

// Extended baud rates
/// 57600 baud
pub const B57600: u32 = 0x1001;
/// 115200 baud
pub const B115200: u32 = 0x1002;
/// 230400 baud
pub const B230400: u32 = 0x1003;
/// 460800 baud
pub const B460800: u32 = 0x1004;
/// 500000 baud
pub const B500000: u32 = 0x1005;
/// 576000 baud
pub const B576000: u32 = 0x1006;
/// 921600 baud
pub const B921600: u32 = 0x1007;
/// 1000000 baud
pub const B1000000: u32 = 0x1008;
/// 1152000 baud
pub const B1152000: u32 = 0x1009;
/// 1500000 baud
pub const B1500000: u32 = 0x100a;
/// 2000000 baud
pub const B2000000: u32 = 0x100b;
/// 2500000 baud
pub const B2500000: u32 = 0x100c;
/// 3000000 baud
pub const B3000000: u32 = 0x100d;
/// 3500000 baud
pub const B3500000: u32 = 0x100e;
/// 4000000 baud
pub const B4000000: u32 = 0x100f;

/// Input baud rate mask
#[cfg_attr(not(test), expect(dead_code, reason = "Linux uapi constant"))]
pub const CIBAUD: u32 = 0x100f0000;
/// Shift from CBAUD to CIBAUD
pub const IBSHIFT: u32 = 16;
/// Mark or space (stick) parity
/// Address bit (RS-485 9-bit addressing; reset in `tty_set_termios`)
pub const ADDRB: u32 = 0x20000000;
/// Stick (mark/space) parity
pub const CMSPAR: u32 = 0x40000000;
/// Enable RTS/CTS flow control
pub const CRTSCTS: u32 = 0x80000000;

// =============================================================================
// Modem control/status lines (include/uapi/asm-generic/termios.h)
// =============================================================================

/// Line Enable
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TIOCM_LE: u32 = 0x001;
/// Data Terminal Ready
pub const TIOCM_DTR: u32 = 0x002;
/// Request To Send
pub const TIOCM_RTS: u32 = 0x004;
/// Secondary TXD
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TIOCM_ST: u32 = 0x008;
/// Secondary RXD
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TIOCM_SR: u32 = 0x010;
/// Clear To Send
pub const TIOCM_CTS: u32 = 0x020;
/// Data Carrier Detect (DCD)
pub const TIOCM_CAR: u32 = 0x040;
/// Ring Indicator
pub const TIOCM_RNG: u32 = 0x080;
/// Data Set Ready
pub const TIOCM_DSR: u32 = 0x100;
/// Alias for TIOCM_CAR
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TIOCM_CD: u32 = TIOCM_CAR;
/// Alias for TIOCM_RNG
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TIOCM_RI: u32 = TIOCM_RNG;
/// Auxiliary output 1
pub const TIOCM_OUT1: u32 = 0x2000;
/// Auxiliary output 2
pub const TIOCM_OUT2: u32 = 0x4000;
/// Loopback mode
pub const TIOCM_LOOP: u32 = 0x8000;
/// Modem lines writable via TIOCMBIS/TIOCMBIC/TIOCMSET (Linux tty_tiocmset)
pub const TIOCM_WRITABLE: u32 = TIOCM_DTR | TIOCM_RTS | TIOCM_OUT1 | TIOCM_OUT2 | TIOCM_LOOP;

// =============================================================================
// c_lflag bits (local modes)
// From: include/uapi/asm-generic/termbits.h
// =============================================================================

/// Enable signal generation (INTR, QUIT, SUSP)
pub const ISIG: u32 = 0x001;
/// Canonical mode (line editing)
pub const ICANON: u32 = 0x002;
/// Map uppercase to lowercase on input (obsolete)
#[expect(dead_code, reason = "Linux uapi constant")]
pub const XCASE: u32 = 0x004;
/// Echo input characters
pub const ECHO: u32 = 0x008;
/// Echo erase as backspace-space-backspace
pub const ECHOE: u32 = 0x010;
/// Echo NL after KILL character
pub const ECHOK: u32 = 0x020;
/// Echo NL even if ECHO is not set
pub const ECHONL: u32 = 0x040;
/// Don't flush after interrupt/quit/suspend
pub const NOFLSH: u32 = 0x080;
/// Send SIGTTOU for background output
pub const TOSTOP: u32 = 0x100;
/// Echo control characters as ^X
pub const ECHOCTL: u32 = 0x200;
/// Visual erase for line kill
#[expect(dead_code, reason = "Linux uapi constant")]
pub const ECHOPRT: u32 = 0x400;
/// Kill whole line on KILL character
pub const ECHOKE: u32 = 0x800;
/// Output being flushed
#[expect(dead_code, reason = "Linux uapi constant")]
pub const FLUSHO: u32 = 0x1000;
/// Retype pending input
#[expect(dead_code, reason = "Linux uapi constant")]
pub const PENDIN: u32 = 0x4000;
/// Enable implementation-defined input processing
pub const IEXTEN: u32 = 0x8000;
/// External processing
#[cfg_attr(not(test), expect(dead_code, reason = "Linux uapi constant"))]
pub const EXTPROC: u32 = 0x10000;

// =============================================================================
// Line disciplines
// =============================================================================

/// N_TTY - standard terminal line discipline
pub const N_TTY: u8 = 0;
/// N_SLIP - SLIP protocol
#[expect(dead_code, reason = "Linux uapi constant")]
pub const N_SLIP: u8 = 1;
/// N_MOUSE - Mouse protocol
#[expect(dead_code, reason = "Linux uapi constant")]
pub const N_MOUSE: u8 = 2;
/// N_PPP - PPP protocol
#[expect(dead_code, reason = "Linux uapi constant")]
pub const N_PPP: u8 = 3;

// =============================================================================
// tcsetattr actions
// =============================================================================

/// Change immediately
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TCSANOW: u32 = 0;
/// Change after all output transmitted
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TCSADRAIN: u32 = 1;
/// Change after all output transmitted, flush input
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TCSAFLUSH: u32 = 2;

// =============================================================================
// tcflow actions
// =============================================================================

/// Suspend output
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TCOOFF: u32 = 0;
/// Restart suspended output
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TCOON: u32 = 1;
/// Send STOP character
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TCIOFF: u32 = 2;
/// Send START character
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TCION: u32 = 3;

// =============================================================================
// tcflush queue selectors
// =============================================================================

/// Discard data received but not read
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TCIFLUSH: u32 = 0;
/// Discard data written but not sent
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TCOFLUSH: u32 = 1;
/// Discard all pending data
#[expect(dead_code, reason = "Linux uapi constant")]
pub const TCIOFLUSH: u32 = 2;

// The user's struct termios, termios2 and termio (asm-generic)
const _: () = assert!(core::mem::size_of::<Termios>() == 36);
const _: () = assert!(core::mem::size_of::<KTermios>() == 44);
const _: () = assert!(core::mem::size_of::<Termio>() == 18);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speeds() {
        let mut k = KTermios::from_termios(Termios::cooked());
        assert_eq!((k.c_ispeed, k.c_ospeed), (115200, 115200));
        k.c_cflag = (k.c_cflag & !CBAUD) | BOTHER | (B9600 << IBSHIFT);
        k.c_ospeed = 31250;
        k.set_speeds();
        assert_eq!((k.c_ispeed, k.c_ospeed), (9600, 31250));
        k.c_cflag = (k.c_cflag & !CIBAUD) | (BOTHER << IBSHIFT);
        k.c_ispeed = 4242;
        k.set_speeds();
        assert_eq!(k.c_ispeed, 4242);
        k.c_cflag = (k.c_cflag & !(CBAUD | CIBAUD)) | B4000000;
        k.set_speeds();
        assert_eq!((k.c_ispeed, k.c_ospeed), (4_000_000, 4_000_000));
    }

    #[test]
    fn termio() {
        let mut k = KTermios::from_termios(Termios::cooked());
        k.c_lflag |= EXTPROC;
        let mut v = k.termio();
        assert_eq!(v.c_lflag as u32, k.c_lflag & 0xffff);
        assert_eq!(v.c_cc, k.c_cc[..NCC]);
        v.c_lflag &= !(ECHO as u16);
        v.c_cc[VSWTC] = 7;
        v.c_line = 3;
        k.set_termio(&v);
        assert_eq!(k.c_lflag & (EXTPROC | ECHO), EXTPROC);
        assert_eq!((k.c_cc[VSWTC], k.c_line), (7, 3));
    }

    #[test]
    fn encode_baud_and_locked() {
        let mut k = KTermios::from_termios(Termios::serial());
        // Exact standard speed encodes as B9600
        k.encode_baud_rate(9600, 9600);
        assert_eq!(k.c_cflag & CBAUD, B9600);
        assert_eq!((k.c_ispeed, k.c_ospeed), (9600, 9600));
        assert_eq!((k.c_cflag >> IBSHIFT) & CBAUD, B0);

        // Non-standard speed under BOTHER stays BOTHER with exact speeds
        k.c_cflag = (k.c_cflag & !CBAUD) | BOTHER;
        k.encode_baud_rate(50_000, 50_000);
        assert_eq!(k.c_cflag & CBAUD, BOTHER);
        assert_eq!((k.c_ispeed, k.c_ospeed), (50_000, 50_000));

        // BOTHER requesting an exact standard speed snaps to Bfoo
        k.c_cflag = (k.c_cflag & !CBAUD) | BOTHER;
        k.encode_baud_rate(115_200, 115_200);
        assert_eq!(k.c_cflag & CBAUD, B115200);

        // B0 clears ibaud too
        k.encode_baud_rate(9600, 0);
        assert_eq!(k.c_cflag & CBAUD, B0);
        assert_eq!((k.c_ispeed, k.c_ospeed), (0, 0));

        // Locked termios preserves locked bits while allowing unlocked ones
        let old = KTermios::from_termios(Termios::serial());
        let mut new = old;
        new.c_lflag &= !(ECHO | ICANON);
        new.c_cc[VINTR] = 0x05;
        new.c_cc[VEOF] = 0x06;
        let mut locked = Termios::zero();
        locked.c_lflag = ECHO;
        locked.c_cc[VINTR] = 1;
        new.unset_locked(&old, &locked);
        assert_ne!(new.c_lflag & ECHO, 0);
        assert_eq!(new.c_lflag & ICANON, 0);
        assert_eq!(new.c_cc[VINTR], old.c_cc[VINTR]);
        assert_eq!(new.c_cc[VEOF], 0x06);
    }
}
