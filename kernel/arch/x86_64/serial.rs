//! Serial TTY Driver
//!
//! NS16550A-compatible UART driver implementing TtyDriver.
//!
//! This provides the hardware interface for serial ports like /dev/ttyS0.

use super::io::PortRange;
use crate::irq::{IrqRegistration, IrqReturn};
use crate::printk::console::{ConsoleDriver, register_console};
use crate::sync::Spinlock;
use crate::util::error::KernelError;
use crate::util::kalloc::{arc_nofail, try_arc, try_box};
use alloc::sync::Arc;

use crate::fs::chardev::{DevId, major};
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

use crate::time::timer::{TIMER_HARD, TimerList};
use crate::tty::serial_core::{
    PORT_16550A, PORT_CIRRUS, PORT_STARTECH, PORT_UNKNOWN, UPF_BOOT_AUTOCONF, UPF_SKIP_TEST,
    UPIO_PORT, UartCfg, UartDesc, UartDevice, UartOps, UartPort, UartTty,
};
use crate::tty::termios::{
    CLOCAL, CMSPAR, CS5, CS6, CS7, CSIZE, CSTOPB, KTermios, PARENB, PARODD, TIOCM_CAR, TIOCM_CTS,
    TIOCM_DSR, TIOCM_DTR, TIOCM_LOOP, TIOCM_OUT1, TIOCM_OUT2, TIOCM_RNG, TIOCM_RTS,
};
use crate::tty::{Tty, TtyDriver};

/// NS16550A register offsets
mod regs {
    /// Transmit Holding Register (write) / Receive Buffer Register (read)
    pub const THR: u16 = 0;
    pub const RBR: u16 = 0;
    /// Interrupt Enable Register
    pub const IER: u16 = 1;
    /// Divisor Latch Low (when DLAB=1)
    pub const DLL: u16 = 0;
    /// Divisor Latch High (when DLAB=1)
    pub const DLH: u16 = 1;
    /// FIFO Control Register
    pub const FCR: u16 = 2;
    /// Interrupt Identification Register (read)
    pub const IIR: u16 = 2;
    /// Line Control Register
    pub const LCR: u16 = 3;
    /// Modem Control Register
    pub const MCR: u16 = 4;
    /// Line Status Register
    pub const LSR: u16 = 5;
    /// Modem Status Register
    pub const MSR: u16 = 6;
}

/// Line Status Register bits
mod lsr {
    /// Data Ready
    pub const DR: u8 = 0x01;
    /// Transmitter Holding Register Empty
    pub const THRE: u8 = 0x20;
    /// Transmitter Empty (both THR and shift register empty)
    pub const TEMT: u8 = 0x40;
}

/// Interrupt Enable Register bits
mod ier {
    /// Received Data available Interrupt
    pub const RDI: u8 = 0x01;
    /// Transmitter Holding Register Empty Interrupt (Linux UART_IER_THRI)
    pub const THRI: u8 = 0x02;
    /// Modem Status Interrupt (Linux UART_IER_MSI)
    pub const MSI: u8 = 0x08;
}

/// Bytes the transmitter takes once THR is empty: the 16550A's FIFO
/// (Linux tx_loadsz)
const TX_LOADSZ: usize = 16;

/// Interrupt Identification Register bits
mod iir {
    /// No interrupt pending
    pub const NO_INT: u8 = 0x01;
}

/// Line Control Register bits
mod lcr {
    /// Word length: 5, 6, 7, 8 bits
    pub const WLEN_5: u8 = 0x00;
    pub const WLEN_6: u8 = 0x01;
    pub const WLEN_7: u8 = 0x02;
    pub const WLEN_8: u8 = 0x03;
    /// 2 stop bits (1.5 for 5-bit)
    pub const STOP: u8 = 0x04;
    /// Enable parity
    pub const PARITY: u8 = 0x08;
    /// Even parity select
    pub const EPAR: u8 = 0x10;
    /// Stick parity
    pub const SPAR: u8 = 0x20;
    /// Divisor Latch Access Bit
    pub const DLAB: u8 = 0x80;
    /// 8 data bits, no parity, 1 stop bit
    pub const MODE_8N1: u8 = WLEN_8;
}

/// Modem Control Register bits
mod mcr {
    /// Data Terminal Ready
    pub const DTR: u8 = 0x01;
    /// Request To Send
    pub const RTS: u8 = 0x02;
    /// Auxiliary Output 1
    pub const OUT1: u8 = 0x04;
    /// Auxiliary Output 2 (enables interrupts on PC)
    pub const OUT2: u8 = 0x08;
    /// Loopback mode
    pub const LOOP: u8 = 0x10;
}

/// Modem Status Register bits
mod msr {
    /// Delta Data Carrier Detect
    pub const DDCD: u8 = 0x08;
    /// Clear To Send
    pub const CTS: u8 = 0x10;
    /// Data Set Ready
    pub const DSR: u8 = 0x20;
    /// Ring Indicator
    pub const RI: u8 = 0x40;
    /// Data Carrier Detect
    pub const DCD: u8 = 0x80;
}

/// FIFO Control Register bits
mod fcr {
    /// Enable FIFO
    pub const ENABLE: u8 = 0x01;
    /// Clear receive FIFO
    pub const CLEAR_RX: u8 = 0x02;
    /// Clear transmit FIFO
    pub const CLEAR_TX: u8 = 0x04;
    /// 1-byte trigger level (for slow speeds < 2400 baud)
    pub const TRIGGER_1: u8 = 0x00;
    /// 14-byte trigger level
    pub const TRIGGER_14: u8 = 0xC0;
}

/// Serial port (NS16550A UART) driver
///
/// tty output goes through the port's transmit buffer, drained by the
/// THRE interrupt (a timer without one); console output is polled.
/// While the port is up its interrupt is requested and input comes by
/// it (Linux univ8250_setup_irq at startup).
///
/// # Invariants
/// `port` is [`NO_PORT`] or the base of [`UART_PORTS`] ports inside the
/// I/O space that are this UART's registers: the platform's (`new`:
/// COM1 and COM2, which the early console drives before the driver
/// claims them) or a range `request_port` claimed, until
/// `release_port` gives it back. No other address is ever stored, so
/// no register access leaves the range.
struct SerialTty {
    /// I/O port base of its registers (Linux uport->iobase as far as
    /// the driver claimed it), [`NO_PORT`] while it has none (a port
    /// of unknown type, a move in progress). A word read with no lock
    /// by every register access (the console writes in any context);
    /// stored under the port lock, so a console write or a transmit
    /// round holding it sees one value
    port: AtomicU32,
    /// Its port lock and transmit buffer (Linux uart_port)
    uart: UartPort,
    /// IER as last written (Linux up->ier), under the port lock
    ier: AtomicU8,
    /// Polls the transmitter while it has no interrupt (Linux up->timer)
    poll: &'static TimerList,
    /// Its interrupt while the port is up (Linux serial_link_irq_chain;
    /// spin leaf, thread context, the registration dropped unlocked)
    irq: Spinlock<Option<IrqRegistration<PortIrq>>>,
}

/// Registers of an 8250 (Linux serial8250_port_size's 8)
const UART_PORTS: u16 = 8;
/// [`SerialTty::port`] of a port with no registers (no I/O port)
const NO_PORT: u32 = u32::MAX;

impl SerialTty {
    /// Create a new serial TTY
    ///
    /// ttyS`line` at I/O port `port` (e.g., 0x3F8 for COM1) on
    /// interrupt `irq` (Linux SERIAL_PORT_DFNS); `poll`: its
    /// transmitter poll timer
    ///
    /// # Safety
    /// Ports `port..port + 8` are a UART's registers, which the
    /// platform gives to this driver: it drives them from here on.
    const unsafe fn new(line: i32, port: u16, irq: i32, poll: &'static TimerList) -> Self {
        assert!(port <= u16::MAX - (UART_PORTS - 1));
        Self {
            // INVARIANT: the UART's registers (the caller), in range
            port: AtomicU32::new(port as u32),
            uart: UartPort::new(
                UartDesc {
                    line,
                    mapbase: 0,
                    iotype: UPIO_PORT,
                    regshift: 0,
                },
                // Linux STD_COMX_FLAGS, BASE_BAUD * 16, the 16550A's FIFO
                UartCfg {
                    type_: PORT_16550A,
                    iobase: port as u64,
                    irq,
                    flags: UPF_BOOT_AUTOCONF | UPF_SKIP_TEST,
                    uartclk: 1_843_200,
                    custom_divisor: 0,
                    fifosize: TX_LOADSZ as i32,
                },
            ),
            ier: AtomicU8::new(0),
            poll,
            irq: Spinlock::new(None),
        }
    }

    /// Write IER (under the port lock)
    fn set_ier(&self, v: u8) {
        self.ier.store(v, Ordering::Relaxed);
        self.outb(regs::IER, v);
    }

    /// Initialize the UART hardware for `baud_rate` (such as 115200)
    fn init_hardware(&self, baud_rate: u32) {
        // Calculate divisor: 115200 base clock / baud_rate
        let divisor = 115200 / baud_rate;

        let Some(io) = self.io() else {
            return;
        };
        // Disable interrupts
        io.outb(regs::IER, 0x00);

        // Enable DLAB to set divisor
        io.outb(regs::LCR, lcr::DLAB);

        // Set divisor
        io.outb(regs::DLL, (divisor & 0xFF) as u8);
        io.outb(regs::DLH, ((divisor >> 8) & 0xFF) as u8);

        // Set 8N1, disable DLAB
        io.outb(regs::LCR, lcr::MODE_8N1);

        // Enable and clear FIFOs, 14-byte trigger
        io.outb(
            regs::FCR,
            fcr::ENABLE | fcr::CLEAR_RX | fcr::CLEAR_TX | fcr::TRIGGER_14,
        );

        // Enable DTR, RTS, and OUT2 (for interrupts)
        io.outb(regs::MCR, mcr::DTR | mcr::RTS | mcr::OUT2);
    }

    /// Write a byte (polled, waits for TX ready); dropped by a port
    /// with no registers
    fn write_byte(&self, byte: u8) {
        let Some(io) = self.io() else {
            return;
        };
        // Wait for transmit buffer empty
        while io.inb(regs::LSR) & lsr::THRE == 0 {
            core::hint::spin_loop();
        }
        // Send byte
        io.outb(regs::THR, byte);
    }

    /// Read a byte if available
    fn read_byte(&self) -> Option<u8> {
        let io = self.io()?;
        (io.inb(regs::LSR) & lsr::DR != 0).then(|| io.inb(regs::RBR))
    }

    /// Drain the receive FIFO into `tty`'s flip buffer (IRQ context;
    /// Linux serial8250_rx_chars). True if the UART had an interrupt
    /// pending
    fn rx_chars(&self, tty: &Tty) -> bool {
        if self.inb(regs::IIR) & iir::NO_INT != 0 {
            return false;
        }
        let mut buf = [0u8; 64];
        loop {
            let mut n = 0;
            while n < buf.len()
                && let Some(b) = self.read_byte()
            {
                buf[n] = b;
                n += 1;
            }
            crate::tty::flip::receive(tty, &buf[..n]);
            if n < buf.len() {
                return true;
            }
        }
    }

    /// Enable the receive interrupt (IER.RDI; MCR.OUT2 is set already)
    fn enable_rx_irq(&self) {
        self.uart
            .locked(|| self.set_ier(self.ier.load(Ordering::Relaxed) | ier::RDI));
    }

    /// Wait for transmitter to be completely empty (all bytes sent)
    fn flush(&self) {
        let Some(io) = self.io() else {
            return;
        };
        // Wait for TEMT (Transmitter Empty) - both THR and shift register empty
        while io.inb(regs::LSR) & lsr::TEMT == 0 {
            core::hint::spin_loop();
        }
    }

    /// Read MSR under the port lock and check for a DCD carrier drop while
    /// `!CLOCAL` and `IER.MSI` is enabled (Linux `serial8250_modem_status`).
    fn modem_status_locked(&self, dcd_enabled: bool) -> (u8, bool) {
        let status = self.inb(regs::MSR);
        let dcd_lost = dcd_enabled
            && (self.ier.load(Ordering::Relaxed) & ier::MSI != 0)
            && (status & msr::DDCD != 0)
            && (status & msr::DCD == 0);
        (status, dcd_lost)
    }

    /// Map an MSR byte to `TIOCM_*` input status bits
    fn msr_to_tiocm(status: u8) -> u32 {
        let mut val = 0u32;
        if status & msr::DCD != 0 {
            val |= TIOCM_CAR;
        }
        if status & msr::RI != 0 {
            val |= TIOCM_RNG;
        }
        if status & msr::DSR != 0 {
            val |= TIOCM_DSR;
        }
        if status & msr::CTS != 0 {
            val |= TIOCM_CTS;
        }
        val
    }

    /// Its registers, None while it has none (a port of unknown type,
    /// a move in progress, an unbound driver): nothing is touched then
    #[inline]
    fn io(&self) -> Option<PortRange> {
        let base = u16::try_from(self.port.load(Ordering::Acquire)).ok()?;
        // SAFETY: the type's invariant: a stored base is that of this
        // UART's `UART_PORTS` registers, the platform's or claimed
        Some(unsafe { PortRange::new(base, UART_PORTS) })
    }

    /// Write register `offset`; dropped by a port with no registers
    #[inline]
    fn outb(&self, offset: u16, value: u8) {
        if let Some(io) = self.io() {
            io.outb(offset, value);
        }
    }

    /// Read register `offset`; 0xff from a port with no registers, as
    /// an I/O port nothing answers at reads
    #[inline]
    fn inb(&self, offset: u16) -> u8 {
        self.io().map_or(0xff, |io| io.inb(offset))
    }
}

/// The 8250's transmitter (Linux serial8250_pops), under the port lock
impl UartOps for SerialTty {
    fn tx_burst(&self, _from_irq: bool) -> usize {
        if self.inb(regs::LSR) & lsr::THRE != 0 {
            TX_LOADSZ
        } else {
            0
        }
    }

    fn tx_put(&self, b: u8) {
        // THR is empty (tx_burst)
        self.outb(regs::THR, b);
    }

    /// Linux serial8250_tx_chars: the x_char alone in its round
    fn xchar_ends_round(&self) -> bool {
        true
    }

    /// Linux serial8250_start_tx / __stop_tx: IER.THRI
    fn tx_irq(&self, on: bool) {
        let v = self.ier.load(Ordering::Relaxed);
        self.set_ier(if on { v | ier::THRI } else { v & !ier::THRI });
    }

    fn console_putc(&self, b: u8) {
        self.write_byte(b);
    }

    fn tx_drain(&self) {
        SerialTty::flush(self);
    }

    /// Linux serial8250_console_write: IER saved and cleared
    fn console_begin(&self) -> u32 {
        let v = self.ier.load(Ordering::Relaxed);
        self.outb(regs::IER, 0);
        u32::from(v)
    }

    /// ... and restored once the transmitter is empty
    fn console_end(&self, saved: u32) {
        self.outb(regs::IER, saved as u8);
    }

    /// Linux serial8250_do_startup: FIFOs cleared; no UART if LSR reads
    /// 0xff (ENODEV); the port's interrupt requested, if it has one
    /// (univ8250_setup_irq: its error fails the startup), the
    /// transmitter draining by it from then on; then the line set up
    /// (uart_change_line_settings: 115200 8N1 here), DTR, RTS and OUT2
    /// raised and the receive interrupt enabled
    fn startup(&self) -> Result<(), KernelError> {
        self.outb(regs::FCR, fcr::ENABLE | fcr::CLEAR_RX | fcr::CLEAR_TX);
        if self.inb(regs::LSR) == 0xff {
            return Err(KernelError::NoDevice);
        }
        let irq = self.uart.irq_nr();
        if irq > 0 {
            let &con = CONSOLES
                .iter()
                .find(|c| core::ptr::eq(c.driver, self))
                .ok_or(KernelError::NoDevice)?;
            let tty = con.tty.get().cloned().ok_or(KernelError::NoDevice)?;
            let h = try_arc(PortIrq(con.driver, tty))?;
            let reg = crate::irq::request_irq(irq as u32, "ttyS", h)?;
            *self.irq.lock() = Some(reg);
            self.uart.set_irq(self, true);
            // Linux serial8250_do_startup: PC 8250 routes IRQs via MCR.OUT2
            self.uart.set_mctrl_bits(TIOCM_OUT2);
        }
        if irq > 0 {
            self.enable_rx_irq();
        }
        Ok(())
    }

    /// Linux serial8250_do_shutdown: interrupts off, OUT2 dropped, the
    /// FIFOs cleared, then the interrupt freed (univ8250_release_irq;
    /// free_irq waits out a running handler) and the transmitter back
    /// on its poll timer. The caller holds no port lock
    fn shutdown(&self) {
        self.uart.clear_mctrl_bits(TIOCM_OUT2);
        let mctrl = self.uart.mctrl();
        self.uart.locked(|| {
            self.set_ier(0);
            self.set_mctrl(mctrl);
        });
        self.outb(regs::FCR, fcr::ENABLE | fcr::CLEAR_RX | fcr::CLEAR_TX);
        self.outb(regs::FCR, 0);
        self.inb(regs::RBR);
        let reg = self.irq.lock().take();
        if reg.is_some() {
            self.uart.set_irq(self, false);
        }
        drop(reg);
    }

    /// Linux serial8250_request_port -> serial8250_request_std_resource:
    /// the eight registers at `iobase` claimed (EBUSY if taken, or if
    /// they do not fit in the I/O space, as request_region refuses
    /// them), then driven: the base is stored only once it is ours
    fn request_port(&self, iobase: u64) -> Result<(), KernelError> {
        let base = u16::try_from(iobase)
            .ok()
            .filter(|b| *b <= u16::MAX - (UART_PORTS - 1))
            .ok_or(KernelError::Busy)?;
        crate::base::resource::request_region(iobase, u64::from(UART_PORTS), "serial")?;
        // INVARIANT: in range (checked) and claimed just above
        self.uart
            .locked(|| self.port.store(u32::from(base), Ordering::Release));
        Ok(())
    }

    /// Linux serial8250_release_port -> serial8250_release_std_resource:
    /// the registers are no longer driven (under the port lock, so a
    /// console write holding it is over), then given back
    fn release_port(&self) {
        let old = self
            .uart
            .locked(|| self.port.swap(NO_PORT, Ordering::AcqRel));
        if let Ok(base) = u16::try_from(old) {
            crate::base::resource::release_region(u64::from(base), u64::from(UART_PORTS));
        }
    }

    fn arm_poll(&self) {
        core::pin::Pin::static_ref(self.poll).mod_timer(crate::task::sched::get_ticks() + 1);
    }

    /// Linux serial8250_verify_port: a type of uart_config (PORT_BCM7271
    /// the last), not Cirrus or Startech
    fn verify_port(&self, ss: &crate::tty::SerialStruct) -> Result<(), KernelError> {
        const NR_TYPES: i32 = 77;
        if ss.irq < 0
            || ss.baud_base < 9600
            || ss.type_ < PORT_UNKNOWN
            || ss.type_ >= NR_TYPES
            || ss.type_ == PORT_CIRRUS
            || ss.type_ == PORT_STARTECH
        {
            return Err(KernelError::InvalidArgument);
        }
        Ok(())
    }

    /// Linux `serial8250_do_get_mctrl`: read MSR modem status bits
    fn get_mctrl(&self) -> u32 {
        Self::msr_to_tiocm(self.inb(regs::MSR))
    }

    /// Linux `serial8250_do_get_mctrl` -> `serial8250_modem_status`: read MSR
    /// and detect any DCD loss cleared by the MSR read.
    fn get_mctrl_checked(&self, dcd_enabled: bool) -> (u32, bool) {
        let (status, dcd_lost) = self.modem_status_locked(dcd_enabled);
        (Self::msr_to_tiocm(status), dcd_lost)
    }

    /// Linux `serial8250_do_set_mctrl`: program MCR modem control bits
    fn set_mctrl(&self, mctrl: u32) {
        let mut mcr = 0u8;
        if mctrl & TIOCM_RTS != 0 {
            mcr |= mcr::RTS;
        }
        if mctrl & TIOCM_DTR != 0 {
            mcr |= mcr::DTR;
        }
        if mctrl & TIOCM_OUT1 != 0 {
            mcr |= mcr::OUT1;
        }
        if mctrl & TIOCM_OUT2 != 0 {
            mcr |= mcr::OUT2;
        }
        if mctrl & TIOCM_LOOP != 0 {
            mcr |= mcr::LOOP;
        }
        self.outb(regs::MCR, mcr);
    }

    /// Linux `serial8250_do_set_termios`: program divisor, LCR, FCR, and MCR
    /// under the port lock, then encode the actual baud rate into `termios`.
    fn set_termios(&self, termios: &mut KTermios, old: Option<&KTermios>) {
        let mut lcr = match termios.c_cflag & CSIZE {
            CS5 => lcr::WLEN_5,
            CS6 => lcr::WLEN_6,
            CS7 => lcr::WLEN_7,
            _ => lcr::WLEN_8,
        };
        if termios.c_cflag & CSTOPB != 0 {
            lcr |= lcr::STOP;
        }
        if termios.c_cflag & PARENB != 0 {
            lcr |= lcr::PARITY;
            if termios.c_cflag & PARODD == 0 {
                lcr |= lcr::EPAR;
            }
            if termios.c_cflag & CMSPAR != 0 {
                lcr |= lcr::SPAR;
            }
        }

        let uartclk = self.uart.uartclk();
        let min = uartclk / 16 / 65535;
        let max = (uartclk + uartclk / 100) / 16;
        let baud = self.uart.get_baud_rate(termios, old, min, max);
        let quot = ((u64::from(uartclk) + u64::from(baud) * 8) / (u64::from(baud) * 16))
            .clamp(1, 0xffff) as u16;
        let fcr = fcr::ENABLE
            | if baud < 2400 {
                fcr::TRIGGER_1
            } else {
                fcr::TRIGGER_14
            };
        let mctrl = self.uart.mctrl();
        let enable_ms = termios.c_cflag & CLOCAL == 0;

        self.uart.locked(|| {
            // Linux serial8250_set_ier: enable MSI when !CLOCAL
            let mut ier = self.ier.load(Ordering::Relaxed);
            if enable_ms {
                ier |= ier::MSI;
            } else {
                ier &= !ier::MSI;
            }
            self.set_ier(ier);
            self.outb(regs::LCR, lcr | lcr::DLAB);
            self.outb(regs::DLL, (quot & 0xff) as u8);
            self.outb(regs::DLH, ((quot >> 8) & 0xff) as u8);
            self.outb(regs::LCR, lcr);
            self.outb(regs::FCR, fcr);
            self.set_mctrl(mctrl);
        });

        // Linux serial8250_do_set_termios: don't rewrite B0
        if termios.baud() != 0 {
            termios.encode_baud_rate(baud, baud);
        }
    }
}

impl UartDevice for SerialTty {
    fn uart_port(&self) -> &UartPort {
        &self.uart
    }
}

/// Early-boot and runtime kernel console backed by an 8250 UART.
///
/// Registered before heap initialization so `write`/`flush` talk directly to
/// hardware; once [`serial_ttys`] allocates the port's `Arc<Tty>` post-heap,
/// [`ConsoleDriver::tty`] returns it for `/dev/console` and `/proc/consoles`.
struct SerialConsole {
    name: &'static str,
    driver: &'static SerialTty,
    tty: spin::Once<Arc<Tty>>,
}

impl ConsoleDriver for SerialConsole {
    fn name(&self) -> &str {
        self.name
    }

    fn write(&self, data: &[u8]) {
        self.driver.uart.console_write(self.driver, data);
    }

    fn flush(&self) {
        self.driver.flush();
    }

    fn has_tty(&self) -> bool {
        true
    }

    fn tty(&self) -> Option<Arc<Tty>> {
        self.tty.get().cloned()
    }
}

/// Standard COM port addresses
mod ports {
    /// COM1 - Primary serial port
    pub const COM1: u16 = 0x3F8;
    /// COM2 - Secondary serial port
    pub const COM2: u16 = 0x2F8;
}

/// Static serial hardware driver instances for standard COM ports
// SAFETY: COM1's registers, the PC's first UART (Linux
// SERIAL_PORT_DFNS), driven by this driver alone
static SERIAL_DRIVER_S0: SerialTty = unsafe { SerialTty::new(0, ports::COM1, 4, &POLL_S0) };
// SAFETY: COM2's, as COM1's
static SERIAL_DRIVER_S1: SerialTty = unsafe { SerialTty::new(1, ports::COM2, 3, &POLL_S1) };

/// Lightweight pre-heap consoles for COM1 and COM2.
static SERIAL_CONSOLE_S0: SerialConsole = SerialConsole {
    name: "ttyS0",
    driver: &SERIAL_DRIVER_S0,
    tty: spin::Once::new(),
};
static SERIAL_CONSOLE_S1: SerialConsole = SerialConsole {
    name: "ttyS1",
    driver: &SERIAL_DRIVER_S1,
    tty: spin::Once::new(),
};

static CONSOLES: [&SerialConsole; 2] = [&SERIAL_CONSOLE_S0, &SERIAL_CONSOLE_S1];

/// The ports' transmitter poll timers (Linux up->timer), for a port
/// without an interrupt
static POLL_S0: TimerList = TimerList::new(serial8250_timeout, TIMER_HARD);
static POLL_S1: TimerList = TimerList::new(serial8250_timeout, TIMER_HARD);

/// A port's poll timer (Linux serial8250_timeout): the port is the one
/// whose timer fired (Linux from_timer(up, t, timer))
fn serial8250_timeout(t: *const TimerList) {
    let Some(&con) = CONSOLES
        .iter()
        .find(|c| core::ptr::eq(core::ptr::from_ref(c.driver.poll), t))
    else {
        return;
    };
    if con.driver.uart.poll_tx(con.driver)
        && let Some(tty) = con.tty.get()
    {
        tty.write_wakeup();
    }
}

/// Post-heap `Arc<Tty>` instances for COM1 and COM2.
static SERIAL_TTYS: spin::Once<[Arc<Tty>; 2]> = spin::Once::new();

/// ttyS<n> is (4, 64 + n) (Linux devices.txt)
const fn ttys_dev(n: u32) -> DevId {
    DevId::new(major::TTYS, 64 + n)
}

/// Initialize COM1 hardware early (before `console::init_earlycon` so
/// `earlycon`/`earlyprintk` and panic fallback can write immediately).
pub fn init_serial_hardware() {
    SERIAL_DRIVER_S0.init_hardware(115200);
}

/// Register COM1 (`ttyS0`) as a real serial console (Linux 8250 console).
/// Selection against `console=` and log replay via `CON_PRINTBUFFER` are
/// handled by `console::register_console`.
pub fn init_serial_console() {
    use crate::printk::console::ConsoleFlags;

    register_console(&SERIAL_CONSOLE_S0, ConsoleFlags::PRINTBUFFER);
}

/// Write a byte directly to COM1 for panic output
///
/// This bypasses all locking and goes directly to hardware.
/// Only use during panic when normal printk path may deadlock.
pub fn write_byte_com1(byte: u8) {
    SERIAL_DRIVER_S0.write_byte(byte);
}

/// A port's interrupt handler, the port and its tty (Linux
/// serial8250_interrupt for the port on the line's chain,
/// serial8250_handle_irq): with an interrupt pending, its input is fed
/// to its tty, then its transmitter refilled under the port lock, its
/// writers woken after
struct PortIrq(&'static SerialTty, Arc<Tty>);

impl crate::irq::IrqHandler for PortIrq {
    fn handle(&self, _irq: u32) -> IrqReturn {
        let PortIrq(drv, ref tty) = *self;
        if !drv.rx_chars(tty) {
            return IrqReturn::None;
        }
        // Check modem status (clears any pending MSI and detects DCD drop)
        let dcd_lost = drv
            .uart
            .locked_dcd(|dcd_en| drv.modem_status_locked(dcd_en).1);
        if dcd_lost {
            tty.carrier_lost();
        }
        if drv.uart.interrupt_tx(drv) {
            tty.write_wakeup();
        }
        IrqReturn::Handled
    }
}

/// The serial ports' ttys (Linux serial8250 ports), allocated post-heap.
pub fn serial_ttys() -> &'static [Arc<Tty>] {
    SERIAL_TTYS.call_once(|| {
        let make = |con: &'static SerialConsole, n: u32| {
            let drv: Arc<dyn TtyDriver> = arc_nofail(UartTty(con.driver));
            let tty = Tty::new_arc(con.name, ttys_dev(n), drv);
            con.tty.call_once(|| tty.clone());
            tty
        };
        [make(&SERIAL_CONSOLE_S0, 0), make(&SERIAL_CONSOLE_S1, 1)]
    })
}

/// The 8250 platform driver (Linux serial8250_isa_driver): its ports'
/// ttys go below the device
static SERIAL8250_DRIVER: spin::Once<crate::base::DriverReg> = spin::Once::new();

/// Register the built-in `serial8250` platform driver.
pub fn register_serial8250_driver() {
    SERIAL8250_DRIVER.call_once(|| {
        crate::base::Driver::register(
            "serial8250",
            crate::base::platform::platform_bus().clone(),
            None,
            crate::util::kalloc::arc_nofail(crate::base::platform::Names(&["serial8250"])),
            crate::util::kalloc::box_nofail(crate::base::FnDriverOps(serial8250_probe)),
            None,
        )
        .expect("serial8250 driver")
    });
}

/// A bound 8250 device: its ports' tty devices
struct Serial8250 {
    ttys: alloc::vec::Vec<alloc::sync::Arc<crate::base::Device>>,
}

impl crate::base::Bound for Serial8250 {
    fn as_any(&self) -> &dyn core::any::Any {
        self
    }

    /// Linux serial8250_remove, uart_remove_one_port per port: its tty
    /// device goes, its tty is hung up (tty_port_tty_vhangup), its
    /// console goes, a port still up (its /dev/console files) goes
    /// down without a tty, its interrupt freed, then it releases its
    /// registers
    fn remove(&self) {
        for t in self.ttys.iter().rev() {
            t.del();
        }
        for tty in serial_ttys().iter().rev() {
            tty.hangup(false);
        }
        for tty in serial_ttys().iter().rev() {
            crate::printk::console::unregister_console(tty.name());
        }
        for tty in serial_ttys() {
            tty.port_remove();
            crate::tty::flip::flush_works(tty);
        }
        // A port of known type releases its registers
        for d in [&SERIAL_DRIVER_S0, &SERIAL_DRIVER_S1] {
            if d.uart.port().1 != PORT_UNKNOWN {
                d.release_port();
            }
        }
    }
}

fn serial8250_probe(
    dev: &alloc::sync::Arc<crate::base::Device>,
) -> Result<alloc::boxed::Box<dyn crate::base::Bound>, crate::util::error::KernelError> {
    // Allocated first, so ENOMEM leaves nothing registered
    let mut port = try_box(Serial8250 {
        ttys: alloc::vec::Vec::new(),
    })?;
    // Each port's registers (Linux serial8250_request_std_resource:
    // request_region(iobase, 8, "serial"))
    let ports = [&SERIAL_DRIVER_S0, &SERIAL_DRIVER_S1];
    let known = |d: &SerialTty| d.uart.port().1 != PORT_UNKNOWN;
    for (i, d) in ports.iter().enumerate() {
        if !known(d) {
            continue;
        }
        if let Err(e) = d.request_port(d.uart.port().0) {
            for done in ports[..i].iter().filter(|d| known(d)) {
                done.release_port();
            }
            return Err(e);
        }
    }
    // Registered at boot already, or again after an unbind (Linux
    // uart_add_one_port's uart_configure_port -> register_console)
    register_console(
        &SERIAL_CONSOLE_S0,
        crate::printk::console::ConsoleFlags::PRINTBUFFER,
    );
    // COM2 is set up as COM1 was at boot (Linux serial8250_config_port)
    SERIAL_DRIVER_S1.init_hardware(115200);
    register_console(
        &SERIAL_CONSOLE_S1,
        crate::printk::console::ConsoleFlags::PRINTBUFFER,
    );
    // COM1's interrupt as the device names it (Linux 8250_pnp)
    if let Some(irq) = crate::base::platform::pdev(dev).and_then(|p| p.irq) {
        SERIAL_DRIVER_S0.uart.set_irq_nr(irq as i32);
    }
    for tty in serial_ttys() {
        tty.port_add();
    }
    port.ttys = serial_ttys()
        .iter()
        .filter_map(|t| crate::tty::tty_register_device(t, dev))
        .collect();
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    static POLL: TimerList = TimerList::new(serial8250_timeout, TIMER_HARD);
    // SAFETY: never driven: its registers are given up before any access
    static PORT: SerialTty = unsafe { SerialTty::new(2, 0x3e8, 0, &POLL) };

    /// A port with no registers claimed touches none (on the host any
    /// port access would fault): a claim is the only way it gets an
    /// address, and one outside the I/O space, or whose eight
    /// registers would run past its end, is refused
    #[test]
    fn a_port_with_no_registers_touches_none() {
        PORT.release_port();
        assert!(PORT.io().is_none());
        PORT.init_hardware(115_200);
        PORT.write_byte(b'x');
        PORT.flush();
        assert_eq!(PORT.read_byte(), None);
        let saved = PORT.console_begin();
        PORT.console_putc(b'x');
        PORT.tx_drain();
        PORT.console_end(saved);
        assert_eq!(PORT.startup(), Err(KernelError::NoDevice));
        for at in [0xffff, 0xfff9, 0x1_0000, 0x1_0000_03e8] {
            assert_eq!(PORT.request_port(at), Err(KernelError::Busy));
            assert!(PORT.io().is_none());
        }
        assert_eq!(PORT.request_port(0xfff8), Ok(()));
        assert!(PORT.io().is_some());
        assert_eq!(PORT.request_port(0xfff8), Err(KernelError::Busy));
        PORT.release_port();
        assert!(PORT.io().is_none());
        assert_eq!(PORT.request_port(0xfff8), Ok(()));
        PORT.release_port();
    }
}
