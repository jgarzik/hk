use super::*;
use crate::time::delay::tests::FakeClock;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

struct FakeRegs(RefCell<Vec<u32>>);

impl FakeRegs {
    fn new(bytes: usize) -> Self {
        Self(RefCell::new(vec![0; bytes / 4]))
    }
    fn get(&self, off: u32) -> u32 {
        self.0.borrow()[off as usize / 4]
    }
    fn set(&self, off: u32, val: u32) {
        self.0.borrow_mut()[off as usize / 4] = val;
    }
    fn len(&self) -> u32 {
        (self.0.borrow().len() * 4) as u32
    }
}

impl Mmio for FakeRegs {
    fn read32(&self, off: u32) -> u32 {
        self.get(off)
    }
    fn write32(&self, off: u32, val: u32) {
        self.set(off, val);
    }
    fn len(&self) -> u32 {
        self.len()
    }
}

const LEG: u32 = 0x500;
const OP: u32 = 0x80;

/// An xHCI whose firmware lets go `release_after` reads after the OS
/// asks (None: never), and that halts when RUN is cleared
struct FakeXhci {
    regs: FakeRegs,
    release_after: Option<u32>,
    reads: Cell<u32>,
}

impl FakeXhci {
    fn new(legsup: Option<u32>, release_after: Option<u32>) -> Self {
        let regs = FakeRegs::new(0x1000);
        regs.set(0, OP); // CAPLENGTH
        regs.set(OP + XHCI_CMD, XHCI_CMD_RUN | XHCI_IRQS);
        if let Some(l) = legsup {
            regs.set(ext_caps::HCC_PARAMS1, (LEG / 4) << 16);
            regs.set(LEG, l | ext_caps::CAP_LEGACY as u32);
            regs.set(LEG + 4, 0xe001_e011); // SMIs on, events pending
        }
        Self {
            regs,
            release_after,
            reads: Cell::new(0),
        }
    }
}

impl Mmio for FakeXhci {
    fn read32(&self, off: u32) -> u32 {
        let v = self.regs.get(off);
        if off == LEG && v & XHCI_HC_OS_OWNED != 0 {
            self.reads.set(self.reads.get() + 1);
            if self.release_after.is_some_and(|n| self.reads.get() >= n) {
                self.regs.set(LEG, v & !XHCI_HC_BIOS_OWNED);
            }
        }
        self.regs.get(off)
    }
    fn write32(&self, off: u32, val: u32) {
        if off == LEG + 4 {
            // RW1C event bits clear, the rest is written
            self.regs.set(off, val & !XHCI_LEGACY_SMI_EVENTS);
            return;
        }
        self.regs.set(off, val);
        if off == OP + XHCI_CMD && val & XHCI_CMD_RUN == 0 {
            self.regs.set(OP + XHCI_STS, XHCI_STS_HALT);
        }
    }
    fn len(&self) -> u32 {
        self.regs.len()
    }
}

fn clock() -> FakeClock {
    FakeClock { now: 0, step: 1000 }
}

#[test]
fn bios_releases() {
    let x = FakeXhci::new(Some(XHCI_HC_BIOS_OWNED), Some(3));
    let h = handoff_xhci(&x, &mut clock(), false, || {});
    assert_eq!(h.legacy, LEG);
    assert!(h.released && h.ready && h.halted);
    let l = x.regs.get(LEG);
    assert_eq!(
        l & (XHCI_HC_BIOS_OWNED | XHCI_HC_OS_OWNED),
        XHCI_HC_OS_OWNED
    );
    // SMI enables off, reserved bits kept, events acknowledged
    assert_eq!(x.regs.get(LEG + 4), 0xe001_e011 & XHCI_LEGACY_DISABLE_SMI);
    assert_eq!(x.regs.get(OP + XHCI_CMD) & (XHCI_CMD_RUN | XHCI_IRQS), 0);
}

#[test]
fn bios_never_releases() {
    let x = FakeXhci::new(Some(XHCI_HC_BIOS_OWNED), None);
    let mut c = clock();
    let h = handoff_xhci(&x, &mut c, false, || {});
    assert!(!h.released);
    // Gave up after about a second, took it
    assert!(c.now >= 1_000_000_000 && c.now < 1_100_000_000);
    let l = x.regs.get(LEG);
    assert_eq!(
        l & (XHCI_HC_BIOS_OWNED | XHCI_HC_OS_OWNED),
        XHCI_HC_OS_OWNED
    );
    assert!(h.halted);
}

#[test]
fn not_bios_owned() {
    let x = FakeXhci::new(Some(0), Some(1));
    let h = handoff_xhci(&x, &mut clock(), false, || {});
    assert!(!h.released);
    assert_eq!(x.regs.get(LEG) & XHCI_HC_OS_OWNED, 0);
    assert_eq!(x.regs.get(LEG + 4), 0xe001_e011 & XHCI_LEGACY_DISABLE_SMI);
    assert!(h.halted);
}

/// No legacy capability (QEMU's xHCI): only the halt
#[test]
fn no_legacy_cap() {
    let x = FakeXhci::new(None, None);
    let h = handoff_xhci(&x, &mut clock(), false, || {});
    assert_eq!(h.legacy, 0);
    assert!(h.ready && h.halted);
    assert_eq!(x.regs.get(OP + XHCI_CMD) & XHCI_CMD_RUN, 0);
}

#[test]
fn forced() {
    let x = FakeXhci::new(Some(XHCI_HC_BIOS_OWNED), None);
    let mut c = clock();
    let h = handoff_xhci(&x, &mut c, true, || {});
    assert_eq!(x.regs.get(LEG) & XHCI_HC_BIOS_OWNED, 0);
    assert!(c.now < 1_000_000_000); // no wait
    assert!(h.halted);
}

/// Controller Not Ready never clears: waits 5 s, halts anyway
#[test]
fn never_ready() {
    let x = FakeXhci::new(None, None);
    x.regs.set(OP + XHCI_STS, XHCI_STS_CNR);
    let mut c = clock();
    let h = handoff_xhci(&x, &mut c, false, || {});
    assert!(!h.ready && h.halted);
    assert!(c.now >= 5_000_000_000);
}

const EECP: u8 = 0x68;
const EOP: u32 = 0x20;

/// EHCI config space: USBLEGSUP at EECP; the firmware lets go
/// `release_after` reads after the OS asks (None: never)
struct FakeCfg {
    mem: core::cell::RefCell<[u8; 256]>,
    release_after: Option<u32>,
    reads: Cell<u32>,
    byte_writes: core::cell::RefCell<alloc::vec::Vec<(u8, u8)>>,
}

impl FakeCfg {
    fn new(legsup: u32, release_after: Option<u32>) -> Self {
        let c = Self {
            mem: core::cell::RefCell::new([0; 256]),
            release_after,
            reads: Cell::new(0),
            byte_writes: core::cell::RefCell::new(alloc::vec::Vec::new()),
        };
        c.put(EECP, legsup | EHCI_CAP_LEGACY);
        c.put(EECP + 4, 0x003f_e03f); // SMIs on
        c
    }
    fn put(&self, off: u8, v: u32) {
        self.mem.borrow_mut()[off as usize..off as usize + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn get(&self, off: u8) -> u32 {
        let m = self.mem.borrow();
        u32::from_le_bytes(m[off as usize..off as usize + 4].try_into().unwrap())
    }
}

impl Config for FakeCfg {
    fn read32(&self, off: u8) -> u32 {
        if off == EECP && self.get(EECP) & (1 << 24) != 0 {
            self.reads.set(self.reads.get() + 1);
            if self.release_after.is_some_and(|n| self.reads.get() >= n) {
                self.mem.borrow_mut()[EECP as usize + 2] = 0;
            }
        }
        self.get(off)
    }
    fn write32(&self, off: u8, val: u32) {
        self.put(off, val)
    }
    fn write8(&self, off: u8, val: u8) {
        self.byte_writes.borrow_mut().push((off, val));
        self.mem.borrow_mut()[off as usize] = val;
    }
}

/// A running EHCI that halts when RUN is cleared
struct FakeEhci(FakeRegs);

impl FakeEhci {
    fn new() -> Self {
        let r = FakeRegs::new(0x400);
        r.set(0, EOP);
        r.set(EHCI_HCC_PARAMS, (EECP as u32) << 8);
        r.set(EOP + EHCI_USBCMD, EHCI_USBCMD_RUN);
        r.set(EOP + EHCI_USBINTR, 0x3f);
        r.set(EOP + EHCI_CONFIGFLAG, 1);
        Self(r)
    }
}

impl Mmio for FakeEhci {
    fn read32(&self, off: u32) -> u32 {
        self.0.get(off)
    }
    fn write32(&self, off: u32, val: u32) {
        if off == EOP + EHCI_USBSTS {
            let v = self.0.get(off) & !(val & EHCI_USBSTS_INTS);
            self.0.set(off, v);
            return;
        }
        self.0.set(off, val);
        if off == EOP + EHCI_USBCMD && val & EHCI_USBCMD_RUN == 0 {
            self.0.set(EOP + EHCI_USBSTS, EHCI_USBSTS_HALTED);
        }
    }
    fn len(&self) -> u32 {
        self.0.len()
    }
}

fn ehci_halted_and_quiet(r: &FakeEhci) {
    assert_eq!(r.0.get(EOP + EHCI_USBCMD) & EHCI_USBCMD_RUN, 0);
    assert_eq!(r.0.get(EOP + EHCI_USBINTR), 0);
}

#[test]
fn ehci_bios_releases() {
    let (r, c) = (FakeEhci::new(), FakeCfg::new(EHCI_USBLEGSUP_BIOS, Some(2)));
    let h = handoff_ehci(&r, &c, &mut clock());
    assert_eq!(h.legacy, EECP);
    assert!(h.bios_owned && h.released && h.halted);
    // Only the OS semaphore byte was written
    assert_eq!(*c.byte_writes.borrow(), alloc::vec![(EECP + 3, 1)]);
    assert_eq!(c.get(EECP + 4), 0);
    assert_eq!(r.0.get(EOP + EHCI_CONFIGFLAG), 0);
    ehci_halted_and_quiet(&r);
}

#[test]
fn ehci_bios_never_releases() {
    let (r, c) = (FakeEhci::new(), FakeCfg::new(EHCI_USBLEGSUP_BIOS, None));
    let mut ck = clock();
    let h = handoff_ehci(&r, &c, &mut ck);
    assert!(h.bios_owned && !h.released);
    assert!(ck.now >= 1_000_000_000);
    assert_eq!(
        *c.byte_writes.borrow(),
        alloc::vec![(EECP + 3, 1), (EECP + 2, 0)]
    );
    assert_eq!(c.get(EECP + 4), 0);
    ehci_halted_and_quiet(&r);
}

/// Not BIOS-owned: no semaphore writes, CONFIGFLAG kept, SMIs off
#[test]
fn ehci_not_owned() {
    let (r, c) = (FakeEhci::new(), FakeCfg::new(0, None));
    let h = handoff_ehci(&r, &c, &mut clock());
    assert!(!h.bios_owned);
    assert!(c.byte_writes.borrow().is_empty());
    assert_eq!(c.get(EECP + 4), 0);
    assert_eq!(r.0.get(EOP + EHCI_CONFIGFLAG), 1);
    ehci_halted_and_quiet(&r);
}

/// No extended capabilities (QEMU's EHCI): only the halt
#[test]
fn ehci_no_caps() {
    let (r, c) = (FakeEhci::new(), FakeCfg::new(0, None));
    r.0.set(EHCI_HCC_PARAMS, 0);
    let h = handoff_ehci(&r, &c, &mut clock());
    assert_eq!(h.legacy, 0);
    assert_eq!(c.get(EECP + 4), 0x003f_e03f);
    ehci_halted_and_quiet(&r);
}

/// An unknown capability is skipped, a looping list ends
#[test]
fn ehci_cap_list() {
    let (r, c) = (FakeEhci::new(), FakeCfg::new(0, None));
    c.put(EECP, ((EECP as u32) << 8) | 0x0a); // unknown, points at itself
    let h = handoff_ehci(&r, &c, &mut clock());
    assert_eq!(h.legacy, 0);
    assert_eq!(h.unknown, 64);
    ehci_halted_and_quiet(&r);
}

/// Writable bits of the routing registers follow their masks
struct FakePorts {
    regs: core::cell::RefCell<[u32; 4]>, // XUSB2PR, USB2PRM, PSSEN, USB3PRM
}

impl Config for FakePorts {
    fn read32(&self, off: u8) -> u32 {
        self.regs.borrow()[((off - 0xD0) / 4) as usize]
    }
    fn write32(&self, off: u8, val: u32) {
        let mut r = self.regs.borrow_mut();
        let i = ((off - 0xD0) / 4) as usize;
        r[i] = val & r[i + 1]; // only the masked ports take
    }
    fn write8(&self, _: u8, _: u8) {
        unreachable!()
    }
}

#[test]
fn intel_port_switch() {
    let p = FakePorts {
        regs: core::cell::RefCell::new([0, 0x7fff, 0, 0x3f]),
    };
    assert_eq!(switch_intel_ports(&p), (0x3f, 0x7fff));
    disable_intel_ports(&p);
    assert_eq!(*p.regs.borrow(), [0, 0x7fff, 0, 0x3f]);
}

/// The hc_init hook runs after the SMIs are off, before the halt
#[test]
fn hc_init_order() {
    let x = FakeXhci::new(Some(XHCI_HC_BIOS_OWNED), Some(1));
    let seen = Cell::new((0, 0));
    handoff_xhci(&x, &mut clock(), false, || {
        seen.set((x.regs.get(LEG + 4), x.regs.get(OP + XHCI_CMD)))
    });
    let (smi, cmd) = seen.get();
    assert_eq!(smi, 0xe001_e011 & XHCI_LEGACY_DISABLE_SMI);
    assert_ne!(cmd & XHCI_CMD_RUN, 0);
}
