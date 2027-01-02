//! Device IRQs: the handler table and its dispatch (Linux
//! kernel/irq/manage.c request_irq/free_irq, handle.c, spurious.c)
//!
//! Each device line (`arch::IrqChipOps`: x86 PIC lines 0-15 and MSI
//! lines from 16, arm64 SPIs 32-287) has a descriptor with a list of handlers; several may share
//! it (Linux IRQF_SHARED; each says whether its device raised the
//! interrupt). `request_irq` adds one and returns an `IrqRegistration`
//! whose drop removes it; the first handler unmasks the line, the last
//! one masks it.
//!
//! Unclaimed-interrupt accounting (Linux kernel/irq/spurious.c
//! note_interrupt): a line nobody claims - a device holding a shared
//! level-triggered line asserted with no driver for it - would storm
//! forever. Out of every 100,000 interrupts on a line, more than 99,900
//! unclaimed ones disable it ("nobody cared"). An unclaimed interrupt
//! more than 100 ms after the previous one restarts the unclaimed count,
//! so occasional strays on a busy line never add up; a new handler on a
//! line disabled so unmasks it again (Linux __setup_irq gives it
//! another chance). An interrupt on a line without handlers masks it.
//!
//! Locking: each line's descriptor has its own `IrqSpinlock`
//! (`IrqDesc.lock`, Linux desc->lock), taken by `handle_irq` in IRQ
//! context and by request and free in thread context; different lines
//! never contend and no code holds two. The chip's mask and unmask run
//! under it (Linux irq_startup/irq_shutdown under desc->lock), and so do
//! the handlers: once a registration's drop returns its handler is not
//! running (Linux free_irq's synchronize_irq). Handlers must not request
//! or free IRQs. Nothing allocates or frees under it: a handler's list
//! node (Linux irqaction) is allocated before the lock is taken, and a
//! removed or refused one is freed after unlocking.

use crate::fs::seq_file::SeqBuf;
use crate::util::kmem::TryReserveExt;
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::arch::{CurrentArch, IrqChipOps};
use crate::sync::IrqSpinlock;
use crate::util::error::{KernelError, KernelResult};
use crate::util::kalloc::try_box;
use crate::util::list::{BoxList, Link};

/// Whether a handler's device raised the interrupt (Linux irqreturn_t)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqReturn {
    /// Not this device's (a shared line)
    None,
    /// This device's, handled
    Handled,
}

/// Linux IRQ_RETVAL
impl From<bool> for IrqReturn {
    fn from(handled: bool) -> Self {
        if handled { Self::Handled } else { Self::None }
    }
}

/// An interrupt handler with its device state (Linux irq_handler_t and
/// its dev_id): the line holds a reference while it is registered
pub trait IrqHandler: Send + Sync {
    /// Handle interrupt `irq` (IRQ context, under the line's lock)
    fn handle(&self, irq: u32) -> IrqReturn;
}

/// A handler with no state of its own
#[cfg_attr(
    all(not(test), not(target_arch = "aarch64")),
    expect(dead_code, reason = "used by aarch64 PL011 IRQ handler")
)]
pub struct IrqFn(pub fn(u32) -> IrqReturn);

impl IrqHandler for IrqFn {
    fn handle(&self, irq: u32) -> IrqReturn {
        (self.0)(irq)
    }
}

/// The device lines
static IRQ_TABLE: IrqTable<CurrentArch, { <CurrentArch as IrqChipOps>::NR_IRQS }> = IrqTable::new();

crate::percpu! {
    /// Interrupts taken on each device line (Linux irq_desc kstat_irqs):
    /// counted by the interrupted CPU, read by `/proc/interrupts`
    static KSTAT: [AtomicU32; <CurrentArch as IrqChipOps>::NR_IRQS] =
        [const { AtomicU32::new(0) }; <CurrentArch as IrqChipOps>::NR_IRQS];
}

/// How `/proc/interrupts` shows a line's controller: its name, its own
/// number for the line, and the flow handler or trigger after that
pub struct ChipInfo {
    pub name: &'static str,
    pub hwirq: u32,
    pub flow: &'static str,
}

/// Register `/proc/interrupts` (Linux `proc_interrupts_init`).
pub fn proc_init() {
    if let Err(e) =
        crate::fs::filesystems::proc::proc_create_single("interrupts", 0o444, None, proc_interrupts)
    {
        crate::printkln!("ERR: procfs: interrupts: {:?}", e);
    }
}

/// `/proc/interrupts` (Linux show_interrupts): the lines with a handler,
/// their counts per CPU, controller and handlers
fn proc_interrupts(m: &mut SeqBuf) -> Result<(), KernelError> {
    use core::fmt::Write;
    const PREC: usize = 3;
    let cpus = crate::cpu::num_online_cpus();
    let _ = write!(m, "{:w$}", "", w = PREC + 8);
    for cpu in 0..cpus {
        let _ = write!(m, "CPU{cpu:<8}");
    }
    let _ = m.write_char('\n');
    for (i, desc) in IRQ_TABLE.0.iter().enumerate() {
        let names = desc.names();
        if names.len == 0 {
            continue;
        }
        let irq = CurrentArch::FIRST_IRQ + i as u32;
        let _ = write!(m, "{irq:PREC$}: ");
        for cpu in 0..cpus {
            let _ = write!(m, "{:10} ", KSTAT.get(cpu)[i].load(Ordering::Relaxed));
        }
        let c = CurrentArch::irq_chip(irq);
        let _ = writeln!(
            m,
            " {:>8} {:PREC$}{:<9}  {}",
            c.name,
            c.hwirq,
            c.flow,
            names.as_str()
        );
    }
    Ok(())
}

/// Short text in place: a handler's name, or a line's, joined
#[derive(Clone, Copy)]
struct Text<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Text<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    /// Append what fits of `s`
    fn push(&mut self, s: &str) {
        let n = s.floor_char_boundary(N - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

/// Add `handler`, shown as `name` in `/proc/interrupts`, to line `irq` and unmask the line if it is the first
/// (Linux request_irq with IRQF_SHARED; the handler's address is its
/// dev_id). EINVAL for a line the controller lacks, EBUSY if `handler`
/// is on it already
pub fn request_irq<T: IrqHandler + 'static>(
    irq: u32,
    name: &str,
    handler: Arc<T>,
) -> KernelResult<IrqRegistration<T>> {
    IRQ_TABLE.request(irq, name, handler)
}

/// Run the handlers of device line `irq` (IRQ context; Linux
/// generic_handle_irq). True if one claimed it
pub fn handle_irq(irq: u32) -> bool {
    let count = irq
        .checked_sub(CurrentArch::FIRST_IRQ)
        .and_then(|i| KSTAT.this().get(i as usize));
    if let Some(count) = count {
        // Per-CPU counter updated only on this CPU with IRQs masked.
        crate::sync::Sole::sole_add(count, 1);
    }
    let (handled, bad) = IRQ_TABLE.handle(irq, crate::time::monotonic_ns);
    if bad {
        report_nobody_cared(irq);
    }
    handled
}

/// An MSI message: the write that raises an interrupt (Linux struct
/// msi_msg)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiMsg {
    pub addr: u64,
    pub data: u32,
}

/// An MSI line aimed at one CPU, freed on drop (Linux an MSI irq_desc
/// with managed affinity, from pci_alloc_irq_vectors_affinity to
/// pci_free_irq_vectors). Its handlers must be gone first: an
/// `MsixHandler` holds the vectors that own it
pub struct MsiIrq {
    irq: u32,
    msg: MsiMsg,
}

impl MsiIrq {
    /// Its line, for `request_irq`
    pub fn irq(&self) -> u32 {
        self.irq
    }

    /// The message the device sends
    pub fn msg(&self) -> MsiMsg {
        self.msg
    }
}

impl Drop for MsiIrq {
    fn drop(&mut self) {
        CurrentArch::msi_free(self.irq);
    }
}

/// An MSI line for requester `dev_id` aimed at `cpu` (used by MSI-X so
/// controllers like GICv3 ITS can bind the PCI Requester ID). Thread context
pub fn msi_alloc_for_dev(dev_id: u32, cpu: u32) -> Option<MsiIrq> {
    let mut irq = [0u32; 1];
    let msg = CurrentArch::msi_alloc_dev(dev_id, cpu, 1, &mut irq)?;
    Some(MsiIrq { irq: irq[0], msg })
}

/// Allocate `count` (power of 2, 1..=32) contiguous, aligned MSI lines for
/// requester `dev_id` aimed at `cpu` (PCI classic multi-vector MSI). Returns
/// the base `MsiMsg` and owned `MsiIrq` handles. Thread context
pub fn msi_alloc_contiguous(
    dev_id: u32,
    cpu: u32,
    count: usize,
) -> Option<(MsiMsg, alloc::vec::Vec<MsiIrq>)> {
    if count == 0 || count > 32 || !count.is_power_of_two() {
        return None;
    }
    let mut raw = [0u32; 32];
    let base_msg = CurrentArch::msi_alloc_dev(dev_id, cpu, count, &mut raw[..count])?;
    let mut irqs = alloc::vec::Vec::new();
    if irqs.ktry_reserve_exact(count).is_err() {
        for &irq in &raw[..count] {
            CurrentArch::msi_free(irq);
        }
        return None;
    }
    for (i, &irq) in raw[..count].iter().enumerate() {
        irqs.push(MsiIrq {
            irq,
            msg: MsiMsg {
                addr: base_msg.addr,
                data: base_msg.data + i as u32,
            },
        });
    }
    Some((base_msg, irqs))
}

/// The IRQ of a PCI function's INTx `pin` (arch routing)
pub fn pci_intx_irq(bus: u8, device: u8, function: u8, pin: u8, line: u8) -> Option<u32> {
    CurrentArch::pci_intx_irq(bus, device, function, pin, line)
}

/// A handler on an IRQ line of controller `C` (Linux request_irq to
/// free_irq): dropping it removes the handler, waiting out a running
/// call
#[must_use]
pub struct IrqRegistration<T: IrqHandler + 'static, C: IrqChipOps + 'static = CurrentArch> {
    handler: Arc<T>,
    irq: u32,
    desc: &'static IrqDesc<C>,
}

impl<T: IrqHandler + 'static, C: IrqChipOps + 'static> IrqRegistration<T, C> {
    /// The registered handler
    #[cfg(test)]
    pub fn handler(&self) -> &Arc<T> {
        &self.handler
    }

    /// The line it is on
    pub fn irq(&self) -> u32 {
        self.irq
    }
}

impl<T: IrqHandler + 'static, C: IrqChipOps + 'static> Drop for IrqRegistration<T, C> {
    fn drop(&mut self) {
        // Freed here, with the line unlocked
        drop(self.desc.free(self.irq, cookie(&self.handler)));
    }
}

/// A handler's identity on its line (Linux dev_id): its address
fn cookie<T: ?Sized>(h: &Arc<T>) -> *const () {
    Arc::as_ptr(h).cast()
}

/// One handler on a line (Linux irqaction): allocated before the
/// line's lock is taken, so adding it never allocates under the lock
struct IrqAction {
    link: Link,
    name: Text<32>,
    handler: Arc<dyn IrqHandler>,
}

crate::adapter!(ActionAdapter, IrqAction, link);

impl IrqAction {
    fn is(&self, cookie: *const ()) -> bool {
        self::cookie(&self.handler) == cookie
    }
}

/// A line's handlers (Linux irqaction chain) and unclaimed-interrupt
/// state, under its descriptor's lock
struct Line {
    actions: BoxList<ActionAdapter>,
    spurious: Spurious,
    /// Masked as nobody cared (Linux IRQS_SPURIOUS_DISABLED)
    spurious_disabled: bool,
}

impl Line {
    fn has(&self, cookie: *const ()) -> bool {
        self.actions.iter().any(|a| a.is(cookie))
    }

    /// Every handler of a shared line gets a look; true if one claimed
    /// it (Linux __handle_irq_event_percpu)
    fn run(&self, irq: u32) -> bool {
        let mut handled = false;
        for a in self.actions.iter() {
            handled |= a.handler.handle(irq) == IrqReturn::Handled;
        }
        handled
    }
}

/// Enter hardware interrupt context once per interrupt (Linux
/// `irq_enter_rcu` + `set_irq_regs`): records whether the interrupted
/// context was user mode, raises this CPU's interrupt nesting depth, and
/// enters lockdep's IRQ context. Returns the previous `irq_user` flag for
/// [`irq_exit`].
#[inline]
pub fn irq_enter(user: bool) -> bool {
    use crate::arch::{CurrentArch, PerCpuOps};
    let old = CurrentArch::current_common().irq_regs_enter(user);
    CurrentArch::irq_depth_enter();
    crate::sync::lockdep::irq_enter();
    old
}

/// Leave hardware interrupt context (Linux `irq_exit_rcu`), matching
/// [`irq_enter`].
#[inline]
pub fn irq_exit(old: bool) {
    use crate::arch::{CurrentArch, PerCpuOps};
    crate::sync::lockdep::irq_exit();
    CurrentArch::irq_depth_exit();
    CurrentArch::current_common().irq_regs_exit(old);
}

/// One line of controller `C` (Linux irq_desc) with its own lock.
/// Cache-line aligned so adjacent MSI/MSI-X lines do not false-share locks.
#[repr(align(64))]
struct IrqDesc<C> {
    lock: IrqSpinlock<Line>,
    /// True while at least one handler is registered (lock-free empty-line skip
    /// for `/proc/interrupts`).
    active: AtomicBool,
    _chip: PhantomData<fn() -> C>,
}

impl<C: IrqChipOps> IrqDesc<C> {
    /// Its handlers' names, as `/proc/interrupts` lists them
    fn names(&self) -> Text<128> {
        let mut t = Text::new();
        if !self.active.load(Ordering::Acquire) {
            return t;
        }
        for a in self.lock.lock().actions.iter() {
            t.push(if t.len == 0 { "" } else { ", " });
            t.push(a.name.as_str());
        }
        t
    }

    const fn new() -> Self {
        Self {
            lock: IrqSpinlock::new(Line {
                actions: BoxList::new(),
                spurious: Spurious::new(),
                spurious_disabled: false,
            }),
            active: AtomicBool::new(false),
            _chip: PhantomData,
        }
    }

    /// Linux __setup_irq: the first handler starts the line, and so does
    /// one added to a line masked as nobody cared. A handler already on
    /// it: its node comes back to be freed unlocked
    fn add(&self, irq: u32, a: Box<IrqAction>) -> Result<(), Box<IrqAction>> {
        let mut line = self.lock.lock();
        if line.has(cookie(&a.handler)) {
            return Err(a);
        }
        line.actions.push_back(a);
        self.active.store(true, Ordering::Release);
        line.spurious.reset();
        if line.actions.len() == 1 || line.spurious_disabled {
            line.spurious_disabled = false;
            C::irq_unmask(irq);
        }
        Ok(())
    }

    /// Linux __free_irq: the last handler shuts the line down; its node
    /// comes back for the caller to free unlocked
    fn free(&self, irq: u32, cookie: *const ()) -> Option<Box<IrqAction>> {
        let mut line = self.lock.lock();
        let a = line.actions.remove_first(|a| a.is(cookie))?;
        if line.actions.is_empty() {
            self.active.store(false, Ordering::Release);
            C::irq_mask(irq);
        }
        Some(a)
    }

    /// Linux handle_irq_event + note_interrupt; `now_ns` is read only
    /// for an unclaimed interrupt. (claimed, line masked as nobody
    /// cared): the caller reports that unlocked
    fn handle(&self, irq: u32, now_ns: impl FnOnce() -> u64) -> (bool, bool) {
        let mut line = self.lock.lock();
        let handled = line.run(irq);
        let empty = line.actions.is_empty();
        let bad = !empty && line.spurious.note(handled, now_ns);
        line.spurious_disabled |= bad;
        if bad || empty {
            C::irq_mask(irq);
        }
        (handled, bad)
    }
}

/// The lines of interrupt controller `C`: `N` of them from
/// `C::FIRST_IRQ` (Linux irq_desc array; static, nothing allocated)
struct IrqTable<C, const N: usize>([IrqDesc<C>; N]);

impl<C: IrqChipOps + 'static, const N: usize> IrqTable<C, N> {
    const fn new() -> Self {
        Self([const { IrqDesc::new() }; N])
    }

    /// Line `irq`'s descriptor; EINVAL for one the controller lacks
    fn desc(&self, irq: u32) -> KernelResult<&IrqDesc<C>> {
        let i = irq
            .checked_sub(C::FIRST_IRQ)
            .and_then(|i| usize::try_from(i).ok())
            .ok_or(KernelError::InvalidArgument)?;
        self.0.get(i).ok_or(KernelError::InvalidArgument)
    }

    fn request<T: IrqHandler + 'static>(
        &'static self,
        irq: u32,
        name: &str,
        handler: Arc<T>,
    ) -> KernelResult<IrqRegistration<T, C>> {
        let desc = self.desc(irq)?;
        let mut text = Text::new();
        text.push(name);
        let a = try_box(IrqAction {
            link: Link::new(),
            name: text,
            handler: handler.clone(),
        })?;
        // A refused node is freed here, unlocked
        desc.add(irq, a).map_err(|_| KernelError::Busy)?;
        Ok(IrqRegistration { handler, irq, desc })
    }

    /// Dispatch line `irq`: (claimed, masked as nobody cared)
    fn handle(&self, irq: u32, now_ns: impl FnOnce() -> u64) -> (bool, bool) {
        self.desc(irq)
            .map_or((false, false), |d| d.handle(irq, now_ns))
    }
}

/// Interrupts per accounting window (Linux note_interrupt)
const WINDOW: u32 = 100_000;

/// Unclaimed interrupts in a window that disable the line
const UNHANDLED_MAX: u32 = 99_900;

/// Gap after which an unclaimed interrupt restarts the count (Linux
/// HZ/10)
const UNHANDLED_GAP_NS: u64 = 100_000_000;

/// One line's unclaimed-interrupt state (Linux irq_desc irq_count,
/// irqs_unhandled, last_unhandled)
struct Spurious {
    count: u32,
    unhandled: u32,
    last_unhandled_ns: u64,
}

impl Spurious {
    const fn new() -> Self {
        Self {
            count: 0,
            unhandled: 0,
            last_unhandled_ns: 0,
        }
    }

    /// Start over (a handler was added)
    fn reset(&mut self) {
        *self = Self::new();
    }

    /// Account one interrupt; `now_ns` is read only for an unclaimed
    /// one (the claimed path stays cheap). True if the line must now be
    /// disabled (Linux note_interrupt)
    fn note(&mut self, handled: bool, now_ns: impl FnOnce() -> u64) -> bool {
        if !handled {
            let now_ns = now_ns();
            if now_ns.saturating_sub(self.last_unhandled_ns) > UNHANDLED_GAP_NS {
                self.unhandled = 1;
            } else {
                self.unhandled += 1;
            }
            self.last_unhandled_ns = now_ns;
        }
        self.count += 1;
        if self.count < WINDOW {
            return false;
        }
        let bad = self.unhandled > UNHANDLED_MAX;
        self.count = 0;
        self.unhandled = 0;
        bad
    }
}

/// Report a line `note` disabled (Linux __report_bad_irq); called after
/// dropping the line's lock
fn report_nobody_cared(irq: u32) {
    crate::printkln!("irq {}: nobody cared, disabling it", irq);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A controller with lines 8-15; bit n of `UNMASKED`: line n is on
    struct Mock;

    static UNMASKED: AtomicU32 = AtomicU32::new(0);

    impl IrqChipOps for Mock {
        const FIRST_IRQ: u32 = 8;
        const NR_IRQS: usize = 8;
        fn irq_unmask(irq: u32) {
            UNMASKED.fetch_or(1 << irq, Ordering::SeqCst);
        }
        fn irq_mask(irq: u32) {
            UNMASKED.fetch_and(!(1 << irq), Ordering::SeqCst);
        }
        fn pci_intx_irq(_: u8, _: u8, _: u8, _: u8, _: u8) -> Option<u32> {
            None
        }
        fn msi_alloc_dev(_: u32, _: u32, _: usize, _: &mut [u32]) -> Option<MsiMsg> {
            None
        }
        fn msi_free(_: u32) {}
        fn irq_chip(irq: u32) -> ChipInfo {
            ChipInfo {
                name: "mock",
                hwirq: irq,
                flow: "",
            }
        }
    }

    /// Each test uses lines of its own
    static TABLE: IrqTable<Mock, { Mock::NR_IRQS }> = IrqTable::new();

    fn unmasked(irq: u32) -> bool {
        UNMASKED.load(Ordering::SeqCst) & (1 << irq) != 0
    }

    /// A device that answers `ret` and counts its calls
    struct Dev {
        ret: IrqReturn,
        calls: AtomicU32,
    }

    fn dev(ret: IrqReturn) -> Arc<Dev> {
        Arc::new(Dev {
            ret,
            calls: AtomicU32::new(0),
        })
    }

    impl IrqHandler for Dev {
        fn handle(&self, _irq: u32) -> IrqReturn {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.ret
        }
    }

    fn calls(r: &IrqRegistration<Dev, Mock>) -> u32 {
        r.handler().calls.load(Ordering::SeqCst)
    }

    /// Lines outside the controller's range: EINVAL, never dispatched
    #[test]
    fn out_of_range() {
        for irq in [0, 7, 16, u32::MAX] {
            let r = TABLE.request(irq, "t", dev(IrqReturn::Handled));
            assert_eq!(r.err(), Some(KernelError::InvalidArgument));
            assert_eq!(TABLE.handle(irq, || 0), (false, false));
        }
    }

    /// Every handler of a shared line runs; the line is claimed if one
    /// claims it; the first unmasks, the last one's drop masks
    #[test]
    fn shared_line() {
        let a = TABLE.request(8, "t", dev(IrqReturn::None)).unwrap();
        assert!(unmasked(8));
        assert_eq!(a.irq(), 8);
        assert_eq!(TABLE.handle(8, || 0), (false, false));
        let b = TABLE.request(8, "t", dev(IrqReturn::Handled)).unwrap();
        assert_eq!(TABLE.handle(8, || 0), (true, false));
        assert_eq!((calls(&a), calls(&b)), (2, 1));
        drop(b);
        assert!(unmasked(8));
        assert_eq!(TABLE.handle(8, || 0), (false, false));
        assert_eq!(calls(&a), 3);
        drop(a);
        assert!(!unmasked(8));
    }

    /// A line lists its handlers' names; what does not fit is cut
    #[test]
    fn line_names() {
        let a = TABLE.request(15, "ahci", dev(IrqReturn::None)).unwrap();
        let long = "n".repeat(40);
        let b = TABLE.request(15, &long, dev(IrqReturn::None)).unwrap();
        let names = || TABLE.desc(15).unwrap().names();
        assert_eq!(names().as_str(), alloc::format!("ahci, {}", &long[..32]));
        drop(a);
        assert_eq!(names().as_str(), &long[..32]);
        drop(b);
        assert_eq!(names().as_str(), "");
    }

    /// One handler twice on a line: EBUSY; on another line it may be
    #[test]
    fn same_handler_busy() {
        let d = dev(IrqReturn::Handled);
        let r = TABLE.request(9, "t", d.clone()).unwrap();
        assert_eq!(
            TABLE.request(9, "t", d.clone()).err(),
            Some(KernelError::Busy)
        );
        // The refused node and its reference are gone
        assert_eq!(Arc::strong_count(&d), 3);
        let r2 = TABLE.request(10, "t", d.clone()).unwrap();
        drop((r, r2));
        assert!(!unmasked(9) && !unmasked(10));
    }

    /// The drop removes the handler and the table's reference
    #[test]
    fn drop_unregisters() {
        let d = dev(IrqReturn::Handled);
        let r = TABLE.request(11, "t", d.clone()).unwrap();
        assert_eq!(Arc::strong_count(&d), 3);
        drop(r);
        assert_eq!(Arc::strong_count(&d), 1);
        assert_eq!(TABLE.handle(11, || 0), (false, false));
        assert_eq!(d.calls.load(Ordering::SeqCst), 0);
    }

    /// An interrupt on a line without handlers masks it
    #[test]
    fn empty_line_masked() {
        Mock::irq_unmask(12);
        assert_eq!(TABLE.handle(12, || 0), (false, false));
        assert!(!unmasked(12));
    }

    /// A line nobody claims is masked at the window's end; a new
    /// handler restarts the count
    #[test]
    fn nobody_cared() {
        let r = TABLE.request(13, "t", dev(IrqReturn::None)).unwrap();
        for _ in 1..WINDOW {
            assert_eq!(TABLE.handle(13, || 0), (false, false));
        }
        assert!(unmasked(13));
        assert_eq!(TABLE.handle(13, || 0), (false, true));
        assert!(!unmasked(13));
        assert_eq!(calls(&r), WINDOW);
    }

    /// A handler added to a line nobody cared about unmasks it again
    /// with a fresh count; the drops mask it
    #[test]
    fn nobody_cared_reenabled() {
        let a = TABLE.request(14, "t", dev(IrqReturn::None)).unwrap();
        for _ in 1..WINDOW {
            TABLE.handle(14, || 0);
        }
        assert_eq!(TABLE.handle(14, || 0), (false, true));
        assert!(!unmasked(14));
        let b = TABLE.request(14, "t", dev(IrqReturn::Handled)).unwrap();
        assert!(unmasked(14));
        assert_eq!(TABLE.handle(14, || 0), (true, false));
        drop((a, b));
        assert!(!unmasked(14));
    }

    /// A stuck line, nothing claims it: disabled at the window's end
    #[test]
    fn storm_disabled() {
        let mut s = Spurious::new();
        for i in 1..WINDOW {
            assert!(!s.note(false, || i as u64 * 1000));
        }
        assert!(s.note(false, || WINDOW as u64 * 1000));
    }

    /// The old consecutive count never fired when a driver claimed one
    /// interrupt now and then; the window count does (more than 99.9%
    /// unclaimed)
    #[test]
    fn mostly_unclaimed_disabled() {
        let mut s = Spurious::new();
        let mut bad = false;
        for i in 0..WINDOW {
            bad |= s.note(i % 2000 == 0, || i as u64 * 1000);
        }
        assert!(bad);
    }

    /// A busy line whose driver claims most interrupts stays on
    #[test]
    fn mostly_claimed_kept() {
        let mut s = Spurious::new();
        for i in 0..3 * WINDOW {
            assert!(!s.note(i % 10 != 0, || i as u64 * 1000));
        }
    }

    /// Strays 100 ms apart never add up
    #[test]
    fn sparse_strays_kept() {
        let mut s = Spurious::new();
        for i in 0..2 * WINDOW as u64 {
            assert!(!s.note(false, || i * (UNHANDLED_GAP_NS + 1)));
        }
    }
}
