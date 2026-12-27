//! This CPU's interrupt state (Linux include/linux/irqflags.h) over the
//! arch primitives (`arch::IrqFlagsOps`)

use core::marker::PhantomData;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::IrqFlagsOps;

#[cfg(not(test))]
type Arch = crate::arch::CurrentArch;

/// Host unit tests run in userspace, where IRQ masking is privileged:
/// saving and restoring do nothing and interrupts read as on
#[cfg(test)]
type Arch = Host;

#[cfg(test)]
pub struct Host;

#[cfg(test)]
impl IrqFlagsOps for Host {
    type Flags = ();
    fn local_save_flags() {}
    fn local_irq_save() {}
    fn local_irq_restore(_: ()) {}
    fn irqs_disabled_flags(_: ()) -> bool {
        false
    }
}

/// The arch's saved state, for the lock guards that carry it
pub(super) type Raw = <Arch as IrqFlagsOps>::Flags;

/// Pack `Raw` into `u64` for FFI / `.ko` module spinlock exports.
#[inline]
pub(super) fn raw_to_u64(f: Raw) -> u64 {
    #[cfg(not(test))]
    {
        f
    }
    #[cfg(test)]
    {
        let _ = f;
        0
    }
}

/// Unpack `Raw` from `u64` returned by [`raw_to_u64`].
#[inline]
pub(super) fn raw_from_u64(v: u64) -> Raw {
    #[cfg(not(test))]
    {
        v
    }
    #[cfg(test)]
    {
        let _ = v;
    }
}

/// Mask interrupts, returning the previous state
#[inline]
pub(super) fn save() -> Raw {
    Arch::local_irq_save()
}

/// Restore a state from [`save`]
#[inline]
pub(super) fn restore(f: Raw) {
    Arch::local_irq_restore(f)
}

/// `f` has interrupts on
#[inline]
pub(super) fn enabled(f: Raw) -> bool {
    !Arch::irqs_disabled_flags(f)
}

/// Interrupts are masked on this CPU (Linux irqs_disabled; lockdep's
/// might_sleep check)
#[inline]
pub fn irqs_disabled() -> bool {
    Arch::irqs_disabled_flags(Arch::local_save_flags())
}

/// Saved interrupt state of this CPU (Linux local_irq_save flags).
/// `!Send` so saved flags are always restored on the CPU that saved them.
#[must_use]
pub struct IrqFlags(Raw, PhantomData<*const ()>);

/// Disable interrupts on this CPU, returning the previous state (Linux
/// local_irq_save)
#[inline]
#[cfg_attr(feature = "lockdep", track_caller)]
pub fn local_irq_save() -> IrqFlags {
    let f = save();
    if enabled(f) {
        crate::sync::lockdep::irqs_off(core::panic::Location::caller());
    }
    IrqFlags(f, PhantomData)
}

/// Restore the state saved by [`local_irq_save`]
#[inline]
#[cfg_attr(feature = "lockdep", track_caller)]
pub fn local_irq_restore(f: IrqFlags) {
    if enabled(f.0) {
        crate::sync::lockdep::irqs_on();
    }
    restore(f.0)
}

/// RAII guard for [`local_irq_save`] / [`local_irq_restore`]: restores the
/// previous interrupt state automatically on every exit path, including panic
/// unwind. `!Send` because `IrqFlags` is `!Send`.
#[must_use]
pub struct IrqSaveGuard(Option<IrqFlags>);

impl Drop for IrqSaveGuard {
    #[inline]
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            local_irq_restore(f);
        }
    }
}

impl IrqSaveGuard {
    /// Leave interrupts off and keep the state to go back to in `slot`,
    /// a word of this CPU's: for a section whose end is in another
    /// function than its start ([`ParkedIrq::restore`] ends it)
    #[inline]
    pub fn park(mut self, slot: &ParkedIrq) {
        if let Some(f) = self.0.take() {
            slot.0.store(raw_to_u64(f.0), Ordering::Relaxed);
        }
    }
}

/// The interrupt state an [`IrqSaveGuard`] left behind
/// ([`IrqSaveGuard::park`]): one CPU's, read and written by that CPU
/// with interrupts off
pub struct ParkedIrq(AtomicU64);

impl ParkedIrq {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    /// End the section a guard parked here: interrupts as they were
    /// before it
    ///
    /// # Safety
    /// A guard was parked in this word on the calling CPU, interrupts
    /// have been off ever since, and it is restored once.
    #[inline]
    #[cfg_attr(feature = "lockdep", track_caller)]
    pub unsafe fn restore(&self) {
        let raw = raw_from_u64(self.0.load(Ordering::Relaxed));
        local_irq_restore(IrqFlags(raw, PhantomData));
    }
}

/// Disable interrupts on this CPU until the returned [`IrqSaveGuard`] drops.
#[inline]
#[cfg_attr(feature = "lockdep", track_caller)]
pub fn local_irq_guard() -> IrqSaveGuard {
    IrqSaveGuard(Some(local_irq_save()))
}
