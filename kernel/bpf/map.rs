//! BPF map implementations
//!
//! This module provides the BPF map types used by the bpf() syscall.
//! Maps are key-value stores that can be accessed from both userspace
//! (via syscall) and BPF programs.
//!
//! ## Supported Map Types
//!
//! - `BPF_MAP_TYPE_HASH`: Hash table with arbitrary keys
//! - `BPF_MAP_TYPE_ARRAY`: Fixed-size array indexed by u32

use crate::util::idr::{Idr, IdrAllocError};
use crate::util::kalloc::try_arc;
use crate::util::kmem::TryReserveExt;
use crate::util::xarray::Preload;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::sync::IrqSpinlock;
use crate::util::error::KernelError;
use crate::util::jhash::jhash;

// Map Type Constants (Linux ABI)

/// Hash table map
pub const BPF_MAP_TYPE_HASH: u32 = 1;
/// Array map (indexed by u32)
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;

// Map Update Flags (Linux ABI)

/// Create new element or update existing
#[cfg(test)]
const BPF_ANY: u64 = 0;
/// Create new element only if it doesn't exist
const BPF_NOEXIST: u64 = 1;
/// Update existing element only
const BPF_EXIST: u64 = 2;
/// Update under the value's bpf_spin_lock
pub const BPF_F_LOCK: u64 = 4;
/// Percpu maps: the CPU in the upper 32 bits / every CPU
pub const BPF_F_CPU: u64 = 8;
pub const BPF_F_ALL_CPUS: u64 = 16;

/// Flags no map op knows (Linux htab/array_map_update_elem: no BTF spinlock
/// maps exist here, so anything above BPF_EXIST including BPF_F_LOCK is EINVAL)
fn update_flags_ok(flags: u64) -> Result<(), KernelError> {
    if flags > BPF_EXIST {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

// Map Limits

/// Maximum key size in bytes
pub const BPF_MAX_KEY_SIZE: u32 = 256;
/// Maximum value size in bytes
const BPF_MAX_VALUE_SIZE: u32 = 65536;
/// Maximum number of entries
const BPF_MAX_ENTRIES: u32 = 1 << 20; // 1M entries

// Map Operations Trait

/// Atomic read-modify-write operation on a 4- or 8-byte aligned map value field.
#[derive(Clone, Copy, Debug)]
pub enum SlotAtomic {
    Add(u64),
    Or(u64),
    And(u64),
    Xor(u64),
    Xchg(u64),
    Cmpxchg { expected: u64, desired: u64 },
}

/// Apply `op` to a 4- or 8-byte little/native-endian slice; returns the previous value.
fn apply_slot_atomic(slot: &mut [u8], op: SlotAtomic) -> u64 {
    let old = match slot.len() {
        4 => u64::from(u32::from_ne_bytes([slot[0], slot[1], slot[2], slot[3]])),
        _ => u64::from_ne_bytes([
            slot[0], slot[1], slot[2], slot[3], slot[4], slot[5], slot[6], slot[7],
        ]),
    };
    let new = match op {
        SlotAtomic::Add(v) => old.wrapping_add(v),
        SlotAtomic::Or(v) => old | v,
        SlotAtomic::And(v) => old & v,
        SlotAtomic::Xor(v) => old ^ v,
        SlotAtomic::Xchg(v) => v,
        SlotAtomic::Cmpxchg { expected, desired } => {
            let exp = if slot.len() == 4 {
                u64::from(expected as u32)
            } else {
                expected
            };
            if old == exp { desired } else { old }
        }
    };
    if slot.len() == 4 {
        slot.copy_from_slice(&(new as u32).to_ne_bytes());
    } else {
        slot.copy_from_slice(&new.to_ne_bytes());
    }
    old
}

/// Trait for BPF map operations
///
/// Each map type implements this trait to provide its specific behavior.
pub trait BpfMapOps: Send + Sync {
    /// Look up an element by key, copying its value into `out` (the
    /// value size, allocated by the caller before the map is locked:
    /// Linux bpf_map_copy_value); false if absent
    fn lookup(&self, key: &[u8], out: &mut [u8]) -> bool;

    /// Look up an element by key, returning its preallocated slot index for
    /// in-kernel `PTR_TO_MAP_VALUE` access (`None` if absent).
    fn lookup_slot(&self, key: &[u8]) -> Option<u32>;

    /// Copy `out.len()` bytes starting at byte offset `off` from `slot`'s value.
    fn read_slot(&self, slot: u32, off: usize, out: &mut [u8]) -> bool;

    /// Write `data` starting at byte offset `off` into `slot`'s value.
    fn write_slot(&self, slot: u32, off: usize, data: &[u8]) -> bool;

    /// Perform an aligned 4- or 8-byte atomic RMW at `off` in `slot`'s value;
    /// returns the previous value (zero-extended for 4-byte ops).
    fn atomic_slot(&self, slot: u32, off: usize, size: usize, op: SlotAtomic) -> Option<u64>;

    /// Update or insert an element
    ///
    /// Flags:
    /// - `BPF_ANY`: Create or update
    /// - `BPF_NOEXIST`: Create only if key doesn't exist
    /// - `BPF_EXIST`: Update only if key exists
    fn update(&self, key: &[u8], value: &[u8], flags: u64) -> Result<(), KernelError>;

    /// Delete an element by key
    fn delete(&self, key: &[u8]) -> Result<(), KernelError>;

    /// Copy the key after `key` (the first for None) into `out` (the key
    /// size, allocated by the caller); false when iteration is complete
    fn get_next_key(&self, key: Option<&[u8]>, out: &mut [u8]) -> bool;

    /// Get the map type
    fn map_type(&self) -> u32;

    /// Get the key size in bytes
    fn key_size(&self) -> u32;

    /// Get the value size in bytes
    fn value_size(&self) -> u32;

    /// Get the maximum number of entries
    fn max_entries(&self) -> u32;
}

// Map Memory Charging (Linux bpf_map_charge_memlock / cumulative budget)

/// Total preallocated bytes currently charged across all live BPF maps.
static BPF_MAP_MEM_USED: AtomicU64 = AtomicU64::new(0);

/// RAII memory charge owned by a `BpfMap`.
///
/// Tracks cumulative preallocated BPF map bytes against half of available RAM
/// and charges unprivileged callers (without `CAP_IPC_LOCK`) against
/// `RLIMIT_MEMLOCK` via `Ucount::LockedVm`. Dropping the guard (on allocation
/// failure or map destruction) atomically releases both charges without locks
/// or sleeping.
pub struct MapCharge {
    #[cfg(test)]
    counter: &'static AtomicU64,
    bytes: u64,
    #[cfg(not(test))]
    user: Option<(crate::task::UcountsRef, u64)>,
}

impl MapCharge {
    /// Charge `bytes` against the cumulative BPF memory budget and, for
    /// callers without `CAP_IPC_LOCK`, against `RLIMIT_MEMLOCK`.
    pub(super) fn try_new(bytes: u64) -> Result<Self, KernelError> {
        #[cfg(not(test))]
        {
            let free = crate::FRAME_ALLOCATOR.stats().free_bytes;
            let charge = Self::try_charge(bytes, free, &BPF_MAP_MEM_USED)?;
            let user = if !crate::task::capable(crate::task::CAP_IPC_LOCK) {
                let u = crate::task::current_ucounts();
                let pages = bytes.div_ceil(crate::mm::PAGE_SIZE);
                let lim = crate::task::rlimit::rlimit(crate::task::rlimit::RLIMIT_MEMLOCK)
                    / crate::mm::PAGE_SIZE;
                if !u.inc_max(crate::task::Ucount::LockedVm, pages, lim) {
                    drop(charge);
                    return Err(KernelError::OutOfMemory);
                }
                Some((u, pages))
            } else {
                None
            };
            Ok(Self {
                bytes: charge.into_bytes(),
                user,
            })
        }
        #[cfg(test)]
        {
            Self::try_charge(bytes, u64::MAX / 2, &BPF_MAP_MEM_USED)
        }
    }

    /// Reserve `bytes` in `BPF_MAP_MEM_USED` if `bytes <= free / 2` and
    /// `used + bytes <= (free + used) / 2`.
    fn try_charge(bytes: u64, free: u64, counter: &'static AtomicU64) -> Result<Self, KernelError> {
        if bytes > free / 2 {
            return Err(KernelError::OutOfMemory);
        }
        counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                let next = cur.checked_add(bytes)?;
                let cap = free.saturating_add(cur) / 2;
                (next <= cap).then_some(next)
            })
            .map_err(|_| KernelError::OutOfMemory)?;
        Ok(Self {
            bytes,
            #[cfg(test)]
            counter,
            #[cfg(not(test))]
            user: None,
        })
    }

    #[cfg(not(test))]
    fn into_bytes(self) -> u64 {
        let bytes = self.bytes;
        core::mem::forget(self);
        bytes
    }
}

impl Drop for MapCharge {
    fn drop(&mut self) {
        #[cfg(test)]
        let counter = self.counter;
        #[cfg(not(test))]
        let counter = &BPF_MAP_MEM_USED;
        counter.fetch_sub(self.bytes, Ordering::Relaxed);
        #[cfg(not(test))]
        if let Some((ref u, pages)) = self.user {
            u.dec(crate::task::Ucount::LockedVm, pages);
        }
    }
}

// BPF Hash Map

/// Hash map (Linux BPF_MAP_TYPE_HASH, kernel/bpf/hashtab.c): a
/// preallocated chained table of byte-string keys and values
struct BpfHashMap {
    /// The table, every element preallocated at create (Linux htab
    /// prealloc_init): an update takes one from the free list and copies
    /// in, so nothing allocates under the lock
    data: IrqSpinlock<Htab>,
    /// Key size in bytes
    key_size: u32,
    /// Value size in bytes
    value_size: u32,
    /// Maximum number of entries
    max_entries: u32,
}

/// No element (an index's end of chain)
const NIL: u32 = u32::MAX;

/// A preallocated hash table (Linux struct bpf_htab with its freelist):
/// elements by index, each `key_size + value_size` bytes of `kv`, chained
/// per bucket through `next` (newest first, as hlist_nulls_add_head)
struct Htab {
    /// Each bucket's first element
    buckets: Vec<u32>,
    /// Each element's successor in its bucket, or on the free list
    next: Vec<u32>,
    /// Each element's key hash
    hash: Vec<u32>,
    /// Keys and values, element by element
    kv: Vec<u8>,
    /// Head of the free elements
    free: u32,
    /// Random per-map hash seed (Linux htab->hashrnd): user space cannot
    /// pick keys that crowd one bucket
    seed: u32,
}

impl Htab {
    /// A key's hash, from the map's seed (Linux htab_map_hash:
    /// jhash(key, key_size, hashrnd))
    fn key_hash(&self, key: &[u8]) -> u32 {
        jhash(key, self.seed)
    }
}

impl Htab {
    /// Every element on the free list
    fn new(kv_size: usize, max_entries: u32) -> Result<Self, KernelError> {
        use crate::util::kmem::try_vec;
        let n = max_entries as usize;
        let nbuckets = n.next_power_of_two();
        let mut next = try_vec(n, NIL)?;
        for (i, x) in next.iter_mut().enumerate().take(n - 1) {
            *x = i as u32 + 1;
            if i & 0x3fff == 0x3fff {
                crate::task::sched::cond_resched();
            }
        }
        Ok(Self {
            buckets: try_vec(nbuckets, NIL)?,
            next,
            hash: try_vec(n, 0)?,
            kv: try_vec(n * kv_size, 0)?,
            free: 0,
            seed: crate::random::get_random_u32(),
        })
    }

    fn bucket(&self, h: u32) -> usize {
        h as usize & (self.buckets.len() - 1)
    }
}

impl BpfHashMap {
    /// Preallocated byte footprint of a hash map with these dimensions.
    fn charge_bytes(key_size: u32, value_size: u32, max_entries: u32) -> u64 {
        let n = u64::from(max_entries);
        let nbuckets = n.next_power_of_two();
        let entry = u64::from(key_size) + u64::from(value_size) + 8; // kv + next + hash
        nbuckets
            .saturating_mul(4)
            .saturating_add(n.saturating_mul(entry))
    }

    /// Create a new hash map
    fn new(key_size: u32, value_size: u32, max_entries: u32) -> Result<Arc<Self>, KernelError> {
        if key_size == 0 || key_size > BPF_MAX_KEY_SIZE {
            return Err(KernelError::InvalidArgument);
        }
        if value_size == 0 || value_size > BPF_MAX_VALUE_SIZE {
            return Err(KernelError::InvalidArgument);
        }
        if max_entries == 0 || max_entries > BPF_MAX_ENTRIES {
            return Err(KernelError::InvalidArgument);
        }
        let kv = (key_size + value_size) as usize;
        try_arc(Self {
            data: IrqSpinlock::new(Htab::new(kv, max_entries)?),
            key_size,
            value_size,
            max_entries,
        })
    }

    fn kv_size(&self) -> usize {
        (self.key_size + self.value_size) as usize
    }

    /// Element `e`'s key and value
    fn key_of<'a>(&self, t: &'a Htab, e: u32) -> &'a [u8] {
        let at = e as usize * self.kv_size();
        &t.kv[at..at + self.key_size as usize]
    }

    fn value_of<'a>(&self, t: &'a mut Htab, e: u32) -> &'a mut [u8] {
        let at = e as usize * self.kv_size() + self.key_size as usize;
        &mut t.kv[at..at + self.value_size as usize]
    }

    /// The element holding `key` (Linux lookup_elem_raw)
    fn find(&self, t: &Htab, key: &[u8], h: u32) -> Option<u32> {
        let mut e = t.buckets[t.bucket(h)];
        while e != NIL {
            if t.hash[e as usize] == h && self.key_of(t, e) == key {
                return Some(e);
            }
            e = t.next[e as usize];
        }
        None
    }
}

impl BpfMapOps for BpfHashMap {
    fn lookup(&self, key: &[u8], out: &mut [u8]) -> bool {
        if key.len() != self.key_size as usize || out.len() != self.value_size as usize {
            return false;
        }
        let mut t = self.data.lock();
        let h = t.key_hash(key);
        let Some(e) = self.find(&t, key, h) else {
            return false;
        };
        out.copy_from_slice(self.value_of(&mut t, e));
        true
    }

    fn lookup_slot(&self, key: &[u8]) -> Option<u32> {
        if key.len() != self.key_size as usize {
            return None;
        }
        let t = self.data.lock();
        let h = t.key_hash(key);
        self.find(&t, key, h)
    }

    fn read_slot(&self, slot: u32, off: usize, out: &mut [u8]) -> bool {
        let len = out.len();
        let vlen = self.value_size as usize;
        if slot >= self.max_entries || len > vlen || off > vlen - len {
            return false;
        }
        let slot = crate::util::array_index_nospec(slot as usize, self.max_entries as usize) as u32;
        let off = crate::util::array_index_nospec(off, vlen - len + 1);
        let mut t = self.data.lock();
        out.copy_from_slice(&self.value_of(&mut t, slot)[off..off + len]);
        true
    }

    fn write_slot(&self, slot: u32, off: usize, data: &[u8]) -> bool {
        let len = data.len();
        let vlen = self.value_size as usize;
        if slot >= self.max_entries || len > vlen || off > vlen - len {
            return false;
        }
        let slot = crate::util::array_index_nospec(slot as usize, self.max_entries as usize) as u32;
        let off = crate::util::array_index_nospec(off, vlen - len + 1);
        let mut t = self.data.lock();
        self.value_of(&mut t, slot)[off..off + len].copy_from_slice(data);
        true
    }

    fn atomic_slot(&self, slot: u32, off: usize, size: usize, op: SlotAtomic) -> Option<u64> {
        let vlen = self.value_size as usize;
        if (size != 4 && size != 8)
            || !off.is_multiple_of(size)
            || slot >= self.max_entries
            || size > vlen
            || off > vlen - size
        {
            return None;
        }
        let slot = crate::util::array_index_nospec(slot as usize, self.max_entries as usize) as u32;
        let off = crate::util::array_index_nospec(off, vlen - size + 1);
        let mut t = self.data.lock();
        Some(apply_slot_atomic(
            &mut self.value_of(&mut t, slot)[off..off + size],
            op,
        ))
    }

    fn update(&self, key: &[u8], value: &[u8], flags: u64) -> Result<(), KernelError> {
        update_flags_ok(flags)?;
        if key.len() != self.key_size as usize {
            return Err(KernelError::InvalidArgument);
        }
        if value.len() != self.value_size as usize {
            return Err(KernelError::InvalidArgument);
        }
        let mut t = self.data.lock();
        let h = t.key_hash(key);
        // Linux htab check_flags
        if let Some(e) = self.find(&t, key, h) {
            if flags == BPF_NOEXIST {
                return Err(KernelError::AlreadyExists);
            }
            self.value_of(&mut t, e).copy_from_slice(value);
            return Ok(());
        }
        if flags == BPF_EXIST {
            return Err(KernelError::NotFound);
        }
        // Full (Linux htab: E2BIG): the free list is empty
        let e = t.free;
        if e == NIL {
            return Err(KernelError::ArgListTooLong);
        }
        t.free = t.next[e as usize];
        let at = e as usize * self.kv_size();
        t.kv[at..at + key.len()].copy_from_slice(key);
        self.value_of(&mut t, e).copy_from_slice(value);
        t.hash[e as usize] = h;
        let b = t.bucket(h);
        t.next[e as usize] = t.buckets[b];
        t.buckets[b] = e;
        Ok(())
    }

    fn delete(&self, key: &[u8]) -> Result<(), KernelError> {
        if key.len() != self.key_size as usize {
            return Err(KernelError::InvalidArgument);
        }
        let mut t = self.data.lock();
        let h = t.key_hash(key);
        let b = t.bucket(h);
        // Unlink from the bucket's chain, onto the free list
        let mut prev = NIL;
        let mut e = t.buckets[b];
        while e != NIL {
            if t.hash[e as usize] == h && self.key_of(&t, e) == key {
                let n = t.next[e as usize];
                match prev {
                    NIL => t.buckets[b] = n,
                    p => t.next[p as usize] = n,
                }
                t.next[e as usize] = t.free;
                t.free = e;
                return Ok(());
            }
            prev = e;
            e = t.next[e as usize];
        }
        Err(KernelError::NotFound)
    }

    /// Linux htab_map_get_next_key: the element after `key` in its
    /// bucket, else the first of the next non-empty bucket; a key not in
    /// the map (or none) starts from the first bucket. The buckets are
    /// walked `SCAN` at a time under the lock (Linux: under RCU), so a
    /// nearly empty map of many does not keep interrupts off
    fn get_next_key(&self, key: Option<&[u8]>, out: &mut [u8]) -> bool {
        if out.len() != self.key_size as usize {
            return false;
        }
        /// Buckets looked at with interrupts off
        const SCAN: usize = 4096;
        let t = self.data.lock();
        let found = key
            .filter(|k| k.len() == self.key_size as usize)
            .and_then(|k| {
                let h = t.key_hash(k);
                Some((self.find(&t, k, h)?, t.bucket(h)))
            });
        let mut b = match found {
            Some((e, _)) if t.next[e as usize] != NIL => {
                out.copy_from_slice(self.key_of(&t, t.next[e as usize]));
                return true;
            }
            Some((_, b)) => b + 1,
            None => 0,
        };
        drop(t);
        loop {
            let t = self.data.lock();
            let end = (b + SCAN).min(t.buckets.len());
            if let Some(&e) = t.buckets[b..end].iter().find(|&&e| e != NIL) {
                out.copy_from_slice(self.key_of(&t, e));
                return true;
            }
            if end == t.buckets.len() {
                return false;
            }
            drop(t);
            b = end;
            crate::task::sched::cond_resched();
        }
    }

    fn map_type(&self) -> u32 {
        BPF_MAP_TYPE_HASH
    }

    fn key_size(&self) -> u32 {
        self.key_size
    }

    fn value_size(&self) -> u32 {
        self.value_size
    }

    fn max_entries(&self) -> u32 {
        self.max_entries
    }
}

// BPF Array Map

/// Maximum lock shards for [`BpfArrayMap`] so per-CPU counter arrays do not
/// contend on a single lock while keeping per-map lock overhead bounded.
const ARRAY_MAX_SHARDS: usize = 64;

/// Array map implementation (Linux `bpf_array`)
///
/// Entries are accessed by u32 index (stored in key). Values are pre-allocated
/// zero-initialized across up to `ARRAY_MAX_SHARDS` striped `IrqSpinlock<Vec<u8>>`
/// shards (`shard = index % shards.len()`, `local = index / shards.len()`) so
/// distinct indices/CPUs do not serialize on one lock.
pub(super) struct BpfArrayMap {
    /// Striped value shards (`sum(shard.len()) == max_entries * value_size`)
    shards: alloc::boxed::Box<[IrqSpinlock<Vec<u8>>]>,
    /// Value size in bytes
    value_size: u32,
    /// Number of entries (key is always u32)
    max_entries: u32,
}

impl BpfArrayMap {
    /// Preallocated byte footprint of an array map with these dimensions.
    fn charge_bytes(value_size: u32, max_entries: u32) -> u64 {
        u64::from(max_entries).saturating_mul(u64::from(value_size))
    }

    /// Create a new array map
    ///
    /// Array maps always have key_size = 4 (u32 index).
    pub fn new(value_size: u32, max_entries: u32) -> Result<Arc<Self>, KernelError> {
        if value_size == 0 || value_size > BPF_MAX_VALUE_SIZE {
            return Err(KernelError::InvalidArgument);
        }
        if max_entries == 0 || max_entries > BPF_MAX_ENTRIES {
            return Err(KernelError::InvalidArgument);
        }

        // Guard total footprint against usize overflow before slicing into shards.
        let _total = (max_entries as usize)
            .checked_mul(value_size as usize)
            .ok_or(KernelError::OutOfMemory)?;
        let num_shards = (max_entries as usize).min(ARRAY_MAX_SHARDS);
        let mut shards = Vec::new();
        shards.ktry_reserve_exact(num_shards)?;
        for s in 0..num_shards {
            let count = (max_entries as usize - 1 - s) / num_shards + 1;
            let bytes = count * value_size as usize;
            let buf = crate::util::kmem::try_vec(bytes, 0u8)?;
            shards.push(IrqSpinlock::new(buf));
            crate::task::sched::cond_resched();
        }

        try_arc(Self {
            shards: shards.into_boxed_slice(),
            value_size,
            max_entries,
        })
    }

    /// Shard reference and byte offset of `index` inside that shard
    /// (caller validated `index < self.max_entries`).
    #[inline]
    fn slot_loc(&self, index: u32) -> (&IrqSpinlock<Vec<u8>>, usize) {
        let n = self.shards.len();
        let idx = index as usize;
        let shard = &self.shards[idx % n];
        let base = (idx / n) * self.value_size as usize;
        (shard, base)
    }

    /// Convert key bytes to index (Linux `arraymap.c`: `array_index_nospec`)
    fn key_to_index(&self, key: &[u8]) -> Option<u32> {
        if key.len() != 4 {
            return None;
        }
        let index = u32::from_ne_bytes([key[0], key[1], key[2], key[3]]);
        if index >= self.max_entries {
            return None;
        }
        Some(crate::util::array_index_nospec(index as usize, self.max_entries as usize) as u32)
    }
}

impl BpfMapOps for BpfArrayMap {
    fn lookup(&self, key: &[u8], out: &mut [u8]) -> bool {
        let Some(index) = self.key_to_index(key) else {
            return false;
        };
        if out.len() != self.value_size as usize {
            return false;
        }
        let (shard, base) = self.slot_loc(index);
        let buf = shard.lock();
        out.copy_from_slice(&buf[base..base + self.value_size as usize]);
        true
    }

    fn lookup_slot(&self, key: &[u8]) -> Option<u32> {
        self.key_to_index(key)
    }

    fn read_slot(&self, slot: u32, off: usize, out: &mut [u8]) -> bool {
        let len = out.len();
        let vlen = self.value_size as usize;
        if slot >= self.max_entries || len > vlen || off > vlen - len {
            return false;
        }
        let slot = crate::util::array_index_nospec(slot as usize, self.max_entries as usize) as u32;
        let off = crate::util::array_index_nospec(off, vlen - len + 1);
        let (shard, base) = self.slot_loc(slot);
        let buf = shard.lock();
        out.copy_from_slice(&buf[base + off..base + off + len]);
        true
    }

    fn write_slot(&self, slot: u32, off: usize, data: &[u8]) -> bool {
        let len = data.len();
        let vlen = self.value_size as usize;
        if slot >= self.max_entries || len > vlen || off > vlen - len {
            return false;
        }
        let slot = crate::util::array_index_nospec(slot as usize, self.max_entries as usize) as u32;
        let off = crate::util::array_index_nospec(off, vlen - len + 1);
        let (shard, base) = self.slot_loc(slot);
        let mut buf = shard.lock();
        buf[base + off..base + off + len].copy_from_slice(data);
        true
    }

    fn atomic_slot(&self, slot: u32, off: usize, size: usize, op: SlotAtomic) -> Option<u64> {
        let vlen = self.value_size as usize;
        if (size != 4 && size != 8)
            || !off.is_multiple_of(size)
            || slot >= self.max_entries
            || size > vlen
            || off > vlen - size
        {
            return None;
        }
        let slot = crate::util::array_index_nospec(slot as usize, self.max_entries as usize) as u32;
        let off = crate::util::array_index_nospec(off, vlen - size + 1);
        let (shard, base) = self.slot_loc(slot);
        let mut buf = shard.lock();
        Some(apply_slot_atomic(
            &mut buf[base + off..base + off + size],
            op,
        ))
    }

    fn update(&self, key: &[u8], value: &[u8], flags: u64) -> Result<(), KernelError> {
        update_flags_ok(flags)?;
        if value.len() != self.value_size as usize {
            return Err(KernelError::InvalidArgument);
        }

        // Every element is preallocated: no new index (Linux
        // array_map_update_elem: E2BIG), none missing (EEXIST)
        let index = self.key_to_index(key).ok_or(KernelError::ArgListTooLong)?;
        if flags & BPF_NOEXIST != 0 {
            return Err(KernelError::AlreadyExists);
        }

        let (shard, base) = self.slot_loc(index);
        let mut buf = shard.lock();
        buf[base..base + self.value_size as usize].copy_from_slice(value);
        Ok(())
    }

    fn delete(&self, _key: &[u8]) -> Result<(), KernelError> {
        // Linux array_map_delete_elem: array elements cannot be deleted
        Err(KernelError::InvalidArgument)
    }

    fn get_next_key(&self, key: Option<&[u8]>, out: &mut [u8]) -> bool {
        // Linux array_map_get_next_key: a missing or out-of-range key
        // starts from 0
        let next_index = match key.and_then(|k| self.key_to_index(k)) {
            None => 0u32,
            Some(i) => i + 1,
        };
        if next_index >= self.max_entries || out.len() != 4 {
            return false;
        }
        out.copy_from_slice(&next_index.to_ne_bytes());
        true
    }

    fn map_type(&self) -> u32 {
        BPF_MAP_TYPE_ARRAY
    }

    fn key_size(&self) -> u32 {
        4 // Always u32 for array maps
    }

    fn value_size(&self) -> u32 {
        self.value_size
    }

    fn max_entries(&self) -> u32 {
        self.max_entries
    }
}

// BPF Map Container

/// Maximum BPF map ID (`INT_MAX`; Linux `bpf_map_alloc_id`).
const BPF_MAP_MAX_ID: u32 = i32::MAX as u32;

/// Global BPF map ID allocator and table (Linux `map_idr` / `map_idr_lock`).
///
/// Stores `Weak::into_raw(Arc::downgrade(&map)) as u64` for every live
/// [`BpfMap`]; entries are removed in [`BpfMap::drop`].
static MAP_IDR: IrqSpinlock<Idr> = IrqSpinlock::new(Idr::new());

/// Container for a BPF map with metadata
pub struct BpfMap {
    /// Unique map ID (`1..=INT_MAX`, or `0` if ID allocation has not published)
    pub id: u32,
    /// The underlying map operations
    ops: Arc<dyn BpfMapOps>,
    /// Map flags from creation
    pub flags: u32,
    /// Charged preallocated memory released when this map drops
    _charge: MapCharge,
}

impl core::fmt::Debug for BpfMap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BpfMap")
            .field("id", &self.id)
            .field("type", &self.ops.map_type())
            .field("key_size", &self.ops.key_size())
            .field("value_size", &self.ops.value_size())
            .field("max_entries", &self.ops.max_entries())
            .finish()
    }
}

impl BpfMap {
    /// Create a new map container and register a unique cyclic ID in `MAP_IDR`
    /// (Linux `bpf_map_alloc_id`).
    pub fn new(
        ops: Arc<dyn BpfMapOps>,
        flags: u32,
        charge: MapCharge,
    ) -> Result<Arc<Self>, KernelError> {
        let mut map = try_arc(Self {
            id: 0,
            ops,
            flags,
            _charge: charge,
        })?;
        let mut pre = None;
        loop {
            let mut idr = MAP_IDR.lock();
            match idr.alloc_cyclic_with(1, BPF_MAP_MAX_ID, pre.as_mut(), |id| {
                Arc::get_mut(&mut map)
                    .expect("BpfMap::new: unique Arc before IDR publish")
                    .id = id;
                Weak::into_raw(Arc::downgrade(&map)) as u64
            }) {
                Ok(_) => return Ok(map),
                Err(IdrAllocError::NoSpace) => return Err(KernelError::NoSpace),
                Err(IdrAllocError::NeedPreload) => {
                    drop(idr);
                    if pre.is_some() {
                        return Err(KernelError::OutOfMemory);
                    }
                    pre = Some(Preload::new().ok_or(KernelError::OutOfMemory)?);
                }
            }
        }
    }

    /// Look up a live BPF map by ID (Linux `bpf_map_get_curr_or_next` /
    /// `BPF_MAP_GET_FD_BY_ID`).
    #[cfg(test)]
    pub fn find_by_id(id: u32) -> Option<Arc<Self>> {
        if id == 0 {
            return None;
        }
        let idr = MAP_IDR.lock();
        let raw = idr.find(id)?;
        let ptr = crate::util::addr::word::<Self>(raw).cast_const();
        // SAFETY: `raw` is a `Weak::into_raw` owned by `MAP_IDR` while the
        // lock is held; `ManuallyDrop` borrows it without consuming the
        // table's weak reference, and `upgrade` fails atomically if the last
        // strong reference already dropped.
        let weak = core::mem::ManuallyDrop::new(unsafe { Weak::from_raw(ptr) });
        weak.upgrade()
    }
}

impl Drop for BpfMap {
    fn drop(&mut self) {
        if self.id == 0 {
            return;
        }
        let (old, retired) = MAP_IDR.lock().remove(self.id);
        drop(retired);
        if let Some(raw) = old {
            // SAFETY: `raw` is the `Weak::into_raw` inserted by `BpfMap::new`
            // and removed once here; the dropping `Arc`'s implicit weak ref
            // keeps the allocation alive until `BpfMap::drop` returns.
            drop(unsafe { Weak::from_raw(crate::util::addr::word::<Self>(raw).cast_const()) });
        }
    }
}

// Implement BpfMapOps by delegation
impl BpfMapOps for BpfMap {
    fn lookup(&self, key: &[u8], out: &mut [u8]) -> bool {
        self.ops.lookup(key, out)
    }

    fn lookup_slot(&self, key: &[u8]) -> Option<u32> {
        self.ops.lookup_slot(key)
    }

    fn read_slot(&self, slot: u32, off: usize, out: &mut [u8]) -> bool {
        self.ops.read_slot(slot, off, out)
    }

    fn write_slot(&self, slot: u32, off: usize, data: &[u8]) -> bool {
        self.ops.write_slot(slot, off, data)
    }

    fn atomic_slot(&self, slot: u32, off: usize, size: usize, op: SlotAtomic) -> Option<u64> {
        self.ops.atomic_slot(slot, off, size, op)
    }

    fn update(&self, key: &[u8], value: &[u8], flags: u64) -> Result<(), KernelError> {
        self.ops.update(key, value, flags)
    }

    fn delete(&self, key: &[u8]) -> Result<(), KernelError> {
        self.ops.delete(key)
    }

    fn get_next_key(&self, key: Option<&[u8]>, out: &mut [u8]) -> bool {
        self.ops.get_next_key(key, out)
    }

    fn map_type(&self) -> u32 {
        self.ops.map_type()
    }

    fn key_size(&self) -> u32 {
        self.ops.key_size()
    }

    fn value_size(&self) -> u32 {
        self.ops.value_size()
    }

    fn max_entries(&self) -> u32 {
        self.ops.max_entries()
    }
}

/// Create a new BPF map based on type
pub fn create_map(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    flags: u32,
) -> Result<Arc<BpfMap>, KernelError> {
    let (charge, ops): (MapCharge, Arc<dyn BpfMapOps>) = match map_type {
        BPF_MAP_TYPE_HASH => {
            if key_size == 0
                || key_size > BPF_MAX_KEY_SIZE
                || value_size == 0
                || value_size > BPF_MAX_VALUE_SIZE
                || max_entries == 0
                || max_entries > BPF_MAX_ENTRIES
            {
                return Err(KernelError::InvalidArgument);
            }
            let charge =
                MapCharge::try_new(BpfHashMap::charge_bytes(key_size, value_size, max_entries))?;
            (charge, BpfHashMap::new(key_size, value_size, max_entries)?)
        }
        BPF_MAP_TYPE_ARRAY => {
            if key_size != 4
                || value_size == 0
                || value_size > BPF_MAX_VALUE_SIZE
                || max_entries == 0
                || max_entries > BPF_MAX_ENTRIES
            {
                return Err(KernelError::InvalidArgument);
            }
            let charge = MapCharge::try_new(BpfArrayMap::charge_bytes(value_size, max_entries))?;
            (charge, BpfArrayMap::new(value_size, max_entries)?)
        }
        _ => return Err(KernelError::InvalidArgument),
    };

    BpfMap::new(ops, flags, charge)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hash_map_basic() {
        let map = BpfHashMap::new(4, 8, 10).unwrap();

        let key = [1u8, 2, 3, 4];
        let value = [0u8, 1, 2, 3, 4, 5, 6, 7];

        // Insert
        assert!(map.update(&key, &value, BPF_ANY).is_ok());

        // Lookup
        let mut out = [0u8; 8];
        assert!(map.lookup(&key, &mut out));
        assert_eq!(out, value);

        // Delete
        assert!(map.delete(&key).is_ok());
        assert!(!map.lookup(&key, &mut out));
    }

    /// Full at max_entries (E2BIG), a deleted element is reused, and
    /// get_next_key visits every key once
    #[test]
    fn test_hash_map_prealloc_and_iteration() {
        let map = BpfHashMap::new(4, 4, 8).unwrap();
        for i in 0u32..8 {
            assert!(
                map.update(&i.to_ne_bytes(), &i.to_ne_bytes(), BPF_NOEXIST)
                    .is_ok()
            );
        }
        assert!(matches!(
            map.update(&9u32.to_ne_bytes(), &[0; 4], BPF_ANY),
            Err(KernelError::ArgListTooLong)
        ));
        assert!(map.delete(&3u32.to_ne_bytes()).is_ok());
        assert!(map.update(&9u32.to_ne_bytes(), &[9; 4], BPF_ANY).is_ok());
        let mut seen = alloc::vec::Vec::new();
        let mut k = [0u8; 4];
        let mut cur: Option<[u8; 4]> = None;
        while map.get_next_key(cur.as_ref().map(|c| &c[..]), &mut k) {
            seen.push(u32::from_ne_bytes(k));
            cur = Some(k);
        }
        seen.sort_unstable();
        assert_eq!(seen, [0, 1, 2, 4, 5, 6, 7, 9]);
        // A key not in the map starts from the first
        assert!(map.get_next_key(Some(&77u32.to_ne_bytes()), &mut k));
    }

    #[test]
    fn test_array_map_basic() {
        let map = BpfArrayMap::new(8, 10).unwrap();

        let key = 5u32.to_ne_bytes();
        let value = [0u8, 1, 2, 3, 4, 5, 6, 7];

        // Update
        assert!(map.update(&key, &value, BPF_ANY).is_ok());

        // Lookup
        let mut out = [0u8; 8];
        assert!(map.lookup(&key, &mut out));
        assert_eq!(out, value);

        // Adjacent slots stay isolated in the flat buffer
        let mut neighbor = [0xffu8; 8];
        assert!(map.lookup(&4u32.to_ne_bytes(), &mut neighbor));
        assert_eq!(neighbor, [0u8; 8]);
        assert!(map.lookup(&6u32.to_ne_bytes(), &mut neighbor));
        assert_eq!(neighbor, [0u8; 8]);
        assert_eq!(BpfArrayMap::charge_bytes(8, 10), 80);

        // Linux array_map_delete_elem returns EINVAL
        assert_eq!(map.delete(&key), Err(KernelError::InvalidArgument));

        // Multi-shard array map (> ARRAY_MAX_SHARDS) isolates every entry across
        // striped shards and wraps cleanly at shard boundaries.
        let big = BpfArrayMap::new(8, 130).unwrap();
        assert_eq!(big.shards.len(), ARRAY_MAX_SHARDS);
        for i in 0u32..130 {
            let v = u64::from(i) * 17 + 1;
            big.update(&i.to_ne_bytes(), &v.to_ne_bytes(), BPF_ANY)
                .unwrap();
        }
        for i in 0u32..130 {
            let mut got = [0u8; 8];
            assert!(big.lookup(&i.to_ne_bytes(), &mut got));
            assert_eq!(u64::from_ne_bytes(got), u64::from(i) * 17 + 1);
            assert_eq!(
                big.atomic_slot(i, 0, 8, SlotAtomic::Add(1)),
                Some(u64::from(i) * 17 + 1)
            );
            assert!(big.read_slot(i, 0, &mut got));
            assert_eq!(u64::from_ne_bytes(got), u64::from(i) * 17 + 2);
        }
    }

    #[test]
    fn test_map_slot_ops_and_atomics() {
        let h = BpfHashMap::new(4, 16, 4).unwrap();
        let k = 7u32.to_ne_bytes();
        assert!(h.lookup_slot(&k).is_none());
        h.update(&k, &[0u8; 16], BPF_ANY).unwrap();
        let slot = h.lookup_slot(&k).unwrap();
        assert!(h.write_slot(slot, 8, &10u64.to_ne_bytes()));
        assert_eq!(h.atomic_slot(slot, 8, 8, SlotAtomic::Add(5)), Some(10));
        assert_eq!(
            h.atomic_slot(
                slot,
                8,
                8,
                SlotAtomic::Cmpxchg {
                    expected: 15,
                    desired: 99,
                }
            ),
            Some(15)
        );
        let mut out = [0u8; 8];
        assert!(h.read_slot(slot, 8, &mut out));
        assert_eq!(u64::from_ne_bytes(out), 99);
        // Misaligned or out-of-bounds atomic rejected
        assert_eq!(h.atomic_slot(slot, 4, 8, SlotAtomic::Add(1)), None);
        assert_eq!(h.atomic_slot(slot, 12, 8, SlotAtomic::Add(1)), None);

        let a = BpfArrayMap::new(8, 2).unwrap();
        let slot = a.lookup_slot(&1u32.to_ne_bytes()).unwrap();
        assert_eq!(a.atomic_slot(slot, 0, 4, SlotAtomic::Add(3)), Some(0));
        assert_eq!(a.atomic_slot(slot, 0, 4, SlotAtomic::Xchg(11)), Some(3));
        let mut w = [0u8; 4];
        assert!(a.read_slot(slot, 0, &mut w));
        assert_eq!(u32::from_ne_bytes(w), 11);
    }

    #[test]
    fn test_map_charge_cumulative_and_drop() {
        // Other tests create maps concurrently and charge the global budget.
        static USED: AtomicU64 = AtomicU64::new(0);
        let first = MapCharge::try_charge(300, 1000, &USED).unwrap();
        assert_eq!(USED.load(Ordering::Relaxed), 300);
        assert!(MapCharge::try_charge(300, 700, &USED).is_err());
        let second = MapCharge::try_charge(200, 700, &USED).unwrap();
        assert_eq!(USED.load(Ordering::Relaxed), 500);
        drop(first);
        drop(second);
        assert_eq!(USED.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_map_idr_alloc_find_and_drop() {
        let m1 = create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 4, 0).unwrap();
        let m2 = create_map(BPF_MAP_TYPE_ARRAY, 4, 8, 4, 0).unwrap();
        assert!(m1.id >= 1 && m2.id >= 1 && m1.id != m2.id);
        let found = BpfMap::find_by_id(m1.id).unwrap();
        assert!(Arc::ptr_eq(&found, &m1));
        assert!(BpfMap::find_by_id(0).is_none());
        let id1 = m1.id;
        drop(found);
        drop(m1);
        assert!(BpfMap::find_by_id(id1).is_none());
        assert!(BpfMap::find_by_id(m2.id).is_some());
        drop(m2);
    }
}
