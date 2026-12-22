//! BPF syscall implementation
//!
//! This module implements the bpf() syscall that provides userspace access
//! to BPF maps and programs.
//!
//! ## Syscall Signature
//!
//! ```c
//! int bpf(int cmd, union bpf_attr *attr, unsigned int size);
//! ```
//!
//! ## Supported Commands
//!
//! - `BPF_MAP_CREATE`: Create a new BPF map
//! - `BPF_MAP_LOOKUP_ELEM`: Look up an element in a map
//! - `BPF_MAP_UPDATE_ELEM`: Update/insert an element
//! - `BPF_MAP_DELETE_ELEM`: Delete an element
//! - `BPF_MAP_GET_NEXT_KEY`: Iterate through map keys
//! - `BPF_PROG_LOAD`: Load a BPF program
//! - `BPF_OBJ_GET_INFO_BY_FD`: Get object info
//!
//! ## Privilege
//!
//! As Linux: with kernel.unprivileged_bpf_disabled (default 2, Linux's
//! CONFIG_BPF_UNPRIV_DEFAULT_OFF) set, creating maps and loading
//! programs needs CAP_BPF or CAP_SYS_ADMIN (EPERM). The sysctl takes
//! 0..2 from CAP_SYS_ADMIN only, and 1 is permanent.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::mem::size_of;
use core::sync::atomic::{AtomicU32, Ordering};

use super::fd::{
    create_bpf_map_fd, create_bpf_prog_fd, get_bpf_map_from_fd, get_bpf_prog_info_from_fd,
};
use super::insn::{
    BPF_DW, BPF_FUNC_GET_PRANDOM_U32, BPF_FUNC_GET_SMP_PROCESSOR_ID, BPF_FUNC_KTIME_GET_NS,
    BPF_FUNC_MAP_DELETE_ELEM, BPF_FUNC_MAP_LOOKUP_ELEM, BPF_FUNC_MAP_UPDATE_ELEM,
    BPF_FUNC_SKB_LOAD_BYTES, BPF_IMM, BPF_LD, BPF_PSEUDO_MAP_FD, BPF_PSEUDO_MAP_VALUE, BpfInsn,
};
use super::map::{
    BPF_F_ALL_CPUS, BPF_F_CPU, BPF_F_LOCK, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BpfMap,
    BpfMapOps, create_map,
};
use super::prog::BpfProg;
use super::verifier::{ArgType, CtxAccess, HelperProto, Kind, MapMeta, RetType, verify_with_maps};
use crate::uaccess::{UserPtr, copy_from_user, copy_to_user, put_user};
use crate::util::error::{KernelError, KernelResult};
use crate::util::pod::FromBytes;

// =============================================================================
// Privilege (Linux kernel.unprivileged_bpf_disabled)
// =============================================================================

/// 0: allowed; 1: disabled for good; 2: disabled, an admin may re-enable
static UNPRIV_DISABLED: AtomicU32 = AtomicU32::new(2);

/// Most instructions in a program with CAP_BPF (Linux
/// BPF_COMPLEXITY_LIMIT_INSNS)
const MAX_INSNS_CAP: usize = 1_000_000;

/// CAP_BPF, or CAP_SYS_ADMIN which implies it (Linux bpf_capable)
fn bpf_capable() -> bool {
    use crate::task::{CAP_BPF, CAP_SYS_ADMIN, capable};
    capable(CAP_BPF) || capable(CAP_SYS_ADMIN)
}

/// EPERM unless unprivileged BPF is enabled or the caller is capable
fn unpriv_ok() -> Result<(), KernelError> {
    if UNPRIV_DISABLED.load(Ordering::Relaxed) != 0 && !bpf_capable() {
        return Err(KernelError::NotPermitted);
    }
    Ok(())
}

/// Store to kernel.unprivileged_bpf_disabled (Linux bpf_unpriv_handler)
fn unpriv_store(v: &[i64]) -> Result<(), KernelError> {
    if !crate::task::capable(crate::task::CAP_SYS_ADMIN) {
        return Err(KernelError::NotPermitted);
    }
    crate::sysctl::range(v[0], 0, 2)?;
    if UNPRIV_DISABLED.load(Ordering::Relaxed) == 1 && v[0] != 1 {
        return Err(KernelError::NotPermitted);
    }
    UNPRIV_DISABLED.store(v[0] as u32, Ordering::Relaxed);
    Ok(())
}

pub static BPF_CTLS: &[crate::sysctl::Ctl] = &[crate::sysctl::Ctl {
    path: "kernel/unprivileged_bpf_disabled",
    mode: 0o644,
    show: || alloc::vec![i64::from(UNPRIV_DISABLED.load(Ordering::Relaxed))],
    store: unpriv_store,
    text: None,
}];

// =============================================================================
// BPF Commands (Linux ABI)
// =============================================================================

/// Create a BPF map
pub const BPF_MAP_CREATE: i32 = 0;
/// Look up an element in a BPF map
pub const BPF_MAP_LOOKUP_ELEM: i32 = 1;
/// Update an element in a BPF map
pub const BPF_MAP_UPDATE_ELEM: i32 = 2;
/// Delete an element from a BPF map
pub const BPF_MAP_DELETE_ELEM: i32 = 3;
/// Get the next key in a BPF map
pub const BPF_MAP_GET_NEXT_KEY: i32 = 4;
/// Load a BPF program
pub const BPF_PROG_LOAD: i32 = 5;
/// Pin an object to the filesystem
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_OBJ_PIN: i32 = 6;
/// Get a pinned object
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_OBJ_GET: i32 = 7;
/// Attach a program
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_PROG_ATTACH: i32 = 8;
/// Detach a program
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_PROG_DETACH: i32 = 9;
/// Test run a program
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_PROG_TEST_RUN: i32 = 10;
/// Copy `n` instructions from user `ptr`, fallibly (ENOMEM past the
/// heap's cap)
fn copy_insns(ptr: u64, n: usize) -> Result<Vec<BpfInsn>, KernelError> {
    let bytes = n * size_of::<BpfInsn>();
    let mut raw = crate::util::kmem::try_vec(bytes, 0u8)?;
    copy_from_user(&mut raw, ptr, bytes).map_err(|_| KernelError::BadAddress)?;
    let mut insns = crate::util::kmem::try_vec(n, BpfInsn::default())?;
    for (i, b) in insns.iter_mut().zip(raw.as_chunks::<8>().0) {
        *i = BpfInsn::from_bytes(b);
    }
    Ok(insns)
}

/// Get object info by fd
pub const BPF_OBJ_GET_INFO_BY_FD: i32 = 15;
/// Freeze a map (make read-only)
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_MAP_FREEZE: i32 = 22;

// =============================================================================
// BPF Program Types (Linux ABI)
// =============================================================================

/// Unspecified program type
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_PROG_TYPE_UNSPEC: u32 = 0;
/// Socket filter
pub const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
/// kprobe
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_PROG_TYPE_KPROBE: u32 = 2;
/// Traffic classifier
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
/// Traffic action
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_PROG_TYPE_SCHED_ACT: u32 = 4;
/// Tracepoint
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_PROG_TYPE_TRACEPOINT: u32 = 5;
/// XDP
#[expect(dead_code, reason = "Linux uapi constant")]
pub const BPF_PROG_TYPE_XDP: u32 = 6;

// =============================================================================
// BPF Attribute Structures (Linux ABI)
// =============================================================================

/// Size of bpf_attr union (must match Linux)
pub const BPF_ATTR_SIZE: usize = 152;

/// Map creation attributes
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MapCreateAttr {
    /// Map type (BPF_MAP_TYPE_*)
    pub map_type: u32,
    /// Size of keys in bytes
    pub key_size: u32,
    /// Size of values in bytes
    pub value_size: u32,
    /// Maximum number of entries
    pub max_entries: u32,
    /// Map flags
    pub map_flags: u32,
    /// Inner map fd (for map-in-map)
    pub inner_map_fd: u32,
    /// NUMA node (if BPF_F_NUMA_NODE set)
    pub numa_node: u32,
    /// Map name (16 bytes max)
    pub map_name: [u8; 16],
}

/// Map element operation attributes
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct MapElemAttr {
    /// Map file descriptor
    pub map_fd: u32,
    /// Padding
    pub _pad0: u32,
    /// Pointer to key
    pub key: u64,
    /// Pointer to value or next_key
    pub value: u64,
    /// Flags (BPF_ANY, BPF_NOEXIST, BPF_EXIST)
    pub flags: u64,
}

/// Program load attributes
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ProgLoadAttr {
    /// Program type
    pub prog_type: u32,
    /// Number of instructions
    pub insn_cnt: u32,
    /// Pointer to instructions
    pub insns: u64,
    /// Pointer to license string
    pub license: u64,
    /// Verifier log level
    pub log_level: u32,
    /// Size of log buffer
    pub log_size: u32,
    /// Pointer to log buffer
    pub log_buf: u64,
    /// Kernel version (not used)
    pub kern_version: u32,
    /// Program flags
    pub prog_flags: u32,
    /// Program name (16 bytes max)
    pub prog_name: [u8; 16],
    /// ifindex
    pub prog_ifindex: u32,
    /// Expected attach type
    pub expected_attach_type: u32,
}

/// Object info request attributes
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ObjGetInfoAttr {
    /// Object file descriptor
    pub bpf_fd: u32,
    /// Size of info structure
    pub info_len: u32,
    /// Pointer to info structure
    pub info: u64,
}

crate::pod!(
    MapCreateAttr { map_type, key_size, value_size, max_entries, map_flags, inner_map_fd, numa_node, map_name };
    MapElemAttr { map_fd, _pad0, key, value, flags };
    ProgLoadAttr {
        prog_type, insn_cnt, insns, license, log_level, log_size, log_buf, kern_version,
        prog_flags, prog_name, prog_ifindex, expected_attach_type
    };
    ObjGetInfoAttr { bpf_fd, info_len, info }
);

/// struct bpf_map_info (Linux uapi, BPF_OBJ_GET_INFO_BY_FD); hk fills
/// the map's own fields, the rest stays as the caller's or zero
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BpfMapInfo {
    pub map_type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [u8; 16],
    pub ifindex: u32,
    pub btf_vmlinux_value_type_id: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub btf_id: u32,
    pub btf_key_type_id: u32,
    pub btf_value_type_id: u32,
    pub btf_vmlinux_id: u32,
    pub map_extra: u64,
    /// Where to store the map's hash (only frozen maps with a hash op)
    pub hash: u64,
    pub hash_size: u32,
    pub _pad: u32,
}

/// struct bpf_prog_info (Linux uapi); hk has no JIT, BTF, maps used by
/// a program or run statistics, so those read as none
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BpfProgInfo {
    pub prog_type: u32,
    pub id: u32,
    pub tag: [u8; 8],
    pub jited_prog_len: u32,
    pub xlated_prog_len: u32,
    pub jited_prog_insns: u64,
    pub xlated_prog_insns: u64,
    pub load_time: u64,
    pub created_by_uid: u32,
    pub nr_map_ids: u32,
    pub map_ids: u64,
    pub name: [u8; 16],
    pub ifindex: u32,
    /// gpl_compatible:1, then padding bits
    pub gpl_flags: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub nr_jited_ksyms: u32,
    pub nr_jited_func_lens: u32,
    pub jited_ksyms: u64,
    pub jited_func_lens: u64,
    pub btf_id: u32,
    pub func_info_rec_size: u32,
    pub func_info: u64,
    pub nr_func_info: u32,
    pub nr_line_info: u32,
    pub line_info: u64,
    pub jited_line_info: u64,
    pub nr_jited_line_info: u32,
    pub line_info_rec_size: u32,
    pub jited_line_info_rec_size: u32,
    pub nr_prog_tags: u32,
    pub prog_tags: u64,
    pub run_time_ns: u64,
    pub run_cnt: u64,
    pub recursion_misses: u64,
    pub verified_insns: u32,
    pub attach_btf_obj_id: u32,
    pub attach_btf_id: u32,
    pub _pad: u32,
}

crate::pod!(
    BpfMapInfo {
        map_type, id, key_size, value_size, max_entries, map_flags, name, ifindex,
        btf_vmlinux_value_type_id, netns_dev, netns_ino, btf_id, btf_key_type_id,
        btf_value_type_id, btf_vmlinux_id, map_extra, hash, hash_size, _pad
    };
    BpfProgInfo {
        prog_type, id, tag, jited_prog_len, xlated_prog_len, jited_prog_insns,
        xlated_prog_insns, load_time, created_by_uid, nr_map_ids, map_ids, name, ifindex,
        gpl_flags, netns_dev, netns_ino, nr_jited_ksyms, nr_jited_func_lens, jited_ksyms,
        jited_func_lens, btf_id, func_info_rec_size, func_info, nr_func_info, nr_line_info,
        line_info, jited_line_info, nr_jited_line_info, line_info_rec_size,
        jited_line_info_rec_size, nr_prog_tags, prog_tags, run_time_ns, run_cnt,
        recursion_misses, verified_insns, attach_btf_obj_id, attach_btf_id, _pad
    }
);

// =============================================================================
// Syscall Implementation
// =============================================================================

/// bpf(cmd, attr, size): a new descriptor (BPF_MAP_CREATE,
/// BPF_PROG_LOAD) or 0
pub fn sys_bpf(cmd: i32, attr: UserPtr<u8>, size: u32) -> KernelResult<i32> {
    if size == 0 || size as usize > BPF_ATTR_SIZE {
        return Err(KernelError::InvalidArgument);
    }
    let mut attr_buf = [0u8; BPF_ATTR_SIZE];
    let n = size as usize;
    copy_from_user(&mut attr_buf[..n], attr.addr(), n)?;
    let done = |r: KernelResult<()>| r.map(|()| 0);
    match cmd {
        BPF_MAP_CREATE => bpf_map_create(&attr_buf).map(crate::task::Fd::raw),
        BPF_MAP_LOOKUP_ELEM => done(bpf_map_lookup_elem(&attr_buf)),
        BPF_MAP_UPDATE_ELEM => done(bpf_map_update_elem(&attr_buf)),
        BPF_MAP_DELETE_ELEM => done(bpf_map_delete_elem(&attr_buf)),
        BPF_MAP_GET_NEXT_KEY => done(bpf_map_get_next_key(&attr_buf)),
        BPF_PROG_LOAD => bpf_prog_load(&attr_buf).map(crate::task::Fd::raw),
        BPF_OBJ_GET_INFO_BY_FD => done(bpf_obj_get_info_by_fd(&attr_buf, attr.addr())),
        _ => Err(KernelError::InvalidArgument),
    }
}

/// Create a BPF map: its descriptor
fn bpf_map_create(attr_buf: &[u8]) -> KernelResult<crate::task::Fd> {
    unpriv_ok()?;
    let attr = MapCreateAttr::read_from(attr_buf).ok_or(KernelError::InvalidArgument)?;
    match attr.map_type {
        BPF_MAP_TYPE_HASH | BPF_MAP_TYPE_ARRAY => {}
        _ => return Err(KernelError::InvalidArgument),
    }
    let map = create_map(
        attr.map_type,
        attr.key_size,
        attr.value_size,
        attr.max_entries,
        attr.map_flags,
    )?;
    create_bpf_map_fd(map)
}

/// `len` bytes from user address `at`
fn user_bytes(at: u64, len: usize) -> KernelResult<Vec<u8>> {
    let mut v = vec![0u8; len];
    copy_from_user(&mut v, at, len)?;
    Ok(v)
}

/// Look up an element in a map
fn bpf_map_lookup_elem(attr_buf: &[u8]) -> KernelResult<()> {
    let attr = MapElemAttr::read_from(attr_buf).ok_or(KernelError::InvalidArgument)?;
    let map = get_bpf_map_from_fd(crate::task::Fd::from_raw(attr.map_fd as i32))?;
    let key = user_bytes(attr.key, map.key_size() as usize)?;
    // Allocated before the map is locked (Linux bpf_map_copy_value)
    let mut value = crate::util::kmem::try_vec(map.value_size() as usize, 0u8)?;
    if !map.lookup(&key, &mut value) {
        return Err(KernelError::NotFound);
    }
    copy_to_user(attr.value, &value)?;
    Ok(())
}

/// Update an element in a map
fn bpf_map_update_elem(attr_buf: &[u8]) -> KernelResult<()> {
    let attr = MapElemAttr::read_from(attr_buf).ok_or(KernelError::InvalidArgument)?;
    let map = get_bpf_map_from_fd(crate::task::Fd::from_raw(attr.map_fd as i32))?;
    op_flags_ok(attr.flags)?;
    let key = user_bytes(attr.key, map.key_size() as usize)?;
    let value = user_bytes(attr.value, map.value_size() as usize)?;
    map.update(&key, &value, attr.flags)
}

/// Flags checked before the key is copied (Linux
/// bpf_map_check_op_flags): no map has a bpf_spin_lock (hk has no BTF)
/// or is per-CPU, so BPF_F_LOCK, BPF_F_CPU, BPF_F_ALL_CPUS and a CPU
/// number in the upper half are EINVAL
fn op_flags_ok(flags: u64) -> KernelResult<()> {
    if flags & (BPF_F_LOCK | BPF_F_CPU | BPF_F_ALL_CPUS) != 0 || flags >> 32 != 0 {
        return Err(KernelError::InvalidArgument);
    }
    Ok(())
}

/// Delete an element from a map
fn bpf_map_delete_elem(attr_buf: &[u8]) -> KernelResult<()> {
    let attr = MapElemAttr::read_from(attr_buf).ok_or(KernelError::InvalidArgument)?;
    let map = get_bpf_map_from_fd(crate::task::Fd::from_raw(attr.map_fd as i32))?;
    let key = user_bytes(attr.key, map.key_size() as usize)?;
    map.delete(&key)
}

/// Get the next key in a map (the first for a NULL key), stored at the
/// value pointer
fn bpf_map_get_next_key(attr_buf: &[u8]) -> KernelResult<()> {
    let attr = MapElemAttr::read_from(attr_buf).ok_or(KernelError::InvalidArgument)?;
    let map = get_bpf_map_from_fd(crate::task::Fd::from_raw(attr.map_fd as i32))?;
    let current_key = if attr.key == 0 {
        None
    } else {
        Some(user_bytes(attr.key, map.key_size() as usize)?)
    };
    let mut next_key = crate::util::kmem::try_vec(map.key_size() as usize, 0u8)?;
    if !map.get_next_key(current_key.as_deref(), &mut next_key) {
        return Err(KernelError::NotFound);
    }
    copy_to_user(attr.value, &next_key)?;
    Ok(())
}

/// Maximum distinct maps one program may reference
const MAX_USED_MAPS: usize = 256;

/// Helpers available to `BPF_PROG_TYPE_SOCKET_FILTER` (Linux `sk_filter_func_proto`)
const SOCKET_FILTER_HELPERS: &[HelperProto] = &[
    HelperProto {
        id: BPF_FUNC_MAP_LOOKUP_ELEM,
        args: [
            ArgType::ConstMapPtr,
            ArgType::PtrToMapKey,
            ArgType::DontCare,
            ArgType::DontCare,
            ArgType::DontCare,
        ],
        ret: RetType::PtrToMapValueOrNull,
    },
    HelperProto {
        id: BPF_FUNC_MAP_UPDATE_ELEM,
        args: [
            ArgType::ConstMapPtr,
            ArgType::PtrToMapKey,
            ArgType::PtrToMapValue,
            ArgType::Scalar,
            ArgType::DontCare,
        ],
        ret: RetType::Integer,
    },
    HelperProto {
        id: BPF_FUNC_MAP_DELETE_ELEM,
        args: [
            ArgType::ConstMapPtr,
            ArgType::PtrToMapKey,
            ArgType::DontCare,
            ArgType::DontCare,
            ArgType::DontCare,
        ],
        ret: RetType::Integer,
    },
    HelperProto::scalar(BPF_FUNC_KTIME_GET_NS, 0),
    HelperProto::scalar(BPF_FUNC_GET_PRANDOM_U32, 0),
    HelperProto::scalar(BPF_FUNC_GET_SMP_PROCESSOR_ID, 0),
    HelperProto {
        id: BPF_FUNC_SKB_LOAD_BYTES,
        args: [
            ArgType::PtrToCtx,
            ArgType::Scalar,
            ArgType::PtrToUninitMem,
            ArgType::MemSize,
            ArgType::DontCare,
        ],
        ret: RetType::Integer,
    },
];

/// Resolve `BPF_PSEUDO_MAP_FD` and `BPF_PSEUDO_MAP_VALUE` instructions into
/// deduplicated `used_maps` indices (Linux `resolve_pseudo_ldimm64`).
fn resolve_map_fds(insns: &mut [BpfInsn]) -> KernelResult<(Vec<Arc<BpfMap>>, Vec<MapMeta>)> {
    let mut used_maps: Vec<Arc<BpfMap>> = Vec::new();
    let mut metas: Vec<MapMeta> = Vec::new();
    let mut pc = 0;
    while pc < insns.len() {
        if insns[pc].code != BPF_LD | BPF_IMM | BPF_DW {
            pc += 1;
            continue;
        }
        if pc + 1 >= insns.len() {
            return Err(KernelError::InvalidArgument);
        }
        let src = insns[pc].src_reg();
        if src == 0 {
            pc += 2;
            continue;
        }
        if insns[pc].off != 0
            || insns[pc + 1].code != 0
            || insns[pc + 1].regs != 0
            || insns[pc + 1].off != 0
        {
            return Err(KernelError::InvalidArgument);
        }
        let map = match src {
            BPF_PSEUDO_MAP_FD => {
                if insns[pc + 1].imm != 0 {
                    return Err(KernelError::InvalidArgument);
                }
                get_bpf_map_from_fd(crate::task::Fd::from_raw(insns[pc].imm))?
            }
            BPF_PSEUDO_MAP_VALUE => {
                let m = get_bpf_map_from_fd(crate::task::Fd::from_raw(insns[pc].imm))?;
                if m.map_type() != BPF_MAP_TYPE_ARRAY {
                    return Err(KernelError::InvalidArgument);
                }
                if m.max_entries() != 1 {
                    return Err(KernelError::OperationNotSupported);
                }
                let off = insns[pc + 1].imm as u32;
                if off >= m.value_size() {
                    return Err(KernelError::InvalidArgument);
                }
                m
            }
            _ => return Err(KernelError::InvalidArgument),
        };
        let idx = if let Some(pos) = used_maps.iter().position(|m| Arc::ptr_eq(m, &map)) {
            pos
        } else {
            if used_maps.len() >= MAX_USED_MAPS {
                return Err(KernelError::ArgListTooLong);
            }
            used_maps
                .try_reserve(1)
                .map_err(|_| KernelError::OutOfMemory)?;
            metas.try_reserve(1).map_err(|_| KernelError::OutOfMemory)?;
            metas.push(MapMeta {
                map_type: map.map_type(),
                key_size: map.key_size(),
                value_size: map.value_size(),
                max_entries: map.max_entries(),
            });
            used_maps.push(map);
            used_maps.len() - 1
        };
        insns[pc].imm = idx as i32;
        pc += 2;
    }
    Ok((used_maps, metas))
}

/// Load a BPF program: its descriptor
fn bpf_prog_load(attr_buf: &[u8]) -> KernelResult<crate::task::Fd> {
    let attr = ProgLoadAttr::read_from(attr_buf).ok_or(KernelError::InvalidArgument)?;
    unpriv_ok()?;
    let max = if bpf_capable() {
        MAX_INSNS_CAP
    } else {
        super::insn::BPF_MAXINSNS
    };
    let n = attr.insn_cnt as usize;
    if n == 0 || n > max {
        return Err(KernelError::ArgListTooLong);
    }
    match attr.prog_type {
        BPF_PROG_TYPE_SOCKET_FILTER => {}
        _ => return Err(KernelError::InvalidArgument),
    }
    let mut insns = copy_insns(attr.insns, n)?;
    let (used_maps, map_metas) = resolve_map_fds(&mut insns)?;

    const SOCKET_FILTER: Kind = Kind {
        ctx: CtxAccess::SkBuff,
        helpers: SOCKET_FILTER_HELPERS,
        unreachable_ok: false,
    };
    verify_with_maps(&insns, &SOCKET_FILTER, &map_metas, max)?;
    let prog = BpfProg::new_with_maps(insns, used_maps)?;
    create_bpf_prog_fd(prog, attr.prog_type)
}

/// The caller's info buffer, as much of it as the kernel knows
/// (Linux bpf_check_uarg_tail_zero, then copy_from_user of
/// min(info_len, sizeof)): past PAGE_SIZE, or nonzero bytes past the
/// kernel's struct, is E2BIG
fn info_in<T: crate::util::pod::Pod>(ptr: u64, info_len: u32) -> Result<(T, usize), KernelError> {
    let ulen = info_len as usize;
    if ulen > crate::mm::cache::filemap::PAGE_SIZE {
        return Err(KernelError::ArgListTooLong);
    }
    let len = ulen.min(size_of::<T>());
    if ulen > len {
        let mut tail = [0u8; 64];
        let mut at = len;
        while at < ulen {
            let n = (ulen - at).min(tail.len());
            let src = ptr.checked_add(at as u64).ok_or(KernelError::BadAddress)?;
            copy_from_user(&mut tail[..n], src, n).map_err(|_| KernelError::BadAddress)?;
            if tail[..n].iter().any(|&b| b != 0) {
                return Err(KernelError::ArgListTooLong);
            }
            at += n;
        }
    }
    let mut info = T::zeroed();
    copy_from_user(&mut info.as_bytes_mut()[..len], ptr, len)
        .map_err(|_| KernelError::BadAddress)?;
    Ok((info, len))
}

/// Copy `info`'s first `len` bytes out and store `len` in the caller's
/// attr.info.info_len (Linux: copy_to_user, put_user)
fn info_out<T: crate::util::pod::IntoBytes>(
    info: &T,
    len: usize,
    ptr: u64,
    uattr: u64,
) -> Result<(), KernelError> {
    copy_to_user(ptr, &info.as_bytes()[..len]).map_err(|_| KernelError::BadAddress)?;
    let at = uattr.checked_add(4).ok_or(KernelError::BadAddress)?;
    put_user::<u32>(at, len as u32).map_err(|_| KernelError::BadAddress)
}

/// BPF_OBJ_GET_INFO_BY_FD on a map (Linux bpf_map_get_info_by_fd)
fn map_info(
    map: &super::map::BpfMap,
    attr: &ObjGetInfoAttr,
    uattr: u64,
) -> Result<(), KernelError> {
    let (mut info, len) = info_in::<BpfMapInfo>(attr.info, attr.info_len)?;
    info.map_type = map.map_type();
    info.id = map.id;
    info.key_size = map.key_size();
    info.value_size = map.value_size();
    info.max_entries = map.max_entries();
    info.map_flags = map.flags;
    info.map_extra = 0;
    info.name = [0; 16];
    // No map has a hash op (Linux: EINVAL for a hash request without
    // one, or a hash size without a hash)
    if info.hash != 0 || info.hash_size != 0 {
        return Err(KernelError::InvalidArgument);
    }
    info_out(&info, len, attr.info, uattr)
}

/// BPF_OBJ_GET_INFO_BY_FD on a program (Linux bpf_prog_get_info_by_fd):
/// the caller's array pointers and sizes in, the counts out; the
/// translated instructions are copied when asked for
fn prog_info(
    prog: &BpfProg,
    prog_type: u32,
    attr: &ObjGetInfoAttr,
    uattr: u64,
) -> Result<(), KernelError> {
    let (mut info, len) = info_in::<BpfProgInfo>(attr.info, attr.info_len)?;
    info.prog_type = prog_type;
    info.id = prog.id();
    info.tag = [0; 8];
    info.name = [0; 16];
    let maps = prog.maps();
    let req_maps = info.nr_map_ids as usize;
    info.nr_map_ids = maps.len() as u32;
    let copy_maps = req_maps.min(maps.len());
    for (i, m) in maps.iter().take(copy_maps).enumerate() {
        let dst = info
            .map_ids
            .checked_add((i * size_of::<u32>()) as u64)
            .ok_or(KernelError::BadAddress)?;
        put_user::<u32>(dst, m.id).map_err(|_| KernelError::BadAddress)?;
    }
    info.jited_prog_len = 0;
    info.nr_jited_ksyms = 0;
    info.nr_jited_func_lens = 0;
    info.nr_func_info = 0;
    info.nr_line_info = 0;
    info.nr_jited_line_info = 0;
    info.btf_id = 0;
    info.verified_insns = 0;
    let insns = crate::util::pod::slice_bytes(prog.insns());
    let ulen = info.xlated_prog_len as usize;
    info.xlated_prog_len = insns.len() as u32;
    if !insns.is_empty() && ulen != 0 && info.xlated_prog_insns != 0 {
        let n = ulen.min(insns.len());
        copy_to_user(info.xlated_prog_insns, &insns[..n]).map_err(|_| KernelError::BadAddress)?;
    }
    // One program, one tag (Linux: func_cnt or 1)
    let tags = info.nr_prog_tags;
    info.nr_prog_tags = 1;
    if tags != 0 && info.prog_tags != 0 {
        copy_to_user(info.prog_tags, &[0u8; 8]).map_err(|_| KernelError::BadAddress)?;
    }
    info_out(&info, len, attr.info, uattr)
}

/// Get object info by fd (Linux `bpf_obj_get_info_by_fd`: `EBADF` if closed,
/// `EINVAL` if open fd is neither a BPF map nor a BPF program).
fn bpf_obj_get_info_by_fd(attr_buf: &[u8], uattr: u64) -> KernelResult<()> {
    let attr = ObjGetInfoAttr::read_from(attr_buf).ok_or(KernelError::InvalidArgument)?;
    let bpf_fd = crate::task::Fd::from_raw(attr.bpf_fd as i32);
    match get_bpf_map_from_fd(bpf_fd) {
        Ok(map) => map_info(&map, &attr, uattr),
        Err(KernelError::BadFd) => Err(KernelError::BadFd),
        Err(_) => {
            let (prog, prog_type) = get_bpf_prog_info_from_fd(bpf_fd)?;
            prog_info(&prog, prog_type, &attr, uattr)
        }
    }
}
