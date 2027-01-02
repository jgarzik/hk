//! BPF syscall tests
//!
//! Tests:
//! - Test BPF hash map creation
//! - Test BPF array map creation
//! - Test hash map insert/lookup/delete
//! - Test array map update/lookup
//! - Test map iteration with get_next_key
//! - Test BPF program load
//! - Test invalid map type
//! - Test invalid fd
//! - BPF_HASH_BUDGET: a hash map whose full size cannot be had is ENOMEM
//!   at create (Linux preallocates its elements)
//! - BPF_MAP_INFO: BPF_OBJ_GET_INFO_BY_FD fills struct bpf_map_info,
//!   writes the length it used back to attr.info.info_len, takes a
//!   larger buffer whose extra bytes are zero, and is E2BIG when they
//!   are not (bpf_check_uarg_tail_zero)
//! - BPF_UPDATE_FLAGS: BPF_MAP_UPDATE_ELEM flags errnos (EINVAL,
//!   EEXIST, ENOENT, E2BIG) as Linux

use crate::harness::{fail_num, pass};
use crate::helpers::{print, print_num, println};
use hk_syscall::Anon;
use hk_syscall::Opt;
use hk_syscall::{
    AF_INET, BPF_ANY, BPF_MAP_CREATE, BPF_MAP_DELETE_ELEM, BPF_MAP_GET_NEXT_KEY,
    BPF_MAP_LOOKUP_ELEM, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_UPDATE_ELEM, BPF_PROG_LOAD,
    BPF_PROG_TYPE_SOCKET_FILTER, SO_ATTACH_BPF, SO_MARK, SO_PRIORITY, SOCK_DGRAM, sys_bind,
    sys_bpf, sys_close, sys_getsockname, sys_recv, sys_sendto, sys_setsockopt, sys_socket,
};

/// Map creation attribute structure
#[repr(C)]
#[derive(Default)]
struct MapCreateAttr {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: u32,
    numa_node: u32,
    map_name: [u8; 16],
}

/// Map element operation attribute structure
#[repr(C)]
struct MapElemAttr {
    map_fd: u32,
    _pad0: u32,
    key: u64,
    value: u64,
    flags: u64,
}

/// Program load attribute structure
#[repr(C)]
#[derive(Default)]
struct ProgLoadAttr {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

/// BPF instruction structure
#[repr(C)]
#[derive(Clone, Copy)]
struct BpfInsn {
    code: u8,
    regs: u8,
    off: i16,
    imm: i32,
}

impl BpfInsn {
    const fn new(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (src << 4) | (dst & 0x0f),
            off,
            imm,
        }
    }
}

// BPF opcodes
const BPF_LD: u8 = 0x00;
const BPF_LDX: u8 = 0x01;
const BPF_ST: u8 = 0x02;
const BPF_STX: u8 = 0x03;
const BPF_JMP: u8 = 0x05;
const BPF_JMP32: u8 = 0x06;
const BPF_ALU64: u8 = 0x07;
const BPF_W: u8 = 0x00;
const BPF_H: u8 = 0x08;
const BPF_B: u8 = 0x10;
const BPF_DW: u8 = 0x18;
const BPF_IMM: u8 = 0x00;
const BPF_MEM: u8 = 0x60;
const BPF_ATOMIC: u8 = 0xc0;
const BPF_ADD: u8 = 0x00;
const BPF_MOV: u8 = 0xb0;
const BPF_JEQ: u8 = 0x10;
const BPF_JLT: u8 = 0xa0;
const BPF_CALL: u8 = 0x80;
const BPF_EXIT: u8 = 0x90;
const BPF_K: u8 = 0x00;
const BPF_X: u8 = 0x08;
const BPF_PSEUDO_MAP_FD: u8 = 1;

const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
const BPF_FUNC_MAP_UPDATE_ELEM: i32 = 2;
const BPF_FUNC_MAP_DELETE_ELEM: i32 = 3;
const BPF_FUNC_KTIME_GET_NS: i32 = 5;
const BPF_FUNC_GET_PRANDOM_U32: i32 = 7;
const BPF_FUNC_GET_SMP_PROCESSOR_ID: i32 = 8;
const BPF_FUNC_SKB_LOAD_BYTES: i32 = 26;

/// Run all BPF tests
pub fn run_tests() {
    test_hash_map_create();
    test_array_map_create();
    test_hash_map_ops();
    test_array_map_ops();
    test_map_iteration();
    test_prog_load();
    test_prog_load_big();
    test_invalid_map_type();
    test_invalid_fd();
    test_hash_budget();
    test_map_info();
    test_update_flags();
    test_prog_map_ops();
    test_verifier_maps();
    test_sk_buff_ctx();
    test_bpf_hardening();
}

/// BPF_MAP_UPDATE_ELEM of `key`/`value` with `flags`
fn map_update(fd: i64, key: u32, value: u64, flags: u64) -> i64 {
    let mut attr = MapElemAttr {
        map_fd: fd as u32,
        _pad0: 0,
        key: &raw const key as u64,
        value: &raw const value as u64,
        flags,
    };
    // SAFETY: the key and the value are live and as large as the map's
    unsafe { sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr) }
}

/// Update flags as Linux checks them (bpf_map_update_value,
/// htab_map_update_elem, array_map_update_elem): unknown flags and
/// BPF_F_LOCK on a map without a bpf_spin_lock are EINVAL; a hash map's
/// BPF_NOEXIST on a key it has is EEXIST, BPF_EXIST on one it lacks
/// ENOENT; an array's BPF_NOEXIST is EEXIST, an index past it E2BIG
fn test_update_flags() {
    const EINVAL: i64 = -22;
    const EEXIST: i64 = -17;
    const ENOENT: i64 = -2;
    const E2BIG: i64 = -7;
    const NOEXIST: u64 = 1;
    const EXIST: u64 = 2;
    const F_LOCK: u64 = 4;
    let mut t = crate::harness::T::new(b"BPF_UPDATE_FLAGS");
    let h = map_create(&mut hash_attr(4, 8, 4));
    let a = map_create(&mut MapCreateAttr {
        map_type: BPF_MAP_TYPE_ARRAY,
        key_size: 4,
        value_size: 8,
        max_entries: 4,
        ..Default::default()
    });
    t.ok(b"create", h >= 0 && a >= 0, h.min(a));
    for fd in [h, a] {
        t.eq(b"flags 3", map_update(fd, 1, 7, 3), EINVAL);
        t.eq(b"flags 0x20", map_update(fd, 1, 7, 0x20), EINVAL);
        t.eq(b"F_LOCK", map_update(fd, 1, 7, F_LOCK), EINVAL);
    }
    t.eq(b"hash exist missing", map_update(h, 1, 7, EXIST), ENOENT);
    t.eq(b"hash noexist new", map_update(h, 1, 7, NOEXIST), 0);
    t.eq(b"hash noexist again", map_update(h, 1, 8, NOEXIST), EEXIST);
    t.eq(b"hash exist", map_update(h, 1, 9, EXIST), 0);
    t.eq(b"array noexist", map_update(a, 1, 7, NOEXIST), EEXIST);
    t.eq(b"array exist", map_update(a, 1, 7, EXIST), 0);
    t.eq(b"array past end", map_update(a, 4, 7, 0), E2BIG);
    for fd in [h, a] {
        if fd >= 0 {
            sys_close(fd as u64);
        }
    }
    t.done();
}

fn hash_attr(key_size: u32, value_size: u32, max_entries: u32) -> MapCreateAttr {
    MapCreateAttr {
        map_type: BPF_MAP_TYPE_HASH,
        key_size,
        value_size,
        max_entries,
        ..Default::default()
    }
}

fn map_create(attr: &mut MapCreateAttr) -> i64 {
    // SAFETY: `attr` holds no address
    unsafe { sys_bpf(BPF_MAP_CREATE, attr) }
}

fn test_hash_budget() {
    const ENOMEM: i64 = -12;
    // 2^20 elements of 64 KB: 64 GB
    let fd = map_create(&mut hash_attr(256, 65536, 1 << 20));
    if fd >= 0 {
        sys_close(fd as u64);
    }
    crate::harness::verdict(b"BPF_HASH_BUDGET", fd == ENOMEM, fd);
}

/// union bpf_attr's info member
#[repr(C)]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// BPF_OBJ_GET_INFO_BY_FD of `fd` into `buf` claiming `len` bytes:
/// (result, info_len written back)
fn get_info(fd: i64, buf: &mut [u8], len: u32) -> (i64, u32) {
    use hk_syscall::BPF_OBJ_GET_INFO_BY_FD;
    let mut a = InfoAttr {
        bpf_fd: fd as u32,
        info_len: len,
        info: buf.as_mut_ptr() as u64,
    };
    // SAFETY: `info` has room for what the kernel writes
    let r = unsafe { sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &mut a) };
    (r, a.info_len)
}

fn test_map_info() {
    const E2BIG: i64 = -7;
    let mut t = crate::harness::T::new(b"BPF_MAP_INFO");
    let fd = map_create(&mut hash_attr(4, 8, 10));
    let u32_at = |b: &[u8], o: usize| u32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let mut buf = [0u8; 256];
    let (r, len) = get_info(fd, &mut buf, 24);
    t.eq(b"short", r, 0);
    t.eq(b"short len", i64::from(len), 24);
    let fields = [
        u32_at(&buf, 0),
        u32_at(&buf, 8),
        u32_at(&buf, 12),
        u32_at(&buf, 16),
    ];
    t.ok(
        b"fields",
        fields == [BPF_MAP_TYPE_HASH, 4, 8, 10],
        i64::from(fields[0]),
    );
    let mut buf = [0u8; 256];
    let (r, len) = get_info(fd, &mut buf, 256);
    t.eq(b"long", r, 0);
    // struct bpf_map_info: 88 bytes (Linux 6.8), 104 with the map hash
    t.ok(b"long len", len == 88 || len == 104, i64::from(len));
    let mut buf = [0u8; 256];
    buf[200] = 1;
    t.eq(b"tail", get_info(fd, &mut buf, 256).0, E2BIG);
    sys_close(fd as u64);
    t.done();
}

/// Test BPF hash map creation
fn test_hash_map_create() {
    let mut attr = MapCreateAttr {
        map_type: BPF_MAP_TYPE_HASH,
        key_size: 4,
        value_size: 8,
        max_entries: 10,
        ..Default::default()
    };

    // SAFETY: `attr` holds no address
    let fd = unsafe { sys_bpf(BPF_MAP_CREATE, &mut attr) };

    if fd < 0 {
        print(b"BPF_HASH_CREATE:FAIL: returned ");
        print_num(fd);
        return;
    }

    let close_ret = sys_close(fd as u64);
    if close_ret != 0 {
        print(b"BPF_HASH_CREATE:FAIL: close returned ");
        print_num(close_ret);
        return;
    }

    pass(b"BPF_HASH_CREATE");
}

/// Test BPF array map creation
fn test_array_map_create() {
    let mut attr = MapCreateAttr {
        map_type: BPF_MAP_TYPE_ARRAY,
        key_size: 4, // Array maps require key_size = 4
        value_size: 8,
        max_entries: 10,
        ..Default::default()
    };

    // SAFETY: `attr` holds no address
    let fd = unsafe { sys_bpf(BPF_MAP_CREATE, &mut attr) };

    if fd < 0 {
        print(b"BPF_ARRAY_CREATE:FAIL: returned ");
        print_num(fd);
        return;
    }

    let close_ret = sys_close(fd as u64);
    if close_ret != 0 {
        print(b"BPF_ARRAY_CREATE:FAIL: close returned ");
        print_num(close_ret);
        return;
    }

    pass(b"BPF_ARRAY_CREATE");
}

/// Test hash map insert/lookup/delete operations
fn test_hash_map_ops() {
    // Create hash map
    let mut create_attr = MapCreateAttr {
        map_type: BPF_MAP_TYPE_HASH,
        key_size: 4,
        value_size: 8,
        max_entries: 10,
        ..Default::default()
    };

    // SAFETY: `attr` holds no address
    let map_fd = unsafe { sys_bpf(BPF_MAP_CREATE, &mut create_attr) };

    if map_fd < 0 {
        print(b"BPF_HASH_OPS:FAIL: create returned ");
        print_num(map_fd);
        return;
    }

    // Insert element: key=42, value=0xDEADBEEF
    let key: u32 = 42;
    let value: u64 = 0xDEADBEEF;
    let mut update_attr = MapElemAttr {
        map_fd: map_fd as u32,
        _pad0: 0,
        key: &raw const key as u64,
        value: &raw const value as u64,
        flags: BPF_ANY,
    };

    // SAFETY: the key and the value are live and as large as the map's
    let ret = unsafe { sys_bpf(BPF_MAP_UPDATE_ELEM, &mut update_attr) };

    if ret != 0 {
        print(b"BPF_HASH_OPS:FAIL: insert returned ");
        print_num(ret);
        sys_close(map_fd as u64);
        return;
    }

    // Lookup element
    let mut read_value: u64 = 0;
    let mut lookup_attr = MapElemAttr {
        map_fd: map_fd as u32,
        _pad0: 0,
        key: &raw const key as u64,
        value: &raw mut read_value as u64,
        flags: 0,
    };

    // SAFETY: the key and the value are live and as large as the map's
    let ret = unsafe { sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut lookup_attr) };

    if ret != 0 {
        print(b"BPF_HASH_OPS:FAIL: lookup returned ");
        print_num(ret);
        sys_close(map_fd as u64);
        return;
    }

    if read_value != 0xDEADBEEF {
        print(b"BPF_HASH_OPS:FAIL: expected 0xDEADBEEF, got ");
        print_num(read_value as i64);
        sys_close(map_fd as u64);
        return;
    }

    // Delete element
    let mut delete_attr = MapElemAttr {
        map_fd: map_fd as u32,
        _pad0: 0,
        key: &raw const key as u64,
        value: 0,
        flags: 0,
    };

    // SAFETY: the key and the value are live and as large as the map's
    let ret = unsafe { sys_bpf(BPF_MAP_DELETE_ELEM, &mut delete_attr) };

    if ret != 0 {
        print(b"BPF_HASH_OPS:FAIL: delete returned ");
        print_num(ret);
        sys_close(map_fd as u64);
        return;
    }

    // Lookup should now fail with ENOENT (-2)
    // SAFETY: the key and the value are live and as large as the map's
    let ret = unsafe { sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut lookup_attr) };

    if ret != -2 {
        print(b"BPF_HASH_OPS:FAIL: lookup after delete returned ");
        print_num(ret);
        sys_close(map_fd as u64);
        return;
    }

    sys_close(map_fd as u64);
    pass(b"BPF_HASH_OPS");
}

/// Test array map update/lookup operations
fn test_array_map_ops() {
    // Create array map
    let mut create_attr = MapCreateAttr {
        map_type: BPF_MAP_TYPE_ARRAY,
        key_size: 4,
        value_size: 8,
        max_entries: 10,
        ..Default::default()
    };

    // SAFETY: `attr` holds no address
    let map_fd = unsafe { sys_bpf(BPF_MAP_CREATE, &mut create_attr) };

    if map_fd < 0 {
        print(b"BPF_ARRAY_OPS:FAIL: create returned ");
        print_num(map_fd);
        return;
    }

    // Update index 5
    let key: u32 = 5;
    let value: u64 = 0xCAFEBABE;
    let mut update_attr = MapElemAttr {
        map_fd: map_fd as u32,
        _pad0: 0,
        key: &raw const key as u64,
        value: &raw const value as u64,
        flags: BPF_ANY,
    };

    // SAFETY: the key and the value are live and as large as the map's
    let ret = unsafe { sys_bpf(BPF_MAP_UPDATE_ELEM, &mut update_attr) };

    if ret != 0 {
        print(b"BPF_ARRAY_OPS:FAIL: update returned ");
        print_num(ret);
        sys_close(map_fd as u64);
        return;
    }

    // Lookup index 5
    let mut read_value: u64 = 0;
    let mut lookup_attr = MapElemAttr {
        map_fd: map_fd as u32,
        _pad0: 0,
        key: &raw const key as u64,
        value: &raw mut read_value as u64,
        flags: 0,
    };

    // SAFETY: the key and the value are live and as large as the map's
    let ret = unsafe { sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut lookup_attr) };

    if ret != 0 {
        print(b"BPF_ARRAY_OPS:FAIL: lookup returned ");
        print_num(ret);
        sys_close(map_fd as u64);
        return;
    }

    if read_value != 0xCAFEBABE {
        print(b"BPF_ARRAY_OPS:FAIL: expected 0xCAFEBABE, got ");
        print_num(read_value as i64);
        sys_close(map_fd as u64);
        return;
    }

    // Test out of bounds (index 20 > max_entries 10)
    let bad_key: u32 = 20;
    let mut bad_lookup_attr = MapElemAttr {
        map_fd: map_fd as u32,
        _pad0: 0,
        key: &raw const bad_key as u64,
        value: &raw mut read_value as u64,
        flags: 0,
    };

    // SAFETY: the key and the value are live and as large as the map's
    let ret = unsafe { sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut bad_lookup_attr) };

    if ret != -2 {
        // ENOENT
        print(b"BPF_ARRAY_OPS:FAIL: out of bounds lookup returned ");
        print_num(ret);
        sys_close(map_fd as u64);
        return;
    }

    sys_close(map_fd as u64);
    pass(b"BPF_ARRAY_OPS");
}

/// Test map iteration with get_next_key
fn test_map_iteration() {
    // Create hash map
    let mut create_attr = MapCreateAttr {
        map_type: BPF_MAP_TYPE_HASH,
        key_size: 4,
        value_size: 4,
        max_entries: 10,
        ..Default::default()
    };

    // SAFETY: `attr` holds no address
    let map_fd = unsafe { sys_bpf(BPF_MAP_CREATE, &mut create_attr) };

    if map_fd < 0 {
        print(b"BPF_ITERATE:FAIL: create returned ");
        print_num(map_fd);
        return;
    }

    // Insert 3 elements
    for i in 1u32..=3 {
        let key = i;
        let value = i * 10;
        let mut update_attr = MapElemAttr {
            map_fd: map_fd as u32,
            _pad0: 0,
            key: &raw const key as u64,
            value: &raw const value as u64,
            flags: BPF_ANY,
        };

        // SAFETY: the key and the value are live and as large as the map's
        let ret = unsafe { sys_bpf(BPF_MAP_UPDATE_ELEM, &mut update_attr) };

        if ret != 0 {
            print(b"BPF_ITERATE:FAIL: insert returned ");
            print_num(ret);
            sys_close(map_fd as u64);
            return;
        }
    }

    // Get first key (key=NULL)
    let mut next_key: u32 = 0;
    let mut next_attr = MapElemAttr {
        map_fd: map_fd as u32,
        _pad0: 0,
        key: 0, // NULL for first key
        value: &raw mut next_key as u64,
        flags: 0,
    };

    // SAFETY: the key and the value are live and as large as the map's
    let ret = unsafe { sys_bpf(BPF_MAP_GET_NEXT_KEY, &mut next_attr) };

    if ret != 0 {
        print(b"BPF_ITERATE:FAIL: get_next_key(NULL) returned ");
        print_num(ret);
        sys_close(map_fd as u64);
        return;
    }

    // Count iterations
    let mut count = 1;
    let mut current_key = next_key;

    loop {
        let mut next_attr = MapElemAttr {
            map_fd: map_fd as u32,
            _pad0: 0,
            key: &raw const current_key as u64,
            value: &raw mut next_key as u64,
            flags: 0,
        };

        // SAFETY: the key and the value are live and as large as the map's
        let ret = unsafe { sys_bpf(BPF_MAP_GET_NEXT_KEY, &mut next_attr) };

        if ret == -2 {
            // ENOENT - end of iteration
            break;
        }

        if ret != 0 {
            print(b"BPF_ITERATE:FAIL: get_next_key returned ");
            print_num(ret);
            sys_close(map_fd as u64);
            return;
        }

        count += 1;
        current_key = next_key;

        if count > 10 {
            println(b"BPF_ITERATE:FAIL: infinite loop");
            sys_close(map_fd as u64);
            return;
        }
    }

    if count != 3 {
        print(b"BPF_ITERATE:FAIL: expected 3 keys, got ");
        print_num(count);
        sys_close(map_fd as u64);
        return;
    }

    sys_close(map_fd as u64);
    pass(b"BPF_ITERATE");
}

/// Test BPF program load
fn test_prog_load() {
    // Simple program: mov r0, 0; exit
    // This returns 0 from the BPF program
    let insns = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0), // mov r0, 0
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),          // exit
    ];

    let license = b"GPL\0";

    let mut attr = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_SOCKET_FILTER,
        insn_cnt: 2,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        ..Default::default()
    };

    // SAFETY: the instructions and the license are live and as long as
    // `attr` says
    let fd = unsafe { sys_bpf(BPF_PROG_LOAD, &mut attr) };

    if fd < 0 {
        print(b"BPF_PROG_LOAD:FAIL: returned ");
        print_num(fd);
        return;
    }

    let close_ret = sys_close(fd as u64);
    if close_ret != 0 {
        print(b"BPF_PROG_LOAD:FAIL: close returned ");
        print_num(close_ret);
        return;
    }

    pass(b"BPF_PROG_LOAD");
}

/// A 600,000-instruction program (4.8 MB) loads with CAP_BPF, as Linux
/// allows up to BPF_COMPLEXITY_LIMIT_INSNS: the kernel's copy of it
/// needs a heap block far past the slab's largest (vmalloc)
fn test_prog_load_big() {
    const N: usize = 600_000;
    let Ok(mut mem) = Anon::new(N * 8) else {
        println(b"BPF_PROG_LOAD_BIG:FAIL mmap");
        return;
    };
    let insns = mem.slice_mut::<u64>(0, N);
    insns.fill(0xb7); // r0 = 0
    insns[N - 1] = 0x95; // exit
    let license = b"GPL\0";
    let mut attr = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_SOCKET_FILTER,
        insn_cnt: N as u32,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        ..Default::default()
    };
    // SAFETY: the instructions and the license are live and as long as
    // `attr` says
    let fd = unsafe { sys_bpf(BPF_PROG_LOAD, &mut attr) };
    if fd < 0 {
        fail_num(b"BPF_PROG_LOAD_BIG:FAIL returned ", fd);
        return;
    }
    sys_close(fd as u64);
    pass(b"BPF_PROG_LOAD_BIG");
}

/// Test invalid map type returns error
fn test_invalid_map_type() {
    let mut attr = MapCreateAttr {
        map_type: 999, // Invalid
        key_size: 4,
        value_size: 8,
        max_entries: 10,
        ..Default::default()
    };

    // SAFETY: `attr` holds no address
    let fd = unsafe { sys_bpf(BPF_MAP_CREATE, &mut attr) };

    if fd >= 0 {
        println(b"BPF_INVALID_TYPE:FAIL: should have returned error");
        sys_close(fd as u64);
        return;
    }

    if fd != -22 {
        // EINVAL
        print(b"BPF_INVALID_TYPE:FAIL: expected -22, got ");
        print_num(fd);
        return;
    }

    pass(b"BPF_INVALID_TYPE");
}

/// Test operations on invalid fd
fn test_invalid_fd() {
    let key: u32 = 1;
    let mut value: u64 = 0;
    let mut lookup_attr = MapElemAttr {
        map_fd: 9999, // Invalid fd
        _pad0: 0,
        key: &raw const key as u64,
        value: &raw mut value as u64,
        flags: 0,
    };

    // SAFETY: the key and the value are live and as large as the map's
    let ret = unsafe { sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut lookup_attr) };

    if ret >= 0 {
        println(b"BPF_INVALID_FD:FAIL: should have returned error");
        return;
    }

    if ret != -9 {
        // EBADF
        print(b"BPF_INVALID_FD:FAIL: expected -9, got ");
        print_num(ret);
        return;
    }

    pass(b"BPF_INVALID_FD");
}

fn load_prog(insns: &[BpfInsn]) -> i64 {
    let license = b"GPL\0";
    let mut attr = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_SOCKET_FILTER,
        insn_cnt: insns.len() as u32,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        ..Default::default()
    };
    // SAFETY: the instructions and the license are live and as long as
    // `attr` says
    unsafe { sys_bpf(BPF_PROG_LOAD, &mut attr) }
}

fn ld_map_fd_insns(dst: u8, fd: i32) -> [BpfInsn; 2] {
    [
        BpfInsn::new(BPF_LD | BPF_IMM | BPF_DW, dst, BPF_PSEUDO_MAP_FD, 0, fd),
        BpfInsn::new(0, 0, 0, 0, 0),
    ]
}

fn map_lookup_u64(fd: i64, key: u32) -> Result<u64, i64> {
    let mut val = 0u64;
    let mut attr = MapElemAttr {
        map_fd: fd as u32,
        _pad0: 0,
        key: &raw const key as u64,
        value: &raw mut val as u64,
        flags: 0,
    };
    // SAFETY: the key and the value are live and as large as the map's
    let r = unsafe { sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) };
    if r == 0 { Ok(val) } else { Err(r) }
}

fn lo_sockaddr(port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
    sa
}

fn udp_loopback_pair() -> (i32, i32, [u8; 16]) {
    let rx = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    let tx = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
    let sa = lo_sockaddr(0);
    sys_bind(rx, &sa);
    let mut bound = [0u8; 16];
    let mut blen = 16u32;
    sys_getsockname(rx, &mut bound, &mut blen);
    let port = u16::from_be_bytes([bound[2], bound[3]]);
    (rx, tx, lo_sockaddr(port))
}

fn set_sock_int(fd: i32, opt: Opt, val: i32) -> i64 {
    sys_setsockopt(fd, opt, &val)
}

/// Live SO_ATTACH_BPF socket filter using BPF_PSEUDO_MAP_FD + map helpers
/// (lookup in-place counter, atomic add, update, delete), skb_load_bytes,
/// ktime_get_ns/get_prandom_u32/get_smp_processor_id, map fd close lifetime,
/// and BPF_OBJ_GET_INFO_BY_FD map_ids.
fn test_prog_map_ops() {
    const ENOENT: i64 = -2;
    const EINVAL: i64 = -22;
    let mut t = crate::harness::T::new(b"BPF_PROG_MAP_OPS");
    let u32_at = |b: &[u8], o: usize| u32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);

    let arr_fd = map_create(&mut MapCreateAttr {
        map_type: BPF_MAP_TYPE_ARRAY,
        key_size: 4,
        value_size: 8,
        max_entries: 4,
        ..Default::default()
    });
    let hash_fd = map_create(&mut hash_attr(4, 8, 8));
    t.ok(
        b"create maps",
        arr_fd >= 0 && hash_fd >= 0,
        arr_fd.min(hash_fd),
    );

    // Array delete returns EINVAL on both Linux and hk
    let zero_k = 0u32;
    let mut del_attr = MapElemAttr {
        map_fd: arr_fd as u32,
        _pad0: 0,
        key: &raw const zero_k as u64,
        value: 0,
        flags: 0,
    };
    // SAFETY: the key and the value are live and as large as the map's
    t.eq(
        b"array delete einval",
        unsafe { sys_bpf(BPF_MAP_DELETE_ELEM, &mut del_attr) },
        EINVAL,
    );

    // Fetch map IDs to cross-check BPF_OBJ_GET_INFO_BY_FD on the program
    let mut ibuf = [0u8; 88];
    t.eq(b"arr info", get_info(arr_fd, &mut ibuf, 24).0, 0);
    let arr_id = u32_at(&ibuf, 4);
    t.eq(b"hash info", get_info(hash_fd, &mut ibuf, 24).0, 0);
    let hash_id = u32_at(&ibuf, 4);

    // Build filter program:
    //  r9 = r1 (ctx)
    //  arr[0]++ via map_lookup_elem + non-atomic in-place RMW
    //  arr[1] += 3 via map_lookup_elem + BPF_ATOMIC BPF_ADD
    //  skb_load_bytes(r9, 8, fp-24, 4) -> if "DEL!" delete hash[42], else hash[42] = word
    //  arr[2] = bpf_ktime_get_ns() via map_update_elem
    //  call get_prandom_u32(); cpu = get_smp_processor_id(); arr[3] = (cpu < 256)
    //  return 0xffff
    struct ProgBuf {
        insns: [BpfInsn; 96],
        len: usize,
    }
    impl ProgBuf {
        fn new() -> Self {
            Self {
                insns: [BpfInsn::new(0, 0, 0, 0, 0); 96],
                len: 0,
            }
        }
        fn push(&mut self, ins: BpfInsn) {
            self.insns[self.len] = ins;
            self.len += 1;
        }
        fn push2(&mut self, pair: [BpfInsn; 2]) {
            self.insns[self.len] = pair[0];
            self.insns[self.len + 1] = pair[1];
            self.len += 2;
        }
        fn patch_to_here(&mut self, at: usize) {
            self.insns[at].off = (self.len - at - 1) as i16;
        }
    }

    let del_magic = u32::from_ne_bytes(*b"DEL!") as i32;
    let mut b = ProgBuf::new();

    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 9, 1, 0, 0));

    // 1. arr[0] += 1 in-place
    b.push(BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0));
    b.push2(ld_map_fd_insns(1, arr_fd as i32));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4));
    b.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    b.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3, 0));
    b.push(BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, 6, 0, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 6, 0, 0, 1));
    b.push(BpfInsn::new(BPF_STX | BPF_MEM | BPF_DW, 0, 6, 0, 0));

    // 2. arr[1] += 3 via BPF_ATOMIC
    b.push(BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 1));
    b.push2(ld_map_fd_insns(1, arr_fd as i32));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4));
    b.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_LOOKUP_ELEM,
    ));
    b.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 6, 0, 0, 3));
    b.push(BpfInsn::new(
        BPF_STX | BPF_ATOMIC | BPF_DW,
        0,
        6,
        0,
        i32::from(BPF_ADD),
    ));

    // 3. skb_load_bytes(r9, 8, fp-24, 4) -> hash[42] update or delete
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 1, 9, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 2, 0, 0, 8));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -24));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 4));
    b.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_SKB_LOAD_BYTES,
    ));
    b.push(BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 10, -24, 0));
    b.push(BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 42));
    let j_del = b.len;
    b.push(BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 6, 0, 0, del_magic));
    // update hash[42] = r6
    b.push(BpfInsn::new(BPF_STX | BPF_MEM | BPF_DW, 10, 6, -16, 0));
    b.push2(ld_map_fd_insns(1, hash_fd as i32));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -16));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 0));
    b.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_UPDATE_ELEM,
    ));
    let j_after = b.len;
    b.push(BpfInsn::new(BPF_JMP, 0, 0, 0, 0)); // JA
    // del:
    b.patch_to_here(j_del);
    b.push2(ld_map_fd_insns(1, hash_fd as i32));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4));
    b.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_DELETE_ELEM,
    ));
    // after:
    b.patch_to_here(j_after);

    // 4. arr[2] = ktime_get_ns()
    b.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_KTIME_GET_NS,
    ));
    b.push(BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 2));
    b.push(BpfInsn::new(BPF_STX | BPF_MEM | BPF_DW, 10, 0, -16, 0));
    b.push2(ld_map_fd_insns(1, arr_fd as i32));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -16));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 0));
    b.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_UPDATE_ELEM,
    ));

    // 5. Exercise get_prandom_u32 + get_smp_processor_id -> arr[3] = 1 if cpu < 256
    b.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_GET_PRANDOM_U32,
    ));
    b.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_GET_SMP_PROCESSOR_ID,
    ));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 6, 0, 0, 0));
    b.push(BpfInsn::new(BPF_JMP | BPF_JLT | BPF_K, 0, 0, 1, 256));
    b.push(BpfInsn::new(BPF_JMP, 0, 0, 1, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 6, 0, 0, 1));
    b.push(BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 3));
    b.push(BpfInsn::new(BPF_STX | BPF_MEM | BPF_DW, 10, 6, -16, 0));
    b.push2(ld_map_fd_insns(1, arr_fd as i32));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -16));
    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 0));
    b.push(BpfInsn::new(
        BPF_JMP | BPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_MAP_UPDATE_ELEM,
    ));

    b.push(BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0xffff));
    b.push(BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0));

    let pfd = load_prog(&b.insns[..b.len]);
    t.ok(b"load map prog", pfd >= 0, pfd);

    // Check BPF_OBJ_GET_INFO_BY_FD reports nr_map_ids=2 and exact map_ids
    let mut map_ids = [0u32; 4];
    let mut pinfo = [0u8; 256];
    // nr_map_ids is at offset 52, map_ids pointer is at offset 56 in struct bpf_prog_info
    pinfo[52..56].copy_from_slice(&4u32.to_ne_bytes());
    pinfo[56..64].copy_from_slice(&(map_ids.as_mut_ptr() as u64).to_ne_bytes());
    let (ir, _) = get_info(pfd, &mut pinfo, 64);
    t.eq(b"prog info", ir, 0);
    t.ok(
        b"prog id > 0",
        u32_at(&pinfo, 4) > 0,
        i64::from(u32_at(&pinfo, 4)),
    );
    t.eq(b"nr_map_ids", i64::from(u32_at(&pinfo, 52)), 2);
    t.ok(
        b"map_ids match",
        (map_ids[0] == arr_id && map_ids[1] == hash_id)
            || (map_ids[0] == hash_id && map_ids[1] == arr_id),
        i64::from(map_ids[0]),
    );

    let (rx, tx, dst) = udp_loopback_pair();
    t.eq(b"attach", set_sock_int(rx, SO_ATTACH_BPF, pfd as i32), 0);
    sys_close(pfd as u64);

    let mut rbuf = [0u8; 32];
    t.eq(b"send 1", sys_sendto(tx, b"ABCD", 0, &dst[..16]), 4);
    t.eq(b"recv 1", sys_recv(rx, &mut rbuf, 0), 4);
    t.eq(b"send 2", sys_sendto(tx, b"WXYZ", 0, &dst[..16]), 4);
    t.eq(b"recv 2", sys_recv(rx, &mut rbuf, 0), 4);

    t.eq(
        b"arr[0] count",
        map_lookup_u64(arr_fd, 0).unwrap_or(999) as i64,
        2,
    );
    t.eq(
        b"arr[1] atomic",
        map_lookup_u64(arr_fd, 1).unwrap_or(999) as i64,
        6,
    );
    t.ok(
        b"arr[2] ktime",
        map_lookup_u64(arr_fd, 2).unwrap_or(0) > 0,
        0,
    );
    t.eq(
        b"arr[3] cpu",
        map_lookup_u64(arr_fd, 3).unwrap_or(999) as i64,
        1,
    );
    t.eq(
        b"hash[42] WXYZ",
        map_lookup_u64(hash_fd, 42).unwrap_or(0) as i64,
        i64::from(u32::from_ne_bytes(*b"WXYZ")),
    );

    // Send "DEL!" to trigger bpf_map_delete_elem(hash, &42)
    t.eq(b"send del", sys_sendto(tx, b"DEL!", 0, &dst[..16]), 4);
    t.eq(b"recv del", sys_recv(rx, &mut rbuf, 0), 4);
    t.eq(
        b"arr[0] after del",
        map_lookup_u64(arr_fd, 0).unwrap_or(999) as i64,
        3,
    );
    t.eq(
        b"arr[1] after del",
        map_lookup_u64(arr_fd, 1).unwrap_or(999) as i64,
        9,
    );
    t.eq(
        b"hash[42] deleted",
        map_lookup_u64(hash_fd, 42).err().unwrap_or(0),
        ENOENT,
    );

    // Closing the map fd after BPF_PROG_LOAD keeps the referenced map alive
    let ephem_fd = map_create(&mut MapCreateAttr {
        map_type: BPF_MAP_TYPE_ARRAY,
        key_size: 4,
        value_size: 8,
        max_entries: 1,
        ..Default::default()
    });
    t.eq(b"ephem init", map_update(ephem_fd, 0, 0xffff, BPF_ANY), 0);
    let ldf = ld_map_fd_insns(1, ephem_fd as i32);
    let keep_prog = [
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0),
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    let pfd2 = load_prog(&keep_prog);
    t.ok(b"load ephem prog", pfd2 >= 0, pfd2);
    // Close map fd BEFORE attaching and sending a packet
    sys_close(ephem_fd as u64);
    let (rx2, tx2, dst2) = udp_loopback_pair();
    t.eq(
        b"attach ephem",
        set_sock_int(rx2, SO_ATTACH_BPF, pfd2 as i32),
        0,
    );
    sys_close(pfd2 as u64);
    t.eq(b"send ephem", sys_sendto(tx2, b"ok", 0, &dst2[..16]), 2);
    t.eq(b"recv ephem", sys_recv(rx2, &mut rbuf, 0), 2);

    for fd in [rx, tx, rx2, tx2, arr_fd as i32, hash_fd as i32] {
        if fd >= 0 {
            sys_close(fd as u64);
        }
    }
    t.done();
}

/// Verifier negative and positive tests for map pointers and PTR_TO_MAP_VALUE_OR_NULL,
/// verified identically on hk and real Linux.
fn test_verifier_maps() {
    const EBADF: i64 = -9;
    const EACCES: i64 = -13;
    const EINVAL: i64 = -22;
    let mut t = crate::harness::T::new(b"BPF_VERIFIER_MAPS");

    let map_fd = map_create(&mut hash_attr(4, 8, 4));
    let sock_fd = sys_socket(AF_INET, SOCK_DGRAM, 0);
    t.ok(b"setup", map_fd >= 0 && sock_fd >= 0, map_fd.min(sock_fd));
    let ldf = ld_map_fd_insns(1, map_fd as i32);

    // 1. Dereferencing PTR_TO_MAP_VALUE_OR_NULL without null check -> EACCES
    let no_null_chk = [
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0),
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"deref without null check", load_prog(&no_null_chk), EACCES);

    // 2. JMP32 null check does not refine 64-bit PTR_TO_MAP_VALUE_OR_NULL -> EACCES
    let jmp32_chk = [
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0),
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_JMP32 | BPF_JEQ | BPF_K, 0, 0, 2, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"jmp32 null check", load_prog(&jmp32_chk), EACCES);

    // 3. Pointer arithmetic on PTR_TO_MAP_VALUE_OR_NULL before null check -> EACCES
    let arith_null = [
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0),
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 0, 0, 0, 4),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"arith on or_null", load_prog(&arith_null), EACCES);

    // 4. Out-of-bounds read on PTR_TO_MAP_VALUE -> EACCES
    let oob_val = [
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0),
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_B, 0, 0, 8, 0), // value_size == 8 -> OOB
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"oob map value", load_prog(&oob_val), EACCES);

    // 5. Wrong register type (PTR_TO_CTX as key) -> EACCES
    let ctx_as_key = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 1, 0, 0),
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"ctx as map key", load_prog(&ctx_as_key), EACCES);

    // 6. Stack key/value crossing past fp (Linux check_stack_access_within_bounds -> EINVAL)
    //    and below stack bottom (fp-516 -> EACCES)
    let small_key = [
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_H, 10, 0, -2, 0),
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -2),
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"oob stack key", load_prog(&small_key), EINVAL);

    let below_key = [
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -516),
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"below stack key", load_prog(&below_key), EACCES);

    let small_val = [
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0),
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 3, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 3, 0, 0, -4),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 4, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_UPDATE_ELEM),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"oob stack value", load_prog(&small_val), EINVAL);

    // 7. Alias refinement: r6 = r0; if r0 == 0 goto exit; deref r6 -> ACCEPTED
    let alias_ok = [
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0),
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 6, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, 0, 6, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    let pfd = load_prog(&alias_ok);
    t.ok(b"alias refinement accepted", pfd >= 0, pfd);
    if pfd >= 0 {
        sys_close(pfd as u64);
    }

    // 8. BPF_PSEUDO_MAP_FD with closed fd -> EBADF; non-map open fd -> EINVAL
    let bad_ldf = ld_map_fd_insns(1, 9999);
    let bad_fd_prog = [
        bad_ldf[0],
        bad_ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"pseudo closed fd", load_prog(&bad_fd_prog), EBADF);

    let nonmap_ldf = ld_map_fd_insns(1, sock_fd as i32);
    let nonmap_prog = [
        nonmap_ldf[0],
        nonmap_ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"pseudo non-map fd", load_prog(&nonmap_prog), EINVAL);

    sys_close(sock_fd as u64);
    sys_close(map_fd as u64);
    t.done();
}

/// Full `struct __sk_buff` context field reads/writes and verifier rejection
/// rules for `BPF_PROG_TYPE_SOCKET_FILTER`, verified identically on hk & Linux.
fn test_sk_buff_ctx() {
    const EACCES: i64 = -13;
    let mut t = crate::harness::T::new(b"BPF_SK_BUFF_CTX");

    // 1. Verifier negative tests: forbidden fields, wide reads on u32 fields, writes to RO fields
    for &off in &[72i16, 76, 80, 88, 92, 140, 144, 152, 160, 180, 184, 192] {
        let p = [
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 0, 1, off, 0),
            BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        ];
        t.eq(b"forbidden field", load_prog(&p), EACCES);
    }
    let wide_len = [
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, 0, 1, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    t.eq(b"wide read len", load_prog(&wide_len), EACCES);

    for &off in &[0i16, 8, 32, 68] {
        let p = [
            BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 1, 0, off, 1),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
            BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
        ];
        t.eq(b"write ro field", load_prog(&p), EACCES);
    }

    // 2. Live UDP loopback filter reading __sk_buff fields + writing/reading cb[0..5]
    let obs_fd = map_create(&mut MapCreateAttr {
        map_type: BPF_MAP_TYPE_ARRAY,
        key_size: 4,
        value_size: 64,
        max_entries: 1,
        ..Default::default()
    });
    t.ok(b"create obs map", obs_fd >= 0, obs_fd);

    let ldf = ld_map_fd_insns(1, obs_fd as i32);
    let prog = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 9, 1, 0, 0), // r9 = ctx
        // Write cb[0] and cb[4]
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 9, 0, 48, 0x1122_3344),
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 9, 0, 64, 0x5566_7788),
        // Lookup obs[0]
        BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, 10, 0, -4, 0),
        ldf[0],
        ldf[1],
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, 2, 10, 0, 0),
        BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 2, 0, 0, -4),
        BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
        BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 32, 0), // if null skip 32 insns
        // Store 16 u32 observations into obs[0] (2 insns each = 32 insns)
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 0, 0), // len
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 0, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 4, 0), // pkt_type
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 4, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 8, 0), // mark
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 8, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 16, 0), // protocol (u32)
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 12, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_H, 6, 9, 16, 0), // protocol (narrow u16)
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 16, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 32, 0), // priority
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 20, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 36, 0), // ingress_ifindex
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 24, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 40, 0), // ifindex
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 28, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 48, 0), // cb[0]
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 32, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 64, 0), // cb[4]
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 36, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 20, 0), // vlan_present
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 40, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 12, 0), // queue_mapping
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 44, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 84, 0), // napi_id
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 48, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 164, 0), // gso_segs
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 52, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 176, 0), // gso_size
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 56, 0),
        BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, 6, 9, 68, 0), // hash
        BpfInsn::new(BPF_STX | BPF_MEM | BPF_W, 0, 6, 60, 0),
        // done:
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0xffff),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    let pfd = load_prog(&prog);
    t.ok(b"load sk_buff prog", pfd >= 0, pfd);

    let (rx, tx, dst) = udp_loopback_pair();
    t.eq(b"set SO_MARK", set_sock_int(tx, SO_MARK, 0x1234), 0);
    t.eq(b"set SO_PRIORITY", set_sock_int(tx, SO_PRIORITY, 5), 0);
    t.eq(b"attach", set_sock_int(rx, SO_ATTACH_BPF, pfd as i32), 0);
    sys_close(pfd as u64);

    let mut rbuf = [0u8; 32];
    t.eq(b"send", sys_sendto(tx, b"hello", 0, &dst[..16]), 5);
    t.eq(b"recv", sys_recv(rx, &mut rbuf, 0), 5);

    let key = 0u32;
    let mut obs = [0u32; 16];
    let mut attr = MapElemAttr {
        map_fd: obs_fd as u32,
        _pad0: 0,
        key: &raw const key as u64,
        value: obs.as_mut_ptr() as u64,
        flags: 0,
    };
    // SAFETY: the key and the value are live and as large as the map's
    t.eq(
        b"lookup obs",
        unsafe { sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) },
        0,
    );

    let eth_p_ip_be = u32::from(0x0800u16.to_be());
    t.eq(b"len", i64::from(obs[0]), 13); // 8B UDP hdr + 5B payload
    t.eq(b"pkt_type", i64::from(obs[1]), 0); // PACKET_HOST
    t.eq(b"mark", i64::from(obs[2]), 0x1234);
    t.eq(b"protocol u32", i64::from(obs[3]), i64::from(eth_p_ip_be));
    t.eq(b"protocol u16", i64::from(obs[4]), i64::from(eth_p_ip_be));
    t.eq(b"priority", i64::from(obs[5]), 5);
    t.ok(b"ingress_ifindex > 0", obs[6] > 0, i64::from(obs[6]));
    t.eq(b"ifindex == ingress", i64::from(obs[7]), i64::from(obs[6]));
    t.eq(b"cb[0]", i64::from(obs[8]), 0x1122_3344);
    t.eq(b"cb[4]", i64::from(obs[9]), 0x5566_7788);
    t.eq(b"vlan_present", i64::from(obs[10]), 0);

    for fd in [rx, tx, obs_fd as i32] {
        if fd >= 0 {
            sys_close(fd as u64);
        }
    }
    t.done();
}

/// Ring 2 BPF hardening checks: FD_CLOEXEC on map/prog fds, zero insn_cnt ->
/// EINVAL, non-zero flags on lookup/delete/get_next_key -> EINVAL, zeroed
/// unused fields in BPF_OBJ_GET_INFO_BY_FD, and unprivileged SO_ATTACH_BPF
/// rejected on TCP (CVE-2026-53236; 6.8 reference kernel still permits it).
fn test_bpf_hardening() {
    const EINVAL: i64 = -22;
    const E2BIG: i64 = -7;
    const EPERM: i64 = -1;
    const FD_CLOEXEC: i64 = 1;
    let mut t = crate::harness::T::new(b"BPF_HARDEN");

    let mfd = map_create(&mut hash_attr(4, 8, 4));
    t.ok(b"map fd", mfd >= 0, mfd);
    let mflags = hk_syscall::sys_fcntl(mfd as i32, hk_syscall::F_GETFD, 0);
    t.eq(b"map FD_CLOEXEC", mflags & FD_CLOEXEC, FD_CLOEXEC);

    let insns = [
        BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 0, 0, 0, 0),
        BpfInsn::new(BPF_JMP | BPF_EXIT, 0, 0, 0, 0),
    ];
    let pfd = load_prog(&insns);
    t.ok(b"prog fd", pfd >= 0, pfd);
    let pflags = hk_syscall::sys_fcntl(pfd as i32, hk_syscall::F_GETFD, 0);
    t.eq(b"prog FD_CLOEXEC", pflags & FD_CLOEXEC, FD_CLOEXEC);

    // BPF_PROG_LOAD with insn_cnt == 0 returns E2BIG (Linux bpf_prog_load).
    let license = b"GPL\0";
    let mut zero_prog = ProgLoadAttr {
        prog_type: BPF_PROG_TYPE_SOCKET_FILTER,
        insn_cnt: 0,
        insns: insns.as_ptr() as u64,
        license: license.as_ptr() as u64,
        ..Default::default()
    };
    // SAFETY: attr has valid pointers; insn_cnt is 0 so kernel rejects with E2BIG.
    t.eq(
        b"zero insn_cnt",
        unsafe { sys_bpf(BPF_PROG_LOAD, &mut zero_prog) },
        E2BIG,
    );

    // Non-zero flags on LOOKUP/DELETE/GET_NEXT_KEY return EINVAL.
    let key = 1u32;
    let mut val = 0u64;
    let mut bad_elem = MapElemAttr {
        map_fd: mfd as u32,
        _pad0: 0,
        key: &raw const key as u64,
        value: &raw mut val as u64,
        flags: 1,
    };
    // SAFETY: valid key/value pointers; non-zero flags rejected with EINVAL.
    t.eq(
        b"lookup bad flags",
        unsafe { sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut bad_elem) },
        EINVAL,
    );
    // SAFETY: valid key/value pointers; non-zero flags rejected with EINVAL.
    t.eq(
        b"delete bad flags",
        unsafe { sys_bpf(BPF_MAP_DELETE_ELEM, &mut bad_elem) },
        EINVAL,
    );
    // SAFETY: valid key/value pointers; non-zero flags rejected with EINVAL.
    t.eq(
        b"next_key bad flags",
        unsafe { sys_bpf(BPF_MAP_GET_NEXT_KEY, &mut bad_elem) },
        EINVAL,
    );

    // BPF_OBJ_GET_INFO_BY_FD must zero unsupported fields rather than echoing caller bytes.
    let mut ibuf = [0u8; 88];
    ibuf[40..44].copy_from_slice(&0xdead_beefu32.to_ne_bytes()); // ifindex
    let (r, ilen) = get_info(mfd, &mut ibuf, 88);
    t.eq(b"info ok", r, 0);
    t.eq(b"info len", i64::from(ilen), 88);
    let ifindex = u32::from_ne_bytes([ibuf[40], ibuf[41], ibuf[42], ibuf[43]]);
    t.eq(b"info ifindex zeroed", i64::from(ifindex), 0);

    // Unprivileged SO_ATTACH_BPF on TCP requires CAP_NET_ADMIN (CVE-2026-53236).
    let pid = hk_syscall::sys_fork();
    if pid == 0 {
        if hk_syscall::sys_setresuid(1000, 1000, 1000) != 0 {
            hk_syscall::sys_exit(1);
        }
        let tcp = sys_socket(AF_INET, hk_syscall::SOCK_STREAM, 0) as i32;
        let udp = sys_socket(AF_INET, SOCK_DGRAM, 0) as i32;
        let rt = set_sock_int(tcp, SO_ATTACH_BPF, pfd as i32);
        let ru = set_sock_int(udp, SO_ATTACH_BPF, pfd as i32);
        let tcp_ok = rt == EPERM || (rt == 0 && crate::helpers::host_mode());
        let st = if !tcp_ok {
            2
        } else if ru != 0 {
            3
        } else {
            0
        };
        hk_syscall::sys_exit(st);
    }
    if t.ok(b"fork", pid > 0, pid) {
        let mut wst = 0i32;
        hk_syscall::sys_wait4(pid, Some(&mut wst), 0, None);
        t.eq(b"unpriv tcp attach", i64::from(wst), 0);
    }

    sys_close(mfd as u64);
    sys_close(pfd as u64);
    t.done();
}
