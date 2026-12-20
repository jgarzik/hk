//! System-wide calls: names, log, reboot, modules, keys and BPF

use crate::arch::*;
use crate::buf::{Dst, Src};
use crate::cmd::{Get, Int, Keyctl};
use crate::types::*;
use core::ffi::CStr;

/// syslog action codes
pub const SYSLOG_ACTION_CLOSE: i32 = 0;
pub const SYSLOG_ACTION_OPEN: i32 = 1;
pub const SYSLOG_ACTION_READ: i32 = 2;
pub const SYSLOG_ACTION_READ_ALL: i32 = 3;
pub const SYSLOG_ACTION_READ_CLEAR: i32 = 4;
pub const SYSLOG_ACTION_CLEAR: i32 = 5;
pub const SYSLOG_ACTION_CONSOLE_OFF: i32 = 6;
pub const SYSLOG_ACTION_CONSOLE_ON: i32 = 7;
pub const SYSLOG_ACTION_CONSOLE_LEVEL: i32 = 8;
pub const SYSLOG_ACTION_SIZE_UNREAD: i32 = 9;
pub const SYSLOG_ACTION_SIZE_BUFFER: i32 = 10;
/// BPF commands
pub const BPF_MAP_CREATE: i32 = 0;
pub const BPF_MAP_LOOKUP_ELEM: i32 = 1;
pub const BPF_MAP_UPDATE_ELEM: i32 = 2;
pub const BPF_MAP_DELETE_ELEM: i32 = 3;
pub const BPF_MAP_GET_NEXT_KEY: i32 = 4;
pub const BPF_PROG_LOAD: i32 = 5;
pub const BPF_OBJ_GET_INFO_BY_FD: i32 = 15;
/// BPF map types
pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
/// BPF program types
pub const BPF_PROG_TYPE_SOCKET_FILTER: u32 = 1;
/// BPF update flags
pub const BPF_ANY: u64 = 0;
pub const BPF_NOEXIST: u64 = 1;
pub const BPF_EXIST: u64 = 2;

#[inline(always)]
pub fn sys_getrandom(buf: impl Dst, flags: u32) -> i64 {
    let (ptr, len) = buf.raw();
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_GETRANDOM, ptr, len, flags) }
}

#[inline(always)]
pub fn sys_init_module(module_image: impl Src, param_values: &CStr) -> i64 {
    let (ptr, len) = module_image.raw();
    // SAFETY: `Src`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_INIT_MODULE, ptr, len, param_values) }
}

#[inline(always)]
pub fn sys_finit_module(fd: i32, param_values: &CStr, flags: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_FINIT_MODULE, fd, param_values, flags) }
}

#[inline(always)]
pub fn sys_delete_module(name: &CStr, flags: u32) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_DELETE_MODULE, name, flags) }
}

#[inline(always)]
pub fn sys_uname(buf: &mut UtsName) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_UNAME, buf) }
}

#[inline(always)]
pub fn sys_sethostname(name: impl Src) -> i64 {
    let (ptr, len) = name.raw();
    // SAFETY: `Src`'s contract covers the memory passed
    unsafe { syscall!(SYS_SETHOSTNAME, ptr, len) }
}

#[inline(always)]
pub fn sys_setdomainname(name: impl Src) -> i64 {
    let (ptr, len) = name.raw();
    // SAFETY: `Src`'s contract covers the memory passed
    unsafe { syscall!(SYS_SETDOMAINNAME, ptr, len) }
}

/// reboot(2) that returns its result (the error cases: bad magic,
/// unknown command, no CAP_SYS_BOOT)
#[inline(always)]
pub fn sys_reboot_ret(magic1: u64, magic2: u64, cmd: u64) -> i64 {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_REBOOT, magic1, magic2, cmd) }
}

#[inline(always)]
pub fn sys_reboot(magic1: u64, magic2: u64, cmd: u64) -> ! {
    // SAFETY: takes numbers only
    unsafe { syscall!(SYS_REBOOT, magic1, magic2, cmd) };
    loop {
        core::hint::spin_loop();
    }
}

#[inline(always)]
pub fn sys_sysinfo(info: &mut [u8; 112]) -> i64 {
    // SAFETY: live references to what the kernel reads and writes
    unsafe { syscall!(SYS_SYSINFO, info) }
}

/// acct(filename) - enable/disable process accounting
#[inline(always)]
pub fn sys_acct(filename: Option<&CStr>) -> i64 {
    // SAFETY: a live string, which the kernel only reads
    unsafe { syscall!(SYS_ACCT, filename) }
}

/// syslog(type, buf, len) - read and/or clear kernel message ring buffer
///
/// Type values (SYSLOG_ACTION_*):
/// - 0: CLOSE - close the log (nop)
/// - 1: OPEN - open the log (nop)
/// - 2: READ - read from the log
/// - 3: READ_ALL - read all messages
/// - 4: READ_CLEAR - read all and clear
/// - 5: CLEAR - clear ring buffer
/// - 6: CONSOLE_OFF - disable printk to console
/// - 7: CONSOLE_ON - enable printk to console
/// - 8: CONSOLE_LEVEL - set console log level
/// - 9: SIZE_UNREAD - return number of unread characters
/// - 10: SIZE_BUFFER - return size of log buffer
#[inline(always)]
pub fn sys_syslog(type_: i32, buf: impl Dst) -> i64 {
    let (ptr, len) = buf.raw();
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_SYSLOG, type_, ptr, len) }
}

/// vhangup() - simulate hangup on controlling terminal
///
/// Simulates a hangup on the current process's controlling terminal.
/// This is typically used by login(1) to ensure a clean terminal state.
///
/// Returns 0 on success, or a negative error code:
/// - -EPERM: Caller lacks CAP_SYS_TTY_CONFIG capability
#[inline(always)]
pub fn sys_vhangup() -> i64 {
    // SAFETY: takes no arguments
    unsafe { syscall!(SYS_VHANGUP) }
}

/// add_key(type, description, payload, plen, keyring) - create a key
///
/// Creates a new key of the specified type with the given description and
/// payload, and links it to the specified keyring.
///
/// Returns the key serial number on success, or a negative error code.
#[inline(always)]
pub fn sys_add_key(key_type: &CStr, description: &CStr, payload: impl Src, keyring: i32) -> i64 {
    let (ptr, len) = payload.raw();
    // SAFETY: `Src`'s contract covers the memory passed; the names are C strings
    unsafe { syscall!(SYS_ADD_KEY, key_type, description, ptr, len, keyring) }
}

/// request_key(type, description, callout_info, dest_keyring) - search for a key
///
/// Searches the process keyrings for a key of the specified type and description.
/// If found, returns the key serial number. If not found and callout_info is
/// provided, a userspace helper may be invoked (not supported in hk).
///
/// Returns the key serial number on success, or a negative error code.
#[inline(always)]
pub fn sys_request_key(
    key_type: &CStr,
    description: &CStr,
    callout_info: Option<&CStr>,
    dest_keyring: i32,
) -> i64 {
    // SAFETY: live strings, which the kernel only reads
    unsafe {
        syscall!(
            SYS_REQUEST_KEY,
            key_type,
            description,
            callout_info,
            dest_keyring
        )
    }
}

/// keyctl(cmd, arg2, arg3, arg4, arg5) - key management operations
///
/// Performs various key management operations based on the cmd parameter.
/// Common commands include:
/// - KEYCTL_GET_KEYRING_ID (0): Get keyring ID
/// - KEYCTL_READ (11): Read key payload
/// - KEYCTL_DESCRIBE (6): Describe a key
/// - KEYCTL_LINK (8): Link key to keyring
/// - KEYCTL_UNLINK (9): Unlink key from keyring
///
/// Returns operation-specific value on success, or a negative error code.
#[inline(always)]
pub fn sys_keyctl(cmd: Keyctl<Int>, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i64 {
    // SAFETY: the command takes numbers only (`Cmd::new`)
    unsafe { syscall!(SYS_KEYCTL, cmd.nr(), arg2, arg3, arg4, arg5) }
}

/// keyctl(KEYCTL_READ or KEYCTL_DESCRIBE, key, buf, len)
#[inline(always)]
pub fn sys_keyctl_get(cmd: Keyctl<Get>, key: u64, buf: impl Dst) -> i64 {
    let (ptr, len) = buf.raw();
    // SAFETY: `Dst`'s contract covers the memory passed
    unsafe { syscall!(SYS_KEYCTL, cmd.nr(), key, ptr, len, 0) }
}

/// keyctl(KEYCTL_UPDATE, key, payload, len)
#[inline(always)]
pub fn sys_keyctl_update(key: u64, payload: impl Src) -> i64 {
    let (ptr, len) = payload.raw();
    // SAFETY: `Src`'s contract covers the memory passed
    unsafe { syscall!(SYS_KEYCTL, KEYCTL_UPDATE, key, ptr, len, 0) }
}

/// keyctl(KEYCTL_JOIN_SESSION_KEYRING, name): an anonymous one for None
#[inline(always)]
pub fn sys_keyctl_join(name: Option<&CStr>) -> i64 {
    // SAFETY: the name is NULL or a C string
    unsafe { syscall!(SYS_KEYCTL, KEYCTL_JOIN_SESSION_KEYRING, name, 0, 0, 0) }
}

/// keyctl(KEYCTL_SEARCH, keyring, type, description, dest)
#[inline(always)]
pub fn sys_keyctl_search(keyring: u64, key_type: &CStr, desc: &CStr, dest: u64) -> i64 {
    // SAFETY: both names are C strings
    unsafe { syscall!(SYS_KEYCTL, KEYCTL_SEARCH, keyring, key_type, desc, dest) }
}

/// bpf(cmd, attr, size) - BPF syscall
///
/// Perform operations on BPF maps and programs.
///
/// # Arguments
/// * `cmd` - BPF command (BPF_MAP_CREATE, BPF_PROG_LOAD, etc.)
/// * `attr` - Pointer to bpf_attr union
/// * `size` - Size of the attr structure
///
/// # Returns
/// File descriptor or 0 on success, negative error on failure
#[inline(always)]
///
/// # Safety
/// Every address in `attr` is that of live memory as large as the command
/// and the map make it, unreferenced where the kernel writes.
pub unsafe fn sys_bpf<T>(cmd: i32, attr: &mut T) -> i64 {
    // SAFETY: the caller's
    unsafe { syscall!(SYS_BPF, cmd, attr, size_of::<T>()) }
}
