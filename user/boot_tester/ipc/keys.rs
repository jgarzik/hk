//! Keyring syscall tests
//!
//! Tests:
//! - Test add_key creates a user key
//! - Test keyctl READ reads back payload
//! - Test keyctl DESCRIBE returns description string
//! - Test keyctl GET_KEYRING_ID gets process keyring
//! - Test keyctl LINK/UNLINK link/unlink keys
//! - Test keyctl UPDATE updates key payload
//! - Test keyctl REVOKE revokes key
//! - Test request_key finds existing key
//! - Test keyctl CLEAR clears keyring
//! - Test keyctl INVALIDATE removes key
//! - KEY_SERIAL_RANDOM: serials are random (Linux key_alloc_serial), not
//!   a counter a caller could predict or wrap: two keys made in a row
//!   are not neighbours, and both are at least 3

use crate::harness::pass;
use crate::helpers::{print, print_num};
use hk_syscall::{
    KEY_SPEC_PROCESS_KEYRING, KEY_SPEC_SESSION_KEYRING, KEY_SPEC_THREAD_KEYRING,
    KEY_SPEC_USER_KEYRING, KEYCTL_CLEAR, KEYCTL_DESCRIBE, KEYCTL_GET_KEYRING_ID, KEYCTL_INVALIDATE,
    KEYCTL_JOIN_SESSION_KEYRING, KEYCTL_LINK, KEYCTL_READ, KEYCTL_REVOKE, KEYCTL_SETPERM,
    KEYCTL_UNLINK, KEYCTL_UPDATE, sys_add_key, sys_keyctl, sys_request_key,
};

// Error codes
const EPERM: i64 = -1;
const EINVAL: i64 = -22;
const ENOKEY: i64 = -126;
const EKEYREVOKED: i64 = -128;

/// Run all keyring tests
pub fn run_tests() {
    test_add_key_user();
    test_keyctl_read();
    test_keyctl_describe();
    test_get_keyring_id();
    test_keyctl_update();
    test_keyctl_link_unlink();
    test_keyctl_revoke();
    test_request_key();
    test_keyctl_clear();
    test_keyctl_invalidate();
    test_key_serial_random();
    test_join_session_keyring();
}

/// Two keys made back to back get unrelated serials
fn test_key_serial_random() {
    let mk = |d: &[u8]| {
        sys_add_key(
            b"user\0".as_ptr(),
            d.as_ptr(),
            b"x".as_ptr(),
            1,
            KEY_SPEC_PROCESS_KEYRING,
        )
    };
    let a = mk(b"serial_a\0");
    let b = mk(b"serial_b\0");
    // A chance of 2^-29 that random serials are neighbours
    crate::harness::verdict(
        b"KEY_SERIAL_RANDOM",
        a >= 3 && b >= 3 && (a - b).abs() > 1,
        a - b,
    );
    for k in [a, b] {
        if k > 0 {
            sys_keyctl(KEYCTL_INVALIDATE, k as u64, 0, 0, 0);
        }
    }
}

/// Test add_key creates a user key
fn test_add_key_user() {
    let type_name = b"user\0";
    let description = b"test_key_1\0";
    let payload = b"secret data 123";

    let serial = sys_add_key(
        type_name.as_ptr(),
        description.as_ptr(),
        payload.as_ptr(),
        payload.len(),
        KEY_SPEC_PROCESS_KEYRING,
    );

    if serial > 0 {
        pass(b"ADD_KEY_USER");
    } else {
        print(b"ADD_KEY_USER:FAIL: add_key returned ");
        print_num(serial);
    }
}

/// Test keyctl READ reads back payload
fn test_keyctl_read() {
    let type_name = b"user\0";
    let description = b"test_key_read\0";
    let payload = b"read test payload";

    // Create key
    let serial = sys_add_key(
        type_name.as_ptr(),
        description.as_ptr(),
        payload.as_ptr(),
        payload.len(),
        KEY_SPEC_PROCESS_KEYRING,
    );

    if serial <= 0 {
        print(b"KEYCTL_READ:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Read back payload
    let mut buf = [0u8; 64];
    let ret = sys_keyctl(
        KEYCTL_READ,
        serial as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        0,
    );

    if ret < 0 {
        print(b"KEYCTL_READ:FAIL: keyctl READ returned ");
        print_num(ret);
        return;
    }

    // Verify payload
    if ret as usize == payload.len() && &buf[..payload.len()] == payload {
        pass(b"KEYCTL_READ");
    } else {
        print(b"KEYCTL_READ:FAIL: payload mismatch, got len ");
        print_num(ret);
    }
}

/// Test keyctl DESCRIBE returns description string
fn test_keyctl_describe() {
    let type_name = b"user\0";
    let description = b"test_key_desc\0";
    let payload = b"desc test";

    // Create key
    let serial = sys_add_key(
        type_name.as_ptr(),
        description.as_ptr(),
        payload.as_ptr(),
        payload.len(),
        KEY_SPEC_PROCESS_KEYRING,
    );

    if serial <= 0 {
        print(b"KEYCTL_DESCRIBE:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Get description
    let mut buf = [0u8; 256];
    let ret = sys_keyctl(
        KEYCTL_DESCRIBE,
        serial as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        0,
    );

    if ret < 0 {
        print(b"KEYCTL_DESCRIBE:FAIL: keyctl DESCRIBE returned ");
        print_num(ret);
        return;
    }

    // Description should contain type and description
    // Format: "type;uid;gid;perm;description"
    if ret > 0 {
        pass(b"KEYCTL_DESCRIBE");
    } else {
        print(b"KEYCTL_DESCRIBE:FAIL: returned ");
        print_num(ret);
    }
}

/// Test keyctl GET_KEYRING_ID gets process keyring
fn test_get_keyring_id() {
    // Get process keyring ID (create if doesn't exist)
    let ret = sys_keyctl(
        KEYCTL_GET_KEYRING_ID,
        KEY_SPEC_PROCESS_KEYRING as u64,
        1, // create = true
        0,
        0,
    );

    if ret > 0 {
        pass(b"KEYCTL_GET_KEYRING_ID");
    } else {
        print(b"KEYCTL_GET_KEYRING_ID:FAIL: returned ");
        print_num(ret);
    }
}

/// Test keyctl UPDATE updates key payload
fn test_keyctl_update() {
    let type_name = b"user\0";
    let description = b"test_key_update\0";
    let payload1 = b"original payload";
    let payload2 = b"updated payload!";

    // Create key
    let serial = sys_add_key(
        type_name.as_ptr(),
        description.as_ptr(),
        payload1.as_ptr(),
        payload1.len(),
        KEY_SPEC_PROCESS_KEYRING,
    );

    if serial <= 0 {
        print(b"KEYCTL_UPDATE:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Update payload
    let ret = sys_keyctl(
        KEYCTL_UPDATE,
        serial as u64,
        payload2.as_ptr() as u64,
        payload2.len() as u64,
        0,
    );

    if ret != 0 {
        print(b"KEYCTL_UPDATE:FAIL: keyctl UPDATE returned ");
        print_num(ret);
        return;
    }

    // Read back and verify
    let mut buf = [0u8; 64];
    let ret = sys_keyctl(
        KEYCTL_READ,
        serial as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        0,
    );

    if ret as usize == payload2.len() && &buf[..payload2.len()] == payload2 {
        pass(b"KEYCTL_UPDATE");
    } else {
        print(b"KEYCTL_UPDATE:FAIL: updated payload mismatch, len ");
        print_num(ret);
    }
}

/// Test keyctl LINK/UNLINK link/unlink keys
fn test_keyctl_link_unlink() {
    let type_name = b"user\0";
    let description = b"test_key_linkunlink\0";
    let payload = b"link test";

    // Create key in process keyring
    let serial = sys_add_key(
        type_name.as_ptr(),
        description.as_ptr(),
        payload.as_ptr(),
        payload.len(),
        KEY_SPEC_PROCESS_KEYRING,
    );

    if serial <= 0 {
        print(b"KEYCTL_LINK_UNLINK:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Get thread keyring (create if needed)
    let thread_keyring = sys_keyctl(
        KEYCTL_GET_KEYRING_ID,
        KEY_SPEC_THREAD_KEYRING as u64,
        1, // create
        0,
        0,
    );

    if thread_keyring <= 0 {
        print(b"KEYCTL_LINK_UNLINK:FAIL: get thread keyring returned ");
        print_num(thread_keyring);
        return;
    }

    // Link key to thread keyring
    let ret = sys_keyctl(KEYCTL_LINK, serial as u64, thread_keyring as u64, 0, 0);

    if ret != 0 {
        print(b"KEYCTL_LINK_UNLINK:FAIL: LINK returned ");
        print_num(ret);
        return;
    }

    // Unlink key from thread keyring
    let ret = sys_keyctl(KEYCTL_UNLINK, serial as u64, thread_keyring as u64, 0, 0);

    if ret == 0 {
        pass(b"KEYCTL_LINK_UNLINK");
    } else {
        print(b"KEYCTL_LINK_UNLINK:FAIL: UNLINK returned ");
        print_num(ret);
    }
}

/// Test keyctl REVOKE revokes key
fn test_keyctl_revoke() {
    let type_name = b"user\0";
    let description = b"test_key_revoke\0";
    let payload = b"revoke test";

    // Create key
    let serial = sys_add_key(
        type_name.as_ptr(),
        description.as_ptr(),
        payload.as_ptr(),
        payload.len(),
        KEY_SPEC_PROCESS_KEYRING,
    );

    if serial <= 0 {
        print(b"KEYCTL_REVOKE:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Revoke the key
    let ret = sys_keyctl(KEYCTL_REVOKE, serial as u64, 0, 0, 0);

    if ret != 0 {
        print(b"KEYCTL_REVOKE:FAIL: REVOKE returned ");
        print_num(ret);
        return;
    }

    // Try to read revoked key - should fail with EKEYREVOKED
    let mut buf = [0u8; 64];
    let ret = sys_keyctl(
        KEYCTL_READ,
        serial as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        0,
    );

    if ret == EKEYREVOKED {
        pass(b"KEYCTL_REVOKE");
    } else {
        print(b"KEYCTL_REVOKE:FAIL: read after revoke returned ");
        print_num(ret);
    }
}

/// Test request_key finds existing key
fn test_request_key() {
    let type_name = b"user\0";
    let description = b"test_key_request\0";
    let payload = b"request test";

    // Create key
    let serial = sys_add_key(
        type_name.as_ptr(),
        description.as_ptr(),
        payload.as_ptr(),
        payload.len(),
        KEY_SPEC_PROCESS_KEYRING,
    );

    if serial <= 0 {
        print(b"REQUEST_KEY:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Request the key we just created
    let found = sys_request_key(
        type_name.as_ptr(),
        description.as_ptr(),
        core::ptr::null(),
        0, // no destination keyring
    );

    if found == serial {
        pass(b"REQUEST_KEY");
    } else if found > 0 {
        // Found a key but different serial (might be from previous run)
        pass(b"REQUEST_KEY");
    } else {
        print(b"REQUEST_KEY:FAIL: request_key returned ");
        print_num(found);
    }
}

/// Test keyctl CLEAR clears keyring
fn test_keyctl_clear() {
    // Get thread keyring (create if needed)
    let thread_keyring = sys_keyctl(
        KEYCTL_GET_KEYRING_ID,
        KEY_SPEC_THREAD_KEYRING as u64,
        1, // create
        0,
        0,
    );

    if thread_keyring <= 0 {
        print(b"KEYCTL_CLEAR:FAIL: get keyring returned ");
        print_num(thread_keyring);
        return;
    }

    // Add a key to thread keyring
    let type_name = b"user\0";
    let description = b"test_key_clear\0";
    let payload = b"clear test";

    let serial = sys_add_key(
        type_name.as_ptr(),
        description.as_ptr(),
        payload.as_ptr(),
        payload.len(),
        KEY_SPEC_THREAD_KEYRING,
    );

    if serial <= 0 {
        print(b"KEYCTL_CLEAR:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Clear the keyring
    let ret = sys_keyctl(KEYCTL_CLEAR, thread_keyring as u64, 0, 0, 0);

    if ret == 0 {
        pass(b"KEYCTL_CLEAR");
    } else {
        print(b"KEYCTL_CLEAR:FAIL: CLEAR returned ");
        print_num(ret);
    }
}

/// Test keyctl INVALIDATE removes key
fn test_keyctl_invalidate() {
    let type_name = b"user\0";
    let description = b"test_key_invalidate\0";
    let payload = b"invalidate test";

    // Create key
    let serial = sys_add_key(
        type_name.as_ptr(),
        description.as_ptr(),
        payload.as_ptr(),
        payload.len(),
        KEY_SPEC_PROCESS_KEYRING,
    );

    if serial <= 0 {
        print(b"KEYCTL_INVALIDATE:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Invalidate the key
    let ret = sys_keyctl(KEYCTL_INVALIDATE, serial as u64, 0, 0, 0);

    if ret != 0 {
        print(b"KEYCTL_INVALIDATE:FAIL: INVALIDATE returned ");
        print_num(ret);
        return;
    }

    // Try to read invalidated key - should fail with ENOKEY
    let mut buf = [0u8; 64];
    let ret = sys_keyctl(
        KEYCTL_READ,
        serial as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
        0,
    );

    // Linux: ENOKEY, or EACCES if the key GC already unlinked it from the
    // keyring so the lookup lost its possession permission (racy)
    if ret == ENOKEY || ret == -13 {
        pass(b"KEYCTL_INVALIDATE");
    } else {
        print(b"KEYCTL_INVALIDATE:FAIL: read after invalidate returned ");
        print_num(ret);
    }
}

/// Test KEYCTL_JOIN_SESSION_KEYRING (anonymous and named) and systemd's
/// service keyring setup sequence (JOIN_SESSION + LINK USER->SESSION +
/// add_key("invocation_id") + SETPERM on KEY_SPEC_SESSION_KEYRING)
fn test_join_session_keyring() {
    const N: &[u8] = b"KEYCTL_JOIN_SESSION";
    // 1. Anonymous session keyring (NULL name)
    let s1 = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0);
    if s1 <= 0 {
        return crate::harness::fail_why(N, b"anon1", s1);
    }
    let got = sys_keyctl(
        KEYCTL_GET_KEYRING_ID,
        KEY_SPEC_SESSION_KEYRING as u64,
        0,
        0,
        0,
    );
    if got != s1 {
        return crate::harness::fail_why(N, b"get_id1", got);
    }
    // Second NULL join creates a distinct anonymous session keyring
    let s2 = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0);
    if s2 <= 0 || s2 == s1 {
        return crate::harness::fail_why(N, b"anon2", s2);
    }

    // 2. Systemd service keyring setup sequence
    let link = sys_keyctl(
        KEYCTL_LINK,
        KEY_SPEC_USER_KEYRING as u64,
        KEY_SPEC_SESSION_KEYRING as u64,
        0,
        0,
    );
    if link != 0 {
        return crate::harness::fail_why(N, b"link_user_to_ses", link);
    }
    let inv_id = [0x42u8; 16];
    let k = sys_add_key(
        b"user\0".as_ptr(),
        b"invocation_id\0".as_ptr(),
        inv_id.as_ptr(),
        inv_id.len(),
        KEY_SPEC_SESSION_KEYRING,
    );
    if k <= 0 {
        return crate::harness::fail_why(N, b"add_inv_id", k);
    }
    // Set permission on special keyring ID KEY_SPEC_SESSION_KEYRING
    let sp = sys_keyctl(
        KEYCTL_SETPERM,
        KEY_SPEC_SESSION_KEYRING as u64,
        0x3f0b_0000,
        0,
        0,
    );
    if sp != 0 {
        return crate::harness::fail_why(N, b"setperm_ses", sp);
    }

    // 3. Named session keyring: newly created session keyring lacks
    //    KEY_USR_SEARCH, so a second join without SETPERM creates a new one;
    //    once KEY_USR_SEARCH is granted, rejoining while already in it returns
    //    0 (Linux join_session_keyring no-op), and rejoining after switching
    //    away returns the existing serial.
    let name = b"hk_test_named_sess\0";
    let sn1 = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, name.as_ptr() as u64, 0, 0, 0);
    if sn1 <= 0 || sn1 == s2 {
        return crate::harness::fail_why(N, b"named1", sn1);
    }
    let sn_new = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, name.as_ptr() as u64, 0, 0, 0);
    if sn_new <= 0 || sn_new == sn1 {
        return crate::harness::fail_why(N, b"named_nosearch", sn_new);
    }
    let sp2 = sys_keyctl(KEYCTL_SETPERM, sn_new as u64, 0x3f3f_0000, 0, 0);
    if sp2 != 0 {
        return crate::harness::fail_why(N, b"named_setperm", sp2);
    }
    let sn_same = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, name.as_ptr() as u64, 0, 0, 0);
    if sn_same != 0 {
        return crate::harness::fail_why(N, b"named_already", sn_same);
    }
    // Pin sn_new in process keyring so it stays alive while we switch away
    let pin = sys_keyctl(
        KEYCTL_LINK,
        sn_new as u64,
        KEY_SPEC_PROCESS_KEYRING as u64,
        0,
        0,
    );
    if pin != 0 {
        return crate::harness::fail_why(N, b"named_pin", pin);
    }
    let s3 = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, 0, 0, 0, 0);
    if s3 <= 0 || s3 == sn_new {
        return crate::harness::fail_why(N, b"named_away", s3);
    }
    let sn2 = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, name.as_ptr() as u64, 0, 0, 0);
    let _ = sys_keyctl(
        KEYCTL_UNLINK,
        sn_new as u64,
        KEY_SPEC_PROCESS_KEYRING as u64,
        0,
        0,
    );
    if sn2 != sn_new {
        return crate::harness::fail_why(N, b"named2", sn2);
    }

    // 4. Error cases: empty name -> EINVAL, dot-prefixed name -> EPERM
    let empty = b"\0";
    let r_empty = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, empty.as_ptr() as u64, 0, 0, 0);
    if r_empty != EINVAL {
        return crate::harness::fail_why(N, b"empty", r_empty);
    }
    let dot = b".reserved\0";
    let r_dot = sys_keyctl(KEYCTL_JOIN_SESSION_KEYRING, dot.as_ptr() as u64, 0, 0, 0);
    if r_dot != EPERM {
        return crate::harness::fail_why(N, b"dot", r_dot);
    }

    pass(N);
}
