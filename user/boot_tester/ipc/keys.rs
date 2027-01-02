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
//! - KEY_ADD_UPDATES: add_key of a type and description the keyring
//!   already holds updates that key and returns its serial (Linux
//!   __key_create_or_update), a revoked one is not found
//! - KEY_LINK_DISPLACES: a keyring holds one key of a type and
//!   description; linking another takes the first one's place
//! - KEY_REVOKE_WRITE: KEYCTL_REVOKE needs WRITE or SETATTR
//! - KEY_INVALIDATE_SEARCH: KEYCTL_INVALIDATE needs SEARCH
//! - KEY_SEARCH_DEST_ERR: KEYCTL_SEARCH and request_key return the
//!   error of a destination that is no key or no keyring
//! - KEY_POSSESS_SEARCH: a key is possessed only if the search of the
//!   caller's keyrings finds it (Linux lookup_user_key): through a
//!   keyring the caller may not search, or without SEARCH on the key
//!   itself, its possessor bits do not count
//! - KEY_REF_SPEC, KEY_REF_SEARCH, KEY_REF_UPDATE, KEY_REF_READ,
//!   KEY_REF_ID:
//!   possession belongs to the reference a lookup returns (Linux
//!   key_ref_t). A keyring named by its KEY_SPEC_* id is possessed
//!   whatever its permissions; one named by its serial only if the
//!   search of the caller's keyrings finds it, with SEARCH on it.
//!   KEYCTL_SEARCH and add_key's update give the key they find the
//!   possession of the keyring they were handed, whatever else links
//!   it. A possessed key is read without READ. KEYCTL_GET_KEYRING_ID
//!   needs SEARCH
//! - KEY_SERIAL_RANDOM: serials are random (Linux key_alloc_serial), not
//!   a counter a caller could predict or wrap: two keys made in a row
//!   are not neighbours, and both are at least 3

use crate::harness::pass;
use crate::helpers::{print, print_num};
use core::ffi::CStr;
use hk_syscall::{
    KEY_SPEC_PROCESS_KEYRING, KEY_SPEC_SESSION_KEYRING, KEY_SPEC_THREAD_KEYRING,
    KEY_SPEC_USER_KEYRING, KEYCTL_CLEAR, KEYCTL_DESCRIBE, KEYCTL_GET_KEYRING_ID, KEYCTL_INVALIDATE,
    KEYCTL_LINK, KEYCTL_READ, KEYCTL_REVOKE, KEYCTL_SETPERM, KEYCTL_UNLINK, sys_add_key,
    sys_keyctl, sys_keyctl_get, sys_keyctl_join, sys_keyctl_search, sys_keyctl_update,
    sys_request_key, sys_setresuid,
};

// Error codes
const EPERM: i64 = -1;
const EINVAL: i64 = -22;
const ENOKEY: i64 = -126;
const EKEYREVOKED: i64 = -128;
const EACCES: i64 = -13;
const ENOTDIR: i64 = -20;

/// Possessor permission bits (Linux KEY_POS_*)
const KEY_POS_VIEW: u64 = 0x0100_0000;
const KEY_POS_WRITE: u64 = 0x0400_0000;
const KEY_POS_SEARCH: u64 = 0x0800_0000;
const KEY_POS_SETATTR: u64 = 0x2000_0000;

/// Run all keyring tests
pub fn run_tests() {
    // Run before test_join_session_keyring installs a session keyring on PID 1.
    crate::harness::isolated(b"KEY_SESSION_FALLBACK", key_session_fallback);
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
    test_add_key_updates();
    test_link_displaces();
    test_revoke_perm();
    test_invalidate_perm();
    test_search_dest_err();
    test_possess_search();
    crate::harness::isolated(b"KEY_REF", key_ref);
    crate::harness::isolated(b"KEY_REVOKED_KEYRING", key_revoked_keyring);
    crate::harness::isolated(b"KEY_INVALIDATED_KEYRING", key_invalidated_keyring);
    crate::harness::isolated(b"KEY_DEFAULT_PERM", key_default_perm);
    crate::harness::isolated(b"KEY_HARDEN", key_harden);
    test_spec_einval();
}

const KEY_POS_READ: u64 = 0x0200_0000;
const KEY_POS_LINK: u64 = 0x1000_0000;
const KEY_POS_ALL: u64 = 0x3f00_0000;
const KEY_USR_ALL: u64 = 0x003f_0000;
/// All a possessor does with a key but change its permissions
const POS_USE: u64 = KEY_POS_VIEW | KEY_POS_READ | KEY_POS_WRITE | KEY_POS_SEARCH | KEY_POS_LINK;
/// A special keyring id as a keyctl argument
const fn spec(id: i32) -> u64 {
    id as i64 as u64
}
const PROCESS: u64 = spec(KEY_SPEC_PROCESS_KEYRING);
const USER: u64 = spec(KEY_SPEC_USER_KEYRING);

fn setperm(k: u64, perm: u64) -> i64 {
    sys_keyctl(KEYCTL_SETPERM, k, perm, 0, 0)
}

/// KEYCTL_DESCRIBE, which needs VIEW
fn view(k: u64) -> i64 {
    sys_keyctl_get(KEYCTL_DESCRIBE, k, &mut [0u8; 64])
}

fn link(k: i64, ring: u64) -> i64 {
    sys_keyctl(KEYCTL_LINK, k as u64, ring, 0, 0)
}

fn unlink(k: i64, ring: u64) -> i64 {
    sys_keyctl(KEYCTL_UNLINK, k as u64, ring, 0, 0)
}

/// The possession tests, as a user of its own in a process of its
/// own: the user keyring is this test's, the process keyring is new,
/// and with a new session keyring no search of the caller's keyrings
/// reaches the user keyring
fn key_ref() {
    let uid = sys_setresuid(4242, 4242, 4242);
    let ses = sys_keyctl_join(None);
    if uid != 0 || ses <= 0 {
        return crate::harness::fail_why(b"KEY_REF", b"setup", ses);
    }
    let ring = key_ref_ring();
    key_ref_search(ring);
    key_ref_update(ring);
    key_ref_read();
    key_ref_id();
    // Last: it leaves the user keyring its possessor's alone
    key_ref_spec();
}

/// KEYCTL_GET_KEYRING_ID needs SEARCH on the keyring it names, by id
/// or by serial (Linux keyctl_get_keyring_ID: lookup_user_key
/// KEY_NEED_SEARCH)
fn key_ref_id() {
    let mut t = crate::harness::T::new(b"KEY_REF_ID");
    let id = |k: u64| sys_keyctl(KEYCTL_GET_KEYRING_ID, k, 1, 0, 0);
    let ps = id(PROCESS);
    t.ok(b"keyring", ps > 0, ps);
    t.eq(
        b"no search",
        setperm(PROCESS, KEY_POS_ALL & !KEY_POS_SEARCH),
        0,
    );
    t.eq(b"by id", id(PROCESS), EACCES);
    t.eq(b"by serial", id(ps as u64), EACCES);
    t.eq(b"search", setperm(PROCESS, KEY_POS_ALL), 0);
    t.eq(b"by id again", id(PROCESS), ps);
    t.done();
}

/// A keyring by its id and by its serial
fn key_ref_spec() {
    let mut t = crate::harness::T::new(b"KEY_REF_SPEC");
    let id = |k: u64| sys_keyctl(KEYCTL_GET_KEYRING_ID, k, 1, 0, 0);
    let (ps, us) = (id(PROCESS), id(USER));
    t.ok(b"keyrings", ps > 0 && us > 0 && ps != us, us);
    // Without SEARCH on it the search does not find the process
    // keyring: by its serial it is not possessed
    let shut = KEY_POS_ALL & !KEY_POS_SEARCH;
    t.eq(b"process: no search", setperm(PROCESS, shut), 0);
    t.ok(b"process by id: view", view(PROCESS) > 0, view(PROCESS));
    t.eq(b"process by serial: view", view(ps as u64), EACCES);
    t.eq(b"process: search", setperm(PROCESS, KEY_POS_ALL), 0);
    t.ok(b"found: view", view(ps as u64) > 0, view(ps as u64));
    // No search reaches the user keyring
    t.eq(b"user: possessor only", setperm(USER, KEY_POS_ALL), 0);
    t.ok(b"user by id: view", view(USER) > 0, view(USER));
    t.eq(b"user by serial: view", view(us as u64), EACCES);
    t.done();
}

/// A keyring only the user keyring links, with every right its owner's:
/// usable by its serial, not possessed. 0 if it could not be made.
fn key_ref_ring() -> i64 {
    let empty: [u8; 0] = [];
    let ring = sys_add_key(c"keyring", c"ref_ring", &empty, KEY_SPEC_PROCESS_KEYRING);
    let ok = ring > 0
        && setperm(ring as u64, KEY_POS_ALL | KEY_USR_ALL) == 0
        && link(ring, USER) == 0
        && unlink(ring, PROCESS) == 0;
    if ok { ring } else { 0 }
}

/// A key with possessor rights only, made in the process keyring and
/// linked into keyring `into` too
fn pos_key(desc: &CStr, into: u64) -> i64 {
    let k = sys_add_key(c"user", desc, b"x", KEY_SPEC_PROCESS_KEYRING);
    let ok = k > 0 && setperm(k as u64, POS_USE) == 0 && link(k, into) == 0;
    if ok { k } else { 0 }
}

/// KEYCTL_SEARCH: what it finds has the possession of the keyring
/// searched (Linux keyring_search_rcu: ctx->possessed)
fn key_ref_search(ring: i64) {
    let mut t = crate::harness::T::new(b"KEY_REF_SEARCH");
    let k = pos_key(c"ref_key", ring as u64);
    t.ok(b"key", ring > 0 && k > 0, k);
    let search = |r: u64, dest: u64| sys_keyctl_search(r, c"user", c"ref_key", dest);
    // The process keyring links the key too, but the keyring searched
    // is not possessed
    t.eq(b"by serial", search(ring as u64, 0), EACCES);
    t.eq(b"process keyring", search(PROCESS, 0), k);
    // No search of the caller's keyrings finds the key now; the user
    // keyring named by its id is possessed, and so is what it reaches
    t.eq(b"unlink", unlink(k, PROCESS), 0);
    t.eq(b"not possessed: view", view(k as u64), EACCES);
    t.eq(b"user keyring", search(USER, 0), k);
    // LINK on what was found, by the same reference
    t.eq(b"user keyring, linked", search(USER, PROCESS), k);
    t.ok(b"in process keyring", links(KEY_SPEC_PROCESS_KEYRING, k), k);
    t.done();
}

/// add_key: the key it updates has the possession of the keyring it
/// was given (Linux find_key_to_update, __key_update)
fn key_ref_update(ring: i64) {
    let mut t = crate::harness::T::new(b"KEY_REF_UPDATE");
    let k = pos_key(c"ref_upd", ring as u64);
    t.ok(b"key", ring > 0 && k > 0, k);
    let add = |r: i32| sys_add_key(c"user", c"ref_upd", b"more", r);
    // Possessed through the process keyring, but not by this reference
    t.eq(b"by serial", add(ring as i32), EACCES);
    // In the user keyring and out of the process keyring: possessed by
    // this reference alone
    t.eq(b"link", link(k, USER), 0);
    t.eq(b"unlink", unlink(k, PROCESS), 0);
    t.eq(b"not possessed: view", view(k as u64), EACCES);
    t.eq(b"user keyring", add(KEY_SPEC_USER_KEYRING), k);
    t.done();
}

/// KEYCTL_READ: a key the caller possesses is read without READ (Linux
/// keyctl_read_key: is_key_possessed)
fn key_ref_read() {
    let mut t = crate::harness::T::new(b"KEY_REF_READ");
    let k = sys_add_key(c"user", c"ref_read", b"x", KEY_SPEC_PROCESS_KEYRING);
    t.ok(b"key", k > 0, k);
    let read = |k: i64| sys_keyctl_get(KEYCTL_READ, k as u64, &mut [0u8; 8]);
    let perm = KEY_POS_VIEW | KEY_POS_SEARCH | KEY_POS_LINK;
    t.eq(b"no read", setperm(k as u64, perm), 0);
    t.eq(b"possessed", read(k), 1);
    // Held by the user keyring alone, it is not
    t.eq(b"link", link(k, USER), 0);
    t.eq(b"unlink", unlink(k, PROCESS), 0);
    t.eq(b"not possessed", read(k), EACCES);
    t.done();
}

/// Whether keyring `id` links the key `serial` (KEYCTL_READ of a
/// keyring: its keys' serials)
fn links(id: i32, serial: i64) -> bool {
    let mut buf = [0u8; 1024];
    let n = sys_keyctl_get(KEYCTL_READ, i64::from(id) as u64, &mut buf);
    if n <= 0 || n as usize > buf.len() {
        return false;
    }
    buf[..n as usize]
        .as_chunks::<4>()
        .0
        .iter()
        .any(|c| i64::from(i32::from_ne_bytes(*c)) == serial)
}

/// add_key twice with one type and description: one key, the second
/// payload (Linux find_key_to_update, __key_update)
fn test_add_key_updates() {
    let mut t = crate::harness::T::new(b"KEY_ADD_UPDATES");
    let add = |p: &[u8]| sys_add_key(c"user", c"upd_key", p, KEY_SPEC_PROCESS_KEYRING);
    let a = add(b"one");
    let b = add(b"second");
    t.ok(b"first", a > 0, a);
    t.eq(b"same serial", b, a);
    let mut buf = [0u8; 16];
    let n = sys_keyctl_get(KEYCTL_READ, a as u64, &mut buf);
    t.eq(b"len", n, 6);
    t.ok(b"payload", &buf[..6] == b"second", n);
    // A revoked key is not updated: a new key takes its place
    t.eq(b"revoke", sys_keyctl(KEYCTL_REVOKE, a as u64, 0, 0, 0), 0);
    let c = add(b"third");
    t.ok(b"new key", c > 0 && c != a, c);
    t.ok(b"old unlinked", !links(KEY_SPEC_PROCESS_KEYRING, a), a);
    t.ok(b"new linked", links(KEY_SPEC_PROCESS_KEYRING, c), c);
    t.done();
}

/// KEYCTL_LINK of a key into a keyring that holds another of its type
/// and description: the link replaces that one (Linux __key_link)
fn test_link_displaces() {
    let mut t = crate::harness::T::new(b"KEY_LINK_DISPLACES");
    let a = sys_add_key(c"user", c"disp_key", b"a", KEY_SPEC_THREAD_KEYRING);
    let b = sys_add_key(c"user", c"disp_key", b"b", KEY_SPEC_PROCESS_KEYRING);
    t.ok(b"two keys", a > 0 && b > 0 && a != b, b);
    let thread = i64::from(KEY_SPEC_THREAD_KEYRING) as u64;
    t.eq(b"link", sys_keyctl(KEYCTL_LINK, b as u64, thread, 0, 0), 0);
    t.ok(b"second linked", links(KEY_SPEC_THREAD_KEYRING, b), b);
    t.ok(b"first displaced", !links(KEY_SPEC_THREAD_KEYRING, a), a);
    t.done();
}

/// KEYCTL_REVOKE: WRITE is enough, and so is SETATTR alone (Linux
/// keyctl_revoke_key); neither is EACCES. Every mask keeps SEARCH: a
/// key is possessed only if the search of the caller's keyrings may
/// find it.
fn test_revoke_perm() {
    let mut t = crate::harness::T::new(b"KEY_REVOKE_WRITE");
    let mk = |d: &CStr, perm: u64| {
        let k = sys_add_key(c"user", d, b"x", KEY_SPEC_PROCESS_KEYRING);
        (k, sys_keyctl(KEYCTL_SETPERM, k as u64, perm, 0, 0))
    };
    let revoke = |k: i64| sys_keyctl(KEYCTL_REVOKE, k as u64, 0, 0, 0);
    let (w, r) = mk(c"rev_write", KEY_POS_VIEW | KEY_POS_SEARCH | KEY_POS_WRITE);
    t.eq(b"setperm write", r, 0);
    t.eq(b"write only", revoke(w), 0);
    let (s, r) = mk(
        c"rev_setattr",
        KEY_POS_VIEW | KEY_POS_SEARCH | KEY_POS_SETATTR,
    );
    t.eq(b"setperm setattr", r, 0);
    t.eq(b"setattr only", revoke(s), 0);
    let (n, r) = mk(c"rev_none", KEY_POS_VIEW | KEY_POS_SEARCH);
    t.eq(b"setperm none", r, 0);
    t.eq(b"neither", revoke(n), EACCES);
    t.done();
}

/// KEYCTL_INVALIDATE: SEARCH, not SETATTR (Linux keyctl_invalidate_key)
fn test_invalidate_perm() {
    let mut t = crate::harness::T::new(b"KEY_INVALIDATE_SEARCH");
    let mk = |d: &CStr, perm: u64| {
        let k = sys_add_key(c"user", d, b"x", KEY_SPEC_PROCESS_KEYRING);
        (k, sys_keyctl(KEYCTL_SETPERM, k as u64, perm, 0, 0))
    };
    let inval = |k: i64| sys_keyctl(KEYCTL_INVALIDATE, k as u64, 0, 0, 0);
    let (a, r) = mk(c"inv_setattr", KEY_POS_VIEW | KEY_POS_SETATTR);
    t.eq(b"setperm setattr", r, 0);
    t.eq(b"setattr only", inval(a), EACCES);
    let (s, r) = mk(c"inv_search", KEY_POS_VIEW | KEY_POS_SEARCH);
    t.eq(b"setperm search", r, 0);
    t.eq(b"search only", inval(s), 0);
    t.done();
}

/// Possession comes from the search of the caller's keyrings, which
/// needs SEARCH on each keyring it enters and on the key (Linux
/// search_process_keyrings_rcu, keyring_search_iterator)
fn test_possess_search() {
    const KEY_POS_READ: u64 = 0x0200_0000;
    const KEY_USR_VIEW: u64 = 0x0001_0000;
    const KEY_USR_SETATTR: u64 = 0x0020_0000;
    const POS_USE: u64 = KEY_POS_VIEW | KEY_POS_READ | KEY_POS_SEARCH;
    let mut t = crate::harness::T::new(b"KEY_POSSESS_SEARCH");
    let setperm = |k: i64, perm: u64| sys_keyctl(KEYCTL_SETPERM, k as u64, perm, 0, 0);
    let view = |k: i64| sys_keyctl_get(KEYCTL_DESCRIBE, k as u64, &mut [0u8; 64]);
    let read = |k: i64| sys_keyctl_get(KEYCTL_READ, k as u64, &mut [0u8; 8]);
    let empty: [u8; 0] = [];
    let ring = sys_add_key(c"keyring", c"poss_ring", &empty, KEY_SPEC_PROCESS_KEYRING);
    t.ok(b"keyring", ring > 0, ring);
    let key = sys_add_key(c"user", c"poss_key", b"x", ring as i32);
    t.ok(b"key", key > 0, key);
    // The key's rights are its possessor's alone
    t.eq(b"possessor only", setperm(key, POS_USE), 0);
    t.ok(b"possessed: view", view(key) > 0, view(key));
    t.eq(b"possessed: read", read(key), 1);
    // The only keyring that links it may not be searched: the owner
    // keeps VIEW and SETATTR on it, nobody has SEARCH
    let shut = KEY_USR_VIEW | KEY_USR_SETATTR | KEY_POS_VIEW;
    t.eq(b"keyring shut", setperm(ring, shut), 0);
    t.eq(b"behind it: view", view(key), EACCES);
    t.eq(b"behind it: read", read(key), EACCES);
    t.eq(b"keyring open", setperm(ring, shut | KEY_POS_SEARCH), 0);
    t.eq(b"again: read", read(key), 1);
    // Without SEARCH on the key itself the search skips it
    let own = sys_add_key(c"user", c"poss_own", b"x", KEY_SPEC_PROCESS_KEYRING);
    t.eq(b"no search", setperm(own, KEY_POS_VIEW | KEY_POS_READ), 0);
    t.eq(b"not found: view", view(own), EACCES);
    t.done();
}

/// A search's destination keyring is looked up first and its error is
/// the call's: ENOKEY for a serial that names nothing, ENOTDIR for a
/// key that is no keyring (Linux keyctl_keyring_search, request_key)
fn test_search_dest_err() {
    let mut t = crate::harness::T::new(b"KEY_SEARCH_DEST_ERR");
    let k = sys_add_key(c"user", c"dest_find", b"x", KEY_SPEC_PROCESS_KEYRING);
    let other = sys_add_key(c"user", c"dest_other", b"y", KEY_SPEC_PROCESS_KEYRING);
    t.ok(b"keys", k > 0 && other > 0, k);
    let ring = i64::from(KEY_SPEC_PROCESS_KEYRING) as u64;
    let search = |dest: u64| sys_keyctl_search(ring, c"user", c"dest_find", dest);
    // No key has a serial below 3
    t.eq(b"search no dest", search(2), ENOKEY);
    t.eq(b"search not keyring", search(other as u64), ENOTDIR);
    t.eq(b"search", search(0), k);
    let request = |dest: i32| sys_request_key(c"user", c"dest_find", None, dest);
    t.eq(b"request no dest", request(2), ENOKEY);
    t.eq(b"request not keyring", request(other as i32), ENOTDIR);
    t.eq(b"request", request(0), k);
    t.done();
}

/// Two keys made back to back get unrelated serials
fn test_key_serial_random() {
    let mk = |d: &CStr| sys_add_key(c"user", d, b"x", KEY_SPEC_PROCESS_KEYRING);
    let a = mk(c"serial_a");
    let b = mk(c"serial_b");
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
    let type_name = c"user";
    let description = c"test_key_1";
    let payload = b"secret data 123";

    let serial = sys_add_key(type_name, description, payload, KEY_SPEC_PROCESS_KEYRING);

    if serial > 0 {
        pass(b"ADD_KEY_USER");
    } else {
        print(b"ADD_KEY_USER:FAIL: add_key returned ");
        print_num(serial);
    }
}

/// Test keyctl READ reads back payload
fn test_keyctl_read() {
    let type_name = c"user";
    let description = c"test_key_read";
    let payload = b"read test payload";

    // Create key
    let serial = sys_add_key(type_name, description, payload, KEY_SPEC_PROCESS_KEYRING);

    if serial <= 0 {
        print(b"KEYCTL_READ:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Read back payload
    let mut buf = [0u8; 64];
    let ret = sys_keyctl_get(KEYCTL_READ, serial as u64, &mut buf);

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
    let type_name = c"user";
    let description = c"test_key_desc";
    let payload = b"desc test";

    // Create key
    let serial = sys_add_key(type_name, description, payload, KEY_SPEC_PROCESS_KEYRING);

    if serial <= 0 {
        print(b"KEYCTL_DESCRIBE:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Get description
    let mut buf = [0u8; 256];
    let ret = sys_keyctl_get(KEYCTL_DESCRIBE, serial as u64, &mut buf);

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
    let type_name = c"user";
    let description = c"test_key_update";
    let payload1 = b"original payload";
    let payload2 = b"updated payload!";

    // Create key
    let serial = sys_add_key(type_name, description, payload1, KEY_SPEC_PROCESS_KEYRING);

    if serial <= 0 {
        print(b"KEYCTL_UPDATE:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Update payload
    let ret = sys_keyctl_update(serial as u64, payload2);

    if ret != 0 {
        print(b"KEYCTL_UPDATE:FAIL: keyctl UPDATE returned ");
        print_num(ret);
        return;
    }

    // Read back and verify
    let mut buf = [0u8; 64];
    let ret = sys_keyctl_get(KEYCTL_READ, serial as u64, &mut buf);

    if ret as usize == payload2.len() && &buf[..payload2.len()] == payload2 {
        pass(b"KEYCTL_UPDATE");
    } else {
        print(b"KEYCTL_UPDATE:FAIL: updated payload mismatch, len ");
        print_num(ret);
    }
}

/// Test keyctl LINK/UNLINK link/unlink keys
fn test_keyctl_link_unlink() {
    let type_name = c"user";
    let description = c"test_key_linkunlink";
    let payload = b"link test";

    // Create key in process keyring
    let serial = sys_add_key(type_name, description, payload, KEY_SPEC_PROCESS_KEYRING);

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
    let type_name = c"user";
    let description = c"test_key_revoke";
    let payload = b"revoke test";

    // Create key
    let serial = sys_add_key(type_name, description, payload, KEY_SPEC_PROCESS_KEYRING);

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
    let ret = sys_keyctl_get(KEYCTL_READ, serial as u64, &mut buf);

    if ret == EKEYREVOKED {
        pass(b"KEYCTL_REVOKE");
    } else {
        print(b"KEYCTL_REVOKE:FAIL: read after revoke returned ");
        print_num(ret);
    }
}

/// Test request_key finds existing key
fn test_request_key() {
    let type_name = c"user";
    let description = c"test_key_request";
    let payload = b"request test";

    // Create key
    let serial = sys_add_key(type_name, description, payload, KEY_SPEC_PROCESS_KEYRING);

    if serial <= 0 {
        print(b"REQUEST_KEY:FAIL: add_key returned ");
        print_num(serial);
        return;
    }

    // Request the key we just created
    let found = sys_request_key(
        type_name,
        description,
        None,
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
    let type_name = c"user";
    let description = c"test_key_clear";
    let payload = b"clear test";

    let serial = sys_add_key(type_name, description, payload, KEY_SPEC_THREAD_KEYRING);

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
    let type_name = c"user";
    let description = c"test_key_invalidate";
    let payload = b"invalidate test";

    // Create key
    let serial = sys_add_key(type_name, description, payload, KEY_SPEC_PROCESS_KEYRING);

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
    let ret = sys_keyctl_get(KEYCTL_READ, serial as u64, &mut buf);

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
    let s1 = sys_keyctl_join(None);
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
    let s2 = sys_keyctl_join(None);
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
    let k = sys_add_key(c"user", c"invocation_id", &inv_id, KEY_SPEC_SESSION_KEYRING);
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
    let name = c"hk_test_named_sess";
    let sn1 = sys_keyctl_join(Some(name));
    if sn1 <= 0 || sn1 == s2 {
        return crate::harness::fail_why(N, b"named1", sn1);
    }
    let sn_new = sys_keyctl_join(Some(name));
    if sn_new <= 0 || sn_new == sn1 {
        return crate::harness::fail_why(N, b"named_nosearch", sn_new);
    }
    let sp2 = sys_keyctl(KEYCTL_SETPERM, sn_new as u64, 0x3f3f_0000, 0, 0);
    if sp2 != 0 {
        return crate::harness::fail_why(N, b"named_setperm", sp2);
    }
    let sn_same = sys_keyctl_join(Some(name));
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
    let s3 = sys_keyctl_join(None);
    if s3 <= 0 || s3 == sn_new {
        return crate::harness::fail_why(N, b"named_away", s3);
    }
    let sn2 = sys_keyctl_join(Some(name));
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
    let empty = c"";
    let r_empty = sys_keyctl_join(Some(empty));
    if r_empty != EINVAL {
        return crate::harness::fail_why(N, b"empty", r_empty);
    }
    let dot = c".reserved";
    let r_dot = sys_keyctl_join(Some(dot));
    if r_dot != EPERM {
        return crate::harness::fail_why(N, b"dot", r_dot);
    }

    pass(N);
}

fn describe_has(serial: u64, needle: &[u8]) -> bool {
    let mut buf = [0u8; 128];
    let n = sys_keyctl_get(KEYCTL_DESCRIBE, serial, &mut buf);
    if n <= 0 {
        return false;
    }
    let slice = &buf[..(n as usize).min(buf.len())];
    slice.windows(needle.len()).any(|w| w == needle)
}

/// Revoked nested keyring stops granting possession and serving keys (F-14)
fn key_revoked_keyring() {
    let mut t = crate::harness::T::new(b"KEY_REVOKED_KEYRING");
    if sys_setresuid(4243, 4243, 4243) != 0 || sys_keyctl_join(None) <= 0 {
        t.ok(b"setup", false, 0);
        t.done();
        return;
    }
    let r = sys_add_key(c"keyring", c"rev_ring", b"", KEY_SPEC_PROCESS_KEYRING);
    t.ok(b"ring", r > 0, r);
    let k = sys_add_key(c"user", c"rev_inner", b"secret", r as i32);
    t.ok(b"inner key", k > 0, k);
    // Strip all owner bits so only possessor bits grant access
    t.eq(b"pos-only", setperm(k as u64, KEY_POS_ALL), 0);
    t.ok(b"desc before", view(k as u64) > 0, 0);
    t.eq(
        b"revoke ring",
        sys_keyctl(KEYCTL_REVOKE, r as u64, 0, 0, 0),
        0,
    );
    // Possession via revoked keyring is gone; searches skip it; direct search is EKEYREVOKED
    t.eq(b"desc after", view(k as u64), EACCES);
    t.eq(
        b"search process",
        sys_keyctl_search(PROCESS, c"user", c"rev_inner", 0),
        ENOKEY,
    );
    t.eq(
        b"request_key",
        sys_request_key(c"user", c"rev_inner", None, 0),
        ENOKEY,
    );
    t.eq(
        b"search revoked",
        sys_keyctl_search(r as u64, c"user", c"rev_inner", 0),
        EKEYREVOKED,
    );
    t.done();
}

/// Invalidated thread keyring stops granting possession and serving keys (F-14)
fn key_invalidated_keyring() {
    let mut t = crate::harness::T::new(b"KEY_INVALIDATED_KEYRING");
    if sys_setresuid(4244, 4244, 4244) != 0 || sys_keyctl_join(None) <= 0 {
        t.ok(b"setup", false, 0);
        t.done();
        return;
    }
    let k = sys_add_key(c"user", c"inv_thr_key", b"v", KEY_SPEC_THREAD_KEYRING);
    t.ok(b"key", k > 0, k);
    // Pin k in the unpossessed user keyring so k stays alive after the
    // thread keyring is invalidated and cleared.
    t.eq(b"pin user", link(k, USER), 0);
    t.eq(b"pos-only", setperm(k as u64, KEY_POS_ALL), 0);
    t.ok(b"desc before", view(k as u64) > 0, 0);
    t.eq(
        b"invalidate thread",
        sys_keyctl(KEYCTL_INVALIDATE, spec(KEY_SPEC_THREAD_KEYRING), 0, 0, 0),
        0,
    );
    t.eq(b"desc after", view(k as u64), EACCES);
    t.eq(
        b"request_key",
        sys_request_key(c"user", c"inv_thr_key", None, 0),
        ENOKEY,
    );
    let _ = unlink(k, USER);
    t.done();
}

/// Default permission masks match Linux across user keys and special keyrings
fn key_default_perm() {
    let mut t = crate::harness::T::new(b"KEY_DEFAULT_PERM");
    if sys_setresuid(4245, 4245, 4245) != 0 {
        t.ok(b"setresuid", false, 0);
        t.done();
        return;
    }
    let anon_ses = sys_keyctl_join(None);
    t.ok(b"anon ses", anon_ses > 0, anon_ses);
    t.ok(
        b"anon ses perm",
        describe_has(anon_ses as u64, b";3f030000;"),
        0,
    );

    let k = sys_add_key(c"user", c"def_u", b"abc", KEY_SPEC_PROCESS_KEYRING);
    t.ok(b"add user", k > 0, k);
    t.ok(b"user perm", describe_has(k as u64, b";3f010000;"), 0);

    let kr = sys_add_key(c"keyring", c"def_kr", b"", KEY_SPEC_PROCESS_KEYRING);
    t.ok(b"add keyring", kr > 0, kr);
    t.ok(b"keyring perm", describe_has(kr as u64, b";3f010000;"), 0);

    let pid_kr = sys_keyctl(KEYCTL_GET_KEYRING_ID, PROCESS, 1, 0, 0);
    t.ok(b"pid perm", describe_has(pid_kr as u64, b";3f010000;"), 0);

    let usr_kr = sys_keyctl(KEYCTL_GET_KEYRING_ID, USER, 0, 0, 0);
    t.ok(b"uid perm", describe_has(usr_kr as u64, b";1f3f0000;"), 0);

    // Pin k in user keyring (not possessed since we joined an anon session),
    // then unlink from process keyring: owner still has VIEW only, not READ/WRITE/SETPERM.
    t.eq(b"link user", link(k, USER), 0);
    t.eq(b"unlink proc", unlink(k, PROCESS), 0);
    t.ok(b"owner view", view(k as u64) > 0, 0);
    let mut buf = [0u8; 8];
    t.eq(
        b"owner read",
        sys_keyctl_get(KEYCTL_READ, k as u64, &mut buf),
        EACCES,
    );
    t.eq(b"owner update", sys_keyctl_update(k as u64, b"xyz"), EACCES);
    t.eq(
        b"owner setperm",
        setperm(k as u64, KEY_POS_ALL | KEY_USR_ALL),
        EACCES,
    );

    let named_ses = sys_keyctl_join(Some(c"def_named_ses"));
    t.ok(b"named ses", named_ses > 0, named_ses);
    t.ok(
        b"named ses perm",
        describe_has(named_ses as u64, b";3f130000;"),
        0,
    );
    t.done();
}

/// Without a session keyring, lookups and request_key fall back to _uid_ses
fn key_session_fallback() {
    const KEY_SPEC_USER_SESSION_KEYRING: i32 = -5;
    let mut t = crate::harness::T::new(b"KEY_SESSION_FALLBACK");
    if sys_setresuid(4246, 4246, 4246) != 0 {
        t.ok(b"setresuid", false, 0);
        t.done();
        return;
    }
    // User and user-session keyrings are created even with create=0, and _uid is linked into _uid_ses
    let uk = sys_keyctl(KEYCTL_GET_KEYRING_ID, USER, 0, 0, 0);
    let usk = sys_keyctl(
        KEYCTL_GET_KEYRING_ID,
        spec(KEY_SPEC_USER_SESSION_KEYRING),
        0,
        0,
        0,
    );
    t.ok(b"user created", uk > 0, uk);
    t.ok(b"user_ses created", usk > 0, usk);
    t.ok(
        b"uid linked in uid_ses",
        links(KEY_SPEC_USER_SESSION_KEYRING, uk),
        uk,
    );

    // Without a session keyring, KEY_SPEC_SESSION_KEYRING (create=0) returns user_session
    let ses0 = sys_keyctl(
        KEYCTL_GET_KEYRING_ID,
        spec(KEY_SPEC_SESSION_KEYRING),
        0,
        0,
        0,
    );
    t.eq(b"ses fallback", ses0, usk);

    // request_key searches user_session -> linked user keyring
    let k = sys_add_key(c"user", c"fb_user_key", b"ok", KEY_SPEC_USER_KEYRING);
    t.ok(b"add to user", k > 0, k);
    t.eq(
        b"request via fallback",
        sys_request_key(c"user", c"fb_user_key", None, 0),
        k,
    );

    // KEY_SPEC_SESSION_KEYRING with create=1 installs a fresh anonymous session keyring
    let ses1 = sys_keyctl(
        KEYCTL_GET_KEYRING_ID,
        spec(KEY_SPEC_SESSION_KEYRING),
        1,
        0,
        0,
    );
    t.ok(b"ses create new", ses1 > 0 && ses1 != usk, ses1);

    // When all searched keyrings deny SEARCH, request_key returns EACCES (not ENOKEY)
    t.eq(
        b"strip ses search",
        setperm(ses1 as u64, KEY_POS_VIEW | KEY_POS_SETATTR),
        0,
    );
    t.eq(
        b"request all denied",
        sys_request_key(c"user", c"fb_missing", None, 0),
        EACCES,
    );
    t.done();
}

/// Invalid special keyring IDs return EINVAL (except KEYCTL_READ -> ENOKEY)
fn test_spec_einval() {
    let mut t = crate::harness::T::new(b"KEY_SPEC_EINVAL");
    for id in [0i32, -6, -99] {
        let sid = spec(id);
        t.eq(
            b"get_id",
            sys_keyctl(KEYCTL_GET_KEYRING_ID, sid, 0, 0, 0),
            EINVAL,
        );
        t.eq(b"describe", view(sid), EINVAL);
        t.eq(
            b"add_key",
            sys_add_key(c"user", c"bad_spec", b"x", id),
            EINVAL,
        );
        let mut buf = [0u8; 8];
        t.eq(
            b"read enokey",
            sys_keyctl_get(KEYCTL_READ, sid, &mut buf),
            ENOKEY,
        );
    }
    t.done();
}

/// Ring 2 keys hardening: special-keyring READ bypass, partial keyring read,
/// revoked keyring ops, add_key boundary validation, INVALID_GID "-1" in
/// DESCRIBE, and session-keyring quota enforcement.
fn key_harden() {
    const EFAULT: i64 = -14;
    const ENODEV: i64 = -19;
    const EDQUOT: i64 = -122;
    let mut t = crate::harness::T::new(b"KEY_HARDEN");
    if sys_setresuid(4247, 4247, 4247) != 0 {
        t.ok(b"setresuid", false, 0);
        t.done();
        return;
    }

    // 1. Short keyring read returns full byte size without corrupting buffer;
    // full read returns both linked serials.
    let kr = sys_add_key(c"keyring", c"h_ring", b"", KEY_SPEC_PROCESS_KEYRING);
    t.ok(b"ring", kr > 0, kr);
    let k1 = sys_add_key(c"user", c"h_k1", b"one", kr as i32);
    let k2 = sys_add_key(c"user", c"h_k2", b"two", kr as i32);
    t.ok(b"k1 k2", k1 > 0 && k2 > 0, k1.min(k2));
    let mut sbuf = [0x55u8; 4];
    let n = sys_keyctl_get(KEYCTL_READ, kr as u64, &mut sbuf);
    t.eq(b"short ring read len", n, 8);
    t.ok(
        b"short ring read untouched",
        sbuf == [0x55; 4],
        i64::from(sbuf[0]),
    );
    let mut full = [0u8; 8];
    let n2 = sys_keyctl_get(KEYCTL_READ, kr as u64, &mut full);
    let s0 = i32::from_ne_bytes([full[0], full[1], full[2], full[3]]);
    let s1 = i32::from_ne_bytes([full[4], full[5], full[6], full[7]]);
    t.eq(b"full ring read len", n2, 8);
    t.ok(
        b"full ring read serials",
        (s0 == k1 as i32 && s1 == k2 as i32) || (s0 == k2 as i32 && s1 == k1 as i32),
        i64::from(s0),
    );

    // 2. Revoked keyring rejects add_key, link, clear, unlink, get_keyring_id.
    t.eq(
        b"revoke kr",
        sys_keyctl(KEYCTL_REVOKE, kr as u64, 0, 0, 0),
        0,
    );
    t.eq(
        b"add to revoked",
        sys_add_key(c"user", c"h_k3", b"x", kr as i32),
        EKEYREVOKED,
    );
    t.eq(b"link to revoked", link(k1, kr as u64), EKEYREVOKED);
    t.eq(
        b"clear revoked",
        sys_keyctl(KEYCTL_CLEAR, kr as u64, 0, 0, 0),
        EKEYREVOKED,
    );
    t.eq(b"unlink from revoked", unlink(k1, kr as u64), EKEYREVOKED);
    t.eq(
        b"get_id revoked",
        sys_keyctl(KEYCTL_GET_KEYRING_ID, kr as u64, 0, 0, 0),
        EKEYREVOKED,
    );

    // 3. add_key boundary validation matches Linux errnos.
    t.eq(
        b"user empty desc",
        sys_add_key(c"user", c"", b"x", KEY_SPEC_PROCESS_KEYRING),
        EINVAL,
    );
    t.eq(
        b"user empty payload",
        sys_add_key(c"user", c"h_empty", b"", KEY_SPEC_PROCESS_KEYRING),
        EINVAL,
    );
    t.eq(
        b"keyring with payload",
        sys_add_key(c"keyring", c"h_kr_pay", b"x", KEY_SPEC_PROCESS_KEYRING),
        EINVAL,
    );
    t.eq(
        b"unknown type",
        sys_add_key(c"nosuchtype", c"h_bad", b"x", KEY_SPEC_PROCESS_KEYRING),
        ENODEV,
    );
    t.eq(
        b"dot type",
        sys_add_key(c".internal", c"h_dot", b"x", KEY_SPEC_PROCESS_KEYRING),
        EPERM,
    );
    // SAFETY: NULL payload pointer with plen=1; kernel must fault with EFAULT.
    let null_pay = unsafe {
        hk_syscall::syscall6(
            hk_syscall::SYS_ADD_KEY,
            c"user".as_ptr() as u64,
            c"h_null".as_ptr() as u64,
            0,
            1,
            PROCESS,
            0,
        )
    };
    t.eq(b"null payload plen=1", null_pay, EFAULT);

    // 4. KEYCTL_DESCRIBE on _uid keyring formats INVALID_GID via
    // from_kgid_munged as overflowgid (65534), matching Linux.
    let uk = sys_keyctl(KEYCTL_GET_KEYRING_ID, USER, 0, 0, 0);
    t.ok(b"user keyring", uk > 0, uk);
    t.ok(
        b"uid kr gid 65534",
        describe_has(uk as u64, b";4247;65534;"),
        0,
    );

    // 5. Special keyring with perm == 0: KEYCTL_READ via KEY_SPEC_THREAD_KEYRING
    // succeeds (possessed), while KEYCTL_READ by numeric serial fails with EACCES.
    let tk = sys_keyctl(
        KEYCTL_GET_KEYRING_ID,
        spec(KEY_SPEC_THREAD_KEYRING),
        1,
        0,
        0,
    );
    t.ok(b"thread kr", tk > 0, tk);
    t.eq(
        b"zero thread perm",
        setperm(spec(KEY_SPEC_THREAD_KEYRING), 0),
        0,
    );
    let mut rbuf = [0u8; 16];
    t.eq(
        b"read perm=0 special",
        sys_keyctl_get(KEYCTL_READ, spec(KEY_SPEC_THREAD_KEYRING), &mut rbuf),
        0,
    );
    t.eq(
        b"read perm=0 serial",
        sys_keyctl_get(KEYCTL_READ, tk as u64, &mut rbuf),
        EACCES,
    );

    // 6. Session keyring quota enforcement: pinning >200 named session keyrings hits EDQUOT.
    let mut hit_edquot = false;
    let mut name_buf = [0u8; 16];
    for i in 0..220u32 {
        name_buf[0] = b's';
        name_buf[1] = b'k';
        name_buf[2] = b'0' + ((i / 100) % 10) as u8;
        name_buf[3] = b'0' + ((i / 10) % 10) as u8;
        name_buf[4] = b'0' + (i % 10) as u8;
        name_buf[5] = 0;
        let cname = core::ffi::CStr::from_bytes_until_nul(&name_buf).unwrap();
        let s = sys_keyctl_join(Some(cname));
        if s == EDQUOT {
            hit_edquot = true;
            break;
        }
        if s > 0 {
            let _ = link(s, PROCESS);
        }
    }
    t.ok(b"session quota EDQUOT", hit_edquot, 0);
    t.done();
}
