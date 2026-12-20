//! Query and set the execution domain

use crate::harness::pass;
use crate::helpers::{print, print_num};
use hk_syscall::{PER_LINUX, PERSONALITY_QUERY, sys_personality};

pub fn run_tests() {
    test_personality_query();
    test_personality_set();
}

/// Test: personality() - query current personality
fn test_personality_query() {
    // Query without changing - should return current (default = 0 = PER_LINUX)
    let ret = sys_personality(PERSONALITY_QUERY);

    if ret >= 0 {
        pass(b"PERSONALITY_QUERY");
    } else {
        print(b"PERSONALITY_QUERY:FAIL: returned ");
        print_num(ret);
    }
}

/// Test: personality() - set and verify personality
fn test_personality_set() {
    // First query current
    let old = sys_personality(PERSONALITY_QUERY);
    if old < 0 {
        print(b"PERSONALITY_SET:FAIL: query returned ");
        print_num(old);
        return;
    }

    // Set to PER_LINUX (0) - should return old value
    let ret = sys_personality(PER_LINUX);
    if ret < 0 {
        print(b"PERSONALITY_SET:FAIL: set returned ");
        print_num(ret);
        return;
    }

    // Verify it's set
    let new = sys_personality(PERSONALITY_QUERY);
    if new == i64::from(PER_LINUX) {
        pass(b"PERSONALITY_SET");
    } else {
        print(b"PERSONALITY_SET:FAIL: new personality is ");
        print_num(new);
    }
}
