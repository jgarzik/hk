//! Query, grow and shrink the program break

use crate::harness::pass;
use crate::helpers::{print, print_num, println};
use hk_syscall::Heap;

pub fn run_tests() {
    test_brk_query();
    test_brk_expand();
    test_brk_shrink();
}

/// brk syscall - query current program break
#[inline(never)]
fn test_brk_query() {
    // brk(0) returns current program break
    let current = Heap::end();
    print(b"brk(0) = ");
    print_num(current);

    // Should return non-zero (initial brk set by ELF loader, typically > 2GB for PIE)
    if current > 0 {
        pass(b"BRK_QUERY");
    } else {
        println(b"BRK_QUERY:FAIL");
    }
}

/// brk syscall - expand heap
#[inline(never)]
fn test_brk_expand() {
    // Get current brk
    // SAFETY: this program has no allocator
    let mut heap = unsafe { Heap::take() };
    let current = Heap::end();
    if current <= 0 {
        println(b"BRK_EXPAND:FAIL (query failed)");
        return;
    }

    // Try to expand by one page
    let new_brk = (current as u64) + 4096;
    let result = heap.brk(new_brk);
    print(b"brk(current + 4096) = ");
    print_num(result);

    if result == new_brk as i64 {
        // Write to the new memory to verify it works (will page fault and allocate)
        heap.put(current as u64, 42u8);
        let read_back = heap.get::<u8>(current as u64);
        if read_back == 42 {
            pass(b"BRK_EXPAND");
        } else {
            println(b"BRK_EXPAND:FAIL (write verification)");
        }
    } else {
        println(b"BRK_EXPAND:FAIL");
    }
}

/// brk syscall - shrink heap
#[inline(never)]
fn test_brk_shrink() {
    // Get current brk
    // SAFETY: this program has no allocator
    let mut heap = unsafe { Heap::take() };
    let original = Heap::end();
    if original <= 0 {
        println(b"BRK_SHRINK:FAIL (query failed)");
        return;
    }

    // Expand first
    let expanded = heap.brk((original as u64) + 8192);
    if expanded != (original as u64 + 8192) as i64 {
        println(b"BRK_SHRINK:FAIL (expand failed)");
        return;
    }

    // Shrink back to original
    let shrunk = heap.brk(original as u64);
    print(b"brk(original) = ");
    print_num(shrunk);

    if shrunk == original {
        pass(b"BRK_SHRINK");
    } else {
        println(b"BRK_SHRINK:FAIL");
    }
}
