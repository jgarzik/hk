//! Read and restore the FS base

use crate::harness::{fail_num, pass};
use crate::helpers::{print, print_num, println};
use hk_syscall::{ARCH_GET_FS, ARCH_SET_FS, sys_arch_prctl, sys_arch_prctl_base};

/// arch_prctl syscall (x86_64 only) - set/get FS base

#[inline(never)]
pub fn run_tests() {
    // Set FS base to a test value (must be canonical address - upper bits match bit 47)
    // Use a low canonical address that's safe for testing
    let test_addr: u64 = 0x0000_7FFF_ABCD_0000;
    // SAFETY: nothing here keeps data behind fs
    let ret = unsafe { sys_arch_prctl_base(ARCH_SET_FS, test_addr) };
    if ret != 0 {
        fail_num(b"ARCH_PRCTL_SET:FAIL ret=", ret);
        return;
    }
    pass(b"ARCH_PRCTL_SET");

    // Get FS base and verify
    let mut retrieved: u64 = 0;
    let ret = sys_arch_prctl(ARCH_GET_FS, &mut retrieved);
    if ret != 0 {
        fail_num(b"ARCH_PRCTL_GET:FAIL ret=", ret);
        return;
    }

    if retrieved == test_addr {
        pass(b"ARCH_PRCTL_GET");
    } else {
        print(b"ARCH_PRCTL_GET:FAIL expected ");
        print_num(test_addr as i64);
        print(b" got ");
        print_num(retrieved as i64);
        println(b"");
    }

    // Clear FS base before continuing
    // SAFETY: as above
    unsafe { sys_arch_prctl_base(ARCH_SET_FS, 0) };
}
