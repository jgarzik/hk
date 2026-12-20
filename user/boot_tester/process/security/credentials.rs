//! Real, effective, saved and filesystem IDs

use crate::harness::{fail_num, pass};
use crate::helpers::{print, print_num, println};
use hk_syscall::{
    sys_exit, sys_fork, sys_getegid, sys_geteuid, sys_getgid, sys_getresgid, sys_getresuid,
    sys_getuid, sys_prctl, sys_setfsgid, sys_setfsuid, sys_setgid, sys_setregid, sys_setresgid,
    sys_setresuid, sys_setreuid, sys_setuid, sys_wait4,
};

pub fn run_tests() {
    for (name, id) in [
        (b"GETUID" as &[u8], sys_getuid()),
        (b"GETEUID", sys_geteuid()),
        (b"GETGID", sys_getgid()),
        (b"GETEGID", sys_getegid()),
    ] {
        crate::harness::verdict(name, id == 0, id);
    }
    test_setuid();
    test_setgid();
    test_getresuid();
    test_getresgid();
    test_setresuid();
    test_setresgid();
    test_setreuid();
    test_setregid();
    test_setfsuid();
    test_setfsgid();
}

/// setuid syscall - set user identity (as root, can change to any UID)
fn test_setuid() {
    // Fork to avoid dropping privileges in the parent
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"SETUID:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child process - do the actual test
        let old_uid = sys_getuid();
        if old_uid != 0 {
            sys_exit(1); // Not root
        }

        // Change UID to 1000
        let ret = sys_setuid(1000);
        if ret != 0 {
            sys_exit(2); // setuid failed
        }

        // Verify UID changed
        let new_uid = sys_getuid();
        let new_euid = sys_geteuid();

        if new_uid == 1000 && new_euid == 1000 {
            sys_exit(0); // Success
        } else {
            sys_exit(3); // Verification failed
        }
    } else {
        // Parent - wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"SETUID");
        } else {
            fail_num(b"SETUID:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// setgid syscall - set group identity (as root, can change to any GID)
fn test_setgid() {
    // Fork to avoid dropping privileges in the parent
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"SETGID:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child process - do the actual test
        let old_gid = sys_getgid();
        if old_gid != 0 {
            sys_exit(1); // Not root group
        }

        // Change GID to 1000
        let ret = sys_setgid(1000);
        if ret != 0 {
            sys_exit(2); // setgid failed
        }

        // Verify GID changed
        let new_gid = sys_getgid();
        let new_egid = sys_getegid();

        if new_gid == 1000 && new_egid == 1000 {
            sys_exit(0); // Success
        } else {
            sys_exit(3); // Verification failed
        }
    } else {
        // Parent - wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"SETGID");
        } else {
            fail_num(b"SETGID:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// getresuid syscall - get real, effective, and saved user IDs
fn test_getresuid() {
    let mut ruid: u32 = 0xdeadbeef;
    let mut euid: u32 = 0xdeadbeef;
    let mut suid: u32 = 0xdeadbeef;

    let ret = sys_getresuid(&mut ruid, &mut euid, &mut suid);
    if ret != 0 {
        fail_num(b"GETRESUID:FAIL ret=", ret);
    } else if ruid == 0 && euid == 0 && suid == 0 {
        // As root, all UIDs should be 0
        pass(b"GETRESUID");
    } else {
        print(b"GETRESUID:FAIL uid=");
        print_num(i64::from(ruid));
        print(b" euid=");
        print_num(i64::from(euid));
        print(b" suid=");
        print_num(i64::from(suid));
        println(b"");
    }
}

/// getresgid syscall - get real, effective, and saved group IDs
fn test_getresgid() {
    let mut rgid: u32 = 0xdeadbeef;
    let mut egid: u32 = 0xdeadbeef;
    let mut sgid: u32 = 0xdeadbeef;

    let ret = sys_getresgid(&mut rgid, &mut egid, &mut sgid);
    if ret != 0 {
        fail_num(b"GETRESGID:FAIL ret=", ret);
    } else if rgid == 0 && egid == 0 && sgid == 0 {
        // As root, all GIDs should be 0
        pass(b"GETRESGID");
    } else {
        print(b"GETRESGID:FAIL gid=");
        print_num(i64::from(rgid));
        print(b" egid=");
        print_num(i64::from(egid));
        print(b" sgid=");
        print_num(i64::from(sgid));
        println(b"");
    }
}

/// setresuid syscall - set real, effective, and saved user IDs
fn test_setresuid() {
    // Fork to avoid dropping privileges in the parent
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"SETRESUID:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child process - test setresuid with -1 (no change) for some fields
        // Set only euid to 1000, leave uid and suid unchanged
        const NO_CHANGE: u32 = 0xFFFFFFFF;
        let ret = sys_setresuid(NO_CHANGE, 1000, NO_CHANGE);
        if ret != 0 {
            sys_exit(1); // setresuid failed
        }

        // Verify: uid should be 0, euid should be 1000, suid should be 0
        let mut ruid: u32 = 0;
        let mut euid: u32 = 0;
        let mut suid: u32 = 0;
        let ret2 = sys_getresuid(&mut ruid, &mut euid, &mut suid);
        if ret2 != 0 {
            sys_exit(2); // getresuid failed
        }

        if ruid == 0 && euid == 1000 && suid == 0 {
            sys_exit(0); // Success
        } else {
            sys_exit(3); // Verification failed
        }
    } else {
        // Parent - wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"SETRESUID");
        } else {
            fail_num(b"SETRESUID:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// setresgid syscall - set real, effective, and saved group IDs
fn test_setresgid() {
    // Fork to avoid dropping privileges in the parent
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"SETRESGID:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child process - test setresgid with -1 (no change) for some fields
        // Set only egid to 2000, leave gid and sgid unchanged
        const NO_CHANGE: u32 = 0xFFFFFFFF;
        let ret = sys_setresgid(NO_CHANGE, 2000, NO_CHANGE);
        if ret != 0 {
            sys_exit(1); // setresgid failed
        }

        // Verify: gid should be 0, egid should be 2000, sgid should be 0
        let mut rgid: u32 = 0;
        let mut egid: u32 = 0;
        let mut sgid: u32 = 0;
        let ret2 = sys_getresgid(&mut rgid, &mut egid, &mut sgid);
        if ret2 != 0 {
            sys_exit(2); // getresgid failed
        }

        if rgid == 0 && egid == 2000 && sgid == 0 {
            sys_exit(0); // Success
        } else {
            sys_exit(3); // Verification failed
        }
    } else {
        // Parent - wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"SETRESGID");
        } else {
            fail_num(b"SETRESGID:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// setreuid syscall - set real and effective user IDs
fn test_setreuid() {
    // Fork to avoid dropping privileges in the parent
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"SETREUID:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child process - test setreuid with -1 (no change) for ruid
        // Set only euid to 1000, leave ruid unchanged
        const NO_CHANGE: u32 = 0xFFFFFFFF;
        let ret = sys_setreuid(NO_CHANGE, 1000);
        if ret != 0 {
            sys_exit(1); // setreuid failed
        }

        // Verify: uid should be 0, euid should be 1000
        // suid should be 1000 (because euid changed to non-uid value)
        let mut ruid: u32 = 0;
        let mut euid: u32 = 0;
        let mut suid: u32 = 0;
        let ret2 = sys_getresuid(&mut ruid, &mut euid, &mut suid);
        if ret2 != 0 {
            sys_exit(2); // getresuid failed
        }

        if ruid == 0 && euid == 1000 && suid == 1000 {
            sys_exit(0); // Success
        } else {
            sys_exit(3); // Verification failed
        }
    } else {
        // Parent - wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"SETREUID");
        } else {
            fail_num(b"SETREUID:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// setregid syscall - set real and effective group IDs
fn test_setregid() {
    // Fork to avoid dropping privileges in the parent
    let pid = sys_fork();
    if pid < 0 {
        fail_num(b"SETREGID:FAIL fork failed ", pid);
        return;
    }

    if pid == 0 {
        // Child process - test setregid with -1 (no change) for rgid
        // Set only egid to 2000, leave rgid unchanged
        const NO_CHANGE: u32 = 0xFFFFFFFF;
        let ret = sys_setregid(NO_CHANGE, 2000);
        if ret != 0 {
            sys_exit(1); // setregid failed
        }

        // Verify: gid should be 0, egid should be 2000
        // sgid should be 2000 (because egid changed to non-gid value)
        let mut rgid: u32 = 0;
        let mut egid: u32 = 0;
        let mut sgid: u32 = 0;
        let ret2 = sys_getresgid(&mut rgid, &mut egid, &mut sgid);
        if ret2 != 0 {
            sys_exit(2); // getresgid failed
        }

        if rgid == 0 && egid == 2000 && sgid == 2000 {
            sys_exit(0); // Success
        } else {
            sys_exit(3); // Verification failed
        }
    } else {
        // Parent - wait for child
        let mut wstatus: i32 = 0;
        sys_wait4(pid, Some(&mut wstatus), 0, None);

        let exit_status = (wstatus >> 8) & 0xff;
        if exit_status == 0 {
            pass(b"SETREGID");
        } else {
            fail_num(b"SETREGID:FAIL exit_status=", i64::from(exit_status));
        }
    }
}

/// Run `f` in a forked child: credential changes make Linux drop the
/// process's dumpable flag, which must not leak into pid 1
fn in_child(f: fn()) {
    let pid = sys_fork();
    if pid == 0 {
        f();
        sys_exit(0);
    }
    let mut status: i32 = 0;
    sys_wait4(pid, Some(&mut status), 0, None);
}

/// setfsuid syscall - set filesystem UID
fn test_setfsuid() {
    in_child(setfsuid_body);
}

fn setfsuid_body() {
    // setfsuid returns OLD value, not error code
    // Initial fsuid should be 0 (root)
    let old_fsuid = sys_setfsuid(1000);
    if old_fsuid != 0 {
        fail_num(b"SETFSUID:FAIL expected old=0 got=", old_fsuid);
        return;
    }

    // Changing fsuid resets dumpable to suid_dumpable (0) (kernel/cred.c)
    let dumpable = sys_prctl(hk_syscall::PR_GET_DUMPABLE, 0, 0, 0, 0);
    if dumpable != 0 {
        fail_num(b"SETFSUID:FAIL dumpable after fsuid change=", dumpable);
        return;
    }

    // Now fsuid should be 1000, query returns 1000 (since we set it to 1000)
    let new_old = sys_setfsuid(0);
    if new_old != 1000 {
        fail_num(b"SETFSUID:FAIL expected old=1000 got=", new_old);
        return;
    }

    // Restore to 0 and verify
    let final_old = sys_setfsuid(0);
    if final_old != 0 {
        fail_num(b"SETFSUID:FAIL restore expected old=0 got=", final_old);
        return;
    }

    pass(b"SETFSUID");
}

/// setfsgid syscall - set filesystem GID
fn test_setfsgid() {
    in_child(setfsgid_body);
}

fn setfsgid_body() {
    // setfsgid returns OLD value, not error code
    // Initial fsgid should be 0 (root)
    let old_fsgid = sys_setfsgid(2000);
    if old_fsgid != 0 {
        fail_num(b"SETFSGID:FAIL expected old=0 got=", old_fsgid);
        return;
    }

    // Now fsgid should be 2000, query returns 2000
    let new_old = sys_setfsgid(0);
    if new_old != 2000 {
        fail_num(b"SETFSGID:FAIL expected old=2000 got=", new_old);
        return;
    }

    // Restore to 0 and verify
    let final_old = sys_setfsgid(0);
    if final_old != 0 {
        fail_num(b"SETFSGID:FAIL restore expected old=0 got=", final_old);
        return;
    }

    pass(b"SETFSGID");
}
