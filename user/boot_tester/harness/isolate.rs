use crate::helpers;

/// Run a test group in a child process: boot_tester is init, and a
/// group that crashes must show up as a FAIL, never kill init
pub fn isolated(name: &[u8], f: fn()) {
    use hk_syscall::{sys_exit, sys_fork, sys_wait4};
    let before = helpers::fail_count();
    let pid = sys_fork();
    if pid < 0 {
        group_fail(name, b"fork", pid);
        return;
    }
    if pid == 0 {
        f();
        sys_exit(u64::from((helpers::fail_count() - before).min(255)));
    }
    let mut st = 0i32;
    let r = loop {
        let r = sys_wait4(pid, Some(&mut st), 0, None);
        if r != EINTR {
            break r;
        }
    };
    if r != pid {
        group_fail(name, b"wait4", r);
        return;
    }
    helpers::add_fails(((st >> 8) & 0xff) as u32);
    if st & 0x7f != 0 {
        helpers::print(name);
        helpers::print(b"_GROUP:FAIL killed by signal ");
        helpers::print_num(i64::from(st & 0x7f));
        helpers::println(b"");
    }
}

/// NAME_GROUP:FAIL what N: the group could not run or be waited for
fn group_fail(name: &[u8], what: &[u8], r: i64) {
    helpers::print(name);
    helpers::print(b"_GROUP:FAIL ");
    helpers::print(what);
    helpers::print(b" ");
    helpers::print_num(r);
    helpers::println(b"");
}

const EINTR: i64 = -4;
