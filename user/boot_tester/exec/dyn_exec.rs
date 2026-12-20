//! Dynamically linked programs: Ubuntu's glibc, bash and coreutils,
//! installed by tools/dyn-root.sh (the program interpreter is ld.so)
//!
//! Tests:
//! - DYN_HELLO: /usr/bin/echo (a glibc program) runs and prints
//! - DYN_ARGS_ENV: argv and the environment reach a dynamic program
//!   (/usr/bin/env lists PATH and HOME)
//! - BASH_PIPE: bash runs a pipeline of coreutils (seq | tac | head),
//!   arithmetic, command substitution through tr, and a here-document
//! - BASH_EXIT: bash -c 'exit 7' exits with 7, and `false` is 1
//! - EXEC_MAPS_FILE: exec maps a dynamic program's text from its file
//!   (Linux elf_map): /proc/self/maps shows an r-xp mapping of it

use crate::exec::busybox::{Prog, run_prog};
use crate::harness::fail_num;
use crate::helpers::{print, println};
use core::ffi::CStr;

const PATH: &CStr = c"PATH=/usr/bin:/bin";

fn prog(path: &'static CStr, argv0: &'static CStr) -> Prog {
    Prog {
        path,
        argv0,
        env_path: PATH,
    }
}

const BASH: Prog = Prog {
    path: c"/usr/bin/bash",
    argv0: c"bash",
    env_path: PATH,
};

pub fn run_tests() {
    hello();
    args_env();
    bash_pipe();
    bash_exit();
    maps_file();
}

fn maps_file() {
    let r = run_prog(
        prog(c"/usr/bin/cat", c"cat"),
        &[c"/proc/self/maps"],
        b"",
        10_000,
    );
    let ok = r.ok()
        && r.output()
            .split(|&c| c == b'\n')
            .any(|l| l.windows(6).any(|w| w == b" r-xp ") && l.ends_with(b"bin/cat"));
    report(b"EXEC_MAPS_FILE", ok, r.status, r.output());
}

fn report(name: &[u8], ok: bool, status: i32, out: &[u8]) {
    print(name);
    if ok {
        println(b":OK");
        return;
    }
    fail_num(b":FAIL status=", i64::from(status));
    print(b"  output: ");
    println(out);
}

fn hello() {
    let r = run_prog(prog(c"/usr/bin/echo", c"echo"), &[c"hello"], b"", 10_000);
    report(
        b"DYN_HELLO",
        r.ok() && r.output() == b"hello\n",
        r.status,
        r.output(),
    );
}

fn args_env() {
    let r = run_prog(prog(c"/usr/bin/env", c"env"), &[], b"", 10_000);
    let ok = r.ok() && r.has(b"PATH=/usr/bin:/bin\n") && r.has(b"HOME=/\n");
    report(b"DYN_ARGS_ENV", ok, r.status, r.output());
}

fn bash_pipe() {
    let script: &CStr = c"seq 100 | tac | head -1\n\
echo $(( 6 * 7 ))\n\
x=$(echo abc | tr a-c A-C); echo $x\n\
cat <<EOF\n\
here doc\n\
EOF\n";
    let r = run_prog(BASH, &[c"-c", script], b"", 20_000);
    let ok = r.ok() && r.output() == b"100\n42\nABC\nhere doc\n";
    report(b"BASH_PIPE", ok, r.status, r.output());
}

fn bash_exit() {
    let r = run_prog(BASH, &[c"-c", c"exit 7"], b"", 10_000);
    let f = run_prog(BASH, &[c"-c", c"false"], b"", 10_000);
    let exited = |s: i32| s & 0x7f == 0;
    let ok = exited(r.status)
        && (r.status >> 8) & 0xff == 7
        && exited(f.status)
        && (f.status >> 8) & 0xff == 1;
    report(b"BASH_EXIT", ok, r.status, f.output());
}
