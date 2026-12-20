//! Verdict helpers shared by the boot test suites
//!
//! Each prints `NAME:OK`, or `NAME:FAIL` with what went wrong, on one
//! line; the gate counts the FAIL lines.

mod isolate;
pub use isolate::isolated;

use crate::helpers::{print, print_num, println};

/// A failed check: what was checked and the value seen
pub type R = Result<(), (&'static [u8], i64)>;

/// `Ok(())` if `ok`, else the failure `(what, got)`
pub fn check(what: &'static [u8], ok: bool, got: i64) -> R {
    if ok { Ok(()) } else { Err((what, got)) }
}

/// NAME:OK, or NAME:FAIL why got N
pub fn report_r(name: &[u8], r: R) {
    match r {
        Ok(()) => pass(name),
        Err((why, got)) => fail_got(name, why, got),
    }
}

fn fail_got(name: &[u8], why: &[u8], got: i64) {
    print(name);
    print(b":FAIL ");
    print(why);
    fail_num(b" got ", got);
}

/// NAME:OK, in one write(2) so a concurrent writer cannot split it
pub fn pass(name: &[u8]) {
    let mut line = [0u8; 128];
    let n = name.len();
    if n + 4 > line.len() {
        print(name);
        println(b":OK");
        return;
    }
    line[..n].copy_from_slice(name);
    line[n..n + 4].copy_from_slice(b":OK\n");
    print(&line[..n + 4]);
}

/// NAME:FAIL why N
pub fn fail_why(name: &[u8], why: &[u8], v: i64) {
    print(name);
    print(b":FAIL ");
    print(why);
    print(b" ");
    print_num(v);
    println(b"");
}

/// The FAIL line `msg` N (msg holds NAME:FAIL and the why)
pub fn fail_num(msg: &[u8], v: i64) {
    print(msg);
    print_num(v);
    println(b"");
}

/// NAME:OK if `ok`, else NAME:FAIL got N
pub fn verdict(name: &[u8], ok: bool, got: i64) {
    if ok {
        pass(name);
    } else {
        fail_why(name, b"got", got);
    }
}

/// NAME:OK if `ok`, else NAME:FAIL N
pub fn verdict_detail(name: &[u8], ok: bool, detail: i64) {
    if ok {
        pass(name);
    } else {
        print(name);
        fail_num(b":FAIL ", detail);
    }
}

/// NAME:OK for step 0, else NAME:FAIL step N
pub fn report_step(name: &[u8], step: i64) {
    if step == 0 {
        pass(name);
    } else {
        fail_why(name, b"step", step);
    }
}

/// NAME:OK for code 0, else NAME:FAIL N
pub fn report_code(name: &[u8], code: i64) {
    verdict_detail(name, code == 0, code);
}

/// Print NAME:OK or NAME:FAIL why value
pub struct T {
    name: &'static [u8],
    failed: bool,
}

impl T {
    pub fn new(name: &'static [u8]) -> Self {
        Self {
            name,
            failed: false,
        }
    }

    /// Record `got == want` (first failure is printed)
    pub fn eq(&mut self, why: &[u8], got: i64, want: i64) -> bool {
        self.ok(why, got == want, got)
    }

    /// Record a condition; prints `got` on the first failure
    pub fn ok(&mut self, why: &[u8], cond: bool, got: i64) -> bool {
        if !cond && !self.failed {
            self.failed = true;
            fail_got(self.name, why, got);
        }
        cond
    }

    /// Has a check failed?
    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn done(self) {
        if !self.failed {
            pass(self.name);
        }
    }
}

/// Check the raw wait status of a child expected to exit normally.
pub fn report_exit(name: &[u8], st: i32, want: i32) {
    if st & 0x7f == 0 && (st >> 8) & 0xff == want {
        pass(name);
    } else {
        fail_why(name, b"status", i64::from(st));
    }
}

/// A first-error accumulator leaves the reason empty on success.
pub fn report_error(name: &[u8], why: &[u8], detail: i64) {
    if why.is_empty() {
        pass(name);
    } else {
        fail_why(name, why, detail);
    }
}
