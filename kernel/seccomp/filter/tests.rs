use super::*;
use crate::bpf::classic::*;
use crate::seccomp::check::{Verdict, check_syscall};
use crate::seccomp::{
    AUDIT_ARCH_X86_64, SECCOMP_MODE_FILTER, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_TRAP,
};

fn stmt(code: u16, k: u32) -> Insn {
    Insn {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jmp(code: u16, k: u32, jt: u8, jf: u8) -> Insn {
    Insn { code, jt, jf, k }
}

fn data(nr: i32, arch: u32, a0: u64) -> SeccompData {
    SeccompData {
        nr,
        arch,
        instruction_pointer: 0x1000,
        args: [a0, 0, 0, 0, 0, 0],
    }
}

fn filter(p: &[Insn]) -> Arc<SeccompFilter> {
    SeccompFilter::new(p.to_vec(), None).unwrap()
}

fn run(p: &[Insn], d: &SeccompData) -> u32 {
    filter(p).run(d).0
}

const ERRNO5: u32 = SECCOMP_RET_ERRNO | 5;

/// libseccomp's prologue: the arch check (a constant >= 2^31)
#[test]
fn arch_prologue() {
    let p = [
        stmt(LD | W | ABS, 4),
        jmp(JMP | JEQ | K, AUDIT_ARCH_X86_64, 1, 0),
        stmt(RET | K, SECCOMP_RET_KILL_PROCESS),
        stmt(LD | W | ABS, 0),
        jmp(JMP | JEQ | K, 110, 0, 1),
        stmt(RET | K, ERRNO5),
        stmt(RET | K, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(run(&p, &data(110, AUDIT_ARCH_X86_64, 0)), ERRNO5);
    assert_eq!(run(&p, &data(39, AUDIT_ARCH_X86_64, 0)), SECCOMP_RET_ALLOW);
    assert_eq!(
        run(&p, &data(110, 0x4000_0003, 0)),
        SECCOMP_RET_KILL_PROCESS
    );
}

/// Unsigned 32-bit compares against constants with the high bit set
#[test]
fn high_constants() {
    let jge = |k: u32, a: u32| {
        let p = [
            stmt(LD | W | ABS, 16),
            jmp(JMP | JGE | K, k, 0, 1),
            stmt(RET | K, 1),
            stmt(RET | K, 2),
        ];
        run(&p, &data(0, 0, a as u64))
    };
    assert_eq!(jge(0x8000_0000, 0x8000_0000), 1);
    assert_eq!(jge(0x8000_0000, 0x7fff_ffff), 2);
    assert_eq!(jge(0xffff_ffff, 0xffff_ffff), 1);
    let p = [
        stmt(LD | W | ABS, 16),
        jmp(JMP | JGT | K, 0xffff_fffe, 0, 1),
        stmt(RET | K, 1),
        jmp(JMP | JSET | K, 0x8000_0000, 0, 1),
        stmt(RET | K, 3),
        stmt(RET | K, 4),
    ];
    assert_eq!(run(&p, &data(0, 0, 0xffff_ffff)), 1);
    assert_eq!(run(&p, &data(0, 0, 0x8000_0001)), 3);
    assert_eq!(run(&p, &data(0, 0, 1)), 4);
}

/// Jumps with jt = jf = 0 fall through without shifting later ones
#[test]
fn empty_jumps() {
    let p = [
        stmt(LD | W | ABS, 0),
        jmp(JMP | JEQ | K, 1, 0, 0),
        jmp(JMP | JEQ | K, 2, 0, 0),
        jmp(JMP | JGT | K, 3, 0, 0),
        jmp(JMP | JEQ | K, 7, 0, 1),
        stmt(RET | K, ERRNO5),
        stmt(RET | K, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(run(&p, &data(7, 0, 0)), ERRNO5);
    assert_eq!(run(&p, &data(1, 0, 0)), SECCOMP_RET_ALLOW);
}

/// Every scratch slot round-trips
#[test]
fn scratch() {
    let mut p = alloc::vec![];
    for i in 0..16 {
        p.push(stmt(LD | IMM, 100 + i));
        p.push(stmt(ST, i));
    }
    p.push(stmt(LDX | MEM, 3));
    p.push(stmt(LD | MEM, 15));
    p.push(stmt(ALU | ADD | X, 0));
    p.push(stmt(RET | A, 0));
    assert_eq!(run(&p, &data(0, 0, 0)), 103 + 115);
}

/// 32-bit unsigned division, a zero X ending the program with 0
#[test]
fn division() {
    let div = |k: u32, a: u64| {
        let p = [
            stmt(LD | W | ABS, 16),
            stmt(ALU | DIV | K, k),
            stmt(RET | A, 0),
        ];
        run(&p, &data(0, 0, a))
    };
    assert_eq!(div(0x8000_0000, 0xffff_ffff), 1);
    assert_eq!(div(0xffff_ffff, 0xffff_fffe), 0);
    let p = [
        stmt(LDX | IMM, 0),
        stmt(LD | IMM, 9),
        stmt(ALU | DIV | X, 0),
        stmt(RET | K, SECCOMP_RET_ALLOW),
    ];
    assert_eq!(run(&p, &data(0, 0, 0)), 0);
}

/// LEN is sizeof(seccomp_data); the high word of an argument loads
#[test]
fn len_and_high_word() {
    let p = [stmt(LD | W | LEN, 0), stmt(RET | A, 0)];
    assert_eq!(run(&p, &data(0, 0, 0)), 64);
    let p = [stmt(LD | W | ABS, 20), stmt(RET | A, 0)];
    assert_eq!(run(&p, &data(0, 0, 0x1234_5678_0000_0000)), 0x1234_5678);
}

/// What Linux seccomp_check_filter refuses
#[test]
fn rejects() {
    let ret = stmt(RET | K, 0);
    let bad = |f: Insn| SeccompFilter::new(alloc::vec![f, ret], None).is_err();
    assert!(bad(stmt(LD | H | ABS, 0)));
    assert!(bad(stmt(LD | B | ABS, 0)));
    assert!(bad(stmt(LD | W | IND, 0)));
    assert!(bad(stmt(LDX | B | MSH, 0)));
    assert!(bad(stmt(LD | W | ABS, 2)));
    assert!(bad(stmt(LD | W | ABS, 64)));
    assert!(bad(stmt(LD | W | ABS, SKF_AD_OFF as u32)));
    assert!(bad(stmt(ALU | MOD | K, 3)));
    assert!(bad(stmt(ALU | MOD | X, 0)));
    assert!(bad(stmt(ALU | DIV | K, 0)));
    assert!(SeccompFilter::new(alloc::vec![stmt(LD | IMM, 0), stmt(RET | X, 0)], None).is_err());
    assert!(SeccompFilter::new(alloc::vec![ret; BPF_MAXINSNS + 1], None).is_err());
}

/// The most restrictive action wins; on a tie the newest filter's
#[test]
fn chains() {
    let ret = |v: u32| filter(&[stmt(RET | K, v)]);
    let on = |f: &Arc<SeccompFilter>, v: u32| {
        SeccompFilter::new(alloc::vec![stmt(RET | K, v)], Some(f.clone())).unwrap()
    };
    let d = data(0, 0, 0);
    let kill = ret(SECCOMP_RET_KILL_PROCESS);
    assert_eq!(
        on(&kill, SECCOMP_RET_ALLOW).run(&d).0,
        SECCOMP_RET_KILL_PROCESS
    );
    let trap = ret(SECCOMP_RET_TRAP | 1);
    assert_eq!(on(&trap, SECCOMP_RET_ERRNO).run(&d).0, SECCOMP_RET_TRAP | 1);
    let e1 = ret(SECCOMP_RET_ERRNO | 1);
    assert_eq!(
        on(&e1, SECCOMP_RET_ERRNO | 2).run(&d).0,
        SECCOMP_RET_ERRNO | 2
    );
    assert_eq!(e1.depth(), 1);
    assert_eq!(on(&e1, SECCOMP_RET_ERRNO | 2).depth(), 2);

    // Winning-filter `log` flag: newest wins ties, stricter older wins.
    let p_err1 = SeccompFilter::prepare(vec![stmt(RET | K, SECCOMP_RET_ERRNO | 1)]).unwrap();
    let p_err2 = SeccompFilter::prepare(vec![stmt(RET | K, SECCOMP_RET_ERRNO | 2)]).unwrap();
    let p_allow = SeccompFilter::prepare(vec![stmt(RET | K, SECCOMP_RET_ALLOW)]).unwrap();
    let base = SeccompFilter::attach(&p_err1, None, true).unwrap();
    let tied = SeccompFilter::attach(&p_err2, Some(base.clone()), false).unwrap();
    assert_eq!(tied.run(&d), (SECCOMP_RET_ERRNO | 2, false));
    let looser = SeccompFilter::attach(&p_allow, Some(base), false).unwrap();
    assert_eq!(looser.run(&d), (SECCOMP_RET_ERRNO | 1, true));
}

/// Verdicts: ERRNO clamps to 4095, an unknown action kills the process
#[test]
fn verdicts() {
    let v = |r: u32| {
        let f = filter(&[stmt(RET | K, r)]);
        check_syscall(SECCOMP_MODE_FILTER, Some(&f), 0, 0, [0; 6])
    };
    assert_eq!(v(SECCOMP_RET_ERRNO | 0xffff), Verdict::Ret(-4095));
    assert_eq!(v(0x0001_0000), Verdict::KillProcess);
    assert_eq!(v(SECCOMP_RET_ALLOW), Verdict::Allow);
}

/// 4096-instruction filters (4100 converted) stack 7 deep
/// (MAX_INSNS_PER_PATH)
#[test]
fn path_limit() {
    let mut p = alloc::vec![stmt(LD | IMM, 0); BPF_MAXINSNS];
    p[BPF_MAXINSNS - 1] = stmt(RET | K, SECCOMP_RET_ALLOW);
    let mut f = None;
    for _ in 0..7 {
        f = Some(SeccompFilter::new(p.clone(), f).unwrap());
    }
    assert_eq!(
        SeccompFilter::new(p, f).unwrap_err(),
        KernelError::OutOfMemory
    );
}

/// A long chain drops without recursion (built directly: deeper
/// than the path limit allows, so a recursive drop would overflow)
#[test]
fn deep_drop() {
    let mut f = None;
    let empty = Arc::new(Vec::new());
    for i in 0..500_000u32 {
        f = Some(Arc::new(SeccompFilter {
            prog: Arc::clone(&empty),
            cache: [0; CACHE_NR / 64],
            log: false,
            depth: i + 1,
            prev: f,
        }));
    }
    drop(f);
}

/// The action cache: constant ALLOWs only, and as strict as the chain
#[test]
fn action_cache() {
    let arch = crate::seccomp::current_audit_arch();
    // ALLOW all but nr 39, which depends on an argument; nr 60 KILLs
    let p = [
        stmt(LD | W | ABS, 4),
        jmp(JMP | JEQ | K, arch, 1, 0),
        stmt(RET | K, SECCOMP_RET_KILL_PROCESS),
        stmt(LD | W | ABS, 0),
        jmp(JMP | JEQ | K, 39, 0, 3),
        stmt(LD | W | ABS, 16),
        jmp(JMP | JEQ | K, 0, 0, 2),
        stmt(RET | K, SECCOMP_RET_ALLOW),
        jmp(JMP | JEQ | K, 60, 0, 1),
        stmt(RET | K, SECCOMP_RET_KILL_PROCESS),
        stmt(RET | K, SECCOMP_RET_ALLOW),
    ];
    let f = filter(&p);
    assert!(f.cache_allows(0));
    assert!(f.cache_allows(511));
    assert!(!f.cache_allows(39));
    assert!(!f.cache_allows(60));
    assert!(!f.cache_allows(512));
    // A stacked filter that ERRNOs nr 1 removes it from the cache
    let q = [
        stmt(LD | W | ABS, 0),
        jmp(JMP | JEQ | K, 1, 0, 1),
        stmt(RET | K, ERRNO5),
        stmt(RET | K, SECCOMP_RET_ALLOW),
    ];
    let g = SeccompFilter::new(q.to_vec(), Some(f)).unwrap();
    assert!(!g.cache_allows(1) && !g.cache_allows(39) && g.cache_allows(2));
    // Anything else than nr/arch loads, AND, K jumps and RET K is
    // not cached
    let r = [stmt(LD | IMM, 0), stmt(RET | K, SECCOMP_RET_ALLOW)];
    assert!(!filter(&r).cache_allows(0));
    let r = [
        stmt(LD | W | ABS, 0),
        stmt(ALU | AND | K, 0xff),
        jmp(JMP | JEQ | K, 7, 0, 1),
        stmt(RET | K, ERRNO5),
        stmt(RET | K, SECCOMP_RET_ALLOW),
    ];
    let h = filter(&r);
    assert!(!h.cache_allows(7) && !h.cache_allows(263) && h.cache_allows(8));
    // A cached syscall skips the filters; others still run them
    let v = |f: &SeccompFilter, nr, a0| {
        check_syscall(SECCOMP_MODE_FILTER, Some(f), nr, 0, [a0, 0, 0, 0, 0, 0])
    };
    assert_eq!(v(&g, 39, 1), Verdict::KillProcess);
    assert_eq!(v(&g, 39, 0), Verdict::Allow);
    assert_eq!(v(&g, 2, 0), Verdict::Allow);
}

/// `SeccompFilterSlot` supports stacked install under `SigHand.siglock`,
/// ancestor checks (TSYNC), lock-free `borrow_current` across descendant
/// replacement, and clean detach on exit.
#[test]
fn seccomp_filter_slot_under_siglock() {
    use crate::signal::{SigGuard, SigHand};

    let sighand = SigHand::new();
    let slot = SeccompFilterSlot::none();

    let f1 = filter(&[stmt(RET | K, SECCOMP_RET_ALLOW)]);
    let f2 = SeccompFilter::new(vec![stmt(RET | K, SECCOMP_RET_ALLOW)], Some(f1.clone())).unwrap();

    assert!(slot.is_none());
    {
        let g = SigGuard::lock(&sighand);
        // SAFETY: `g` is the owning `SigHand`'s `siglock` in this test.
        let prev = unsafe { slot.replace_locked(f1.clone(), &g) };
        assert!(prev.is_none());
    }

    {
        let g = SigGuard::lock(&sighand);
        // SAFETY: `g` is the owning `SigHand`'s `siglock` in this test.
        let cur = unsafe { slot.borrow_locked(&g) };
        assert!(SeccompFilter::is_ancestor_of(cur, Some(&f2)));
        assert!(!SeccompFilter::is_ancestor_of(Some(&f2), cur));
    }

    // Lock-free borrow stays valid across descendant replacement (simulating
    // a concurrent sibling TSYNC while this thread runs `check_syscall`).
    // SAFETY: test simulates the owning thread before `take_locked`; `f2`
    // stacks on `f1` so `f1` remains strongly referenced.
    let borrowed = unsafe { slot.borrow_current() }.expect("f1 installed");
    let old = {
        let g = SigGuard::lock(&sighand);
        // SAFETY: `g` is the owning `SigHand`'s `siglock`, and `f2` stacks on `f1`.
        unsafe { slot.replace_locked(f2.clone(), &g) }
    };
    assert!(old.as_ref().is_some_and(|f| Arc::ptr_eq(f, &f1)));
    assert!(Arc::strong_count(&f1) >= 2);
    drop(old);
    assert_eq!(
        check_syscall(SECCOMP_MODE_FILTER, Some(borrowed), 0, 0, [0; 6]),
        Verdict::Allow
    );

    let detached = {
        let mut g = SigGuard::lock(&sighand);
        // SAFETY: `g` is the owning `SigHand`'s `siglock` and no
        // `borrow_current` remains live.
        unsafe { slot.take_locked(&mut g) }
    };
    assert!(slot.is_none());
    assert!(detached.as_ref().is_some_and(|f| Arc::ptr_eq(f, &f2)));
    assert!(SigGuard::lock(&sighand).len() == crate::signal::NSIG as usize);
    drop(detached);
}
