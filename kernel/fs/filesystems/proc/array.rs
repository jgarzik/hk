//! /proc/<pid>/{status,stat,cmdline,environ} (Linux 6.8 fs/proc/array.c
//! proc_pid_status / do_task_stat, fs/proc/base.c proc_pid_cmdline_read
//! / environ_read)
//!
//! Pids are numbered in the pid namespace of the procfs read (Linux
//! proc_pid_ns): the task's and its leader's `Pid`s under TASKLIST,
//! which keeps them listed meanwhile; its parent, tracer, group and
//! session under RCU, as Linux reads them.
//!
//! Locking: the task's fields are copied under TASKLIST, which is
//! dropped before anything else is taken; then, one at a time and never
//! nested, the address space's mmap_lock (VM sizes, page counts and the
//! remote reads of cmdline/environ), the sighand action lock, the shared
//! pending set, `FsStruct.inner` (umask) and the descriptor table lock.

use crate::fs::seq_file::SeqBuf;
use crate::util::string::{cstr, until_nul};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::fs::KernelError;
use crate::fs::iov_iter::IovDest;
use crate::mm::{Mm, MmLayout, VmaMap};
use crate::mm::{PAGE_SHIFT, PAGE_SIZE, page_align_down};
use crate::ns::PidNamespace;
use crate::task::tasklist::{TASKLIST, TaskRef};
use crate::task::{Cred, ExitState, Pid, Task, TaskKind};

/// Display run/exit state for `/proc/<pid>/{stat,status}`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProcState {
    Running,
    Sleeping,
    Zombie,
}

/// Linux PF_KTHREAD / PF_EXITING (stat field 9)
const PF_EXITING: u64 = 0x0000_0004;
const PF_KTHREAD: u64 = 0x0020_0000;

/// What /proc reads of a task, copied under TASKLIST; the pids as the
/// reading procfs's namespace numbers them (0 if not visible there)
struct Snap {
    pid: Pid,
    tgid: Pid,
    ppid: Pid,
    pgid: Pid,
    sid: Pid,
    /// The leader's, its own, its group's and its session's struct pid,
    /// numbered in each namespace from the procfs's down to the task's
    /// own at print time (Linux task_state: NStgid, NSpid, NSpgid, NSsid
    /// from pid->numbers)
    pids: [Option<Arc<crate::task::pid::Pid>>; 4],
    comm: [u8; 16],
    state: ProcState,
    /// In a ptrace stop (Linux __TASK_TRACED; JOBCTL_TRACED under its
    /// siglock)
    traced: bool,
    /// In a group stop (Linux __TASK_STOPPED; JOBCTL_STOPPED)
    stopped: bool,
    cred: Cred,
    kthread: bool,
    exiting: bool,
    utime: u64,
    stime: u64,
    /// Reaped children's (Linux signal->cutime/cstime)
    cutime: u64,
    cstime: u64,
    start: u64,
    nvcsw: u64,
    nivcsw: u64,
    min_flt: u64,
    maj_flt: u64,
    nice: i32,
    policy: i32,
    rt_priority: i32,
    cpus: crate::util::cpumask::CpuSet,
    cpu: u32,
    exit_signal: i32,
    exit_code: i32,
    threads: u64,
    tracer: Pid,
    no_new_privs: bool,
    seccomp: u8,
    blocked: u64,
    pending: u64,
    /// The group's pending set (Linux task_sig: shared_pending)
    shared: u64,
    sighand: Option<Arc<crate::signal::SigHand>>,
    signal: Option<Arc<crate::signal::SignalStruct>>,
    fs: Option<Arc<crate::fs::FsStruct>>,
    files: Option<Arc<crate::task::fdtable::Files>>,
}

/// Copy task `pid` out of TASKLIST into the heap, its pids numbered
/// in `ns` (Linux task_state, do_task_stat with proc_pid_ns, which
/// print from the task itself: no copy on the stack)
fn snap(task: &Task, ns: &PidNamespace) -> Option<Box<Snap>> {
    // Allocated before the lock
    let b = crate::util::kalloc::try_box_uninit::<Snap>().ok()?;
    let table = TASKLIST.read();
    // Still listed: then its tid names it for this read hold
    let t = table.view(task)?;
    let pid = task.tid();
    let threads = table.threads(pid).count() as u64;
    let nr = |p: Option<&crate::task::pid::Pid>, n: &PidNamespace| p.map_or(0, |p| p.nr_ns(n));
    let me = t.thread_pid_ref();
    // A task the namespace cannot see is not shown there (Linux reaches
    // it only through a lookup in that namespace); then its levels from
    // `ns` down are the namespaces of its own chain
    me?.nr_in(ns)?;
    let leader = table.get(t.task.pid).and_then(|l| l.thread_pid_ref());
    // Group, session and parent read under RCU (Linux do_task_stat,
    // task_state: task_pgrp_nr_ns, task_session_nr_ns, pid_alive(p) ?
    // task_tgid_nr_ns(rcu_dereference(p->real_parent)) : 0)
    let g = crate::sync::rcu::read_lock();
    let (pg, se) = (t.task.pgrp_rcu(&g), t.task.session_rcu(&g));
    let ppid = t.task.parent(&g).map_or(0, |p| p.tgid_nr_ns(ns, &g));
    // Its tracer's thread, under RCU (Linux task_state: ptrace_parent,
    // task_pid_nr_ns)
    let tracer = t
        .task
        .tracer(&g)
        .map_or(0, |x| Pid::from(x.pid_nr_ns(ns, &g)));
    let pids = [leader, me, pg, se].map(|p| p.map(crate::task::pid::get_pid));
    // comm and the resources together, under task_lock
    let (comm, fs, files) = {
        let a = t.task.task_lock();
        (a.comm(), a.fs().cloned(), a.files().cloned())
    };
    let (blocked, pending, shared, traced, stopped) = crate::signal::proc_sig(&table, t.task);
    // The whole thread group's CPU time (Linux do_task_stat with whole:
    // thread_group_cputime_adjusted)
    let (utime, stime) = crate::task::sched::cputime::thread_group_cputime_adjusted(&table, pid);
    // One setting of the scheduling parameters (one load)
    let params = t.task.se.params();
    let s = Snap {
        pid: u64::from(nr(me, ns)),
        tgid: u64::from(nr(leader, ns)),
        ppid: u64::from(ppid),
        pgid: u64::from(nr(pg, ns)),
        sid: u64::from(nr(se, ns)),
        pids,
        comm,
        state: match t.exit_state() {
            ExitState::Zombie(_) => ProcState::Zombie,
            ExitState::Alive => {
                if t.task.se.state() != crate::task::sched::SleepState::Running as u8 {
                    ProcState::Sleeping
                } else {
                    ProcState::Running
                }
            }
        },
        traced,
        stopped,
        cred: t.cred(),
        kthread: matches!(t.task.kind, TaskKind::KernelThread),
        exiting: t.task.has_flag(crate::task::pf::EXITING),
        utime,
        stime,
        cutime: t.signal().map_or(0, |s| s.child_times(&table).0),
        cstime: t.signal().map_or(0, |s| s.child_times(&table).1),
        start: t.task.start_time(),
        nvcsw: t.task.nvcsw.load(core::sync::atomic::Ordering::Relaxed),
        nivcsw: t.task.nivcsw.load(core::sync::atomic::Ordering::Relaxed),
        min_flt: t.task.min_flt.load(core::sync::atomic::Ordering::Relaxed),
        maj_flt: t.task.maj_flt.load(core::sync::atomic::Ordering::Relaxed),
        nice: params.nice(),
        policy: params.policy(),
        rt_priority: i32::from(params.rt_priority()),
        cpus: t.task.cpus_mask.snapshot(),
        cpu: t.task.cpu.load(core::sync::atomic::Ordering::Relaxed),
        exit_signal: t.exit_signal().raw(),
        exit_code: t.exit_code(),
        threads,
        tracer,
        no_new_privs: t.task.no_new_privs(),
        seccomp: t.task.seccomp_mode(),
        blocked,
        pending,
        shared,
        sighand: t.sighand(),
        signal: t.signal().cloned(),
        fs,
        files,
    };
    Some(Box::write(b, s))
}

/// Linux task_state_array letter and name
fn state(s: &Snap) -> (char, &'static str) {
    match s.state {
        ProcState::Zombie => ('Z', "zombie"),
        _ if s.traced => ('t', "tracing stop"),
        _ if s.stopped => ('T', "stopped"),
        ProcState::Running => ('R', "running"),
        ProcState::Sleeping => ('S', "sleeping"),
    }
}

/// comm's raw bytes (Linux proc_task_name: not re-encoded), with '\n'
/// and '\\' escaped for status (seq_escape_str ESCAPE_SPACE |
/// ESCAPE_SPECIAL, "\n\\")
fn comm(s: &Snap, escape: bool) -> Vec<u8> {
    let mut out = Vec::new();
    for &b in until_nul(&s.comm) {
        match b {
            b'\n' if escape => out.extend_from_slice(b"\\n"),
            b'\\' if escape => out.extend_from_slice(b"\\\\"),
            _ => out.push(b),
        }
    }
    out
}

/// (ignored, caught) signals (Linux collect_sigign_sigcatch)
fn ign_cgt(s: &Snap) -> (u64, u64) {
    s.sighand.as_ref().map_or((0, 0), |h| h.ign_cgt())
}

/// Pending signals shared by the thread group
fn shd_pnd(s: &Snap) -> u64 {
    s.shared
}

/// The fd table's size (Linux max_fds)
fn fd_size(s: &Snap) -> u64 {
    s.files.as_ref().map_or(0, |f| f.lock().max_fds() as u64)
}

/// RLIMIT_RSS soft limit
fn rss_lim(s: &Snap) -> u64 {
    s.signal
        .as_ref()
        .and_then(|sig| sig.get_rlimit(crate::task::rlimit::RLIMIT_RSS))
        .map_or(crate::task::rlimit::RLIM_INFINITY, |r| r.rlim_cur)
}

/// Memory figures of an address space, in pages (Linux task_mem)
#[derive(Default)]
struct VmStat {
    total: u64,
    locked: u64,
    rss: u64,
    swap: u64,
    data: u64,
    stack: u64,
    text: u64,
    lib: u64,
    start_brk: u64,
    lay: MmLayout,
}

/// Walk the VMAs, mmap_lock held: sizes by kind (Linux data_vm =
/// private writable, stack_vm = grows-down, exec_vm split into the
/// image's text, start_code..end_code, and the rest), and the pages
/// mapped and swapped
fn vm_stat(mm: &Mm, m: &VmaMap) -> VmStat {
    let mut v = VmStat {
        locked: m.locked_vm(),
        start_brk: m.get_start_brk(),
        lay: m.args(),
        ..VmStat::default()
    };
    let mut exec = 0;
    for vma in m.iter() {
        let (vs, ve) = vma.range();
        let pages = (ve - vs) / PAGE_SIZE;
        let t = crate::mm::pgtable::PgTables::new(mm, m);
        let (rss, swap) = crate::mm::vma::memory::count_ptes(t, vs, ve);
        v.total += pages;
        v.rss += rss;
        v.swap += swap;
        if vma.is_growsdown() {
            v.stack += pages;
        } else if vma.is_writable() && !vma.is_shared() {
            v.data += pages;
        }
        if vma.is_executable() {
            exec += pages;
        }
    }
    let code = v.lay.end_code.next_multiple_of(PAGE_SIZE) - page_align_down(v.lay.start_code);
    v.text = (code / PAGE_SIZE).min(exec);
    v.lib = exec - v.text;
    v
}

/// The figures of task `tid`'s address space, if it has a live one
fn task_vm(t: &Task) -> Option<VmStat> {
    let mm = crate::mm::mmget_not_zero(&super::task_mm(t)?)?;
    let m = mm.mmap_read_killable().ok()?;
    Some(vm_stat(&mm, &m))
}

/// /proc/<pid>/status (Linux proc_pid_status), pids numbered in `ns`
pub fn gen_status(t: &TaskRef, ns: &PidNamespace) -> Vec<u8> {
    let Some(s) = snap(t, ns) else {
        return Vec::new();
    };
    crate::fs::seq_file::generate(|o| {
        let c = &s.cred;
        let (letter, name) = state(&s);
        let _ = o.write_bytes(b"Name:\t");
        let _ = o.write_bytes(&comm(&s, true));
        let _ = o.write_char('\n');
        if let Some(fs) = &s.fs {
            let _ = writeln!(o, "Umask:\t{:04o}", fs.get_umask());
        }
        let _ = writeln!(o, "State:\t{letter} ({name})");
        let _ = writeln!(o, "Tgid:\t{}\nNgid:\t0\nPid:\t{}", s.tgid, s.pid);
        let _ = writeln!(o, "PPid:\t{}\nTracerPid:\t{}", s.ppid, s.tracer);
        let _ = writeln!(o, "Uid:\t{}\t{}\t{}\t{}", c.uid, c.euid, c.suid, c.fsuid);
        let _ = writeln!(o, "Gid:\t{}\t{}\t{}\t{}", c.gid, c.egid, c.sgid, c.fsgid);
        let _ = write!(o, "FDSize:\t{}\nGroups:\t", fd_size(&s));
        // Linux: the groups space-separated, then a trailing space
        for (i, g) in c.groups.as_slice().iter().enumerate() {
            let _ = write!(o, "{}{g}", if i > 0 { " " } else { "" });
        }
        let _ = writeln!(o, " ");
        for (i, key) in ["NStgid:", "NSpid:", "NSpgid:", "NSsid:"]
            .iter()
            .enumerate()
        {
            let _ = write!(o, "{key}");
            let [leader, me, pg, se] = s.pids.each_ref().map(Option::as_deref);
            let nr = |p: Option<&crate::task::pid::Pid>, u: &crate::task::pid::UPid| {
                p.map_or(0, |p| p.nr_ns(&u.ns))
            };
            for u in me
                .map_or(&[][..], |p| p.numbers())
                .iter()
                .skip(ns.level as usize)
            {
                let id = [nr(leader, u), u.nr, nr(pg, u), nr(se, u)][i];
                let _ = write!(o, "\t{id}");
            }
            let _ = writeln!(o);
        }
        let _ = writeln!(o, "Kthread:\t{}", u8::from(s.kthread));
        if let Some(v) = task_vm(t) {
            status_mem(o, &v);
        }
        status_sig(o, &s);
        hex_line(o, "CapInh", c.cap_inheritable.0);
        hex_line(o, "CapPrm", c.cap_permitted.0);
        hex_line(o, "CapEff", c.cap_effective.0);
        hex_line(o, "CapBnd", c.cap_bset.0);
        hex_line(o, "CapAmb", c.cap_ambient.0);
        let _ = writeln!(o, "NoNewPrivs:\t{}", u8::from(s.no_new_privs));
        let _ = writeln!(o, "Seccomp:\t{}\nSeccomp_filters:\t0", s.seccomp);
        let _ = writeln!(o, "Speculation_Store_Bypass:\tunknown");
        let _ = writeln!(o, "SpeculationIndirectBranch:\tunknown");
        let n = crate::cpu::nr_cpu_ids();
        let cpus = s.cpus.and(&crate::util::cpumask::CpuSet::first(n));
        let _ = writeln!(o, "Cpus_allowed:\t{}", cpus.fmt_hex(n));
        let _ = writeln!(o, "Cpus_allowed_list:\t{}", cpus.fmt_list());
        let _ = writeln!(o, "Mems_allowed:\t1\nMems_allowed_list:\t0");
        let _ = writeln!(o, "voluntary_ctxt_switches:\t{}", s.nvcsw);
        let _ = writeln!(o, "nonvoluntary_ctxt_switches:\t{}", s.nivcsw);
    })
}

/// The Vm* lines (Linux task_mem; hk keeps no high-water marks, so
/// VmPeak/VmHWM are the current sizes)
fn status_mem(o: &mut SeqBuf, v: &VmStat) {
    // Printed one by one, as Linux task_mem: no table on the stack
    kb_line(o, "VmPeak", v.total);
    kb_line(o, "VmSize", v.total);
    kb_line(o, "VmLck", v.locked);
    kb_line(o, "VmPin", 0);
    kb_line(o, "VmHWM", v.rss);
    kb_line(o, "VmRSS", v.rss);
    kb_line(o, "RssAnon", v.rss);
    kb_line(o, "RssFile", 0);
    kb_line(o, "RssShmem", 0);
    kb_line(o, "VmData", v.data);
    kb_line(o, "VmStk", v.stack);
    kb_line(o, "VmExe", v.text);
    kb_line(o, "VmLib", v.lib);
    kb_line(o, "VmPTE", 0);
    kb_line(o, "VmSwap", v.swap);
    kb_line(o, "HugetlbPages", 0);
    let _ = writeln!(o, "CoreDumping:\t0\nTHP_enabled:\t1");
}

/// Threads, SigQ and the signal sets (Linux task_sig)
fn status_sig(o: &mut SeqBuf, s: &Snap) {
    let qlim = s
        .signal
        .as_ref()
        .and_then(|sig| sig.get_rlimit(crate::task::rlimit::RLIMIT_SIGPENDING))
        .map_or(0, |r| r.rlim_cur);
    // Signals queued for the task's user (Linux task_sig: its ucounts)
    let queued = s.cred.ucounts.get(crate::task::Ucount::Sigpending);
    let (ign, cgt) = ign_cgt(s);
    let _ = writeln!(o, "Threads:\t{}\nSigQ:\t{}/{}", s.threads, queued, qlim);
    hex_line(o, "SigPnd", s.pending);
    hex_line(o, "ShdPnd", shd_pnd(s));
    hex_line(o, "SigBlk", s.blocked);
    hex_line(o, "SigIgn", ign);
    hex_line(o, "SigCgt", cgt);
}

/// A `key:\t` line of `pages` in kB (Linux task_mem's SEQ_PUT_DEC)
fn kb_line(o: &mut SeqBuf, key: &str, pages: u64) {
    let _ = writeln!(o, "{key}:\t{:>8} kB", pages << (PAGE_SHIFT - 10));
}

/// A `key:\t` line of a 64-bit set in hex (Linux render_sigset_t,
/// render_cap_t)
fn hex_line(o: &mut SeqBuf, key: &str, v: u64) {
    let _ = writeln!(o, "{key}:\t{v:016x}");
}

/// /proc/<pid>/stat (Linux do_task_stat, whole thread group): all 52
/// fields; the address-space ones and exit_code only with ptrace-read
/// access, as in Linux
pub fn gen_stat(t: &TaskRef, ns: &PidNamespace) -> Vec<u8> {
    let Some(s) = snap(t, ns) else {
        return Vec::new();
    };
    // The access decision and the mm it covers, as one (Linux holds
    // exec_update_lock across do_task_stat)
    let guard = crate::signal::ExecUpdateRead::lock(t);
    let permitted = crate::task::ptrace::may_access_task(t, true);
    let v = task_vm(t);
    drop(guard);
    fmt_stat(&s, v.as_ref(), permitted, ign_cgt(&s), rss_lim(&s))
}

/// The /proc/<pid>/stat line from what `gen_stat` gathered: 52 fields
/// in Linux do_task_stat's order; without ptrace-read access the code,
/// stack and argument addresses read as 0 (start/end_code 1)
fn fmt_stat(
    s: &Snap,
    v: Option<&VmStat>,
    permitted: bool,
    (ign, cgt): (u64, u64),
    rlim: u64,
) -> Vec<u8> {
    let ticks = crate::time::ns_to_clock_t;
    let rt = s.policy == crate::task::SCHED_FIFO || s.policy == crate::task::SCHED_RR;
    let prio = if rt { -1 - s.rt_priority } else { 20 + s.nice };
    let flags = if s.kthread { PF_KTHREAD } else { 0 } | if s.exiting { PF_EXITING } else { 0 };
    let running = s.state == ProcState::Running;
    let wchan = u8::from(permitted && s.threads < 2 && !running);
    crate::fs::seq_file::generate(|o| {
        let _ = write!(o, "{} (", s.pid);
        let _ = o.write_bytes(&comm(s, false));
        let _ = write!(o, ") {} ", state(s).0);
        let _ = write!(o, "{} {} {} 0 -1 {} ", s.ppid, s.pgid, s.sid, flags);
        let _ = write!(o, "{} 0 {} 0 ", s.min_flt, s.maj_flt);
        let _ = write!(
            o,
            "{} {} {} {} ",
            ticks(s.utime),
            ticks(s.stime),
            ticks(s.cutime),
            ticks(s.cstime)
        );
        let _ = write!(o, "{} {} {} 0 {} ", prio, s.nice, s.threads, ticks(s.start));
        let (vsize, rss) = v.map_or((0, 0), |v| (v.total * PAGE_SIZE, v.rss));
        let _ = write!(o, "{vsize} {rss} {rlim} ");
        let code = |x: u64| if permitted { x } else { 1 };
        let (sc, ec, ss) = match v {
            Some(v) => (
                code(v.lay.start_code),
                code(v.lay.end_code),
                if permitted { v.lay.start_stack } else { 0 },
            ),
            None => (0, 0, 0),
        };
        let _ = write!(o, "{sc} {ec} {ss} 0 0 ");
        let low = |x: u64| x & 0x7fff_ffff;
        let _ = write!(
            o,
            "{} {} {} {} ",
            low(s.pending),
            low(s.blocked),
            low(ign),
            low(cgt)
        );
        let _ = write!(o, "{wchan} 0 0 {} {} ", s.exit_signal, s.cpu);
        let _ = write!(o, "{} {} 0 0 0", s.rt_priority, s.policy);
        match v {
            Some(v) if permitted => {
                let a = &v.lay;
                let _ = write!(
                    o,
                    " {} {} {} {} {} {} {}",
                    a.start_data,
                    a.end_data,
                    v.start_brk,
                    a.arg_start,
                    a.arg_end,
                    a.env_start,
                    a.env_end
                );
            }
            _ => {
                let _ = o.write_bytes(b" 0 0 0 0 0 0 0");
            }
        }
        let _ = writeln!(o, " {}", if permitted { s.exit_code } else { 0 });
    })
}

/// Bytes of `mm` at `addr` into `page` (Linux access_remote_vm): what
/// could be read, 0 for none
fn read_remote(mm: &Mm, addr: u64, page: &mut [u8]) -> usize {
    crate::mm::vma::remote::access_remote_vm_read(mm, addr, page, true).unwrap_or(0)
}

/// The window of an argument or environment read: `to`'s room, at most
/// what [start + pos, end) holds. exec bounds a string and the whole
/// area (MAX_ARG_STRLEN, a quarter of the stack limit), not this file.
fn window(start: u64, end: u64, pos: u64, to: &IovDest<'_>) -> usize {
    let left = end.saturating_sub(start).saturating_sub(pos);
    left.min(to.len() as u64) as usize
}

/// /proc/<pid>/cmdline at `pos` (Linux get_task_cmdline,
/// get_mm_cmdline): the argument strings, copied a page at a time into
/// the reader's window, short where the memory cannot be read; if the
/// program overwrote the final NUL of its arguments (setproctitle), its
/// title instead
pub fn read_cmdline(t: &TaskRef, to: &mut IovDest<'_>, pos: u64) -> Result<usize, KernelError> {
    let Some(mm) = super::task_mm(t).and_then(|m| crate::mm::mmget_not_zero(&m)) else {
        return Ok(0);
    };
    let a = mm.mmap_read_killable()?.args();
    // Not spawned far enough to have one
    if a.env_end == 0 || a.arg_start >= a.arg_end {
        return Ok(0);
    }
    // A title may run past the arguments, but only into an environment
    // that follows them
    let end = if a.env_start == a.arg_end && a.env_end >= a.env_start {
        a.env_end
    } else {
        a.arg_end
    };
    if window(a.arg_start, end, pos, to) == 0 {
        return Ok(0);
    }
    let mut last = [0u8; 1];
    if read_remote(&mm, a.arg_end - 1, &mut last) == 1 && last[0] != 0 {
        return read_proctitle(&mm, a.arg_start, to, pos);
    }
    let n = window(a.arg_start, a.arg_end, pos, to);
    let mut page = crate::util::kmem::try_vec(n.min(PAGE_SIZE as usize), 0u8)?;
    let mut done = 0;
    while done < n {
        let want = (n - done).min(PAGE_SIZE as usize);
        let got = read_remote(&mm, a.arg_start + pos + done as u64, &mut page[..want]);
        if got == 0 {
            break;
        }
        // EFAULT if the reader's buffer took nothing at all
        match to.copy_to(&page[..got]) {
            Ok(put) if put > 0 => done += put,
            Err(e) if done == 0 => return Err(e),
            _ => break,
        }
    }
    Ok(done)
}

/// Linux get_mm_proctitle: the first page of the argument area up to
/// and with its first NUL, from `pos`
fn read_proctitle(
    mm: &Mm,
    arg_start: u64,
    to: &mut IovDest<'_>,
    pos: u64,
) -> Result<usize, KernelError> {
    if pos >= PAGE_SIZE {
        return Ok(0);
    }
    let mut page = crate::util::kmem::try_vec(PAGE_SIZE as usize, 0u8)?;
    let got = read_remote(mm, arg_start, &mut page);
    let len = cstr(&page[..got]).map_or(got, |s| s.len() + 1);
    let pos = pos as usize;
    if len <= pos {
        return Ok(0);
    }
    to.copy_to(&page[pos..len])
}

/// /proc/<pid>/environ at `*pos` (Linux environ_read): the environment
/// strings of `mm`, the address space pinned at open, which checked
/// ptrace-read access; copied a page at a time. A page that cannot be
/// read ends the read with 0 and one the reader's buffer does not take
/// whole with EFAULT, the position past what was copied before.
pub fn read_environ(mm: &Mm, to: &mut IovDest<'_>, pos: &mut u64) -> Result<usize, KernelError> {
    let a = mm.mmap_read_killable()?.args();
    // Not spawned far enough to have one
    if a.env_end == 0 {
        return Ok(0);
    }
    let mut page = crate::util::kmem::try_vec((PAGE_SIZE as usize).min(to.len()), 0u8)?;
    let mut done = 0;
    loop {
        let want = window(a.env_start, a.env_end, *pos, to).min(PAGE_SIZE as usize);
        if want == 0 {
            return Ok(done);
        }
        let got = read_remote(mm, a.env_start + *pos, &mut page[..want]);
        if got == 0 {
            return Ok(0);
        }
        to.copy_to_full(&page[..got])?;
        done += got;
        *pos += got as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A test task (its Arc fields None); never dropped, so the host
    /// test does not link the drop paths of the signal and fd tables
    fn snap_of(comm: &[u8]) -> core::mem::ManuallyDrop<Snap> {
        let mut c = [0u8; 16];
        c[..comm.len()].copy_from_slice(comm);
        core::mem::ManuallyDrop::new(Snap {
            pid: 42,
            tgid: 42,
            ppid: 1,
            pgid: 40,
            sid: 30,
            pids: [None, None, None, None],
            comm: c,
            state: ProcState::Sleeping,
            traced: false,
            stopped: false,
            cred: Cred::root(),

            kthread: false,
            exiting: false,
            utime: 2_000_000_000,
            stime: 1_000_000_000,
            cutime: 0,
            cstime: 0,
            start: 5_000_000_000,
            nvcsw: 0,
            nivcsw: 0,
            min_flt: 7,
            maj_flt: 3,
            nice: 5,
            policy: 0,
            rt_priority: 0,
            cpus: crate::util::cpumask::CpuSet::new(),
            cpu: 2,
            exit_signal: 17,
            exit_code: 0,
            threads: 1,
            tracer: 0,
            no_new_privs: false,
            seccomp: 0,
            blocked: 1 << 1,
            pending: 0,
            shared: 0,
            sighand: None,
            signal: None,
            fs: None,
            files: None,
        })
    }

    /// The fields after the comm's closing ')', 1-based from field 3
    fn fields(line: &[u8]) -> Vec<&[u8]> {
        let close = line.iter().rposition(|&b| b == b')').unwrap();
        line[close + 2..]
            .strip_suffix(b"\n")
            .unwrap()
            .split(|&b| b == b' ')
            .collect()
    }

    /// 52 fields in Linux do_task_stat's order; a comm with spaces and
    /// parentheses stays one field, found by the last ')'
    #[test]
    fn stat_fields() {
        let s = snap_of(b"a) (b c");
        let mut v = VmStat {
            total: 10,
            rss: 4,
            ..VmStat::default()
        };
        v.lay.start_code = 0x40_0000;
        let line = fmt_stat(&s, Some(&v), true, (1 << 12, 1 << 14), 99);
        assert!(line.starts_with(b"42 (a) (b c) S "));
        let f = fields(&line);
        assert_eq!(f.len(), 52 - 2);
        let at = |n: usize| core::str::from_utf8(f[n - 3]).unwrap();
        assert_eq!((at(4), at(5), at(6)), ("1", "40", "30"));
        assert_eq!((at(10), at(12)), ("7", "3"));
        assert_eq!((at(14), at(15)), ("200", "100"));
        assert_eq!((at(18), at(19), at(20)), ("25", "5", "1"));
        assert_eq!(at(22), "500");
        assert_eq!((at(23), at(24), at(25)), ("40960", "4", "99"));
        assert_eq!(at(26), "4194304");
        assert_eq!((at(32), at(33), at(34)), ("2", "4096", "16384"));
        assert_eq!((at(38), at(39)), ("17", "2"));
        assert_eq!(at(52), "0");
    }

    /// Without ptrace-read access the code range reads as 1, the stack
    /// and argument addresses as 0 (Linux do_task_stat !permitted)
    #[test]
    fn stat_hides_addresses() {
        let mut v = VmStat::default();
        v.lay.start_code = 0x40_0000;
        v.lay.start_stack = 0x7fff_0000;
        v.lay.arg_start = 0x7fff_1000;
        let line = fmt_stat(&snap_of(b"x"), Some(&v), false, (0, 0), 0);
        let f = fields(&line);
        assert_eq!(f.len(), 50);
        let at = |n: usize| f[n - 3];
        assert_eq!((at(26), at(27), at(28)), (&b"1"[..], &b"1"[..], &b"0"[..]));
        assert!((45..=51).all(|n| at(n) == b"0"));
    }
}
