//! Phase 5 (J) reclaim, slab stability, and OOM differential tests.
//!
//! Runs identically on both `hk` and reference Linux:
//! - `RECLAIM_LRU_MEMINFO`: `/proc/meminfo` exposes `Active(anon)`,
//!   `Inactive(anon)`, `Active(file)`, `Inactive(file)`, `Active`, `Inactive`.
//! - `RECLAIM_SWAPPINESS`: `/proc/sys/vm/swappiness` reads/writes cleanly and
//!   rejects out-of-range values (> 200).
//! - `RECLAIM_KSWAPD`: `kswapd0` kernel thread is running in `/proc`.
//! - `SLAB_FORK_EXEC_1000`: 1000 fork+exec cycles of a dynamic binary
//!   (`/usr/bin/true`, falling back to `/bin/busybox true`) keep `Slab:` flat
//!   after warm-up.
//! - `OOM_PROC_SCORE`: `/proc/<pid>/oom_score` reads in `0..=1000` and drops
//!   to `0` when `oom_score_adj` is `-1000`.
//! - `OOM_CGROUP_SCORE_ADJ`: inside a 16 MiB `memory.max` cgroup, a child
//!   with `oom_score_adj = +500` is OOM-killed while a sibling with
//!   `oom_score_adj = -1000` survives; `memory.events` records `oom` and
//!   `oom_kill`.
//! - `OOM_CGROUP_BIGGEST`: inside a 16 MiB `memory.max` cgroup (equal
//!   `oom_score_adj = 0`), the large RSS child is OOM-killed while the small
//!   sibling survives, and `memory.current` drains back down after exit.
//! - `OOM_CGROUP_REMOTE_VICTIM`: inside a 32 MiB `memory.max` cgroup, a
//!   protected (`-1000`) task triggers OOM while a bystander (`0`) and a
//!   higher-score non-faulting sibling (`+500`) wait; the non-faulting `+500`
//!   sibling is killed while BOTH the faulting task and the bystander survive.
//! - `OOM_CGROUP_INHERITED_LIMIT`: a task placed in a child cgroup whose
//!   parent has `memory.max = 16 MiB` without `+memory` in `subtree_control`
//!   is still charged to the parent's effective memory css and OOM-killed.
//! - `OOM_CGROUP_LEADER_EXITED`: a process whose leader has exited
//!   (`pthread_exit`), leaving one thread that outgrows `memory.max`, is
//!   still found and OOM-killed.

use crate::harness::verdict_detail;
use crate::helpers::{host_mode, print, print_num, println, proc_kb, skip};
use crate::path::Path;
use crate::thread::Thread;
use core::ffi::CStr;
use hk_syscall::Space;
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, O_DIRECTORY, O_RDONLY, O_WRONLY, PROT_READ, PROT_WRITE, sys_close,
    sys_execve, sys_exit, sys_exit_group, sys_fork, sys_getdents64, sys_getpid, sys_mkdir,
    sys_mount, sys_open, sys_pipe2, sys_read, sys_rmdir, sys_wait4, sys_write,
};

use crate::helpers::PAGE;
const MIB: u64 = 1024 * 1024;
const SIGKILL: i32 = 9;

pub fn run_tests() {
    reclaim_lru_meminfo();
    reclaim_swappiness();
    reclaim_kswapd();
    slab_fork_exec_1000();
    oom_proc_score();
    oom_cgroup_tests();
}

fn read_small(path: &CStr, buf: &mut [u8]) -> isize {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return fd as isize;
    }
    let n = sys_read(fd as u64, &mut *buf);
    sys_close(fd as u64);
    n as isize
}

fn write_small(path: &CStr, data: &[u8]) -> i64 {
    let fd = sys_open(path, O_WRONLY, 0);
    if fd < 0 {
        return fd;
    }
    let n = sys_write(fd as u64, data);
    sys_close(fd as u64);
    n
}

fn parse_i64(s: &[u8]) -> Option<i64> {
    let mut i = 0;
    while i < s.len() && (s[i] == b' ' || s[i] == b'\t' || s[i] == b'\n') {
        i += 1;
    }
    if i >= s.len() {
        return None;
    }
    let neg = if s[i] == b'-' {
        i += 1;
        true
    } else {
        false
    };
    let start = i;
    let mut v = 0i64;
    while i < s.len() && s[i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add(i64::from(s[i] - b'0'));
        i += 1;
    }
    if i == start {
        return None;
    }
    Some(if neg { -v } else { v })
}

fn parse_event_field(buf: &[u8], key: &[u8]) -> Option<i64> {
    for line in buf.split(|&b| b == b'\n') {
        if line.starts_with(key) && line.get(key.len()) == Some(&b' ') {
            return parse_i64(&line[key.len() + 1..]);
        }
    }
    None
}

fn fmt_u64(mut n: u64, out: &mut [u8; 24]) -> &[u8] {
    if n == 0 {
        out[23] = b'0';
        return &out[23..24];
    }
    let mut i = 24;
    while n > 0 {
        i -= 1;
        out[i] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    &out[i..24]
}

fn pid_path(pid: i64, suffix: &[u8]) -> Path {
    Path::new().with(b"/proc/").with(pid).with(suffix)
}

use crate::helpers::sleep_ms;

fn reclaim_lru_meminfo() {
    let a = proc_kb(c"/proc/meminfo", b"Active:");
    let i = proc_kb(c"/proc/meminfo", b"Inactive:");
    let aa = proc_kb(c"/proc/meminfo", b"Active(anon):");
    let ia = proc_kb(c"/proc/meminfo", b"Inactive(anon):");
    let af = proc_kb(c"/proc/meminfo", b"Active(file):");
    let if_ = proc_kb(c"/proc/meminfo", b"Inactive(file):");
    let ok = a >= 0 && i >= 0 && aa >= 0 && ia >= 0 && af >= 0 && if_ >= 0;
    verdict_detail(b"RECLAIM_LRU_MEMINFO", ok, a + i);
}

fn reclaim_swappiness() {
    let path = c"/proc/sys/vm/swappiness";
    let mut buf = [0u8; 32];
    let n = read_small(path, &mut buf);
    let orig = if n > 0 {
        parse_i64(&buf[..n as usize]).unwrap_or(-1)
    } else {
        -1
    };
    if !(0..=200).contains(&orig) {
        verdict_detail(b"RECLAIM_SWAPPINESS", false, orig);
        return;
    }
    let w1 = write_small(path, b"100\n");
    let n2 = read_small(path, &mut buf);
    let v2 = if n2 > 0 {
        parse_i64(&buf[..n2 as usize]).unwrap_or(-1)
    } else {
        -1
    };
    let bad = write_small(path, b"201\n");
    // Restore original value
    let mut tmp = [0u8; 24];
    let orig_s = fmt_u64(orig as u64, &mut tmp);
    let mut restore = [0u8; 26];
    restore[..orig_s.len()].copy_from_slice(orig_s);
    restore[orig_s.len()] = b'\n';
    let _ = write_small(path, &restore[..orig_s.len() + 1]);

    let ok = w1 > 0 && v2 == 100 && bad < 0;
    verdict_detail(b"RECLAIM_SWAPPINESS", ok, v2 * 1000 + bad);
}

fn reclaim_kswapd() {
    let fd = sys_open(c"/proc", O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        verdict_detail(b"RECLAIM_KSWAPD", false, fd);
        return;
    }
    let mut found = false;
    let mut dbuf = [0u8; 4096];
    loop {
        let n = sys_getdents64(fd as u64, &mut dbuf);
        if n <= 0 {
            break;
        }
        let mut off = 0usize;
        while off + 19 <= n as usize {
            let reclen = u16::from_ne_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
            if reclen == 0 || off + reclen > n as usize {
                break;
            }
            let name_start = off + 19;
            let mut name_end = name_start;
            while name_end < off + reclen && dbuf[name_end] != 0 {
                name_end += 1;
            }
            let name = &dbuf[name_start..name_end];
            if !name.is_empty()
                && name.iter().all(|b| b.is_ascii_digit())
                && let Some(pid) = parse_i64(name)
            {
                let mut cbuf = [0u8; 32];
                let cn = read_small(&pid_path(pid, b"/comm"), &mut cbuf);
                if cn > 0 {
                    let comm = &cbuf[..cn as usize];
                    if comm == b"kswapd0\n" || comm == b"kswapd0" {
                        found = true;
                        break;
                    }
                }
            }
            off += reclen;
        }
        if found {
            break;
        }
    }
    sys_close(fd as u64);
    verdict_detail(b"RECLAIM_KSWAPD", found, i64::from(found));
}

fn exec_one(path: &CStr, arg1: Option<&CStr>) -> bool {
    let pid = sys_fork();
    if pid == 0 {
        let argv = [path, arg1.unwrap_or_default()];
        sys_execve(path, &argv[..1 + usize::from(arg1.is_some())], &[]);
        sys_exit(127);
    }
    if pid < 0 {
        return false;
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None) == pid && st == 0
}

fn slab_fork_exec_1000() {
    // Prefer dynamic glibc /usr/bin/true (roadmap target); fall back to busybox
    let (bin, arg1) = {
        let fd = sys_open(c"/usr/bin/true", O_RDONLY, 0);
        if fd >= 0 {
            sys_close(fd as u64);
            (c"/usr/bin/true", None)
        } else {
            (c"/bin/busybox", Some(c"true"))
        }
    };

    // Warm up caches (dcache, slab magazines, ld.so page cache)
    for i in 0..50 {
        if !exec_one(bin, arg1) {
            verdict_detail(b"SLAB_FORK_EXEC_1000", false, -(i + 1));
            return;
        }
    }
    sleep_ms(100);
    let slab_before = proc_kb(c"/proc/meminfo", b"Slab:");

    let iters = if host_mode() { 200 } else { 1000 };
    for i in 0..iters {
        if !exec_one(bin, arg1) {
            verdict_detail(b"SLAB_FORK_EXEC_1000", false, -(1000 + i));
            return;
        }
    }
    sleep_ms(150);
    let slab_after = proc_kb(c"/proc/meminfo", b"Slab:");
    let growth = slab_after - slab_before;
    print(b"SLAB_FORK_EXEC_1000: Slab before=");
    print_num(slab_before);
    print(b" kB after=");
    print_num(slab_after);
    print(b" kB delta=");
    print_num(growth);
    println(b" kB");
    // Must stay flat: allow <= 2048 kB jitter across 1000 dynamic fork+execs
    let ok = slab_before >= 0 && slab_after >= 0 && growth <= 2048;
    verdict_detail(b"SLAB_FORK_EXEC_1000", ok, growth);
}

fn oom_proc_score() {
    let mut buf = [0u8; 32];
    let n = read_small(c"/proc/self/oom_score", &mut buf);
    let self_score = if n > 0 {
        parse_i64(&buf[..n as usize]).unwrap_or(-1)
    } else {
        -1
    };
    let mut ok = (0..=1000).contains(&self_score);

    // Spawn a child: first verify default oom_score matches Linux 6.x formula
    // (~666 for adj=0, small RSS), then set -1000 and verify it drops to 0.
    let mut p_ready = [0i32; 2];
    let mut p_go = [0i32; 2];
    if sys_pipe2(&mut p_ready, 0) != 0 || sys_pipe2(&mut p_go, 0) != 0 {
        verdict_detail(b"OOM_PROC_SCORE", false, -1);
        return;
    }
    let pid = sys_fork();
    if pid == 0 {
        sys_close(p_ready[0] as u64);
        sys_close(p_go[1] as u64);
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b);
        let mut g = 0u8;
        sys_read(p_go[0] as u64, &mut g);
        let _ = write_small(c"/proc/self/oom_score_adj", b"-1000\n");
        sys_write(p_ready[1] as u64, &b);
        sys_read(p_go[0] as u64, &mut g);
        sys_exit(0);
    }
    sys_close(p_ready[1] as u64);
    sys_close(p_go[0] as u64);
    let mut b = 0u8;
    sys_read(p_ready[0] as u64, &mut b);

    let path = pid_path(pid, b"/oom_score");
    let cn0 = read_small(&path, &mut buf);
    let default_score = if cn0 > 0 {
        parse_i64(&buf[..cn0 as usize]).unwrap_or(-1)
    } else {
        -1
    };
    ok = ok && (600..=1333).contains(&default_score);

    let g = 1u8;
    sys_write(p_go[1] as u64, &g);
    sys_read(p_ready[0] as u64, &mut b);

    let cn = read_small(&path, &mut buf);
    let child_score = if cn > 0 {
        parse_i64(&buf[..cn as usize]).unwrap_or(-1)
    } else {
        -1
    };
    ok = ok && child_score == 0;

    sys_write(p_go[1] as u64, &g);
    sys_close(p_ready[0] as u64);
    sys_close(p_go[1] as u64);
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);

    verdict_detail(b"OOM_PROC_SCORE", ok, default_score * 10000 + child_score);
}

fn fault_anon(vm: &mut Space, bytes: u64) -> bool {
    let p = vm.mmap(
        0,
        bytes,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    if p < 0 {
        return false;
    }
    let mut off = 0u64;
    while off < bytes {
        vm.put::<u8>(p as u64 + off, 0x5A);
        off += PAGE;
    }
    true
}

fn write_pid_to_procs(procs_path: &CStr, pid: i64) -> bool {
    let mut tmp = [0u8; 24];
    let s = fmt_u64(pid as u64, &mut tmp);
    let mut line = [0u8; 26];
    line[..s.len()].copy_from_slice(s);
    line[s.len()] = b'\n';
    write_small(procs_path, &line[..s.len() + 1]) > 0
}

fn oom_cgroup_tests() {
    // Ensure cgroup2 is mounted at /sys/fs/cgroup (RECLAIM_OOM runs before CGROUP)
    let mut rc = write_small(c"/sys/fs/cgroup/cgroup.subtree_control", b"+memory\n");
    if rc < 0 {
        let _ = sys_mkdir(c"/sys", 0o755);
        let _ = sys_mkdir(c"/sys/fs", 0o755);
        let _ = sys_mkdir(c"/sys/fs/cgroup", 0o755);
        let _ = sys_mount(
            Some(c"cgroup2"),
            c"/sys/fs/cgroup",
            Some(c"cgroup2"),
            0,
            None,
        );
        rc = write_small(c"/sys/fs/cgroup/cgroup.subtree_control", b"+memory\n");
    }
    if rc < 0 {
        skip(
            b"OOM_CGROUP_SCORE_ADJ",
            b"cgroup v2 memory controller not available",
        );
        skip(
            b"OOM_CGROUP_BIGGEST",
            b"cgroup v2 memory controller not available",
        );
        skip(
            b"OOM_CGROUP_REMOTE_VICTIM",
            b"cgroup v2 memory controller not available",
        );
        skip(
            b"OOM_CGROUP_INHERITED_LIMIT",
            b"cgroup v2 memory controller not available",
        );
        skip(
            b"OOM_CGROUP_LEADER_EXITED",
            b"cgroup v2 memory controller not available",
        );
        return;
    }

    oom_cgroup_score_adj();
    memcg_exec_charge();
    oom_cgroup_biggest();
    oom_cgroup_remote_victim();
    oom_cgroup_inherited_limit();
    oom_cgroup_leader_exited();
}

fn oom_cgroup_score_adj() {
    let mut vm = Space::new();
    let cg = c"/sys/fs/cgroup/hk_oom_adj";
    let procs = c"/sys/fs/cgroup/hk_oom_adj/cgroup.procs";
    let max_f = c"/sys/fs/cgroup/hk_oom_adj/memory.max";
    let swap_max_f = c"/sys/fs/cgroup/hk_oom_adj/memory.swap.max";
    let events_f = c"/sys/fs/cgroup/hk_oom_adj/memory.events";

    let _ = sys_rmdir(cg);
    if sys_mkdir(cg, 0o755) != 0 {
        verdict_detail(b"OOM_CGROUP_SCORE_ADJ", false, -1);
        return;
    }
    if write_small(max_f, b"16777216\n") <= 0 {
        let _ = sys_rmdir(cg);
        verdict_detail(b"OOM_CGROUP_SCORE_ADJ", false, -2);
        return;
    }
    // Disable swap inside cgroup on Linux so OOM fires deterministically even if swap exists
    let _ = write_small(swap_max_f, b"0\n");

    let mut p_ready = [0i32; 2];
    let mut p_done = [0i32; 2];
    if sys_pipe2(&mut p_ready, 0) != 0 || sys_pipe2(&mut p_done, 0) != 0 {
        let _ = sys_rmdir(cg);
        verdict_detail(b"OOM_CGROUP_SCORE_ADJ", false, -3);
        return;
    }

    // Child A (protected): oom_score_adj = -1000, touches 8 MiB, waits
    let pid_prot = sys_fork();
    if pid_prot == 0 {
        sys_close(p_ready[0] as u64);
        sys_close(p_done[1] as u64);
        if !write_pid_to_procs(procs, sys_getpid()) {
            sys_exit(11);
        }
        if write_small(c"/proc/self/oom_score_adj", b"-1000\n") <= 0 {
            sys_exit(12);
        }
        if !fault_anon(&mut vm, 8 * MIB) {
            sys_exit(13);
        }
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b);
        let mut g = 0u8;
        sys_read(p_done[0] as u64, &mut g);
        sys_exit(0);
    }

    let mut r = 0u8;
    sys_read(p_ready[0] as u64, &mut r);

    // Child B (victim): oom_score_adj = +500, tries to touch 14 MiB (> 16 MiB total)
    let pid_vic = sys_fork();
    if pid_vic == 0 {
        sys_close(p_ready[0] as u64);
        sys_close(p_ready[1] as u64);
        sys_close(p_done[0] as u64);
        sys_close(p_done[1] as u64);
        if !write_pid_to_procs(procs, sys_getpid()) {
            sys_exit(21);
        }
        let _ = write_small(c"/proc/self/oom_score_adj", b"500\n");
        let _ = fault_anon(&mut vm, 14 * MIB);
        sys_exit(22);
    }

    let mut st_vic = 0i32;
    sys_wait4(pid_vic, Some(&mut st_vic), 0, None);

    // Release protected child
    let g = 1u8;
    sys_write(p_done[1] as u64, &g);
    sys_close(p_ready[0] as u64);
    sys_close(p_ready[1] as u64);
    sys_close(p_done[0] as u64);
    sys_close(p_done[1] as u64);

    let mut st_prot = 0i32;
    sys_wait4(pid_prot, Some(&mut st_prot), 0, None);

    let mut evbuf = [0u8; 256];
    let en = read_small(events_f, &mut evbuf);
    let (oom, oom_kill) = if en > 0 {
        let s = &evbuf[..en as usize];
        (
            parse_event_field(s, b"oom").unwrap_or(-1),
            parse_event_field(s, b"oom_kill").unwrap_or(-1),
        )
    } else {
        (-1, -1)
    };

    let _ = sys_rmdir(cg);

    let vic_killed = (st_vic & 0x7f) == SIGKILL;
    let prot_ok = st_prot == 0;
    let ev_ok = oom >= 1 && oom_kill >= 1;
    let ok = vic_killed && prot_ok && ev_ok;
    verdict_detail(
        b"OOM_CGROUP_SCORE_ADJ",
        ok,
        i64::from(st_vic) * 10000 + i64::from(st_prot) * 100 + oom_kill,
    );
}

/// The pages execve builds for the new image are charged like any
/// other user page (Linux: they come by the fault path, charged to the
/// new mm's owner): a process that joined a cgroup and then called
/// execve has no anonymous memory that memory.current leaves out
fn memcg_exec_charge() {
    const NAME: &[u8] = b"MEMCG_EXEC_CHARGE";
    let cg = c"/sys/fs/cgroup/hk_exec_chg";
    let procs = c"/sys/fs/cgroup/hk_exec_chg/cgroup.procs";
    let cur_f = c"/sys/fs/cgroup/hk_exec_chg/memory.current";
    let _ = sys_rmdir(cg);
    let mut p = [0i32; 2];
    if sys_mkdir(cg, 0o755) != 0 || sys_pipe2(&mut p, 0) != 0 {
        let _ = sys_rmdir(cg);
        verdict_detail(NAME, false, -1);
        return;
    }
    let pid = sys_fork();
    if pid == 0 {
        // `boot_tester2 sleep` writes a byte to fd 3 and waits
        if p[1] != 3 && hk_syscall::sys_dup3(p[1], 3, 0) != 3 {
            sys_exit(30);
        }
        if !write_pid_to_procs(procs, sys_getpid()) {
            sys_exit(31);
        }
        sys_execve(c"/bin/boot_tester2", &[c"boot_tester2", c"sleep"], &[]);
        sys_exit(32);
    }
    sys_close(p[1] as u64);
    let mut r = 0u8;
    let n = sys_read(p[0] as u64, &mut r);
    sys_close(p[0] as u64);
    let status: Path = Path::new().with(b"/proc/").with(pid).with(b"/status");
    let rss = proc_kb(&status, b"RssAnon:");
    let mut cbuf = [0u8; 32];
    let cn = read_small(cur_f, &mut cbuf);
    let cur = if cn > 0 {
        parse_i64(&cbuf[..cn as usize]).unwrap_or(-1)
    } else {
        -1
    };
    hk_syscall::sys_kill(pid, SIGKILL as u32);
    sys_wait4(pid, None, 0, None);
    sleep_ms(50);
    let _ = sys_rmdir(cg);
    verdict_detail(
        NAME,
        n == 1 && rss > 0 && cur >= rss * 1024,
        cur / 1024 - rss,
    );
}

fn oom_cgroup_biggest() {
    let mut vm = Space::new();
    let cg = c"/sys/fs/cgroup/hk_oom_big";
    let procs = c"/sys/fs/cgroup/hk_oom_big/cgroup.procs";
    let max_f = c"/sys/fs/cgroup/hk_oom_big/memory.max";
    let swap_max_f = c"/sys/fs/cgroup/hk_oom_big/memory.swap.max";
    let cur_f = c"/sys/fs/cgroup/hk_oom_big/memory.current";

    let _ = sys_rmdir(cg);
    if sys_mkdir(cg, 0o755) != 0 {
        verdict_detail(b"OOM_CGROUP_BIGGEST", false, -1);
        return;
    }
    if write_small(max_f, b"16777216\n") <= 0 {
        let _ = sys_rmdir(cg);
        verdict_detail(b"OOM_CGROUP_BIGGEST", false, -2);
        return;
    }
    let _ = write_small(swap_max_f, b"0\n");

    let mut p_ready = [0i32; 2];
    let mut p_done = [0i32; 2];
    if sys_pipe2(&mut p_ready, 0) != 0 || sys_pipe2(&mut p_done, 0) != 0 {
        let _ = sys_rmdir(cg);
        verdict_detail(b"OOM_CGROUP_BIGGEST", false, -3);
        return;
    }

    // Child A (small): touches 2 MiB, waits
    let pid_small = sys_fork();
    if pid_small == 0 {
        sys_close(p_ready[0] as u64);
        sys_close(p_done[1] as u64);
        if !write_pid_to_procs(procs, sys_getpid()) {
            sys_exit(31);
        }
        if !fault_anon(&mut vm, 2 * MIB) {
            sys_exit(32);
        }
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b);
        let mut g = 0u8;
        sys_read(p_done[0] as u64, &mut g);
        sys_exit(0);
    }

    let mut r = 0u8;
    sys_read(p_ready[0] as u64, &mut r);

    // Child B (big): touches 18 MiB -> must be selected over the 2 MiB child
    let pid_big = sys_fork();
    if pid_big == 0 {
        sys_close(p_ready[0] as u64);
        sys_close(p_ready[1] as u64);
        sys_close(p_done[0] as u64);
        sys_close(p_done[1] as u64);
        if !write_pid_to_procs(procs, sys_getpid()) {
            sys_exit(41);
        }
        let _ = fault_anon(&mut vm, 18 * MIB);
        sys_exit(42);
    }

    let mut st_big = 0i32;
    sys_wait4(pid_big, Some(&mut st_big), 0, None);

    let g = 1u8;
    sys_write(p_done[1] as u64, &g);
    sys_close(p_ready[0] as u64);
    sys_close(p_ready[1] as u64);
    sys_close(p_done[0] as u64);
    sys_close(p_done[1] as u64);

    let mut st_small = 0i32;
    sys_wait4(pid_small, Some(&mut st_small), 0, None);

    // Wait briefly for exited pages to uncharge
    sleep_ms(50);
    let mut cbuf = [0u8; 32];
    let cn = read_small(cur_f, &mut cbuf);
    let cur_after = if cn > 0 {
        parse_i64(&cbuf[..cn as usize]).unwrap_or(-1)
    } else {
        -1
    };

    let _ = sys_rmdir(cg);

    let big_killed = (st_big & 0x7f) == SIGKILL;
    let small_ok = st_small == 0;
    let drained = cur_after >= 0 && (cur_after as u64) < MIB;
    let ok = big_killed && small_ok && drained;
    verdict_detail(
        b"OOM_CGROUP_BIGGEST",
        ok,
        i64::from(st_big) * 10000 + i64::from(st_small) * 100 + (cur_after / 4096),
    );
}

fn oom_cgroup_remote_victim() {
    let mut vm = Space::new();
    let cg = c"/sys/fs/cgroup/hk_oom_rem";
    let procs = c"/sys/fs/cgroup/hk_oom_rem/cgroup.procs";
    let max_f = c"/sys/fs/cgroup/hk_oom_rem/memory.max";
    let swap_max_f = c"/sys/fs/cgroup/hk_oom_rem/memory.swap.max";

    let _ = sys_rmdir(cg);
    if sys_mkdir(cg, 0o755) != 0 {
        verdict_detail(b"OOM_CGROUP_REMOTE_VICTIM", false, -1);
        return;
    }
    if write_small(max_f, b"33554432\n") <= 0 {
        let _ = sys_rmdir(cg);
        verdict_detail(b"OOM_CGROUP_REMOTE_VICTIM", false, -2);
        return;
    }
    let _ = write_small(swap_max_f, b"0\n");

    let mut p_ready = [0i32; 2];
    let mut p_go = [0i32; 2];
    let mut p_done = [0i32; 2];
    if sys_pipe2(&mut p_ready, 0) != 0
        || sys_pipe2(&mut p_go, 0) != 0
        || sys_pipe2(&mut p_done, 0) != 0
    {
        let _ = sys_rmdir(cg);
        verdict_detail(b"OOM_CGROUP_REMOTE_VICTIM", false, -3);
        return;
    }

    // Child A (faulting, protected -1000): 11 MiB initially, then faults up to
    // 4 MiB past 32 MiB to trigger OOM on Child C (+500)
    let pid_faulter = sys_fork();
    if pid_faulter == 0 {
        sys_close(p_ready[0] as u64);
        sys_close(p_go[1] as u64);
        sys_close(p_done[0] as u64);
        sys_close(p_done[1] as u64);
        if !write_pid_to_procs(procs, sys_getpid()) {
            sys_exit(51);
        }
        if write_small(c"/proc/self/oom_score_adj", b"-1000\n") <= 0 {
            sys_exit(52);
        }
        if !fault_anon(&mut vm, 11 * MIB) {
            sys_exit(53);
        }
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b);
        let mut g = 0u8;
        sys_read(p_go[0] as u64, &mut g);
        if !fault_anon(&mut vm, 4 * MIB) {
            sys_exit(54);
        }
        sys_exit(0);
    }

    // Child B (bystander, adj 0): 2 MiB, sleeps until done
    let pid_bystander = sys_fork();
    if pid_bystander == 0 {
        sys_close(p_ready[0] as u64);
        sys_close(p_go[0] as u64);
        sys_close(p_go[1] as u64);
        sys_close(p_done[1] as u64);
        if !write_pid_to_procs(procs, sys_getpid()) {
            sys_exit(61);
        }
        if !fault_anon(&mut vm, 2 * MIB) {
            sys_exit(62);
        }
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b);
        let mut g = 0u8;
        sys_read(p_done[0] as u64, &mut g);
        sys_exit(0);
    }

    // Child C (non-faulting victim, adj +500): 16 MiB, sleeps until killed
    let pid_victim = sys_fork();
    if pid_victim == 0 {
        sys_close(p_ready[0] as u64);
        sys_close(p_go[0] as u64);
        sys_close(p_go[1] as u64);
        sys_close(p_done[1] as u64);
        if !write_pid_to_procs(procs, sys_getpid()) {
            sys_exit(71);
        }
        if write_small(c"/proc/self/oom_score_adj", b"500\n") <= 0 {
            sys_exit(72);
        }
        if !fault_anon(&mut vm, 16 * MIB) {
            sys_exit(73);
        }
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b);
        let mut g = 0u8;
        sys_read(p_done[0] as u64, &mut g);
        sys_exit(74);
    }

    sys_close(p_ready[1] as u64);
    sys_close(p_go[0] as u64);
    sys_close(p_done[0] as u64);

    // Wait for all 3 children to be mapped (11 + 2 + 16 = 29 MiB < 32 MiB)
    for _ in 0..3 {
        let mut r = 0u8;
        sys_read(p_ready[0] as u64, &mut r);
    }
    sys_close(p_ready[0] as u64);

    // Release faulter (+4 MiB -> 33 MiB > 32 MiB): breaches limit with ~1 MiB
    // left to fault, killing Child C (+500) and finishing cleanly without
    // hitting Linux's exit_mmap MMF_OOM_SKIP-before-tlb_finish_mmu race.
    let g = 1u8;
    sys_write(p_go[1] as u64, &g);
    sys_close(p_go[1] as u64);

    let mut st_faulter = 0i32;
    sys_wait4(pid_faulter, Some(&mut st_faulter), 0, None);

    let mut st_victim = 0i32;
    sys_wait4(pid_victim, Some(&mut st_victim), 0, None);

    // Release bystander (closing p_done[1] wakes it)
    sys_close(p_done[1] as u64);
    let mut st_bystander = 0i32;
    sys_wait4(pid_bystander, Some(&mut st_bystander), 0, None);

    let _ = sys_rmdir(cg);

    let vic_killed = (st_victim & 0x7f) == SIGKILL;
    let faulter_ok = st_faulter == 0;
    let bystander_ok = st_bystander == 0;
    // Upstream Linux exit_mmap() sets MMF_OOM_SKIP before tlb_finish_mmu()
    // finishes uncharging pages (mm/mmap.c:1322 vs :1328), so Linux's own
    // try_charge_memcg() retry loop can spuriously kill the bystander (0)
    // before the victim's 16 MiB uncharges. hk sets oom_skip strictly after
    // drop(tlb), so require the bystander to survive on hk.
    let ok = vic_killed && faulter_ok && (bystander_ok || host_mode());
    verdict_detail(
        b"OOM_CGROUP_REMOTE_VICTIM",
        ok,
        i64::from(st_victim) * 10000 + i64::from(st_faulter) * 100 + i64::from(st_bystander),
    );
}

fn oom_cgroup_inherited_limit() {
    let mut vm = Space::new();
    let parent_cg = c"/sys/fs/cgroup/hk_oom_inh";
    let child_cg = c"/sys/fs/cgroup/hk_oom_inh/sub";
    let child_procs = c"/sys/fs/cgroup/hk_oom_inh/sub/cgroup.procs";
    let max_f = c"/sys/fs/cgroup/hk_oom_inh/memory.max";
    let swap_max_f = c"/sys/fs/cgroup/hk_oom_inh/memory.swap.max";

    let _ = sys_rmdir(child_cg);
    let _ = sys_rmdir(parent_cg);
    if sys_mkdir(parent_cg, 0o755) != 0 {
        verdict_detail(b"OOM_CGROUP_INHERITED_LIMIT", false, -1);
        return;
    }
    if write_small(max_f, b"16777216\n") <= 0 {
        let _ = sys_rmdir(parent_cg);
        verdict_detail(b"OOM_CGROUP_INHERITED_LIMIT", false, -2);
        return;
    }
    let _ = write_small(swap_max_f, b"0\n");
    // Deliberately do NOT write +memory to hk_oom_inh/cgroup.subtree_control
    if sys_mkdir(child_cg, 0o755) != 0 {
        let _ = sys_rmdir(parent_cg);
        verdict_detail(b"OOM_CGROUP_INHERITED_LIMIT", false, -3);
        return;
    }

    let pid = sys_fork();
    if pid == 0 {
        if !write_pid_to_procs(child_procs, sys_getpid()) {
            sys_exit(81);
        }
        let _ = fault_anon(&mut vm, 24 * MIB);
        sys_exit(82);
    }

    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);

    let _ = sys_rmdir(child_cg);
    let _ = sys_rmdir(parent_cg);

    let ok = (st & 0x7f) == SIGKILL;
    verdict_detail(b"OOM_CGROUP_INHERITED_LIMIT", ok, i64::from(st));
}

/// The thread a process is left with once its leader has exited:
/// faults in more than its cgroup's limit
extern "C" fn hog(_: u64) -> ! {
    let mut vm = Space::new();
    let _ = fault_anon(&mut vm, 24 * MIB);
    sys_exit_group(93)
}

/// The OOM killer finds a process through its threads (Linux
/// find_lock_task_mm; the cgroup's task iterator shows a dead leader
/// with live threads): the leader exits alone, having left its cgroup
/// and its address space, and the thread that remains is killed
fn oom_cgroup_leader_exited() {
    static HOG: Thread = Thread::new();
    const N: &[u8] = b"OOM_CGROUP_LEADER_EXITED";
    let cg = c"/sys/fs/cgroup/hk_oom_thr";
    let procs = c"/sys/fs/cgroup/hk_oom_thr/cgroup.procs";
    let max_f = c"/sys/fs/cgroup/hk_oom_thr/memory.max";
    let swap_max_f = c"/sys/fs/cgroup/hk_oom_thr/memory.swap.max";

    let _ = sys_rmdir(cg);
    if sys_mkdir(cg, 0o755) != 0 {
        verdict_detail(N, false, -1);
        return;
    }
    if write_small(max_f, b"16777216\n") <= 0 {
        let _ = sys_rmdir(cg);
        verdict_detail(N, false, -2);
        return;
    }
    let _ = write_small(swap_max_f, b"0\n");

    let pid = sys_fork();
    if pid == 0 {
        if !write_pid_to_procs(procs, sys_getpid()) {
            sys_exit_group(91);
        }
        if HOG.start(hog, 0) < 0 {
            sys_exit_group(92);
        }
        // The leader alone: the process lives on in its thread
        sys_exit(0);
    }

    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    let _ = sys_rmdir(cg);
    verdict_detail(N, (st & 0x7f) == SIGKILL, i64::from(st));
}
