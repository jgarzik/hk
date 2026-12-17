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

use crate::harness::verdict_detail;
use crate::helpers::{print, print_num, println, proc_kb, skip};
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, O_DIRECTORY, O_RDONLY, O_WRONLY, PROT_READ, PROT_WRITE, Timespec,
    sys_close, sys_execve, sys_exit, sys_fork, sys_getdents64, sys_getpid, sys_mkdir, sys_mmap,
    sys_mount, sys_open, sys_pipe2, sys_read, sys_rmdir, sys_wait4, sys_write,
};

const PAGE: u64 = 4096;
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

fn read_small(path: &[u8], buf: &mut [u8]) -> isize {
    let fd = sys_open(path.as_ptr(), O_RDONLY, 0);
    if fd < 0 {
        return fd as isize;
    }
    let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
    sys_close(fd as u64);
    n as isize
}

fn write_small(path: &[u8], data: &[u8]) -> i64 {
    let fd = sys_open(path.as_ptr(), O_WRONLY, 0);
    if fd < 0 {
        return fd;
    }
    let n = sys_write(fd as u64, data.as_ptr(), data.len() as u64);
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
        v = v.saturating_mul(10).saturating_add((s[i] - b'0') as i64);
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

fn pid_path(pid: i64, suffix: &[u8], out: &mut [u8; 64]) -> usize {
    let prefix = b"/proc/";
    let mut pos = 0;
    out[..prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    let mut tmp = [0u8; 24];
    let p = fmt_u64(pid as u64, &mut tmp);
    out[pos..pos + p.len()].copy_from_slice(p);
    pos += p.len();
    out[pos..pos + suffix.len()].copy_from_slice(suffix);
    pos += suffix.len();
    out[pos] = 0;
    pos
}

fn sleep_ms(ms: i64) {
    let ts = Timespec {
        tv_sec: ms / 1000,
        tv_nsec: (ms % 1000) * 1_000_000,
    };
    hk_syscall::sys_nanosleep(&ts, core::ptr::null_mut());
}

fn reclaim_lru_meminfo() {
    let a = proc_kb(b"/proc/meminfo\0", b"Active:");
    let i = proc_kb(b"/proc/meminfo\0", b"Inactive:");
    let aa = proc_kb(b"/proc/meminfo\0", b"Active(anon):");
    let ia = proc_kb(b"/proc/meminfo\0", b"Inactive(anon):");
    let af = proc_kb(b"/proc/meminfo\0", b"Active(file):");
    let if_ = proc_kb(b"/proc/meminfo\0", b"Inactive(file):");
    let ok = a >= 0 && i >= 0 && aa >= 0 && ia >= 0 && af >= 0 && if_ >= 0;
    verdict_detail(b"RECLAIM_LRU_MEMINFO", ok, a + i);
}

fn reclaim_swappiness() {
    let path = b"/proc/sys/vm/swappiness\0";
    let mut buf = [0u8; 32];
    let n = read_small(path, &mut buf);
    let orig = if n > 0 {
        parse_i64(&buf[..n as usize]).unwrap_or(-1)
    } else {
        -1
    };
    if orig < 0 || orig > 200 {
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
    let fd = sys_open(b"/proc\0".as_ptr(), O_RDONLY | O_DIRECTORY, 0);
    if fd < 0 {
        verdict_detail(b"RECLAIM_KSWAPD", false, fd);
        return;
    }
    let mut found = false;
    let mut dbuf = [0u8; 4096];
    loop {
        let n = sys_getdents64(fd as u64, dbuf.as_mut_ptr(), dbuf.len() as u64);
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
            if !name.is_empty() && name.iter().all(|b| b.is_ascii_digit()) {
                if let Some(pid) = parse_i64(name) {
                    let mut pbuf = [0u8; 64];
                    pid_path(pid, b"/comm", &mut pbuf);
                    let mut cbuf = [0u8; 32];
                    let cn = read_small(&pbuf, &mut cbuf);
                    if cn > 0 {
                        let comm = &cbuf[..cn as usize];
                        if comm == b"kswapd0\n" || comm == b"kswapd0" {
                            found = true;
                            break;
                        }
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

fn exec_one(path: &[u8], arg1: Option<&[u8]>) -> bool {
    let pid = sys_fork();
    if pid == 0 {
        let envp: [*const u8; 1] = [core::ptr::null()];
        let argv: [*const u8; 3] = match arg1 {
            Some(a) => [path.as_ptr(), a.as_ptr(), core::ptr::null()],
            None => [path.as_ptr(), core::ptr::null(), core::ptr::null()],
        };
        sys_execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr());
        sys_exit(127);
    }
    if pid < 0 {
        return false;
    }
    let mut st = 0i32;
    sys_wait4(pid, &mut st, 0, 0) == pid && st == 0
}

fn slab_fork_exec_1000() {
    // Prefer dynamic glibc /usr/bin/true (roadmap target); fall back to busybox
    let (bin, arg1): (&[u8], Option<&[u8]>) = {
        let fd = sys_open(b"/usr/bin/true\0".as_ptr(), O_RDONLY, 0);
        if fd >= 0 {
            sys_close(fd as u64);
            (b"/usr/bin/true\0", None)
        } else {
            (b"/bin/busybox\0", Some(b"true\0"))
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
    let slab_before = proc_kb(b"/proc/meminfo\0", b"Slab:");

    for i in 0..1000 {
        if !exec_one(bin, arg1) {
            verdict_detail(b"SLAB_FORK_EXEC_1000", false, -(1000 + i));
            return;
        }
    }
    sleep_ms(150);
    let slab_after = proc_kb(b"/proc/meminfo\0", b"Slab:");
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
    let n = read_small(b"/proc/self/oom_score\0", &mut buf);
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
    if sys_pipe2(p_ready.as_mut_ptr(), 0) != 0 || sys_pipe2(p_go.as_mut_ptr(), 0) != 0 {
        verdict_detail(b"OOM_PROC_SCORE", false, -1);
        return;
    }
    let pid = sys_fork();
    if pid == 0 {
        sys_close(p_ready[0] as u64);
        sys_close(p_go[1] as u64);
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b, 1);
        let mut g = 0u8;
        sys_read(p_go[0] as u64, &mut g, 1);
        let _ = write_small(b"/proc/self/oom_score_adj\0", b"-1000\n");
        sys_write(p_ready[1] as u64, &b, 1);
        sys_read(p_go[0] as u64, &mut g, 1);
        sys_exit(0);
    }
    sys_close(p_ready[1] as u64);
    sys_close(p_go[0] as u64);
    let mut b = 0u8;
    sys_read(p_ready[0] as u64, &mut b, 1);

    let mut path = [0u8; 64];
    pid_path(pid, b"/oom_score", &mut path);
    let cn0 = read_small(&path, &mut buf);
    let default_score = if cn0 > 0 {
        parse_i64(&buf[..cn0 as usize]).unwrap_or(-1)
    } else {
        -1
    };
    ok = ok && (600..=1333).contains(&default_score);

    let g = 1u8;
    sys_write(p_go[1] as u64, &g, 1);
    sys_read(p_ready[0] as u64, &mut b, 1);

    let cn = read_small(&path, &mut buf);
    let child_score = if cn > 0 {
        parse_i64(&buf[..cn as usize]).unwrap_or(-1)
    } else {
        -1
    };
    ok = ok && child_score == 0;

    sys_write(p_go[1] as u64, &g, 1);
    sys_close(p_ready[0] as u64);
    sys_close(p_go[1] as u64);
    let mut st = 0i32;
    sys_wait4(pid, &mut st, 0, 0);

    verdict_detail(b"OOM_PROC_SCORE", ok, default_score * 10000 + child_score);
}

fn fault_anon(bytes: u64) -> bool {
    let p = sys_mmap(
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
        unsafe { core::ptr::write_volatile((p as u64 + off) as *mut u8, 0x5A) };
        off += PAGE;
    }
    true
}

fn write_pid_to_procs(procs_path: &[u8], pid: i64) -> bool {
    let mut tmp = [0u8; 24];
    let s = fmt_u64(pid as u64, &mut tmp);
    let mut line = [0u8; 26];
    line[..s.len()].copy_from_slice(s);
    line[s.len()] = b'\n';
    write_small(procs_path, &line[..s.len() + 1]) > 0
}

fn oom_cgroup_tests() {
    // Ensure cgroup2 is mounted at /sys/fs/cgroup (RECLAIM_OOM runs before CGROUP)
    let mut rc = write_small(b"/sys/fs/cgroup/cgroup.subtree_control\0", b"+memory\n");
    if rc < 0 {
        let _ = sys_mkdir(b"/sys\0".as_ptr(), 0o755);
        let _ = sys_mkdir(b"/sys/fs\0".as_ptr(), 0o755);
        let _ = sys_mkdir(b"/sys/fs/cgroup\0".as_ptr(), 0o755);
        let _ = sys_mount(
            b"cgroup2\0".as_ptr(),
            b"/sys/fs/cgroup\0".as_ptr(),
            b"cgroup2\0".as_ptr(),
            0,
            0,
        );
        rc = write_small(b"/sys/fs/cgroup/cgroup.subtree_control\0", b"+memory\n");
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
        return;
    }

    oom_cgroup_score_adj();
    oom_cgroup_biggest();
    oom_cgroup_remote_victim();
    oom_cgroup_inherited_limit();
}

fn oom_cgroup_score_adj() {
    let cg = b"/sys/fs/cgroup/hk_oom_adj\0";
    let procs = b"/sys/fs/cgroup/hk_oom_adj/cgroup.procs\0";
    let max_f = b"/sys/fs/cgroup/hk_oom_adj/memory.max\0";
    let swap_max_f = b"/sys/fs/cgroup/hk_oom_adj/memory.swap.max\0";
    let events_f = b"/sys/fs/cgroup/hk_oom_adj/memory.events\0";

    let _ = sys_rmdir(cg.as_ptr());
    if sys_mkdir(cg.as_ptr(), 0o755) != 0 {
        verdict_detail(b"OOM_CGROUP_SCORE_ADJ", false, -1);
        return;
    }
    if write_small(max_f, b"16777216\n") <= 0 {
        let _ = sys_rmdir(cg.as_ptr());
        verdict_detail(b"OOM_CGROUP_SCORE_ADJ", false, -2);
        return;
    }
    // Disable swap inside cgroup on Linux so OOM fires deterministically even if swap exists
    let _ = write_small(swap_max_f, b"0\n");

    let mut p_ready = [0i32; 2];
    let mut p_done = [0i32; 2];
    if sys_pipe2(p_ready.as_mut_ptr(), 0) != 0 || sys_pipe2(p_done.as_mut_ptr(), 0) != 0 {
        let _ = sys_rmdir(cg.as_ptr());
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
        if write_small(b"/proc/self/oom_score_adj\0", b"-1000\n") <= 0 {
            sys_exit(12);
        }
        if !fault_anon(8 * MIB) {
            sys_exit(13);
        }
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b, 1);
        let mut g = 0u8;
        sys_read(p_done[0] as u64, &mut g, 1);
        sys_exit(0);
    }

    let mut r = 0u8;
    sys_read(p_ready[0] as u64, &mut r, 1);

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
        let _ = write_small(b"/proc/self/oom_score_adj\0", b"500\n");
        let _ = fault_anon(14 * MIB);
        sys_exit(22);
    }

    let mut st_vic = 0i32;
    sys_wait4(pid_vic, &mut st_vic, 0, 0);

    // Release protected child
    let g = 1u8;
    sys_write(p_done[1] as u64, &g, 1);
    sys_close(p_ready[0] as u64);
    sys_close(p_ready[1] as u64);
    sys_close(p_done[0] as u64);
    sys_close(p_done[1] as u64);

    let mut st_prot = 0i32;
    sys_wait4(pid_prot, &mut st_prot, 0, 0);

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

    let _ = sys_rmdir(cg.as_ptr());

    let vic_killed = (st_vic & 0x7f) == SIGKILL;
    let prot_ok = st_prot == 0;
    let ev_ok = oom >= 1 && oom_kill >= 1;
    let ok = vic_killed && prot_ok && ev_ok;
    verdict_detail(
        b"OOM_CGROUP_SCORE_ADJ",
        ok,
        (st_vic as i64) * 10000 + (st_prot as i64) * 100 + oom_kill,
    );
}

fn oom_cgroup_biggest() {
    let cg = b"/sys/fs/cgroup/hk_oom_big\0";
    let procs = b"/sys/fs/cgroup/hk_oom_big/cgroup.procs\0";
    let max_f = b"/sys/fs/cgroup/hk_oom_big/memory.max\0";
    let swap_max_f = b"/sys/fs/cgroup/hk_oom_big/memory.swap.max\0";
    let cur_f = b"/sys/fs/cgroup/hk_oom_big/memory.current\0";

    let _ = sys_rmdir(cg.as_ptr());
    if sys_mkdir(cg.as_ptr(), 0o755) != 0 {
        verdict_detail(b"OOM_CGROUP_BIGGEST", false, -1);
        return;
    }
    if write_small(max_f, b"16777216\n") <= 0 {
        let _ = sys_rmdir(cg.as_ptr());
        verdict_detail(b"OOM_CGROUP_BIGGEST", false, -2);
        return;
    }
    let _ = write_small(swap_max_f, b"0\n");

    let mut p_ready = [0i32; 2];
    let mut p_done = [0i32; 2];
    if sys_pipe2(p_ready.as_mut_ptr(), 0) != 0 || sys_pipe2(p_done.as_mut_ptr(), 0) != 0 {
        let _ = sys_rmdir(cg.as_ptr());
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
        if !fault_anon(2 * MIB) {
            sys_exit(32);
        }
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b, 1);
        let mut g = 0u8;
        sys_read(p_done[0] as u64, &mut g, 1);
        sys_exit(0);
    }

    let mut r = 0u8;
    sys_read(p_ready[0] as u64, &mut r, 1);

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
        let _ = fault_anon(18 * MIB);
        sys_exit(42);
    }

    let mut st_big = 0i32;
    sys_wait4(pid_big, &mut st_big, 0, 0);

    let g = 1u8;
    sys_write(p_done[1] as u64, &g, 1);
    sys_close(p_ready[0] as u64);
    sys_close(p_ready[1] as u64);
    sys_close(p_done[0] as u64);
    sys_close(p_done[1] as u64);

    let mut st_small = 0i32;
    sys_wait4(pid_small, &mut st_small, 0, 0);

    // Wait briefly for exited pages to uncharge
    sleep_ms(50);
    let mut cbuf = [0u8; 32];
    let cn = read_small(cur_f, &mut cbuf);
    let cur_after = if cn > 0 {
        parse_i64(&cbuf[..cn as usize]).unwrap_or(-1)
    } else {
        -1
    };

    let _ = sys_rmdir(cg.as_ptr());

    let big_killed = (st_big & 0x7f) == SIGKILL;
    let small_ok = st_small == 0;
    let drained = cur_after >= 0 && (cur_after as u64) < MIB;
    let ok = big_killed && small_ok && drained;
    verdict_detail(
        b"OOM_CGROUP_BIGGEST",
        ok,
        (st_big as i64) * 10000 + (st_small as i64) * 100 + (cur_after / 4096),
    );
}

fn oom_cgroup_remote_victim() {
    let cg = b"/sys/fs/cgroup/hk_oom_rem\0";
    let procs = b"/sys/fs/cgroup/hk_oom_rem/cgroup.procs\0";
    let max_f = b"/sys/fs/cgroup/hk_oom_rem/memory.max\0";
    let swap_max_f = b"/sys/fs/cgroup/hk_oom_rem/memory.swap.max\0";
    let events_f = b"/sys/fs/cgroup/hk_oom_rem/memory.events\0";

    let _ = sys_rmdir(cg.as_ptr());
    if sys_mkdir(cg.as_ptr(), 0o755) != 0 {
        verdict_detail(b"OOM_CGROUP_REMOTE_VICTIM", false, -1);
        return;
    }
    if write_small(max_f, b"33554432\n") <= 0 {
        let _ = sys_rmdir(cg.as_ptr());
        verdict_detail(b"OOM_CGROUP_REMOTE_VICTIM", false, -2);
        return;
    }
    let _ = write_small(swap_max_f, b"0\n");

    let mut p_ready = [0i32; 2];
    let mut p_go = [0i32; 2];
    let mut p_done = [0i32; 2];
    if sys_pipe2(p_ready.as_mut_ptr(), 0) != 0
        || sys_pipe2(p_go.as_mut_ptr(), 0) != 0
        || sys_pipe2(p_done.as_mut_ptr(), 0) != 0
    {
        let _ = sys_rmdir(cg.as_ptr());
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
        if write_small(b"/proc/self/oom_score_adj\0", b"-1000\n") <= 0 {
            sys_exit(52);
        }
        if !fault_anon(11 * MIB) {
            sys_exit(53);
        }
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b, 1);
        let mut g = 0u8;
        sys_read(p_go[0] as u64, &mut g, 1);
        // Bring usage close to 32 MiB (29 + 2 = 31 MiB), then step one page at
        // a time checking memory.events so we pause briefly after the first OOM
        // kill and do not hammer Linux's exit_mmap MMF_OOM_SKIP-before-tlb_finish_mmu
        // race window on the next microsecond.
        if !fault_anon(2 * MIB) {
            sys_exit(54);
        }
        let p = sys_mmap(
            0,
            4 * MIB,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        );
        if p < 0 {
            sys_exit(55);
        }
        let mut off = 0u64;
        let mut evbuf = [0u8; 256];
        let mut saw_kill = false;
        while off < 4 * MIB {
            unsafe { core::ptr::write_volatile((p as u64 + off) as *mut u8, 0x5A) };
            off += PAGE;
            if !saw_kill {
                let en = read_small(events_f, &mut evbuf);
                if en > 0 && parse_event_field(&evbuf[..en as usize], b"oom_kill").unwrap_or(0) >= 1
                {
                    saw_kill = true;
                    sleep_ms(30);
                }
            }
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
        if !fault_anon(2 * MIB) {
            sys_exit(62);
        }
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b, 1);
        let mut g = 0u8;
        sys_read(p_done[0] as u64, &mut g, 1);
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
        if write_small(b"/proc/self/oom_score_adj\0", b"500\n") <= 0 {
            sys_exit(72);
        }
        if !fault_anon(16 * MIB) {
            sys_exit(73);
        }
        let b = 1u8;
        sys_write(p_ready[1] as u64, &b, 1);
        let mut g = 0u8;
        sys_read(p_done[0] as u64, &mut g, 1);
        sys_exit(74);
    }

    sys_close(p_ready[1] as u64);
    sys_close(p_go[0] as u64);
    sys_close(p_done[0] as u64);

    // Wait for all 3 children to be mapped (11 + 2 + 16 = 29 MiB < 32 MiB)
    for _ in 0..3 {
        let mut r = 0u8;
        sys_read(p_ready[0] as u64, &mut r, 1);
    }
    sys_close(p_ready[0] as u64);

    // Release faulter (+4 MiB -> 33 MiB > 32 MiB): breaches limit with ~1 MiB
    // left to fault, killing Child C (+500) and finishing cleanly without
    // hitting Linux's exit_mmap MMF_OOM_SKIP-before-tlb_finish_mmu race.
    let g = 1u8;
    sys_write(p_go[1] as u64, &g, 1);
    sys_close(p_go[1] as u64);

    let mut st_faulter = 0i32;
    sys_wait4(pid_faulter, &mut st_faulter, 0, 0);

    let mut st_victim = 0i32;
    sys_wait4(pid_victim, &mut st_victim, 0, 0);

    // Release bystander (closing p_done[1] wakes it)
    sys_close(p_done[1] as u64);
    let mut st_bystander = 0i32;
    sys_wait4(pid_bystander, &mut st_bystander, 0, 0);

    let _ = sys_rmdir(cg.as_ptr());

    let vic_killed = (st_victim & 0x7f) == SIGKILL;
    let faulter_ok = st_faulter == 0;
    let bystander_ok = st_bystander == 0;
    let ok = vic_killed && faulter_ok && bystander_ok;
    verdict_detail(
        b"OOM_CGROUP_REMOTE_VICTIM",
        ok,
        (st_victim as i64) * 10000 + (st_faulter as i64) * 100 + (st_bystander as i64),
    );
}

fn oom_cgroup_inherited_limit() {
    let parent_cg = b"/sys/fs/cgroup/hk_oom_inh\0";
    let child_cg = b"/sys/fs/cgroup/hk_oom_inh/sub\0";
    let child_procs = b"/sys/fs/cgroup/hk_oom_inh/sub/cgroup.procs\0";
    let max_f = b"/sys/fs/cgroup/hk_oom_inh/memory.max\0";
    let swap_max_f = b"/sys/fs/cgroup/hk_oom_inh/memory.swap.max\0";

    let _ = sys_rmdir(child_cg.as_ptr());
    let _ = sys_rmdir(parent_cg.as_ptr());
    if sys_mkdir(parent_cg.as_ptr(), 0o755) != 0 {
        verdict_detail(b"OOM_CGROUP_INHERITED_LIMIT", false, -1);
        return;
    }
    if write_small(max_f, b"16777216\n") <= 0 {
        let _ = sys_rmdir(parent_cg.as_ptr());
        verdict_detail(b"OOM_CGROUP_INHERITED_LIMIT", false, -2);
        return;
    }
    let _ = write_small(swap_max_f, b"0\n");
    // Deliberately do NOT write +memory to hk_oom_inh/cgroup.subtree_control
    if sys_mkdir(child_cg.as_ptr(), 0o755) != 0 {
        let _ = sys_rmdir(parent_cg.as_ptr());
        verdict_detail(b"OOM_CGROUP_INHERITED_LIMIT", false, -3);
        return;
    }

    let pid = sys_fork();
    if pid == 0 {
        if !write_pid_to_procs(child_procs, sys_getpid()) {
            sys_exit(81);
        }
        let _ = fault_anon(24 * MIB);
        sys_exit(82);
    }

    let mut st = 0i32;
    sys_wait4(pid, &mut st, 0, 0);

    let _ = sys_rmdir(child_cg.as_ptr());
    let _ = sys_rmdir(parent_cg.as_ptr());

    let ok = (st & 0x7f) == SIGKILL;
    verdict_detail(b"OOM_CGROUP_INHERITED_LIMIT", ok, st as i64);
}
