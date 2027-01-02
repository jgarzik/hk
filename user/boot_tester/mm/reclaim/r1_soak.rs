//! Ring 1 memcg OOM & page-cache reclaim soak test
//!
//! Runs identically on `hk` and reference Linux:
//! - `R1_MEMCG_RECLAIM_SOAK`: inside a 16 MiB `memory.max` cgroup, runs 4
//!   consecutive rounds of an anonymous-allocating victim (`oom_score_adj`
//!   +500) racing with a protected page-cache writer/reader sibling
//!   (`oom_score_adj` -1000). Verifies every victim is OOM-killed cleanly,
//!   the protected sibling survives all 4 rounds, `memory.events` `oom_kill`
//!   reaches at least 4, and `memory.current` drains back below 4 MiB after
//!   teardown without wedging or leaking `pf::MEMCG_OOM`.

use crate::harness::verdict_detail;
use crate::helpers::{PAGE, skip};
use core::ffi::CStr;
use hk_syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, PROT_READ,
    PROT_WRITE, Space, sys_close, sys_exit, sys_fork, sys_getpid, sys_kill, sys_lseek, sys_mkdir,
    sys_mount, sys_open, sys_pipe2, sys_read, sys_rmdir, sys_unlink, sys_wait4, sys_write,
};

const MIB: u64 = 1024 * 1024;
const ROUNDS: i64 = 4;
const SIGKILL: i32 = 9;
const SEEK_SET: i32 = 0;

pub fn run_tests() {
    memcg_reclaim_soak();
}

fn read_small(path: &CStr, buf: &mut [u8]) -> isize {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return fd as isize;
    }
    let n = sys_read(fd as u64, buf);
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
    let start = i;
    let mut v = 0i64;
    while i < s.len() && s[i].is_ascii_digit() {
        v = v.saturating_mul(10).saturating_add(i64::from(s[i] - b'0'));
        i += 1;
    }
    (i > start).then_some(v)
}

fn parse_event_field(buf: &[u8], key: &[u8]) -> Option<i64> {
    for line in buf.split(|&b| b == b'\n') {
        if line.starts_with(key) && line.get(key.len()) == Some(&b' ') {
            return parse_i64(&line[key.len() + 1..]);
        }
    }
    None
}

fn write_pid(path: &CStr, pid: i64) -> bool {
    let mut buf = [0u8; 25];
    let mut n = pid as u64;
    let mut i = 24;
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        while n > 0 {
            i -= 1;
            buf[i] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    buf[24] = b'\n';
    write_small(path, &buf[i..]) > 0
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
    let base = p as u64;
    let mut off = 0u64;
    while off < bytes {
        // SAFETY: fresh RW anonymous mapping inside `[base, base + bytes)`.
        unsafe { ((base + off) as *mut u8).write_volatile((off >> 12) as u8) };
        off += PAGE;
    }
    true
}

fn ensure_cgroup_memory() -> bool {
    if write_small(c"/sys/fs/cgroup/cgroup.subtree_control", b"+memory\n") >= 0 {
        return true;
    }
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
    write_small(c"/sys/fs/cgroup/cgroup.subtree_control", b"+memory\n") >= 0
}

fn memcg_reclaim_soak() {
    const NAME: &[u8] = b"R1_MEMCG_RECLAIM_SOAK";
    if !ensure_cgroup_memory() {
        skip(NAME, b"cgroup v2 memory controller not available");
        return;
    }

    let cg = c"/sys/fs/cgroup/hk_r1_soak";
    let procs = c"/sys/fs/cgroup/hk_r1_soak/cgroup.procs";
    let max_f = c"/sys/fs/cgroup/hk_r1_soak/memory.max";
    let swap_max_f = c"/sys/fs/cgroup/hk_r1_soak/memory.swap.max";
    let cur_f = c"/sys/fs/cgroup/hk_r1_soak/memory.current";
    let events_f = c"/sys/fs/cgroup/hk_r1_soak/memory.events";
    let cache_file = c"/tmp/hk_r1_soak_cache";

    let _ = sys_rmdir(cg);
    let _ = sys_unlink(cache_file);
    if sys_mkdir(cg, 0o755) != 0 || write_small(max_f, b"16777216\n") <= 0 {
        let _ = sys_rmdir(cg);
        return verdict_detail(NAME, false, -1);
    }
    let _ = write_small(swap_max_f, b"0\n");

    let mut ready = [0i32; 2];
    let mut stop = [0i32; 2];
    if sys_pipe2(&mut ready, 0) != 0 || sys_pipe2(&mut stop, 0) != 0 {
        let _ = sys_rmdir(cg);
        return verdict_detail(NAME, false, -2);
    }

    // Protected sibling: populates 2 MiB of page cache inside the cgroup, then
    // waits until parent signals teardown after all OOM rounds complete.
    let prot = sys_fork();
    if prot == 0 {
        sys_close(ready[0] as u64);
        sys_close(stop[1] as u64);
        if !write_pid(procs, sys_getpid()) {
            sys_exit(11);
        }
        if write_small(c"/proc/self/oom_score_adj", b"-1000\n") <= 0 {
            sys_exit(12);
        }
        let fd = sys_open(cache_file, O_CREAT | O_RDWR | O_TRUNC, 0o600);
        if fd < 0 {
            sys_exit(13);
        }
        let buf = [0x5au8; 4096];
        for _ in 0..512 {
            if sys_write(fd as u64, &buf) != 4096 {
                sys_exit(14);
            }
        }
        let _ = sys_lseek(fd as i32, 0, SEEK_SET);
        let mut rbuf = [0u8; 4096];
        let _ = sys_read(fd as u64, &mut rbuf);
        let _ = sys_write(ready[1] as u64, &[1u8]);
        let mut done = [0u8; 1];
        let _ = sys_read(stop[0] as u64, &mut done);
        sys_close(fd as u64);
        sys_exit(0);
    }

    sys_close(ready[1] as u64);
    sys_close(stop[0] as u64);
    let mut ack = [0u8; 1];
    let ready_ok = sys_read(ready[0] as u64, &mut ack) == 1;
    sys_close(ready[0] as u64);

    let mut kills = 0i64;
    if ready_ok {
        for _ in 0..ROUNDS {
            let vic = sys_fork();
            if vic == 0 {
                sys_close(stop[1] as u64);
                let mut vm = Space::new();
                if !write_pid(procs, sys_getpid()) {
                    sys_exit(21);
                }
                if write_small(c"/proc/self/oom_score_adj", b"500\n") <= 0 {
                    sys_exit(22);
                }
                let _ = fault_anon(&mut vm, 24 * MIB);
                sys_exit(23);
            }
            let mut st = 0i32;
            let w = sys_wait4(vic, Some(&mut st), 0, None);
            if w == vic && (st & 0x7f) == SIGKILL {
                kills += 1;
            }
        }
    }

    // Signal protected sibling to exit and reap it.
    let _ = sys_write(stop[1] as u64, &[1u8]);
    sys_close(stop[1] as u64);
    let mut prot_st = 0i32;
    let prot_w = sys_wait4(prot, Some(&mut prot_st), 0, None);
    if prot_w != prot {
        sys_kill(prot, SIGKILL as u32);
        sys_wait4(prot, Some(&mut prot_st), 0, None);
    }
    let _ = sys_unlink(cache_file);

    let mut ev_buf = [0u8; 256];
    let ev_n = read_small(events_f, &mut ev_buf);
    let oom_kills = if ev_n > 0 {
        parse_event_field(&ev_buf[..ev_n as usize], b"oom_kill").unwrap_or(-1)
    } else {
        -1
    };

    let mut cur_buf = [0u8; 64];
    let cur_n = read_small(cur_f, &mut cur_buf);
    let cur_bytes = if cur_n > 0 {
        parse_i64(&cur_buf[..cur_n as usize]).unwrap_or(-1)
    } else {
        -1
    };

    let _ = sys_rmdir(cg);

    let ok = ready_ok
        && kills == ROUNDS
        && prot_w == prot
        && prot_st == 0
        && oom_kills >= ROUNDS
        && (0..=4 * MIB as i64).contains(&cur_bytes);
    let detail = if !ready_ok {
        -10
    } else if kills != ROUNDS {
        kills
    } else if prot_st != 0 {
        i64::from(prot_st)
    } else if oom_kills < ROUNDS {
        oom_kills
    } else {
        cur_bytes
    };
    verdict_detail(NAME, ok, detail);
}
