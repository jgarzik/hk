//! SysV shm on tmpfs files (Linux ipc/shm.c)
//!
//! - SHM_RMID_ATTACHED: IPC_RMID of an attached segment hides its key
//!   (shmget ENOENT) but keeps the id until the last detach: IPC_STAT
//!   shows SHM_DEST and key 0, shmat by id still attaches the same
//!   memory; after the last shmdt the id is gone (EINVAL)
//! - SHM_STAT_TIMES: a new segment has no attach or detach time and no
//!   last pid (Linux newseg), only its creator's; shmat sets the attach
//!   time and the last pid, shmdt the detach time
//! - SHM_INFO: IPC_INFO limits (shmmin 1, shmseg = shmmni), SHM_INFO
//!   counts (used ids, pages, resident pages), SHM_STAT / SHM_STAT_ANY
//!   by index return the full id, /proc/sysvipc/shm lists the segment,
//!   /proc/meminfo Shmem counts its pages
//! - SHM_CREATOR_GONE: a segment outlives its creator's
//!   unshare(CLONE_NEWIPC) and exit (Linux exit_shm only orphans it
//!   while kernel.shm_rmid_forced is 0, the default): the creator's own
//!   attachment still works after the unshare, where the id and key
//!   name nothing; afterwards the parent finds it by key, unattached,
//!   with its contents
//! - IPC_FIRST_ID: the first segment, semaphore set and message queue
//!   of an IPC namespace have id 0 and the next segment id 1 (Linux
//!   ipc_init_ids: last_idx -1, ids allocated cyclically from 0)

use crate::harness::T;
use crate::helpers::read_file;
use crate::mm::reclaim::lifetime::meminfo;
use hk_syscall::Space;
use hk_syscall::{
    CLONE_NEWIPC, IPC_CREAT, Out, Shmctl, shm, sys_exit, sys_fork, sys_shmctl, sys_shmget,
    sys_unshare, sys_wait4,
};

const ENOENT: i64 = -2;
const EINVAL: i64 = -22;
const SHM_DEST: u64 = 0o1000;

pub fn run_tests() {
    rmid_attached();
    stat_times();
    info();
    creator_gone();
    first_id();
}

fn first_id() {
    use hk_syscall::{IPC_PRIVATE, sys_msgget, sys_semget};
    let pid = sys_fork();
    if pid == 0 {
        if sys_unshare(CLONE_NEWIPC) != 0 {
            sys_exit(100);
        }
        let shm = || sys_shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0o600);
        let st = if shm() != 0 {
            1
        } else if shm() != 1 {
            2
        } else if sys_semget(IPC_PRIVATE, 1, IPC_CREAT | 0o600) != 0 {
            3
        } else if sys_msgget(IPC_PRIVATE, IPC_CREAT | 0o600) != 0 {
            4
        } else {
            0
        };
        sys_exit(st);
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    crate::harness::report_exit(b"IPC_FIRST_ID", st, 0);
}

/// The child of [`creator_gone`]: its exit status, a bit per failure
fn creator(key: i32) -> u64 {
    let mut vm = Space::new();
    let id = sys_shmget(key, 4096, IPC_CREAT | 0o600) as i32;
    let a = vm.shmat(id, 0, 0);
    if id < 0 || a <= 0 {
        return 1;
    }
    vm.put(a as u64, 7u64);
    let mut bad = 0;
    if sys_unshare(CLONE_NEWIPC) != 0 {
        bad |= 2;
    }
    if vm.get::<u64>(a as u64) != 7 {
        bad |= 4;
    }
    if stat(id, shm::IPC_STAT).1 != EINVAL {
        bad |= 8;
    }
    if sys_shmget(key, 4096, 0) != ENOENT {
        bad |= 16;
    }
    bad
}

fn creator_gone() {
    let mut vm = Space::new();
    let mut t = T::new(b"SHM_CREATOR_GONE");
    let key = 0x1234_abce;
    let pid = sys_fork();
    if pid == 0 {
        sys_exit(creator(key));
    }
    let mut st = 0i32;
    sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"child", i64::from(st >> 8), 0);
    let id = sys_shmget(key, 4096, 0) as i32;
    if !t.ok(b"still there", id >= 0, i64::from(id)) {
        return t.done();
    }
    let (ds, r) = stat(id, shm::IPC_STAT);
    t.eq(b"stat", r, 0);
    t.eq(b"nattch", ds[11] as i64, 0);
    t.eq(b"not SHM_DEST", ((ds[2] >> 32) & SHM_DEST) as i64, 0);
    let a = vm.shmat(id, 0, 0);
    if t.ok(b"attach", a > 0, a) {
        t.eq(b"contents", vm.get::<u64>(a as u64) as i64, 7);
        vm.shmdt(a as u64);
    }
    t.eq(b"rmid", sys_shmctl(id, shm::IPC_RMID, 0), 0);
    t.done();
}

/// shmid64_ds as 14 words (key: low half of word 0, mode: high half
/// of word 2, nattch: word 11), and the shmctl result
fn stat(id: i32, cmd: Shmctl<Out<[u64; 14]>>) -> ([u64; 14], i64) {
    let mut ds = [0u64; 14];
    let r = sys_shmctl(id, cmd, &mut ds);
    (ds, r)
}

fn rmid_attached() {
    let mut vm = Space::new();
    let mut t = T::new(b"SHM_RMID_ATTACHED");
    let key = 0x1234_abcd;
    let id = sys_shmget(key, 4096, IPC_CREAT | 0o600) as i32;
    let a = vm.shmat(id, 0, 0);
    if !t.ok(b"attach", id >= 0 && a > 0, a) {
        return t.done();
    }
    vm.put(a as u64, 42u64);
    t.eq(b"rmid", sys_shmctl(id, shm::IPC_RMID, 0), 0);
    t.eq(b"key gone", sys_shmget(key, 4096, 0), ENOENT);
    let (ds, r) = stat(id, shm::IPC_STAT);
    t.eq(b"stat", r, 0);
    t.ok(
        b"SHM_DEST",
        (ds[2] >> 32) & SHM_DEST != 0,
        (ds[2] >> 32) as i64,
    );
    t.eq(b"key 0", (ds[0] & 0xffff_ffff) as i64, 0);
    t.eq(b"nattch", ds[11] as i64, 1);
    let b = vm.shmat(id, 0, 0);
    t.ok(b"attach destroyed", b > 0, b);
    if b > 0 {
        let v = vm.get::<u64>(b as u64);
        t.eq(b"same memory", v as i64, 42);
        vm.shmdt(b as u64);
    }
    t.eq(b"detach", vm.shmdt(a as u64), 0);
    t.eq(b"id gone", stat(id, shm::IPC_STAT).1, EINVAL);
    t.done();
}

/// shmid64_ds words: shm_atime 7, shm_dtime 8, shm_cpid and shm_lpid
/// the halves of 10, shm_nattch 11
fn stat_times() {
    let mut vm = Space::new();
    let mut t = T::new(b"SHM_STAT_TIMES");
    let pid = hk_syscall::sys_getpid();
    let id = sys_shmget(0, 4096, IPC_CREAT | 0o600) as i32;
    if !t.ok(b"shmget", id >= 0, i64::from(id)) {
        return t.done();
    }
    let (ds, r) = stat(id, shm::IPC_STAT);
    t.eq(b"stat", r, 0);
    t.eq(b"new atime", ds[7] as i64, 0);
    t.eq(b"new dtime", ds[8] as i64, 0);
    t.eq(b"new cpid", (ds[10] & 0xffff_ffff) as i64, pid);
    t.eq(b"new lpid", (ds[10] >> 32) as i64, 0);
    t.eq(b"new nattch", ds[11] as i64, 0);
    let a = vm.shmat(id, 0, 0);
    if t.ok(b"attach", a > 0, a) {
        let (ds, _) = stat(id, shm::IPC_STAT);
        t.ok(b"attached atime", ds[7] != 0, ds[7] as i64);
        t.eq(b"attached dtime", ds[8] as i64, 0);
        t.eq(b"attached lpid", (ds[10] >> 32) as i64, pid);
        t.eq(b"attached nattch", ds[11] as i64, 1);
        t.eq(b"detach", vm.shmdt(a as u64), 0);
        let (ds, _) = stat(id, shm::IPC_STAT);
        t.ok(b"detached dtime", ds[8] != 0, ds[8] as i64);
        t.eq(b"detached lpid", (ds[10] >> 32) as i64, pid);
        t.eq(b"detached nattch", ds[11] as i64, 0);
    }
    sys_shmctl(id, shm::IPC_RMID, 0);
    t.done();
}

/// `v` right-aligned in `w` columns after `out[at..]`; the new end
fn put_num(out: &mut [u8], at: usize, v: i64, w: usize) -> usize {
    let mut d = [0u8; 24];
    let (mut n, mut x, neg) = (0, v.unsigned_abs(), v < 0);
    loop {
        d[n] = b'0' + (x % 10) as u8;
        n += 1;
        x /= 10;
        if x == 0 {
            break;
        }
    }
    let len = n + usize::from(neg);
    let mut i = at;
    for _ in len..w {
        out[i] = b' ';
        i += 1;
    }
    if neg {
        out[i] = b'-';
        i += 1;
    }
    for k in (0..n).rev() {
        out[i] = d[k];
        i += 1;
    }
    i
}

fn info() {
    let mut vm = Space::new();
    let mut t = T::new(b"SHM_INFO");
    let key = 0x2345_bcde;
    let id = sys_shmget(key, 8192, IPC_CREAT | 0o640) as i32;
    let a = vm.shmat(id, 0, 0);
    if !t.ok(b"attach", id >= 0 && a > 0, a) {
        return t.done();
    }
    // Two resident pages
    vm.put(a as u64, 1u8);
    vm.put(a as u64 + 4096, 1u8);
    let mut lim = [0u64; 9];
    let maxidx = sys_shmctl(0, shm::IPC_INFO, &mut lim);
    t.ok(b"IPC_INFO", maxidx >= 0, maxidx);
    t.eq(b"shmmin", lim[1] as i64, 1);
    t.ok(b"shmseg", lim[3] == lim[2] && lim[2] > 0, lim[3] as i64);
    let mut si = [0u64; 6];
    let r = sys_shmctl(0, shm::SHM_INFO, &mut si);
    t.eq(b"SHM_INFO idx", r, maxidx);
    t.ok(b"used_ids", si[0] as u32 >= 1, si[0] as i64);
    t.ok(b"shm_tot", si[1] >= 2, si[1] as i64);
    t.ok(b"shm_rss", si[2] >= 2, si[2] as i64);
    // SHM_STAT / SHM_STAT_ANY take an index and return the id
    let mut found = (false, false);
    for i in 0..=maxidx.max(0) as i32 {
        found.0 |= stat(i, shm::SHM_STAT).1 == i64::from(id);
        found.1 |= stat(i, shm::SHM_STAT_ANY).1 == i64::from(id);
    }
    t.ok(b"SHM_STAT", found.0, 0);
    t.ok(b"SHM_STAT_ANY", found.1, 0);
    // /proc/sysvipc/shm: "%10d %10d  %4o %21lu ..."
    let mut buf = [0u8; 8192];
    let n = read_file(c"/proc/sysvipc/shm", &mut buf).max(0) as usize;
    let head = b"       key      shmid perms                  size  cpid  lpid nattch";
    t.ok(b"sysvipc header", buf[..n].starts_with(head), n as i64);
    let mut want = [0u8; 64];
    let mut e = put_num(&mut want, 0, i64::from(key), 10);
    want[e] = b' ';
    e = put_num(&mut want, e + 1, i64::from(id), 10);
    want[e..e + 2].copy_from_slice(b"  ");
    e = put_num(&mut want, e + 2, 640, 4);
    want[e] = b' ';
    e = put_num(&mut want, e + 1, 8192, 21);
    t.ok(
        b"sysvipc line",
        crate::exec::busybox::contains(&buf[..n], &want[..e]),
        n as i64,
    );
    t.ok(
        b"meminfo Shmem",
        meminfo(b"Shmem:") >= 8,
        meminfo(b"Shmem:"),
    );
    vm.shmdt(a as u64);
    sys_shmctl(id, shm::IPC_RMID, 0);
    t.done();
}
