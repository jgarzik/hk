//! tmpfs limits and options (Linux mm/shmem.c)
//!
//! - TMPFS_LIMITS: size=8k,nr_inodes=4: statfs shows 2 blocks and 4
//!   inodes (the root holds one); a write past two pages is short, the
//!   next ENOSPC; files, directories and hard links each take an inode
//!   (ENOSPC once out), an unlink of an extra link gives it back; a hole
//!   reads as zeros on a full tmpfs; the root has the mode and owner
//!   asked for; /proc/mounts shows the options
//! - TMPFS_REMOUNT: a remount grows the size (more writes fit), cannot
//!   shrink it or the inodes below what is in use (EINVAL); fallocate
//!   past the space is ENOSPC, a truncate gives the pages back, then it
//!   fits
//! - TMPFS_DEFAULTS: a plain mount gets half of RAM (no size= shown),
//!   size=0,nr_inodes=0 is unlimited (statfs zeros), bad options EINVAL
//! - TMPFS_OWNER: without uid=/gid= the root belongs to the mounter's
//!   fsuid/fsgid (Linux shmem_init_fs_context), shown in /proc/mounts
//! - ROOTFS_TMPFS: the initramfs root is tmpfs (Linux rootfs with
//!   CONFIG_TMPFS and no root=) limited to about half of RAM (Linux
//!   sizes it before the initrd and init memory are freed); ramfs, which
//!   it no longer is, has no xattrs or fallocate (EOPNOTSUPP)
//! - TMPFILE_LINK: O_TMPFILE makes an unnamed file (nlink 0, "/tmp/#N
//!   (deleted)" in /proc/self/fd) that linkat(AT_EMPTY_PATH) names,
//!   unless opened O_EXCL (ENOENT); read-only, without O_DIRECTORY or
//!   with O_CREAT is EINVAL, a file ENOTDIR, a missing one ENOENT, procfs
//!   EOPNOTSUPP; on tmpfs it takes an inode (ENOSPC), its first link none
//! - MADV_REMOVE_TMPFS: MADV_REMOVE of a shared mapping of a tmpfs file
//!   punches the hole (Linux madvise_remove -> shmem_fallocate): the
//!   page reads zeros through the mapping and read(), the next one and
//!   the size stay; on ramfs (no hole punching) EOPNOTSUPP
//! - TMPFS_FALLOC: fallocate as Linux shmem_fallocate: KEEP_SIZE past
//!   EOF takes blocks but not the size, a hole punched there gives them
//!   back, ZERO_RANGE is EOPNOTSUPP
//! - DEVTMPFS_TMPFS: devtmpfs is a tmpfs with mode=755 (Linux
//!   devtmpfs_init); another mount shows the same superblock; a bad
//!   option is EINVAL, size= is parsed and dropped (Linux 6.15+; up to
//!   6.14 reconfigure_single applied it to /dev too)
//! - TMPFS_DIR_NLINK: a directory has two links and one more for each
//!   subdirectory (Linux shmem_mkdir, shmem_rmdir, shmem_rename2,
//!   simple_offset_rename_exchange): mkdir and rmdir count in the
//!   parent, a directory renamed to another parent moves its count,
//!   one that replaces an empty directory takes its place, an exchange
//!   of a directory and a file across parents moves it; a removed
//!   directory still open has none
//! - MKNOD_RDEV: a device node keeps the 12 major and 20 minor bits of
//!   mknod's dev (Linux new_decode_dev) in st_rdev and statx; the bits
//!   above 32 are not part of it (mknod takes an unsigned int)

use crate::exec::busybox::contains;
use crate::harness::T;
use crate::helpers::{host_mode, read_file};
use crate::mm::reclaim::lifetime::{SI_TOTALRAM, sysinfo_ram};
use crate::path::Path;
use core::ffi::CStr;
use hk_syscall::Space;
use hk_syscall::{
    LinuxStatFs, O_CREAT, O_RDWR, O_WRONLY, Stat, sys_close, sys_fallocate, sys_ftruncate,
    sys_link, sys_mkdir, sys_mount, sys_open, sys_pread64, sys_rename, sys_rmdir, sys_stat,
    sys_statfs, sys_umount2, sys_unlink, sys_write,
};

const TMPFS_MAGIC: i64 = 0x0102_1994;
const ENOSPC: i64 = -28;
const EINVAL: i64 = -22;
const MS_REMOUNT: u64 = 32;
const MP: &CStr = c"/tmp/tmpfs_lim";

pub fn run_tests() {
    sys_mkdir(c"/tmp", 0o1777);
    sys_mkdir(MP, 0o755);
    limits();
    remount();
    defaults();
    owner();
    rootfs();
    devtmpfs();
    tmpfile();
    madv_remove();
    falloc();
    dir_nlink();
    mknod_rdev();
    sys_rmdir(MP);
}

/// Mount tmpfs on MP with options `opts`
fn mount(opts: &CStr) -> i64 {
    sys_mount(Some(c"tmpfs"), MP, Some(c"tmpfs"), 0, Some(opts))
}

fn statfs() -> LinuxStatFs {
    let mut st = LinuxStatFs::default();
    sys_statfs(MP, &mut st);
    st
}

/// Create (and close) `p`: 0 or the errno
fn touch(p: &CStr) -> i64 {
    let fd = sys_open(p, O_CREAT | O_WRONLY, 0o644);
    if fd >= 0 {
        sys_close(fd as u64);
        return 0;
    }
    fd
}

fn limits() {
    let mut t = T::new(b"TMPFS_LIMITS");
    if !t.eq(
        b"mount",
        mount(c"size=8k,nr_inodes=4,mode=750,uid=12,gid=34"),
        0,
    ) {
        return t.done();
    }
    let st = statfs();
    t.eq(b"f_type", st.f_type, TMPFS_MAGIC);
    t.eq(b"f_bsize", st.f_bsize, 4096);
    t.eq(b"f_blocks", st.f_blocks, 2);
    t.eq(b"f_bfree", st.f_bfree, 2);
    t.eq(b"f_files", st.f_files, 4);
    t.eq(b"f_ffree", st.f_ffree, 3);
    let mut s = Stat::default();
    sys_stat(MP, &mut s);
    t.eq(b"root mode", i64::from(s.st_mode), 0o40750);
    t.eq(b"root uid", i64::from(s.st_uid), 12);
    t.eq(b"root gid", i64::from(s.st_gid), 34);

    // Blocks: three pages fit two, then nothing
    let fd = sys_open(c"/tmp/tmpfs_lim/f", O_CREAT | O_RDWR, 0o644);
    t.ok(b"open", fd >= 0, fd);
    let buf = [0x5au8; 3 * 4096];
    t.eq(b"short write", sys_write(fd as u64, &buf), 2 * 4096);
    t.eq(b"full write", sys_write(fd as u64, &buf[..1]), ENOSPC);
    t.eq(b"bfree full", statfs().f_bfree, 0);
    // A hole reads as zeros without needing a page
    t.eq(b"truncate up", sys_ftruncate(fd as i32, 65536), 0);
    let mut rd = [1u8; 4096];
    let n = sys_pread64(fd as i32, &mut rd, 40960);
    t.ok(b"hole read", n == 4096 && rd.iter().all(|&b| b == 0), n);
    sys_close(fd as u64);

    // Inodes: root and f hold two of four; a hard link takes one
    t.eq(b"ffree", statfs().f_ffree, 2);
    t.eq(b"create g", touch(c"/tmp/tmpfs_lim/g"), 0);
    let link = sys_link(c"/tmp/tmpfs_lim/f", c"/tmp/tmpfs_lim/f2");
    t.eq(b"link", link, 0);
    t.eq(b"ffree 0", statfs().f_ffree, 0);
    t.eq(b"create full", touch(c"/tmp/tmpfs_lim/h"), ENOSPC);
    t.eq(b"mkdir full", sys_mkdir(c"/tmp/tmpfs_lim/d", 0o755), ENOSPC);
    let link = sys_link(c"/tmp/tmpfs_lim/f", c"/tmp/tmpfs_lim/f3");
    t.eq(b"link full", link, ENOSPC);
    t.eq(b"unlink link", sys_unlink(c"/tmp/tmpfs_lim/f2"), 0);
    t.eq(b"ffree back", statfs().f_ffree, 1);
    t.eq(b"create h", touch(c"/tmp/tmpfs_lim/h"), 0);

    // The options in /proc/mounts (Linux shmem_show_options)
    let mut m = [0u8; 8192];
    let n = read_file(c"/proc/mounts", &mut m).max(0) as usize;
    let want = b"tmpfs /tmp/tmpfs_lim tmpfs rw";
    t.ok(b"mounts line", contains(&m[..n], want), n as i64);
    let opts = b",size=8k,nr_inodes=4,mode=750,uid=12,gid=34,inode64 0 0\n";
    t.ok(b"mounts opts", contains(&m[..n], opts), n as i64);
    t.eq(b"umount", sys_umount2(MP, 0), 0);
    t.done();
}

fn remount() {
    let mut t = T::new(b"TMPFS_REMOUNT");
    if !t.eq(b"mount", mount(c"size=8k,nr_inodes=8"), 0) {
        return t.done();
    }
    let fd = sys_open(c"/tmp/tmpfs_lim/f", O_CREAT | O_RDWR, 0o644);
    let buf = [0x5au8; 2 * 4096];
    t.eq(b"fill", sys_write(fd as u64, &buf), 2 * 4096);
    let re = |opts: &CStr| sys_mount(None, MP, None, MS_REMOUNT, Some(opts));
    t.eq(b"grow", re(c"size=16k"), 0);
    let st = statfs();
    t.eq(b"f_blocks", st.f_blocks, 4);
    t.eq(b"f_bfree", st.f_bfree, 2);
    t.eq(b"shrink", re(c"size=4k"), EINVAL);
    // Root and f use two inodes
    t.eq(b"inodes below use", re(c"nr_inodes=1"), EINVAL);
    t.eq(b"inodes", re(c"nr_inodes=2"), 0);
    t.eq(b"f_ffree", statfs().f_ffree, 0);
    t.eq(b"more", sys_write(fd as u64, &buf), 2 * 4096);
    t.eq(
        b"falloc full",
        sys_fallocate(fd as i32, 0, 16384, 4096),
        ENOSPC,
    );
    t.eq(b"truncate", sys_ftruncate(fd as i32, 0), 0);
    t.eq(b"freed", statfs().f_bfree, 4);
    t.eq(b"falloc", sys_fallocate(fd as i32, 0, 0, 3 * 4096), 0);
    t.eq(b"falloc used", statfs().f_bfree, 1);
    let mut s = Stat::default();
    sys_stat(c"/tmp/tmpfs_lim/f", &mut s);
    t.eq(b"falloc size", s.st_size, 3 * 4096);
    sys_close(fd as u64);
    t.eq(b"umount", sys_umount2(MP, 0), 0);
    t.done();
}

fn defaults() {
    let mut t = T::new(b"TMPFS_DEFAULTS");
    if !t.eq(b"mount", mount(c""), 0) {
        return t.done();
    }
    let half = (sysinfo_ram(SI_TOTALRAM) / 4096 / 2) as i64;
    let st = statfs();
    t.ok(
        b"half of RAM",
        (st.f_blocks - half).abs() <= half / 100,
        st.f_blocks,
    );
    t.ok(
        b"inodes",
        (st.f_files - half).abs() <= half / 100,
        st.f_files,
    );
    let mut m = [0u8; 8192];
    let n = read_file(c"/proc/mounts", &mut m).max(0) as usize;
    let want = b"tmpfs /tmp/tmpfs_lim tmpfs rw,relatime,inode64 0 0\n";
    t.ok(b"mounts line", contains(&m[..n], want), n as i64);
    t.eq(b"umount", sys_umount2(MP, 0), 0);
    if t.eq(b"unlimited", mount(c"size=0,nr_inodes=0"), 0) {
        let st = statfs();
        t.ok(b"zeros", st.f_blocks == 0 && st.f_files == 0, st.f_blocks);
        sys_umount2(MP, 0);
    }
    t.eq(b"bad size", mount(c"size=12q"), EINVAL);
    t.eq(b"unknown", mount(c"bogus=1"), EINVAL);
    t.eq(b"empty", mount(c"nr_inodes="), EINVAL);
    t.done();
}

fn rootfs() {
    const EOPNOTSUPP: i64 = -95;
    let mut t = T::new(b"ROOTFS_TMPFS");
    let mut st = LinuxStatFs::default();
    t.eq(b"statfs", sys_statfs(c"/", &mut st), 0);
    t.eq(b"f_type", st.f_type, TMPFS_MAGIC);
    let ram = sysinfo_ram(SI_TOTALRAM) as i64;
    let size = st.f_blocks * 4096;
    // Linux sizes rootfs at its mount in start_kernel, half of the RAM
    // totalram_pages() counts then (shmem_default_max_blocks), which can
    // be well below what sysinfo reports later; hk at its mount, with
    // all RAM counted
    let low = if host_mode() { 0 } else { ram * 2 / 5 };
    t.ok(
        b"half of RAM",
        size > low && size <= ram * 11 / 20,
        st.f_blocks,
    );
    t.ok(b"files", st.f_files > 0 && st.f_ffree > 0, st.f_files);
    // ramfs keeps Linux ramfs's: no xattrs, no fallocate
    if t.eq(
        b"ramfs",
        sys_mount(Some(c"none"), MP, Some(c"ramfs"), 0, None),
        0,
    ) {
        let fd = sys_open(c"/tmp/tmpfs_lim/f", O_CREAT | O_RDWR, 0o644);
        t.eq(
            b"ramfs fallocate",
            sys_fallocate(fd as i32, 0, 0, 4096),
            EOPNOTSUPP,
        );
        let x = hk_syscall::sys_fsetxattr(fd as i32, c"user.x", b"v", 0);
        t.eq(b"ramfs setxattr", x, EOPNOTSUPP);
        sys_close(fd as u64);
        sys_unlink(c"/tmp/tmpfs_lim/f");
        sys_umount2(MP, 0);
    }
    t.done();
}

fn devtmpfs() {
    let mut t = T::new(b"DEVTMPFS_TMPFS");
    let mut dev = LinuxStatFs::default();
    t.eq(b"statfs", sys_statfs(c"/dev", &mut dev), 0);
    t.eq(b"f_type", dev.f_type, TMPFS_MAGIC);
    t.ok(
        b"limited",
        dev.f_blocks > 0 && dev.f_files > 0,
        dev.f_blocks,
    );
    let mut s = Stat::default();
    sys_stat(c"/dev", &mut s);
    t.eq(b"root mode", i64::from(s.st_mode), 0o40755);
    let mut m = [0u8; 8192];
    let n = read_file(c"/proc/mounts", &mut m).max(0) as usize;
    t.ok(
        b"mounts",
        contains(&m[..n], b"devtmpfs /dev devtmpfs rw"),
        n as i64,
    );
    t.ok(
        b"mounts mode",
        contains(&m[..n], b",mode=755,inode64"),
        n as i64,
    );
    let dt = |opts: &CStr| sys_mount(Some(c"devtmpfs"), MP, Some(c"devtmpfs"), 0, Some(opts));
    t.eq(b"bad option", dt(c"bogus"), EINVAL);
    if t.eq(b"mount", dt(c"size=1m"), 0) {
        let mut s2 = Stat::default();
        sys_stat(c"/tmp/tmpfs_lim/null", &mut s2);
        t.eq(b"null", s2.st_rdev as i64, 0x103);
        let mut now = LinuxStatFs::default();
        sys_statfs(c"/dev", &mut now);
        if crate::helpers::linux_at_least(6, 15) {
            t.eq(b"size dropped", now.f_blocks, dev.f_blocks);
            sys_umount2(MP, 0);
        } else {
            t.eq(b"size applied", now.f_blocks, 256);
            sys_umount2(MP, 0);
            restore_dev(&mut t, dev.f_blocks);
        }
    }
    t.done();
}

/// /dev's block limit back to `blocks` after a pre-6.15 devtmpfs mount
/// changed it
fn restore_dev(t: &mut T, blocks: i64) {
    let mut opt = [0u8; 40];
    opt[..10].copy_from_slice(b"nr_blocks=");
    let (mut digits, mut n, mut v) = ([0u8; 20], 0, blocks as u64);
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in 0..n {
        opt[10 + i] = digits[n - 1 - i];
    }
    let r = sys_mount(
        Some(c"devtmpfs"),
        MP,
        Some(c"devtmpfs"),
        0,
        CStr::from_bytes_until_nul(&opt).ok(),
    );
    t.eq(b"restore", r, 0);
    sys_umount2(MP, 0);
    let mut now = LinuxStatFs::default();
    sys_statfs(c"/dev", &mut now);
    t.eq(b"restored", now.f_blocks, blocks);
}

/// O_TMPFILE | `acc`, in `dir`
fn tmpf(dir: &CStr, acc: u32) -> i64 {
    let tmp = hk_syscall::__O_TMPFILE | hk_syscall::O_DIRECTORY;
    sys_open(dir, tmp | acc, 0o600)
}

fn tmpfile() {
    use hk_syscall::{
        AT_EMPTY_PATH, O_EXCL, O_RDONLY, sys_fstat, sys_linkat, sys_read, sys_readlink,
    };
    const AT_FDCWD: i32 = -100;
    const ENOENT: i64 = -2;
    const ENOTDIR: i64 = -20;
    const EOPNOTSUPP: i64 = -95;
    let mut t = T::new(b"TMPFILE_LINK");
    let fd = tmpf(c"/tmp", O_RDWR);
    if !t.ok(b"open", fd >= 0, fd) {
        return t.done();
    }
    let mut s = Stat::default();
    sys_fstat(fd as i32, &mut s);
    t.eq(b"nlink", s.nlink() as i64, 0);
    t.eq(b"mode", i64::from(s.st_mode), 0o100600);
    t.eq(b"write", sys_write(fd as u64, b"hello"), 5);
    let mut buf = [0u8; 128];
    let lp: Path = Path::new().with(b"/proc/self/fd/").with(fd);
    let r = sys_readlink(&lp, &mut buf);
    let name = &buf[..r.max(0) as usize];
    t.ok(
        b"fd link",
        name.starts_with(b"/tmp/#") && name.ends_with(b" (deleted)"),
        r,
    );
    let named = c"/tmp/tmpf_named";
    let l = sys_linkat(fd as i32, c"", AT_FDCWD, named, AT_EMPTY_PATH);
    t.eq(b"linkat", l, 0);
    sys_close(fd as u64);
    let mut s = Stat::default();
    sys_stat(named, &mut s);
    t.eq(b"linked nlink", s.nlink() as i64, 1);
    let rfd = sys_open(named, O_RDONLY, 0);
    let mut rb = [0u8; 8];
    t.eq(b"content", sys_read(rfd as u64, &mut rb), 5);
    t.ok(b"bytes", &rb[..5] == b"hello", 0);
    sys_close(rfd as u64);
    sys_unlink(named);

    // O_EXCL: never linkable
    let fd = tmpf(c"/tmp", O_RDWR | O_EXCL);
    let l = sys_linkat(fd as i32, c"", AT_FDCWD, named, AT_EMPTY_PATH);
    t.eq(b"excl linkat", l, ENOENT);
    sys_close(fd as u64);

    t.eq(b"rdonly", tmpf(c"/tmp", O_RDONLY), EINVAL);
    let no_dir = sys_open(c"/tmp", hk_syscall::__O_TMPFILE | O_RDWR, 0o600);
    t.eq(b"no O_DIRECTORY", no_dir, EINVAL);
    t.eq(b"O_CREAT", tmpf(c"/tmp", O_RDWR | O_CREAT), EINVAL);
    touch(c"/tmp/tmpf_file");
    t.eq(b"file", tmpf(c"/tmp/tmpf_file", O_RDWR), ENOTDIR);
    sys_unlink(c"/tmp/tmpf_file");
    t.eq(b"missing", tmpf(c"/tmp/tmpf_none", O_RDWR), ENOENT);
    t.eq(b"procfs", tmpf(c"/proc", O_RDWR), EOPNOTSUPP);

    // tmpfs: the root and the tmpfile use both inodes; linking it takes none
    if t.eq(b"mount", mount(c"nr_inodes=2"), 0) {
        let fd = tmpf(MP, O_RDWR);
        t.ok(b"tmpfs open", fd >= 0, fd);
        t.eq(b"tmpfs full", tmpf(MP, O_RDWR), ENOSPC);
        let p = c"/tmp/tmpfs_lim/n";
        let l = sys_linkat(fd as i32, c"", AT_FDCWD, p, AT_EMPTY_PATH);
        t.eq(b"tmpfs link", l, 0);
        t.eq(b"ffree", statfs().f_ffree, 0);
        sys_close(fd as u64);
        sys_unlink(p);
        sys_umount2(MP, 0);
    }
    t.done();
}

fn madv_remove() {
    let mut vm = Space::new();
    use hk_syscall::{MADV_REMOVE, MAP_SHARED, PROT_READ, PROT_WRITE};
    const EOPNOTSUPP: i64 = -95;
    let mut t = T::new(b"MADV_REMOVE_TMPFS");
    let path = c"/tmp/madv_rm";
    let fd = sys_open(path, O_CREAT | O_RDWR, 0o644);
    let buf = [b'A'; 8192];
    t.eq(b"write", sys_write(fd as u64, &buf), 8192);
    let m = vm.mmap(0, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd as i32, 0);
    if !t.ok(b"mmap", m > 0, m) {
        return t.done();
    }
    t.eq(b"remove", vm.madvise(m as u64, 4096, MADV_REMOVE), 0);
    // SAFETY: the 8192-byte shared mapping made above
    let (a, b) = unsafe {
        (
            (m as *const u8).read_volatile(),
            ((m + 4096) as *const u8).read_volatile(),
        )
    };
    t.eq(b"hole mapped", i64::from(a), 0);
    t.eq(b"next page", i64::from(b), i64::from(b'A'));
    let mut rd = [1u8; 1];
    sys_pread64(fd as i32, &mut rd, 0);
    t.eq(b"hole read", i64::from(rd[0]), 0);
    let mut s = Stat::default();
    sys_stat(path, &mut s);
    t.eq(b"size", s.st_size, 8192);
    vm.munmap(m as u64, 8192);
    sys_close(fd as u64);
    sys_unlink(path);
    if t.eq(
        b"ramfs",
        sys_mount(Some(c"none"), MP, Some(c"ramfs"), 0, None),
        0,
    ) {
        let fd = sys_open(c"/tmp/tmpfs_lim/r", O_CREAT | O_RDWR, 0o644);
        sys_write(fd as u64, &buf[..4096]);
        let m = vm.mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd as i32, 0);
        t.eq(
            b"ramfs remove",
            vm.madvise(m as u64, 4096, MADV_REMOVE),
            EOPNOTSUPP,
        );
        vm.munmap(m as u64, 4096);
        sys_close(fd as u64);
        sys_unlink(c"/tmp/tmpfs_lim/r");
        sys_umount2(MP, 0);
    }
    t.done();
}

fn falloc() {
    const KEEP_SIZE: i32 = 1;
    const PUNCH_HOLE: i32 = 2;
    const ZERO_RANGE: i32 = 0x10;
    const EOPNOTSUPP: i64 = -95;
    let mut t = T::new(b"TMPFS_FALLOC");
    if !t.eq(b"mount", mount(c"size=16k"), 0) {
        return t.done();
    }
    let fd = sys_open(c"/tmp/tmpfs_lim/f", O_CREAT | O_RDWR, 0o644);
    t.eq(
        b"keep size",
        sys_fallocate(fd as i32, KEEP_SIZE, 0, 8192),
        0,
    );
    let mut s = Stat::default();
    sys_stat(c"/tmp/tmpfs_lim/f", &mut s);
    t.eq(b"size kept", s.st_size, 0);
    t.eq(b"blocks taken", statfs().f_bfree, 2);
    t.eq(
        b"punch",
        sys_fallocate(fd as i32, PUNCH_HOLE | KEEP_SIZE, 0, 8192),
        0,
    );
    t.eq(b"blocks back", statfs().f_bfree, 4);
    t.eq(
        b"zero range",
        sys_fallocate(fd as i32, ZERO_RANGE, 0, 4096),
        EOPNOTSUPP,
    );
    sys_close(fd as u64);
    sys_unlink(c"/tmp/tmpfs_lim/f");
    t.eq(b"umount", sys_umount2(MP, 0), 0);
    t.done();
}

/// st_nlink of `p` (-1 if it cannot be read)
fn nlink(p: &CStr) -> i64 {
    let mut s = Stat::default();
    if sys_stat(p, &mut s) != 0 {
        return -1;
    }
    s.nlink() as i64
}

fn dir_nlink() {
    const RENAME_EXCHANGE: u32 = 2;
    let mut t = T::new(b"TMPFS_DIR_NLINK");
    if !t.eq(b"mount", mount(c"size=64k"), 0) {
        return t.done();
    }
    let (a, b) = (c"/tmp/tmpfs_lim/a", c"/tmp/tmpfs_lim/b");
    t.eq(b"root", nlink(MP), 2);
    t.eq(b"mkdir a", sys_mkdir(a, 0o755), 0);
    t.eq(b"a new", nlink(a), 2);
    t.eq(b"root +a", nlink(MP), 3);
    t.eq(b"mkdir b", sys_mkdir(b, 0o755), 0);
    t.eq(b"root +b", nlink(MP), 4);
    // A file is no link of its directory
    t.eq(b"touch", touch(c"/tmp/tmpfs_lim/a/f"), 0);
    t.eq(b"a +file", nlink(a), 2);
    t.eq(b"mkdir a/s", sys_mkdir(c"/tmp/tmpfs_lim/a/s", 0o755), 0);
    t.eq(b"a +s", nlink(a), 3);

    // To another parent: the count moves
    let mv = sys_rename(c"/tmp/tmpfs_lim/a/s", c"/tmp/tmpfs_lim/b/s");
    t.eq(b"rename a/s b/s", mv, 0);
    t.eq(b"a -s", nlink(a), 2);
    t.eq(b"b +s", nlink(b), 3);
    t.eq(b"s moved", nlink(c"/tmp/tmpfs_lim/b/s"), 2);

    // Onto an empty directory of another parent: the old parent loses
    // one, the new one keeps the replaced directory's
    t.eq(b"mkdir a/x", sys_mkdir(c"/tmp/tmpfs_lim/a/x", 0o755), 0);
    t.eq(b"a +x", nlink(a), 3);
    let fd = sys_open(c"/tmp/tmpfs_lim/a/x", hk_syscall::O_DIRECTORY, 0);
    let mv = sys_rename(c"/tmp/tmpfs_lim/b/s", c"/tmp/tmpfs_lim/a/x");
    t.eq(b"rename b/s a/x", mv, 0);
    t.eq(b"b -s", nlink(b), 2);
    t.eq(b"a same", nlink(a), 3);
    let mut s = Stat::default();
    hk_syscall::sys_fstat(fd as i32, &mut s);
    t.eq(b"replaced dir", s.nlink() as i64, 0);
    sys_close(fd as u64);

    // Onto an empty directory of the same parent: it loses one
    t.eq(b"mkdir a/y", sys_mkdir(c"/tmp/tmpfs_lim/a/y", 0o755), 0);
    t.eq(b"a +y", nlink(a), 4);
    let mv = sys_rename(c"/tmp/tmpfs_lim/a/x", c"/tmp/tmpfs_lim/a/y");
    t.eq(b"rename a/x a/y", mv, 0);
    t.eq(b"a -x", nlink(a), 3);

    // A directory exchanged with a file of another parent
    t.eq(b"touch b/g", touch(c"/tmp/tmpfs_lim/b/g"), 0);
    let x = hk_syscall::sys_renameat2(
        hk_syscall::AT_FDCWD,
        c"/tmp/tmpfs_lim/a/y",
        hk_syscall::AT_FDCWD,
        c"/tmp/tmpfs_lim/b/g",
        RENAME_EXCHANGE,
    );
    t.eq(b"exchange", x, 0);
    t.eq(b"a -y", nlink(a), 2);
    t.eq(b"b +g", nlink(b), 3);

    // rmdir: the parent loses one, the directory both of its own
    let fd = sys_open(c"/tmp/tmpfs_lim/b/g", hk_syscall::O_DIRECTORY, 0);
    t.eq(b"rmdir b/g", sys_rmdir(c"/tmp/tmpfs_lim/b/g"), 0);
    t.eq(b"b -g", nlink(b), 2);
    hk_syscall::sys_fstat(fd as i32, &mut s);
    t.eq(b"removed dir", s.nlink() as i64, 0);
    sys_close(fd as u64);

    sys_unlink(c"/tmp/tmpfs_lim/a/y");
    sys_unlink(c"/tmp/tmpfs_lim/a/f");
    t.eq(b"rmdir a", sys_rmdir(a), 0);
    t.eq(b"rmdir b", sys_rmdir(b), 0);
    t.eq(b"root back", nlink(MP), 2);
    t.eq(b"umount", sys_umount2(MP, 0), 0);
    t.done();
}

/// Linux new_encode_dev: the user dev_t of `major`, `minor`
fn mkdev(major: u64, minor: u64) -> u64 {
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

fn mknod_rdev() {
    const S_IFCHR: u32 = 0o020000;
    const S_IFBLK: u32 = 0o060000;
    const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
    const STATX_BASIC_STATS: u32 = 0x7ff;
    let mut t = T::new(b"MKNOD_RDEV");
    if !t.eq(b"mount", mount(c"size=64k"), 0) {
        return t.done();
    }
    let p = c"/tmp/tmpfs_lim/n";
    let cases: [(&[u8], u32, u64, u64); 5] = [
        (b"chr 1:3", S_IFCHR, 1, 3),
        (b"chr minor 65536", S_IFCHR, 200, 65536),
        (b"blk minor 65537", S_IFBLK, 259, 65537),
        (b"chr minor 0xabcde", S_IFCHR, 0x123, 0xabcde),
        (b"blk largest", S_IFBLK, 0xfff, 0xfffff),
    ];
    for (name, kind, major, minor) in cases {
        let dev = mkdev(major, minor);
        if !t.eq(name, hk_syscall::sys_mknod(p, kind | 0o600, dev), 0) {
            continue;
        }
        let mut s = Stat::default();
        hk_syscall::sys_lstat(p, &mut s);
        t.eq(name, s.st_rdev as i64, dev as i64);
        let mut sx = hk_syscall::Statx::default();
        let flags = AT_SYMLINK_NOFOLLOW;
        hk_syscall::sys_statx(hk_syscall::AT_FDCWD, p, flags, STATX_BASIC_STATS, &mut sx);
        t.eq(name, i64::from(sx.stx_rdev_major), major as i64);
        t.eq(name, i64::from(sx.stx_rdev_minor), minor as i64);
        sys_unlink(p);
    }
    // dev is an unsigned int: bit 32 and up never reach the node
    let dev = mkdev(1, 3);
    let r = hk_syscall::sys_mknod(p, S_IFCHR | 0o600, dev | (0x7 << 32));
    if t.eq(b"mknod high bits", r, 0) {
        let mut s = Stat::default();
        hk_syscall::sys_lstat(p, &mut s);
        t.eq(b"high bits dropped", s.st_rdev as i64, dev as i64);
        sys_unlink(p);
    }
    t.eq(b"umount", sys_umount2(MP, 0), 0);
    t.done();
}

fn owner() {
    let mut t = T::new(b"TMPFS_OWNER");
    let pid = hk_syscall::sys_fork();
    if pid == 0 {
        hk_syscall::sys_setfsgid(5678);
        hk_syscall::sys_setfsuid(1234);
        let code = if mount(c"") != 0 {
            1
        } else {
            let mut s = Stat::default();
            sys_stat(MP, &mut s);
            let mut m = [0u8; 8192];
            let n = read_file(c"/proc/mounts", &mut m).max(0) as usize;
            let want = b"tmpfs /tmp/tmpfs_lim tmpfs rw,relatime,uid=1234,gid=5678,inode64";
            let c = if s.st_uid != 1234 || s.st_gid != 5678 {
                2
            } else if !contains(&m[..n], want) {
                3
            } else {
                0
            };
            sys_umount2(MP, 0);
            c
        };
        hk_syscall::sys_exit(code);
    }
    let mut st = 0i32;
    hk_syscall::sys_wait4(pid, Some(&mut st), 0, None);
    t.eq(b"child", i64::from((st >> 8) & 0xff), 0);
    t.done();
}
