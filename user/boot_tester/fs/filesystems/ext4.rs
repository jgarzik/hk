//! ext4 read-only, read-write, and JBD2 crash-replay boot tests
//! (run identically on both hk and reference Linux).
//!
//! Exercises `/dev/vda4` (built by `tools/mkdisk.sh` with `mkfs.ext4 -O
//! has_journal,extent,64bit,metadata_csum,flex_bg,dir_index,inline_data`):
//! - `EXT4_RO_MOUNT`: read-only mount (autoloads `jbd2.ko` + `ext4.ko` via `request_module`),
//!   `statfs` magic/blocksize, `EROFS` on create
//! - `EXT4_RO_INLINE`: `inline_data` file read + `mmap`
//! - `EXT4_RO_EXTENTS`: 64 KiB extent file buffered + `O_DIRECT` read
//! - `EXT4_RO_SPARSE`: sparse file head, zero hole, tail
//! - `EXT4_RO_LINKS`: fast symlink, slow (>60B) symlink, hardlinks (`st_nlink == 2`)
//! - `EXT4_RO_HTREE`: `dir_index` HTree lookup (present & ENOENT) + `getdents64` count
//! - `EXT4_RO_XATTR`: `getxattr` & `listxattr` on `hello.txt` (`user.hk`, hiding `system.data`)
//! - `EXT4_RW_REMOUNT`: `ro -> rw` remount, write file, `rw -> ro` remount, verify `EROFS`,
//!   `ro -> rw` remount again
//! - `EXT4_RW_FILES`: create/write/readback, inline-to-extent promotion on `hello.txt`,
//!   multi-extent (>4 extents -> depth-1 extent tree), `O_DIRECT` write/read,
//!   `ftruncate` shrink+extend, `fallocate` (`0` + `KEEP_SIZE`), `fsync`
//! - `EXT4_RW_DIRS`: `mkdir`/`rmdir` (`ENOTEMPTY` + empty), `unlink`, `link`, fast+slow
//!   symlinks, `mknod` FIFO, `rename` (same-dir, cross-dir dir `..`, overwrite,
//!   `RENAME_NOREPLACE`, `RENAME_EXCHANGE`), HTree directory mutation
//! - `EXT4_RW_ORPHAN`: unlink-while-open still readable/writable, freed on close in `statfs`
//! - `EXT4_RW_XATTR`: `setxattr` (ibody + external `i_file_acl` block), `XATTR_CREATE` /
//!   `XATTR_REPLACE`, `listxattr`, `removexattr`
//! - `EXT4_RW_PERSIST`: umount + remount RW and verify all mutations survived on disk
//! - `EXT4_JBD2_REPLAY`: craft a real committed JBD2 transaction in inode 8 on raw
//!   `/dev/vda4` overwriting a known file block, mount RW, verify replay applied & cleared
//! - `EXT4_RO_UMOUNT`: clean umount + `jbd2.ko` pinning check + clean unload on hk

use core::ffi::CStr;
use hk_syscall::Space;
use hk_syscall::{
    AT_FDCWD, LinuxDirent64, LinuxStatFs, MAP_PRIVATE, O_CREAT, O_DIRECT, O_DIRECTORY, O_RDONLY,
    O_RDWR, O_TRUNC, O_WRONLY, PROT_READ, Stat, sys_close, sys_delete_module, sys_execve, sys_exit,
    sys_fallocate, sys_fork, sys_fsync, sys_ftruncate, sys_getdents64, sys_getxattr, sys_link,
    sys_listxattr, sys_mkdir, sys_mknod, sys_mount, sys_open, sys_pipe2, sys_pread64, sys_pwrite64,
    sys_read, sys_readlinkat, sys_removexattr, sys_rename, sys_renameat2, sys_rmdir, sys_setxattr,
    sys_stat, sys_statfs, sys_symlink, sys_umount2, sys_unlink, sys_wait4, sys_write,
};

use crate::harness::{R, check, report_r};
use crate::helpers::{host_mode, skip};

const DEV: &CStr = c"/dev/vda4";
const MNT: &CStr = c"/tmp/ext4_ro";
const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const EXT4_SUPER_MAGIC: i64 = 0xef53;

const ENOENT: i64 = -2;
const EAGAIN: i64 = -11;
const EEXIST: i64 = -17;
const EROFS: i64 = -30;
const ENOTEMPTY: i64 = -39;
const ENODATA: i64 = -61;
const EOPNOTSUPP: i64 = -95;

const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;
const FALLOC_FL_KEEP_SIZE: i32 = 1;
const XATTR_CREATE: i32 = 1;
const XATTR_REPLACE: i32 = 2;
const S_IFIFO: u32 = 0o010000;

#[repr(C, align(4096))]
struct AlignedPage([u8; 4096]);

fn read_all(path: &CStr, buf: &mut [u8]) -> i64 {
    let fd = sys_open(path, O_RDONLY, 0);
    if fd < 0 {
        return fd;
    }
    let mut off = 0usize;
    while off < buf.len() {
        let n = sys_read(fd as u64, &mut buf[off..]);
        if n <= 0 {
            sys_close(fd as u64);
            return if n < 0 { n } else { off as i64 };
        }
        off += n as usize;
    }
    sys_close(fd as u64);
    off as i64
}

fn write_file(path: &CStr, data: &[u8]) -> i64 {
    let fd = sys_open(path, O_CREAT | O_WRONLY | O_TRUNC, 0o644);
    if fd < 0 {
        return fd;
    }
    let mut off = 0usize;
    while off < data.len() {
        let n = sys_write(fd as u64, &data[off..]);
        if n <= 0 {
            sys_close(fd as u64);
            return if n < 0 { n } else { -5 };
        }
        off += n as usize;
    }
    sys_close(fd as u64);
    off as i64
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

fn crc32c_raw(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0x82f6_3b78 & mask);
        }
    }
    crc
}

// ============================================================================
// Phase 1: Read-only tests
// ============================================================================

fn test_mount() -> R {
    let _ = sys_mkdir(MNT, 0o755);
    let r = sys_mount(Some(DEV), MNT, Some(c"ext4"), MS_RDONLY, None);
    check(b"mount_ro", r == 0, r)?;

    let mut sfs = LinuxStatFs::default();
    let r = sys_statfs(MNT, &mut sfs);
    check(b"statfs", r == 0, r)?;
    check(b"magic", sfs.f_type == EXT4_SUPER_MAGIC, sfs.f_type)?;
    check(b"bsize", sfs.f_bsize == 4096, sfs.f_bsize)?;

    let w = sys_open(c"/tmp/ext4_ro/ro_fail", O_CREAT | O_WRONLY, 0o644);
    check(b"ro_create_erofs", w == EROFS, w)?;
    Ok(())
}

fn test_inline() -> R {
    let mut vm = Space::new();
    let mut buf = [0u8; 64];
    let n = read_all(c"/tmp/ext4_ro/hello.txt", &mut buf);
    check(b"read_len", n == 11, n)?;
    check(b"read_data", &buf[..11] == b"hello ext4\n", 0)?;

    let fd = sys_open(c"/tmp/ext4_ro/hello.txt", O_RDONLY, 0);
    check(b"open_mmap", fd >= 0, fd)?;
    let addr = vm.mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd as i32, 0);
    sys_close(fd as u64);
    check(b"mmap_ok", addr >= 0, addr)?;
    let matches = vm.is(addr as u64, b"hello ext4\n");
    let _ = vm.munmap(addr as u64, 4096);
    check(b"mmap_data", matches, 0)?;
    Ok(())
}

fn test_extents() -> R {
    let fd = sys_open(c"/tmp/ext4_ro/big.bin", O_RDONLY, 0);
    check(b"open_big", fd >= 0, fd)?;
    let mut buf = [0u8; 4096];
    let mut off = 0usize;
    while off < 65536 {
        let n = sys_read(fd as u64, &mut buf);
        if n <= 0 {
            sys_close(fd as u64);
            return check(b"big_read", false, n);
        }
        let n = n as usize;
        for (i, &b) in buf[..n].iter().enumerate() {
            let idx = off + i;
            let want = ((idx * 31 + 7) & 0xff) as u8;
            if b != want {
                sys_close(fd as u64);
                return check(b"big_pattern", false, idx as i64);
            }
        }
        off += n;
    }
    sys_close(fd as u64);
    check(b"big_total", off == 65536, off as i64)?;

    let dfd = sys_open(c"/tmp/ext4_ro/big.bin", O_RDONLY | O_DIRECT, 0);
    check(b"open_dio", dfd >= 0, dfd)?;
    let mut page = AlignedPage([0u8; 4096]);
    let n = sys_pread64(dfd as i32, &mut page.0[..4096], 0);
    sys_close(dfd as u64);
    check(b"dio_read", n == 4096, n)?;
    for (i, &b) in page.0.iter().enumerate() {
        let want = ((i * 31 + 7) & 0xff) as u8;
        if b != want {
            return check(b"dio_pattern", false, i as i64);
        }
    }
    Ok(())
}

fn test_sparse() -> R {
    let mut st = Stat::default();
    let r = sys_stat(c"/tmp/ext4_ro/sparse.bin", &mut st);
    check(b"stat", r == 0, r)?;
    check(b"size", st.st_size == 65552, st.st_size)?;

    let fd = sys_open(c"/tmp/ext4_ro/sparse.bin", O_RDONLY, 0);
    check(b"open", fd >= 0, fd)?;
    let mut buf = [0u8; 4096];
    let n = sys_pread64(fd as i32, &mut buf[..16], 0);
    check(b"head_len", n == 16, n)?;
    check(b"head_val", &buf[..16] == b"HEAD-EXT4-SPARSE", 0)?;

    buf.fill(0xaa);
    let n = sys_pread64(fd as i32, &mut buf, 32768);
    check(b"hole_len", n == 4096, n)?;
    check(b"hole_zero", buf.iter().all(|&b| b == 0), 0)?;

    let n = sys_pread64(fd as i32, &mut buf[..16], 65536);
    sys_close(fd as u64);
    check(b"tail_len", n == 16, n)?;
    check(b"tail_val", &buf[..16] == b"TAIL-EXT4-SPARSE", 0)?;
    Ok(())
}

fn test_links() -> R {
    let mut target = [0u8; 128];
    let n = sys_readlinkat(AT_FDCWD, c"/tmp/ext4_ro/fast_link", &mut target);
    check(b"fast_len", n == 9, n)?;
    check(b"fast_target", &target[..9] == b"hello.txt", 0)?;

    let mut buf = [0u8; 32];
    let n = read_all(c"/tmp/ext4_ro/fast_link", &mut buf);
    check(b"fast_follow", n == 11 && &buf[..11] == b"hello ext4\n", n)?;

    let want_slow =
        b"sub/nested/../../../../sub/nested/../../../../sub/nested/../../../../sub/nested/deep.txt";
    let n = sys_readlinkat(AT_FDCWD, c"/tmp/ext4_ro/slow_link", &mut target);
    check(b"slow_len", n == want_slow.len() as i64, n)?;
    check(b"slow_target", &target[..want_slow.len()] == want_slow, 0)?;

    let n = read_all(c"/tmp/ext4_ro/sub/nested/deep.txt", &mut buf);
    check(b"deep_read", n == 12 && &buf[..12] == b"nested ext4\n", n)?;

    let mut sa = Stat::default();
    let mut sb = Stat::default();
    check(b"stat_a", sys_stat(c"/tmp/ext4_ro/hard_a", &mut sa) == 0, 0)?;
    check(b"stat_b", sys_stat(c"/tmp/ext4_ro/hard_b", &mut sb) == 0, 0)?;
    check(b"hard_ino", sa.st_ino == sb.st_ino, sa.st_ino as i64)?;
    check(b"hard_nlink", sa.st_nlink == 2, sa.nlink() as i64)?;
    Ok(())
}

fn test_htree() -> R {
    let mut buf = [0u8; 16];
    for (path, want) in [
        (c"/tmp/ext4_ro/htree/entry_000", &b"v000"[..]),
        (c"/tmp/ext4_ro/htree/entry_175", &b"v175"[..]),
        (c"/tmp/ext4_ro/htree/entry_349", &b"v349"[..]),
    ] {
        let n = read_all(path, &mut buf);
        check(b"htree_read", n == 4 && &buf[..4] == want, n)?;
    }

    let r = sys_stat(c"/tmp/ext4_ro/htree/entry_999", &mut Stat::default());
    check(b"htree_enoent", r == ENOENT, r)?;

    let fd = sys_open(c"/tmp/ext4_ro/htree", O_RDONLY | O_DIRECTORY, 0);
    check(b"open_htree", fd >= 0, fd)?;
    let mut dbuf = [0u8; 4096];
    let mut count = 0usize;
    loop {
        let n = sys_getdents64(fd as u64, &mut dbuf);
        if n < 0 {
            sys_close(fd as u64);
            return check(b"getdents", false, n);
        }
        if n == 0 {
            break;
        }
        let mut off = 0usize;
        while off < n as usize {
            // SAFETY: kernel wrote aligned `LinuxDirent64` records within `dbuf[..n]`.
            let d = unsafe { &*(dbuf.as_ptr().add(off).cast::<LinuxDirent64>()) };
            count += 1;
            off += usize::from(d.d_reclen);
        }
    }
    sys_close(fd as u64);
    check(b"htree_count", count == 352, count as i64)?;
    Ok(())
}

fn test_xattr() -> R {
    let path = c"/tmp/ext4_ro/hello.txt";
    let mut val = [0u8; 64];
    let n = sys_getxattr(path, c"user.hk", &mut val);
    check(b"getxattr_len", n == 10, n)?;
    check(b"getxattr_val", &val[..10] == b"ext4-xattr", 0)?;

    let n = sys_getxattr(path, c"system.data", &mut val);
    check(b"hide_system_data", n == EOPNOTSUPP, n)?;

    let mut list = [0u8; 128];
    let n = sys_listxattr(path, &mut list);
    check(b"listxattr_ok", n > 0, n)?;
    let sl = &list[..n as usize];
    check(b"list_has_user_hk", find_subslice(sl, b"user.hk\0"), n)?;
    check(
        b"list_hides_sys_data",
        !find_subslice(sl, b"system.data\0"),
        n,
    )?;
    Ok(())
}

// ============================================================================
// Phase 2: Read-write tests (`ro <-> rw` remount, files, dirs, orphan, xattr, persist)
// ============================================================================

fn test_rw_remount() -> R {
    // Remount ro -> rw
    let r = sys_mount(None, MNT, None, MS_REMOUNT, None);
    check(b"remount_rw", r == 0, r)?;

    let n = write_file(c"/tmp/ext4_ro/remount_ok.txt", b"rw-remount-works\n");
    check(b"write_after_rw", n == 17, n)?;

    // Remount rw -> ro and verify EROFS returns
    let r = sys_mount(None, MNT, None, MS_REMOUNT | MS_RDONLY, None);
    check(b"remount_ro", r == 0, r)?;

    let w = sys_open(c"/tmp/ext4_ro/ro_again", O_CREAT | O_WRONLY, 0o644);
    check(b"erofs_after_ro", w == EROFS, w)?;

    // Back to rw for remaining write tests
    let r = sys_mount(None, MNT, None, MS_REMOUNT, None);
    check(b"remount_rw2", r == 0, r)?;
    Ok(())
}

fn test_rw_files() -> R {
    // 1. Inline-to-extent promotion on `hello.txt` (grow past inline threshold > 4 KiB).
    let fd = sys_open(c"/tmp/ext4_ro/hello.txt", O_RDWR, 0);
    check(b"open_inline_rw", fd >= 0, fd)?;
    let tail = [b'X'; 4100];
    let n = sys_pwrite64(fd as i32, &tail, 11);
    check(b"promote_write", n == 4100, n)?;
    check(b"promote_fsync", sys_fsync(fd as i32) == 0, 0)?;
    sys_close(fd as u64);

    let mut check_buf = [0u8; 4120];
    let n = read_all(c"/tmp/ext4_ro/hello.txt", &mut check_buf);
    check(b"promote_len", n == 4111, n)?;
    check(b"promote_head", &check_buf[..11] == b"hello ext4\n", 0)?;
    check(
        b"promote_tail",
        check_buf[11..4111].iter().all(|&b| b == b'X'),
        0,
    )?;

    // 2. Interleaved writes to two files to force >4 non-contiguous extents (depth-1 extent tree).
    let fa = sys_open(
        c"/tmp/ext4_ro/frag_a.bin",
        O_CREAT | O_RDWR | O_TRUNC,
        0o644,
    );
    let fb = sys_open(
        c"/tmp/ext4_ro/frag_b.bin",
        O_CREAT | O_RDWR | O_TRUNC,
        0o644,
    );
    check(b"open_frags", fa >= 0 && fb >= 0, fa)?;
    let mut blk = [0u8; 4096];
    for step in 0..8usize {
        blk.fill((0x30 + step) as u8);
        let na = sys_pwrite64(fa as i32, &blk, (step * 4096) as i64);
        check(b"frag_a_w", na == 4096, na)?;
        blk.fill((0x80 + step) as u8);
        let nb = sys_pwrite64(fb as i32, &blk, (step * 4096) as i64);
        check(b"frag_b_w", nb == 4096, nb)?;
    }
    sys_close(fb as u64);
    for step in 0..8usize {
        let nr = sys_pread64(fa as i32, &mut blk, (step * 4096) as i64);
        check(b"frag_a_r", nr == 4096, nr)?;
        check(
            b"frag_a_v",
            blk.iter().all(|&b| b == (0x30 + step) as u8),
            step as i64,
        )?;
    }

    // 3. Truncate shrink (partial block) + extend (zero-filled).
    check(b"trunc_shrink", sys_ftruncate(fa as i32, 5000) == 0, 0)?;
    let mut st = Stat::default();
    check(
        b"stat_shrink",
        sys_stat(c"/tmp/ext4_ro/frag_a.bin", &mut st) == 0 && st.st_size == 5000,
        st.st_size,
    )?;
    check(b"trunc_extend", sys_ftruncate(fa as i32, 12288) == 0, 0)?;
    let nr = sys_pread64(fa as i32, &mut blk, 4096);
    check(b"trunc_part_r", nr == 4096, nr)?;
    check(b"trunc_part_keep", blk[..904].iter().all(|&b| b == 0x31), 0)?;
    check(b"trunc_part_zero", blk[904..].iter().all(|&b| b == 0), 0)?;
    let nr = sys_pread64(fa as i32, &mut blk, 8192);
    check(
        b"trunc_ext_zero",
        nr == 4096 && blk.iter().all(|&b| b == 0),
        nr,
    )?;
    sys_close(fa as u64);

    // 4. O_DIRECT write + readback.
    let dfd = sys_open(
        c"/tmp/ext4_ro/dio_rw.bin",
        O_CREAT | O_RDWR | O_TRUNC | O_DIRECT,
        0o644,
    );
    check(b"open_dio_rw", dfd >= 0, dfd)?;
    let wpage = AlignedPage([0x5a; 4096]);
    let nw = sys_pwrite64(dfd as i32, &wpage.0[..4096], 0);
    check(b"dio_w", nw == 4096, nw)?;
    let mut rpage = AlignedPage([0u8; 4096]);
    let nr = sys_pread64(dfd as i32, &mut rpage.0[..4096], 0);
    sys_close(dfd as u64);
    check(
        b"dio_r",
        nr == 4096 && rpage.0.iter().all(|&b| b == 0x5a),
        nr,
    )?;

    // 5. fallocate (mode 0 and KEEP_SIZE).
    let ffd = sys_open(
        c"/tmp/ext4_ro/falloc.bin",
        O_CREAT | O_RDWR | O_TRUNC,
        0o644,
    );
    check(b"open_falloc", ffd >= 0, ffd)?;
    let r = sys_fallocate(ffd as i32, 0, 0, 8192);
    check(b"falloc_0", r == 0, r)?;
    check(
        b"falloc_sz",
        sys_stat(c"/tmp/ext4_ro/falloc.bin", &mut st) == 0 && st.st_size == 8192,
        st.st_size,
    )?;
    let r = sys_fallocate(ffd as i32, FALLOC_FL_KEEP_SIZE, 8192, 4096);
    check(b"falloc_keep", r == 0, r)?;
    check(
        b"falloc_keep_sz",
        sys_stat(c"/tmp/ext4_ro/falloc.bin", &mut st) == 0 && st.st_size == 8192,
        st.st_size,
    )?;
    sys_close(ffd as u64);
    Ok(())
}

fn test_rw_dirs() -> R {
    // mkdir + rmdir (ENOTEMPTY then empty)
    check(b"mkdir_a", sys_mkdir(c"/tmp/ext4_ro/rwdir", 0o755) == 0, 0)?;
    check(
        b"mkdir_sub",
        sys_mkdir(c"/tmp/ext4_ro/rwdir/child", 0o755) == 0,
        0,
    )?;
    let r = sys_rmdir(c"/tmp/ext4_ro/rwdir");
    check(b"rmdir_nonempty", r == ENOTEMPTY, r)?;
    check(
        b"rmdir_child",
        sys_rmdir(c"/tmp/ext4_ro/rwdir/child") == 0,
        0,
    )?;

    // Hardlink + unlink
    check(
        b"write_orig",
        write_file(c"/tmp/ext4_ro/rwdir/orig", b"hardlink-data") == 13,
        0,
    )?;
    check(
        b"link",
        sys_link(c"/tmp/ext4_ro/rwdir/orig", c"/tmp/ext4_ro/rwdir/hlink") == 0,
        0,
    )?;
    let mut st = Stat::default();
    check(
        b"nlink2",
        sys_stat(c"/tmp/ext4_ro/rwdir/hlink", &mut st) == 0 && st.st_nlink == 2,
        st.nlink() as i64,
    )?;
    check(
        b"unlink_orig",
        sys_unlink(c"/tmp/ext4_ro/rwdir/orig") == 0,
        0,
    )?;
    check(
        b"nlink1",
        sys_stat(c"/tmp/ext4_ro/rwdir/hlink", &mut st) == 0 && st.st_nlink == 1,
        st.nlink() as i64,
    )?;

    // Fast + slow symlinks + FIFO mknod
    check(
        b"sym_fast",
        sys_symlink(c"hlink", c"/tmp/ext4_ro/rwdir/s_fast") == 0,
        0,
    )?;
    let slow_t = c"../rwdir/../rwdir/../rwdir/../rwdir/../rwdir/../rwdir/../rwdir/hlink";
    check(
        b"sym_slow",
        sys_symlink(slow_t, c"/tmp/ext4_ro/rwdir/s_slow") == 0,
        0,
    )?;
    let mut rbuf = [0u8; 32];
    let n = read_all(c"/tmp/ext4_ro/rwdir/s_slow", &mut rbuf);
    check(
        b"sym_slow_read",
        n == 13 && &rbuf[..13] == b"hardlink-data",
        n,
    )?;
    check(
        b"mknod_fifo",
        sys_mknod(c"/tmp/ext4_ro/rwdir/pipe0", S_IFIFO | 0o644, 0) == 0,
        0,
    )?;

    // Rename: same-dir, RENAME_NOREPLACE, RENAME_EXCHANGE, cross-dir dir move
    check(
        b"w_r1",
        write_file(c"/tmp/ext4_ro/rwdir/r1", b"one") == 3,
        0,
    )?;
    check(
        b"w_r2",
        write_file(c"/tmp/ext4_ro/rwdir/r2", b"two") == 3,
        0,
    )?;
    let r = sys_renameat2(
        AT_FDCWD,
        c"/tmp/ext4_ro/rwdir/r1",
        AT_FDCWD,
        c"/tmp/ext4_ro/rwdir/r2",
        RENAME_NOREPLACE,
    );
    check(b"rename_noreplace", r == EEXIST, r)?;

    let r = sys_renameat2(
        AT_FDCWD,
        c"/tmp/ext4_ro/rwdir/r1",
        AT_FDCWD,
        c"/tmp/ext4_ro/rwdir/r2",
        RENAME_EXCHANGE,
    );
    check(b"rename_exchange", r == 0, r)?;
    let n1 = read_all(c"/tmp/ext4_ro/rwdir/r1", &mut rbuf);
    check(b"exch_r1", n1 == 3 && &rbuf[..3] == b"two", n1)?;
    let n2 = read_all(c"/tmp/ext4_ro/rwdir/r2", &mut rbuf);
    check(b"exch_r2", n2 == 3 && &rbuf[..3] == b"one", n2)?;

    check(
        b"mkdir_d1",
        sys_mkdir(c"/tmp/ext4_ro/rwdir/d1", 0o755) == 0,
        0,
    )?;
    check(
        b"mkdir_d2",
        sys_mkdir(c"/tmp/ext4_ro/rwdir/d2", 0o755) == 0,
        0,
    )?;
    check(
        b"rename_cross_dir",
        sys_rename(c"/tmp/ext4_ro/rwdir/d1", c"/tmp/ext4_ro/rwdir/d2/d1_moved") == 0,
        0,
    )?;
    // Verify `..` inside moved dir resolves to `d2` (so `d2/d1_moved/..` == `d2`).
    let mut s_d2 = Stat::default();
    let mut s_dd = Stat::default();
    check(
        b"stat_d2",
        sys_stat(c"/tmp/ext4_ro/rwdir/d2", &mut s_d2) == 0,
        0,
    )?;
    check(
        b"stat_dotdot",
        sys_stat(c"/tmp/ext4_ro/rwdir/d2/d1_moved/..", &mut s_dd) == 0,
        0,
    )?;
    check(
        b"dotdot_ino",
        s_d2.st_ino == s_dd.st_ino,
        s_dd.st_ino as i64,
    )?;

    // Mutate HTree directory (`htree/`): add `entry_999` and remove `entry_000`.
    check(
        b"htree_add",
        write_file(c"/tmp/ext4_ro/htree/entry_999", b"v999") == 4,
        0,
    )?;
    check(
        b"htree_del",
        sys_unlink(c"/tmp/ext4_ro/htree/entry_000") == 0,
        0,
    )?;
    let n = read_all(c"/tmp/ext4_ro/htree/entry_999", &mut rbuf);
    check(b"htree_new_r", n == 4 && &rbuf[..4] == b"v999", n)?;
    let n = read_all(c"/tmp/ext4_ro/htree/entry_175", &mut rbuf);
    check(b"htree_keep_r", n == 4 && &rbuf[..4] == b"v175", n)?;
    let r = sys_stat(c"/tmp/ext4_ro/htree/entry_000", &mut Stat::default());
    check(b"htree_del_gone", r == ENOENT, r)?;
    Ok(())
}

fn test_rw_orphan() -> R {
    let path = c"/tmp/ext4_ro/orphan_open.bin";
    let fd = sys_open(path, O_CREAT | O_RDWR | O_TRUNC, 0o644);
    check(b"open_orphan", fd >= 0, fd)?;
    let data = [0x42u8; 16384];
    let n = sys_pwrite64(fd as i32, &data, 0);
    check(b"write_orphan", n == 16384, n)?;
    check(b"fsync_orphan", sys_fsync(fd as i32) == 0, 0)?;

    let mut s_before = LinuxStatFs::default();
    check(b"sfs_before", sys_statfs(MNT, &mut s_before) == 0, 0)?;

    // Unlink while open: file stays readable/writable via open fd, not freed yet.
    check(b"unlink_orphan", sys_unlink(path) == 0, 0)?;
    let mut rbuf = [0u8; 64];
    let nr = sys_pread64(fd as i32, &mut rbuf, 8192);
    check(
        b"read_unlinked",
        nr == 64 && rbuf.iter().all(|&b| b == 0x42),
        nr,
    )?;

    // Close triggers eviction: orphan removed, 4 blocks + 1 inode freed.
    sys_close(fd as u64);
    let mut s_after = LinuxStatFs::default();
    check(b"sfs_after", sys_statfs(MNT, &mut s_after) == 0, 0)?;
    check(
        b"orphan_ino_freed",
        s_after.f_ffree > s_before.f_ffree,
        s_after.f_ffree - s_before.f_ffree,
    )?;
    check(
        b"orphan_blk_freed",
        s_after.f_bfree >= s_before.f_bfree + 4,
        s_after.f_bfree - s_before.f_bfree,
    )?;
    Ok(())
}

fn test_rw_xattr() -> R {
    let path = c"/tmp/ext4_ro/rwdir/hlink";
    // 1. Small ibody xattr + XATTR_CREATE + XATTR_REPLACE
    let r = sys_setxattr(path, c"user.small", b"v1", XATTR_CREATE);
    check(b"set_small", r == 0, r)?;
    let r = sys_setxattr(path, c"user.small", b"v2", XATTR_CREATE);
    check(b"create_eexist", r == EEXIST, r)?;
    let r = sys_setxattr(path, c"user.small", b"v2-rep", XATTR_REPLACE);
    check(b"replace_ok", r == 0, r)?;

    // 2. Large external-block xattr (512 bytes overflows 256B inode ibody -> i_file_acl)
    let big = [b'Z'; 512];
    let r = sys_setxattr(path, c"user.big", &big, 0);
    check(b"set_big", r == 0, r)?;

    let mut out = [0u8; 600];
    let n = sys_getxattr(path, c"user.small", &mut out);
    check(b"get_small", n == 6 && &out[..6] == b"v2-rep", n)?;
    let n = sys_getxattr(path, c"user.big", &mut out);
    check(
        b"get_big",
        n == 512 && out[..512].iter().all(|&b| b == b'Z'),
        n,
    )?;

    let mut list = [0u8; 128];
    let n = sys_listxattr(path, &mut list);
    check(
        b"list_both",
        n > 0
            && find_subslice(&list[..n as usize], b"user.small\0")
            && find_subslice(&list[..n as usize], b"user.big\0"),
        n,
    )?;

    // 3. Remove big xattr (frees external block) while keeping user.small for persist test.
    let r = sys_removexattr(path, c"user.big");
    check(b"rm_big", r == 0, r)?;
    let n = sys_getxattr(path, c"user.big", &mut out);
    check(b"rm_big_gone", n == ENODATA, n)?;
    Ok(())
}

fn test_rw_persist() -> R {
    // Also create the target file for the JBD2 replay test before unmounting.
    let mut before = [b'A'; 4096];
    before[..18].copy_from_slice(b"BEFORE-JBD2-REPLAY");
    check(
        b"create_jbd2_tgt",
        write_file(c"/tmp/ext4_ro/jbd2_tgt.bin", &before) == 4096,
        0,
    )?;

    // Clean unmount + remount RW to prove all data & metadata persisted on disk.
    let r = sys_umount2(MNT, 0);
    check(b"umount_1", r == 0, r)?;
    let r = sys_mount(Some(DEV), MNT, Some(c"ext4"), 0, None);
    check(b"remount_fresh", r == 0, r)?;

    let mut buf = [0u8; 64];
    let n = read_all(c"/tmp/ext4_ro/remount_ok.txt", &mut buf);
    check(
        b"persist_file",
        n == 17 && &buf[..17] == b"rw-remount-works\n",
        n,
    )?;

    let n = read_all(c"/tmp/ext4_ro/rwdir/r1", &mut buf);
    check(b"persist_rename", n == 3 && &buf[..3] == b"two", n)?;

    let n = read_all(c"/tmp/ext4_ro/htree/entry_999", &mut buf);
    check(b"persist_htree", n == 4 && &buf[..4] == b"v999", n)?;

    let n = sys_getxattr(c"/tmp/ext4_ro/rwdir/hlink", c"user.small", &mut buf);
    check(b"persist_xattr", n == 6 && &buf[..6] == b"v2-rep", n)?;
    Ok(())
}

/// Craft a real committed JBD2 transaction directly on raw `/dev/vda4` inside journal
/// inode 8 overwriting `jbd2_tgt.bin`'s physical data block, then mount RW and verify
/// both hk `jbd2.ko` and Linux `jbd2` replay the transaction cleanly.
fn test_jbd2_replay() -> R {
    let mut st = Stat::default();
    check(
        b"stat_tgt",
        sys_stat(c"/tmp/ext4_ro/jbd2_tgt.bin", &mut st) == 0,
        0,
    )?;
    let tgt_ino = st.st_ino as u32;

    // Unmount so raw block writes don't race a live mount.
    check(b"umount_pre_jbd2", sys_umount2(MNT, 0) == 0, 0)?;

    let bfd = sys_open(DEV, O_RDWR, 0);
    check(b"open_raw_vda4", bfd >= 0, bfd)?;

    let r = (|| -> R {
        // Parse ext4 superblock at byte 1024.
        let mut sb = [0u8; 1024];
        check(
            b"read_sb",
            sys_pread64(bfd as i32, &mut sb, 1024) == 1024,
            0,
        )?;
        let bs = 1024u64 << u32::from_le_bytes([sb[0x18], sb[0x19], sb[0x1a], sb[0x1b]]);
        let ipg = u32::from_le_bytes([sb[0x28], sb[0x29], sb[0x2a], sb[0x2b]]);
        let inode_size = u64::from(u16::from_le_bytes([sb[0x58], sb[0x59]]));
        let desc_size = u64::from(u16::from_le_bytes([sb[0xfe], sb[0xff]]));
        check(
            b"sb_4k",
            bs == 4096 && inode_size >= 128 && desc_size >= 64,
            bs as i64,
        )?;

        // Helper: find physical extent 0 block of 1-based `ino`.
        let find_first_extent = |ino: u32| -> Result<u64, (&'static [u8], i64)> {
            let g = u64::from((ino - 1) / ipg);
            let rel = u64::from((ino - 1) % ipg);
            let mut gd = [0u8; 64];
            let gdt_off = 4096 + g * desc_size;
            if sys_pread64(bfd as i32, &mut gd, gdt_off as i64) != 64 {
                return Err((b"read_gd", -5));
            }
            let itbl = u64::from(u32::from_le_bytes([gd[8], gd[9], gd[10], gd[11]]))
                | (u64::from(u32::from_le_bytes([gd[0x28], gd[0x29], gd[0x2a], gd[0x2b]])) << 32);
            let mut raw = [0u8; 256];
            let ioff = itbl * bs + rel * inode_size;
            if sys_pread64(bfd as i32, &mut raw, ioff as i64) != 256 {
                return Err((b"read_ino", -5));
            }
            // Extent header at 0x28 (12 bytes), first leaf extent at 0x34 (12 bytes).
            let magic = u16::from_le_bytes([raw[0x28], raw[0x29]]);
            if magic != 0xf30a {
                return Err((b"ext_magic", i64::from(magic)));
            }
            let lo = u64::from(u32::from_le_bytes([
                raw[0x34 + 8],
                raw[0x34 + 9],
                raw[0x34 + 10],
                raw[0x34 + 11],
            ]));
            let hi = u64::from(u16::from_le_bytes([raw[0x34 + 6], raw[0x34 + 7]]));
            Ok(lo | (hi << 32))
        };

        let j0 = find_first_extent(8)?;
        let tgt_pblk = find_first_extent(tgt_ino)?;

        // Read journal superblock at block j0.
        let mut jsb = [0u8; 4096];
        check(
            b"read_jsb",
            sys_pread64(bfd as i32, &mut jsb, (j0 * bs) as i64) == 4096,
            0,
        )?;
        let jmagic = u32::from_be_bytes([jsb[0], jsb[1], jsb[2], jsb[3]]);
        check(b"jmagic", jmagic == 0xc03b_3998, i64::from(jmagic))?;
        let jfirst = u32::from_be_bytes([jsb[20], jsb[21], jsb[22], jsb[23]]);
        let jseq = u32::from_be_bytes([jsb[24], jsb[25], jsb[26], jsb[27]]);
        let fincompat = u32::from_be_bytes([jsb[40], jsb[41], jsb[42], jsb[43]]);
        let is_64 = fincompat & 0x02 != 0;
        let is_v2 = fincompat & 0x08 != 0;
        let is_v3 = fincompat & 0x10 != 0;
        let has_csum = is_v2 || is_v3;
        let mut juuid = [0u8; 16];
        juuid.copy_from_slice(&jsb[48..64]);
        let jseed = crc32c_raw(!0u32, &juuid);

        // Build replacement data block for `tgt_pblk`.
        let mut data_blk = [b'R'; 4096];
        data_blk[..18].copy_from_slice(b"AFTER-JBD2-REPLAY!");

        // Build JBD2 descriptor block (type=1, seq=jseq).
        let mut desc = [0u8; 4096];
        desc[0..4].copy_from_slice(&0xc03b_3998u32.to_be_bytes());
        desc[4..8].copy_from_slice(&1u32.to_be_bytes());
        desc[8..12].copy_from_slice(&jseq.to_be_bytes());
        let data_csum = {
            let c = crc32c_raw(jseed, &jseq.to_be_bytes());
            crc32c_raw(c, &data_blk)
        };
        let fl_last: u32 = 0x08; // JBD2_FLAG_LAST_TAG (no SAME_UUID -> 16B uuid follows)
        let mut off = 12usize;
        if is_v3 {
            desc[off..off + 4].copy_from_slice(&(tgt_pblk as u32).to_be_bytes());
            desc[off + 4..off + 8].copy_from_slice(&fl_last.to_be_bytes());
            desc[off + 8..off + 12].copy_from_slice(&((tgt_pblk >> 32) as u32).to_be_bytes());
            desc[off + 12..off + 16].copy_from_slice(&data_csum.to_be_bytes());
            off += 16;
        } else {
            desc[off..off + 4].copy_from_slice(&(tgt_pblk as u32).to_be_bytes());
            desc[off + 4..off + 6].copy_from_slice(&((data_csum as u16).to_be_bytes()));
            desc[off + 6..off + 8].copy_from_slice(&(fl_last as u16).to_be_bytes());
            off += 8;
            if is_64 {
                desc[off..off + 4].copy_from_slice(&((tgt_pblk >> 32) as u32).to_be_bytes());
                off += 4;
            }
        }
        desc[off..off + 16].copy_from_slice(&juuid);
        if has_csum {
            let c = crc32c_raw(jseed, &desc[..4092]);
            let c = crc32c_raw(c, &[0; 4]);
            desc[4092..4096].copy_from_slice(&c.to_be_bytes());
        }

        // Build JBD2 commit block (type=2, seq=jseq).
        let mut commit = [0u8; 4096];
        commit[0..4].copy_from_slice(&0xc03b_3998u32.to_be_bytes());
        commit[4..8].copy_from_slice(&2u32.to_be_bytes());
        commit[8..12].copy_from_slice(&jseq.to_be_bytes());
        if has_csum {
            let c = crc32c_raw(jseed, &commit);
            commit[16..20].copy_from_slice(&c.to_be_bytes());
        }

        // Write [desc, data, commit] at journal blocks [jfirst, jfirst+1, jfirst+2].
        let j1_off = ((j0 + u64::from(jfirst)) * bs) as i64;
        check(
            b"w_jdesc",
            sys_pwrite64(bfd as i32, &desc, j1_off) == 4096,
            0,
        )?;
        check(
            b"w_jdata",
            sys_pwrite64(bfd as i32, &data_blk, j1_off + 4096) == 4096,
            0,
        )?;
        check(
            b"w_jcommit",
            sys_pwrite64(bfd as i32, &commit, j1_off + 8192) == 4096,
            0,
        )?;

        // Mark journal dirty (`s_start = jfirst`) and update jsb `s_checksum` at `0x0fc`.
        jsb[28..32].copy_from_slice(&jfirst.to_be_bytes());
        if has_csum {
            jsb[0xfc..0x100].fill(0);
            let c = crc32c_raw(!0u32, &jsb[..1024]);
            jsb[0xfc..0x100].copy_from_slice(&c.to_be_bytes());
        }
        check(
            b"w_jsb",
            sys_pwrite64(bfd as i32, &jsb, (j0 * bs) as i64) == 4096,
            0,
        )?;

        // Also mark ext4 superblock INCOMPAT_RECOVER (`0x0004`) + update metadata_csum.
        let mut inc = u32::from_le_bytes([sb[0x60], sb[0x61], sb[0x62], sb[0x63]]);
        inc |= 0x0004;
        sb[0x60..0x64].copy_from_slice(&inc.to_le_bytes());
        let sb_csum = crc32c_raw(!0u32, &sb[..0x3fc]);
        sb[0x3fc..0x400].copy_from_slice(&sb_csum.to_le_bytes());
        check(b"w_sb", sys_pwrite64(bfd as i32, &sb, 1024) == 1024, 0)?;
        check(b"fsync_vda4", sys_fsync(bfd as i32) == 0, 0)?;
        Ok(())
    })();
    sys_close(bfd as u64);
    r?;

    // Mount RW: triggers JBD2 journal recovery!
    let mr = sys_mount(Some(DEV), MNT, Some(c"ext4"), 0, None);
    check(b"mount_replay", mr == 0, mr)?;

    let mut verify = [0u8; 32];
    let n = read_all(c"/tmp/ext4_ro/jbd2_tgt.bin", &mut verify);
    check(b"replay_len", n == 32, n)?;
    check(b"replay_data", &verify[..18] == b"AFTER-JBD2-REPLAY!", 0)?;
    Ok(())
}

/// Concurrent cold-cache reads and execs of files on ext4 from multiple
/// processes at once (regression test for PageGuard::try_lock unlocking a
/// page while another reader's async bio is in flight).
fn test_concurrent_read_exec() -> R {
    const BB_DST: &CStr = c"/tmp/ext4_ro/conc_bb";
    const DATA_DST: &CStr = c"/tmp/ext4_ro/conc_data";
    const DATA_PAGES: usize = 16;
    const ROUNDS: usize = 3;
    const NREADERS: usize = 3;
    const NEXECS: usize = 3;

    // Copy /bin/busybox to ext4 with executable mode.
    let src = sys_open(c"/bin/busybox", O_RDONLY, 0);
    check(b"open_bb", src >= 0, src)?;
    let dst = sys_open(BB_DST, O_CREAT | O_WRONLY | O_TRUNC, 0o755);
    if dst < 0 {
        sys_close(src as u64);
        return Err((b"open_conc_bb", dst));
    }
    let mut chunk = [0u8; 4096];
    let mut copy_err = 0i64;
    loop {
        let n = sys_read(src as u64, &mut chunk);
        if n < 0 {
            copy_err = n;
            break;
        }
        if n == 0 {
            break;
        }
        let mut off = 0usize;
        while off < n as usize {
            let w = sys_write(dst as u64, &chunk[off..n as usize]);
            if w <= 0 {
                copy_err = if w < 0 { w } else { -5 };
                break;
            }
            off += w as usize;
        }
        if copy_err != 0 {
            break;
        }
    }
    let sync_bb = sys_fsync(dst as i32);
    sys_close(src as u64);
    sys_close(dst as u64);
    check(b"copy_bb", copy_err == 0, copy_err)?;
    check(b"fsync_bb", sync_bb == 0, sync_bb)?;

    // Write a 64 KiB patterned file to ext4.
    let dfd = sys_open(DATA_DST, O_CREAT | O_WRONLY | O_TRUNC, 0o644);
    check(b"open_data", dfd >= 0, dfd)?;
    for p in 0..DATA_PAGES {
        chunk.fill((p + 1) as u8);
        let w = sys_write(dfd as u64, &chunk);
        if w != chunk.len() as i64 {
            sys_close(dfd as u64);
            return Err((b"write_data", w));
        }
    }
    let sync_d = sys_fsync(dfd as i32);
    sys_close(dfd as u64);
    check(b"fsync_data", sync_d == 0, sync_d)?;

    for _ in 0..ROUNDS {
        // Cold remount so every page must be read asynchronously from disk.
        let ur = sys_umount2(MNT, 0);
        check(b"cold_umount", ur == 0, ur)?;
        let mr = sys_mount(Some(DEV), MNT, Some(c"ext4"), 0, None);
        check(b"cold_mount", mr == 0, mr)?;

        let mut pfd = [0i32; 2];
        let pr = sys_pipe2(&mut pfd, 0);
        check(b"pipe", pr == 0, pr)?;

        let mut pids = [0i64; NREADERS + NEXECS];
        for (i, slot) in pids.iter_mut().enumerate() {
            let pid = sys_fork();
            if pid == 0 {
                sys_close(pfd[1] as u64);
                let mut go = [0u8; 1];
                if sys_read(pfd[0] as u64, &mut go) != 1 {
                    sys_exit(10);
                }
                sys_close(pfd[0] as u64);
                if i < NREADERS {
                    let fd = sys_open(DATA_DST, O_RDONLY, 0);
                    if fd < 0 {
                        sys_exit(20);
                    }
                    let mut buf = [0u8; 4096];
                    for p in 0..DATA_PAGES {
                        let mut got = 0usize;
                        while got < buf.len() {
                            let n = sys_read(fd as u64, &mut buf[got..]);
                            if n <= 0 {
                                sys_exit(21);
                            }
                            got += n as usize;
                        }
                        if buf.iter().any(|&b| b != (p + 1) as u8) {
                            sys_exit(22);
                        }
                    }
                    sys_close(fd as u64);
                    sys_exit(0);
                } else {
                    let argv = [c"true"];
                    sys_execve(BB_DST, &argv, &[]);
                    sys_exit(30);
                }
            }
            if pid < 0 {
                sys_close(pfd[0] as u64);
                sys_close(pfd[1] as u64);
                return Err((b"fork", pid));
            }
            *slot = pid;
        }
        sys_close(pfd[0] as u64);
        let release = [1u8; NREADERS + NEXECS];
        let wr = sys_write(pfd[1] as u64, &release);
        sys_close(pfd[1] as u64);
        check(b"barrier", wr == release.len() as i64, wr)?;

        let mut bad = 0i64;
        for &pid in &pids {
            let mut st = 0i32;
            let w = sys_wait4(pid, Some(&mut st), 0, None);
            if w != pid || st != 0 {
                bad = if w != pid { -1 } else { i64::from(st) };
            }
        }
        check(b"children", bad == 0, bad)?;
    }

    let _ = sys_unlink(BB_DST);
    let _ = sys_unlink(DATA_DST);
    Ok(())
}

fn test_umount() -> R {
    let r = sys_umount2(MNT, 0);
    check(b"umount", r == 0, r)?;
    let _ = sys_rmdir(MNT);
    if !host_mode() {
        // While `ext4.ko` is loaded, `jbd2.ko` must be pinned (`-EAGAIN`).
        let r = sys_delete_module(c"jbd2", 0);
        check(b"jbd2_pinned", r == EAGAIN, r)?;
        // Unload `ext4.ko` first, then `jbd2.ko` unloads cleanly.
        let r = sys_delete_module(c"ext4", 0);
        check(b"ext4_unload", r == 0, r)?;
        let r = sys_delete_module(c"jbd2", 0);
        check(b"jbd2_unload", r == 0, r)?;
    }
    Ok(())
}

pub fn run_tests() {
    let mut st = Stat::default();
    if sys_stat(DEV, &mut st) != 0 {
        skip(b"EXT4_RO_MOUNT", b"no /dev/vda4");
        return;
    }
    let m = test_mount();
    let mounted = m.is_ok();
    report_r(b"EXT4_RO_MOUNT", m);
    if !mounted {
        return;
    }
    report_r(b"EXT4_RO_INLINE", test_inline());
    report_r(b"EXT4_RO_EXTENTS", test_extents());
    report_r(b"EXT4_RO_SPARSE", test_sparse());
    report_r(b"EXT4_RO_LINKS", test_links());
    report_r(b"EXT4_RO_HTREE", test_htree());
    report_r(b"EXT4_RO_XATTR", test_xattr());
    report_r(b"EXT4_RW_REMOUNT", test_rw_remount());
    report_r(b"EXT4_RW_FILES", test_rw_files());
    report_r(b"EXT4_RW_DIRS", test_rw_dirs());
    report_r(b"EXT4_RW_ORPHAN", test_rw_orphan());
    report_r(b"EXT4_RW_XATTR", test_rw_xattr());
    report_r(b"EXT4_RW_PERSIST", test_rw_persist());
    report_r(b"EXT4_JBD2_REPLAY", test_jbd2_replay());
    report_r(b"EXT4_CONCURRENT_READ_EXEC", test_concurrent_read_exec());
    report_r(b"EXT4_RO_UMOUNT", test_umount());
}
