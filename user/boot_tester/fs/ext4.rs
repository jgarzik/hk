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

use hk_syscall::{
    AT_FDCWD, LinuxDirent64, LinuxStatFs, MAP_PRIVATE, O_CREAT, O_DIRECT, O_DIRECTORY, O_RDONLY,
    O_RDWR, O_TRUNC, O_WRONLY, PROT_READ, Stat, sys_close, sys_delete_module, sys_fallocate,
    sys_fsync, sys_ftruncate, sys_getdents64, sys_getxattr, sys_link, sys_listxattr, sys_mkdir,
    sys_mknod, sys_mmap, sys_mount, sys_munmap, sys_open, sys_pread64, sys_pwrite64, sys_read,
    sys_readlinkat, sys_removexattr, sys_rename, sys_renameat2, sys_rmdir, sys_setxattr, sys_stat,
    sys_statfs, sys_symlink, sys_umount2, sys_unlink, sys_write,
};

use crate::harness::{R, check, report_r};
use crate::helpers::{host_mode, skip};

const DEV: &[u8] = b"/dev/vda4\0";
const MNT: &[u8] = b"/tmp/ext4_ro\0";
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

fn read_all(path: &[u8], buf: &mut [u8]) -> i64 {
    let fd = sys_open(path.as_ptr(), O_RDONLY, 0);
    if fd < 0 {
        return fd;
    }
    let mut off = 0usize;
    while off < buf.len() {
        let n = sys_read(fd as u64, buf[off..].as_mut_ptr(), (buf.len() - off) as u64);
        if n <= 0 {
            sys_close(fd as u64);
            return if n < 0 { n } else { off as i64 };
        }
        off += n as usize;
    }
    sys_close(fd as u64);
    off as i64
}

fn write_file(path: &[u8], data: &[u8]) -> i64 {
    let fd = sys_open(path.as_ptr(), O_CREAT | O_WRONLY | O_TRUNC, 0o644);
    if fd < 0 {
        return fd;
    }
    let mut off = 0usize;
    while off < data.len() {
        let n = sys_write(fd as u64, data[off..].as_ptr(), (data.len() - off) as u64);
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
    let _ = sys_mkdir(MNT.as_ptr(), 0o755);
    let r = sys_mount(DEV.as_ptr(), MNT.as_ptr(), b"ext4\0".as_ptr(), MS_RDONLY, 0);
    check(b"mount_ro", r == 0, r)?;

    let mut sfs = LinuxStatFs::default();
    let r = sys_statfs(MNT.as_ptr(), &mut sfs);
    check(b"statfs", r == 0, r)?;
    check(b"magic", sfs.f_type == EXT4_SUPER_MAGIC, sfs.f_type)?;
    check(b"bsize", sfs.f_bsize == 4096, sfs.f_bsize)?;

    let w = sys_open(
        b"/tmp/ext4_ro/ro_fail\0".as_ptr(),
        O_CREAT | O_WRONLY,
        0o644,
    );
    check(b"ro_create_erofs", w == EROFS, w)?;
    Ok(())
}

fn test_inline() -> R {
    let mut buf = [0u8; 64];
    let n = read_all(b"/tmp/ext4_ro/hello.txt\0", &mut buf);
    check(b"read_len", n == 11, n)?;
    check(b"read_data", &buf[..11] == b"hello ext4\n", 0)?;

    let fd = sys_open(b"/tmp/ext4_ro/hello.txt\0".as_ptr(), O_RDONLY, 0);
    check(b"open_mmap", fd >= 0, fd)?;
    let addr = sys_mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd as i32, 0);
    sys_close(fd as u64);
    check(b"mmap_ok", addr >= 0, addr)?;
    // SAFETY: `addr` is a valid 4096-byte read-only mapping from `sys_mmap`.
    let mapped = unsafe { core::slice::from_raw_parts(addr as *const u8, 11) };
    let matches = mapped == b"hello ext4\n";
    let _ = sys_munmap(addr as u64, 4096);
    check(b"mmap_data", matches, 0)?;
    Ok(())
}

fn test_extents() -> R {
    let fd = sys_open(b"/tmp/ext4_ro/big.bin\0".as_ptr(), O_RDONLY, 0);
    check(b"open_big", fd >= 0, fd)?;
    let mut buf = [0u8; 4096];
    let mut off = 0usize;
    while off < 65536 {
        let n = sys_read(fd as u64, buf.as_mut_ptr(), buf.len() as u64);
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

    let dfd = sys_open(b"/tmp/ext4_ro/big.bin\0".as_ptr(), O_RDONLY | O_DIRECT, 0);
    check(b"open_dio", dfd >= 0, dfd)?;
    let mut page = AlignedPage([0u8; 4096]);
    let n = sys_pread64(dfd as i32, page.0.as_mut_ptr(), 4096, 0);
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
    let r = sys_stat(b"/tmp/ext4_ro/sparse.bin\0".as_ptr(), &mut st);
    check(b"stat", r == 0, r)?;
    check(b"size", st.st_size == 65552, st.st_size)?;

    let fd = sys_open(b"/tmp/ext4_ro/sparse.bin\0".as_ptr(), O_RDONLY, 0);
    check(b"open", fd >= 0, fd)?;
    let mut buf = [0u8; 4096];
    let n = sys_pread64(fd as i32, buf.as_mut_ptr(), 16, 0);
    check(b"head_len", n == 16, n)?;
    check(b"head_val", &buf[..16] == b"HEAD-EXT4-SPARSE", 0)?;

    buf.fill(0xaa);
    let n = sys_pread64(fd as i32, buf.as_mut_ptr(), 4096, 32768);
    check(b"hole_len", n == 4096, n)?;
    check(b"hole_zero", buf.iter().all(|&b| b == 0), 0)?;

    let n = sys_pread64(fd as i32, buf.as_mut_ptr(), 16, 65536);
    sys_close(fd as u64);
    check(b"tail_len", n == 16, n)?;
    check(b"tail_val", &buf[..16] == b"TAIL-EXT4-SPARSE", 0)?;
    Ok(())
}

fn test_links() -> R {
    let mut target = [0u8; 128];
    let n = sys_readlinkat(
        AT_FDCWD,
        b"/tmp/ext4_ro/fast_link\0".as_ptr(),
        target.as_mut_ptr(),
        target.len() as u64,
    );
    check(b"fast_len", n == 9, n)?;
    check(b"fast_target", &target[..9] == b"hello.txt", 0)?;

    let mut buf = [0u8; 32];
    let n = read_all(b"/tmp/ext4_ro/fast_link\0", &mut buf);
    check(b"fast_follow", n == 11 && &buf[..11] == b"hello ext4\n", n)?;

    let want_slow =
        b"sub/nested/../../../../sub/nested/../../../../sub/nested/../../../../sub/nested/deep.txt";
    let n = sys_readlinkat(
        AT_FDCWD,
        b"/tmp/ext4_ro/slow_link\0".as_ptr(),
        target.as_mut_ptr(),
        target.len() as u64,
    );
    check(b"slow_len", n == want_slow.len() as i64, n)?;
    check(b"slow_target", &target[..want_slow.len()] == want_slow, 0)?;

    let n = read_all(b"/tmp/ext4_ro/sub/nested/deep.txt\0", &mut buf);
    check(b"deep_read", n == 12 && &buf[..12] == b"nested ext4\n", n)?;

    let mut sa = Stat::default();
    let mut sb = Stat::default();
    check(
        b"stat_a",
        sys_stat(b"/tmp/ext4_ro/hard_a\0".as_ptr(), &mut sa) == 0,
        0,
    )?;
    check(
        b"stat_b",
        sys_stat(b"/tmp/ext4_ro/hard_b\0".as_ptr(), &mut sb) == 0,
        0,
    )?;
    check(b"hard_ino", sa.st_ino == sb.st_ino, sa.st_ino as i64)?;
    check(b"hard_nlink", sa.st_nlink == 2, sa.st_nlink as i64)?;
    Ok(())
}

fn test_htree() -> R {
    let mut buf = [0u8; 16];
    for (path, want) in [
        (&b"/tmp/ext4_ro/htree/entry_000\0"[..], &b"v000"[..]),
        (&b"/tmp/ext4_ro/htree/entry_175\0"[..], &b"v175"[..]),
        (&b"/tmp/ext4_ro/htree/entry_349\0"[..], &b"v349"[..]),
    ] {
        let n = read_all(path, &mut buf);
        check(b"htree_read", n == 4 && &buf[..4] == want, n)?;
    }

    let r = sys_stat(
        b"/tmp/ext4_ro/htree/entry_999\0".as_ptr(),
        &mut Stat::default(),
    );
    check(b"htree_enoent", r == ENOENT, r)?;

    let fd = sys_open(b"/tmp/ext4_ro/htree\0".as_ptr(), O_RDONLY | O_DIRECTORY, 0);
    check(b"open_htree", fd >= 0, fd)?;
    let mut dbuf = [0u8; 4096];
    let mut count = 0usize;
    loop {
        let n = sys_getdents64(fd as u64, dbuf.as_mut_ptr(), dbuf.len() as u64);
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
    let path = b"/tmp/ext4_ro/hello.txt\0";
    let mut val = [0u8; 64];
    let n = sys_getxattr(
        path.as_ptr(),
        b"user.hk\0".as_ptr(),
        val.as_mut_ptr(),
        val.len(),
    );
    check(b"getxattr_len", n == 10, n)?;
    check(b"getxattr_val", &val[..10] == b"ext4-xattr", 0)?;

    let n = sys_getxattr(
        path.as_ptr(),
        b"system.data\0".as_ptr(),
        val.as_mut_ptr(),
        val.len(),
    );
    check(b"hide_system_data", n == EOPNOTSUPP, n)?;

    let mut list = [0u8; 128];
    let n = sys_listxattr(path.as_ptr(), list.as_mut_ptr(), list.len());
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
    let r = sys_mount(
        core::ptr::null(),
        MNT.as_ptr(),
        core::ptr::null(),
        MS_REMOUNT,
        0,
    );
    check(b"remount_rw", r == 0, r)?;

    let n = write_file(b"/tmp/ext4_ro/remount_ok.txt\0", b"rw-remount-works\n");
    check(b"write_after_rw", n == 17, n)?;

    // Remount rw -> ro and verify EROFS returns
    let r = sys_mount(
        core::ptr::null(),
        MNT.as_ptr(),
        core::ptr::null(),
        MS_REMOUNT | MS_RDONLY,
        0,
    );
    check(b"remount_ro", r == 0, r)?;

    let w = sys_open(
        b"/tmp/ext4_ro/ro_again\0".as_ptr(),
        O_CREAT | O_WRONLY,
        0o644,
    );
    check(b"erofs_after_ro", w == EROFS, w)?;

    // Back to rw for remaining write tests
    let r = sys_mount(
        core::ptr::null(),
        MNT.as_ptr(),
        core::ptr::null(),
        MS_REMOUNT,
        0,
    );
    check(b"remount_rw2", r == 0, r)?;
    Ok(())
}

fn test_rw_files() -> R {
    // 1. Inline-to-extent promotion on `hello.txt` (grow past inline threshold > 4 KiB).
    let fd = sys_open(b"/tmp/ext4_ro/hello.txt\0".as_ptr(), O_RDWR, 0);
    check(b"open_inline_rw", fd >= 0, fd)?;
    let tail = [b'X'; 4100];
    let n = sys_pwrite64(fd as i32, tail.as_ptr(), tail.len() as u64, 11);
    check(b"promote_write", n == 4100, n)?;
    check(b"promote_fsync", sys_fsync(fd as i32) == 0, 0)?;
    sys_close(fd as u64);

    let mut check_buf = [0u8; 4120];
    let n = read_all(b"/tmp/ext4_ro/hello.txt\0", &mut check_buf);
    check(b"promote_len", n == 4111, n)?;
    check(b"promote_head", &check_buf[..11] == b"hello ext4\n", 0)?;
    check(
        b"promote_tail",
        check_buf[11..4111].iter().all(|&b| b == b'X'),
        0,
    )?;

    // 2. Interleaved writes to two files to force >4 non-contiguous extents (depth-1 extent tree).
    let fa = sys_open(
        b"/tmp/ext4_ro/frag_a.bin\0".as_ptr(),
        O_CREAT | O_RDWR | O_TRUNC,
        0o644,
    );
    let fb = sys_open(
        b"/tmp/ext4_ro/frag_b.bin\0".as_ptr(),
        O_CREAT | O_RDWR | O_TRUNC,
        0o644,
    );
    check(b"open_frags", fa >= 0 && fb >= 0, fa)?;
    let mut blk = [0u8; 4096];
    for step in 0..8usize {
        blk.fill((0x30 + step) as u8);
        let na = sys_pwrite64(fa as i32, blk.as_ptr(), 4096, (step * 4096) as i64);
        check(b"frag_a_w", na == 4096, na)?;
        blk.fill((0x80 + step) as u8);
        let nb = sys_pwrite64(fb as i32, blk.as_ptr(), 4096, (step * 4096) as i64);
        check(b"frag_b_w", nb == 4096, nb)?;
    }
    sys_close(fb as u64);
    for step in 0..8usize {
        let nr = sys_pread64(fa as i32, blk.as_mut_ptr(), 4096, (step * 4096) as i64);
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
        sys_stat(b"/tmp/ext4_ro/frag_a.bin\0".as_ptr(), &mut st) == 0 && st.st_size == 5000,
        st.st_size,
    )?;
    check(b"trunc_extend", sys_ftruncate(fa as i32, 12288) == 0, 0)?;
    let nr = sys_pread64(fa as i32, blk.as_mut_ptr(), 4096, 4096);
    check(b"trunc_part_r", nr == 4096, nr)?;
    check(b"trunc_part_keep", blk[..904].iter().all(|&b| b == 0x31), 0)?;
    check(b"trunc_part_zero", blk[904..].iter().all(|&b| b == 0), 0)?;
    let nr = sys_pread64(fa as i32, blk.as_mut_ptr(), 4096, 8192);
    check(
        b"trunc_ext_zero",
        nr == 4096 && blk.iter().all(|&b| b == 0),
        nr,
    )?;
    sys_close(fa as u64);

    // 4. O_DIRECT write + readback.
    let dfd = sys_open(
        b"/tmp/ext4_ro/dio_rw.bin\0".as_ptr(),
        O_CREAT | O_RDWR | O_TRUNC | O_DIRECT,
        0o644,
    );
    check(b"open_dio_rw", dfd >= 0, dfd)?;
    let wpage = AlignedPage([0x5a; 4096]);
    let nw = sys_pwrite64(dfd as i32, wpage.0.as_ptr(), 4096, 0);
    check(b"dio_w", nw == 4096, nw)?;
    let mut rpage = AlignedPage([0u8; 4096]);
    let nr = sys_pread64(dfd as i32, rpage.0.as_mut_ptr(), 4096, 0);
    sys_close(dfd as u64);
    check(
        b"dio_r",
        nr == 4096 && rpage.0.iter().all(|&b| b == 0x5a),
        nr,
    )?;

    // 5. fallocate (mode 0 and KEEP_SIZE).
    let ffd = sys_open(
        b"/tmp/ext4_ro/falloc.bin\0".as_ptr(),
        O_CREAT | O_RDWR | O_TRUNC,
        0o644,
    );
    check(b"open_falloc", ffd >= 0, ffd)?;
    let r = sys_fallocate(ffd as i32, 0, 0, 8192);
    check(b"falloc_0", r == 0, r)?;
    check(
        b"falloc_sz",
        sys_stat(b"/tmp/ext4_ro/falloc.bin\0".as_ptr(), &mut st) == 0 && st.st_size == 8192,
        st.st_size,
    )?;
    let r = sys_fallocate(ffd as i32, FALLOC_FL_KEEP_SIZE, 8192, 4096);
    check(b"falloc_keep", r == 0, r)?;
    check(
        b"falloc_keep_sz",
        sys_stat(b"/tmp/ext4_ro/falloc.bin\0".as_ptr(), &mut st) == 0 && st.st_size == 8192,
        st.st_size,
    )?;
    sys_close(ffd as u64);
    Ok(())
}

fn test_rw_dirs() -> R {
    // mkdir + rmdir (ENOTEMPTY then empty)
    check(
        b"mkdir_a",
        sys_mkdir(b"/tmp/ext4_ro/rwdir\0".as_ptr(), 0o755) == 0,
        0,
    )?;
    check(
        b"mkdir_sub",
        sys_mkdir(b"/tmp/ext4_ro/rwdir/child\0".as_ptr(), 0o755) == 0,
        0,
    )?;
    let r = sys_rmdir(b"/tmp/ext4_ro/rwdir\0".as_ptr());
    check(b"rmdir_nonempty", r == ENOTEMPTY, r)?;
    check(
        b"rmdir_child",
        sys_rmdir(b"/tmp/ext4_ro/rwdir/child\0".as_ptr()) == 0,
        0,
    )?;

    // Hardlink + unlink
    check(
        b"write_orig",
        write_file(b"/tmp/ext4_ro/rwdir/orig\0", b"hardlink-data") == 13,
        0,
    )?;
    check(
        b"link",
        sys_link(
            b"/tmp/ext4_ro/rwdir/orig\0".as_ptr(),
            b"/tmp/ext4_ro/rwdir/hlink\0".as_ptr(),
        ) == 0,
        0,
    )?;
    let mut st = Stat::default();
    check(
        b"nlink2",
        sys_stat(b"/tmp/ext4_ro/rwdir/hlink\0".as_ptr(), &mut st) == 0 && st.st_nlink == 2,
        st.st_nlink as i64,
    )?;
    check(
        b"unlink_orig",
        sys_unlink(b"/tmp/ext4_ro/rwdir/orig\0".as_ptr()) == 0,
        0,
    )?;
    check(
        b"nlink1",
        sys_stat(b"/tmp/ext4_ro/rwdir/hlink\0".as_ptr(), &mut st) == 0 && st.st_nlink == 1,
        st.st_nlink as i64,
    )?;

    // Fast + slow symlinks + FIFO mknod
    check(
        b"sym_fast",
        sys_symlink(b"hlink\0".as_ptr(), b"/tmp/ext4_ro/rwdir/s_fast\0".as_ptr()) == 0,
        0,
    )?;
    let slow_t = b"../rwdir/../rwdir/../rwdir/../rwdir/../rwdir/../rwdir/../rwdir/hlink\0";
    check(
        b"sym_slow",
        sys_symlink(slow_t.as_ptr(), b"/tmp/ext4_ro/rwdir/s_slow\0".as_ptr()) == 0,
        0,
    )?;
    let mut rbuf = [0u8; 32];
    let n = read_all(b"/tmp/ext4_ro/rwdir/s_slow\0", &mut rbuf);
    check(
        b"sym_slow_read",
        n == 13 && &rbuf[..13] == b"hardlink-data",
        n,
    )?;
    check(
        b"mknod_fifo",
        sys_mknod(b"/tmp/ext4_ro/rwdir/pipe0\0".as_ptr(), S_IFIFO | 0o644, 0) == 0,
        0,
    )?;

    // Rename: same-dir, RENAME_NOREPLACE, RENAME_EXCHANGE, cross-dir dir move
    check(
        b"w_r1",
        write_file(b"/tmp/ext4_ro/rwdir/r1\0", b"one") == 3,
        0,
    )?;
    check(
        b"w_r2",
        write_file(b"/tmp/ext4_ro/rwdir/r2\0", b"two") == 3,
        0,
    )?;
    let r = sys_renameat2(
        AT_FDCWD,
        b"/tmp/ext4_ro/rwdir/r1\0".as_ptr(),
        AT_FDCWD,
        b"/tmp/ext4_ro/rwdir/r2\0".as_ptr(),
        RENAME_NOREPLACE,
    );
    check(b"rename_noreplace", r == EEXIST, r)?;

    let r = sys_renameat2(
        AT_FDCWD,
        b"/tmp/ext4_ro/rwdir/r1\0".as_ptr(),
        AT_FDCWD,
        b"/tmp/ext4_ro/rwdir/r2\0".as_ptr(),
        RENAME_EXCHANGE,
    );
    check(b"rename_exchange", r == 0, r)?;
    let n1 = read_all(b"/tmp/ext4_ro/rwdir/r1\0", &mut rbuf);
    check(b"exch_r1", n1 == 3 && &rbuf[..3] == b"two", n1)?;
    let n2 = read_all(b"/tmp/ext4_ro/rwdir/r2\0", &mut rbuf);
    check(b"exch_r2", n2 == 3 && &rbuf[..3] == b"one", n2)?;

    check(
        b"mkdir_d1",
        sys_mkdir(b"/tmp/ext4_ro/rwdir/d1\0".as_ptr(), 0o755) == 0,
        0,
    )?;
    check(
        b"mkdir_d2",
        sys_mkdir(b"/tmp/ext4_ro/rwdir/d2\0".as_ptr(), 0o755) == 0,
        0,
    )?;
    check(
        b"rename_cross_dir",
        sys_rename(
            b"/tmp/ext4_ro/rwdir/d1\0".as_ptr(),
            b"/tmp/ext4_ro/rwdir/d2/d1_moved\0".as_ptr(),
        ) == 0,
        0,
    )?;
    // Verify `..` inside moved dir resolves to `d2` (so `d2/d1_moved/..` == `d2`).
    let mut s_d2 = Stat::default();
    let mut s_dd = Stat::default();
    check(
        b"stat_d2",
        sys_stat(b"/tmp/ext4_ro/rwdir/d2\0".as_ptr(), &mut s_d2) == 0,
        0,
    )?;
    check(
        b"stat_dotdot",
        sys_stat(b"/tmp/ext4_ro/rwdir/d2/d1_moved/..\0".as_ptr(), &mut s_dd) == 0,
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
        write_file(b"/tmp/ext4_ro/htree/entry_999\0", b"v999") == 4,
        0,
    )?;
    check(
        b"htree_del",
        sys_unlink(b"/tmp/ext4_ro/htree/entry_000\0".as_ptr()) == 0,
        0,
    )?;
    let n = read_all(b"/tmp/ext4_ro/htree/entry_999\0", &mut rbuf);
    check(b"htree_new_r", n == 4 && &rbuf[..4] == b"v999", n)?;
    let n = read_all(b"/tmp/ext4_ro/htree/entry_175\0", &mut rbuf);
    check(b"htree_keep_r", n == 4 && &rbuf[..4] == b"v175", n)?;
    let r = sys_stat(
        b"/tmp/ext4_ro/htree/entry_000\0".as_ptr(),
        &mut Stat::default(),
    );
    check(b"htree_del_gone", r == ENOENT, r)?;
    Ok(())
}

fn test_rw_orphan() -> R {
    let path = b"/tmp/ext4_ro/orphan_open.bin\0";
    let fd = sys_open(path.as_ptr(), O_CREAT | O_RDWR | O_TRUNC, 0o644);
    check(b"open_orphan", fd >= 0, fd)?;
    let data = [0x42u8; 16384];
    let n = sys_pwrite64(fd as i32, data.as_ptr(), data.len() as u64, 0);
    check(b"write_orphan", n == 16384, n)?;
    check(b"fsync_orphan", sys_fsync(fd as i32) == 0, 0)?;

    let mut s_before = LinuxStatFs::default();
    check(
        b"sfs_before",
        sys_statfs(MNT.as_ptr(), &mut s_before) == 0,
        0,
    )?;

    // Unlink while open: file stays readable/writable via open fd, not freed yet.
    check(b"unlink_orphan", sys_unlink(path.as_ptr()) == 0, 0)?;
    let mut rbuf = [0u8; 64];
    let nr = sys_pread64(fd as i32, rbuf.as_mut_ptr(), 64, 8192);
    check(
        b"read_unlinked",
        nr == 64 && rbuf.iter().all(|&b| b == 0x42),
        nr,
    )?;

    // Close triggers eviction: orphan removed, 4 blocks + 1 inode freed.
    sys_close(fd as u64);
    let mut s_after = LinuxStatFs::default();
    check(b"sfs_after", sys_statfs(MNT.as_ptr(), &mut s_after) == 0, 0)?;
    check(
        b"orphan_ino_freed",
        s_after.f_ffree > s_before.f_ffree,
        (s_after.f_ffree - s_before.f_ffree) as i64,
    )?;
    check(
        b"orphan_blk_freed",
        s_after.f_bfree >= s_before.f_bfree + 4,
        (s_after.f_bfree - s_before.f_bfree) as i64,
    )?;
    Ok(())
}

fn test_rw_xattr() -> R {
    let path = b"/tmp/ext4_ro/rwdir/hlink\0";
    // 1. Small ibody xattr + XATTR_CREATE + XATTR_REPLACE
    let r = sys_setxattr(
        path.as_ptr(),
        b"user.small\0".as_ptr(),
        b"v1".as_ptr(),
        2,
        XATTR_CREATE,
    );
    check(b"set_small", r == 0, r)?;
    let r = sys_setxattr(
        path.as_ptr(),
        b"user.small\0".as_ptr(),
        b"v2".as_ptr(),
        2,
        XATTR_CREATE,
    );
    check(b"create_eexist", r == EEXIST, r)?;
    let r = sys_setxattr(
        path.as_ptr(),
        b"user.small\0".as_ptr(),
        b"v2-rep".as_ptr(),
        6,
        XATTR_REPLACE,
    );
    check(b"replace_ok", r == 0, r)?;

    // 2. Large external-block xattr (512 bytes overflows 256B inode ibody -> i_file_acl)
    let big = [b'Z'; 512];
    let r = sys_setxattr(
        path.as_ptr(),
        b"user.big\0".as_ptr(),
        big.as_ptr(),
        big.len(),
        0,
    );
    check(b"set_big", r == 0, r)?;

    let mut out = [0u8; 600];
    let n = sys_getxattr(
        path.as_ptr(),
        b"user.small\0".as_ptr(),
        out.as_mut_ptr(),
        out.len(),
    );
    check(b"get_small", n == 6 && &out[..6] == b"v2-rep", n)?;
    let n = sys_getxattr(
        path.as_ptr(),
        b"user.big\0".as_ptr(),
        out.as_mut_ptr(),
        out.len(),
    );
    check(
        b"get_big",
        n == 512 && out[..512].iter().all(|&b| b == b'Z'),
        n,
    )?;

    let mut list = [0u8; 128];
    let n = sys_listxattr(path.as_ptr(), list.as_mut_ptr(), list.len());
    check(
        b"list_both",
        n > 0
            && find_subslice(&list[..n as usize], b"user.small\0")
            && find_subslice(&list[..n as usize], b"user.big\0"),
        n,
    )?;

    // 3. Remove big xattr (frees external block) while keeping user.small for persist test.
    let r = sys_removexattr(path.as_ptr(), b"user.big\0".as_ptr());
    check(b"rm_big", r == 0, r)?;
    let n = sys_getxattr(
        path.as_ptr(),
        b"user.big\0".as_ptr(),
        out.as_mut_ptr(),
        out.len(),
    );
    check(b"rm_big_gone", n == ENODATA, n)?;
    Ok(())
}

fn test_rw_persist() -> R {
    // Also create the target file for the JBD2 replay test before unmounting.
    let mut before = [b'A'; 4096];
    before[..18].copy_from_slice(b"BEFORE-JBD2-REPLAY");
    check(
        b"create_jbd2_tgt",
        write_file(b"/tmp/ext4_ro/jbd2_tgt.bin\0", &before) == 4096,
        0,
    )?;

    // Clean unmount + remount RW to prove all data & metadata persisted on disk.
    let r = sys_umount2(MNT.as_ptr(), 0);
    check(b"umount_1", r == 0, r)?;
    let r = sys_mount(DEV.as_ptr(), MNT.as_ptr(), b"ext4\0".as_ptr(), 0, 0);
    check(b"remount_fresh", r == 0, r)?;

    let mut buf = [0u8; 64];
    let n = read_all(b"/tmp/ext4_ro/remount_ok.txt\0", &mut buf);
    check(
        b"persist_file",
        n == 17 && &buf[..17] == b"rw-remount-works\n",
        n,
    )?;

    let n = read_all(b"/tmp/ext4_ro/rwdir/r1\0", &mut buf);
    check(b"persist_rename", n == 3 && &buf[..3] == b"two", n)?;

    let n = read_all(b"/tmp/ext4_ro/htree/entry_999\0", &mut buf);
    check(b"persist_htree", n == 4 && &buf[..4] == b"v999", n)?;

    let n = sys_getxattr(
        b"/tmp/ext4_ro/rwdir/hlink\0".as_ptr(),
        b"user.small\0".as_ptr(),
        buf.as_mut_ptr(),
        buf.len(),
    );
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
        sys_stat(b"/tmp/ext4_ro/jbd2_tgt.bin\0".as_ptr(), &mut st) == 0,
        0,
    )?;
    let tgt_ino = st.st_ino as u32;

    // Unmount so raw block writes don't race a live mount.
    check(b"umount_pre_jbd2", sys_umount2(MNT.as_ptr(), 0) == 0, 0)?;

    let bfd = sys_open(DEV.as_ptr(), O_RDWR, 0);
    check(b"open_raw_vda4", bfd >= 0, bfd)?;

    let r = (|| -> R {
        // Parse ext4 superblock at byte 1024.
        let mut sb = [0u8; 1024];
        check(
            b"read_sb",
            sys_pread64(bfd as i32, sb.as_mut_ptr(), 1024, 1024) == 1024,
            0,
        )?;
        let bs = 1024u64 << u32::from_le_bytes([sb[0x18], sb[0x19], sb[0x1a], sb[0x1b]]);
        let ipg = u32::from_le_bytes([sb[0x28], sb[0x29], sb[0x2a], sb[0x2b]]);
        let inode_size = u16::from_le_bytes([sb[0x58], sb[0x59]]) as u64;
        let desc_size = u16::from_le_bytes([sb[0xfe], sb[0xff]]) as u64;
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
            if sys_pread64(bfd as i32, gd.as_mut_ptr(), 64, gdt_off as i64) != 64 {
                return Err((b"read_gd", -5));
            }
            let itbl = u64::from(u32::from_le_bytes([gd[8], gd[9], gd[10], gd[11]]))
                | (u64::from(u32::from_le_bytes([gd[0x28], gd[0x29], gd[0x2a], gd[0x2b]])) << 32);
            let mut raw = [0u8; 256];
            let ioff = itbl * bs + rel * inode_size;
            if sys_pread64(bfd as i32, raw.as_mut_ptr(), 256, ioff as i64) != 256 {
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
            sys_pread64(bfd as i32, jsb.as_mut_ptr(), 4096, (j0 * bs) as i64) == 4096,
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
            sys_pwrite64(bfd as i32, desc.as_ptr(), 4096, j1_off) == 4096,
            0,
        )?;
        check(
            b"w_jdata",
            sys_pwrite64(bfd as i32, data_blk.as_ptr(), 4096, j1_off + 4096) == 4096,
            0,
        )?;
        check(
            b"w_jcommit",
            sys_pwrite64(bfd as i32, commit.as_ptr(), 4096, j1_off + 8192) == 4096,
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
            sys_pwrite64(bfd as i32, jsb.as_ptr(), 4096, (j0 * bs) as i64) == 4096,
            0,
        )?;

        // Also mark ext4 superblock INCOMPAT_RECOVER (`0x0004`) + update metadata_csum.
        let mut inc = u32::from_le_bytes([sb[0x60], sb[0x61], sb[0x62], sb[0x63]]);
        inc |= 0x0004;
        sb[0x60..0x64].copy_from_slice(&inc.to_le_bytes());
        let sb_csum = crc32c_raw(!0u32, &sb[..0x3fc]);
        sb[0x3fc..0x400].copy_from_slice(&sb_csum.to_le_bytes());
        check(
            b"w_sb",
            sys_pwrite64(bfd as i32, sb.as_ptr(), 1024, 1024) == 1024,
            0,
        )?;
        check(b"fsync_vda4", sys_fsync(bfd as i32) == 0, 0)?;
        Ok(())
    })();
    sys_close(bfd as u64);
    r?;

    // Mount RW: triggers JBD2 journal recovery!
    let mr = sys_mount(DEV.as_ptr(), MNT.as_ptr(), b"ext4\0".as_ptr(), 0, 0);
    check(b"mount_replay", mr == 0, mr)?;

    let mut verify = [0u8; 32];
    let n = read_all(b"/tmp/ext4_ro/jbd2_tgt.bin\0", &mut verify);
    check(b"replay_len", n == 32, n)?;
    check(b"replay_data", &verify[..18] == b"AFTER-JBD2-REPLAY!", 0)?;
    Ok(())
}

fn test_umount() -> R {
    let r = sys_umount2(MNT.as_ptr(), 0);
    check(b"umount", r == 0, r)?;
    let _ = sys_rmdir(MNT.as_ptr());
    if !host_mode() {
        // While `ext4.ko` is loaded, `jbd2.ko` must be pinned (`-EAGAIN`).
        let r = sys_delete_module(b"jbd2\0".as_ptr(), 0);
        check(b"jbd2_pinned", r == EAGAIN, r)?;
        // Unload `ext4.ko` first, then `jbd2.ko` unloads cleanly.
        let r = sys_delete_module(b"ext4\0".as_ptr(), 0);
        check(b"ext4_unload", r == 0, r)?;
        let r = sys_delete_module(b"jbd2\0".as_ptr(), 0);
        check(b"jbd2_unload", r == 0, r)?;
    }
    Ok(())
}

pub fn run_tests() {
    let mut st = Stat::default();
    if sys_stat(DEV.as_ptr(), &mut st) != 0 {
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
    report_r(b"EXT4_RO_UMOUNT", test_umount());
}
