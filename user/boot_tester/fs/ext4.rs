//! ext4 read-only filesystem boot tests (run on both hk and reference Linux).
//!
//! Exercises `/dev/vda4` (built by `tools/mkdisk.sh` with `mkfs.ext4 -O
//! extent,64bit,metadata_csum,flex_bg,dir_index,inline_data`):
//! - `EXT4_RO_MOUNT`: read-only mount (autoloads `ext4.ko` via `request_module` on hk),
//!   `statfs` magic/blocksize, `EROFS` on create
//! - `EXT4_RO_INLINE`: `inline_data` file read + `mmap`
//! - `EXT4_RO_EXTENTS`: 64 KiB extent file buffered + `O_DIRECT` read
//! - `EXT4_RO_SPARSE`: 128 KiB sparse file head, zero hole, tail
//! - `EXT4_RO_LINKS`: fast symlink, slow (>60B) symlink, hardlinks (`st_nlink == 2`)
//! - `EXT4_RO_HTREE`: `dir_index` HTree lookup (present & ENOENT) + `getdents64` count
//! - `EXT4_RO_XATTR`: `getxattr` & `listxattr` on `hello.txt` (`user.hk`, hiding `system.data`)
//! - `EXT4_RO_UMOUNT`: clean umount + module refcount release / unload on hk

use hk_syscall::{
    AT_FDCWD, LinuxDirent64, LinuxStatFs, MAP_PRIVATE, O_CREAT, O_DIRECT, O_DIRECTORY, O_RDONLY,
    O_WRONLY, PROT_READ, Stat, sys_close, sys_delete_module, sys_getdents64, sys_getxattr,
    sys_listxattr, sys_mkdir, sys_mmap, sys_mount, sys_munmap, sys_open, sys_pread64, sys_read,
    sys_readlinkat, sys_rmdir, sys_stat, sys_statfs, sys_umount2,
};

use crate::harness::{R, check, report_r};
use crate::helpers::{host_mode, skip};

const DEV: &[u8] = b"/dev/vda4\0";
const MNT: &[u8] = b"/tmp/ext4_ro\0";
const MS_RDONLY: u64 = 1;
const EXT4_SUPER_MAGIC: i64 = 0xef53;
const ENOENT: i64 = -2;
const EROFS: i64 = -30;
const EOPNOTSUPP: i64 = -95;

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

fn find_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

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

    // Also verify page-cache mmap path (`read_inline_page`).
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

    // O_DIRECT aligned read of first 4 KiB.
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

    // Hole at offset 32768 must read as all zeros.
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

    // Walk entire HTree directory via getdents64: 350 files + '.' + '..' = 352.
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

    // Internal `system.data` backing inline_data has no VFS handler (Linux: EOPNOTSUPP).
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

fn test_umount() -> R {
    let r = sys_umount2(MNT.as_ptr(), 0);
    check(b"umount", r == 0, r)?;
    let _ = sys_rmdir(MNT.as_ptr());
    if !host_mode() {
        // Verify ext4.ko refcount dropped to 0 and unloads cleanly.
        let r = sys_delete_module(b"ext4\0".as_ptr(), 0);
        check(b"ext4_unload", r == 0, r)?;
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
    report_r(b"EXT4_RO_UMOUNT", test_umount());
}
