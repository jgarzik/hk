//! Loadable OverlayFS union filesystem module (`overlay.ko`).
//!
//! Implements Linux OverlayFS semantics over arbitrary stacked VFS paths:
//! - Multiple colon-separated `lowerdir=` layers (highest priority first)
//! - Optional `upperdir=` + `workdir=` read-write layer (read-only if omitted)
//! - Copy-up on write, setattr, xattr modification, and file rename
//! - `char(0, 0)` whiteout creation and filtering
//! - `trusted.overlay.opaque="y"` (or `user.overlay.opaque="y"`) opaque dirs
//! - Merged `lookup` and `readdir` with duplicate/whiteout suppression

#![cfg_attr(not(test), no_std)]
#![cfg_attr(
    test,
    allow(
        dead_code,
        unused_imports,
        reason = "module entrypoints are cfg(not(test))"
    )
)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::CStr;

use hk_mod::abi::{
    DT_BLK, DT_CHR, DT_DIR, DT_FIFO, DT_LNK, DT_REG, DT_SOCK, HK_ATTR_ATIME, HK_ATTR_BLKSIZE,
    HK_ATTR_BLOCKS, HK_ATTR_GID, HK_ATTR_MODE, HK_ATTR_MTIME, HK_ATTR_SIZE, HK_ATTR_UID, HkIattr,
    HkInodeAttr, HkStatFs, HkVfsStat, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT, S_IFREG,
    S_IFSOCK,
};

const DT_UNKNOWN: u8 = 0;
use hk_mod::err::{
    EBADF, EEXIST, EINVAL, EIO, ENOENT, ENOMEM, ENOTDIR, ENOTEMPTY, EROFS, EXDEV, ModResult,
};
use hk_mod::fs::{
    Dentry, DirCtx, File, FileSystem, Found, FsHandle, Inode, OptionsEmitter, OwnedInode, Sb,
    VfsPath,
};
use hk_mod::sync::SleepMutex;
use hk_mod::{define_module, try_box, try_vec};

mod opts;

const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;
const COPY_UP_CHUNK: usize = 4096;
const TRUSTED_OPAQUE: &[u8] = b"trusted.overlay.opaque";
const USER_OPAQUE: &[u8] = b"user.overlay.opaque";
const TRUSTED_PREFIX: &[u8] = b"trusted.overlay.";
const USER_PREFIX: &[u8] = b"user.overlay.";

/// Per-mount OverlayFS superblock state.
struct OvlSb {
    lowers: Vec<VfsPath>,
    upper: Option<VfsPath>,
    _work: Option<VfsPath>,
    lower_opt: String,
    upper_opt: Option<String>,
    work_opt: Option<String>,
    userxattr: bool,
    /// Serializes copy-up and parent-directory materialization in `upper`.
    copy_up_lock: SleepMutex<()>,
}

impl OvlSb {
    fn opaque_key(&self) -> &'static [u8] {
        if self.userxattr {
            USER_OPAQUE
        } else {
            TRUSTED_OPAQUE
        }
    }

    fn internal_prefix(&self) -> &'static [u8] {
        if self.userxattr {
            USER_PREFIX
        } else {
            TRUSTED_PREFIX
        }
    }

    fn is_internal_xattr(&self, name: &[u8]) -> bool {
        name.starts_with(self.internal_prefix())
    }
}

/// Mutable backing-layer bindings for an OverlayFS inode.
struct OvlInodeState {
    upper: Option<VfsPath>,
    /// Lower backing paths (highest priority first). Non-dirs have at most 1.
    lowers: Vec<VfsPath>,
    /// True if `upper` is an opaque directory hiding all lower layers.
    opaque: bool,
    /// Relative path components from the overlay root (used for ancestor copy-up).
    rel_path: Vec<Vec<u8>>,
}

struct OvlInode {
    state: SleepMutex<OvlInodeState>,
}

impl OvlInode {
    fn try_new(
        upper: Option<VfsPath>,
        lowers: Vec<VfsPath>,
        opaque: bool,
        rel_path: Vec<Vec<u8>>,
    ) -> ModResult<Self> {
        Ok(Self {
            state: SleepMutex::try_new(
                OvlInodeState {
                    upper,
                    lowers,
                    opaque,
                    rel_path,
                },
                2,
            )?,
        })
    }

    fn active_path(&self) -> ModResult<VfsPath> {
        let g = self.state.lock();
        if let Some(u) = &g.upper {
            Ok(u.clone())
        } else if let Some(l) = g.lowers.first() {
            Ok(l.clone())
        } else {
            Err(ENOENT)
        }
    }
}

#[inline]
fn is_dir_mode(mode: u16) -> bool {
    (mode & S_IFMT) == S_IFDIR
}

#[inline]
fn is_reg_mode(mode: u16) -> bool {
    (mode & S_IFMT) == S_IFREG
}

#[inline]
fn is_lnk_mode(mode: u16) -> bool {
    (mode & S_IFMT) == S_IFLNK
}

#[inline]
fn is_whiteout(st: &HkVfsStat) -> bool {
    (st.mode & S_IFMT) == S_IFCHR && st.rdev == 0
}

fn mode_to_dtype(mode: u16) -> u8 {
    match mode & S_IFMT {
        S_IFREG => DT_REG,
        S_IFDIR => DT_DIR,
        S_IFLNK => DT_LNK,
        S_IFCHR => DT_CHR,
        S_IFBLK => DT_BLK,
        S_IFIFO => DT_FIFO,
        S_IFSOCK => DT_SOCK,
        _ => DT_UNKNOWN,
    }
}

fn is_opaque_dir(path: &VfsPath, key: &[u8]) -> bool {
    let mut buf = [0u8; 4];
    matches!(path.getxattr(key, &mut buf), Ok(1) if buf[0] == b'y')
}

fn sb_data<'a>(sb: Sb) -> ModResult<&'a OvlSb> {
    // SAFETY: `OvlSb` was attached in `fill_super` and lives until `put_super`.
    unsafe { sb.data_ref::<OvlSb>() }.ok_or(EIO)
}

fn inode_data<'a>(inode: Inode) -> ModResult<&'a OvlInode> {
    // SAFETY: every OverlayFS inode attaches `Box<OvlInode>` in `build_inode`.
    unsafe { inode.data_ref::<OvlInode>() }.ok_or(EIO)
}

fn build_inode(
    sb: Sb,
    st: &HkVfsStat,
    upper: Option<VfsPath>,
    lowers: Vec<VfsPath>,
    opaque: bool,
    rel_path: Vec<Vec<u8>>,
) -> ModResult<OwnedInode> {
    let ino = sb.alloc_ino();
    let priv_data = try_box(OvlInode::try_new(upper, lowers, opaque, rel_path)?)?;
    let owned = sb.new_inode(
        ino,
        st.mode,
        st.uid,
        st.gid,
        st.size,
        st.rdev,
        0,
        st.mtime,
        Some(priv_data),
        false,
        false,
    )?;
    let raw = owned.as_inode();
    raw.set_nlink(st.nlink.max(1));
    raw.set_times_raw(Some(st.atime), Some(st.mtime), Some(st.ctime));
    Ok(owned)
}

fn sync_inode_from_stat(inode: Inode, st: &HkVfsStat) {
    inode.set_mode_perm(st.mode & 0o7777);
    inode.set_uid_gid(st.uid, st.gid);
    inode.set_size(st.size);
    inode.set_nlink(st.nlink.max(1));
    inode.set_times_raw(Some(st.atime), Some(st.mtime), Some(st.ctime));
}

fn copy_xattrs(sb_info: &OvlSb, src: &VfsPath, dst: &VfsPath) {
    let Ok(mut list_buf) = try_vec(4096, 0u8) else {
        return;
    };
    let Ok(n) = src.listxattr(&mut list_buf) else {
        return;
    };
    let Ok(mut val_buf) = try_vec(4096, 0u8) else {
        return;
    };
    for name in list_buf[..n].split(|&b| b == 0) {
        if name.is_empty() || sb_info.is_internal_xattr(name) {
            continue;
        }
        if let Ok(vlen) = src.getxattr(name, &mut val_buf) {
            let _ = dst.setxattr(name, &val_buf[..vlen], 0);
        }
    }
}

fn copy_metadata(sb_info: &OvlSb, src: &VfsPath, dst: &VfsPath, st: &HkVfsStat) {
    let attr = HkIattr {
        valid: HK_ATTR_MODE | HK_ATTR_UID | HK_ATTR_GID | HK_ATTR_ATIME | HK_ATTR_MTIME,
        mode: st.mode & 0o7777,
        _pad: 0,
        uid: st.uid,
        gid: st.gid,
        size: st.size,
        atime: st.atime,
        mtime: st.mtime,
        ctime: st.ctime,
    };
    let _ = dst.setattr(&attr);
    copy_xattrs(sb_info, src, dst);
}

fn copy_file_data(src: &VfsPath, dst: &VfsPath, size: u64) -> ModResult<()> {
    let mut buf = try_vec(COPY_UP_CHUNK, 0u8)?;
    let mut pos = 0u64;
    while pos < size {
        let want = ((size - pos) as usize).min(COPY_UP_CHUNK);
        let n = src.read_at(pos, &mut buf[..want])?;
        if n == 0 {
            break;
        }
        let mut off = 0usize;
        while off < n {
            let w = dst.write_at(pos + off as u64, &buf[off..n], false)?;
            if w == 0 {
                return Err(EIO);
            }
            off += w;
        }
        pos += n as u64;
    }
    Ok(())
}

/// Ensure every ancestor directory of `rel_path` exists in `upper` and return
/// the upper path of the immediate parent directory.
fn ensure_parent_dirs(sb_info: &OvlSb, rel_path: &[Vec<u8>]) -> ModResult<VfsPath> {
    let upper_root = sb_info.upper.as_ref().ok_or(EROFS)?;
    let mut cur_upper = upper_root.clone();
    let parent_components = if rel_path.is_empty() {
        rel_path
    } else {
        &rel_path[..rel_path.len() - 1]
    };

    for (depth, comp) in parent_components.iter().enumerate() {
        match cur_upper.lookup_child(comp) {
            Ok(next) => {
                let st = next.stat()?;
                if is_whiteout(&st) {
                    return Err(ENOENT);
                }
                cur_upper = next;
            }
            Err(_) => {
                // Find matching lower dir at this relative path to mirror mode/owner.
                let mut mode = 0o755u16;
                let mut lower_match: Option<(VfsPath, HkVfsStat)> = None;
                for low_root in &sb_info.lowers {
                    let mut p = low_root.clone();
                    let mut ok = true;
                    for c in &parent_components[..=depth] {
                        match p.lookup_child(c) {
                            Ok(child) => p = child,
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok
                        && let Ok(st) = p.stat()
                        && is_dir_mode(st.mode)
                    {
                        mode = st.mode & 0o7777;
                        lower_match = Some((p, st));
                        break;
                    }
                }
                let created = cur_upper.mkdir(comp, mode)?;
                if let Some((lp, st)) = lower_match {
                    copy_metadata(sb_info, &lp, &created, &st);
                }
                cur_upper = created;
            }
        }
    }
    Ok(cur_upper)
}

/// Ensure `inode` has an upper-layer backing path, performing copy-up if needed.
fn ensure_upper(sb: Sb, inode: Inode) -> ModResult<VfsPath> {
    if sb.rdonly() {
        return Err(EROFS);
    }
    let sb_info = sb_data(sb)?;
    if sb_info.upper.is_none() {
        return Err(EROFS);
    }
    let oi = inode_data(inode)?;
    {
        let g = oi.state.lock();
        if let Some(u) = &g.upper {
            return Ok(u.clone());
        }
    }

    let _cu_guard = sb_info.copy_up_lock.lock();
    let (lower, rel_path) = {
        let g = oi.state.lock();
        if let Some(u) = &g.upper {
            return Ok(u.clone());
        }
        let lower = g.lowers.first().ok_or(ENOENT)?.clone();
        (lower, g.rel_path.clone())
    };

    if rel_path.is_empty() {
        let root_upper = sb_info.upper.as_ref().ok_or(EROFS)?.clone();
        oi.state.lock().upper = Some(root_upper.clone());
        return Ok(root_upper);
    }

    let parent_upper = ensure_parent_dirs(sb_info, &rel_path)?;
    let leaf = rel_path.last().ok_or(EINVAL)?;
    let st = lower.stat()?;

    // If a concurrent path already materialized it in upper, reuse it.
    let new_upper = match parent_upper.lookup_child(leaf) {
        Ok(existing) => {
            let est = existing.stat()?;
            if is_whiteout(&est) {
                parent_upper.unlink(leaf)?;
                create_copy_up_leaf(sb_info, &parent_upper, leaf, &lower, &st)?
            } else {
                existing
            }
        }
        Err(_) => create_copy_up_leaf(sb_info, &parent_upper, leaf, &lower, &st)?,
    };

    oi.state.lock().upper = Some(new_upper.clone());
    if let Ok(ust) = new_upper.stat() {
        sync_inode_from_stat(inode, &ust);
    }
    Ok(new_upper)
}

fn create_copy_up_leaf(
    sb_info: &OvlSb,
    parent_upper: &VfsPath,
    name: &[u8],
    lower: &VfsPath,
    st: &HkVfsStat,
) -> ModResult<VfsPath> {
    let perm = st.mode & 0o7777;
    let created = if is_dir_mode(st.mode) {
        parent_upper.mkdir(name, perm)?
    } else if is_reg_mode(st.mode) {
        let f = parent_upper.create(name, perm)?;
        if st.size > 0 {
            copy_file_data(lower, &f, st.size)?;
        }
        f
    } else if is_lnk_mode(st.mode) {
        let mut target = try_vec(4096, 0u8)?;
        let n = lower.readlink(&mut target)?;
        parent_upper.symlink(name, &target[..n])?
    } else {
        parent_upper.mknod(name, st.mode, st.rdev)?
    };
    copy_metadata(sb_info, lower, &created, st);
    Ok(created)
}

/// Check if `name` exists as a non-whiteout entry in any visible lower layer of `dir`.
fn exists_in_lowers(dir_oi: &OvlInode, name: &[u8]) -> bool {
    let (opaque, lowers) = {
        let g = dir_oi.state.lock();
        if g.opaque {
            return false;
        }
        (g.opaque, g.lowers.clone())
    };
    if opaque {
        return false;
    }
    for low in &lowers {
        if let Ok(child) = low.lookup_child(name)
            && let Ok(st) = child.stat()
        {
            return !is_whiteout(&st);
        }
    }
    false
}

/// Remove whiteout entries inside `upper_dir` so `rmdir` can succeed cleanly.
fn purge_upper_whiteouts(upper_dir: &VfsPath) -> ModResult<()> {
    // Collect candidates first so `lookup_child` never re-acquires `upper_dir`
    // `i_rwsem` while `readdir` holds it shared.
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    upper_dir.readdir(|name, _ino, dtype| {
        if name == b"." || name == b".." {
            return true;
        }
        if (dtype == DT_CHR || dtype == DT_UNKNOWN) && candidates.try_reserve(1).is_ok() {
            candidates.push(Vec::from(name));
        }
        true
    })?;
    for name in candidates {
        if let Ok(child) = upper_dir.lookup_child(&name)
            && let Ok(st) = child.stat()
            && is_whiteout(&st)
        {
            upper_dir.unlink(&name)?;
        }
    }
    Ok(())
}

/// Collect merged visible directory entries (excluding `.` and `..`).
fn merged_dir_entries(
    upper: Option<&VfsPath>,
    lowers: &[VfsPath],
    opaque: bool,
) -> ModResult<Vec<(Vec<u8>, u64, u8)>> {
    let mut seen: BTreeMap<Vec<u8>, Option<(u64, u8)>> = BTreeMap::new();

    if let Some(up) = upper {
        let mut raw: Vec<(Vec<u8>, u64, u8)> = Vec::new();
        up.readdir(|name, ino, dtype| {
            if name == b"." || name == b".." {
                return true;
            }
            if raw.try_reserve(1).is_ok() {
                raw.push((Vec::from(name), ino, dtype));
            }
            true
        })?;
        for (key, ino, dtype) in raw {
            let mut is_wh = false;
            let mut final_dtype = dtype;
            if (dtype == DT_CHR || dtype == DT_UNKNOWN)
                && let Ok(child) = up.lookup_child(&key)
                && let Ok(st) = child.stat()
            {
                is_wh = is_whiteout(&st);
                final_dtype = mode_to_dtype(st.mode);
            }
            if is_wh {
                seen.insert(key, None);
            } else {
                seen.insert(key, Some((ino, final_dtype)));
            }
        }
    }

    if !opaque {
        for low in lowers {
            let mut raw: Vec<(Vec<u8>, u64, u8)> = Vec::new();
            low.readdir(|name, ino, dtype| {
                if name == b"." || name == b".." {
                    return true;
                }
                if raw.try_reserve(1).is_ok() {
                    raw.push((Vec::from(name), ino, dtype));
                }
                true
            })?;
            for (key, ino, dtype) in raw {
                if seen.contains_key(&key) {
                    continue;
                }
                let mut is_wh = false;
                let mut final_dtype = dtype;
                if (dtype == DT_CHR || dtype == DT_UNKNOWN)
                    && let Ok(child) = low.lookup_child(&key)
                    && let Ok(st) = child.stat()
                {
                    is_wh = is_whiteout(&st);
                    final_dtype = mode_to_dtype(st.mode);
                }
                if is_wh {
                    seen.insert(key, None);
                } else {
                    seen.insert(key, Some((ino, final_dtype)));
                }
            }
        }
    }

    let mut out = Vec::new();
    for (name, val) in seen {
        if let Some((ino, dtype)) = val {
            out.try_reserve(1).map_err(|_| ENOMEM)?;
            out.push((name, ino, dtype));
        }
    }
    Ok(out)
}

/// Remove an existing whiteout at `upper_dir/name` if present. Returns `true`
/// if a whiteout was removed.
fn remove_whiteout_if_present(upper_dir: &VfsPath, name: &[u8]) -> ModResult<bool> {
    if let Ok(existing) = upper_dir.lookup_child(name) {
        let st = existing.stat()?;
        if is_whiteout(&st) {
            upper_dir.unlink(name)?;
            return Ok(true);
        }
        return Err(EEXIST);
    }
    Ok(false)
}

fn child_rel_path(parent: &[Vec<u8>], name: &[u8]) -> ModResult<Vec<Vec<u8>>> {
    let mut rel = Vec::new();
    rel.try_reserve_exact(parent.len() + 1)
        .map_err(|_| ENOMEM)?;
    for p in parent {
        rel.push(p.clone());
    }
    rel.push(Vec::from(name));
    Ok(rel)
}

struct OverlayFs;

impl FileSystem for OverlayFs {
    const NAME: &'static CStr = c"overlay";
    const FS_FLAGS: u32 = 0;

    const HAS_STATFS: bool = true;
    const HAS_SHOW_OPTIONS: bool = true;
    const HAS_FILE_IO: bool = true;
    const HAS_LOOKUP: bool = true;
    const HAS_READDIR: bool = true;
    const HAS_CREATE: bool = true;
    const HAS_MKDIR: bool = true;
    const HAS_MKNOD: bool = true;
    const HAS_SYMLINK: bool = true;
    const HAS_READLINK: bool = true;
    const HAS_UNLINK: bool = true;
    const HAS_RMDIR: bool = true;
    const HAS_RENAME: bool = true;
    const HAS_SETATTR: bool = true;
    const HAS_GETATTR: bool = true;
    const HAS_XATTRS: bool = true;
    const HAS_FSYNC: bool = true;

    fn fill_super(sb: Sb, opts_raw: &[u8]) -> ModResult<()> {
        let parsed = opts::parse_opts(opts_raw)?;

        let mut lowers = Vec::new();
        lowers
            .try_reserve_exact(parsed.lowers.len())
            .map_err(|_| ENOMEM)?;
        for lpath in &parsed.lowers {
            let p = VfsPath::lookup(lpath.as_bytes(), true)?;
            let st = p.stat()?;
            if !is_dir_mode(st.mode) {
                return Err(ENOTDIR);
            }
            lowers.push(p);
        }

        let upper = match &parsed.upper {
            Some(upath) => {
                let p = VfsPath::lookup(upath.as_bytes(), true)?;
                let st = p.stat()?;
                if !is_dir_mode(st.mode) {
                    return Err(ENOTDIR);
                }
                Some(p)
            }
            None => None,
        };

        let work = match &parsed.work {
            Some(wpath) => {
                let p = VfsPath::lookup(wpath.as_bytes(), true)?;
                let st = p.stat()?;
                if !is_dir_mode(st.mode) {
                    return Err(ENOTDIR);
                }
                // Match Linux overlayfs: create `work` subdir inside workdir if absent.
                if p.lookup_child(b"work").is_err() {
                    let _ = p.mkdir(b"work", 0o000);
                }
                Some(p)
            }
            None => None,
        };

        let root_stat = if let Some(u) = &upper {
            u.stat()?
        } else {
            lowers[0].stat()?
        };

        let root_lowers = lowers.clone();
        let root_upper = upper.clone();
        let opaque_key = if parsed.userxattr {
            USER_OPAQUE
        } else {
            TRUSTED_OPAQUE
        };
        let root_opaque = root_upper
            .as_ref()
            .is_some_and(|u| is_opaque_dir(u, opaque_key));

        let ovl_sb = try_box(OvlSb {
            lowers,
            upper,
            _work: work,
            lower_opt: parsed.lower_raw,
            upper_opt: parsed.upper,
            work_opt: parsed.work,
            userxattr: parsed.userxattr,
            copy_up_lock: SleepMutex::try_new((), 1)?,
        })?;
        sb.set_data(ovl_sb)?;

        let root = build_inode(
            sb,
            &root_stat,
            root_upper,
            if root_opaque { Vec::new() } else { root_lowers },
            root_opaque,
            Vec::new(),
        )?;
        sb.set_root(root)
    }

    fn show_options(sb: Sb, out: &mut OptionsEmitter) {
        let Ok(info) = sb_data(sb) else {
            return;
        };
        out.emit(",lowerdir=");
        out.emit(&info.lower_opt);
        if let Some(u) = &info.upper_opt {
            out.emit(",upperdir=");
            out.emit(u);
        }
        if let Some(w) = &info.work_opt {
            out.emit(",workdir=");
            out.emit(w);
        }
        if info.userxattr {
            out.emit(",userxattr");
        }
    }

    fn statfs(_sb: Sb) -> ModResult<HkStatFs> {
        Ok(HkStatFs {
            f_type: OVERLAYFS_SUPER_MAGIC,
            f_bsize: 4096,
            f_blocks: 1_048_576,
            f_bfree: 524_288,
            f_bavail: 524_288,
            f_files: 262_144,
            f_ffree: 200_000,
            f_namelen: 255,
            f_frsize: 4096,
        })
    }

    fn lookup(dir: Inode, name: &[u8], _flags: u32) -> ModResult<Found> {
        let sb = dir.sb();
        let sb_info = sb_data(sb)?;
        let dir_oi = inode_data(dir)?;
        let (dir_upper, dir_lowers, dir_opaque, dir_rel) = {
            let g = dir_oi.state.lock();
            (
                g.upper.clone(),
                g.lowers.clone(),
                g.opaque,
                g.rel_path.clone(),
            )
        };
        let opaque_key = sb_info.opaque_key();

        let mut upper_child: Option<(VfsPath, HkVfsStat)> = None;
        let mut child_opaque = false;

        if let Some(up) = &dir_upper
            && let Ok(p) = up.lookup_child(name)
        {
            let st = p.stat()?;
            if is_whiteout(&st) {
                return Ok(Found::none());
            }
            if !is_dir_mode(st.mode) {
                let rel = child_rel_path(&dir_rel, name)?;
                let inode = build_inode(sb, &st, Some(p), Vec::new(), false, rel)?;
                return Ok(Found::some(inode));
            }
            child_opaque = is_opaque_dir(&p, opaque_key);
            upper_child = Some((p, st));
        }

        let mut lower_children: Vec<VfsPath> = Vec::new();
        let mut first_lower_stat: Option<HkVfsStat> = None;

        if !dir_opaque && !child_opaque {
            for low in &dir_lowers {
                let Ok(p) = low.lookup_child(name) else {
                    continue;
                };
                let st = p.stat()?;
                if is_whiteout(&st) {
                    break;
                }
                if upper_child.is_none() && lower_children.is_empty() {
                    if !is_dir_mode(st.mode) {
                        let rel = child_rel_path(&dir_rel, name)?;
                        let mut ls = Vec::new();
                        ls.try_reserve_exact(1).map_err(|_| ENOMEM)?;
                        ls.push(p);
                        let inode = build_inode(sb, &st, None, ls, false, rel)?;
                        return Ok(Found::some(inode));
                    }
                    first_lower_stat = Some(st);
                } else if !is_dir_mode(st.mode) {
                    // Directory in a higher layer shadows non-dir in a lower layer.
                    break;
                }
                let low_opaque = is_opaque_dir(&p, opaque_key);
                lower_children.try_reserve(1).map_err(|_| ENOMEM)?;
                lower_children.push(p);
                if low_opaque {
                    break;
                }
            }
        }

        let (upper_p, stat) = match (upper_child, first_lower_stat) {
            (Some((p, st)), _) => (Some(p), st),
            (None, Some(st)) => (None, st),
            (None, None) => return Ok(Found::none()),
        };

        let rel = child_rel_path(&dir_rel, name)?;
        let inode = build_inode(sb, &stat, upper_p, lower_children, child_opaque, rel)?;
        Ok(Found::some(inode))
    }

    fn readdir(file: File, ctx: &mut DirCtx) -> ModResult<()> {
        let inode = file.inode().ok_or(EBADF)?;
        let oi = inode_data(inode)?;
        let (upper, lowers, opaque) = {
            let g = oi.state.lock();
            (g.upper.clone(), g.lowers.clone(), g.opaque)
        };

        let entries = merged_dir_entries(upper.as_ref(), &lowers, opaque)?;
        let cur_pos = ctx.pos();

        if cur_pos == 0 {
            if !ctx.emit_at(0, inode.ino(), DT_DIR, b".") {
                return Ok(());
            }
            ctx.set_pos(1);
        }
        if ctx.pos() == 1 {
            if !ctx.emit_at(1, inode.ino(), DT_DIR, b"..") {
                return Ok(());
            }
            ctx.set_pos(2);
        }

        let start = ctx.pos().saturating_sub(2) as usize;
        for (i, (name, ino, dtype)) in entries.iter().enumerate().skip(start) {
            let pos = (i + 2) as u64;
            if !ctx.emit_at(pos, *ino, *dtype, name) {
                return Ok(());
            }
            ctx.set_pos(pos + 1);
        }
        Ok(())
    }

    fn read_file(file: File, pos: u64, dst: &mut [u8]) -> ModResult<usize> {
        let inode = file.inode().ok_or(EBADF)?;
        let oi = inode_data(inode)?;
        let path = oi.active_path()?;
        path.read_at(pos, dst)
    }

    fn write_file(file: File, pos: u64, src: &[u8]) -> ModResult<usize> {
        let inode = file.inode().ok_or(EBADF)?;
        let sb = inode.sb();
        let upper = ensure_upper(sb, inode)?;
        let n = upper.write_at(pos, src, false)?;
        if let Ok(st) = upper.stat() {
            sync_inode_from_stat(inode, &st);
        }
        Ok(n)
    }

    fn fsync(file: File, start: u64, end: u64, datasync: bool) -> ModResult<()> {
        file.simple_fsync_noflush(start, end, datasync)
    }

    fn create(dir: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
        let sb = dir.sb();
        let upper_dir = ensure_upper(sb, dir)?;
        let _ = remove_whiteout_if_present(&upper_dir, name)?;
        let child = upper_dir.create(name, mode & 0o7777)?;
        let st = child.stat()?;
        let rel = child_rel_path(&inode_data(dir)?.state.lock().rel_path, name)?;
        build_inode(sb, &st, Some(child), Vec::new(), false, rel)
    }

    fn mkdir(dir: Inode, name: &[u8], mode: u16) -> ModResult<OwnedInode> {
        let sb = dir.sb();
        let sb_info = sb_data(sb)?;
        let upper_dir = ensure_upper(sb, dir)?;
        let had_wh = remove_whiteout_if_present(&upper_dir, name)?;
        let had_lower = exists_in_lowers(inode_data(dir)?, name);
        let child = upper_dir.mkdir(name, mode & 0o7777)?;
        let opaque = had_wh || had_lower;
        if opaque {
            let _ = child.setxattr(sb_info.opaque_key(), b"y", 0);
        }
        let st = child.stat()?;
        let rel = child_rel_path(&inode_data(dir)?.state.lock().rel_path, name)?;
        build_inode(sb, &st, Some(child), Vec::new(), opaque, rel)
    }

    fn mknod(dir: Inode, name: &[u8], mode: u16, rdev: u64) -> ModResult<OwnedInode> {
        let sb = dir.sb();
        let upper_dir = ensure_upper(sb, dir)?;
        let _ = remove_whiteout_if_present(&upper_dir, name)?;
        let child = upper_dir.mknod(name, mode, rdev)?;
        let st = child.stat()?;
        let rel = child_rel_path(&inode_data(dir)?.state.lock().rel_path, name)?;
        build_inode(sb, &st, Some(child), Vec::new(), false, rel)
    }

    fn symlink(dir: Inode, name: &[u8], target: &[u8]) -> ModResult<OwnedInode> {
        let sb = dir.sb();
        let upper_dir = ensure_upper(sb, dir)?;
        let _ = remove_whiteout_if_present(&upper_dir, name)?;
        let child = upper_dir.symlink(name, target)?;
        let st = child.stat()?;
        let rel = child_rel_path(&inode_data(dir)?.state.lock().rel_path, name)?;
        build_inode(sb, &st, Some(child), Vec::new(), false, rel)
    }

    fn readlink(inode: Inode, buf: &mut [u8]) -> ModResult<usize> {
        let path = inode_data(inode)?.active_path()?;
        path.readlink(buf)
    }

    fn unlink(dir: Inode, name: &[u8], _dentry: Dentry) -> ModResult<()> {
        let sb = dir.sb();
        let upper_dir = ensure_upper(sb, dir)?;
        let in_lower = exists_in_lowers(inode_data(dir)?, name);
        let in_upper = upper_dir.lookup_child(name).is_ok();
        if !in_upper && !in_lower {
            return Err(ENOENT);
        }
        if in_upper {
            upper_dir.unlink(name)?;
        }
        if in_lower {
            let _ = upper_dir.mknod(name, S_IFCHR, 0)?;
        }
        Ok(())
    }

    fn rmdir(dir: Inode, name: &[u8], dentry: Dentry) -> ModResult<()> {
        let sb = dir.sb();
        // Verify merged directory is empty before mutating upper.
        if let Some(target_inode) = dentry.inode() {
            let toi = inode_data(target_inode.as_inode())?;
            let (u, ls, op) = {
                let g = toi.state.lock();
                (g.upper.clone(), g.lowers.clone(), g.opaque)
            };
            if !merged_dir_entries(u.as_ref(), &ls, op)?.is_empty() {
                return Err(ENOTEMPTY);
            }
        }

        let upper_dir = ensure_upper(sb, dir)?;
        let in_lower = exists_in_lowers(inode_data(dir)?, name);
        if let Ok(upper_child) = upper_dir.lookup_child(name) {
            purge_upper_whiteouts(&upper_child)?;
            upper_dir.rmdir(name)?;
        } else if !in_lower {
            return Err(ENOENT);
        }
        if in_lower {
            let _ = upper_dir.mknod(name, S_IFCHR, 0)?;
        }
        Ok(())
    }

    fn rename(
        old_dir: Inode,
        old_name: &[u8],
        new_dir: Inode,
        new_name: &[u8],
        flags: u32,
    ) -> ModResult<()> {
        let sb = old_dir.sb();
        let sb_info = sb_data(sb)?;
        let old_upper_dir = ensure_upper(sb, old_dir)?;
        let new_upper_dir = ensure_upper(sb, new_dir)?;

        let old_in_lower = exists_in_lowers(inode_data(old_dir)?, old_name);
        let new_in_lower = exists_in_lowers(inode_data(new_dir)?, new_name);

        // If the source lives only in lower, copy up non-directories; return EXDEV
        // for lower/merged directories (standard Linux overlayfs without redirect_dir).
        if old_upper_dir.lookup_child(old_name).is_err() {
            let old_lowers = inode_data(old_dir)?.state.lock().lowers.clone();
            let mut found_lower = None;
            for low in &old_lowers {
                if let Ok(p) = low.lookup_child(old_name) {
                    let st = p.stat()?;
                    if is_whiteout(&st) {
                        return Err(ENOENT);
                    }
                    found_lower = Some((p, st));
                    break;
                }
            }
            let (lp, st) = found_lower.ok_or(ENOENT)?;
            if is_dir_mode(st.mode) {
                return Err(EXDEV);
            }
            let _ = create_copy_up_leaf(sb_info, &old_upper_dir, old_name, &lp, &st)?;
        } else if old_in_lower {
            // Check if upper source is a merged directory (exists in both upper and lower).
            if let Ok(up) = old_upper_dir.lookup_child(old_name)
                && let Ok(st) = up.stat()
                && is_dir_mode(st.mode)
                && !is_opaque_dir(&up, sb_info.opaque_key())
            {
                return Err(EXDEV);
            }
        }

        // Remove destination whiteout if present so VFS rename succeeds cleanly.
        if let Ok(dst_up) = new_upper_dir.lookup_child(new_name)
            && let Ok(dst_st) = dst_up.stat()
            && is_whiteout(&dst_st)
        {
            new_upper_dir.unlink(new_name)?;
        }

        old_upper_dir.rename(old_name, &new_upper_dir, new_name, flags)?;

        if new_in_lower
            && let Ok(moved) = new_upper_dir.lookup_child(new_name)
            && let Ok(st) = moved.stat()
            && is_dir_mode(st.mode)
        {
            let _ = moved.setxattr(sb_info.opaque_key(), b"y", 0);
        }

        if old_in_lower {
            let _ = old_upper_dir.mknod(old_name, S_IFCHR, 0)?;
        }
        Ok(())
    }

    fn setattr(inode: Inode, attr: &HkIattr) -> ModResult<()> {
        let sb = inode.sb();
        let upper = ensure_upper(sb, inode)?;
        if attr.valid & HK_ATTR_SIZE != 0 && attr.size == 0 {
            let _ = upper.write_at(0, &[], true)?;
        }
        upper.setattr(attr)?;
        if let Ok(st) = upper.stat() {
            sync_inode_from_stat(inode, &st);
        }
        Ok(())
    }

    fn getattr(inode: Inode) -> HkInodeAttr {
        let Ok(oi) = inode_data(inode) else {
            return HkInodeAttr::default();
        };
        let Ok(path) = oi.active_path() else {
            return HkInodeAttr::default();
        };
        let Ok(st) = path.stat() else {
            return HkInodeAttr::default();
        };
        sync_inode_from_stat(inode, &st);
        HkInodeAttr {
            valid_mask: HK_ATTR_BLOCKS | HK_ATTR_BLKSIZE,
            _pad: 0,
            blocks: st.size.div_ceil(512),
            blksize: 4096,
            _pad2: 0,
        }
    }

    fn getxattr(inode: Inode, name: &[u8], val: &mut [u8]) -> ModResult<usize> {
        let sb = inode.sb();
        let sb_info = sb_data(sb)?;
        if sb_info.is_internal_xattr(name) {
            return Err(hk_mod::err::ENODATA);
        }
        let path = inode_data(inode)?.active_path()?;
        path.getxattr(name, val)
    }

    fn setxattr(inode: Inode, name: &[u8], val: &[u8], flags: u32) -> ModResult<()> {
        let sb = inode.sb();
        let upper = ensure_upper(sb, inode)?;
        upper.setxattr(name, val, flags)
    }

    fn listxattr(inode: Inode, buf: &mut [u8]) -> ModResult<usize> {
        let sb = inode.sb();
        let sb_info = sb_data(sb)?;
        let path = inode_data(inode)?.active_path()?;
        let mut raw = try_vec(4096, 0u8)?;
        let n = path.listxattr(&mut raw)?;
        let mut filtered = Vec::new();
        for name in raw[..n].split(|&b| b == 0) {
            if name.is_empty() || sb_info.is_internal_xattr(name) {
                continue;
            }
            filtered.try_reserve(name.len() + 1).map_err(|_| ENOMEM)?;
            filtered.extend_from_slice(name);
            filtered.push(0);
        }
        if buf.is_empty() {
            return Ok(filtered.len());
        }
        if buf.len() < filtered.len() {
            return Err(hk_mod::err::ERANGE);
        }
        buf[..filtered.len()].copy_from_slice(&filtered);
        Ok(filtered.len())
    }

    fn removexattr(inode: Inode, name: &[u8]) -> ModResult<()> {
        let sb = inode.sb();
        let upper = ensure_upper(sb, inode)?;
        upper.removexattr(name)
    }
}

define_module! {
    name: "overlay",
    license: "MIT",
    description: "Loadable OverlayFS union filesystem module",
    alias: "fs-overlay",
    state: FsHandle,
    init: FsHandle::register::<OverlayFs>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whiteout_and_mode_helpers() {
        let wh = HkVfsStat {
            mode: S_IFCHR,
            rdev: 0,
            ..Default::default()
        };
        assert!(is_whiteout(&wh));

        let non_wh = HkVfsStat {
            mode: S_IFCHR | 0o666,
            rdev: (1 << 20) | 3, // /dev/null
            ..Default::default()
        };
        assert!(!is_whiteout(&non_wh));
        assert_eq!(mode_to_dtype(S_IFREG | 0o644), DT_REG);
        assert_eq!(mode_to_dtype(S_IFDIR | 0o755), DT_DIR);
        assert_eq!(mode_to_dtype(S_IFLNK | 0o777), DT_LNK);
        assert!(is_dir_mode(S_IFDIR | 0o755));
        assert!(is_reg_mode(S_IFREG | 0o644));
        assert!(is_lnk_mode(S_IFLNK | 0o777));
    }
}
