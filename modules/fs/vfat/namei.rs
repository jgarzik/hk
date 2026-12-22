//! VFAT inode / namespace operations (Linux `fs/fat/namei_vfat.c`).

use alloc::vec::Vec;
use core::ops::ControlFlow;

use hk_mod::abi::{
    HK_ATTR_ATIME, HK_ATTR_BLKSIZE, HK_ATTR_BLOCKS, HK_ATTR_GID, HK_ATTR_MODE, HK_ATTR_MTIME,
    HK_ATTR_SIZE, HK_ATTR_UID, HK_TIME_ATIME, HkIattr, HkTimespec as Timespec,
};
use hk_mod::err::{EEXIST, EINVAL, EIO, EISDIR, ENOENT, ENOMEM, ENOTDIR, ENOTEMPTY, ModResult};
use hk_mod::fs::{Inode, OwnedInode, Sb};

use crate::*;

// ============================================================================
// VFAT Inode Operations
// ============================================================================

/// A new directory's cluster for a subdirectory of `dir` (at
/// `parent_cluster`): its first block got without a read, holding "."
/// and ".." (".." the parent's i_logstart, 0 for the root) at times
/// `et` and zeros, the rest zeroed (`fat_zeroed_cluster`), each block
/// dirty on `dir`'s metadata list (Linux fat_alloc_new_dir); freed
/// again on failure
pub(crate) fn fat_alloc_new_dir(
    sb_data: &VfatSbData,
    dir: Inode,
    parent_cluster: u32,
    et: &EntryTimes,
) -> Result<u32, i32> {
    let bs = sb_data.bytes_per_sector as usize;
    let mut c = [0u32];
    fat_alloc_clusters(sb_data, dir, &mut c)?;
    let c = c[0];
    let blknr = cluster_to_offset(sb_data, c) / bs as u64;
    let fill = || {
        let bh = sb_data.bdev.getblk(blknr, sb_data.bytes_per_sector)?;
        bh.lock();
        let up = logstart(sb_data, parent_cluster);
        for (i, (name, start)) in [(b".          ", c), (b"..         ", up)]
            .into_iter()
            .enumerate()
        {
            let mut b = [0u8; 32];
            b[0..11].copy_from_slice(name);
            b[11] = attr::DIRECTORY;
            entry_set_start(&mut b, start);
            et.put(&mut b);
            bh.write_data(32 * i, &b);
        }
        bh.write_data(64, &ZEROS[..bs - 64]);
        bh.set_uptodate();
        bh.unlock();
        mmb_dirty(dir, &bh);
        let mut bhs = fatent::Bhs::new();
        bhs.push(bh);
        fat_zeroed_cluster(sb_data, dir, blknr, 1, bhs)
    };
    if let Err(e) = fill() {
        let _ = fat_free_clusters(sb_data, dir, c);
        return Err(e);
    }
    Ok(c)
}

/// VFAT inode operations
pub(crate) fn vfat_lookup_found(dir: Inode, name: &[u8]) -> Result<HkFound, i32> {
    let version = dir.iversion();
    match vfat_lookup(dir, name) {
        Ok(i) => Ok(HkFound {
            inode: i.into_raw(),
            d_time: 0,
        }),
        Err(ENOENT) => Ok(HkFound {
            inode: core::ptr::null_mut(),
            d_time: version,
        }),
        Err(e) => Err(e),
    }
}

pub(crate) fn vfat_lookup(dir: Inode, name: &[u8]) -> Result<OwnedInode, i32> {
    let name = &user_name(dir, name, ENOENT)?;
    let sb = i_sb(dir);
    let sb_data = msdos_sb_of(dir);
    let inode_data = get_inode_data(dir)?;

    if !inode_data.is_dir {
        return Err(ENOTDIR);
    }

    let entries = read_directory_entries(sb_data, inode_data.start_cluster)?;
    for entry in entries {
        if entry.name.eq_ignore_ascii_case(name) {
            return vfat_iget((sb, sb_data), &entry, inode_data.start_cluster);
        }
    }
    Err(ENOENT)
}

pub(crate) fn vfat_update_time(inode: Inode, what: u32, _now: Timespec) {
    if is_root(inode) {
        return;
    }
    let atime = what == HK_TIME_ATIME;
    fat_truncate_time(inode, None, atime, !atime);
    mark_inode_dirty_sync(inode);
}

pub(crate) fn vfat_setattr(inode: Inode, attr: &HkIattr) -> ModResult<()> {
    if attr.valid & HK_ATTR_SIZE != 0 {
        vfat_truncate(inode, attr.size)?;
    }
    if attr.valid & HK_ATTR_MODE != 0 {
        inode.set_mode_perm(attr.mode);
    }
    if attr.valid & (HK_ATTR_UID | HK_ATTR_GID) != 0 {
        let uid = if attr.valid & HK_ATTR_UID != 0 {
            attr.uid
        } else {
            inode.uid()
        };
        let gid = if attr.valid & HK_ATTR_GID != 0 {
            attr.gid
        } else {
            inode.gid()
        };
        inode.set_uid_gid(uid, gid);
    }
    if attr.valid & HK_ATTR_ATIME != 0 {
        fat_truncate_time(inode, Some(attr.atime), true, false);
    }
    if attr.valid & HK_ATTR_MTIME != 0 {
        fat_truncate_time(inode, Some(attr.mtime), false, true);
    }
    mark_inode_dirty(inode);
    Ok(())
}

pub(crate) fn vfat_getattr(inode: Inode) -> HkInodeAttr {
    let cs = cluster_size(inode);
    let mut out = HkInodeAttr {
        valid_mask: HK_ATTR_BLKSIZE,
        _pad: 0,
        blocks: 0,
        blksize: cs,
        _pad2: 0,
    };
    if inode.is_file()
        && let Ok(d) = get_inode_data(inode)
    {
        out.blocks = u64::from(d.clusters) * u64::from(cs) / 512;
        out.valid_mask |= HK_ATTR_BLOCKS;
    }
    out
}

pub(crate) fn vfat_evict_inode(inode: Inode) {
    if inode.nlink() == 0 {
        if let Ok(d) = get_inode_data(inode)
            && d.start_cluster != 0
        {
            let _ = fat_free_clusters(msdos_sb_of(inode), inode, d.start_cluster);
        }
    } else {
        let _ = inode.mmb_sync();
        fat_free_eofblocks(inode);
    }
    inode.mmb_invalidate();
}

pub(crate) fn vfat_create(dir: Inode, name: &[u8], _mode: u16) -> Result<OwnedInode, i32> {
    let name = &new_name(dir, name)?;
    let sb = i_sb(dir);
    let sb_data = msdos_sb_of(dir);
    let dir_inode_data = get_inode_data(dir)?;

    if !dir_inode_data.is_dir {
        return Err(ENOTDIR);
    }

    let entries = read_directory_entries(sb_data, dir_inode_data.start_cluster)?;
    for entry in &entries {
        if entry.name.eq_ignore_ascii_case(name) {
            return Err(EEXIST);
        }
    }

    let start_cluster = 0u32;
    let file_size = 0u32;
    let parent_cluster = dir_inode_data.start_cluster;

    let ts = hk_mod::sync::current_time();
    let et = EntryTimes::at(sb_data.opts.tz(), ts);
    let e = NewEntry {
        name,
        attr: attr::ARCHIVE,
        extent: (start_cluster, file_size),
        ts,
    };
    let (short_name, offs) = vfat_add_entry(dir, sb, sb_data, &entries, &e)?;
    let i_pos = *offs.last().ok_or(EIO)?;
    // Linux vfat_create: inode_inc_iversion(dir) right after
    // vfat_add_entry, before anything that can fail: a negative
    // dentry of the name is stale from here on
    dir.inc_iversion();

    let ino = sb.alloc_ino();
    let crtime = fattime::fat2unix(sb_data.opts.tz(), et.ctime, et.cdate, et.cs);
    let vi = new_vfat_inode_box(VfatInodeData {
        start_cluster,
        file_size,
        is_dir: false,
        parent_cluster,
        short_name,
        clusters: 0,
        crtime,
        i_pos,
    })?;
    let inode = sb.new_inode(
        ino,
        sb_data.opts.file_mode(),
        sb_data.opts.uid,
        sb_data.opts.gid,
        0,
        0,
        0,
        TIMESPEC_ZERO,
        Some(vi),
        true,
        true,
    )?;
    let i = inode.as_inode();
    i.inc_iversion();
    let _ = fill_times(i, sb_data.opts.tz(), &et);
    i.icache_insert(ikey(parent_cluster, &short_name));
    Ok(inode)
}

pub(crate) fn vfat_mkdir(dir: Inode, name: &[u8], _mode: u16) -> Result<OwnedInode, i32> {
    let name = &new_name(dir, name)?;
    let sb = i_sb(dir);
    let sb_data = msdos_sb_of(dir);
    let dir_inode_data = get_inode_data(dir)?;

    if !dir_inode_data.is_dir {
        return Err(ENOTDIR);
    }

    let entries = read_directory_entries(sb_data, dir_inode_data.start_cluster)?;
    for entry in &entries {
        if entry.name.eq_ignore_ascii_case(name) {
            return Err(EEXIST);
        }
    }

    let ts = hk_mod::sync::current_time();
    let et = EntryTimes::at(sb_data.opts.tz(), ts);
    let parent_cluster = dir_inode_data.start_cluster;
    let new_cluster = fat_alloc_new_dir(sb_data, dir, parent_cluster, &et)?;
    let e = NewEntry {
        name,
        attr: attr::DIRECTORY,
        extent: (new_cluster, 0),
        ts,
    };
    let (short_name, offs) = match vfat_add_entry(dir, sb, sb_data, &entries, &e) {
        Ok(m) => m,
        Err(e) => {
            let _ = fat_free_clusters(sb_data, dir, new_cluster);
            return Err(e);
        }
    };
    let i_pos = *offs.last().ok_or(EIO)?;
    dir.inc_iversion();
    dir.inc_nlink();

    let ino = sb.alloc_ino();
    let crtime = fattime::fat2unix(sb_data.opts.tz(), et.ctime, et.cdate, et.cs);
    let vi = new_vfat_inode_box(VfatInodeData {
        start_cluster: new_cluster,
        file_size: 0,
        is_dir: true,
        parent_cluster,
        short_name,
        clusters: 0,
        crtime,
        i_pos,
    })?;
    let inode = sb.new_inode(
        ino,
        sb_data.opts.dir_mode(),
        sb_data.opts.uid,
        sb_data.opts.gid,
        0,
        0,
        0,
        TIMESPEC_ZERO,
        Some(vi),
        true,
        true,
    )?;
    let i = inode.as_inode();
    i.inc_iversion();
    i.set_nlink(2);
    let _ = fill_times(i, sb_data.opts.tz(), &et);
    i.icache_insert(ikey(parent_cluster, &short_name));
    Ok(inode)
}

pub(crate) fn vfat_unlink(dir: Inode, name: &[u8], d: Dentry) -> ModResult<()> {
    let name = &user_name(dir, name, ENOENT)?;
    let sb = i_sb(dir);
    let sb_data = msdos_sb_of(dir);
    let dir_inode_data = get_inode_data(dir)?;

    if !dir_inode_data.is_dir {
        return Err(ENOTDIR);
    }

    let entries = read_directory_entries(sb_data, dir_inode_data.start_cluster)?;
    let entry = entries
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case(name))
        .ok_or(ENOENT)?;

    if entry.is_dir() {
        return Err(EISDIR);
    }

    unlink_entry(dir, sb, sb_data, dir_inode_data.start_cluster, entry)?;
    if let Some(i) = d.inode() {
        fat_truncate_time(i.as_inode(), None, true, true);
    }
    d.set_d_time(dir.iversion());
    Ok(())
}

pub(crate) fn vfat_rmdir(dir: Inode, name: &[u8], d: Dentry) -> ModResult<()> {
    let name = &user_name(dir, name, ENOENT)?;
    let sb = i_sb(dir);
    let sb_data = msdos_sb_of(dir);
    let dir_inode_data = get_inode_data(dir)?;

    if !dir_inode_data.is_dir {
        return Err(ENOTDIR);
    }

    let entries = read_directory_entries(sb_data, dir_inode_data.start_cluster)?;
    let entry = entries
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case(name))
        .ok_or(ENOENT)?;

    if !entry.is_dir() {
        return Err(ENOTDIR);
    }

    let child_entries = read_directory_entries(sb_data, entry.start_cluster)?;
    for child in &child_entries {
        if child.name != "." && child.name != ".." {
            return Err(ENOTEMPTY);
        }
    }

    unlink_entry(dir, sb, sb_data, dir_inode_data.start_cluster, entry)?;
    if dir.nlink() >= 3 {
        dir.dec_nlink();
    } else {
        hk_mod::printkln!("FAT-fs: parent dir link count too low ({})", dir.nlink());
    }
    if let Some(i) = d.inode() {
        fat_truncate_time(i.as_inode(), None, true, true);
    }
    d.set_d_time(dir.iversion());
    Ok(())
}

pub(crate) fn vfat_truncate(inode: Inode, length: u64) -> ModResult<()> {
    let d = get_inode_data(inode)?;
    if d.is_dir {
        return Err(EISDIR);
    }
    if length > u64::from(u32::MAX) {
        return Err(EFBIG);
    }
    inode.dio_wait();
    let old = inode.size();
    if length > old {
        return fat_cont_expand(inode, length);
    }
    aops::fat_block_truncate_page(inode, length)?;
    inode.truncate_setsize(length);
    fat_truncate_blocks(inode, length)?;
    with_vi(inode, |v| v.d.lock().file_size = length as u32)?;
    mark_inode_dirty(inode);
    Ok(())
}

pub(crate) fn vfat_fallocate(inode: Inode, mode: i32, offset: u64, len: u64) -> ModResult<()> {
    if mode & !FALLOC_FL_KEEP_SIZE != 0 || !inode.is_file() {
        return Err(EOPNOTSUPP);
    }
    let end = offset + len;
    if end > u64::from(u32::MAX) {
        return Err(EFBIG);
    }
    if mode & FALLOC_FL_KEEP_SIZE != 0 {
        let sbi = msdos_sb_of(inode);
        let cs = u64::from(sbi.cluster_size);
        let ondisksize = u64::from(get_inode_data(inode)?.clusters) * cs;
        for _ in 0..end.saturating_sub(ondisksize).div_ceil(cs) {
            aops::fat_add_cluster(sbi, inode)?;
        }
        return Ok(());
    }
    if end <= inode.size() {
        return Ok(());
    }
    fat_cont_expand(inode, end)
}

pub(crate) fn vfat_rename(
    old_dir: Inode,
    old_name: &[u8],
    new_dir: Inode,
    new_name: &[u8],
    flags: u32,
) -> ModResult<()> {
    let old_name = &user_name(old_dir, old_name, ENOENT)?;
    let new_name = &self::new_name(new_dir, new_name)?;
    if flags & !hk_mod::abi::RENAME_NOREPLACE != 0 {
        return Err(EINVAL);
    }

    let sb = i_sb(old_dir);
    let sb_data = msdos_sb_of(old_dir);
    let (od, nd) = (get_inode_data(old_dir)?, get_inode_data(new_dir)?);
    let (op, np) = (od.start_cluster, nd.start_cluster);

    // Linux vfat_rename: ts = current_time(old_dir)
    let ts = hk_mod::sync::current_time();
    // vfat_find(old_dir): the source's entry
    let old_entries = read_directory_entries(sb_data, op)?;
    let old_entry = old_entries
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case(old_name))
        .ok_or(ENOENT)?
        .clone();
    // The moved object's inode (Linux d_inode(old_dentry): the VFS
    // holds it, so this finds it cached)
    let old_inode = vfat_iget((sb, sb_data), &old_entry, op)?;
    let old_ipos = old_entry.i_pos;
    // A directory moved to another one: its ".." entry
    // (vfat_get_dotdot_de)
    let is_dir = old_entry.is_dir();
    let dotdot = if op != np && is_dir {
        Some(fat_get_dotdot_entry(sb_data, old_entry.start_cluster)?)
    } else {
        None
    };

    // The target's slot is reused (fat_detach of its inode), else a
    // new entry is added (vfat_add_entry, no cluster yet)
    let new_entries = read_directory_entries(sb_data, np)?;
    let existing = new_entries
        .iter()
        .find(|e| e.name.eq_ignore_ascii_case(new_name));
    let mut new_inode = None;
    // The slots an added entry took
    let mut added = Vec::new();
    let (new_short, new_ipos) = match existing {
        Some(t) => {
            // A file over a directory or the reverse never gets here:
            // the VFS refused it (may_delete: EISDIR / ENOTDIR)
            if is_dir {
                dir_empty(sb_data, t.start_cluster)?;
            }
            new_inode = cached(sb, np, &t.short_name);
            if let Some(i) = &new_inode {
                fat_detach(i.as_inode(), sb_data);
            }
            (t.short_name, t.i_pos)
        }
        None => {
            let a = if is_dir {
                attr::DIRECTORY
            } else {
                attr::ARCHIVE
            };
            let e = NewEntry {
                name: new_name,
                attr: a,
                extent: (0, 0),
                ts,
            };
            let made = vfat_add_entry(new_dir, sb, sb_data, &new_entries, &e)?;
            added = made.1;
            (made.0, *added.last().ok_or(EIO)?)
        }
    };
    new_dir.inc_iversion();

    let old_i = old_inode.as_inode();
    let unwind = Unwind {
        sb,
        sb_data,
        dir: new_dir,
        new_dir: np,
        added: &added,
        old: (old_i, op, old_entry.short_name, old_ipos),
        target: existing.map(|t| (&new_inode, t)),
        new_ipos,
    };
    let sync_ipos = || {
        attach(old_i, sb_data, np, new_short, new_ipos)?;
        let (ext, times) = inode_entry(old_i, &get_inode_data(old_i)?, sb_data);
        write_entry(sb_data, new_ipos, old_entry.attr, ext, &times)?;
        mark_inode_dirty(old_i);
        if sb.dirsync() {
            sync_inode_metadata(old_i, true)?;
        }
        Ok(())
    };
    if let Err(e) = sync_ipos() {
        unwind.inode(None);
        return Err(e);
    }
    if let Some(off) = dotdot {
        if let Err(e) = vfat_update_dotdot_de(sb, sb_data, np, old_i, off) {
            unwind.dotdot(dotdot, op);
            return Err(e);
        }
        old_dir.dec_nlink();
        if existing.is_none() {
            new_dir.inc_nlink();
        }
    }
    // fat_remove_entries(old_dir), then vfat_update_dir_metadata
    let removed = entry_slots(sb_data, op, &old_entry)
        .and_then(|offs| fat_remove_entries(old_dir, sb, sb_data, &offs));
    if let Err(e) = removed {
        unwind.dotdot(dotdot, op);
        return Err(e);
    }
    vfat_update_dir_metadata(old_dir, sb, ts);

    if let Some(t) = existing {
        match &new_inode {
            Some(i) => i.as_inode().set_nlink(0),
            None if t.start_cluster != 0 => fat_free_clusters(sb_data, new_dir, t.start_cluster)?,
            None => {}
        }
    }
    Ok(())
}

pub(crate) fn attach(
    inode: Inode,
    sb_data: &VfatSbData,
    parent: u32,
    short: [u8; 11],
    i_pos: u64,
) -> ModResult<()> {
    let l = sb_data.ipos.lock();
    with_vi(inode, |v| {
        let mut d = v.d.lock();
        (d.parent_cluster, d.short_name, d.i_pos) = (parent, short, i_pos);
    })?;
    drop(l);
    inode.icache_rehash(ikey(parent, &short));
    Ok(())
}

pub(crate) fn fat_detach(inode: Inode, sb_data: &VfatSbData) {
    let l = sb_data.ipos.lock();
    let _ = with_vi(inode, |v| v.d.lock().i_pos = 0);
    drop(l);
}

/// ENOTEMPTY unless the directory at `cluster` holds only "." and ".."
/// (Linux fat_dir_empty)
pub(crate) fn dir_empty(sb_data: &VfatSbData, cluster: u32) -> ModResult<()> {
    let entries = read_directory_entries(sb_data, cluster)?;
    if entries.iter().any(|c| c.name != "." && c.name != "..") {
        return Err(ENOTEMPTY);
    }
    Ok(())
}

/// The disk offset of the ".." entry of the directory at `cluster`
/// (Linux fat_get_dotdot_entry: the short entries walked to it;
/// vfat_get_dotdot_de: EIO if it is not there)
pub(crate) fn fat_get_dotdot_entry(sb_data: &VfatSbData, cluster: u32) -> Result<u64, i32> {
    let found = dir_walk(sb_data, cluster, |s| {
        Ok(match s.b[0] {
            END_MARKER => ControlFlow::Break(None),
            // fat_get_short_entry: free entry, long name entry or volume
            // label skipped
            DELETED_MARKER => ControlFlow::Continue(()),
            _ if s.b[11] & attr::VOLUME_ID != 0 => ControlFlow::Continue(()),
            _ if &s.b[0..11] == b"..         " => ControlFlow::Break(Some(s.off)),
            _ => ControlFlow::Continue(()),
        })
    })?;
    found.flatten().ok_or(EIO)
}

/// A directory's first cluster as its subdirectories' ".." holds it
/// (Linux i_logstart: 0 for the root)
pub(crate) fn logstart(sb_data: &VfatSbData, cluster: u32) -> u32 {
    if cluster == sb_data.root_cluster {
        0
    } else {
        cluster
    }
}

/// The moved directory `inode`'s ".." entry, at disk offset `off`,
/// pointed at the directory at `parent` (Linux vfat_update_dotdot_de:
/// fat_set_start in the pinned buffer, dirty on `inode`'s metadata
/// list, synced on a dirsync mount)
pub(crate) fn vfat_update_dotdot_de(
    sb: Sb,
    sb_data: &VfatSbData,
    parent: u32,
    inode: Inode,
    off: u64,
) -> ModResult<()> {
    let (bh, at) = entry_bh(sb_data, off)?;
    let mut b = [0u8; 32];
    bh.read_data(at, &mut b);
    entry_set_start(&mut b, logstart(sb_data, parent));
    bh.write_data(at + 20, &b[20..22]);
    bh.write_data(at + 26, &b[26..28]);
    mmb_dirty(inode, &bh);
    if sb.dirsync() {
        bh.sync_dirty()?;
    }
    Ok(())
}

pub(crate) fn write_entry(
    sb_data: &VfatSbData,
    off: u64,
    attr: u8,
    (start, size): (u32, u32),
    times: &EntryTimes,
) -> ModResult<()> {
    let (bh, at) = entry_bh(sb_data, off)?;
    {
        let _l = sb_data.ipos.lock();
        let mut b = [0u8; 32];
        bh.read_data(at, &mut b);
        b[11] = attr;
        entry_set_extent(&mut b, start, size);
        times.put(&mut b);
        bh.write_data(at + 11, &b[11..]);
    }
    bh.mark_dirty();
    Ok(())
}

pub(crate) fn inode_entry(
    inode: Inode,
    d: &VfatInodeData,
    sb_data: &VfatSbData,
) -> ((u32, u32), EntryTimes) {
    let size = if d.is_dir { 0 } else { inode.size() as u32 };
    let times = EntryTimes::of_inode(sb_data.opts.tz(), inode, d.crtime);
    ((d.start_cluster, size), times)
}

pub(crate) struct Unwind<'a> {
    sb: Sb,
    sb_data: &'a VfatSbData,
    dir: Inode,
    new_dir: u32,
    added: &'a [u64],
    old: (Inode, u32, [u8; 11], u64),
    target: Option<(&'a Option<OwnedInode>, &'a ParsedDirEntry)>,
    new_ipos: u64,
}

impl Unwind<'_> {
    fn dotdot(&self, dotdot: Option<u64>, old_parent: u32) {
        let mut failed = false;
        if let Some(off) = dotdot {
            let i = self.old.0;
            failed |= vfat_update_dotdot_de(self.sb, self.sb_data, old_parent, i, off).is_err();
        }
        self.inode(Some(failed));
    }

    fn inode(&self, corrupt: Option<bool>) {
        let (old_inode, op, old_short, old_ipos) = self.old;
        let _ = attach(old_inode, self.sb_data, op, old_short, old_ipos);
        let mut failed = corrupt.unwrap_or(false);
        match self.target {
            Some((ni, t)) => {
                let mut ent = ((t.start_cluster, t.file_size), t.times);
                if let Some(i) = ni {
                    let i = i.as_inode();
                    let _ = attach(i, self.sb_data, self.new_dir, t.short_name, self.new_ipos);
                    if let Ok(d) = get_inode_data(i) {
                        ent = inode_entry(i, &d, self.sb_data);
                    }
                }
                if corrupt.is_some() {
                    let r = write_entry(self.sb_data, self.new_ipos, t.attr, ent.0, &ent.1);
                    failed |= r.is_err();
                }
            }
            None => {
                let r = fat_remove_entries(self.dir, self.sb, self.sb_data, self.added);
                failed |= corrupt.is_some() && r.is_err();
            }
        }
        if corrupt.is_some() && failed {
            hk_mod::printkln!("FAT-fs: vfat_rename: Filesystem corrupted");
        }
    }
}

/// The end of a change to directory `dir` (Linux vfat_add_entry's,
/// fat_remove_entries', vfat_update_dir_metadata's): its mtime and
/// ctime `ts` (else now) and with `atime` its atime, the inode marked
/// dirty, and on a dirsync mount synced at once (sync_inode_metadata
/// with wait, its error ignored as Linux's (void))
pub(crate) fn dir_update(dir: Inode, sb: Sb, ts: Option<Timespec>, atime: bool) {
    fat_truncate_time(dir, ts, atime, true);
    mark_inode_dirty(dir);
    if sb.dirsync() {
        let _ = sync_inode_metadata(dir, true);
    }
}

/// The slots of entry `e` in a directory whose entries are `existing`
/// (Linux vfat_build_slots): its long-name slots (unless the name is its
/// own 8.3 form), last one first, then its short entry; and the short
/// name
pub(crate) fn vfat_build_slots(
    sb_data: &VfatSbData,
    existing: &[ParsedDirEntry],
    e: &NewEntry<'_>,
) -> Result<([u8; 11], Vec<[u8; 32]>), i32> {
    let name = e.name;
    // Existing short names, to avoid collisions
    let mut shorts: Vec<[u8; 11]> = Vec::new();
    shorts.try_reserve(existing.len()).map_err(|_| ENOMEM)?;
    shorts.extend(existing.iter().map(|e| e.short_name));
    let short_name = generate_short_name(name, &shorts).ok_or(EINVAL)?;
    // Long-name entries unless the name is exactly its 8.3 form
    let needs_lfn = {
        let (base, ext) = short_name.split_at(8);
        let base: &[u8; 8] = base.try_into().unwrap_or(&[b' '; 8]);
        let ext: &[u8; 3] = ext.try_into().unwrap_or(&[b' '; 3]);
        short_name_to_string(base, ext) != name
    };
    let lfn = if needs_lfn {
        create_lfn_entries(name, &short_name)
    } else {
        Vec::new()
    };
    let mut slots: Vec<[u8; 32]> = Vec::new();
    slots.try_reserve(lfn.len() + 1).map_err(|_| ENOMEM)?;
    // The entries' on-disk bytes: packed, little-endian, their layout
    for l in &lfn {
        let mut b = [0u8; 32];
        b.copy_from_slice(l.as_bytes());
        slots.push(b);
    }
    let mut short = [0u8; 32];
    short[0..11].copy_from_slice(&short_name);
    short[11] = e.attr;
    entry_set_extent(&mut short, e.extent.0, e.extent.1);
    EntryTimes::at(sb_data.opts.tz(), e.ts).put(&mut short);
    slots.push(short);
    Ok((short_name, slots))
}

/// Linux vfat_add_entry: `e` added to `dir`, whose entries are
/// `existing` (`vfat_build_slots`, `fat_add_entries`), then the
/// directory's end of change at `e`'s time. The short name and the
/// slots' disk offsets, the short entry's (its i_pos) last.
pub(crate) fn vfat_add_entry(
    dir: Inode,
    sb: Sb,
    sb_data: &VfatSbData,
    existing: &[ParsedDirEntry],
    e: &NewEntry<'_>,
) -> Result<([u8; 11], Vec<u64>), i32> {
    let (short, slots) = vfat_build_slots(sb_data, existing, e)?;
    let offs = fat_add_entries(sb, sb_data, dir, &slots)?;
    dir_update(dir, sb, Some(e.ts), false);
    Ok((short, offs))
}

/// Linux vfat_update_dir_metadata: a rename's source directory, its
/// version, then its end of change at `ts`
pub(crate) fn vfat_update_dir_metadata(dir: Inode, sb: Sb, ts: Timespec) {
    dir.inc_iversion();
    dir_update(dir, sb, Some(ts), false);
}

/// Inode cache key of the entry `short` in the directory at `parent`
/// (Linux fat i_pos: the entry's place on disk)
pub(crate) fn ikey(parent: u32, short: &[u8; 11]) -> u64 {
    short
        .iter()
        .fold(u64::from(parent) ^ 0xcbf2_9ce4_8422_2325, |h, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)
        })
}

/// `inode` is the object at (parent, short) and still has that entry
/// (i_pos set: Linux fat_iget finds only inodes in fat's position
/// hash, which fat_detach takes an unlinked or replaced one out of; its
/// VFS hash entry stays until its eviction). Runs under the inode
/// cache's bucket lock (takes only `Inode.private`)
pub(crate) fn is_obj(inode: Inode, parent: u32, short: &[u8; 11]) -> bool {
    get_inode_data(inode)
        .is_ok_and(|d| d.i_pos != 0 && d.parent_cluster == parent && d.short_name == *short)
}

pub(crate) fn cached(sb: Sb, parent: u32, short: &[u8; 11]) -> Option<OwnedInode> {
    sb.icache_lookup(ikey(parent, short), |i| is_obj(i, parent, short))
}

pub(crate) fn vfat_iget(
    (sb, sb_data): (Sb, &VfatSbData),
    entry: &ParsedDirEntry,
    parent: u32,
) -> Result<OwnedInode, i32> {
    let short = entry.short_name;
    let key = ikey(parent, &short);
    if let Some(i) = sb.icache_lookup(key, |i| is_obj(i, parent, &short)) {
        return Ok(i);
    }
    let cand = create_inode_for_entry((sb, sb_data), entry, parent)?;
    sb.icache_iget5(key, |i| is_obj(i, parent, &short), cand)
}

pub(crate) fn unlink_entry(
    dir: Inode,
    sb: Sb,
    sb_data: &VfatSbData,
    parent: u32,
    entry: &ParsedDirEntry,
) -> ModResult<()> {
    let inode = cached(sb, parent, &entry.short_name);
    let offs = entry_slots(sb_data, parent, entry)?;
    fat_remove_entries(dir, sb, sb_data, &offs)?;
    match inode {
        Some(i) => {
            let i = i.as_inode();
            i.set_nlink(0);
            fat_detach(i, sb_data);
        }
        None if entry.start_cluster != 0 => fat_free_clusters(sb_data, dir, entry.start_cluster)?,
        None => {}
    }
    Ok(())
}

pub(crate) fn create_inode_for_entry(
    (sb, sb_data): (Sb, &VfatSbData),
    entry: &ParsedDirEntry,
    parent_cluster: u32,
) -> Result<OwnedInode, i32> {
    let nlink = if entry.is_dir() {
        let n = fat_subdirs(sb_data, entry.start_cluster)?;
        if n < 2 {
            hk_mod::printkln!("FAT-fs: corrupted directory (invalid entries)");
            return Err(EIO);
        }
        if entry.start_cluster == 0 || entry.start_cluster == sb_data.root_cluster {
            hk_mod::printkln!("FAT-fs: corrupted directory (invalid i_start)");
            return Err(EIO);
        }
        n
    } else {
        1
    };
    let o = sb_data.opts;
    let mode = if entry.is_dir() {
        o.dir_mode()
    } else {
        o.file_mode()
    };

    let ino = sb.alloc_ino();
    let crtime = fattime::fat2unix(o.tz(), entry.times.ctime, entry.times.cdate, entry.times.cs);
    let vi = new_vfat_inode_box(VfatInodeData {
        crtime,
        i_pos: entry.i_pos,
        start_cluster: entry.start_cluster,
        file_size: entry.file_size,
        is_dir: entry.is_dir(),
        parent_cluster,
        short_name: entry.short_name,
        clusters: entry.file_size.div_ceil(sb_data.cluster_size),
    })?;
    let inode = sb.new_inode(
        ino,
        mode,
        o.uid,
        o.gid,
        u64::from(entry.file_size),
        0,
        0,
        TIMESPEC_ZERO,
        Some(vi),
        true,
        true,
    )?;
    let i = inode.as_inode();
    i.inc_iversion();
    i.set_nlink(nlink);
    let _ = fill_times(i, o.tz(), &entry.times);
    Ok(inode)
}
