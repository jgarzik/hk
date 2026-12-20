//! VFAT directory entry parsing and write operations (Linux `fs/fat/dir.c`).

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::ControlFlow;
use core::sync::atomic::Ordering;

use hk_mod::abi::HkTimespec as Timespec;
use hk_mod::blk::Bh;
use hk_mod::err::{EIO, ENOMEM, ENOSPC, ModResult};
use hk_mod::fs::{Inode, Sb};

use crate::*;

// ============================================================================
// Directory Entry Parsing
// ============================================================================

/// A short entry's times as on disk (Linux msdos_dir_entry time, date,
/// adate, ctime, cdate, ctime_cs)
#[derive(Clone, Copy, Default)]
pub struct EntryTimes {
    pub time: u16,
    pub date: u16,
    pub adate: u16,
    pub ctime: u16,
    pub cdate: u16,
    pub cs: u8,
}

impl EntryTimes {
    /// Those of entry `d`
    fn of(d: &VfatDirEntry) -> Self {
        Self {
            time: d.write_time,
            date: d.write_date,
            adate: d.access_date,
            ctime: d.create_time,
            cdate: d.create_date,
            cs: d.create_time_tenth,
        }
    }

    /// A new entry's, all `ts` (Linux vfat_build_slots,
    /// fat_alloc_new_dir)
    pub(crate) fn at(off: i64, ts: Timespec) -> Self {
        let (time, date, cs) = fattime::unix2fat(off, ts);
        Self {
            time,
            date,
            adate: date,
            ctime: time,
            cdate: date,
            cs,
        }
    }

    /// An inode's (Linux __fat_write_inode: mtime, atime, i_crtime)
    pub(crate) fn of_inode(off: i64, inode: Inode, crtime: Timespec) -> Self {
        let (time, date, _) = fattime::unix2fat(off, inode.mtime());
        let (_, adate, _) = fattime::unix2fat(off, inode.atime());
        let (ctime, cdate, cs) = fattime::unix2fat(off, crtime);
        Self {
            time,
            date,
            adate,
            ctime,
            cdate,
            cs,
        }
    }

    /// Into the raw short entry `b`
    pub(crate) fn put(&self, b: &mut [u8; 32]) {
        b[13] = self.cs;
        b[14..16].copy_from_slice(&self.ctime.to_le_bytes());
        b[16..18].copy_from_slice(&self.cdate.to_le_bytes());
        b[18..20].copy_from_slice(&self.adate.to_le_bytes());
        b[22..24].copy_from_slice(&self.time.to_le_bytes());
        b[24..26].copy_from_slice(&self.date.to_le_bytes());
    }
}

/// Linux fat_fill_inode's times: mtime and ctime from the entry's time
/// and date, atime from its access date; the creation time, returned
pub(crate) fn fill_times(inode: Inode, off: i64, t: &EntryTimes) -> Timespec {
    let m = fattime::fat2unix(off, t.time, t.date, 0);
    let a = fattime::fat2unix(off, 0, t.adate, 0);
    inode.set_times_raw(Some(a), Some(m), Some(m));
    fattime::fat2unix(off, t.ctime, t.cdate, t.cs)
}

pub(crate) fn is_root(inode: Inode) -> bool {
    get_inode_data(inode).is_ok_and(|d| d.parent_cluster == 0)
}

pub(crate) fn fat_truncate_time(inode: Inode, now: Option<Timespec>, atime: bool, cmtime: bool) {
    if is_root(inode) {
        return;
    }
    let off = opts_of(inode).tz();
    let now = now.unwrap_or_else(hk_mod::sync::current_time);
    let a = atime.then(|| fattime::trunc_atime(off, now));
    let m = cmtime.then(|| fattime::trunc_2secs(now));
    inode.set_times_raw(a, m, m);
}

/// The entry's fields `inode` writes (Linux __fat_write_inode: size,
/// first cluster, times; not the name, so a deleted entry stays deleted)
/// into the raw entry at `at` in `bh`, under `ipos`
pub(crate) fn put_inode_entry(
    bh: &Bh,
    at: usize,
    inode: Inode,
    d: &VfatInodeData,
    sb_data: &VfatSbData,
) {
    let mut b = [0u8; 32];
    bh.read_data(at, &mut b);
    let ((start, size), times) = inode_entry(inode, d, sb_data);
    entry_set_extent(&mut b, start, size);
    times.put(&mut b);
    bh.write_data(at + 13, &b[13..]);
}

/// Linux fat_write_inode / __fat_write_inode (->write_inode, from
/// writeback, fsync, sync, unmount and the write-back before an
/// eviction, whatever its sync mode): the entry's block read (sb_bread),
/// then under `ipos`, once the inode's i_pos is the one read (else
/// again), size (0 for a directory), first cluster and times patched
/// into the pinned buffer, marked dirty after; then the inode marked
/// I_METADATA_WRITEBACK for a data-integrity write to wait for
/// (`fat_sync_inode_metadata`). The root has no entry but is marked all
/// the same; an inode with no entry left (unlinked) is neither.
pub(crate) fn fat_write_inode(inode: Inode) -> ModResult<()> {
    if is_root(inode) {
        set_inode_metadata_writeback(inode);
        return Ok(());
    }
    let sb_data = msdos_sb_of(inode);
    loop {
        let i_pos = get_inode_data(inode)?.i_pos;
        if i_pos == 0 {
            return Ok(());
        }
        let Ok((bh, at)) = entry_bh(sb_data, i_pos) else {
            hk_mod::printkln!(
                "FAT-fs: unable to read inode block for updating (i_pos {})",
                i_pos
            );
            return Err(EIO);
        };
        {
            let _l = sb_data.ipos.lock();
            let d = get_inode_data(inode)?;
            if d.i_pos != i_pos {
                continue;
            }
            put_inode_entry(&bh, at, inode, &d, sb_data);
        }
        bh.mark_dirty();
        drop(bh);
        set_inode_metadata_writeback(inode);
        return Ok(());
    }
}

pub(crate) fn fat_sync_inode_metadata(inode: Inode) -> ModResult<()> {
    if !is_root(inode) {
        let sb_data = msdos_sb_of(inode);
        let i_pos = get_inode_data(inode)?.i_pos;
        if i_pos != 0 {
            let bs = u64::from(sb_data.bytes_per_sector);
            let bh = sb_data
                .bdev
                .find_get_block_nonatomic(i_pos / bs, sb_data.bytes_per_sector);
            if let Some(bh) = bh
                && bh.uptodate()
            {
                let _ = bh.sync_dirty();
                if bh.write_io_error() {
                    return Err(EIO);
                }
            }
        }
    }
    inode.mmb_sync()
}

/// Parsed directory entry with long name support
#[derive(Clone)]
pub struct ParsedDirEntry {
    /// Filename (long name if available, otherwise short name)
    pub name: String,
    /// Short name (8.3 format for directory entry lookup)
    pub short_name: [u8; 11],
    /// File attributes
    pub attr: u8,
    /// First cluster
    pub start_cluster: u32,
    /// File size
    pub file_size: u32,
    /// Index of the short entry's 32-byte slot in the directory (its
    /// stable readdir position, like Linux fat_readdir's cpos)
    pub slot: u64,
    /// Disk offset of the short entry (its i_pos)
    pub i_pos: u64,
    /// Its slots, the long-name ones before it included (Linux
    /// fat_slot_info.nr_slots)
    pub nr_slots: u8,
    /// Its times
    pub times: EntryTimes,
}

impl ParsedDirEntry {
    /// Is this a directory?
    pub fn is_dir(&self) -> bool {
        (self.attr & attr::DIRECTORY) != 0
    }
}

/// Calculate checksum of 8.3 short name for LFN verification
pub(crate) fn lfn_checksum(name: &[u8; 8], ext: &[u8; 3]) -> u8 {
    let mut sum: u8 = 0;
    for &b in name.iter().chain(ext.iter()) {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

/// Convert short 8.3 name to string
pub(crate) fn short_name_to_string(name: &[u8; 8], ext: &[u8; 3]) -> String {
    let name_part: String = name
        .iter()
        .take_while(|&&b| b != b' ')
        .map(|&b| {
            // Handle Kanji marker
            if b == KANJI_MARKER {
                0xE5 as char
            } else {
                b as char
            }
        })
        .collect();

    let ext_part: String = ext
        .iter()
        .take_while(|&&b| b != b' ')
        .map(|&b| b as char)
        .collect();

    if ext_part.is_empty() {
        name_part
    } else {
        alloc::format!("{}.{}", name_part, ext_part)
    }
}

/// The UTF-16 units of one LFN entry, up to its terminator or padding
pub(crate) fn lfn_entry_chars(entry: &VfatLfnEntry) -> Vec<u16> {
    // name1: 5 chars, name2: 6 chars, name3: 2 chars (packed fields,
    // copied out by value)
    let (n1, n2, n3) = (entry.name1, entry.name2, entry.name3);
    n1.into_iter()
        .chain(n2)
        .chain(n3)
        .take_while(|&c| c != 0 && c != 0xFFFF)
        .collect()
}

/// A long name from its LFN entries' UTF-16 (a pair may span two
/// entries); unpaired surrogates become U+FFFD
pub(crate) fn lfn_name(parts: &mut [(u8, Vec<u16>)]) -> String {
    // At most MAX_LFN_SLOTS (20) entries; insertion sort avoids Rust's 4 KiB
    // driftsort_main / small_sort_general stack scratch buffers.
    for i in 1..parts.len() {
        let mut j = i;
        while j > 0 && parts[j - 1].0 > parts[j].0 {
            parts.swap(j - 1, j);
            j -= 1;
        }
    }
    char::decode_utf16(parts.iter().flat_map(|(_, u)| u.iter().copied()))
        .map(|r| r.unwrap_or('\u{FFFD}'))
        .collect()
}

/// Most LFN entries one name spans (Linux: 255 UTF-16 units in 13-unit
/// slots, fat_parse_long's "slots > 20" bogus check)
pub(crate) const MAX_LFN_SLOTS: usize = 20;

/// The LFN entries gathered before their short entry (Linux
/// fat_parse_long): at most MAX_LFN_SLOTS of them, the first carrying
/// the last-entry bit and the short name's checksum
#[derive(Default)]
pub(crate) struct Lfn {
    parts: Vec<(u8, Vec<u16>)>,
    checksum: Option<u8>,
}

impl Lfn {
    fn clear(&mut self) {
        self.parts.clear();
        self.checksum = None;
    }

    /// One LFN entry; a sequence that does not start with the last-entry
    /// bit, an order outside 1..=20 or more than 20 entries is bogus and
    /// leaves only the short name
    fn add(&mut self, lfn: &VfatLfnEntry) {
        let order = lfn.order & 0x3F;
        if lfn.order & 0x40 != 0 {
            self.clear();
            self.checksum = Some(lfn.checksum);
        }
        let bogus = order == 0 || usize::from(order) > MAX_LFN_SLOTS;
        if bogus || self.checksum.is_none() || self.parts.len() >= MAX_LFN_SLOTS {
            self.clear();
            return;
        }
        self.parts.push((order, lfn_entry_chars(lfn)));
    }

    /// The long name for the short entry `name`.`ext`, if the gathered
    /// entries belong to it (checksum); the state is cleared
    fn take_name(&mut self, name: &[u8; 8], ext: &[u8; 3]) -> Option<String> {
        let ok = !self.parts.is_empty() && self.checksum == Some(lfn_checksum(name, ext));
        let long = ok.then(|| lfn_name(&mut self.parts));
        self.clear();
        long
    }
}

/// One 32-byte slot of a directory
pub(crate) struct Slot<'a> {
    /// Its disk offset (a short entry's i_pos)
    pub(crate) off: u64,
    /// Its index in the directory
    pub(crate) idx: u64,
    /// Its bytes as read
    pub(crate) b: &'a [u8; 32],
    /// The block's buffer, pinned while `f` runs
    pub(crate) bh: &'a Bh,
}

/// Start reading a directory cluster at its first block `phys` unless
/// cached (Linux fat_dir_readahead)
pub(crate) fn fat_dir_readahead(sb_data: &VfatSbData, phys: u64) {
    let spc = u64::from(sb_data.sectors_per_cluster);
    if spc == 1 {
        return;
    }
    let bs = sb_data.bytes_per_sector;
    let bh = sb_data.bdev.find_get_block(phys, bs);
    if bh.as_ref().is_none_or(|b| !b.uptodate()) {
        for sec in 0..spc {
            sb_data.bdev.breadahead(phys + sec, bs);
        }
    }
}

pub(crate) fn dir_bread_failed(phys: u64) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    if COUNT.fetch_add(1, Ordering::Relaxed) < 10 {
        hk_mod::printkln!("FAT-fs: Directory bread(block {}) failed", phys);
    }
}

/// Walk the slots of the directory at `start` (0: none) block by
/// block through the device's buffers (Linux fat_get_entry: sb_bread,
/// each cluster read ahead from its first block; a block that failed
/// I/O is skipped, ENOMEM returned), the chain followed as it goes (`Chain`, EIO if
/// corrupt): `f` ends the walk with Break. None: the chain ended first.
pub(crate) fn dir_walk<B>(
    sb_data: &VfatSbData,
    start: u32,
    mut f: impl FnMut(&Slot<'_>) -> Result<ControlFlow<B>, i32>,
) -> Result<Option<B>, i32> {
    if start == 0 {
        return Ok(None);
    }
    let bs = sb_data.bytes_per_sector as usize;
    let spc = u64::from(sb_data.sectors_per_cluster);
    let per = bs as u64 / 32;
    for (ci, c) in (0u64..).zip(fat_chain(sb_data, start)) {
        let first = cluster_to_offset(sb_data, c?) / bs as u64;
        for k in 0..spc {
            let phys = first + k;
            if k == 0 {
                fat_dir_readahead(sb_data, phys);
            }
            // Linux fat__get_entry: skip a block that failed I/O; no
            // memory is an error (Linux's sb_bread cannot fail for it,
            // __GFP_NOFAIL)
            let bh = match sb_data.bdev.bread(phys, sb_data.bytes_per_sector) {
                Ok(bh) => bh,
                Err(EIO) => {
                    dir_bread_failed(phys);
                    continue;
                }
                Err(e) => return Err(e),
            };
            for i in 0..per {
                let mut b = [0u8; 32];
                bh.read_data(i as usize * 32, &mut b);
                let s = Slot {
                    off: phys * bs as u64 + i * 32,
                    idx: (ci * spc + k) * per + i,
                    b: &b,
                    bh: &bh,
                };
                if let ControlFlow::Break(r) = f(&s)? {
                    return Ok(Some(r));
                }
            }
        }
    }
    Ok(None)
}

/// Directory short entries in the directory at `cluster`, "." and ".."
/// included (Linux fat_subdirs: its i_nlink)
pub(crate) fn fat_subdirs(sb_data: &VfatSbData, cluster: u32) -> Result<u32, i32> {
    let mut n = 0;
    dir_walk(sb_data, cluster, |s| {
        match s.b[0] {
            END_MARKER => return Ok(ControlFlow::Break(())),
            DELETED_MARKER => {}
            // fat_get_short_entry skips long-name slots
            _ if s.b[11] & attr::LONG_NAME_MASK == attr::LONG_NAME => {}
            _ if s.b[11] & attr::DIRECTORY != 0 => n += 1,
            _ => {}
        }
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(n)
}

/// The short entry in slot `s`, its long name (if `lfn` gathered one
/// for it) as its name and `lfn_slots` long-name slots before it
pub(crate) fn parse_short(s: &Slot<'_>, lfn: &mut Lfn, lfn_slots: usize) -> ParsedDirEntry {
    let dirent = VfatDirEntry::read_from(s.b).expect("32-byte entry");
    // The long name if its entries match, else the short one
    let long = lfn.take_name(&dirent.name, &dirent.ext);
    let nr_slots = if long.is_some() { lfn_slots + 1 } else { 1 };
    let name = long.unwrap_or_else(|| short_name_to_string(&dirent.name, &dirent.ext));
    let start_cluster =
        (u32::from(dirent.first_cluster_hi) << 16) | u32::from(dirent.first_cluster_lo);
    let mut short_name = [b' '; 11];
    short_name[0..8].copy_from_slice(&dirent.name);
    short_name[8..11].copy_from_slice(&dirent.ext);
    ParsedDirEntry {
        name,
        short_name,
        attr: s.b[11],
        start_cluster,
        file_size: dirent.file_size,
        slot: s.idx,
        i_pos: s.off,
        nr_slots: nr_slots as u8,
        times: EntryTimes::of(&dirent),
    }
}

/// The most slots an entry takes: its long-name ones and its short one
/// (Linux MSDOS_SLOTS)
pub(crate) const MAX_SLOTS: usize = MAX_LFN_SLOTS + 1;

/// The entries of the directory at `start_cluster`, "." and ".." and
/// volume labels left out, each with its disk offset; the list grows
/// fallibly (ENOMEM), a directory being as large as its disk says
pub(crate) fn read_directory_entries(
    sb_data: &VfatSbData,
    start_cluster: u32,
) -> Result<Vec<ParsedDirEntry>, i32> {
    let mut entries = KVec::new();
    let mut lfn = Lfn::default();
    // Long-name slots gathered since the last other one
    let mut run = 0;
    dir_walk(sb_data, start_cluster, |s| {
        // The end-of-directory slot: no entry follows
        if s.b[0] == END_MARKER {
            return Ok(ControlFlow::Break(()));
        }
        let attr = s.b[11];
        match s.b[0] {
            DELETED_MARKER => {
                lfn.clear();
                run = 0;
            }
            _ if attr & attr::LONG_NAME_MASK == attr::LONG_NAME => {
                let e = VfatLfnEntry::read_from(s.b).expect("32-byte entry");
                if e.order & 0x40 != 0 {
                    run = 0;
                }
                lfn.add(&e);
                run += 1;
            }
            _ if attr & attr::VOLUME_ID != 0 => {
                lfn.clear();
                run = 0;
            }
            _ => {
                let e = parse_short(s, &mut lfn, run);
                run = 0;
                if e.name != "." && e.name != ".." {
                    entries.try_push(e)?;
                }
            }
        }
        Ok(ControlFlow::Continue(()))
    })?;
    Ok(entries.into_vec())
}

// ============================================================================
// Directory Entry Write Operations
// ============================================================================

/// Generate an 8.3 short name from a long filename
///
/// Returns an 11-byte array with 8 chars for name + 3 chars for extension,
/// both space-padded.
pub(crate) fn generate_short_name(
    long_name: &str,
    existing_short_names: &[[u8; 11]],
) -> Option<[u8; 11]> {
    let result = [b' '; 11];

    // The extension follows the last dot, unless all before it is dots
    // and spaces ("...test", "  .txt": then all of it is the base, as
    // Linux vfat_create_shortname and Windows)
    let (base, ext) = match long_name.rfind('.') {
        Some(d) if !long_name[..d].bytes().all(|c| c == b' ' || c == b'.') => {
            (&long_name[..d], &long_name[d + 1..])
        }
        _ => (long_name, ""),
    };

    // Convert base to uppercase, remove invalid chars
    let clean_base: String = base
        .chars()
        .filter_map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                Some(c.to_ascii_uppercase())
            } else if c == ' ' || c == '.' {
                None // Skip spaces and extra dots
            } else {
                Some('_') // Replace other chars with underscore
            }
        })
        .collect();
    // No base character left: no short name (Linux: EINVAL); one never
    // starts with a space
    if clean_base.is_empty() {
        return None;
    }

    // Convert extension similarly
    let clean_ext: String = ext
        .chars()
        .filter(|&c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        .map(|c| c.to_ascii_uppercase())
        .take(3)
        .collect();

    // Try simple 8.3 name first
    if clean_base.len() <= 8 && clean_ext.len() <= 3 {
        // Check if this would conflict
        let mut candidate = [b' '; 11];
        for (i, c) in clean_base.bytes().enumerate().take(8) {
            candidate[i] = c;
        }
        for (i, c) in clean_ext.bytes().enumerate().take(3) {
            candidate[8 + i] = c;
        }

        if !existing_short_names.contains(&candidate) {
            return Some(candidate);
        }
    }

    // Need to generate a numeric tail (~1, ~2, etc.)
    let base_truncated: String = clean_base.chars().take(6).collect();

    for n in 1..=999999 {
        let suffix = alloc::format!("~{}", n);
        let base_with_suffix = alloc::format!(
            "{}{}",
            &base_truncated[..core::cmp::min(base_truncated.len(), 8 - suffix.len())],
            suffix
        );

        let mut candidate = [b' '; 11];
        for (i, c) in base_with_suffix.bytes().enumerate().take(8) {
            candidate[i] = c;
        }
        for (i, c) in clean_ext.bytes().enumerate().take(3) {
            candidate[8 + i] = c;
        }

        if !existing_short_names.contains(&candidate) {
            return Some(candidate);
        }
    }

    // Fallback (should never happen with 999999 attempts)
    Some(result)
}

/// Calculate checksum of 8.3 short name (11-byte format)
pub(crate) fn short_name_checksum(short_name: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in short_name.iter() {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

/// Create LFN entries for a filename
///
/// Returns vector of LFN entries in reverse order (highest sequence number first).
pub(crate) fn create_lfn_entries(name: &str, short_name: &[u8; 11]) -> Vec<VfatLfnEntry> {
    let checksum = short_name_checksum(short_name);

    // UTF-16; unless it fills its last entry exactly, NUL-terminated
    // and padded with 0xFFFF (Linux xlate_to_uni)
    let mut padded: Vec<u16> = name.encode_utf16().collect();
    if !padded.len().is_multiple_of(13) {
        padded.push(0);
        padded.resize(padded.len().div_ceil(13) * 13, 0xFFFF);
    }

    let num_entries = padded.len() / 13;
    let mut entries = Vec::with_capacity(num_entries);

    for i in 0..num_entries {
        let seq_num = (i + 1) as u8;
        let is_last = i == num_entries - 1;
        let order = if is_last { seq_num | 0x40 } else { seq_num };

        let chunk = &padded[i * 13..(i + 1) * 13];

        let mut entry = VfatLfnEntry {
            order,
            name1: [0; 5],
            attr: attr::LONG_NAME,
            entry_type: 0,
            checksum,
            name2: [0; 6],
            first_cluster: 0,
            name3: [0; 2],
        };

        // The name fields (packed: assigned by value)
        entry.name1 = chunk[0..5].try_into().expect("5 chars");
        entry.name2 = chunk[5..11].try_into().expect("6 chars");
        entry.name3 = chunk[11..13].try_into().expect("2 chars");

        entries.push(entry);
    }

    // Reverse so highest sequence number is first (this is how they're stored on disk)
    entries.reverse();
    entries
}

/// A new directory entry: its name, attributes, first cluster and
/// size, and the time all its times are (Linux vfat_build_slots' ts)
pub(crate) struct NewEntry<'a> {
    pub(crate) name: &'a str,
    pub(crate) attr: u8,
    pub(crate) extent: (u32, u32),
    pub(crate) ts: Timespec,
}

/// Most bytes a directory may span (Linux FAT_MAX_DIR_SIZE: 65536
/// entries)
pub(crate) const FAT_MAX_DIR_SIZE: u64 = 65536 * 32;

/// A free slot: deleted, or the end of the directory (Linux IS_FREE)
pub(crate) fn is_free(b0: u8) -> bool {
    b0 == END_MARKER || b0 == DELETED_MARKER
}

pub(crate) fn mmb_dirty(inode: Inode, bh: &Bh) {
    if inode.mmb_dirty(bh).is_err() {
        bh.mark_dirty();
    }
}

pub(crate) fn entry_bh(sb_data: &VfatSbData, off: u64) -> Result<(Bh, usize), i32> {
    let bs = u64::from(sb_data.bytes_per_sector);
    let bh = sb_data.bdev.bread(off / bs, sb_data.bytes_per_sector)?;
    Ok((bh, (off % bs) as usize))
}

/// Link the chain of `nr_cluster` new clusters at `new_dclus` to the
/// end of `inode`'s (Linux fat_chain_add): the last cluster's entry
/// linked to it, synced if the inode's changes are (inode_needs_sync);
/// with no chain yet the inode points at it, dirty (a directory on a
/// dirsync mount synced). Then a file's cluster count (Linux i_blocks),
/// checked against the chain, adds them (a directory's is not kept:
/// BUGS, vfat gaps).
pub(crate) fn fat_chain_add(
    sb_data: &VfatSbData,
    inode: Inode,
    new_dclus: u32,
    nr_cluster: u32,
) -> ModResult<()> {
    let mut new_fclus = 0;
    match cache::last_cluster(sb_data, inode)? {
        Some((fclus, last)) => {
            new_fclus = fclus + 1;
            let wait = fatent::inode_needs_sync(inode);
            fatent::fat_ent_link(sb_data, inode, last, new_dclus, wait)?;
        }
        None => {
            set_start(inode, new_dclus)?;
            mark_inode_dirty(inode);
            // generic_write_sync syncs a regular file later (Linux)
            if inode.is_dir() && inode.sb().dirsync() {
                sync_inode_metadata(inode, true)?;
            }
        }
    }
    let had = with_vi(inode, |v| {
        let mut d = v.d.lock();
        let had = d.clusters;
        if !d.is_dir {
            d.clusters += nr_cluster;
        }
        (!d.is_dir).then_some(had)
    })?;
    if let Some(had) = had.filter(|&h| h != new_fclus) {
        hk_mod::printkln!("FAT-fs: clusters badly computed ({new_fclus} != {had})");
        cache::inval(inode)?;
    }
    Ok(())
}

/// The slots `slots` (long-name ones, then the short one) in new
/// clusters for `dir` (Linux fat_add_new_entries): at most two (a
/// 512-byte cluster), allocated as a chain, filled in buffers got
/// without a read, the rest of the clusters zeroed (`fat_zeroed_cluster`,
/// which syncs them on a dirsync mount). The first new cluster, how
/// many, and the slots' disk offsets.
pub(crate) fn fat_add_new_entries(
    sb_data: &VfatSbData,
    dir: Inode,
    slots: &[[u8; 32]],
) -> Result<(u32, u32, Vec<u64>), i32> {
    let bs = sb_data.bytes_per_sector as usize;
    let cs = sb_data.cluster_size as usize;
    let spc = u64::from(sb_data.sectors_per_cluster);
    let mut size = slots.len() * 32;
    let nr_cluster = size.div_ceil(cs);
    assert!(nr_cluster <= 2);
    let mut offs: Vec<u64> = Vec::new();
    offs.try_reserve(slots.len()).map_err(|_| ENOMEM)?;
    let mut bhs = fatent::Bhs::new();
    let mut cluster = [0u32; 2];
    fat_alloc_clusters(sb_data, dir, &mut cluster[..nr_cluster])?;
    // First stage: fill the directory entries (these clusters are not
    // referenced from any inode yet, so the order is not important)
    let mut copy = 0;
    let mut next = 0;
    let mut start_blknr = 0;
    'fill: for &c in &cluster[..nr_cluster] {
        start_blknr = cluster_to_offset(sb_data, c) / bs as u64;
        for blknr in start_blknr..start_blknr + spc {
            let bh = match sb_data.bdev.getblk(blknr, sb_data.bytes_per_sector) {
                Ok(bh) => bh,
                Err(e) => {
                    bhs.forget();
                    let _ = fat_free_clusters(sb_data, dir, cluster[0]);
                    return Err(e);
                }
            };
            copy = size.min(bs);
            bh.lock();
            for k in 0..copy / 32 {
                bh.write_data(k * 32, &slots[next + k]);
                offs.push(blknr * bs as u64 + k as u64 * 32);
            }
            bh.set_uptodate();
            bh.unlock();
            mmb_dirty(dir, &bh);
            next += copy / 32;
            size -= copy;
            bhs.push(bh);
            if size == 0 {
                break 'fill;
            }
        }
    }
    if let Some(last) = bhs.last() {
        last.write_data(copy, &ZEROS[..bs - copy]);
    }
    // Second stage: clear the rest of the cluster, and write out
    let nr_used = bhs.len() as u64;
    if let Err(e) = fat_zeroed_cluster(sb_data, dir, start_blknr, nr_used, bhs) {
        let _ = fat_free_clusters(sb_data, dir, cluster[0]);
        return Err(e);
    }
    Ok((cluster[0], nr_cluster as u32, offs))
}

/// Add the slots `slots` (long-name ones, then the short one) to `dir`
/// (Linux fat_add_entries): first the first run of free slots long
/// enough, else the free run at the directory's end (ENOSPC past its
/// largest size, EIO for an entry after an end-of-directory slot);
/// the long-name slots written first, synced on a dirsync mount, then
/// the short one, synced; only the slots that did not fit go into new
/// clusters (`fat_add_new_entries`), linked to the directory after.
/// A failure takes back the slots written. The slots' disk offsets.
pub(crate) fn fat_add_entries(
    sb: Sb,
    sb_data: &VfatSbData,
    dir: Inode,
    slots: &[[u8; 32]],
) -> Result<Vec<u64>, i32> {
    let nr_slots = slots.len();
    let dirsync = sb.dirsync();
    let bs = u64::from(sb_data.bytes_per_sector);
    let start = get_inode_data(dir)?.start_cluster;
    let mut run: Vec<u64> = Vec::new();
    run.try_reserve(MAX_SLOTS).map_err(|_| ENOMEM)?;
    // 32 * MAX_SLOTS bytes span three 512-byte blocks at most (Linux
    // bhs[3])
    let mut bhs = fatent::Bhs::new();
    let mut saw_eod = false;
    // First stage: search free directory entries
    let found = dir_walk(sb_data, start, |s| {
        // Check the maximum size of directory
        if (s.idx + 1) * 32 >= FAT_MAX_DIR_SIZE {
            return Err(ENOSPC);
        }
        if is_free(s.b[0]) {
            if s.b[0] == END_MARKER {
                saw_eod = true;
            }
            bhs.push_new(s.bh);
            run.push(s.off);
            if run.len() == nr_slots {
                return Ok(ControlFlow::Break(()));
            }
        } else {
            // "allocated dir entry found after end-of-directory marker"
            if saw_eod {
                return Err(EIO);
            }
            run.clear();
            bhs.clear();
        }
        Ok(ControlFlow::Continue(()))
    })?;
    if found.is_none() && start == 0 {
        // "Corrupted directory"
        return Err(EIO);
    }
    let free_slots = run.len();
    let rest = nr_slots - free_slots;
    if free_slots > 0 {
        // Second stage: the long-name slots first, then the short one
        let long_bhs = bhs.len() - usize::from(rest == 0);
        let bh_of = |off: u64| bhs.iter().position(|b| b.blocknr() == off / bs);
        let fill = |which: core::ops::Range<usize>| {
            for (k, &off) in run.iter().enumerate() {
                if let Some(i) = bh_of(off).filter(|i| which.contains(i))
                    && let Some(bh) = bhs.get(i)
                {
                    bh.write_data((off % bs) as usize, &slots[k]);
                }
            }
        };
        fill(0..long_bhs);
        for bh in bhs.iter().take(long_bhs) {
            mmb_dirty(dir, bh);
        }
        let mut err = Ok(());
        if long_bhs > 0 && dirsync {
            err = fatent::fat_sync_bhs(bhs.iter().take(long_bhs));
        }
        if err.is_ok()
            && let Some(short_bh) = bhs.get(long_bhs)
        {
            fill(long_bhs..bhs.len());
            mmb_dirty(dir, short_bh);
            if dirsync {
                err = short_bh.sync_dirty();
            }
        }
        bhs.clear();
        if let Err(e) = err {
            // error_remove
            let _ = fat_remove_slots(sb, sb_data, dir, &run);
            return Err(e);
        }
    }
    if rest > 0 {
        // Third stage: a cluster for the new entries, initialized with
        // them, then added to the directory
        let added =
            fat_add_new_entries(sb_data, dir, &slots[free_slots..]).and_then(|(c, nr, offs)| {
                if let Err(e) = fat_chain_add(sb_data, dir, c, nr) {
                    let _ = fat_free_clusters(sb_data, dir, c);
                    return Err(e);
                }
                Ok(offs)
            });
        match added {
            Ok(offs) => {
                run.try_reserve(offs.len()).map_err(|_| ENOMEM)?;
                run.extend(offs);
            }
            Err(e) => {
                let _ = fat_remove_slots(sb, sb_data, dir, &run);
                return Err(e);
            }
        }
    }
    Ok(run)
}

/// Set a raw short entry's first cluster (Linux fat_set_start)
pub(crate) fn entry_set_start(b: &mut [u8; 32], start: u32) {
    b[20..22].copy_from_slice(&((start >> 16) as u16).to_le_bytes());
    b[26..28].copy_from_slice(&(start as u16).to_le_bytes());
}

/// Set a raw short entry's first cluster and size
pub(crate) fn entry_set_extent(b: &mut [u8; 32], start: u32, size: u32) {
    entry_set_start(b, start);
    b[28..32].copy_from_slice(&size.to_le_bytes());
}

/// The disk offsets of entry `e`'s slots in the directory at `parent`,
/// its long-name ones first (Linux fat_remove_entries walks back from
/// the short entry): in the short entry's cluster, below it, unless
/// they begin in an earlier one
pub(crate) fn entry_slots(
    sb_data: &VfatSbData,
    parent: u32,
    e: &ParsedDirEntry,
) -> Result<Vec<u64>, i32> {
    let n = u64::from(e.nr_slots.max(1));
    let first = e.slot + 1 - n;
    let mut offs = Vec::new();
    offs.try_reserve(n as usize).map_err(|_| ENOMEM)?;
    let per = u64::from(sb_data.cluster_size) / 32;
    if first / per == e.slot / per {
        offs.extend((0..n).rev().map(|k| e.i_pos - k * 32));
        return Ok(offs);
    }
    // Across clusters: the run's clusters from the chain
    let chain = read_cluster_chain(sb_data, parent)?;
    for idx in first..=e.slot {
        let c = usize::try_from(idx / per)
            .ok()
            .and_then(|i| chain.get(i))
            .ok_or(EIO)?;
        offs.push(cluster_to_offset(sb_data, *c) + idx % per * 32);
    }
    Ok(offs)
}

/// Mark the slots at disk offsets `offs` (in directory order) deleted,
/// a block at a time (Linux __fat_remove_entries): each block dirty on
/// `dir`'s metadata list, synced on a dirsync mount; stops at the first
/// error
pub(crate) fn fat_remove_slots(
    sb: Sb,
    sb_data: &VfatSbData,
    dir: Inode,
    offs: &[u64],
) -> ModResult<()> {
    let bs = u64::from(sb_data.bytes_per_sector);
    let mut rest = offs;
    while let Some(&first) = rest.first() {
        let n = rest.iter().take_while(|&&o| o / bs == first / bs).count();
        let (bh, _) = entry_bh(sb_data, first)?;
        for &off in &rest[..n] {
            bh.write_data((off % bs) as usize, &[DELETED_MARKER]);
        }
        mmb_dirty(dir, &bh);
        if sb.dirsync() {
            bh.sync_dirty()?;
        }
        rest = &rest[n..];
    }
    Ok(())
}

/// Remove an entry of `dir` whose slots are at `offs` (Linux
/// fat_remove_entries)
pub(crate) fn fat_remove_entries(
    dir: Inode,
    sb: Sb,
    sb_data: &VfatSbData,
    offs: &[u64],
) -> ModResult<()> {
    let bs = u64::from(sb_data.bytes_per_sector);
    let short = *offs.last().ok_or(EIO)?;
    let k = offs.len()
        - offs
            .iter()
            .rev()
            .take_while(|&&o| o / bs == short / bs)
            .count();
    let (bh, _) = entry_bh(sb_data, short)?;
    for &off in offs[k..].iter().rev() {
        bh.write_data((off % bs) as usize, &[DELETED_MARKER]);
    }
    mmb_dirty(dir, &bh);
    if sb.dirsync() {
        bh.sync_dirty()?;
    }
    drop(bh);
    dir.inc_iversion();
    if k > 0 && fat_remove_slots(sb, sb_data, dir, &offs[..k]).is_err() {
        hk_mod::printkln!("FAT-fs: Couldn't remove the long name slots");
    }
    dir_update(dir, sb, None, true);
    Ok(())
}
