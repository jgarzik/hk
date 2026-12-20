//! What kind of cache a disk has, from its MODE SENSE data (Linux
//! `sd_read_cache_type`, `scsi_mode_sense`)

use hk_mod::drv_abi::WriteCache;
use hk_scsi_abi::{Cdb, ModeSense, device_type};

/// The buffer `read` wants (Linux SD_BUF_SIZE)
pub(crate) const BUF_LEN: usize = 512;

/// Mode pages: the caching page, and that of reduced block commands
const PAGE_CACHING: u8 = 0x08;
const PAGE_RBC: u8 = 0x06;
const PAGE_ALL: u8 = 0x3f;

/// A disk's caches (Linux scsi_disk.WCE, RCD, DPOFUA)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Cache {
    /// Writes end in a volatile cache
    pub(crate) wce: bool,
    /// Reads do not use the cache
    pub(crate) rcd: bool,
    /// It takes writes that force the medium (DPO and FUA)
    pub(crate) dpofua: bool,
}

impl Cache {
    /// Linux sd_cache_types
    pub(crate) fn as_str(self) -> &'static str {
        match (self.wce, self.rcd) {
            (false, false) => "write through",
            (false, true) => "none",
            (true, false) => "write back",
            (true, true) => "write back, no read (daft)",
        }
    }

    /// What the block layer does about it (Linux sd_set_flush_flag)
    pub(crate) fn queue(self) -> WriteCache {
        match (self.wce, self.dpofua) {
            (false, _) => WriteCache::Through,
            (true, false) => WriteCache::Back,
            (true, true) => WriteCache::BackFua,
        }
    }

    pub(crate) fn bits(self) -> u8 {
        u8::from(self.wce) | u8::from(self.rcd) << 1 | u8::from(self.dpofua) << 2
    }

    pub(crate) fn from_bits(b: u8) -> Self {
        Self {
            wce: b & 1 != 0,
            rcd: b & 2 != 0,
            dpofua: b & 4 != 0,
        }
    }
}

/// How a MODE SENSE ended
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Good,
    /// ILLEGAL REQUEST, invalid command operation code
    NoSuchCommand,
    Failed,
}

/// What to ask a disk for
struct Ask {
    page: u8,
    /// Without block descriptors
    dbd: bool,
    /// MODE SENSE (10)
    ten: bool,
    first_len: usize,
    /// The length of the second request, if not what the first said
    fixed_len: Option<usize>,
}

fn ask(style: ModeSense, dev_type: u8) -> Ask {
    let rbc = dev_type == device_type::RBC;
    let ten = match style {
        ModeSense::Six => false,
        ModeSense::Ten => true,
        // Linux usb-storage's sdev_configure
        ModeSense::Usb => dev_type != device_type::DISK,
    };
    if style == ModeSense::Usb && !ten {
        return Ask {
            page: PAGE_ALL,
            dbd: false,
            ten,
            first_len: 192,
            fixed_len: Some(192),
        };
    }
    Ask {
        page: if rbc { PAGE_RBC } else { PAGE_CACHING },
        dbd: rbc,
        ten,
        first_len: 4,
        fixed_len: None,
    }
}

/// The header of mode data (Linux struct scsi_mode_data)
struct Header {
    /// All of the data, also what did not fit
    length: usize,
    /// Where the pages begin
    pages: usize,
    device_specific: u8,
    /// Data without a header, as some Initio bridges send
    missing: bool,
}

fn header(d: &[u8], page: u8, ten: bool) -> Header {
    let be16 = |i: usize| usize::from(u16::from_be_bytes([d[i], d[i + 1]]));
    if d[0] == 0x86 && d[1] == 0x0b && matches!(page, PAGE_RBC | PAGE_CACHING) {
        Header {
            length: 13,
            pages: 0,
            device_specific: 0,
            missing: true,
        }
    } else if ten {
        Header {
            length: be16(0) + 2,
            pages: 8 + be16(6),
            device_specific: d[3],
            missing: false,
        }
    } else {
        Header {
            length: usize::from(d[0]) + 1,
            pages: 4 + usize::from(d[3]),
            device_specific: d[2],
            missing: false,
        }
    }
}

/// The caching page in mode data `d`, whose pages begin at `at`
fn find_page(d: &[u8], mut at: usize) -> Option<&[u8]> {
    const SPF: u8 = 0x40;
    while let Some(p) = d.get(at..) {
        match *p {
            [code, _, _, ..] if matches!(code & 0x3f, PAGE_CACHING | PAGE_RBC) => return Some(p),
            [code, _, hi, lo, ..] if code & SPF != 0 => {
                at += 4 + usize::from(u16::from_be_bytes([hi, lo]));
            }
            [code, len, ..] if code & SPF == 0 => at += 2 + usize::from(len),
            _ => return None,
        }
    }
    None
}

fn parse(d: &[u8], h: &Header) -> Option<Cache> {
    const WRITE_PROTECTED: u8 = 0x80;
    const DPOFUA: u8 = 0x10;
    let p = find_page(d, h.pages)?;
    let (wce, rcd) = if p[0] & 0x3f == PAGE_CACHING {
        (p[2] & 0x04 != 0, p[2] & 0x01 != 0)
    } else {
        (p[2] & 0x01 == 0, false)
    };
    Some(Cache {
        // No flush may go to a write-protected disk
        wce: wce && h.device_specific & WRITE_PROTECTED == 0,
        rcd,
        dpofua: h.device_specific & DPOFUA != 0,
    })
}

/// MODE SENSE for `len` bytes; in its short form if the disk does not know
/// the long one, which `ten` then says
fn mode_sense(
    a: &Ask,
    ten: &mut bool,
    buf: &mut [u8; BUF_LEN],
    len: usize,
    send: &mut impl FnMut(Cdb, &mut [u8]) -> Answer,
) -> Option<Header> {
    loop {
        let long = *ten || len > 255;
        let len = if *ten { len.max(8) } else { len };
        let data = &mut buf[..len];
        data.fill(0);
        let cdb = Cdb::mode_sense(a.page, a.dbd, long, len as u16);
        match send(cdb, data) {
            Answer::Good => return Some(header(data, a.page, long)),
            Answer::NoSuchCommand if long && len <= 255 => *ten = false,
            _ => return None,
        }
    }
}

/// Ask a disk of `dev_type` for its caches, by `send`. None: it does not
/// say, so it is taken for write through, as it is if it cannot be asked:
/// flushes go only to a disk that says it needs them
pub(crate) fn read(
    style: ModeSense,
    dev_type: u8,
    buf: &mut [u8; BUF_LEN],
    mut send: impl FnMut(Cdb, &mut [u8]) -> Answer,
) -> Option<Cache> {
    let mut a = ask(style, dev_type);
    let mut ten = a.ten;
    let mut h = mode_sense(&a, &mut ten, buf, a.first_len, &mut send)?;
    if h.missing {
        a.page = PAGE_RBC;
        a.first_len = 0;
    }
    if h.length < 3 {
        return None;
    }
    let len = a.fixed_len.unwrap_or(h.length.min(BUF_LEN));
    if len > a.first_len {
        h = mode_sense(&a, &mut ten, buf, len.max(4), &mut send)?;
    }
    parse(&buf[..len], &h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ModeSense::{Six, Ten, Usb};

    const DISK: u8 = device_type::DISK;

    /// A disk with mode data `d` (with the long header or the short one),
    /// which answers the long command only if `knows_ten`; what it was sent
    fn run(
        style: ModeSense,
        dev_type: u8,
        knows_ten: bool,
        six: &[u8],
        ten: &[u8],
    ) -> (Option<Cache>, Vec<(u8, u8, usize)>) {
        let mut sent = Vec::new();
        let got = read(style, dev_type, &mut [0; BUF_LEN], |cdb, buf| {
            sent.push((cdb.bytes[0], cdb.bytes[2], buf.len()));
            let d = match cdb.bytes[0] {
                0x5a if !knows_ten => return Answer::NoSuchCommand,
                0x5a => ten,
                _ => six,
            };
            let n = d.len().min(buf.len());
            buf[..n].copy_from_slice(&d[..n]);
            Answer::Good
        });
        (got, sent)
    }

    fn cache(wce: bool, rcd: bool, dpofua: bool) -> Option<Cache> {
        Some(Cache { wce, rcd, dpofua })
    }

    /// Short header, `specific`, no block descriptor, then `pages`
    fn six(specific: u8, pages: &[u8]) -> Vec<u8> {
        let mut d = vec![3 + pages.len() as u8, 0, specific, 0];
        d.extend_from_slice(pages);
        d
    }

    fn caching(flags: u8) -> Vec<u8> {
        let mut p = vec![0x08, 18, flags];
        p.resize(20, 0);
        p
    }

    #[test]
    fn the_flags_of_page_8() {
        for (flags, specific, want) in [
            (0x04, 0, cache(true, false, false)),
            (0x04, 0x10, cache(true, false, true)),
            (0x05, 0, cache(true, true, false)),
            (0x01, 0, cache(false, true, false)),
            (0x00, 0x10, cache(false, false, true)),
            // Write protected: no flush
            (0x04, 0x80, cache(false, false, false)),
        ] {
            let (got, sent) = run(Six, DISK, true, &six(specific, &caching(flags)), &[]);
            assert_eq!(got, want, "{flags:#x} {specific:#x}");
            assert_eq!(sent, [(0x1a, 8, 4), (0x1a, 8, 24)]);
        }
    }

    /// The long command, at least 8 bytes of it; a disk that does not know
    /// it gets the short one, at once the second time
    #[test]
    fn long_then_short() {
        // A block descriptor before the page
        let mut long = vec![0, 34, 0, 0x10, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8];
        long.extend_from_slice(&caching(4));
        let (got, sent) = run(Ten, DISK, true, &[], &long);
        assert_eq!(got, cache(true, false, true));
        assert_eq!(sent, [(0x5a, 8, 8), (0x5a, 8, 36)]);
        let (got, sent) = run(Ten, DISK, false, &six(0, &caching(4)), &[]);
        assert_eq!(got, cache(true, false, false));
        assert_eq!(sent, [(0x5a, 8, 8), (0x1a, 8, 4), (0x1a, 8, 24)]);
    }

    /// A USB disk is asked once for all pages, 192 bytes; others on USB as
    /// on any other bus, by the long command
    #[test]
    fn usb() {
        let mut pages = vec![0x01, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        // A page with subpages
        pages.extend_from_slice(&[0x59, 1, 0, 2, 0, 0]);
        pages.extend_from_slice(&caching(4));
        let (got, sent) = run(Usb, DISK, true, &six(0, &pages), &[]);
        assert_eq!(got, cache(true, false, false));
        assert_eq!(sent, [(0x1a, 0x3f, 192)]);
        let (_, sent) = run(Usb, device_type::MOD, true, &[], &[0; 8]);
        assert_eq!(sent, [(0x5a, 8, 8)]);
    }

    /// Reduced block commands have page 6, whose bit says "write through"
    #[test]
    fn rbc() {
        let on = six(0, &[0x06, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let (got, sent) = run(Six, device_type::RBC, true, &on, &[]);
        assert_eq!(got, cache(true, false, false));
        assert_eq!(sent, [(0x1a, 6, 4), (0x1a, 6, 17)]);
        let off = six(0, &[0x06, 11, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let (got, _) = run(Six, device_type::RBC, true, &off, &[]);
        assert_eq!(got, cache(false, false, false));
    }

    /// Initio bridges send page 6 without a header
    #[test]
    fn missing_header() {
        let d = [0x86, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let (got, sent) = run(Six, DISK, true, &d, &[]);
        assert_eq!(got, cache(true, false, false));
        assert_eq!(sent, [(0x1a, 8, 4), (0x1a, 6, 13)]);
    }

    /// Nothing to be had: the caller's default
    #[test]
    fn no_answer() {
        for d in [
            &[0u8; 4][..],
            // Other pages only
            &six(0, &[0x01, 2, 0, 0]),
            // Cut off within the page, or a page's length
            &six(0, &[0x08, 18]),
            &six(0, &[0x01]),
            &six(0, &[0x41, 1, 0]),
        ] {
            assert_eq!(run(Six, DISK, true, d, &[]).0, None, "{d:?}");
        }
        let failed = read(Six, DISK, &mut [0; BUF_LEN], |_, _| Answer::Failed);
        assert_eq!(failed, None);
        let (got, sent) = {
            let mut n = 0;
            let r = read(Six, DISK, &mut [0; BUF_LEN], |_, _| {
                n += 1;
                Answer::NoSuchCommand
            });
            (r, n)
        };
        assert_eq!((got, sent), (None, 1));
    }

    #[test]
    fn bits_and_names() {
        for b in 0..8 {
            assert_eq!(Cache::from_bits(b).bits(), b);
        }
        let c = |w, r, d| cache(w, r, d).unwrap();
        assert_eq!(c(true, false, false).as_str(), "write back");
        assert_eq!(c(false, false, false).as_str(), "write through");
        assert_eq!(c(true, false, false).queue(), WriteCache::Back);
        assert_eq!(c(true, false, true).queue(), WriteCache::BackFua);
        assert_eq!(c(false, false, true).queue(), WriteCache::Through);
    }
}
