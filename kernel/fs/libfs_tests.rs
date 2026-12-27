//! Unit tests for `libfs` helpers (`kernel/fs/libfs.rs`).

use super::*;
use crate::fs::inode::{InodeMode, NULL_INODE_OPS, Timespec};
use alloc::sync::Weak;
use alloc::vec::Vec;

fn inode(ino: u64, mode: InodeMode) -> InodeRef {
    let t = Timespec::from_secs(0);
    let i = Inode::new(ino, mode, 0, 0, 0, t, None, &NULL_INODE_OPS);
    Inode::alloc(i).unwrap()
}

/// One readdir call with room for `room` entries from `*pos`: the
/// names returned, `*pos` moved on
fn read(d: &DentryRef, c: &DentryRef, pos: &mut u64, room: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut actor = |e: &DirEntry, _: u64| {
        if out.len() == room {
            return false;
        }
        out.push(e.name.clone());
        true
    };
    let mut ctx = DirContext::new(*pos, &mut actor);
    dcache_readdir_at(d, c, &mut ctx).unwrap();
    *pos = ctx.pos;
    out
}

/// The reader's cursor keeps its place (Linux dcache_readdir): an
/// entry already returned that goes between two calls shifts
/// nothing, so the next call starts at the next entry, neither
/// repeating nor skipping one; at the end the cursor leaves the
/// list and a walk of the children never sees it
#[test]
fn cursor_keeps_place() {
    let root = DentryRef::new(Dentry::new_root(
        inode(1, InodeMode::directory(0o755)),
        Weak::new(),
    ))
    .unwrap();
    let kids: Vec<DentryRef> = (b'a'..=b'e')
        .map(|c| {
            let i = inode(u64::from(c), InodeMode::regular(0o644));
            Dentry::alloc(&root, &[c], Some(i)).unwrap()
        })
        .collect();
    let cur = Dentry::alloc_cursor(&root).unwrap();
    let mut pos = 0;
    let first = read(&root, &cur, &mut pos, 4);
    assert_eq!(first, [&b"."[..], b"..", b"a", b"b"].map(<[u8]>::to_vec));
    // The cursor sits among the children, not counted as one
    assert_eq!(root.num_children(), 5);
    assert!(root.remove_child(b"a").is_some());
    let rest = read(&root, &cur, &mut pos, 16);
    assert_eq!(rest, [&b"c"[..], b"d", b"e"].map(<[u8]>::to_vec));
    assert_eq!(pos, 7);
    assert!(read(&root, &cur, &mut pos, 16).is_empty());
    // A seek back to the start reads from the first again
    let mut zero = 0;
    let again = read(&root, &cur, &mut zero, 3);
    assert_eq!(again, [&b"."[..], b"..", b"b"].map(<[u8]>::to_vec));
    root.cursor_move(&cur, None);
    drop(kids);
}

/// `File::with_pos` uses and updates `f_pos` when `at` is `None`, leaves
/// `f_pos` untouched for positioned `at: Some`, and leaves `f_pos`
/// unchanged when the callback returns an error.
#[test]
fn file_with_pos_updates_or_preserves_pos() {
    let i = inode(10, InodeMode::regular(0o644));
    let d = DentryRef::new(Dentry::new_root(i, Weak::new())).unwrap();
    let file = File::try_alloc(d, None, crate::fs::file::flags::O_RDWR, &SIMPLE_FILE_FOPS).unwrap();

    let n = file
        .with_pos(None, |pos| {
            assert_eq!(*pos, 0);
            *pos += 5;
            Ok(5usize)
        })
        .unwrap();
    assert_eq!((n, file.get_pos()), (5, 5));

    // Positioned I/O does not read or overwrite f_pos
    let n = file
        .with_pos(Some(100), |pos| {
            assert_eq!(*pos, 100);
            *pos += 12;
            Ok(12usize)
        })
        .unwrap();
    assert_eq!((n, file.get_pos()), (12, 5));

    // Errors preserve the prior f_pos even if the closure mutated *pos
    let err: Result<usize, KernelError> = file.with_pos(None, |pos| {
        *pos += 99;
        Err(KernelError::Io)
    });
    assert_eq!(err, Err(KernelError::Io));
    assert_eq!(file.get_pos(), 5);
}

/// `SIMPLE_FILE_FOPS` dispatches `open`, sequential/positioned `read_iter`,
/// `write_iter`, rejects `RWF_NOWAIT`, and returns `EISDIR` on directories.
#[test]
fn simple_file_ops_dispatch() {
    use core::sync::atomic::Ordering;

    struct MemSimple {
        opened: AtomicU32,
        data: Spinlock<Vec<u8>>,
    }

    impl SimpleFileOps for MemSimple {
        fn open(&self, writable: bool, _flags: u32) -> Result<(), KernelError> {
            self.opened
                .fetch_add(if writable { 10 } else { 1 }, Ordering::Relaxed);
            Ok(())
        }

        fn read(&self, to: &mut IovDest<'_>, pos: &mut u64) -> Result<usize, KernelError> {
            let buf = self.data.lock();
            simple_read_from_buffer(to, pos, &buf)
        }

        fn write(&self, from: &mut IovSource<'_>, pos: &mut u64) -> Result<usize, KernelError> {
            let mut tmp = alloc::vec![0u8; from.len()];
            from.copy_from_full(&mut tmp)?;
            let mut buf = self.data.lock();
            buf.clear();
            buf.extend_from_slice(&tmp);
            *pos += tmp.len() as u64;
            Ok(tmp.len())
        }
    }

    let ops = Arc::new(MemSimple {
        opened: AtomicU32::new(0),
        data: Spinlock::new(b"hello world".to_vec()),
    });
    let fi = simple_new_inode(
        None,
        20,
        InodeMode::regular(0o644),
        (0, 0),
        &SIMPLE_INODE_OPS,
        SimpleFileData::new(Some(ops.clone())),
    )
    .unwrap();
    let fd = DentryRef::new(Dentry::new_root(fi, Weak::new())).unwrap();
    let file =
        File::try_alloc(fd, None, crate::fs::file::flags::O_RDWR, &SIMPLE_FILE_FOPS).unwrap();

    SIMPLE_FILE_FOPS.open(&file).unwrap();
    assert_eq!(ops.opened.load(Ordering::Relaxed), 10);

    // Sequential read advances f_pos
    let mut buf = [0u8; 5];
    assert_eq!(file.read(&mut buf).unwrap(), 5);
    assert_eq!(&buf, b"hello");
    assert_eq!(file.get_pos(), 5);

    // Positioned read leaves f_pos unchanged
    let mut pbuf = [0u8; 5];
    assert_eq!(file.pread(&mut pbuf, 6).unwrap(), 5);
    assert_eq!(&pbuf, b"world");
    assert_eq!(file.get_pos(), 5);

    // RWF_NOWAIT is EOPNOTSUPP
    assert_eq!(
        SIMPLE_FILE_FOPS.read_iter(&file, &mut IovDest::kernel(&mut buf), None, RwFlags::NOWAIT),
        Err(KernelError::OperationNotSupported)
    );

    // Write updates backing data and advances f_pos
    assert_eq!(file.write(b"rust").unwrap(), 4);
    assert_eq!(file.get_pos(), 9);
    assert_eq!(file.pread(&mut pbuf[..4], 0).unwrap(), 4);
    assert_eq!(&pbuf[..4], b"rust");

    // Directory inode has no SimpleFileOps -> EISDIR on read_iter/write_iter
    let di = simple_new_inode(
        None,
        21,
        InodeMode::directory(0o755),
        (0, 0),
        &SIMPLE_INODE_OPS,
        SimpleFileData::new(None),
    )
    .unwrap();
    let dd = DentryRef::new(Dentry::new_root(di, Weak::new())).unwrap();
    let dfile =
        File::try_alloc(dd, None, crate::fs::file::flags::O_RDWR, &SIMPLE_FILE_FOPS).unwrap();
    assert_eq!(
        SIMPLE_FILE_FOPS.read_iter(
            &dfile,
            &mut IovDest::kernel(&mut buf),
            None,
            RwFlags::empty()
        ),
        Err(KernelError::IsDirectory)
    );
}

#[test]
fn simple_statfs_fields() {
    let st = simple_statfs(0x1234_5678).unwrap();
    assert_eq!(st.f_type, 0x1234_5678);
    assert_eq!(st.f_bsize, crate::mm::PAGE_SIZE);
    assert_eq!(st.f_namelen, 255);
    assert_eq!(st.f_blocks, 0);
}

#[test]
fn simple_opts_parse() {
    let o = SimpleOpts::parse(
        b"uid=5,gid=7,mode=750,bogus,x=y\0",
        UnknownOptPolicy::Ignore,
    )
    .unwrap();
    assert_eq!(
        o,
        SimpleOpts {
            uid: Some(5),
            gid: Some(7),
            mode: Some(0o750),
        }
    );
    assert_eq!(
        SimpleOpts::parse(b"uid=5,bogus", UnknownOptPolicy::Reject),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        SimpleOpts::parse(b"gid=abc", UnknownOptPolicy::Ignore),
        Err(KernelError::InvalidArgument)
    );
    assert_eq!(
        SimpleOpts::parse(b"mode=999", UnknownOptPolicy::Reject),
        Err(KernelError::InvalidArgument)
    );
}
