//! Unit tests for io_uring (`kernel/io/io_uring/`).

use super::*;
use crate::fs::dentry::{Dentry, DentryRef};
use crate::fs::inode::{Inode, InodeMode, NULL_INODE_OPS};
use crate::io::poll::{POLLERR, POLLHUP, POLLIN, POLLOUT};
use crate::time::Timespec;
use crate::time::hrtimer::HrClock;
use core::sync::atomic::{AtomicU16, AtomicUsize};

impl IoRing {
    fn new_for_test(sq: u32, cq: u32) -> Arc<Self> {
        Arc::new(Self::with_rings(
            Rings::new_for_test(sq, cq),
            Arc::new(WaitQueue::new()),
            poll::PollHash::try_new().unwrap(),
            false,
            None,
            0,
        ))
    }

    fn set_fixed_files_for_test(&self, files: Vec<Option<FileRef>>) {
        let mut s = self.submit.lock();
        s.files = Some(files);
        s.file_hint = 0;
    }

    fn drain_poll_work(&self) {
        let arms = self.polls.lock().scheduled_arms();
        for arm in arms {
            poll::poll_complete_work(&arm);
        }
    }
}

/// Fake pollable + fsyncable file backed by a real `WaitQueue`.
struct MockPollFile {
    wq: WaitQueue,
    ready: AtomicU16,
    fsync_calls: AtomicUsize,
}

struct MockPollFops;
static MOCK_POLL_FOPS: MockPollFops = MockPollFops;

impl FileOps for MockPollFops {
    fn f_mode(&self, _file: &File) -> crate::fs::FMode {
        crate::fs::FMode::CAN_POLL
    }

    fn poll<'f>(&'f self, file: &'f File, pt: Option<&mut PollTable<'f>>) -> u16 {
        let Some(m) = file.private_ref::<MockPollFile>() else {
            return POLLERR;
        };
        if let Some(pt) = pt {
            pt.poll_wait(&m.wq);
        }
        m.ready.load(Ordering::Acquire)
    }

    fn fsync(
        &self,
        file: &File,
        _start: u64,
        _end: u64,
        _datasync: bool,
    ) -> Result<(), KernelError> {
        if let Some(m) = file.private_ref::<MockPollFile>() {
            m.fsync_calls.fetch_add(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

fn make_mock_file(
    mode: InodeMode,
    open_flags: u32,
    fops: &'static dyn FileOps,
    priv_data: Arc<dyn core::any::Any + Send + Sync>,
) -> FileRef {
    let inode = Inode::alloc(
        Inode::new(100, mode, 0, 0, 0, Timespec::ZERO, None, &NULL_INODE_OPS).with_fop(fops),
    )
    .expect("alloc test inode");
    let dentry = DentryRef::new(Dentry::new_root(inode, alloc::sync::Weak::new())).unwrap();
    File::try_alloc_anon(dentry, None, open_flags, fops, priv_data).expect("alloc test FileRef")
}

#[test]
fn op_defs_table_consistency() {
    // Every supported file-taking opcode MUST declare `OpFlags::NEEDS_FILE`.
    let file_ops = [
        IORING_OP_READ,
        IORING_OP_WRITE,
        IORING_OP_READV,
        IORING_OP_WRITEV,
        IORING_OP_READ_FIXED,
        IORING_OP_WRITE_FIXED,
        IORING_OP_FSYNC,
        IORING_OP_FTRUNCATE,
        IORING_OP_POLL_ADD,
        IORING_OP_ACCEPT,
        IORING_OP_CONNECT,
        IORING_OP_SEND,
        IORING_OP_RECV,
        IORING_OP_SENDMSG,
        IORING_OP_RECVMSG,
        IORING_OP_SHUTDOWN,
    ];
    for op in file_ops {
        let def = opdef::op_def(op).expect("file opcode must be in OP_DEFS");
        assert!(
            def.flags.contains(OpFlags::NEEDS_FILE),
            "opcode {op} must set NEEDS_FILE"
        );
    }

    // Non-file opcodes must NOT declare `OpFlags::NEEDS_FILE`.
    let non_file_ops = [
        IORING_OP_NOP,
        IORING_OP_POLL_REMOVE,
        IORING_OP_TIMEOUT,
        IORING_OP_TIMEOUT_REMOVE,
        IORING_OP_ASYNC_CANCEL,
        IORING_OP_LINK_TIMEOUT,
        IORING_OP_OPENAT,
        IORING_OP_OPENAT2,
        IORING_OP_CLOSE,
        IORING_OP_STATX,
    ];
    for op in non_file_ops {
        let def = opdef::op_def(op).expect("non-file opcode must be in OP_DEFS");
        assert!(
            !def.flags.contains(OpFlags::NEEDS_FILE),
            "opcode {op} must not set NEEDS_FILE"
        );
    }

    // IOPOLL_OK must hold only for NOP and RW ops.
    assert!(
        opdef::op_def(IORING_OP_NOP)
            .unwrap()
            .flags
            .contains(OpFlags::IOPOLL_OK)
    );
    assert!(
        opdef::op_def(IORING_OP_READ)
            .unwrap()
            .flags
            .contains(OpFlags::IOPOLL_OK)
    );
    assert!(
        !opdef::op_def(IORING_OP_FSYNC)
            .unwrap()
            .flags
            .contains(OpFlags::IOPOLL_OK)
    );
    assert!(
        !opdef::op_def(IORING_OP_POLL_ADD)
            .unwrap()
            .flags
            .contains(OpFlags::IOPOLL_OK)
    );

    // Unknown opcodes return None.
    assert!(opdef::op_def(IORING_OP_LAST).is_none());
    assert!(opdef::op_def(u8::MAX).is_none());
}

#[test]
fn uniform_fixed_file_resolution_for_fsync_ftruncate_and_sockets() {
    let ring = IoRing::new_for_test(8, 16);
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(
        InodeMode::regular(0o644),
        flags::O_RDWR,
        &MOCK_POLL_FOPS,
        mock.clone(),
    );
    ring.set_fixed_files_for_test(alloc::vec![None, Some(file.clone())]);

    let s = ring.submit.lock();

    // FSYNC with IOSQE_FIXED_FILE at slot 1 resolves `file` and runs fsync!
    let mut sqe = IoUringSqe {
        opcode: IORING_OP_FSYNC,
        flags: IOSQE_FIXED_FILE,
        fd: 1,
        user_data: 101,
        ..Default::default()
    };
    let req = IoReq::prep(&ring, &s, &sqe).expect("fsync fixed slot 1 prep");
    assert!(FileRef::ptr_eq(req.file.as_ref().unwrap(), &file));
    let res = ops::issue_fsync(req, IssueFlags::WORKER, None);
    assert!(matches!(res, IssueResult::Done(0)));
    assert_eq!(mock.fsync_calls.load(Ordering::SeqCst), 1);

    // Bad fixed slots (empty slot 0, out-of-range slot 9, negative -1) -> EBADF!
    for bad_fd in [0, 9, -1] {
        sqe.fd = bad_fd;
        assert_eq!(IoReq::prep(&ring, &s, &sqe).err(), Some(KernelError::BadFd));
    }

    // FTRUNCATE with IOSQE_FIXED_FILE resolves `file` (and bad slot -> EBADF).
    let ftrunc_sqe = IoUringSqe {
        opcode: IORING_OP_FTRUNCATE,
        flags: IOSQE_FIXED_FILE,
        fd: 1,
        off: 64,
        user_data: 102,
        ..Default::default()
    };
    let req = IoReq::prep(&ring, &s, &ftrunc_sqe).expect("ftruncate fixed slot 1 prep");
    assert!(FileRef::ptr_eq(req.file.as_ref().unwrap(), &file));
    let mut bad_ftrunc = ftrunc_sqe;
    bad_ftrunc.fd = 0;
    assert_eq!(
        IoReq::prep(&ring, &s, &bad_ftrunc).err(),
        Some(KernelError::BadFd)
    );

    // Socket opcodes (SEND, RECV, ACCEPT, CONNECT, SHUTDOWN) with
    // IOSQE_FIXED_FILE resolve `file` uniformly (and reject bad index with
    // EBADF; issuing on a non-socket fixed file returns -ENOTSOCK, proving
    // the resolved fixed `FileRef` is used instead of raw `sqe.fd`!).
    for op in [
        IORING_OP_SEND,
        IORING_OP_RECV,
        IORING_OP_ACCEPT,
        IORING_OP_CONNECT,
        IORING_OP_SHUTDOWN,
    ] {
        let sock_sqe = IoUringSqe {
            opcode: op,
            flags: IOSQE_FIXED_FILE,
            fd: 1,
            user_data: 200 + u64::from(op),
            ..Default::default()
        };
        let req = IoReq::prep(&ring, &s, &sock_sqe).expect("socket op fixed slot 1 prep");
        assert!(FileRef::ptr_eq(req.file.as_ref().unwrap(), &file));
        if op == IORING_OP_SHUTDOWN {
            let res = ops::issue_shutdown(req, IssueFlags::NONBLOCK, None);
            assert!(matches!(
                res,
                IssueResult::Done(v) if v == KernelError::NotSocket.to_errno_neg()
            ));
        }

        let mut bad = sock_sqe;
        bad.fd = 5;
        assert_eq!(IoReq::prep(&ring, &s, &bad).err(), Some(KernelError::BadFd));
    }
}

#[test]
fn poll_add_arms_wakes_with_mask_and_cancels() {
    let ring = IoRing::new_for_test(8, 16);
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(
        InodeMode::fifo(0o600),
        flags::O_RDWR,
        &MOCK_POLL_FOPS,
        mock.clone(),
    );
    ring.set_fixed_files_for_test(alloc::vec![Some(file)]);

    // 1. Submit POLL_ADD(POLLIN) while not ready -> stays armed on WaitQueue, no CQE yet!
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0x1111,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    assert!(
        ring.rings.test_pop_cqe().is_none(),
        "pending poll must not post CQE"
    );
    assert_eq!(ring.polls.lock().len(), 1);
    assert!(
        !mock.wq.is_empty(),
        "PollReg must be linked on file WaitQueue"
    );

    // Non-matching wake (POLLOUT) must be ignored and keep armed poll registered.
    assert_eq!(mock.wq.wake_poll(u32::from(POLLOUT)), 0);
    ring.drain_poll_work();
    assert!(ring.rings.test_pop_cqe().is_none());
    assert_eq!(ring.polls.lock().len(), 1);

    // Matching wake (POLLIN) marks file ready, wakes armed poll, auto-unlinks via
    // PollWakeAction::Remove, and delivers exact readiness mask CQE!
    mock.ready.store(POLLIN | POLLHUP, Ordering::Release);
    assert_eq!(mock.wq.wake_poll(u32::from(POLLIN)), 1);
    assert!(
        mock.wq.is_empty(),
        "single-shot keyed wake auto-unlinks WaitEntry"
    );
    ring.drain_poll_work();
    assert_eq!(ring.polls.lock().len(), 0);
    let cqe = ring
        .rings
        .test_pop_cqe()
        .expect("woken poll must deliver CQE");
    assert_eq!(cqe.user_data, 0x1111);
    assert_eq!(cqe.res, i32::from(POLLIN | POLLHUP));

    // 2. Arm another POLL_ADD, then disarm with POLL_REMOVE -> posts -ECANCELED + 0.
    mock.ready.store(0, Ordering::Release);
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0x2222,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    assert!(!mock.wq.is_empty());

    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_REMOVE,
        addr: 0x2222,
        user_data: 0x3333,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    assert!(mock.wq.is_empty(), "POLL_REMOVE must unlink PollReg");
    assert_eq!(ring.polls.lock().len(), 0);

    let c1 = ring.rings.test_pop_cqe().expect("cancelled poll CQE");
    let c2 = ring.rings.test_pop_cqe().expect("POLL_REMOVE CQE");
    assert_eq!(c1.user_data, 0x2222);
    assert_eq!(c1.res, KernelError::Canceled.to_errno_neg());
    assert_eq!(c2.user_data, 0x3333);
    assert_eq!(c2.res, 0);

    // Removing again returns -ENOENT.
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_REMOVE,
        addr: 0x2222,
        user_data: 0x3334,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    let c3 = ring.rings.test_pop_cqe().expect("missing POLL_REMOVE CQE");
    assert_eq!(c3.res, KernelError::NotFound.to_errno_neg());

    // 3. Arm via POLL_ADD and cancel via ASYNC_CANCEL.
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0x4444,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_ASYNC_CANCEL,
        addr: 0x4444,
        user_data: 0x5555,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    assert!(mock.wq.is_empty());
    let ca = ring.rings.test_pop_cqe().expect("canceled poll");
    let cb = ring.rings.test_pop_cqe().expect("cancel result");
    assert_eq!(
        (ca.user_data, ca.res),
        (0x4444, KernelError::Canceled.to_errno_neg())
    );
    assert_eq!((cb.user_data, cb.res), (0x5555, 0));

    // 4. Arm and drop ring -> teardown disarms WaitQueue cleanly.
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0x6666,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    assert!(!mock.wq.is_empty());
    drop(ring);
    assert!(mock.wq.is_empty(), "ring teardown must disarm all PollRegs");
}

#[test]
fn timeout_arms_hrtimer_expires_counts_and_cancels() {
    // Validate timespec parsing & flag validation.
    assert_eq!(
        timeout::parse_timespec(-1, 0, 0).err(),
        Some(KernelError::InvalidArgument)
    );
    assert_eq!(
        timeout::parse_timespec(0, 1_000_000_000, 0).err(),
        Some(KernelError::InvalidArgument)
    );
    assert_eq!(
        timeout::parse_timespec(1, 0, IORING_TIMEOUT_BOOTTIME | IORING_TIMEOUT_REALTIME).err(),
        Some(KernelError::InvalidArgument)
    );
    assert_eq!(
        timeout::parse_timespec(1, 0, IORING_TIMEOUT_REALTIME)
            .unwrap()
            .0,
        HrClock::Realtime
    );
    assert_eq!(
        timeout::parse_timespec(1, 0, IORING_TIMEOUT_BOOTTIME)
            .unwrap()
            .0,
        HrClock::Monotonic
    );

    let ring = IoRing::new_for_test(8, 16);

    // 1. Arm a real HrTimer timeout and fire its expiry callback -> -ETIME.
    let req = IoReq::from_data_for_test(
        &ring,
        0xA001,
        IORING_OP_TIMEOUT,
        0,
        None,
        req::OpData::Timeout(req::TimeoutPrep {
            clock: HrClock::Monotonic,
            deadline: u64::MAX / 2,
            count: 0,
            etime_success: false,
        }),
    );
    assert!(matches!(
        timeout::issue_timeout(req, IssueFlags::NONBLOCK, None),
        IssueResult::Queued
    ));
    assert!(
        ring.rings.test_pop_cqe().is_none(),
        "armed timeout has no CQE yet"
    );

    let arm = timeout::front_timeout_for_test(&ring).expect("timeout ArmedReq must be armed");
    assert!(arm.timer_pending(), "real HrTimer must be pending");
    arm.fire_for_test();
    assert!(!arm.timer_pending());
    drop(arm);
    timeout::reap_done_timeouts(&ring);
    let cqe = ring.rings.test_pop_cqe().expect("expired timeout CQE");
    assert_eq!(cqe.user_data, 0xA001);
    assert_eq!(cqe.res, KernelError::TimerExpired.to_errno_neg());

    // 2. Count-based timeout (`count = 2`): completes with `0` once 2 CQEs arrive!
    let req_cnt = IoReq::from_data_for_test(
        &ring,
        0xA002,
        IORING_OP_TIMEOUT,
        0,
        None,
        req::OpData::Timeout(req::TimeoutPrep {
            clock: HrClock::Monotonic,
            deadline: u64::MAX / 2,
            count: 2,
            etime_success: false,
        }),
    );
    assert!(matches!(
        timeout::issue_timeout(req_cnt, IssueFlags::NONBLOCK, None),
        IssueResult::Queued
    ));
    // First CQE: still armed.
    ring.post_cqe(1, 0, 0);
    assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 1);
    assert!(ring.rings.test_pop_cqe().is_none());
    // Second CQE: triggers count completion (`res == 0`) and cancels HrTimer!
    ring.post_cqe(2, 0, 0);
    assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 2);
    let tcqe = ring
        .rings
        .test_pop_cqe()
        .expect("count-triggered timeout CQE");
    assert_eq!(tcqe.user_data, 0xA002);
    assert_eq!(tcqe.res, 0);
    timeout::reap_done_timeouts(&ring);

    // 3. TIMEOUT_REMOVE cancels an armed HrTimer cleanly with -ECANCELED + 0.
    let req_rm = IoReq::from_data_for_test(
        &ring,
        0xA003,
        IORING_OP_TIMEOUT,
        0,
        None,
        req::OpData::Timeout(req::TimeoutPrep {
            clock: HrClock::Monotonic,
            deadline: u64::MAX / 2,
            count: 0,
            etime_success: false,
        }),
    );
    assert!(matches!(
        timeout::issue_timeout(req_rm, IssueFlags::NONBLOCK, None),
        IssueResult::Queued
    ));
    let arm_rm = timeout::front_timeout_for_test(&ring).unwrap();
    assert!(arm_rm.timer_pending());

    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_TIMEOUT_REMOVE,
        addr: 0xA003,
        user_data: 0xA004,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    assert!(
        !arm_rm.timer_pending(),
        "TIMEOUT_REMOVE must cancel HrTimer"
    );
    drop(arm_rm);

    let c1 = ring.rings.test_pop_cqe().expect("canceled timeout CQE");
    let c2 = ring.rings.test_pop_cqe().expect("TIMEOUT_REMOVE CQE");
    assert_eq!(
        (c1.user_data, c1.res),
        (0xA003, KernelError::Canceled.to_errno_neg())
    );
    assert_eq!((c2.user_data, c2.res), (0xA004, 0));

    // Second TIMEOUT_REMOVE returns -ENOENT.
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_TIMEOUT_REMOVE,
        addr: 0xA003,
        user_data: 0xA005,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    let c3 = ring
        .rings
        .test_pop_cqe()
        .expect("missing TIMEOUT_REMOVE CQE");
    assert_eq!(c3.res, KernelError::NotFound.to_errno_neg());
}

fn make_test_task() -> Arc<crate::task::Task> {
    use crate::task::{Cred, Task, TaskAlloc, TaskInit, TaskInner, TaskKind};
    use crate::util::cpumask::CpuSet;
    Task::alloc(TaskInit {
        tid: 0,
        pid: 0,
        thread_pid: None,
        kind: TaskKind::UserProcess,
        kstack_top: 0,
        cpu: 0,
        cpus: CpuSet::all(),
        cred: Arc::new(Cred::root()),
        mm: None,
        alloc: TaskAlloc::named(b"uring-test"),
        sig: crate::signal::TaskSignalState::new(),
        inner: TaskInner::new(0),
    })
    .expect("Task::alloc")
}

/// Link chains wait for armed `POLL_ADD` and `TIMEOUT` requests (the
/// linked tail does not run at once), and respect normal-link vs
/// hardlink vs `IORING_TIMEOUT_ETIME_SUCCESS`.
#[test]
fn link_chain_waits_for_armed_poll_and_timeout() {
    let _cur = crate::task::current::set_test_current(make_test_task());
    let ring = IoRing::new_for_test(16, 32);
    let etime = KernelError::TimerExpired.to_errno_neg();
    let canceled = KernelError::Canceled.to_errno_neg();
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(
        InodeMode::fifo(0o600),
        flags::O_RDWR,
        &MOCK_POLL_FOPS,
        mock.clone(),
    );
    ring.set_fixed_files_for_test(alloc::vec![Some(file)]);

    let drain_iowq = || {
        if let Some(t) = crate::task::current::current().io_uring.get() {
            t.drain_iowq_for_test();
        }
    };

    // 1. Chain: [POLL_ADD | IOSQE_IO_LINK, NOP] while poll is NOT ready.
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE | IOSQE_IO_LINK,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0xB101,
        ..Default::default()
    });
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_NOP,
        user_data: 0xB102,
        ..Default::default()
    });
    assert_eq!(ring.submit(2), 2);
    assert!(
        ring.rings.test_pop_cqe().is_none(),
        "linked NOP must NOT run while POLL_ADD is still armed"
    );
    // Waking the poll posts its CQE first, then runs the linked NOP on io-wq.
    mock.ready.store(POLLIN, Ordering::Release);
    assert_eq!(mock.wq.wake_poll(u32::from(POLLIN)), 1);
    ring.drain_poll_work();
    drain_iowq();
    let c1 = ring.rings.test_pop_cqe().expect("poll CQE");
    let c2 = ring.rings.test_pop_cqe().expect("linked NOP CQE");
    assert_eq!((c1.user_data, c1.res), (0xB101, i32::from(POLLIN)));
    assert_eq!((c2.user_data, c2.res), (0xB102, 0));

    // 2. Cancelled normal-linked POLL_ADD cancels its linked NOP (-ECANCELED).
    mock.ready.store(0, Ordering::Release);
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE | IOSQE_IO_LINK,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0xB111,
        ..Default::default()
    });
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_NOP,
        user_data: 0xB112,
        ..Default::default()
    });
    assert_eq!(ring.submit(2), 2);
    assert!(ring.rings.test_pop_cqe().is_none());
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_REMOVE,
        addr: 0xB111,
        user_data: 0xB113,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    let c1 = ring.rings.test_pop_cqe().expect("cancelled poll CQE");
    let c2 = ring.rings.test_pop_cqe().expect("cancelled linked NOP CQE");
    let c3 = ring.rings.test_pop_cqe().expect("POLL_REMOVE CQE");
    assert_eq!((c1.user_data, c1.res), (0xB111, canceled));
    assert_eq!((c2.user_data, c2.res), (0xB112, canceled));
    assert_eq!((c3.user_data, c3.res), (0xB113, 0));

    // 3. Cancelled HARDLINK POLL_ADD still runs its linked NOP (res == 0).
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE | IOSQE_IO_HARDLINK,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0xB121,
        ..Default::default()
    });
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_NOP,
        user_data: 0xB122,
        ..Default::default()
    });
    assert_eq!(ring.submit(2), 2);
    assert!(ring.rings.test_pop_cqe().is_none());
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_REMOVE,
        addr: 0xB121,
        user_data: 0xB123,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    drain_iowq();
    let mut cqes = alloc::vec![];
    while let Some(c) = ring.rings.test_pop_cqe() {
        cqes.push((c.user_data, c.res));
    }
    cqes.sort_unstable();
    assert_eq!(
        cqes,
        alloc::vec![(0xB121, canceled), (0xB122, 0), (0xB123, 0)]
    );

    let submit_timeout_chain =
        |ud_t: u64, ud_n: u64, flags: u8, deadline: u64, count: u64, etime_success: bool| {
            let mut reqs = KVec::new();
            reqs.try_push(IoReq::from_data_for_test(
                &ring,
                ud_t,
                IORING_OP_TIMEOUT,
                flags,
                None,
                req::OpData::Timeout(req::TimeoutPrep {
                    clock: HrClock::Monotonic,
                    deadline,
                    count,
                    etime_success,
                }),
            ))
            .unwrap();
            reqs.try_push(IoReq::from_data_for_test(
                &ring,
                ud_n,
                IORING_OP_NOP,
                0,
                None,
                req::OpData::Nop,
            ))
            .unwrap();
            let mut sg = SubmitGuard::lock(&ring);
            ring.chain(&mut sg, reqs);
            drop(sg);
        };

    // 4. [TIMEOUT | LINK (no ETIME_SUCCESS), NOP]: waits, then expiry breaks chain.
    submit_timeout_chain(0xB201, 0xB202, IOSQE_IO_LINK, u64::MAX / 2, 0, false);
    assert!(
        ring.rings.test_pop_cqe().is_none(),
        "linked NOP must NOT run while TIMEOUT is still armed"
    );
    let arm = timeout::front_timeout_for_test(&ring).expect("armed timeout");
    arm.fire_for_test();
    drop(arm);
    timeout::reap_done_timeouts(&ring);
    drain_iowq();
    let c1 = ring.rings.test_pop_cqe().expect("timeout CQE");
    let c2 = ring.rings.test_pop_cqe().expect("cancelled NOP CQE");
    assert_eq!((c1.user_data, c1.res), (0xB201, etime));
    assert_eq!((c2.user_data, c2.res), (0xB202, canceled));

    // 5. [TIMEOUT | LINK (ETIME_SUCCESS), NOP]: waits, expiry posts -ETIME and runs NOP.
    submit_timeout_chain(0xB211, 0xB212, IOSQE_IO_LINK, u64::MAX / 2, 0, true);
    assert!(ring.rings.test_pop_cqe().is_none());
    let arm = timeout::front_timeout_for_test(&ring).expect("armed timeout");
    arm.fire_for_test();
    drop(arm);
    timeout::reap_done_timeouts(&ring);
    drain_iowq();
    let c1 = ring.rings.test_pop_cqe().expect("timeout CQE");
    let c2 = ring.rings.test_pop_cqe().expect("continued NOP CQE");
    assert_eq!((c1.user_data, c1.res), (0xB211, etime));
    assert_eq!((c2.user_data, c2.res), (0xB212, 0));

    // 6. [TIMEOUT | HARDLINK (no ETIME_SUCCESS), NOP]: expiry posts -ETIME and runs NOP.
    submit_timeout_chain(0xB221, 0xB222, IOSQE_IO_HARDLINK, u64::MAX / 2, 0, false);
    assert!(ring.rings.test_pop_cqe().is_none());
    let arm = timeout::front_timeout_for_test(&ring).expect("armed timeout");
    arm.fire_for_test();
    drop(arm);
    timeout::reap_done_timeouts(&ring);
    drain_iowq();
    let c1 = ring.rings.test_pop_cqe().expect("timeout CQE");
    let c2 = ring.rings.test_pop_cqe().expect("hardlinked NOP CQE");
    assert_eq!((c1.user_data, c1.res), (0xB221, etime));
    assert_eq!((c2.user_data, c2.res), (0xB222, 0));

    // 7. Count-based [TIMEOUT(count=1) | LINK, NOP]: count triggers res==0 and runs NOP.
    submit_timeout_chain(0xB231, 0xB232, IOSQE_IO_LINK, u64::MAX / 2, 1, false);
    assert!(ring.rings.test_pop_cqe().is_none());
    ring.post_cqe(0xB230, 0, 0);
    timeout::reap_done_timeouts(&ring);
    drain_iowq();
    let c0 = ring.rings.test_pop_cqe().expect("trigger CQE");
    let c1 = ring.rings.test_pop_cqe().expect("count timeout CQE");
    let c2 = ring.rings.test_pop_cqe().expect("linked NOP CQE");
    assert_eq!((c0.user_data, c0.res), (0xB230, 0));
    assert_eq!((c1.user_data, c1.res), (0xB231, 0));
    assert_eq!((c2.user_data, c2.res), (0xB232, 0));

    // 8. Already-expired [TIMEOUT(deadline=0, ETIME_SUCCESS) | LINK, NOP]:
    //    posts -ETIME and continues chain synchronously!
    submit_timeout_chain(0xB241, 0xB242, IOSQE_IO_LINK, 0, 0, true);
    let c1 = ring.rings.test_pop_cqe().expect("expired timeout CQE");
    let c2 = ring.rings.test_pop_cqe().expect("continued NOP CQE");
    assert_eq!((c1.user_data, c1.res), (0xB241, etime));
    assert_eq!((c2.user_data, c2.res), (0xB242, 0));
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
}

/// `POLL_ADD` on a ring's own fd (or mutual ring polls) must not create
/// a strong reference cycle that leaks the ring on close, and task exit
/// must cancel any armed polls/timeouts on open rings.
#[test]
fn poll_add_on_ring_fd_does_not_leak_ring() {
    let _cur = crate::task::current::set_test_current(make_test_task());

    // 1. Self-poll: close(ring_fd) frees the ring immediately without task exit.
    let ring = IoRing::new_for_test(8, 16);
    let weak = alloc::sync::Arc::downgrade(&ring);
    let ring_file = make_mock_file(
        InodeMode::regular(0o600),
        flags::O_RDWR,
        &IO_URING_FOPS,
        ring.clone(),
    );
    let req = IoReq::from_data_for_test(
        &ring,
        0xC001,
        IORING_OP_POLL_ADD,
        0,
        Some(ring_file.clone()),
        req::OpData::PollAdd {
            events: u32::from(POLLIN | POLLERR | POLLHUP),
            multishot: false,
        },
    );
    assert!(matches!(
        poll::issue_poll_add(req, IssueFlags::NONBLOCK, None),
        IssueResult::Queued
    ));
    assert_eq!(ring.polls.lock().len(), 1);
    drop(ring);
    crate::fs::file::fput_close_sync(ring_file);
    assert!(
        weak.upgrade().is_none(),
        "IoRing leaked after closing self-polled ring fd"
    );

    // 2. Mutual ring poll (A <-> B): closing both frees both immediately,
    //    and closing A wakes B's poll with POLLHUP without UAF.
    let ring_a = IoRing::new_for_test(8, 16);
    let ring_b = IoRing::new_for_test(8, 16);
    let weak_a = alloc::sync::Arc::downgrade(&ring_a);
    let weak_b = alloc::sync::Arc::downgrade(&ring_b);
    let file_a = make_mock_file(
        InodeMode::regular(0o600),
        flags::O_RDWR,
        &IO_URING_FOPS,
        ring_a.clone(),
    );
    let file_b = make_mock_file(
        InodeMode::regular(0o600),
        flags::O_RDWR,
        &IO_URING_FOPS,
        ring_b.clone(),
    );
    let req_ab = IoReq::from_data_for_test(
        &ring_a,
        0xC101,
        IORING_OP_POLL_ADD,
        0,
        Some(file_b.clone()),
        req::OpData::PollAdd {
            events: u32::from(POLLIN | POLLERR | POLLHUP),
            multishot: false,
        },
    );
    let req_ba = IoReq::from_data_for_test(
        &ring_b,
        0xC102,
        IORING_OP_POLL_ADD,
        0,
        Some(file_a.clone()),
        req::OpData::PollAdd {
            events: u32::from(POLLIN | POLLERR | POLLHUP),
            multishot: false,
        },
    );
    assert!(matches!(
        poll::issue_poll_add(req_ab, IssueFlags::NONBLOCK, None),
        IssueResult::Queued
    ));
    assert!(matches!(
        poll::issue_poll_add(req_ba, IssueFlags::NONBLOCK, None),
        IssueResult::Queued
    ));
    drop(ring_a);
    crate::fs::file::fput_close_sync(file_a);
    assert!(
        weak_a.upgrade().is_none(),
        "ring A leaked after closing in mutual A<->B poll"
    );
    ring_b.drain_poll_work();
    let hup = ring_b
        .rings
        .test_pop_cqe()
        .expect("ring B poll must complete with POLLHUP when ring A closes");
    assert_eq!((hup.user_data, hup.res), (0xC102, i32::from(POLLHUP)));
    drop(ring_b);
    crate::fs::file::fput_close_sync(file_b);
    assert!(
        weak_b.upgrade().is_none(),
        "ring B leaked after closing in mutual A<->B poll"
    );

    // 3. The exit of a whole group (`task_cancel(false)` in a task
    //    with no other thread) cancels the polls it armed on a
    //    still-open shared ring; its timeouts stay armed.
    let shared = IoRing::new_for_test(8, 16);
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(
        InodeMode::fifo(0o600),
        flags::O_RDWR,
        &MOCK_POLL_FOPS,
        mock.clone(),
    );
    shared.set_fixed_files_for_test(alloc::vec![Some(file)]);
    {
        let _exiting = crate::task::current::set_test_current(make_test_task());
        shared.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_POLL_ADD,
            flags: IOSQE_FIXED_FILE,
            fd: 0,
            op_flags: u32::from(POLLIN),
            user_data: 0xC201,
            ..Default::default()
        });
        assert_eq!(shared.submit(1), 1);
        let treq = IoReq::from_data_for_test(
            &shared,
            0xC202,
            IORING_OP_TIMEOUT,
            0,
            None,
            req::OpData::Timeout(req::TimeoutPrep {
                clock: HrClock::Monotonic,
                deadline: u64::MAX / 2,
                count: 0,
                etime_success: false,
            }),
        );
        assert!(matches!(
            timeout::issue_timeout(treq, IssueFlags::NONBLOCK, None),
            IssueResult::Queued
        ));
        assert!(!mock.wq.is_empty());
        assert_eq!(shared.inflight.load(Ordering::Acquire), 1);

        task_cancel(false);
    }
    assert!(
        mock.wq.is_empty(),
        "task exit must disarm task's armed poll"
    );
    assert!(shared.polls.lock().is_empty());
    assert_eq!(shared.inflight.load(Ordering::Acquire), 0);
    let mut cqes = alloc::vec![];
    while let Some(c) = shared.rings.test_pop_cqe() {
        cqes.push((c.user_data, c.res));
    }
    cqes.sort_unstable();
    let canceled = KernelError::Canceled.to_errno_neg();
    assert_eq!(cqes, alloc::vec![(0xC201, canceled)]);
    assert!(timeout::front_timeout_for_test(&shared).is_some());
}

/// The chain parked behind an armed timeout or poll holds its
/// members' files. One that holds an io_uring file ends at its
/// task's exit, like any request that does (Linux REQ_F_INFLIGHT,
/// io_match_linked): left armed, the ring it is parked on would
/// keep itself alive for good.
#[test]
fn exit_ends_parked_chain_that_holds_a_ring() {
    let canceled = KernelError::Canceled.to_errno_neg();
    for timeout in [true, false] {
        let ring = IoRing::new_for_test(8, 16);
        let weak = Arc::downgrade(&ring);
        let ring_file = make_mock_file(
            InodeMode::regular(0o600),
            flags::O_RDWR,
            &IO_URING_FOPS,
            ring.clone(),
        );
        let mock = Arc::new(MockPollFile {
            wq: WaitQueue::new(),
            ready: AtomicU16::new(0),
            fsync_calls: AtomicUsize::new(0),
        });
        let pipe = make_mock_file(InodeMode::fifo(0o600), flags::O_RDWR, &MOCK_POLL_FOPS, mock);
        let poll = |ud, file| {
            IoReq::from_data_for_test(
                &ring,
                ud,
                IORING_OP_POLL_ADD,
                0,
                Some(file),
                req::OpData::PollAdd {
                    events: u32::from(POLLIN | POLLERR | POLLHUP),
                    multishot: false,
                },
            )
        };
        {
            let _exiting = crate::task::current::set_test_current(make_test_task());
            let mut tail = Some(poll(0xD002, ring_file.clone()));
            let res = if timeout {
                let head = IoReq::from_data_for_test(
                    &ring,
                    0xD001,
                    IORING_OP_TIMEOUT,
                    0,
                    None,
                    req::OpData::Timeout(req::TimeoutPrep {
                        clock: HrClock::Monotonic,
                        deadline: u64::MAX / 2,
                        count: 0,
                        etime_success: false,
                    }),
                );
                timeout::issue_timeout_with_tail(head, IssueFlags::NONBLOCK, None, &mut tail)
            } else {
                let head = poll(0xD001, pipe);
                poll::issue_poll_add_with_tail(head, IssueFlags::NONBLOCK, None, &mut tail)
            };
            assert!(matches!(res, IssueResult::Queued));
            assert!(tail.is_none(), "the link is parked");
            task_cancel(false);
        }
        let mut cqes = alloc::vec![];
        while let Some(c) = ring.rings.test_pop_cqe() {
            cqes.push((c.user_data, c.res));
        }
        assert_eq!(cqes, alloc::vec![(0xD001, canceled), (0xD002, canceled)]);
        drop(ring);
        crate::fs::file::fput_close_sync(ring_file);
        assert!(weak.upgrade().is_none(), "ring leaked (timeout: {timeout})");
    }
}

/// IORING_OP_ASYNC_CANCEL finds work queued on the submitter's io-wq
/// (Linux io_wq_cancel_cb, IO_WQ_CANCEL_OK): it ends unrun,
/// ECANCELED, the cancel returns 0, and with
/// IORING_ASYNC_CANCEL_ALL the number ended; other work stays.
#[test]
fn async_cancel_finds_queued_work() {
    let _cur = crate::task::current::set_test_current(make_test_task());
    let ring = IoRing::new_for_test(8, 16);
    // A chain runs in a worker: found by its head
    let nop = |ud, flags| IoUringSqe {
        opcode: IORING_OP_NOP,
        flags,
        user_data: ud,
        ..Default::default()
    };
    let cancel = |ud, flags| IoUringSqe {
        opcode: IORING_OP_ASYNC_CANCEL,
        addr: ud,
        op_flags: flags,
        user_data: 0xCA,
        ..Default::default()
    };
    let cqes = |ring: &IoRing| {
        let mut v = alloc::vec![];
        while let Some(c) = ring.rings.test_pop_cqe() {
            v.push((c.user_data, c.res));
        }
        v
    };
    let canceled = KernelError::Canceled.to_errno_neg();
    for ud in [1, 2, 2, 3] {
        ring.rings.test_push_sqe(nop(ud, IOSQE_IO_LINK));
        ring.rings.test_push_sqe(nop(ud | 0x10, 0));
    }
    assert_eq!(ring.submit(8), 8);
    assert!(cqes(&ring).is_empty(), "the chains wait on the io-wq");
    ring.rings.test_push_sqe(cancel(1, 0));
    assert_eq!(ring.submit(1), 1);
    let one = |ud| [(ud, canceled), (ud | 0x10, canceled)];
    assert_eq!(cqes(&ring), [&one(1)[..], &[(0xCA, 0)]].concat());
    // A link is not found by its own user_data
    ring.rings.test_push_sqe(cancel(0x12, 0));
    assert_eq!(ring.submit(1), 1);
    assert_eq!(
        cqes(&ring),
        alloc::vec![(0xCA, KernelError::NotFound.to_errno_neg())]
    );
    ring.rings.test_push_sqe(cancel(2, IORING_ASYNC_CANCEL_ALL));
    assert_eq!(ring.submit(1), 1);
    assert_eq!(
        cqes(&ring),
        [&one(2)[..], &one(2)[..], &[(0xCA, 2)]].concat()
    );
    ring.rings.test_push_sqe(cancel(1, 0));
    assert_eq!(ring.submit(1), 1);
    let enoent = KernelError::NotFound.to_errno_neg();
    assert_eq!(cqes(&ring), alloc::vec![(0xCA, enoent)]);
    if let Some(t) = crate::task::current::current().io_uring.get() {
        t.drain_iowq_for_test();
    }
    assert_eq!(cqes(&ring), alloc::vec![(3, 0), (0x13, 0)]);
}

/// `IOSQE_IO_DRAIN` must wait for armed `POLL_ADD` requests (both
/// single-shot and multishot) until final completion or cancellation.
#[test]
fn drain_waits_for_armed_poll() {
    let _cur = crate::task::current::set_test_current(make_test_task());
    let ring = IoRing::new_for_test(8, 16);
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(
        InodeMode::fifo(0o600),
        flags::O_RDWR,
        &MOCK_POLL_FOPS,
        mock.clone(),
    );
    ring.set_fixed_files_for_test(alloc::vec![Some(file)]);

    let drain_iowq = || {
        if let Some(t) = crate::task::current::current().io_uring.get() {
            t.drain_iowq_for_test();
        }
    };

    // 1. Single-shot POLL_ADD + NOP | IOSQE_IO_DRAIN.
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0xD001,
        ..Default::default()
    });
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_NOP,
        flags: IOSQE_IO_DRAIN,
        user_data: 0xD002,
        ..Default::default()
    });
    assert_eq!(ring.submit(2), 2);
    assert!(
        ring.rings.test_pop_cqe().is_none(),
        "IOSQE_IO_DRAIN NOP must wait until armed POLL_ADD completes"
    );
    assert_eq!(ring.inflight.load(Ordering::Acquire), 1);

    // Complete the poll -> flushes the deferred drain NOP!
    mock.ready.store(POLLIN, Ordering::Release);
    assert_eq!(mock.wq.wake_poll(u32::from(POLLIN)), 1);
    ring.drain_poll_work();
    drain_iowq();
    let c1 = ring.rings.test_pop_cqe().expect("poll CQE");
    let c2 = ring.rings.test_pop_cqe().expect("drained NOP CQE");
    assert_eq!((c1.user_data, c1.res), (0xD001, i32::from(POLLIN)));
    assert_eq!((c2.user_data, c2.res), (0xD002, 0));
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);

    // 2. Multishot POLL_ADD + NOP | IOSQE_IO_DRAIN: intermediate multishot
    //    CQE (`IORING_CQE_F_MORE`) must NOT release the drain!
    mock.ready.store(0, Ordering::Release);
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE,
        fd: 0,
        len: IORING_POLL_ADD_MULTI,
        op_flags: u32::from(POLLIN),
        user_data: 0xD011,
        ..Default::default()
    });
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_NOP,
        flags: IOSQE_IO_DRAIN,
        user_data: 0xD012,
        ..Default::default()
    });
    assert_eq!(ring.submit(2), 2);
    assert!(ring.rings.test_pop_cqe().is_none());

    // Intermediate multishot wake: posts MORE CQE, drain stays held!
    mock.ready.store(POLLIN, Ordering::Release);
    assert_eq!(mock.wq.wake_poll(u32::from(POLLIN)), 1);
    ring.drain_poll_work();
    drain_iowq();
    let cm = ring.rings.test_pop_cqe().expect("multishot MORE CQE");
    assert_eq!(cm.user_data, 0xD011);
    assert_eq!(cm.res, i32::from(POLLIN));
    assert_eq!(cm.flags, IORING_CQE_F_MORE);
    assert!(
        ring.rings.test_pop_cqe().is_none(),
        "drain NOP must stay deferred after non-final multishot CQE"
    );
    assert_eq!(ring.inflight.load(Ordering::Acquire), 1);

    // Cancel multishot poll -> releases inflight and runs deferred drain NOP!
    assert_eq!(
        armed::cancel_armed(
            &ring,
            armed::CancelMatch::UserData {
                ring: &ring,
                user_data: 0xD011,
                all: false,
            },
            armed::CancelTargets::POLLS,
        ),
        1
    );
    drain_iowq();
    let cc = ring.rings.test_pop_cqe().expect("cancelled multishot CQE");
    let cd = ring.rings.test_pop_cqe().expect("drained NOP CQE");
    assert_eq!(
        (cc.user_data, cc.res),
        (0xD011, KernelError::Canceled.to_errno_neg())
    );
    assert_eq!((cd.user_data, cd.res), (0xD012, 0));
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
}

/// Flushing deferred requests onto `io-wq` performs zero heap allocations
/// (the `io-wq` work link is embedded directly in `IoReq`, Linux `req->work`),
/// so even under immediate allocation fault injection (`set_fail_nth(1)`) the
/// drain request and what waits behind it complete with `0` in strict order.
#[test]
fn deferred_request_flush_does_not_allocate() {
    use crate::mm::alloc::fault_inject::{fail_nth, set_fail_nth};
    let _cur = crate::task::current::set_test_current(make_test_task());
    let ring = IoRing::new_for_test(8, 16);
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(
        InodeMode::fifo(0o600),
        flags::O_RDWR,
        &MOCK_POLL_FOPS,
        mock.clone(),
    );
    ring.set_fixed_files_for_test(alloc::vec![Some(file)]);

    let (probe, _reg) = probed(&ring);
    mock.ready.store(0, Ordering::Release);
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0xE001,
        ..Default::default()
    });
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_NOP,
        flags: IOSQE_IO_DRAIN,
        user_data: 0xE002,
        ..Default::default()
    });
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_NOP,
        user_data: 0xE003,
        ..Default::default()
    });
    assert_eq!(ring.submit(3), 3);
    assert!(ring.rings.test_pop_cqe().is_none());

    // The poll's completion flushes `ring.defer` onto `io-wq` with zero
    // allocations: fault injection armed at 1 must remain completely untouched.
    mock.ready.store(POLLIN, Ordering::Release);
    assert_eq!(mock.wq.wake_poll(u32::from(POLLIN)), 1);
    let arms = ring.polls.lock().scheduled_arms();
    assert_eq!(arms.len(), 1);
    set_fail_nth(1);
    for arm in arms {
        poll::poll_complete_work(&arm);
    }
    let left = fail_nth();
    set_fail_nth(0);
    assert_eq!(left, 1, "flush_defer + queue_iowq must not allocate");

    if let Some(t) = crate::task::current::current().io_uring.get() {
        t.drain_iowq_for_test();
    }
    let c1 = ring.rings.test_pop_cqe().expect("poll CQE");
    assert_eq!((c1.user_data, c1.res), (0xE001, i32::from(POLLIN)));
    let c2 = ring.rings.test_pop_cqe().expect("the held-back NOP's CQE");
    assert_eq!((c2.user_data, c2.res), (0xE002, 0));
    let c3 = ring.rings.test_pop_cqe().expect("the NOP behind the drain");
    assert_eq!((c3.user_data, c3.res), (0xE003, 0));
    assert!(ring.rings.test_pop_cqe().is_none());
    // Something was still held back at the poll's CQE and at the drain's.
    assert_eq!(probe.held.load(Ordering::SeqCst), 0b011);
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
}

/// `IORING_TIMEOUT_ETIME_SUCCESS` must still post `-ETIME` (not `0`) on
/// expiry, in both the timer-callback and already-expired paths, while
/// allowing `IOSQE_CQE_SKIP_SUCCESS` to skip the expiry CQE.
#[test]
fn timeout_etime_success_posts_etime_not_zero() {
    let ring = IoRing::new_for_test(8, 16);
    let etime = KernelError::TimerExpired.to_errno_neg();

    // 1. Already-expired path (`deadline == 0`) with ETIME_SUCCESS.
    let req_expired = IoReq::from_data_for_test(
        &ring,
        0xE001,
        IORING_OP_TIMEOUT,
        0,
        None,
        req::OpData::Timeout(req::TimeoutPrep {
            clock: HrClock::Monotonic,
            deadline: 0,
            count: 0,
            etime_success: true,
        }),
    );
    match timeout::issue_timeout(req_expired, IssueFlags::NONBLOCK, None) {
        IssueResult::Done(res) => assert_eq!(
            res, etime,
            "already-expired ETIME_SUCCESS timeout must return -ETIME"
        ),
        _ => panic!("already-expired timeout must complete synchronously"),
    }

    // 2. Already-expired + CQE_SKIP_SUCCESS: skipped iff ETIME_SUCCESS.
    {
        let mut s = ring.submit.lock();
        ring.issue_req(
            &mut s,
            IoReq::from_data_for_test(
                &ring,
                0xE011,
                IORING_OP_TIMEOUT,
                IOSQE_CQE_SKIP_SUCCESS,
                None,
                req::OpData::Timeout(req::TimeoutPrep {
                    clock: HrClock::Monotonic,
                    deadline: 0,
                    count: 0,
                    etime_success: true,
                }),
            ),
        );
        assert!(
            ring.rings.test_pop_cqe().is_none(),
            "already-expired ETIME_SUCCESS + CQE_SKIP_SUCCESS skips CQE"
        );

        ring.issue_req(
            &mut s,
            IoReq::from_data_for_test(
                &ring,
                0xE012,
                IORING_OP_TIMEOUT,
                IOSQE_CQE_SKIP_SUCCESS,
                None,
                req::OpData::Timeout(req::TimeoutPrep {
                    clock: HrClock::Monotonic,
                    deadline: 0,
                    count: 0,
                    etime_success: false,
                }),
            ),
        );
        let cqe = ring
            .rings
            .test_pop_cqe()
            .expect("already-expired non-ETIME_SUCCESS + CQE_SKIP_SUCCESS must post -ETIME");
        assert_eq!((cqe.user_data, cqe.res), (0xE012, etime));
    }

    // 3. Armed HrTimer expiry callback path with ETIME_SUCCESS -> -ETIME.
    let req_armed = IoReq::from_data_for_test(
        &ring,
        0xE002,
        IORING_OP_TIMEOUT,
        0,
        None,
        req::OpData::Timeout(req::TimeoutPrep {
            clock: HrClock::Monotonic,
            deadline: u64::MAX / 2,
            count: 0,
            etime_success: true,
        }),
    );
    assert!(matches!(
        timeout::issue_timeout(req_armed, IssueFlags::NONBLOCK, None),
        IssueResult::Queued
    ));
    let arm = timeout::front_timeout_for_test(&ring).expect("timeout ArmedReq must be armed");
    arm.fire_for_test();
    drop(arm);
    timeout::reap_done_timeouts(&ring);
    let cqe = ring.rings.test_pop_cqe().expect("expired timeout CQE");
    assert_eq!(cqe.user_data, 0xE002);
    assert_eq!(
        cqe.res, etime,
        "timer-expired ETIME_SUCCESS timeout must post -ETIME"
    );

    // 4. Armed HrTimer expiry + CQE_SKIP_SUCCESS: skipped iff ETIME_SUCCESS.
    let req_skip_ok = IoReq::from_data_for_test(
        &ring,
        0xE021,
        IORING_OP_TIMEOUT,
        IOSQE_CQE_SKIP_SUCCESS,
        None,
        req::OpData::Timeout(req::TimeoutPrep {
            clock: HrClock::Monotonic,
            deadline: u64::MAX / 2,
            count: 0,
            etime_success: true,
        }),
    );
    assert!(matches!(
        timeout::issue_timeout(req_skip_ok, IssueFlags::NONBLOCK, None),
        IssueResult::Queued
    ));
    let arm = timeout::front_timeout_for_test(&ring).unwrap();
    arm.fire_for_test();
    drop(arm);
    timeout::reap_done_timeouts(&ring);
    assert!(
        ring.rings.test_pop_cqe().is_none(),
        "timer-expired ETIME_SUCCESS + CQE_SKIP_SUCCESS skips CQE"
    );

    let req_skip_fail = IoReq::from_data_for_test(
        &ring,
        0xE022,
        IORING_OP_TIMEOUT,
        IOSQE_CQE_SKIP_SUCCESS,
        None,
        req::OpData::Timeout(req::TimeoutPrep {
            clock: HrClock::Monotonic,
            deadline: u64::MAX / 2,
            count: 0,
            etime_success: false,
        }),
    );
    assert!(matches!(
        timeout::issue_timeout(req_skip_fail, IssueFlags::NONBLOCK, None),
        IssueResult::Queued
    ));
    let arm = timeout::front_timeout_for_test(&ring).unwrap();
    arm.fire_for_test();
    drop(arm);
    timeout::reap_done_timeouts(&ring);
    let cqe = ring
        .rings
        .test_pop_cqe()
        .expect("timer-expired non-ETIME_SUCCESS + CQE_SKIP_SUCCESS must post -ETIME");
    assert_eq!((cqe.user_data, cqe.res), (0xE022, etime));
}

/// Post-`teardown()` `io-wq` chain issuance must refuse to arm `POLL_ADD`
/// or `TIMEOUT` so no `IoRing <-> ArmedTail` cycle can form.
#[test]
fn post_teardown_chain_does_not_arm_or_leak_ring() {
    let _cur = crate::task::current::set_test_current(make_test_task());
    let ring = IoRing::new_for_test(8, 16);
    let weak_ring = Arc::downgrade(&ring);
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(InodeMode::fifo(0o600), flags::O_RDWR, &MOCK_POLL_FOPS, mock);

    ring.teardown();

    let poll_req = IoReq::from_data_for_test(
        &ring,
        0xF001,
        IORING_OP_POLL_ADD,
        IOSQE_IO_LINK,
        Some(file),
        req::OpData::PollAdd {
            events: u32::from(POLLIN),
            multishot: false,
        },
    );
    let mut tail_poll = Some(IoReq::from_data_for_test(
        &ring,
        0xF002,
        IORING_OP_NOP,
        0,
        None,
        req::OpData::Nop,
    ));
    let res = poll::issue_poll_add_with_tail(poll_req, IssueFlags::NONBLOCK, None, &mut tail_poll);
    assert!(matches!(
        res,
        IssueResult::Done(e) if e == KernelError::Canceled.to_errno_neg()
    ));
    assert!(ring.polls.lock().is_empty());
    assert!(tail_poll.is_some());
    assert!(ring.rings.test_pop_cqe().is_none());

    let tmo_req = IoReq::from_data_for_test(
        &ring,
        0xF003,
        IORING_OP_TIMEOUT,
        IOSQE_IO_LINK,
        None,
        req::OpData::Timeout(req::TimeoutPrep {
            clock: HrClock::Monotonic,
            deadline: u64::MAX / 2,
            count: 0,
            etime_success: false,
        }),
    );
    let mut tail_tmo = Some(IoReq::from_data_for_test(
        &ring,
        0xF004,
        IORING_OP_NOP,
        0,
        None,
        req::OpData::Nop,
    ));
    let res = timeout::issue_timeout_with_tail(tmo_req, IssueFlags::NONBLOCK, None, &mut tail_tmo);
    assert!(matches!(
        res,
        IssueResult::Done(e) if e == KernelError::Canceled.to_errno_neg()
    ));
    assert!(ring.cq.lock().timeouts.is_empty());
    assert!(tail_tmo.is_some());
    assert!(ring.rings.test_pop_cqe().is_none());

    drop((tail_poll, tail_tmo));
    if let Some(t) = crate::task::current::current().io_uring.get() {
        t.drain_iowq_for_test();
    }
    drop(ring);
    assert!(
        weak_ring.upgrade().is_none(),
        "IoRing must not leak via post-teardown armed poll/timeout tail"
    );
}

/// Post-teardown arming failure must restore the tail so the head CQE
/// posts before the tail and `IOSQE_IO_HARDLINK` tails still run.
#[test]
fn post_teardown_chain_posts_head_cqe_before_tail() {
    let _cur = crate::task::current::set_test_current(make_test_task());
    let ring = IoRing::new_for_test(8, 16);
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(InodeMode::fifo(0o600), flags::O_RDWR, &MOCK_POLL_FOPS, mock);
    let canceled = KernelError::Canceled.to_errno_neg();

    ring.teardown();

    let cases = [
        (
            0xF101u64,
            0xF102u64,
            IOSQE_IO_LINK,
            canceled,
            IORING_OP_POLL_ADD,
        ),
        (0xF103, 0xF104, IOSQE_IO_HARDLINK, 0, IORING_OP_POLL_ADD),
        (0xF105, 0xF106, IOSQE_IO_LINK, canceled, IORING_OP_TIMEOUT),
        (0xF107, 0xF108, IOSQE_IO_HARDLINK, 0, IORING_OP_TIMEOUT),
    ];
    for (h_ud, t_ud, h_flags, t_res, op) in cases {
        let head = if op == IORING_OP_POLL_ADD {
            IoReq::from_data_for_test(
                &ring,
                h_ud,
                IORING_OP_POLL_ADD,
                h_flags,
                Some(file.clone()),
                req::OpData::PollAdd {
                    events: u32::from(POLLIN),
                    multishot: false,
                },
            )
        } else {
            IoReq::from_data_for_test(
                &ring,
                h_ud,
                IORING_OP_TIMEOUT,
                h_flags,
                None,
                req::OpData::Timeout(req::TimeoutPrep {
                    clock: HrClock::Monotonic,
                    deadline: u64::MAX / 2,
                    count: 0,
                    etime_success: false,
                }),
            )
        };
        let tail = IoReq::from_data_for_test(&ring, t_ud, IORING_OP_NOP, 0, None, req::OpData::Nop);
        let mut reqs = crate::util::kmem::KVec::new();
        reqs.try_push(head).unwrap();
        reqs.try_push(tail).unwrap();
        let mut sg = SubmitGuard::lock(&ring);
        ring.chain_inline(&mut sg, reqs);
        drop(sg);
        let c1 = ring.rings.test_pop_cqe().expect("head CQE");
        let c2 = ring.rings.test_pop_cqe().expect("tail CQE");
        assert_eq!((c1.user_data, c1.res), (h_ud, canceled));
        assert_eq!((c2.user_data, c2.res), (t_ud, t_res));
    }
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
}

/// A poller of the ring: at each CQE, whether the defer list still
/// holds a request (bit `n` for the `n`th CQE)
struct DeferProbe {
    ring: alloc::sync::Weak<IoRing>,
    cqes: AtomicUsize,
    held: AtomicUsize,
}

impl crate::io::poll::PollConsumer for DeferProbe {
    fn wake(&self, _key: u32) -> crate::io::poll::PollWakeAction {
        let n = self.cqes.fetch_add(1, Ordering::SeqCst);
        if let Some(r) = self.ring.upgrade()
            && !r.defer.lock().is_empty()
        {
            self.held.fetch_or(1 << n, Ordering::SeqCst);
        }
        crate::io::poll::PollWakeAction::Keep
    }
}

/// `ring` with a [`DeferProbe`] among its pollers
fn probed(ring: &Arc<IoRing>) -> (Arc<DeferProbe>, crate::io::poll::PollReg) {
    let probe = Arc::new(DeferProbe {
        ring: Arc::downgrade(ring),
        cqes: AtomicUsize::new(0),
        held: AtomicUsize::new(0),
    });
    let reg = crate::io::poll::PollReg::register_owned(
        &ring.wq,
        |q| q,
        probe.clone(),
        crate::io::poll::POLL_ALL,
    )
    .expect("probe");
    (probe, reg)
}

/// A request a drain holds back is let go only once the CQE of what
/// it waits for is posted (Linux __io_submit_flush_completions: the
/// CQEs, then the requests freed, then io_queue_deferred): a worker
/// that ends a request alone, and one that ends the last of a chain.
#[test]
fn drain_is_let_go_after_the_cqe_it_waits_for() {
    let _cur = crate::task::current::set_test_current(make_test_task());
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(
        InodeMode::regular(0o644),
        flags::O_RDWR,
        &MOCK_POLL_FOPS,
        mock.clone(),
    );
    let fsync = |ud, link| IoUringSqe {
        opcode: IORING_OP_FSYNC,
        flags: IOSQE_FIXED_FILE | link,
        fd: 0,
        user_data: ud,
        ..Default::default()
    };
    let drain = |ud| IoUringSqe {
        opcode: IORING_OP_NOP,
        flags: IOSQE_IO_DRAIN,
        user_data: ud,
        ..Default::default()
    };
    // Each: the SQEs, the drain last, and the CQE count at which
    // the drain may first be gone from the defer list
    let alone = alloc::vec![fsync(1, 0), drain(2)];
    let chain = alloc::vec![fsync(1, IOSQE_IO_LINK), fsync(2, 0), drain(3)];
    for sqes in [alone, chain] {
        let ring = IoRing::new_for_test(8, 16);
        ring.set_fixed_files_for_test(alloc::vec![Some(file.clone())]);
        let (probe, _reg) = probed(&ring);
        let n = sqes.len() as u32;
        for sqe in sqes {
            ring.rings.test_push_sqe(sqe);
        }
        assert_eq!(ring.submit(n), n);
        assert!(ring.rings.test_pop_cqe().is_none());
        assert!(!ring.defer.lock().is_empty(), "the drain is held back");
        if let Some(t) = crate::task::current::current().io_uring.get() {
            t.drain_iowq_for_test();
        }
        for ud in 1..=u64::from(n) {
            let c = ring.rings.test_pop_cqe().expect("a CQE each");
            assert_eq!((c.user_data, c.res), (ud, 0));
        }
        assert_eq!(probe.cqes.load(Ordering::SeqCst), n as usize);
        // Held at every CQE before its own
        assert_eq!(
            probe.held.load(Ordering::SeqCst),
            (1 << (n - 1)) - 1,
            "the drain was let go before a CQE it waits for ({n} SQEs)"
        );
        assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
    }
}

#[test]
fn count_timeouts_stay_sorted_and_flush_in_order() {
    let ring = IoRing::new_for_test(16, 32);
    let far_future = HrClock::Monotonic.now() + 60_000_000_000;
    let arm_timeout = |ud: u64, count: u64| {
        let req = IoReq::from_data_for_test(
            &ring,
            ud,
            IORING_OP_TIMEOUT,
            0,
            None,
            req::OpData::Timeout(req::TimeoutPrep {
                clock: HrClock::Monotonic,
                deadline: far_future,
                count,
                etime_success: false,
            }),
        );
        assert!(matches!(
            timeout::issue_timeout(req, IssueFlags::empty(), None),
            IssueResult::Queued
        ));
    };

    // Arm out of order + huge count (>= 1<<63) + timer-only timeout (count == 0).
    arm_timeout(50, 5);
    arm_timeout(99, 0);
    arm_timeout(77, u64::MAX);
    arm_timeout(10, 1);
    arm_timeout(30, 3);
    arm_timeout(31, 3);

    // Verify sorted head order: counts [1, 3, 3, 5, u64::MAX] then timer-only [99].
    let order: Vec<u64> = ring
        .cq
        .lock()
        .timeouts
        .iter()
        .map(|a| a.user_data)
        .collect();
    assert_eq!(order, [10, 30, 31, 50, 77, 99]);

    // Post CQEs 1..=5 and verify each count timeout fires at its exact count
    // (and huge count 77 does NOT wrap negative or fire early).
    ring.post_cqe(101, 0, 0);
    assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 101);
    let c = ring.rings.test_pop_cqe().unwrap();
    assert_eq!((c.user_data, c.res), (10, 0));
    assert!(ring.rings.test_pop_cqe().is_none());

    ring.post_cqe(102, 0, 0);
    assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 102);
    assert!(ring.rings.test_pop_cqe().is_none());

    ring.post_cqe(103, 0, 0);
    assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 103);
    assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 30);
    assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 31);
    assert!(ring.rings.test_pop_cqe().is_none());

    ring.post_cqe(104, 0, 0);
    assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 104);
    assert!(ring.rings.test_pop_cqe().is_none());

    ring.post_cqe(105, 0, 0);
    assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 105);
    assert_eq!(ring.rings.test_pop_cqe().unwrap().user_data, 50);
    assert!(ring.rings.test_pop_cqe().is_none());

    // Huge-count and timer-only timeouts remain armed.
    assert_eq!(ring.cq.lock().timeouts.len(), 2);
    assert_eq!(
        armed::cancel_armed(
            &ring,
            armed::CancelMatch::UserData {
                ring: &ring,
                user_data: 77,
                all: false,
            },
            armed::CancelTargets::TIMEOUTS,
        ),
        1
    );
    assert_eq!(
        armed::cancel_armed(
            &ring,
            armed::CancelMatch::UserData {
                ring: &ring,
                user_data: 99,
                all: false,
            },
            armed::CancelTargets::TIMEOUTS,
        ),
        1
    );
    assert!(ring.cq.lock().timeouts.is_empty());
    timeout::reap_done_timeouts(&ring);
}

#[test]
fn poll_hash_single_all_and_tctx_cancel() {
    let ring = IoRing::new_for_test(32, 64);
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(InodeMode::fifo(0o600), 0, &MOCK_POLL_FOPS, mock.clone());
    let arm_poll = |ud: u64| {
        let req = IoReq::from_data_for_test(
            &ring,
            ud,
            IORING_OP_POLL_ADD,
            0,
            Some(file.clone()),
            req::OpData::PollAdd {
                events: u32::from(POLLIN | POLLERR | POLLHUP),
                multishot: false,
            },
        );
        assert!(matches!(
            poll::issue_poll_add(req, IssueFlags::empty(), None),
            IssueResult::Queued
        ));
    };

    // Arm duplicates and distinct user_data values across hash buckets.
    arm_poll(7);
    arm_poll(7);
    arm_poll(7);
    for ud in 100..112 {
        arm_poll(ud);
    }
    assert_eq!(ring.polls.lock().len(), 15);

    // Single cancel removes exactly one `user_data == 7`.
    assert_eq!(
        armed::cancel_armed(
            &ring,
            armed::CancelMatch::UserData {
                ring: &ring,
                user_data: 7,
                all: false,
            },
            armed::CancelTargets::POLLS,
        ),
        1
    );
    assert_eq!(ring.polls.lock().len(), 14);
    // `all == true` cancels the remaining two `user_data == 7`.
    assert_eq!(
        armed::cancel_armed(
            &ring,
            armed::CancelMatch::UserData {
                ring: &ring,
                user_data: 7,
                all: true,
            },
            armed::CancelTargets::POLLS,
        ),
        2
    );
    assert_eq!(ring.polls.lock().len(), 12);
    // Non-existent user_data hits one bucket and cancels 0.
    assert_eq!(
        armed::cancel_armed(
            &ring,
            armed::CancelMatch::UserData {
                ring: &ring,
                user_data: 9999,
                all: true,
            },
            armed::CancelTargets::POLLS,
        ),
        0
    );

    // Verify `PollHash::remove` is a safe no-op while an arm is still
    // linked on a detached `ArcList` returned by `take_by_user_data`.
    let mut taken = ring.polls.lock().take_by_user_data(100, false);
    assert_eq!(taken.len(), 1);
    assert_eq!(ring.polls.lock().len(), 11);
    {
        let parked = taken.front().expect("parked arm");
        assert!(ring.polls.lock().remove(parked).is_none());
        assert_eq!(ring.polls.lock().len(), 11);
    }
    while let Some(arm) = taken.pop_front() {
        // Re-insert so the wakeup below drains and drops `inflight` cleanly.
        ring.polls.lock().insert(arm);
    }
    assert_eq!(ring.polls.lock().len(), 12);

    // Waking polls completes them cleanly via O(1) PollHash::remove.
    mock.ready.store(POLLIN, Ordering::Release);
    mock.wq.wake_poll(u32::from(POLLIN));
    ring.drain_poll_work();
    assert!(ring.polls.lock().is_empty());
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
}

/// Queueing a link chain onto `io-wq` and preparing/dispatching an `ArmedTail`
/// allocate zero heap memory once `Tctx` and `IoWq` exist, so immediate OOM
/// fault injection (`set_fail_nth(1)`) leaves the fault counter untouched.
#[test]
fn queue_iowq_chain_and_armed_tail_zero_alloc_under_oom() {
    use crate::mm::alloc::fault_inject::{fail_nth, set_fail_nth};
    let _cur = crate::task::current::set_test_current(make_test_task());
    let ring = IoRing::new_for_test(8, 16);

    // Pre-initialize submitter's `Tctx` and `IoWq` outside the fault window.
    let tc = tctx::tctx().expect("tctx");
    let wq = tc.io_wq().expect("io_wq");

    let mut r1 = IoReq::from_data_for_test(
        &ring,
        0x1001,
        IORING_OP_NOP,
        IOSQE_IO_LINK,
        None,
        req::OpData::Nop,
    );
    let mut r2 = IoReq::from_data_for_test(&ring, 0x1002, IORING_OP_NOP, 0, None, req::OpData::Nop);
    Arc::get_mut(&mut r1).unwrap().prepare_async().unwrap();
    Arc::get_mut(&mut r2).unwrap().prepare_async().unwrap();
    let head = req::link_chain(alloc::vec![r1, r2]).unwrap();
    for r in req::iter_chain(&head) {
        r.count();
    }

    let mut tail_req =
        IoReq::from_data_for_test(&ring, 0x1003, IORING_OP_NOP, 0, None, req::OpData::Nop);
    Arc::get_mut(&mut tail_req)
        .unwrap()
        .prepare_async()
        .unwrap();

    // Neither `wq.queue` nor `ArmedTail::{prepare, dispatch}` allocates!
    set_fail_nth(1);
    wq.queue(head, false);
    let armed_tail = req::ArmedTail::prepare(tail_req)
        .map_err(|(e, _)| e)
        .expect("ArmedTail::prepare zero-alloc");
    armed_tail.dispatch(true);
    let left = fail_nth();
    set_fail_nth(0);
    assert_eq!(
        left, 1,
        "wq.queue and ArmedTail::{{prepare, dispatch}} must perform zero allocations"
    );

    tc.drain_iowq_for_test();
    let mut cqes = alloc::vec![];
    while let Some(c) = ring.rings.test_pop_cqe() {
        cqes.push((c.user_data, c.res));
    }
    assert_eq!(cqes, alloc::vec![(0x1001, 0), (0x1002, 0), (0x1003, 0)]);
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
}

/// Dropping a deep intrusive `IoReq.next` chain (20,000 nodes) runs
/// iteratively in `Drop for IoReq` without overflowing the stack, and
/// `IoReq::cancel_chain` cancels every member iteratively in order.
#[test]
fn long_link_chain_drop_is_iterative() {
    let ring = IoRing::new_for_test(64, 128);

    // 20,000-node chain dropped directly (would overflow a 16 KiB stack if recursive).
    const DEEP: usize = 20_000;
    let mut nodes = Vec::with_capacity(DEEP);
    for i in 0..DEEP {
        nodes.push(IoReq::from_data_for_test(
            &ring,
            i as u64,
            IORING_OP_NOP,
            IOSQE_IO_LINK,
            None,
            req::OpData::Nop,
        ));
    }
    let head = req::link_chain(nodes).expect("deep chain head");
    drop(head);
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);

    // 64-node chain cancelled iteratively posts all 64 `-ECANCELED` CQEs in order.
    let canceled = KernelError::Canceled.to_errno_neg();
    let mut small = Vec::with_capacity(64);
    for i in 0..64u64 {
        small.push(IoReq::from_data_for_test(
            &ring,
            0x2000 + i,
            IORING_OP_NOP,
            IOSQE_IO_LINK,
            None,
            req::OpData::Nop,
        ));
    }
    let head = req::link_chain(small).expect("small chain head");
    IoReq::cancel_chain(head);
    for i in 0..64u64 {
        let c = ring.rings.test_pop_cqe().expect("canceled chain CQE");
        assert_eq!((c.user_data, c.res), (0x2000 + i, canceled));
    }
    assert!(ring.rings.test_pop_cqe().is_none());
}

/// One unified `CancelMatch` / `try_cancel` walk covers queued `io-wq`
/// hardlink chains (requeueing the tail without allocating), armed polls, and
/// armed timeouts sharing the same `user_data`; `CancelMatch::Task` cancels
/// every tracked timeout owned by an exiting thread (not just the first).
#[test]
fn cancel_match_unified_walk_covers_iowq_poll_and_timeout() {
    let _cur = crate::task::current::set_test_current(make_test_task());
    let ring = IoRing::new_for_test(16, 32);
    let canceled = KernelError::Canceled.to_errno_neg();
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(
        InodeMode::fifo(0o600),
        flags::O_RDWR,
        &MOCK_POLL_FOPS,
        mock.clone(),
    );
    ring.set_fixed_files_for_test(alloc::vec![Some(file)]);

    const UD: u64 = 0xCAFE;

    // 1. Queue a hardlink chain [NOP(UD) | HARDLINK, NOP(UD+1)] on io-wq.
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_NOP,
        flags: IOSQE_IO_HARDLINK,
        user_data: UD,
        ..Default::default()
    });
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_NOP,
        user_data: UD + 1,
        ..Default::default()
    });
    // 2. Arm a POLL_ADD(UD) on the same ring.
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: UD,
        ..Default::default()
    });
    assert_eq!(ring.submit(3), 3);

    // 3. Arm a TIMEOUT(UD) on the same ring.
    let treq = IoReq::from_data_for_test(
        &ring,
        UD,
        IORING_OP_TIMEOUT,
        0,
        None,
        req::OpData::Timeout(req::TimeoutPrep {
            clock: HrClock::Monotonic,
            deadline: u64::MAX / 2,
            count: 0,
            etime_success: false,
        }),
    );
    assert!(matches!(
        timeout::issue_timeout(treq, IssueFlags::NONBLOCK, None),
        IssueResult::Queued
    ));
    assert_eq!(ring.polls.lock().len(), 1);
    assert_eq!(ring.cq.lock().timeouts.len(), 1);

    // First single ASYNC_CANCEL(UD): hits io-wq first, cancels head UD and
    // requeues hardlinked tail UD+1; poll and timeout remain armed.
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_ASYNC_CANCEL,
        addr: UD,
        user_data: 0xC001,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    let c1 = ring.rings.test_pop_cqe().expect("canceled io-wq head");
    let c2 = ring.rings.test_pop_cqe().expect("first cancel CQE");
    assert_eq!((c1.user_data, c1.res), (UD, canceled));
    assert_eq!((c2.user_data, c2.res), (0xC001, 0));
    assert_eq!(ring.polls.lock().len(), 1);
    assert_eq!(ring.cq.lock().timeouts.len(), 1);

    // Second ASYNC_CANCEL(UD, ALL): cancels BOTH the armed poll and armed
    // timeout in one unified walk, returning 2!
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_ASYNC_CANCEL,
        addr: UD,
        op_flags: IORING_ASYNC_CANCEL_ALL,
        user_data: 0xC002,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    assert!(ring.polls.lock().is_empty());
    assert!(ring.cq.lock().timeouts.is_empty());
    let ca = ring.rings.test_pop_cqe().expect("canceled poll CQE");
    let cb = ring.rings.test_pop_cqe().expect("canceled timeout CQE");
    let cc = ring.rings.test_pop_cqe().expect("cancel-all CQE");
    assert_eq!((ca.user_data, ca.res), (UD, canceled));
    assert_eq!((cb.user_data, cb.res), (UD, canceled));
    assert_eq!((cc.user_data, cc.res), (0xC002, 2));

    // Drain io-wq: hardlinked tail UD+1 still runs and completes with 0.
    if let Some(t) = crate::task::current::current().io_uring.get() {
        t.drain_iowq_for_test();
    }
    let ctail = ring.rings.test_pop_cqe().expect("hardlinked tail CQE");
    assert_eq!((ctail.user_data, ctail.res), (UD + 1, 0));
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);

    // Verify `CancelMatch::Task { owner, all: false }` cancels ALL tracked
    // timeouts owned by the same task (not just the first one).
    let ring_file = make_mock_file(
        InodeMode::regular(0o600),
        flags::O_RDWR,
        &IO_URING_FOPS,
        ring.clone(),
    );
    for idx in 0..2u64 {
        let head = IoReq::from_data_for_test(
            &ring,
            0xD100 + idx,
            IORING_OP_TIMEOUT,
            IOSQE_IO_LINK,
            None,
            req::OpData::Timeout(req::TimeoutPrep {
                clock: HrClock::Monotonic,
                deadline: u64::MAX / 2,
                count: 0,
                etime_success: false,
            }),
        );
        let mut tail = Some(IoReq::from_data_for_test(
            &ring,
            0xD200 + idx,
            IORING_OP_POLL_ADD,
            0,
            Some(ring_file.clone()),
            req::OpData::PollAdd {
                events: u32::from(POLLIN | POLLERR | POLLHUP),
                multishot: false,
            },
        ));
        assert!(matches!(
            timeout::issue_timeout_with_tail(head, IssueFlags::NONBLOCK, None, &mut tail),
            IssueResult::Queued
        ));
    }
    assert_eq!(ring.cq.lock().timeouts.len(), 2);
    let owner = tctx::tctx().unwrap();
    armed::cancel_tctx_armed(&ring, &owner, false, false);
    assert!(
        ring.cq.lock().timeouts.is_empty(),
        "thread-exit Task cancel must cancel every tracked timeout, not just the first"
    );
    let mut task_cqes = alloc::vec![];
    while let Some(c) = ring.rings.test_pop_cqe() {
        task_cqes.push((c.user_data, c.res));
    }
    task_cqes.sort_unstable();
    assert_eq!(
        task_cqes,
        alloc::vec![
            (0xD100, canceled),
            (0xD101, canceled),
            (0xD200, canceled),
            (0xD201, canceled),
        ]
    );
    drop(ring_file);
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
}

/// Shared `ArmedReq` lifecycle covers `IOSQE_CQE_SKIP_SUCCESS` and linked-tail
/// dispatch uniformly for both armed polls and armed timeouts, while keeping
/// `ring.inflight` counted only for polls.
#[test]
fn armed_req_shared_lifecycle_hardlink_and_cqe_skip() {
    let _cur = crate::task::current::set_test_current(make_test_task());
    let ring = IoRing::new_for_test(16, 32);
    let canceled = KernelError::Canceled.to_errno_neg();
    let mock = Arc::new(MockPollFile {
        wq: WaitQueue::new(),
        ready: AtomicU16::new(0),
        fsync_calls: AtomicUsize::new(0),
    });
    let file = make_mock_file(
        InodeMode::fifo(0o600),
        flags::O_RDWR,
        &MOCK_POLL_FOPS,
        mock.clone(),
    );
    ring.set_fixed_files_for_test(alloc::vec![Some(file)]);

    let drain_iowq = || {
        if let Some(t) = crate::task::current::current().io_uring.get() {
            t.drain_iowq_for_test();
        }
    };

    // 1. [POLL_ADD | CQE_SKIP_SUCCESS | LINK, NOP]: ready wake skips poll CQE,
    //    still runs linked NOP, and drops `ring.inflight` back to 0.
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE | IOSQE_CQE_SKIP_SUCCESS | IOSQE_IO_LINK,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0x3101,
        ..Default::default()
    });
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_NOP,
        user_data: 0x3102,
        ..Default::default()
    });
    assert_eq!(ring.submit(2), 2);
    assert_eq!(ring.inflight.load(Ordering::Acquire), 2);
    mock.ready.store(POLLIN, Ordering::Release);
    assert_eq!(mock.wq.wake_poll(u32::from(POLLIN)), 1);
    ring.drain_poll_work();
    drain_iowq();
    let c = ring.rings.test_pop_cqe().expect("linked NOP CQE");
    assert_eq!((c.user_data, c.res), (0x3102, 0));
    assert!(
        ring.rings.test_pop_cqe().is_none(),
        "POLL_ADD with CQE_SKIP_SUCCESS must skip ready CQE"
    );
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);

    // 2. Cancelling [POLL_ADD | CQE_SKIP_SUCCESS] still posts `-ECANCELED`.
    mock.ready.store(0, Ordering::Release);
    ring.rings.test_push_sqe(IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_FIXED_FILE | IOSQE_CQE_SKIP_SUCCESS,
        fd: 0,
        op_flags: u32::from(POLLIN),
        user_data: 0x3201,
        ..Default::default()
    });
    assert_eq!(ring.submit(1), 1);
    assert_eq!(ring.inflight.load(Ordering::Acquire), 1);
    assert_eq!(
        armed::cancel_armed(
            &ring,
            armed::CancelMatch::UserData {
                ring: &ring,
                user_data: 0x3201,
                all: false,
            },
            armed::CancelTargets::POLLS,
        ),
        1
    );
    let cc = ring.rings.test_pop_cqe().expect("canceled poll CQE");
    assert_eq!((cc.user_data, cc.res), (0x3201, canceled));
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);

    // 3. [TIMEOUT(ETIME_SUCCESS) | CQE_SKIP_SUCCESS | LINK, NOP]: timeout does
    //    NOT count itself in `ring.inflight` (only its parked tail counts = 1),
    //    expiry skips the `-ETIME` CQE, and still dispatches the linked NOP.
    let head = IoReq::from_data_for_test(
        &ring,
        0x3301,
        IORING_OP_TIMEOUT,
        IOSQE_CQE_SKIP_SUCCESS | IOSQE_IO_LINK,
        None,
        req::OpData::Timeout(req::TimeoutPrep {
            clock: HrClock::Monotonic,
            deadline: u64::MAX / 2,
            count: 0,
            etime_success: true,
        }),
    );
    let mut tail = Some(IoReq::from_data_for_test(
        &ring,
        0x3302,
        IORING_OP_NOP,
        0,
        None,
        req::OpData::Nop,
    ));
    assert!(matches!(
        timeout::issue_timeout_with_tail(head, IssueFlags::NONBLOCK, None, &mut tail),
        IssueResult::Queued
    ));
    assert_eq!(ring.inflight.load(Ordering::Acquire), 1);
    let arm = timeout::front_timeout_for_test(&ring).expect("armed timeout");
    arm.fire_for_test();
    drop(arm);
    timeout::reap_done_timeouts(&ring);
    drain_iowq();
    let cn = ring.rings.test_pop_cqe().expect("linked NOP CQE");
    assert_eq!((cn.user_data, cn.res), (0x3302, 0));
    assert!(
        ring.rings.test_pop_cqe().is_none(),
        "ETIME_SUCCESS + CQE_SKIP_SUCCESS timeout must skip -ETIME CQE"
    );
    assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
}

/// Regression tests for review findings:
/// 1. Orphan `poll_complete_work` runs under `PollPayload.regs` and removes
///    the `ArmedReq` from `IoRing.polls` without leaving a zombie entry.
/// 2. Single cancel (`all == false`) skips an already-completed duplicate
///    `user_data` poll and cancels the live second poll.
/// 3. Single `ASYNC_CANCEL` stops after cancelling an armed poll and leaves a
///    same-`user_data` armed timeout intact.
/// 4. `cancel_tctx_deferred` and `fail_deferred` (`-EFAULT` on exited task)
///    continue flushing subsequent deferred requests without stranding them.
#[test]
fn review_regression_orphan_dup_cancel_and_defer_flush() {
    let canceled = KernelError::Canceled.to_errno_neg();
    let efault = KernelError::BadAddress.to_errno_neg();

    // 1. Orphan `poll_complete_work` removes from `ring.polls` cleanly.
    {
        let ring = IoRing::new_for_test(8, 16);
        let mock = Arc::new(MockPollFile {
            wq: WaitQueue::new(),
            ready: AtomicU16::new(0),
            fsync_calls: AtomicUsize::new(0),
        });
        let file = make_mock_file(
            InodeMode::fifo(0o600),
            flags::O_RDWR,
            &MOCK_POLL_FOPS,
            mock.clone(),
        );
        ring.set_fixed_files_for_test(alloc::vec![Some(file)]);
        let owner_task = make_test_task();
        {
            let _cur = crate::task::current::set_test_current(owner_task.clone());
            ring.rings.test_push_sqe(IoUringSqe {
                opcode: IORING_OP_POLL_ADD,
                flags: IOSQE_FIXED_FILE,
                fd: 0,
                op_flags: u32::from(POLLIN),
                user_data: 0x4101,
                ..Default::default()
            });
            assert_eq!(ring.submit(1), 1);
            assert_eq!(ring.polls.lock().len(), 1);
        }
        // Drop the owner task so `arm.is_orphan()` is true, then wake.
        drop(owner_task);
        let _other = crate::task::current::set_test_current(make_test_task());
        mock.ready.store(POLLIN, Ordering::Release);
        assert_eq!(mock.wq.wake_poll(u32::from(POLLIN)), 1);
        ring.drain_poll_work();
        assert!(
            ring.polls.lock().is_empty(),
            "orphan poll must leave ring.polls"
        );
        assert!(mock.wq.is_empty());
        assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
        let c = ring.rings.test_pop_cqe().expect("orphan canceled CQE");
        assert_eq!((c.user_data, c.res), (0x4101, canceled));
    }

    // 2. Single cancel skips a racing already-completed duplicate poll and
    //    cancels the second live poll (instead of returning -ENOENT).
    {
        let _cur = crate::task::current::set_test_current(make_test_task());
        let ring = IoRing::new_for_test(8, 16);
        let mock = Arc::new(MockPollFile {
            wq: WaitQueue::new(),
            ready: AtomicU16::new(0),
            fsync_calls: AtomicUsize::new(0),
        });
        let file = make_mock_file(
            InodeMode::fifo(0o600),
            flags::O_RDWR,
            &MOCK_POLL_FOPS,
            mock.clone(),
        );
        ring.set_fixed_files_for_test(alloc::vec![Some(file)]);
        for _ in 0..2 {
            ring.rings.test_push_sqe(IoUringSqe {
                opcode: IORING_OP_POLL_ADD,
                flags: IOSQE_FIXED_FILE,
                fd: 0,
                op_flags: u32::from(POLLIN),
                user_data: 0x4201,
                ..Default::default()
            });
        }
        assert_eq!(ring.submit(2), 2);
        assert_eq!(ring.polls.lock().len(), 2);

        // Simulate poll #1 having just set `completed = true` under `regs`
        // before removing itself from `ring.polls`.
        let mut first_list = ring.polls.lock().take_by_user_data(0x4201, false);
        let first = first_list.pop_front().unwrap();
        first.poll_payload().mark_completed_for_test();
        first.release_inflight(&ring);
        // Re-insert poll #1 at front so single-cancel sees it first.
        let mut second_list = ring.polls.lock().take_by_user_data(0x4201, false);
        let second = second_list.pop_front().unwrap();
        {
            let mut polls = ring.polls.lock();
            polls.insert(first);
            polls.insert(second);
        }

        let n = armed::cancel_armed(
            &ring,
            armed::CancelMatch::UserData {
                ring: &ring,
                user_data: 0x4201,
                all: false,
            },
            armed::CancelTargets::POLLS,
        );
        assert_eq!(
            n, 1,
            "single cancel must skip completed #1 and cancel live #2"
        );
        assert!(ring.polls.lock().is_empty());
        assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
        let c = ring.rings.test_pop_cqe().expect("live poll canceled CQE");
        assert_eq!((c.user_data, c.res), (0x4201, canceled));
        assert!(ring.rings.test_pop_cqe().is_none());
    }

    // 3. Single `ASYNC_CANCEL` stops after cancelling an armed poll and leaves
    //    a same-`user_data` armed timeout armed.
    {
        let _cur = crate::task::current::set_test_current(make_test_task());
        let ring = IoRing::new_for_test(8, 16);
        let mock = Arc::new(MockPollFile {
            wq: WaitQueue::new(),
            ready: AtomicU16::new(0),
            fsync_calls: AtomicUsize::new(0),
        });
        let file = make_mock_file(
            InodeMode::fifo(0o600),
            flags::O_RDWR,
            &MOCK_POLL_FOPS,
            mock.clone(),
        );
        ring.set_fixed_files_for_test(alloc::vec![Some(file)]);
        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_POLL_ADD,
            flags: IOSQE_FIXED_FILE,
            fd: 0,
            op_flags: u32::from(POLLIN),
            user_data: 0x4301,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        let treq = IoReq::from_data_for_test(
            &ring,
            0x4301,
            IORING_OP_TIMEOUT,
            0,
            None,
            req::OpData::Timeout(req::TimeoutPrep {
                clock: HrClock::Monotonic,
                deadline: u64::MAX / 2,
                count: 0,
                etime_success: false,
            }),
        );
        assert!(matches!(
            timeout::issue_timeout(treq, IssueFlags::NONBLOCK, None),
            IssueResult::Queued
        ));
        ring.rings.test_push_sqe(IoUringSqe {
            opcode: IORING_OP_ASYNC_CANCEL,
            addr: 0x4301,
            user_data: 0x4302,
            ..Default::default()
        });
        assert_eq!(ring.submit(1), 1);
        assert!(ring.polls.lock().is_empty());
        assert_eq!(
            ring.cq.lock().timeouts.len(),
            1,
            "single ASYNC_CANCEL must stop after cancelling poll"
        );
        let c1 = ring.rings.test_pop_cqe().unwrap();
        let c2 = ring.rings.test_pop_cqe().unwrap();
        assert_eq!((c1.user_data, c1.res), (0x4301, canceled));
        assert_eq!((c2.user_data, c2.res), (0x4302, 0));
    }

    // 4. `fail_deferred` (`-EFAULT` for exited task's deferred drain) continues
    //    flushing the live task's deferred request behind it.
    {
        let ring = IoRing::new_for_test(8, 16);
        let mock = Arc::new(MockPollFile {
            wq: WaitQueue::new(),
            ready: AtomicU16::new(0),
            fsync_calls: AtomicUsize::new(0),
        });
        let file = make_mock_file(
            InodeMode::fifo(0o600),
            flags::O_RDWR,
            &MOCK_POLL_FOPS,
            mock.clone(),
        );
        ring.set_fixed_files_for_test(alloc::vec![Some(file)]);

        let task_a = make_test_task();
        let task_b = make_test_task();

        // Task B arms a poll so subsequent requests defer.
        {
            let _cur = crate::task::current::set_test_current(task_b.clone());
            ring.rings.test_push_sqe(IoUringSqe {
                opcode: IORING_OP_POLL_ADD,
                flags: IOSQE_FIXED_FILE,
                fd: 0,
                op_flags: u32::from(POLLIN),
                user_data: 0x4401,
                ..Default::default()
            });
            assert_eq!(ring.submit(1), 1);
        }
        // Task A submits a deferred DRAIN NOP; then Task B submits a deferred NOP behind it.
        {
            let _cur = crate::task::current::set_test_current(task_a.clone());
            ring.rings.test_push_sqe(IoUringSqe {
                opcode: IORING_OP_NOP,
                flags: IOSQE_IO_DRAIN,
                user_data: 0x4402,
                ..Default::default()
            });
            assert_eq!(ring.submit(1), 1);
        }
        {
            let _cur = crate::task::current::set_test_current(task_b.clone());
            ring.rings.test_push_sqe(IoUringSqe {
                opcode: IORING_OP_NOP,
                user_data: 0x4403,
                ..Default::default()
            });
            assert_eq!(ring.submit(1), 1);
        }
        assert_eq!(ring.defer.lock().len(), 2);

        // Task A exits (`Scope::Thread` cancel leaves non-ring-holding deferred req
        // in `ring.defer`, but marks Task A's tctx `in_cancel = true`).
        {
            let _cur = crate::task::current::set_test_current(task_a.clone());
            // Use `cancel_tctx_deferred` with `all = false` (Thread scope) then
            // trigger `task_cancel` (or drop after marking in_cancel via task_cancel
            // on a ring not yet cancelled). Actually calling `task_cancel(false)`
            // with `all = true` would cancel 0x4402 directly; instead verify
            // `cancel_tctx_deferred(all=false)` leaves it while `in_cancel` triggers
            // `fail_deferred` -> `-EFAULT` and flushes 0x4403!
            let ta_tctx = task_a.io_uring.get().unwrap();
            ring.cancel_tctx_deferred(armed::CancelMatch::Task {
                owner: ta_tctx,
                all: false,
            });
            assert_eq!(ring.defer.lock().len(), 2);
            ta_tctx.mark_in_cancel_for_test();
        }

        // Complete Task B's poll -> `flush_defer` fails 0x4402 with `-EFAULT`
        // AND continues the loop to queue and complete 0x4403 with `0`!
        {
            let _cur = crate::task::current::set_test_current(task_b.clone());
            mock.ready.store(POLLIN, Ordering::Release);
            assert_eq!(mock.wq.wake_poll(u32::from(POLLIN)), 1);
            ring.drain_poll_work();
            task_b.io_uring.get().unwrap().drain_iowq_for_test();
        }
        let c1 = ring.rings.test_pop_cqe().expect("poll CQE");
        let c2 = ring.rings.test_pop_cqe().expect("exited drain CQE");
        let c3 = ring.rings.test_pop_cqe().expect("live follower CQE");
        assert_eq!((c1.user_data, c1.res), (0x4401, i32::from(POLLIN)));
        assert_eq!((c2.user_data, c2.res), (0x4402, efault));
        assert_eq!((c3.user_data, c3.res), (0x4403, 0));
        assert!(ring.defer.lock().is_empty());
        assert_eq!(ring.inflight.load(Ordering::Acquire), 0);
    }
}
