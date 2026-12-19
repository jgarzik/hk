//! Loadable NVMe PCIe Host Driver (`nvme.ko`, Linux
//! `drivers/nvme/host/{core.c,pci.c}`).
//!
//! Protocol types, register definitions, Identify parsers, and PRP builders live
//! in `regs`, `proto`, and `prp` so they are unit-tested on the host.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(not(test))]
mod driver;
pub mod proto;
pub mod prp;
pub mod regs;

/// PCI class/subclass/prog-if for NVMe (`01:08:02`, `PCI_CLASS_STORAGE_EXPRESS`).
pub const PCI_CLASS_STORAGE_NVME: u32 = 0x010802;

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;
    use core::mem::{offset_of, size_of};

    use hk_mod::err::{EACCES, EINVAL, EIO, ENODEV, ENOSPC, EROFS};
    use hk_mod::pod::FromBytes;

    use crate::proto::{
        CqCursor, IdentifyControllerInfo, IdentifyNamespaceInfo, NvmeCqe, NvmeLbaf, NvmeSqe,
        admin_op, cns, decode_lbaf_index, decode_num_queues_result, feat, io_op,
        parse_active_ns_list, qflags, rw_flags, sc, sct,
    };
    use crate::prp::{
        PRP_PAGE_SIZE, PRPS_PER_PAGE, PrpError, PrpListPage, build_prp, coalesce_segments,
        prp_list_pages_needed,
    };
    use crate::regs::{Cap, REG_DBS, Version, cc, csts, encode_aqa};

    struct MockPrpPage {
        dma: u64,
        entries: Vec<u64>,
        synced: bool,
    }

    impl MockPrpPage {
        fn new(dma: u64) -> Self {
            Self {
                dma,
                entries: vec![0u64; PRPS_PER_PAGE],
                synced: false,
            }
        }
    }

    impl PrpListPage for MockPrpPage {
        fn page_dma_addr(&self) -> u64 {
            self.dma
        }

        fn write_entry(&mut self, idx: usize, dma_le: u64) {
            self.entries[idx] = dma_le;
        }

        fn sync_for_device(&self) {
            // Host unit test checks memory ordering via MockPrpPage entries directly.
            let _ = self.synced;
        }
    }

    #[test]
    fn sqe_and_cqe_layout_and_pod() {
        assert_eq!(size_of::<NvmeSqe>(), 64);
        assert_eq!(offset_of!(NvmeSqe, opcode), 0);
        assert_eq!(offset_of!(NvmeSqe, flags), 1);
        assert_eq!(offset_of!(NvmeSqe, command_id), 2);
        assert_eq!(offset_of!(NvmeSqe, nsid), 4);
        assert_eq!(offset_of!(NvmeSqe, mptr), 16);
        assert_eq!(offset_of!(NvmeSqe, prp1), 24);
        assert_eq!(offset_of!(NvmeSqe, prp2), 32);
        assert_eq!(offset_of!(NvmeSqe, cdw10), 40);
        assert_eq!(offset_of!(NvmeSqe, cdw15), 60);

        assert_eq!(size_of::<NvmeCqe>(), 16);
        assert_eq!(offset_of!(NvmeCqe, result), 0);
        assert_eq!(offset_of!(NvmeCqe, sq_head), 8);
        assert_eq!(offset_of!(NvmeCqe, sq_id), 10);
        assert_eq!(offset_of!(NvmeCqe, command_id), 12);
        assert_eq!(offset_of!(NvmeCqe, status), 14);

        assert_eq!(size_of::<NvmeLbaf>(), 4);
        assert_eq!(NvmeSqe::zeroed(), NvmeSqe::default());
        assert_eq!(NvmeCqe::zeroed(), NvmeCqe::default());
    }

    #[test]
    fn cap_version_aqa_and_doorbell_offsets() {
        // MQES=1023 (1024 entries), CQR=1, TO=10 (5500ms), DSTRD=0 (4B stride),
        // NSSRC=1, CSS=1 (NVM), MPSMIN=0 (4 KiB), MPSMAX=4 (64 KiB)
        let raw = 1023u64
            | (1u64 << 16)
            | (10u64 << 24)
            | (0u64 << 32)
            | (1u64 << 36)
            | (1u64 << 37)
            | (0u64 << 48)
            | (4u64 << 52);
        let cap = Cap(raw);
        assert_eq!(cap.mqes_raw(), 1023);
        assert_eq!(cap.max_queue_entries(), 1024);
        assert!(cap.contiguous_queues_required());
        assert_eq!(cap.timeout_500ms(), 10);
        assert_eq!(cap.timeout_ms(), 5500);
        assert_eq!(cap.dstrd(), 0);
        assert_eq!(cap.doorbell_stride(), 4);
        assert!(cap.nssrc());
        assert!(cap.supports_nvm_cmdset());
        assert_eq!(cap.min_page_size(), 4096);
        assert_eq!(cap.max_page_size(), 65536);

        // Stride 0 (4 bytes)
        assert_eq!(cap.sq_doorbell_off(0), REG_DBS);
        assert_eq!(cap.cq_doorbell_off(0), REG_DBS + 4);
        assert_eq!(cap.sq_doorbell_off(1), REG_DBS + 8);
        assert_eq!(cap.cq_doorbell_off(1), REG_DBS + 12);
        assert_eq!(cap.sq_doorbell_off(4), REG_DBS + 32);
        assert_eq!(cap.cq_doorbell_off(4), REG_DBS + 36);
        assert_eq!(cap.required_bar_size(4), REG_DBS + 40);

        // Stride 2 (16 bytes)
        let cap_s2 = Cap(raw | (2u64 << 32));
        assert_eq!(cap_s2.doorbell_stride(), 16);
        assert_eq!(cap_s2.sq_doorbell_off(0), REG_DBS);
        assert_eq!(cap_s2.cq_doorbell_off(0), REG_DBS + 16);
        assert_eq!(cap_s2.sq_doorbell_off(2), REG_DBS + 64);
        assert_eq!(cap_s2.cq_doorbell_off(2), REG_DBS + 80);

        let v = Version::new(1, 4, 0);
        assert_eq!(v, Version::V1_4_0);
        assert_eq!((v.major(), v.minor(), v.tertiary()), (1, 4, 0));
        assert!(v >= Version::V1_1_0);
        assert!(Version::V2_0_0 > v);

        assert_eq!(encode_aqa(1, 32), None);
        assert_eq!(encode_aqa(32, 4097), None);
        assert_eq!(encode_aqa(32, 32), Some(31 | (31 << 16)));
        assert_eq!(encode_aqa(64, 16), Some(63 | (15 << 16)));

        let en = cc::enable_nvm_4k();
        assert_ne!(en & cc::EN, 0);
        assert_eq!(en & cc::CSS_MASK, cc::CSS_NVM);
        assert_eq!(en & (0xf << 16), cc::IOSQES_64B);
        assert_eq!(en & (0xf << 20), cc::IOCQES_16B);
        assert_eq!(csts::SHST_COMPLETE, 2 << 2);
    }

    #[test]
    fn sqe_builders_and_cqe_status_decoding() {
        let p1 = 0x1_0000_0000u64;
        let p2 = 0x1_0000_1000u64;

        let id_cmd = NvmeSqe::identify(cns::CONTROLLER, 0, p1).with_cid(7);
        assert_eq!(id_cmd.opcode, admin_op::IDENTIFY);
        assert_eq!(u16::from_le(id_cmd.command_id), 7);
        assert_eq!(u64::from_le(id_cmd.prp1), p1);
        assert_eq!(u32::from_le(id_cmd.cdw10), u32::from(cns::CONTROLLER));

        let nq = NvmeSqe::set_features_num_queues(4, 4).unwrap();
        assert_eq!(nq.opcode, admin_op::SET_FEATURES);
        assert_eq!(u32::from_le(nq.cdw10), feat::NUM_QUEUES);
        assert_eq!(u32::from_le(nq.cdw11), 3 | (3 << 16));
        assert_eq!(NvmeSqe::set_features_num_queues(0, 1), None);
        assert_eq!(decode_num_queues_result(7 | (15 << 16)), (8, 16));

        let ccq = NvmeSqe::create_io_cq(2, 64, p1, 2).unwrap();
        assert_eq!(ccq.opcode, admin_op::CREATE_CQ);
        assert_eq!(u32::from_le(ccq.cdw10), 2 | (63 << 16));
        assert_eq!(
            u32::from_le(ccq.cdw11),
            u32::from(qflags::PHYS_CONTIG | qflags::CQ_IRQ_ENABLED) | (2 << 16)
        );
        assert_eq!(NvmeSqe::create_io_cq(0, 64, p1, 0), None);
        assert_eq!(NvmeSqe::create_io_cq(1, 1, p1, 1), None);
        assert_eq!(NvmeSqe::create_io_cq(1, 64, 0, 1), None);

        let csq = NvmeSqe::create_io_sq(2, 64, p2, 2).unwrap();
        assert_eq!(csq.opcode, admin_op::CREATE_SQ);
        assert_eq!(u32::from_le(csq.cdw10), 2 | (63 << 16));
        assert_eq!(
            u32::from_le(csq.cdw11),
            u32::from(qflags::PHYS_CONTIG) | (2 << 16)
        );

        assert_eq!(NvmeSqe::delete_io_sq(0), None);
        assert_eq!(u32::from_le(NvmeSqe::delete_io_sq(3).unwrap().cdw10), 3);
        assert_eq!(u32::from_le(NvmeSqe::delete_io_cq(3).unwrap().cdw10), 3);

        // NVM Read/Write with FUA (bit 30 of CDW12) and 64-bit SLBA
        let slba = 0x0001_0000_0000_002au64;
        let wr = NvmeSqe::io_rw(true, 1, slba, 16, p1, p2, true).unwrap();
        assert_eq!(wr.opcode, io_op::WRITE);
        assert_eq!(u32::from_le(wr.nsid), 1);
        assert_eq!(u32::from_le(wr.cdw10), 0x2a);
        assert_eq!(u32::from_le(wr.cdw11), 0x0001_0000);
        assert_eq!(u32::from_le(wr.cdw12), 15 | rw_flags::FUA);
        assert_eq!(NvmeSqe::io_rw(false, 1, 0, 0, p1, 0, false), None);
        assert_eq!(NvmeSqe::io_rw(false, 1, 0, 65537, p1, 0, false), None);
        assert_eq!(NvmeSqe::io_rw(false, 1, 0, 1, 0, 0, false), None);

        let fl = NvmeSqe::io_flush(1).unwrap();
        assert_eq!(fl.opcode, io_op::FLUSH);
        assert_eq!(u32::from_le(fl.nsid), 1);
        assert_eq!(NvmeSqe::io_flush(0), None);

        // CQE status / phase / errno decoding
        let ok_cqe = NvmeCqe {
            result: 0x0003_0003u32.to_le(),
            rsvd: 0,
            sq_head: 5u16.to_le(),
            sq_id: 1u16.to_le(),
            command_id: 42u16.to_le(),
            status: 1u16.to_le(), // phase=1, SC=0, SCT=0
        };
        assert!(ok_cqe.phase());
        assert!(ok_cqe.is_success());
        assert_eq!(ok_cqe.to_errno(), 0);
        assert_eq!(ok_cqe.sq_head(), 5);
        assert_eq!(ok_cqe.sq_id(), 1);
        assert_eq!(ok_cqe.command_id(), 42);

        let err_cqe = |sct_v: u8, sc_v: u8, dnr: bool, phase: bool| NvmeCqe {
            status: ((((u16::from(dnr)) << 14) | ((u16::from(sct_v) & 7) << 8) | u16::from(sc_v))
                << 1
                | u16::from(phase))
            .to_le(),
            ..NvmeCqe::default()
        };
        let e_lba = err_cqe(sct::GENERIC, sc::LBA_RANGE, true, false);
        assert!(!e_lba.phase());
        assert!(!e_lba.is_success());
        assert!(e_lba.dnr());
        assert_eq!(e_lba.status_type(), sct::GENERIC);
        assert_eq!(e_lba.status_code(), sc::LBA_RANGE);
        assert_eq!(e_lba.to_errno(), EINVAL);
        assert_eq!(
            err_cqe(sct::GENERIC, sc::NS_WRITE_PROTECTED, false, true).to_errno(),
            EROFS
        );
        assert_eq!(
            err_cqe(sct::COMMAND_SPECIFIC, sc::CS_READ_ONLY, false, true).to_errno(),
            EROFS
        );
        assert_eq!(
            err_cqe(sct::GENERIC, sc::CAP_EXCEEDED, false, true).to_errno(),
            ENOSPC
        );
        assert_eq!(
            err_cqe(sct::GENERIC, sc::NS_NOT_READY, false, true).to_errno(),
            ENODEV
        );
        assert_eq!(
            err_cqe(sct::MEDIA_ERROR, sc::MEDIA_ACCESS_DENIED, false, true).to_errno(),
            EACCES
        );
        assert_eq!(err_cqe(sct::MEDIA_ERROR, 0x81, false, true).to_errno(), EIO);
    }

    #[test]
    fn cq_phase_wraparound() {
        let mut cur = CqCursor::new(4);
        for i in 0..4u16 {
            assert_eq!(cur.head, i);
            assert!(cur.phase);
            assert!(cur.is_ready(1u16.to_le()));
            assert!(!cur.is_ready(0u16.to_le()));
            cur.advance();
        }
        assert_eq!(cur.head, 0);
        assert!(!cur.phase);
        assert!(cur.is_ready(0u16.to_le()));
        assert!(!cur.is_ready(1u16.to_le()));
        for _ in 0..4 {
            cur.advance();
        }
        assert_eq!(cur.head, 0);
        assert!(cur.phase);
    }

    #[test]
    fn identify_controller_namespace_and_active_list_parsing() {
        let mut ctrl_buf = vec![0u8; 4096];
        ctrl_buf[0..2].copy_from_slice(&0x1b36u16.to_le_bytes());
        ctrl_buf[2..4].copy_from_slice(&0x1af4u16.to_le_bytes());
        ctrl_buf[4..24].fill(b' ');
        ctrl_buf[4..11].copy_from_slice(b"hknvme0");
        ctrl_buf[24..64].fill(b' ');
        ctrl_buf[24..38].copy_from_slice(b"QEMU NVMe Ctrl");
        ctrl_buf[64..72].fill(b' ');
        ctrl_buf[64..67].copy_from_slice(b"1.0");
        ctrl_buf[77] = 7; // MDTS = 7 -> 2^7 * 4 KiB = 512 KiB
        ctrl_buf[78..80].copy_from_slice(&1u16.to_le_bytes());
        ctrl_buf[80..84].copy_from_slice(&Version::V1_4_0.0.to_le_bytes());
        ctrl_buf[512] = 0x66;
        ctrl_buf[513] = 0x44;
        ctrl_buf[516..520].copy_from_slice(&256u32.to_le_bytes());
        ctrl_buf[525] = 0x01; // VWC present

        let info = IdentifyControllerInfo::parse(&ctrl_buf).unwrap();
        assert_eq!(info.vid, 0x1b36);
        assert_eq!(info.ssvid, 0x1af4);
        assert_eq!(info.serial_str(), "hknvme0");
        assert_eq!(info.model_str(), "QEMU NVMe Ctrl");
        assert_eq!(info.firmware_str(), "1.0");
        assert_eq!(info.nn, 256);
        assert!(info.has_volatile_write_cache());
        assert_eq!(info.max_transfer_bytes(0), Some(512 * 1024));
        assert_eq!(info.max_transfer_bytes(1), Some(1024 * 1024));
        ctrl_buf[77] = 0;
        assert_eq!(
            IdentifyControllerInfo::parse(&ctrl_buf)
                .unwrap()
                .max_transfer_bytes(0),
            None
        );
        ctrl_buf[77] = 200;
        assert_eq!(
            IdentifyControllerInfo::parse(&ctrl_buf)
                .unwrap()
                .max_transfer_bytes(0),
            Some(1u64 << 62)
        );

        let mut ns_buf = vec![0u8; 4096];
        ns_buf[0..8].copy_from_slice(&2048u64.to_le_bytes());
        ns_buf[8..16].copy_from_slice(&2048u64.to_le_bytes());
        ns_buf[16..24].copy_from_slice(&2048u64.to_le_bytes());
        ns_buf[25] = 1; // 2 formats: 0 and 1
        ns_buf[26] = 0; // active format 0
        ns_buf[128 + 2] = 9; // 512 B
        ns_buf[132 + 2] = 12; // 4096 B

        let ns0 = IdentifyNamespaceInfo::parse(&ns_buf).unwrap();
        assert_eq!(ns0.nsze, 2048);
        assert_eq!(ns0.lbads, 9);
        assert_eq!(ns0.logical_block_size, 512);
        assert_eq!(ns0.sectors_512, 2048);
        assert!(!ns0.read_only);

        ns_buf[26] = 1;
        ns_buf[99] = 1;
        let ns1 = IdentifyNamespaceInfo::parse(&ns_buf).unwrap();
        assert_eq!(ns1.lbads, 12);
        assert_eq!(ns1.logical_block_size, 4096);
        assert_eq!(ns1.sectors_512, 2048 * 8);
        assert!(ns1.read_only);

        // NVMe 2.0 extended FLBAS index (bits 6:5 + bits 3:0): index = 16 + 3 = 19
        assert_eq!(decode_lbaf_index(0x20 | 0x03), 19);
        ns_buf[25] = 20;
        ns_buf[26] = 0x20 | 0x03;
        ns_buf[128 + 19 * 4 + 2] = 12;
        let ns_ext = IdentifyNamespaceInfo::parse(&ns_buf).unwrap();
        assert_eq!(ns_ext.lbaf_idx, 19);
        assert_eq!(ns_ext.logical_block_size, 4096);

        // Zero capacity, impossible capacity and overflowing sector counts.
        ns_buf[8..16].fill(0);
        assert!(IdentifyNamespaceInfo::parse(&ns_buf).is_none());
        ns_buf[8..16].copy_from_slice(&2049u64.to_le_bytes());
        assert!(IdentifyNamespaceInfo::parse(&ns_buf).is_none());
        ns_buf[0..8].copy_from_slice(&(1u64 << 61).to_le_bytes());
        assert!(IdentifyNamespaceInfo::parse(&ns_buf).is_none());
        ns_buf[0..8].copy_from_slice(&(u64::MAX >> 3).to_le_bytes());
        assert_eq!(
            IdentifyNamespaceInfo::parse(&ns_buf).unwrap().sectors_512,
            u64::MAX - 7
        );

        // NSZE == 0 -> inactive -> None
        ns_buf[0..8].fill(0);
        assert_eq!(IdentifyNamespaceInfo::parse(&ns_buf), None);

        // Active Namespace List (CNS = 2)
        let mut list_buf = vec![0u8; 4096];
        list_buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        list_buf[4..8].copy_from_slice(&3u32.to_le_bytes());
        list_buf[8..12].copy_from_slice(&7u32.to_le_bytes());
        let mut out = [0u32; 8];
        let cnt = parse_active_ns_list(&list_buf, &mut out);
        assert_eq!(cnt, 3);
        assert_eq!(&out[..cnt], &[1, 3, 7]);
    }

    #[test]
    fn prp_single_two_page_and_multi_page_list() {
        let p0 = 0x10_0000u64;
        let p1 = 0x10_1000u64;
        let p2 = 0x20_0000u64;
        let p3 = 0x30_0000u64;

        let mut lists: [MockPrpPage; 0] = [];

        // 1. Single page aligned (4 KiB) -> prp2 = 0
        let r = build_prp(&[(p0, 4096)], &mut lists).unwrap();
        assert_eq!(r.prp1, p0);
        assert_eq!(r.prp2, 0);
        assert_eq!(r.list_pages_used, 0);

        // 2. Single page unaligned (512 B at offset 0x600) -> prp2 = 0
        let unaligned = p0 + 0x600;
        let r = build_prp(&[(unaligned, 512)], &mut lists).unwrap();
        assert_eq!(r.prp1, unaligned);
        assert_eq!(r.prp2, 0);
        assert_eq!(r.list_pages_used, 0);

        // 3. Single contiguous 4 KiB crossing page boundary -> direct prp2 = p1
        let cross = p0 + 0x800;
        let r = build_prp(&[(cross, 4096)], &mut lists).unwrap();
        assert_eq!(r.prp1, cross);
        assert_eq!(r.prp2, p1);
        assert_eq!(r.list_pages_used, 0);

        // 4. Two non-contiguous pages (8 KiB) -> direct prp2 = p3
        let r = build_prp(&[(p0, 4096), (p3, 4096)], &mut lists).unwrap();
        assert_eq!(r.prp1, p0);
        assert_eq!(r.prp2, p3);
        assert_eq!(r.list_pages_used, 0);

        // 5. Three pages (unaligned start: 2048 + 4096 + 2048 = 8192 B across p0, p2, p3)
        let list_dma = 0x8000_0000u64;
        let mut one_list = [MockPrpPage::new(list_dma)];
        let segs = [(p0 + 0x800, 2048), (p2, 4096), (p3, 2048)];
        let r = build_prp(&segs, &mut one_list).unwrap();
        assert_eq!(r.prp1, p0 + 0x800);
        assert_eq!(r.prp2, list_dma);
        assert_eq!(r.total_bytes, 8192);
        assert_eq!(r.list_pages_used, 1);
        assert_eq!(u64::from_le(one_list[0].entries[0]), p2);
        assert_eq!(u64::from_le(one_list[0].entries[1]), p3);

        // 6. Coalescing adjacent 512 B pieces in the same page avoids false page gap
        let raw_adj = [(p0, 512), (p0 + 512, 512)];
        let mut coal = [(0u64, 0usize); 2];
        let (n, tot) = coalesce_segments(&raw_adj, &mut coal).unwrap();
        assert_eq!((n, tot), (1, 1024));
        let r = build_prp(&coal[..n], &mut lists).unwrap();
        assert_eq!(r.prp1, p0);
        assert_eq!(r.prp2, 0);

        // 7. True page gaps and overflow rejected cleanly
        assert_eq!(
            build_prp(&[(p0, 512), (p2, 512)], &mut lists),
            Err(PrpError::PageGap)
        );
        assert_eq!(
            build_prp(&[(p0, 4096), (p2 + 512, 512)], &mut lists),
            Err(PrpError::PageGap)
        );
        assert_eq!(
            build_prp(&[(u64::MAX - 16, 64)], &mut lists),
            Err(PrpError::Overflow)
        );
    }

    #[test]
    fn prp_chained_multi_page_lists() {
        assert_eq!(prp_list_pages_needed(0), 0);
        assert_eq!(prp_list_pages_needed(1), 0);
        assert_eq!(prp_list_pages_needed(2), 1);
        assert_eq!(prp_list_pages_needed(512), 1);
        assert_eq!(prp_list_pages_needed(513), 2);
        assert_eq!(prp_list_pages_needed(1023), 2);
        assert_eq!(prp_list_pages_needed(1024), 3);

        // 514-page transfer (1 in PRP1 + 513 remaining -> 2 chained PRP list pages)
        let base = 0x4_0000_0000u64;
        let lp0_dma = 0x5_0000_0000u64;
        let lp1_dma = 0x5_0000_1000u64;
        let mut list_pages = [MockPrpPage::new(lp0_dma), MockPrpPage::new(lp1_dma)];

        assert_eq!(
            build_prp(&[(base, 514 * PRP_PAGE_SIZE)], &mut list_pages[..1]),
            Err(PrpError::InsufficientListPages)
        );

        let r = build_prp(&[(base, 514 * PRP_PAGE_SIZE)], &mut list_pages).unwrap();
        assert_eq!(r.prp1, base);
        assert_eq!(r.prp2, lp0_dma);
        assert_eq!(r.list_pages_used, 2);

        // Page 0 entries 0..511 hold data pages 1..512; entry 511 chains to list_pages[1]
        assert_eq!(
            u64::from_le(list_pages[0].entries[0]),
            base + PRP_PAGE_SIZE as u64
        );
        assert_eq!(
            u64::from_le(list_pages[0].entries[510]),
            base + (511 * PRP_PAGE_SIZE) as u64
        );
        assert_eq!(u64::from_le(list_pages[0].entries[511]), lp1_dma);

        // Page 1 entries 0 and 1 hold data pages 512 and 513
        assert_eq!(
            u64::from_le(list_pages[1].entries[0]),
            base + (512 * PRP_PAGE_SIZE) as u64
        );
        assert_eq!(
            u64::from_le(list_pages[1].entries[1]),
            base + (513 * PRP_PAGE_SIZE) as u64
        );
    }
}
