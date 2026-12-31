//! Ring 1 native services & lock-free Rigtorp SPSC shadow cursor Kani proof shard:
//! SPSC shadow wraparound monotonicity, R2 distinct fault domains + capacity conservation,
//! StoragePurposeCap anti-misclassification, chained CoW commit-log tamper detection, and
//! Ring 2 console shell-metacharacter / duplicate-flag rejection.

use maint_primitives::ring_cursor::SpscRingCursor;
use os_abi::catalog_view::CatalogProjectionView;
use os_abi::error::KernelErrorCode;
use os_abi::idl::{IdlOpContract, IdlParamSpec, IdlPrimitiveType};
use os_abi::native_bus::{ObjectId, ObjectVersion};
use os_abi::operation_abi::CatalogEntryState;
use os_console::parse::command::{ConsoleParseErrorKind, parse_idl_command, scan_forbidden_chars};
use os_svc_storage::contract::{StoragePurposeCap, StoragePurposeId};
use os_svc_storage::pool::{
    BlockMediaProfileId, NativeStoragePool, PowerCutPoint, StorageClass, StorageCommitSpec,
};

#[kani::proof]
#[kani::unwind(12)]
fn kani_spsc_shadow_cursor_wraparound_monotonicity() {
    let offset: usize = kani::any();
    kani::assume(offset <= 4);
    let start = usize::MAX.wrapping_sub(offset);
    let cursor = SpscRingCursor::<4>::from_raw(start, start);
    let mut cached_tail = start;
    let mut cached_head = start;
    let push_n: usize = kani::any();
    kani::assume(push_n >= 1 && push_n <= 4);

    if let Some((h0, granted)) = cursor.try_reserve_push_batch_cached(&mut cached_tail, push_n) {
        assert_eq!(h0, start);
        assert_eq!(granted, push_n);
        cursor.commit_push_n(h0, granted);
        assert_eq!(cursor.len(), push_n);
        for step in 0..push_n {
            let popped = cursor.try_reserve_pop_cached(&mut cached_head);
            assert!(popped.is_some());
            if let Some((seq, slot)) = popped {
                assert_eq!(seq, start.wrapping_add(step));
                assert!(slot < 4);
                cursor.commit_pop(seq);
            }
        }
        assert!(cursor.is_empty());
        assert_eq!(cursor.try_reserve_pop_cached(&mut cached_head), None);
    }
}

/// Zero-loop, multiplier-free deterministic CRC stub for structural storage pool Kani harnesses
/// (real CRC32C bit-identity is proven separately in `kani_primitives_data`).
fn stub_storage_crc32c_update(crc_in: u32, bytes: &[u8]) -> u32 {
    let mut h = crc_in.rotate_left(5) ^ (bytes.len() as u32);
    if let Some(&b0) = bytes.first() {
        h ^= u32::from(b0);
    }
    if let Some(&b1) = bytes.get(1) {
        h ^= u32::from(b1) << 8;
    }
    if let Some(&b4) = bytes.get(4) {
        h ^= u32::from(b4) << 16;
    }
    if let Some(&last) = bytes.last() {
        h = h.rotate_left(7) ^ (u32::from(last) << 24);
    }
    h
}

fn stub_storage_crc32c_abi(bytes: &[u8]) -> u32 {
    stub_storage_crc32c_update(0, bytes)
}

#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_storage_crc32c_abi)]
#[kani::stub(os_abi::codec::crc32c_update, stub_storage_crc32c_update)]
fn kani_storage_r2_distinct_fault_domains_and_capacity_conservation() {
    let c1: u64 = kani::any();
    let c2: u64 = kani::any();
    let c3: u64 = kani::any();
    kani::assume(c1 >= 10 && c1 <= 500);
    kani::assume(c2 >= 10 && c2 <= 500);
    kani::assume(c3 >= 10 && c3 <= 500);

    let mut pool: NativeStoragePool<3, 4, 4> = NativeStoragePool::new();
    assert_eq!(
        pool.attach_device(1, 10, BlockMediaProfileId::CONVENTIONAL, c1),
        Ok(())
    );
    assert_eq!(
        pool.attach_device(2, 20, BlockMediaProfileId::CONVENTIONAL, c2),
        Ok(())
    );
    assert_eq!(
        pool.attach_device(3, 30, BlockMediaProfileId::CONVENTIONAL, c3),
        Ok(())
    );
    let sum = pool.capacity_summary();
    assert_eq!(sum.total_online_blocks, c1 + c2 + c3);
    assert_eq!(sum.online_fault_domains, 3);
    assert_eq!(
        sum.r2_dual_capacity_blocks * 2 + sum.r1_single_capacity_blocks,
        sum.total_online_blocks
    );
    let max_dom = c1.max(c2).max(c3);
    assert!(sum.r2_dual_capacity_blocks <= sum.total_online_blocks - max_dom);

    let committed = pool.commit_object_version(
        1,
        ObjectId(1),
        ObjectVersion(0),
        StorageClass::R2Dual,
        [0x42; 32],
        4,
    );
    assert!(committed.is_ok());
    if let Some(obj) = pool.get_object(ObjectId(1)) {
        assert_ne!(obj.primary_device, 0);
        assert_ne!(obj.replica_device, 0);
        assert_ne!(obj.primary_device, obj.replica_device);
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_storage_purpose_cap_anti_misclassification() {
    let purpose_idx: u16 = kani::any();
    kani::assume(purpose_idx >= 1 && purpose_idx <= 9);
    let purpose = StoragePurposeId(purpose_idx);
    let class = if kani::any() {
        StorageClass::R1Single
    } else {
        StorageClass::R2Dual
    };
    let reclaimable: bool = kani::any();
    let res = StoragePurposeCap::new(purpose, class, 100, 10, reclaimable, 1);

    if purpose.requires_r1_single() && class == StorageClass::R2Dual {
        assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
    }
    if purpose.requires_r2_dual() && (class == StorageClass::R1Single || reclaimable) {
        assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
    }
    if class == StorageClass::R2Dual && reclaimable {
        assert_eq!(res, Err(KernelErrorCode::PermissionDenied));
    }
    if let Ok(cap) = res {
        let wrong_class = if cap.allowed_class == StorageClass::R1Single {
            StorageClass::R2Dual
        } else {
            StorageClass::R1Single
        };
        assert_eq!(
            cap.validate_write(wrong_class, 1, 0, Some(10)),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            cap.validate_write(cap.allowed_class, 50, 60, Some(10)),
            Err(KernelErrorCode::QuotaExceeded)
        );
    }
}

#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_storage_crc32c_abi)]
#[kani::stub(os_abi::codec::crc32c_update, stub_storage_crc32c_update)]
fn kani_storage_commit_chain_detects_misdirected_sector() {
    let fault_kind: u8 = kani::any();
    kani::assume(fault_kind < 3);
    let cut = match fault_kind {
        0 => PowerCutPoint::TornCommitLogTail,
        1 => PowerCutPoint::MisdirectedLogSlot,
        _ => PowerCutPoint::CrossPoolSectorSwap,
    };

    let mut pool: NativeStoragePool<1, 2, 2> = NativeStoragePool::new();
    assert_eq!(
        pool.attach_device(1, 10, BlockMediaProfileId::CONVENTIONAL, 100),
        Ok(())
    );
    assert_eq!(
        pool.commit_object(StorageCommitSpec {
            writer_epoch: 1,
            object_id: ObjectId(1),
            expected_version: ObjectVersion(0),
            storage_class: StorageClass::R1Single,
            content_hash: [0x11; 32],
            size_blocks: 2,
            ttl_expires_tick: 50,
            reclaimable: true,
            fdp_ruh_id: 1,
        }),
        Ok((ObjectVersion(0), ObjectVersion(1)))
    );
    assert_eq!(
        pool.commit_object_with_fault(
            StorageCommitSpec {
                writer_epoch: 1,
                object_id: ObjectId(2),
                expected_version: ObjectVersion(0),
                storage_class: StorageClass::R1Single,
                content_hash: [0x22; 32],
                size_blocks: 2,
                ttl_expires_tick: 0,
                reclaimable: false,
                fdp_ruh_id: 0,
            },
            Some(cut),
        ),
        Err(KernelErrorCode::Suspended)
    );
    assert_eq!(pool.recover_after_power_loss(), Ok(1));
    assert!(pool.get_object(ObjectId(1)).is_some());
    assert!(pool.get_object(ObjectId(2)).is_none());
    // Missing trusted clock MUST NEVER reclaim R1 objects.
    assert_eq!(pool.reclaim_expired_r1(None), Ok(0));
    assert!(pool.get_object(ObjectId(1)).is_some());
}

fn stub_unused_flag_parser(_raw: &str) -> Option<u64> {
    None
}

#[kani::proof]
#[kani::unwind(18)]
// ALLOW_REASON: This harness isolates shell-metachar and duplicate-flag rejection; duration parser is unreachable.
#[kani::stub(
    os_console::parse::command::parse_duration_secs,
    stub_unused_flag_parser
)]
// ALLOW_REASON: This harness isolates shell-metachar and duplicate-flag rejection; byte-size parser is unreachable.
#[kani::stub(os_console::parse::command::parse_byte_size, stub_unused_flag_parser)]
fn kani_console_shell_metachar_and_dup_flag_zero_dispatch() {
    const CASES: [&str; 7] = [
        "g.p |", "g.p ;", "g.p &", "g.p `", "g.p >", "g.p <", "g.p $",
    ];
    let idx: usize = kani::any();
    kani::assume(idx < CASES.len());
    let scan_err = scan_forbidden_chars(CASES[idx]);
    assert!(scan_err.is_err());
    if let Err(e) = scan_err {
        assert_eq!(e.kind, ConsoleParseErrorKind::ShellMetacharForbidden);
    }
    let mut view = CatalogProjectionView::<2, 2, 16>::new();
    let mut contract = IdlOpContract::empty();
    contract.domain_id = 4;
    contract.operation_id = 0x0401;
    let verb = b"a.b";
    contract.name[..verb.len()].copy_from_slice(verb);
    contract.name_len = verb.len() as u8;
    let mut dev_param = IdlParamSpec::empty();
    dev_param.field_id = 1;
    dev_param.prim_type = IdlPrimitiveType::U32;
    dev_param.name[0] = b'd';
    dev_param.name_len = 1;
    contract.params[0] = dev_param;
    contract.param_count = 1;
    assert!(
        view.push_contract(&contract, CatalogEntryState::ExecutableNow)
            .is_ok()
    );

    let mut wire = [0u8; 64];
    let meta = parse_idl_command("g.p |", &view, &mut wire);
    assert!(meta.is_err());
    if let Err(e) = meta {
        assert_eq!(e.kind, ConsoleParseErrorKind::ShellMetacharForbidden);
    }
    let dup = parse_idl_command("a.b --d 1 --d 2", &view, &mut wire);
    assert!(dup.is_err());
    if let Err(e) = dup {
        assert_eq!(e.kind, ConsoleParseErrorKind::DuplicateFlag);
    }
}

fn stub_ring1_leaf_96(entry_96: &[u8; 96]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut acc = 0x01u64 ^ u64::from(entry_96[0]) ^ (u64::from(entry_96[95]) << 8);
    acc = acc.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(13);
    out[0..8].copy_from_slice(&acc.to_le_bytes());
    out[8..16].copy_from_slice(&acc.rotate_left(17).to_le_bytes());
    out[16..24].copy_from_slice(&acc.rotate_left(31).to_le_bytes());
    out[24..32].copy_from_slice(&acc.rotate_left(47).to_le_bytes());
    out
}

fn stub_ring1_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let acc = (u64::from(left[0]) | (u64::from(right[0]) << 8) | (u64::from(left[31]) << 16))
        .wrapping_mul(0x517C_C1B7_2722_0A95)
        .rotate_left(11);
    out[0..8].copy_from_slice(&acc.to_le_bytes());
    out[8..16].copy_from_slice(&acc.rotate_left(19).to_le_bytes());
    out[16..24].copy_from_slice(&acc.rotate_left(29).to_le_bytes());
    out[24..32].copy_from_slice(&acc.rotate_left(43).to_le_bytes());
    out
}

#[kani::proof]
#[kani::unwind(34)]
// ALLOW_REASON: SHA-256 NIST vectors are verified independently; isolate RFC 6962 tree structural & monotonic seq proof from 64-round compression unrolling.
#[kani::stub(os_abi::crypto::sha256_rfc6962_leaf_96, stub_ring1_leaf_96)]
#[kani::stub(os_abi::crypto::sha256_rfc6962_node, stub_ring1_node)]
fn kani_ring1_audit_sealer_rfc6962_monotonic() {
    use os_abi::arch_port::ArchStub;
    use os_abi::audit::MacAuditEntry;
    use os_svc_governance::audit_seal::AuditBatchSealer;

    let mut sealer = AuditBatchSealer::new();
    let mut e1 = MacAuditEntry::default();
    e1.seq = 1;
    e1.mac = [0x11; 16];
    let mut e2 = MacAuditEntry::default();
    e2.seq = 2;
    e2.prev_mac = e1.mac;
    e2.mac = [0x22; 16];
    let res = sealer.seal_batch::<ArchStub>(&[e1, e2], None);
    assert!(res.is_ok());
    assert_eq!(sealer.merkle_size(), 2);
    assert_eq!(sealer.last_sealed_seq(), 2);

    // Non-monotonic seq or broken prev_mac fails closed with zero state mutation.
    let pre_root = sealer.merkle_root();
    let mut bad = e2;
    bad.seq = 2;
    bad.prev_mac = [0xFF; 16];
    assert_eq!(
        sealer.seal_batch::<ArchStub>(&[bad], None),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_eq!(sealer.merkle_size(), 2);
    assert_eq!(sealer.last_sealed_seq(), 2);
    assert_eq!(sealer.merkle_root(), pre_root);

    // Partial-batch failure on item 2 leaves staged frontier uncommitted.
    let mut e3 = MacAuditEntry::default();
    e3.seq = 3;
    e3.prev_mac = e2.mac;
    e3.mac = [0x33; 16];
    let mut e4_bad = MacAuditEntry::default();
    e4_bad.seq = 4;
    e4_bad.prev_mac = [0xEE; 16];
    assert_eq!(
        sealer.seal_batch::<ArchStub>(&[e3, e4_bad], None),
        Err(KernelErrorCode::InternalCorruption)
    );
    assert_eq!(sealer.merkle_size(), 2);
    assert_eq!(sealer.last_sealed_seq(), 2);
    assert_eq!(sealer.merkle_root(), pre_root);
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_procmgr_dag_acyclic_and_circuit_fsm() {
    use os_abi::constants::{SVC_CIRCUIT_CLOSED, SVC_CIRCUIT_HALF_OPEN, SVC_CIRCUIT_OPEN};
    use os_abi::state_machine::CIRCUIT_FSM;
    use os_svc_procmgr::BitDependencyDag;

    let mut dag = BitDependencyDag::<4>::new();
    assert!(dag.set_node(0, 0).is_ok());
    assert!(dag.set_node(1, 1 << 0).is_ok());
    assert!(dag.set_node(2, 1 << 1).is_ok());
    // Closing a cycle 0 -> 2 -> 1 -> 0 MUST fail closed and preserve acyclicity.
    assert!(dag.set_node(0, 1 << 2).is_err());
    assert!(!dag.has_cycle());

    let from: u8 = kani::any();
    let to: u8 = kani::any();
    kani::assume(from < 3 && to < 3);
    if from == SVC_CIRCUIT_CLOSED && to == SVC_CIRCUIT_HALF_OPEN {
        assert!(!CIRCUIT_FSM.can_transition(from, to));
    }
    if from == SVC_CIRCUIT_OPEN && to == SVC_CIRCUIT_CLOSED {
        assert!(!CIRCUIT_FSM.can_transition(from, to));
    }
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_storage_crc32c_abi)]
// ALLOW_REASON: O(1) deterministic CRC32C word-slice stub isolates match-specificity and DEVICE_FSM invariants; real Castagnoli CRC32C is verified by unit + golden vectors.
#[kani::stub(
    os_abi::codec::Crc32cHasher::write_u32_words,
    crate::stub_hasher_write_u32_words
)]
fn kani_devmgr_match_specificity_and_device_fsm() {
    use os_abi::constants::{
        BUS_KIND_PCIE_ECAM, DRV_CLASS_BLOCK, PCI_SPEC_CLASS_MASS_STORAGE, SVC_DEV_STATE_DISCOVERED,
        SVC_DEV_STATE_ONLINE, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_DEVICE, SVC_MATCH_VENDOR,
    };
    use os_abi::device_abi::{DeviceDesc, DriverMatchRule};
    use os_abi::state_machine::DEVICE_FSM;
    use os_svc_devmgr::DriverMatchTable;

    // Discovered -> Online bypass MUST be rejected by DEVICE_FSM.
    assert!(!DEVICE_FSM.can_transition(SVC_DEV_STATE_DISCOVERED, SVC_DEV_STATE_ONLINE));

    let vid: u16 = kani::any();
    let did: u16 = kani::any();
    kani::assume(vid != 0 && did != 0);

    let dev = DeviceDesc {
        device_uid: 1,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: vid,
        device_id: did,
        class_code: PCI_SPEC_CLASS_MASS_STORAGE,
        ..DeviceDesc::default()
    }
    .seal();
    let r_class = DriverMatchRule {
        rule_id: 1,
        class_id: DRV_CLASS_BLOCK,
        bus_kind: BUS_KIND_PCIE_ECAM,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
        class_code: PCI_SPEC_CLASS_MASS_STORAGE,
        driver_image_hash_prefix: 1,
        priority: 200,
        ..DriverMatchRule::default()
    }
    .seal();
    let r_exact = DriverMatchRule {
        rule_id: 2,
        class_id: DRV_CLASS_BLOCK,
        bus_kind: BUS_KIND_PCIE_ECAM,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
        vendor_id: vid,
        device_id: did,
        driver_image_hash_prefix: 2,
        priority: 10,
        ..DriverMatchRule::default()
    }
    .seal();

    let mut t1 = DriverMatchTable::<4>::new();
    assert!(t1.register_rule(r_class).is_ok());
    assert!(t1.register_rule(r_exact).is_ok());
    let mut t2 = DriverMatchTable::<4>::new();
    assert!(t2.register_rule(r_exact).is_ok());
    assert!(t2.register_rule(r_class).is_ok());

    let m1 = t1.match_device(&dev);
    let m2 = t2.match_device(&dev);
    assert!(m1.is_some() && m1 == m2);
    assert_eq!(m1.map(|m| m.rule.rule_id), Some(2));
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_driver_loop_fsm_quiesce_and_revocation_fail_closed() {
    use os_abi::device_abi::DriverClassId;
    use os_abi::driver_loop::{
        DriverControlCmd, DriverDomainLoop, DriverHostHealth, DriverHostPort, DriverLoopState,
        DriverTickBudget,
    };
    use os_abi::procmgr_abi::HeartbeatFrame;

    struct DummyHost {
        cmd: DriverControlCmd,
        submitted: usize,
        in_flight: u16,
    }
    impl DriverHostPort for DummyHost {
        fn driver_class_id(&self) -> DriverClassId {
            DriverClassId::BLOCK
        }
        fn poll_control(&mut self) -> DriverControlCmd {
            let c = self.cmd;
            self.cmd = DriverControlCmd::None;
            c
        }
        fn intake_and_submit(&mut self, max_sqes: usize, _: u32) -> Result<usize, KernelErrorCode> {
            self.submitted += max_sqes;
            Ok(max_sqes)
        }
        fn harvest_completions(&mut self, _: u64) -> Result<usize, KernelErrorCode> {
            self.in_flight = 0;
            Ok(0)
        }
        fn in_flight_count(&self) -> u16 {
            self.in_flight
        }
        fn abort_and_quarantine(&mut self, _: u16) {
            self.in_flight = 0;
        }
        fn emit_heartbeat(&mut self, _: HeartbeatFrame) {}
        fn health_snapshot(&self) -> DriverHostHealth {
            DriverHostHealth {
                class_id: DriverClassId::BLOCK,
                in_flight: self.in_flight,
                irq_armed: self.in_flight == 0,
                quarantined: false,
                completed_total: 0,
            }
        }
    }

    let mut lp = DriverDomainLoop::new(5, 1, DriverTickBudget::default());
    assert!(lp.arm_and_start().is_ok());
    let mut host = DummyHost {
        cmd: DriverControlCmd::EpochRevoke { new_epoch: 2 },
        submitted: 0,
        in_flight: 1,
    };
    let r = lp.step_tick(&mut host, 1);
    assert!(r.is_ok());
    // Once EpochRevoke triggers Quiescing, ZERO new SQEs may ever be submitted!
    assert_eq!(host.submitted, 0);
    assert_eq!(lp.state(), DriverLoopState::Stopped);
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_dma_window_table_non_overlap_and_bounds() {
    use os_abi::passthrough_abi::DmaWindowTable;

    let p1: u64 = kani::any();
    let p2: u64 = kani::any();
    let writable1: bool = kani::any();
    let req_off: u64 = kani::any();
    let req_len: u64 = kani::any();
    let need_write: bool = kani::any();
    kani::assume(p1 >= 1 && p1 <= 8 && p2 >= 1 && p2 <= 8);
    kani::assume(req_off <= 32768 && req_len <= 16384);

    let iova1 = p1 * 4096;
    let iova2 = p2 * 4096;
    let mut tbl = DmaWindowTable::<4>::new();
    assert!(tbl.grant(iova1, 8192, writable1).is_ok());

    let g2 = tbl.grant(iova2, 4096, true);
    let overlaps = iova2 < iova1 + 8192 && iova1 < iova2 + 4096;
    if overlaps {
        assert_eq!(g2, Err(KernelErrorCode::ProviderConflict));
    } else {
        assert!(g2.is_ok());
    }

    let req_iova = iova1.saturating_add(req_off);
    let ok = tbl.is_authorized(req_iova, req_len, need_write);
    let in_w1 = req_len > 0 && req_off + req_len <= 8192 && (!need_write || writable1);
    let in_w2 = !overlaps
        && req_len > 0
        && req_iova >= iova2
        && req_iova.saturating_add(req_len) <= iova2 + 4096;
    assert_eq!(ok, in_w1 || in_w2);
}

#[kani::proof]
#[kani::unwind(12)]
fn kani_fixed_driver_ring_wraparound_conservation() {
    use os_abi::fixed_ring::FixedRing;

    let mut ring = FixedRing::<u32, 4>::new_filled(0);
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let c: u32 = kani::any();
    let d: u32 = kani::any();
    let e: u32 = kani::any();

    assert!(ring.push(a).is_ok());
    assert!(ring.push(b).is_ok());
    assert_eq!(ring.pop(), Some(a));
    assert!(ring.push(c).is_ok());
    assert!(ring.push(d).is_ok());
    assert!(ring.push(e).is_ok());
    // Ring is full (4/4) after wraparound -> further push MUST fail with BackpressureFull.
    assert_eq!(ring.len(), 4);
    assert_eq!(ring.push(99), Err(KernelErrorCode::BackpressureFull));
    assert_eq!(ring.pop(), Some(b));
    assert_eq!(ring.pop(), Some(c));
    assert_eq!(ring.pop(), Some(d));
    assert_eq!(ring.pop(), Some(e));
    assert!(ring.is_empty());
}

#[kani::proof]
#[kani::unwind(12)]
#[kani::stub(os_abi::codec::crc32c_abi, stub_storage_crc32c_abi)]
// ALLOW_REASON: O(1) deterministic CRC32C word-slice stub isolates sorted matcher vs exact LUT equivalence invariants; real Castagnoli CRC32C is verified by unit + golden vectors.
#[kani::stub(
    os_abi::codec::Crc32cHasher::write_u32_words,
    crate::stub_hasher_write_u32_words
)]
fn kani_devmgr_sorted_matcher_and_exact_lut_equivalence() {
    use os_abi::constants::{
        BUS_KIND_PCIE_ECAM, DRV_CLASS_BLOCK, PCI_SPEC_CLASS_MASS_STORAGE,
        SVC_DEV_FLAG_ACS_ISOLATED, SVC_MATCH_BUS, SVC_MATCH_CLASS, SVC_MATCH_DEVICE,
        SVC_MATCH_REQUIRE_ACS, SVC_MATCH_VENDOR,
    };
    use os_abi::device_abi::{DeviceDesc, DriverMatchRule};
    use os_svc_devmgr::DriverMatchTable;

    let vid: u16 = kani::any();
    let did: u16 = kani::any();
    let has_acs: bool = kani::any();
    let p1: u16 = kani::any();
    let p2: u16 = kani::any();
    let p3: u16 = kani::any();
    kani::assume(vid >= 1 && vid <= 4 && did >= 1 && did <= 4);
    kani::assume(p1 <= 200 && p2 <= 200 && p3 <= 200);

    let r1 = DriverMatchRule {
        rule_id: 1,
        class_id: DRV_CLASS_BLOCK,
        bus_kind: BUS_KIND_PCIE_ECAM,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE | SVC_MATCH_REQUIRE_ACS,
        vendor_id: 1,
        device_id: 2,
        driver_image_hash_prefix: 1,
        priority: p1,
        ..DriverMatchRule::empty()
    }
    .seal();
    let r2 = DriverMatchRule {
        rule_id: 2,
        class_id: DRV_CLASS_BLOCK,
        bus_kind: BUS_KIND_PCIE_ECAM,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_VENDOR | SVC_MATCH_DEVICE,
        vendor_id: 1,
        device_id: 2,
        driver_image_hash_prefix: 2,
        priority: p2,
        ..DriverMatchRule::empty()
    }
    .seal();
    let r3 = DriverMatchRule {
        rule_id: 3,
        class_id: DRV_CLASS_BLOCK,
        bus_kind: BUS_KIND_PCIE_ECAM,
        match_mask: SVC_MATCH_BUS | SVC_MATCH_CLASS,
        class_code: PCI_SPEC_CLASS_MASS_STORAGE,
        driver_image_hash_prefix: 3,
        priority: p3,
        ..DriverMatchRule::empty()
    }
    .seal();

    let mut tbl = DriverMatchTable::<4>::new();
    assert!(tbl.register_rule(r3).is_ok());
    assert!(tbl.register_rule(r1).is_ok());
    assert!(tbl.register_rule(r2).is_ok());

    let dev = DeviceDesc {
        device_uid: 1,
        bus_kind: BUS_KIND_PCIE_ECAM,
        vendor_id: vid,
        device_id: did,
        class_code: PCI_SPEC_CLASS_MASS_STORAGE,
        flags: if has_acs {
            SVC_DEV_FLAG_ACS_ISOLATED
        } else {
            0
        },
        ..DeviceDesc::empty()
    }
    .seal();

    // Independent reference specification over all 3 rules.
    let mut ref_best: Option<(u32, u32)> = None;
    for r in [r1, r2, r3] {
        let bus_ok = r.bus_kind == dev.bus_kind;
        let vid_ok = (r.match_mask & SVC_MATCH_VENDOR) == 0 || r.vendor_id == dev.vendor_id;
        let did_ok = (r.match_mask & SVC_MATCH_DEVICE) == 0 || r.device_id == dev.device_id;
        let cls_ok = (r.match_mask & SVC_MATCH_CLASS) == 0 || r.class_code == dev.class_code;
        let acs_ok = (r.match_mask & SVC_MATCH_REQUIRE_ACS) == 0 || has_acs;
        if !(bus_ok && vid_ok && did_ok && cls_ok && acs_ok) {
            continue;
        }
        let mut score = u32::from(r.priority & 0xFF);
        if (r.match_mask & (SVC_MATCH_VENDOR | SVC_MATCH_DEVICE))
            == (SVC_MATCH_VENDOR | SVC_MATCH_DEVICE)
        {
            score |= 1 << 16;
        }
        if (r.match_mask & SVC_MATCH_CLASS) != 0 {
            score |= 4 << 8;
        }
        if (r.match_mask & SVC_MATCH_VENDOR) != 0 {
            score |= 1 << 11;
        }
        if ref_best.is_none_or(|(bs, bid)| score > bs || (score == bs && r.rule_id < bid)) {
            ref_best = Some((score, r.rule_id));
        }
    }
    assert_eq!(
        tbl.match_device(&dev).map(|m| m.rule.rule_id),
        ref_best.map(|(_, id)| id)
    );
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_fw_platform_driver_loop_fail_closed() {
    use os_abi::driver_loop::{
        DriverControlCmd, DriverDomainLoop, DriverLoopState, DriverTickBudget,
    };
    use os_drv_platform::{FirmwarePlatformReq, PlatformDriverHost, PlatformOpId};

    let trigger_unplug: bool = kani::any();
    let mut host = PlatformDriverHost::<4>::new(85_000, 4096);
    let mut lp = DriverDomainLoop::new(1001, 1, DriverTickBudget::default());
    assert!(lp.arm_and_start().is_ok());
    assert!(
        host.enqueue_req(FirmwarePlatformReq {
            revocation_epoch: 1,
            op: PlatformOpId::READ_THERMAL_TELEMETRY,
            sample_value: 90_000,
            payload_bytes: 0,
        })
        .is_ok()
    );
    if trigger_unplug {
        host.push_control(DriverControlCmd::HotUnplug);
        let r = lp.step_tick(&mut host, 1);
        assert!(r.is_ok());
        assert_eq!(lp.state(), DriverLoopState::Stopped);
        assert!(host.is_quarantined());
        assert_eq!(host.telemetry_reads(), 0);
        assert_eq!(
            host.enqueue_req(FirmwarePlatformReq {
                revocation_epoch: 1,
                op: PlatformOpId::READ_SMBIOS_INVENTORY,
                sample_value: 0,
                payload_bytes: 0,
            }),
            Err(KernelErrorCode::PermissionDenied)
        );
    } else {
        host.push_control(DriverControlCmd::EpochRevoke { new_epoch: 2 });
        let r = lp.step_tick(&mut host, 1);
        assert!(r.is_ok());
        assert_eq!(lp.state(), DriverLoopState::Stopped);
        assert_eq!(host.telemetry_reads(), 0);
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_io_request_single_completer_and_reclaim_safety() {
    use os_abi::block_abi::IoRequestPhase;
    use os_drv_block::IoRequestTable;

    let cancel_race: bool = kani::any();
    let mut tbl = IoRequestTable::<2>::new();
    let Ok(slot) = tbl.create(16, 1, 0x1000_0000, true, true) else {
        return;
    };
    assert_eq!(
        tbl.transition(slot, IoRequestPhase::Validated),
        Ok(IoRequestPhase::Validated)
    );
    assert_eq!(
        tbl.transition(slot, IoRequestPhase::Queued),
        Ok(IoRequestPhase::Queued)
    );
    assert_eq!(
        tbl.transition(slot, IoRequestPhase::Prepared),
        Ok(IoRequestPhase::Prepared)
    );
    assert_eq!(
        tbl.transition(slot, IoRequestPhase::InFlight),
        Ok(IoRequestPhase::InFlight)
    );
    // Reclaiming DMA slot while InFlight MUST fail closed!
    assert_eq!(
        tbl.reclaim_terminal(slot),
        Err(KernelErrorCode::InvalidRequest)
    );

    if cancel_race {
        assert_eq!(
            tbl.request_cancel(slot),
            Ok(IoRequestPhase::CancelRequested)
        );
        // Hardware completion wins single-completer race over CancelRequested; late Cancelled fails!
        assert_eq!(tbl.complete_hardware(slot), Ok(()));
        assert_eq!(
            tbl.transition(slot, IoRequestPhase::Cancelled),
            Err(KernelErrorCode::InvalidRequest)
        );
    } else {
        assert_eq!(tbl.complete_hardware(slot), Ok(()));
        // Late cancel after hardware completion MUST fail closed and never double-complete!
        assert_eq!(
            tbl.request_cancel(slot),
            Err(KernelErrorCode::InvalidRequest)
        );
    }
    assert_eq!(tbl.stats(), (1, 0, 0));
    assert_eq!(tbl.reclaim_terminal(slot), Ok(IoRequestPhase::Completed));
    assert_eq!(tbl.active_count(), 0);
}
