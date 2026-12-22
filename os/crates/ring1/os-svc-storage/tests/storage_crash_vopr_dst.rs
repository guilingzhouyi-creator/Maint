//! 200-seed CrashMonkey/VOPR deterministic storage simulation test for Ring 1
//! `NativeStoragePool`, `StoragePurposeCap`, chained commit-log crash recovery,
//! ZNS zone reset safety, and trusted-clock R1 TTL reclamation.

use os_abi::error::KernelErrorCode;
use os_abi::native_bus::{ObjectId, ObjectVersion};
use os_svc_storage::storage_contract::{StoragePurposeCap, StoragePurposeId};
use os_svc_storage::storage_pool::{
    BlockMediaProfileId, NativeStoragePool, PowerCutPoint, StorageClass, StorageCommitSpec,
};
use os_svc_storage::storage_views::{
    STORAGE_CAP_CONTENT_WRITE, StorageControlBus, StorageWriteSpec,
};

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

#[test]
fn storage_crashmonkey_vopr_200_seeds() {
    let cache_cap = StoragePurposeCap::cache_cap(500, 50);
    let ledger_cap = StoragePurposeCap::ledger_cap(500);

    // Contract anti-misclassification checks before simulation loop.
    assert_eq!(
        StoragePurposeCap::new(
            StoragePurposeId::CACHE,
            StorageClass::R2Dual,
            100,
            10,
            true,
            1
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        StoragePurposeCap::new(
            StoragePurposeId::LEDGER,
            StorageClass::R1Single,
            100,
            0,
            false,
            8
        ),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        StoragePurposeCap::new(
            StoragePurposeId::STATE,
            StorageClass::R2Dual,
            100,
            0,
            true,
            3
        ),
        Err(KernelErrorCode::PermissionDenied)
    );

    // Under Miri's interpreter, bound to 16 seeds so the 25m CI budget has >3m headroom while
    // retaining full Tree-Borrows UB coverage; native cargo test runs all 200 seeds.
    const VOPR_SEEDS: u64 = if cfg!(miri) { 16 } else { 200 };
    for seed in 1u64..=VOPR_SEEDS {
        let mut rng = XorShift64::new(seed);
        let mut pool: NativeStoragePool<4, 16, 48> =
            NativeStoragePool::with_pool_uuid(0xABCD_0000_0000_0000 | seed);
        assert_eq!(
            pool.attach_device(1, 10, BlockMediaProfileId::FDP_HINTED, 1000),
            Ok(())
        );
        assert_eq!(
            pool.attach_device(2, 20, BlockMediaProfileId::CONVENTIONAL, 1000),
            Ok(())
        );
        assert_eq!(
            pool.attach_device(3, 30, BlockMediaProfileId::ZNS_ZONE, 256),
            Ok(())
        );

        // Misclassified write via StorageControlBus MUST fail closed.
        assert_eq!(
            StorageControlBus::file_write_with_purpose_cap(
                &mut pool,
                STORAGE_CAP_CONTENT_WRITE,
                &cache_cap,
                0,
                Some(100),
                StorageWriteSpec {
                    writer_epoch: 1,
                    object_id: ObjectId(1),
                    expected_version: ObjectVersion(0),
                    storage_class: StorageClass::R2Dual,
                    content_hash: [0x11; 32],
                    size_blocks: 4,
                },
            ),
            Err(KernelErrorCode::PermissionDenied)
        );
        assert_eq!(
            StorageControlBus::file_write_with_purpose_cap(
                &mut pool,
                STORAGE_CAP_CONTENT_WRITE,
                &ledger_cap,
                0,
                Some(100),
                StorageWriteSpec {
                    writer_epoch: 1,
                    object_id: ObjectId(2),
                    expected_version: ObjectVersion(0),
                    storage_class: StorageClass::R1Single,
                    content_hash: [0x22; 32],
                    size_blocks: 4,
                },
            ),
            Err(KernelErrorCode::PermissionDenied)
        );

        let mut now_tick = 100u64;
        let mut cache_used = 0u64;
        let mut ledger_used = 0u64;
        let mut committed_ledger_ids = [0u128; 8];
        let mut committed_ledger_len = 0usize;

        for step in 0..24u64 {
            now_tick += (rng.next() % 15) + 1;
            let op = rng.next() % 7;
            let epoch = pool.writer_epoch();
            match op {
                0 => {
                    // Valid R1 Cache write through StorageControlBus with TTL.
                    let oid = ObjectId(100 + u128::from(rng.next() % 4));
                    let expected = pool
                        .get_object(oid)
                        .map(|o| o.version)
                        .unwrap_or(ObjectVersion(0));
                    let sz = (rng.next() % 8) + 1;
                    let res = StorageControlBus::file_write_with_purpose_cap(
                        &mut pool,
                        STORAGE_CAP_CONTENT_WRITE,
                        &cache_cap,
                        cache_used,
                        Some(now_tick),
                        StorageWriteSpec {
                            writer_epoch: epoch,
                            object_id: oid,
                            expected_version: expected,
                            storage_class: StorageClass::R1Single,
                            content_hash: [step as u8; 32],
                            size_blocks: sz,
                        },
                    );
                    if res.is_ok() {
                        cache_used = cache_used.saturating_add(sz);
                    }
                }
                1 => {
                    // Valid R2 Ledger write through StorageControlBus (never reclaimable).
                    let oid = ObjectId(200 + u128::from(rng.next() % 4));
                    let expected = pool
                        .get_object(oid)
                        .map(|o| o.version)
                        .unwrap_or(ObjectVersion(0));
                    let sz = (rng.next() % 4) + 1;
                    let res = StorageControlBus::file_write_with_purpose_cap(
                        &mut pool,
                        STORAGE_CAP_CONTENT_WRITE,
                        &ledger_cap,
                        ledger_used,
                        Some(now_tick),
                        StorageWriteSpec {
                            writer_epoch: epoch,
                            object_id: oid,
                            expected_version: expected,
                            storage_class: StorageClass::R2Dual,
                            content_hash: [0xAA ^ (step as u8); 32],
                            size_blocks: sz,
                        },
                    );
                    if res.is_ok() {
                        ledger_used = ledger_used.saturating_add(sz);
                        if !committed_ledger_ids[..committed_ledger_len].contains(&oid.0)
                            && committed_ledger_len < committed_ledger_ids.len()
                        {
                            committed_ledger_ids[committed_ledger_len] = oid.0;
                            committed_ledger_len += 1;
                        }
                    }
                }
                2 => {
                    // Inject power cut / torn tail / misdirected slot / cross-pool sector swap,
                    // then run deterministic recovery TWICE to verify idempotency.
                    let cut = match rng.next() % 6 {
                        0 => PowerCutPoint::BeforeDataWrite,
                        1 => PowerCutPoint::AfterDataBeforeCommitLog,
                        2 => PowerCutPoint::TornCommitLogTail,
                        3 => PowerCutPoint::AfterCommitLogBeforeMetadata,
                        4 => PowerCutPoint::MisdirectedLogSlot,
                        _ => PowerCutPoint::CrossPoolSectorSwap,
                    };
                    let oid = ObjectId(300 + u128::from(step));
                    let prev_present = pool.get_object(oid).is_some();
                    let _ = pool.commit_object_with_fault(
                        StorageCommitSpec {
                            writer_epoch: epoch,
                            object_id: oid,
                            expected_version: ObjectVersion(0),
                            storage_class: StorageClass::R1Single,
                            content_hash: [0x55; 32],
                            size_blocks: 2,
                            ttl_expires_tick: 0,
                            reclaimable: false,
                            fdp_ruh_id: 0,
                        },
                        Some(cut),
                    );
                    let r1 = pool.recover_after_power_loss();
                    assert!(r1.is_ok());
                    let r2 = pool.recover_after_power_loss();
                    assert_eq!(r1, r2, "recovery must be idempotent (seed={seed})");
                    match cut {
                        PowerCutPoint::AfterCommitLogBeforeMetadata => {
                            assert!(pool.get_object(oid).is_some());
                        }
                        PowerCutPoint::TornCommitLogTail
                        | PowerCutPoint::MisdirectedLogSlot
                        | PowerCutPoint::CrossPoolSectorSwap
                        | PowerCutPoint::BeforeDataWrite
                        | PowerCutPoint::AfterDataBeforeCommitLog => {
                            assert_eq!(pool.get_object(oid).is_some(), prev_present);
                        }
                    }
                }
                3 => {
                    // Stale writer fencing.
                    let old_epoch = epoch;
                    assert!(pool.fence_writer_epoch().is_ok());
                    assert_eq!(
                        pool.commit_object_version(
                            old_epoch,
                            ObjectId(999),
                            ObjectVersion(0),
                            StorageClass::R1Single,
                            [0x77; 32],
                            1,
                        ),
                        Err(KernelErrorCode::StalePolicyEpoch)
                    );
                }
                4 => {
                    // Offline & reconnect disk 2 with delta resync.
                    assert_eq!(pool.offline_device(2), Ok(()));
                    let rep = pool.reconnect_device(2, 1);
                    assert!(rep.is_ok());
                }
                5 => {
                    // Trusted-clock R1 reclamation: None ALWAYS reclaims 0; Some NEVER touches R2.
                    assert_eq!(pool.reclaim_expired_r1(None), Ok(0));
                    let _ = pool.reclaim_expired_r1(Some(now_tick + 200));
                    for &lid in &committed_ledger_ids[..committed_ledger_len] {
                        assert!(
                            pool.get_object(ObjectId(lid)).is_some(),
                            "R2 Ledger object must never be reclaimed (seed={seed})"
                        );
                    }
                }
                _ => {
                    // ZNS append & reset safety.
                    let _ = pool.write_device_extent(3, 0, 4, None);
                    // Random non-append offset must fail.
                    assert_eq!(
                        pool.write_device_extent(3, 99, 4, None),
                        Err(KernelErrorCode::InvalidRequest)
                    );
                    let _ = pool.reset_zns_zone(3);
                }
            }

            // Global invariant check: every live R2Dual object spans two distinct devices/domains.
            for &lid in &committed_ledger_ids[..committed_ledger_len] {
                if let Some(obj) = pool.get_object(ObjectId(lid)) {
                    assert_eq!(obj.storage_class, StorageClass::R2Dual);
                    assert_ne!(obj.primary_device, 0);
                    assert_ne!(obj.replica_device, 0);
                    assert_ne!(obj.primary_device, obj.replica_device);
                }
            }
        }
    }
}
