//! Wave W5 tests for whitelisted host `maint-primitives` / `maint-data-core` reuse
//! behind `feature = "alloc-bridge"` (`BinaryFuse8`, `EytzingerIndex`, `MFR1` WAL, `CoreUpcasterChain`).

#![cfg(feature = "alloc-bridge")]

use maint_data_core::framing::FrameStopReason;
use maint_data_core::upcast::{CoreFnUpcaster, VersionedEnvelope};
use os_abi::native_bus::ObjectId;
use os_svc_storage::{
    ExtentEytzingerMap, MappedExtent, Mfr1WalCodec, OidFuseFilter, StorageSchemaUpcaster,
};
use serde_json::json;

#[test]
fn w5_storage_binary_fuse_eytzinger_mfr1_wal_and_upcaster_contracts() {
    // 1. BinaryFuse8 zero false negatives.
    let oids: Vec<ObjectId> = (1u128..=128)
        .map(|i| ObjectId((i << 64) | (i * 17)))
        .collect();
    let fuse = OidFuseFilter::build(&oids).ok();
    assert!(fuse.is_some());
    if let Some(f) = fuse {
        for &id in &oids {
            assert!(f.may_contain(id));
        }
        let mut fp = 0usize;
        for probe in 100_000u128..101_000 {
            if f.may_contain(ObjectId(probe)) {
                fp += 1;
            }
        }
        assert!(fp < 20, "unexpectedly high BinaryFuse8 FP count: {fp}");
        assert!(f.heap_bytes() > 0);
    }
    let empty = OidFuseFilter::build(&[]).ok();
    assert!(empty.is_some_and(|f| !f.may_contain(ObjectId(1))));

    // 2. EytzingerIndex branchless exact & covering lookup.
    let map = ExtentEytzingerMap::from_extents(vec![
        MappedExtent {
            start_lba: 100,
            block_count: 16,
            device_id: 2,
            extent_slot: 5,
        },
        MappedExtent {
            start_lba: 0,
            block_count: 8,
            device_id: 1,
            extent_slot: 0,
        },
        MappedExtent {
            start_lba: 32,
            block_count: 4,
            device_id: 1,
            extent_slot: 1,
        },
    ]);
    assert_eq!(map.len(), 3);
    assert_eq!(map.get_exact(32).map(|e| e.extent_slot), Some(1));
    assert_eq!(map.get_exact(33), None);
    assert_eq!(map.find_covering(7).map(|e| e.device_id), Some(1));
    assert_eq!(map.find_covering(8), None);
    assert_eq!(map.find_covering(115).map(|e| e.extent_slot), Some(5));
    assert_eq!(map.find_covering(116), None);

    // 3. MFR1 framing + torn-tail & CRC corruption recovery.
    let mut wal = Vec::new();
    assert!(Mfr1WalCodec::append_frame(&mut wal, 1, 0, b"rec-alpha").is_ok());
    assert!(Mfr1WalCodec::append_frame(&mut wal, 1, 0, b"rec-beta").is_ok());
    let intact_len = wal.len();
    assert!(Mfr1WalCodec::append_frame(&mut wal, 1, 0, b"rec-torn-tail").is_ok());
    wal.truncate(wal.len() - 5);

    let rec = Mfr1WalCodec::recover_all(&wal);
    assert_eq!(rec.records.len(), 2);
    assert_eq!(rec.records[0].payload, b"rec-alpha");
    assert_eq!(rec.records[1].payload, b"rec-beta");
    assert_eq!(rec.valid_prefix_bytes, intact_len);
    assert_eq!(rec.stop_reason, Some(FrameStopReason::TornPayload));

    // Flip a byte in a full trailing record -> CRC mismatch stops safely at prefix.
    wal.truncate(intact_len);
    assert!(Mfr1WalCodec::append_frame(&mut wal, 1, 0, b"rec-gamma").is_ok());
    if let Some(last) = wal.last_mut() {
        *last ^= 0xFF;
    }
    let mut scanned = 0usize;
    let sum = Mfr1WalCodec::scan_recovering(&wal, |_| scanned += 1);
    assert_eq!(scanned, 2);
    assert_eq!(sum.stop_reason, Some(FrameStopReason::CrcMismatch));

    // 4. CoreUpcasterChain version migration (v1 -> v2).
    let mut up = StorageSchemaUpcaster::new();
    assert!(
        up.register(CoreFnUpcaster::new("storage.meta", 1, 2, |mut v| {
            if let Some(obj) = v.as_object_mut() {
                obj.insert("tier".to_owned(), json!("R2Dual"));
            }
            Ok(v)
        }))
        .is_ok()
    );
    let env = VersionedEnvelope::new(1, "storage.meta", json!({"oid": 7}));
    let out = up.upcast_to(env, 2).ok();
    assert_eq!(out.as_ref().map(|o| o.steps_applied), Some(1));
    assert_eq!(
        out.as_ref().and_then(|o| o.envelope.payload.get("tier")),
        Some(&json!("R2Dual"))
    );
}
