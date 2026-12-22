//! Lossless Ring 1 bridge between `maint_data_core::ObjectMetaV1` and `os_abi::ZnsObjectZoneHint`.
//!
//! Relocates storage placement translation strictly into CPL3 Ring 1 so host `maint-data-core`
//! maintains zero dependency on any `os-*` crate.

use maint_data_core::{ObjectMetaV1, ObjectMutability, ReplicaTier, ZnsPlacementHint};
use os_abi::codec::crc32c_abi;
use os_abi::constants::{ABI_NVME_FDP_MAGIC, ABI_VERSION};
use os_abi::error::KernelErrorCode;
use os_abi::nvme::ZnsObjectZoneHint;

/// Convert a validated `ObjectMetaV1` into a CRC32C-sealed 32-byte Ring 0 `ZnsObjectZoneHint`.
pub fn object_meta_to_zns_hint(
    meta: &ObjectMetaV1,
    zone_hint: u32,
) -> Result<ZnsObjectZoneHint, KernelErrorCode> {
    if !meta.is_valid() || meta.placement.placement_handle > 0x0FFF {
        return Err(KernelErrorCode::InvalidField);
    }
    let object_id_hash_prefix = u64::from_le_bytes([
        meta.blake3_oid[0],
        meta.blake3_oid[1],
        meta.blake3_oid[2],
        meta.blake3_oid[3],
        meta.blake3_oid[4],
        meta.blake3_oid[5],
        meta.blake3_oid[6],
        meta.blake3_oid[7],
    ]);
    let mut hint = ZnsObjectZoneHint {
        magic: ABI_NVME_FDP_MAGIC,
        abi_version: ABI_VERSION,
        mutability: meta.placement.mutability.as_u8(),
        replica_tier: meta.placement.replica_tier.as_u8(),
        object_id_hash_prefix,
        zone_hint,
        placement_handle: meta.placement.placement_handle,
        flags: 0,
        crc32c: 0,
        reserved0: 0,
    };
    let wire = hint.to_le_bytes();
    hint.crc32c = crc32c_abi(&wire[..24]);
    hint.validate()?;
    Ok(hint)
}

/// Extract a validated `ZnsPlacementHint` from a Ring 0 `ZnsObjectZoneHint` and apply it
/// to an existing `ObjectMetaV1` only when the 64-bit OID prefix matches.
pub fn apply_zns_hint_to_meta(
    meta: &mut ObjectMetaV1,
    hint: &ZnsObjectZoneHint,
) -> Result<u32, KernelErrorCode> {
    hint.validate()?;
    let expected_prefix = u64::from_le_bytes([
        meta.blake3_oid[0],
        meta.blake3_oid[1],
        meta.blake3_oid[2],
        meta.blake3_oid[3],
        meta.blake3_oid[4],
        meta.blake3_oid[5],
        meta.blake3_oid[6],
        meta.blake3_oid[7],
    ]);
    if hint.object_id_hash_prefix != expected_prefix {
        return Err(KernelErrorCode::IdentityMismatch);
    }
    let mutability =
        ObjectMutability::from_u8(hint.mutability).ok_or(KernelErrorCode::InvalidField)?;
    let replica_tier =
        ReplicaTier::from_u8(hint.replica_tier).ok_or(KernelErrorCode::InvalidField)?;
    meta.placement = ZnsPlacementHint {
        placement_handle: hint.placement_handle,
        replica_tier,
        mutability,
    };
    Ok(hint.zone_hint)
}

/// Verify lossless consistency between `ObjectMetaV1` and a Ring 0 `ZnsObjectZoneHint`.
pub fn verify_meta_hint_consistency(
    meta: &ObjectMetaV1,
    hint: &ZnsObjectZoneHint,
) -> Result<(), KernelErrorCode> {
    let rebuilt = object_meta_to_zns_hint(meta, hint.zone_hint)?;
    if rebuilt == *hint {
        Ok(())
    } else {
        Err(KernelErrorCode::IdentityMismatch)
    }
}
