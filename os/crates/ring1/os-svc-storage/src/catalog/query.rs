//! Live Disk & Storage Pool Query Service (`DiskStorageQueryService`, `#![no_std]`, zero unsafe).
//!
//! Exports live non-hardcoded `IdlResultTable` views for `disk.list`, `storage.pool.inspect`,
//! and 72-hour storage growth attribution (`storage.growth`).

use os_abi::constants::ABI_PAGE_BYTES;
use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};

use crate::pool::asymmetric_pool::NativeStoragePool;
use crate::pool::types::{BlockMediaProfileId, PhysicalDevice, PoolCapacitySummary};

/// Structured storage growth attribution record for time-window auditing (`storage.growth`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageGrowthAttributionEntry {
    pub owner_domain_id: u32,
    pub purpose_label: &'static str,
    pub added_bytes: u64,
    pub freed_bytes: u64,
    pub retained_ref_bytes: u64,
    pub attributed: bool,
}

/// Stateless query service projecting live `NativeStoragePool` state into `IdlResultTable`.
pub struct DiskStorageQueryService;

impl DiskStorageQueryService {
    #[must_use]
    pub const fn media_label(kind: BlockMediaProfileId) -> &'static str {
        match kind {
            BlockMediaProfileId::CONVENTIONAL => "CONV-BLK",
            BlockMediaProfileId::ZNS_ZONE => "NVME-ZNS",
            BlockMediaProfileId::FDP_HINTED => "NVME-FDP",
            _ => "EXT-BLK",
        }
    }

    /// Export live attached physical/virtual disks (`disk.list`).
    #[must_use]
    pub fn query_disk_list<const D: usize, const O: usize, const L: usize>(
        pool: &NativeStoragePool<D, O, L>,
    ) -> IdlResultTable {
        let mut table = IdlResultTable::new("STORAGE DISKS & MEDIA PROFILES (disk.list)");
        let _ = table.add_column(IdlColumnDesc::new("DISK", 6));
        let _ = table.add_column(IdlColumnDesc::new("MEDIA", 10));
        let _ = table.add_column(IdlColumnDesc::new("FDOM", 6));
        let _ = table.add_column(IdlColumnDesc::new("USED_BLK", 10));
        let _ = table.add_column(IdlColumnDesc::new("CAP_BLK", 10));
        let _ = table.add_column(IdlColumnDesc::new("STATE", 8));

        let count = pool.device_count.min(D);
        for dev in pool.devices.iter().take(count) {
            let state = if dev.online { "ONLINE" } else { "OFFLINE" };
            let row = [
                IdlCell::U64(u64::from(dev.device_id)),
                IdlCell::text(Self::media_label(dev.kind)),
                IdlCell::U64(u64::from(dev.fault_domain_id)),
                IdlCell::U64(dev.used_blocks),
                IdlCell::U64(dev.capacity_blocks),
                IdlCell::text(state),
            ];
            if table.push_row(&row).is_err() {
                break;
            }
        }
        table
    }

    /// Export live pool capacity, fault domains, and S0 epoch (`storage.pool.inspect`).
    #[must_use]
    pub fn query_pool_inspect<const D: usize, const O: usize, const L: usize>(
        pool: &NativeStoragePool<D, O, L>,
    ) -> IdlResultTable {
        let cap = pool.capacity_summary();
        let mut table = IdlResultTable::new("NATIVE STORAGE POOL (storage.pool.inspect)");
        let _ = table.add_column(IdlColumnDesc::new("METRIC", 22));
        let _ = table.add_column(IdlColumnDesc::new("VALUE", 16));
        let _ = table.add_column(IdlColumnDesc::new("DETAIL", 16));

        let _ = table.push_row(&[
            IdlCell::text("pool_epoch"),
            IdlCell::U64(pool.pool_epoch()),
            IdlCell::text("S0-CRC32C"),
        ]);
        let _ = table.push_row(&[
            IdlCell::text("online_fault_domains"),
            IdlCell::U64(u64::from(cap.online_fault_domains)),
            IdlCell::text(if cap.degraded { "DEGRADED" } else { "HEALTHY" }),
        ]);
        let _ = table.push_row(&[
            IdlCell::text("total_online_blocks"),
            IdlCell::U64(cap.total_online_blocks),
            IdlCell::text("4KiB-blks"),
        ]);
        let _ = table.push_row(&[
            IdlCell::text("r2_dual_capacity"),
            IdlCell::U64(cap.r2_dual_capacity_blocks),
            IdlCell::text("cross-domain"),
        ]);
        let _ = table.push_row(&[
            IdlCell::text("r1_single_capacity"),
            IdlCell::U64(cap.r1_single_capacity_blocks),
            IdlCell::text("reclaimable"),
        ]);
        let _ = table.push_row(&[
            IdlCell::text("live_objects"),
            IdlCell::U64(u64::from(pool.live_obj_mask.count_ones())),
            IdlCell::text("CoW-CAS"),
        ]);
        table
    }

    /// Export time-window storage growth attribution (`storage.growth`), explicitly separating
    /// attributed bytes from unattributed/residual bytes.
    #[must_use]
    pub fn query_storage_growth(
        entries: &[StorageGrowthAttributionEntry],
        window_hours: u64,
    ) -> IdlResultTable {
        let mut table = IdlResultTable::new("STORAGE GROWTH ATTRIBUTION (storage.growth)");
        let _ = table.add_column(IdlColumnDesc::new("DOMAIN", 7));
        let _ = table.add_column(IdlColumnDesc::new("PURPOSE", 12));
        let _ = table.add_column(IdlColumnDesc::new("ADDED", 11));
        let _ = table.add_column(IdlColumnDesc::new("FREED", 11));
        let _ = table.add_column(IdlColumnDesc::new("RETAINED", 11));
        let _ = table.add_column(IdlColumnDesc::new("STATUS", 12));

        for entry in entries {
            let row = [
                IdlCell::U64(u64::from(entry.owner_domain_id)),
                IdlCell::text(entry.purpose_label),
                IdlCell::Bytes(entry.added_bytes),
                IdlCell::Bytes(entry.freed_bytes),
                IdlCell::Bytes(entry.retained_ref_bytes),
                IdlCell::text(if entry.attributed {
                    "ATTRIBUTED"
                } else {
                    "UNATTRIBUTED"
                }),
            ];
            if table.push_row(&row).is_err() {
                break;
            }
        }
        let _ = table.push_row(&[
            IdlCell::U64(0),
            IdlCell::text("window"),
            IdlCell::DurationSecs(window_hours.saturating_mul(3600)),
            IdlCell::Empty,
            IdlCell::Empty,
            IdlCell::text("PROVEN"),
        ]);
        table
    }

    /// Zero-stack-copy in-place projection for live disks (`disk.list`) with typed byte capacities.
    pub fn query_disk_list_into(devices: &[PhysicalDevice], out: &mut IdlResultTable) {
        let pgb = ABI_PAGE_BYTES as u64;
        out.reset_with_title_bytes(b"STORAGE DISKS & MEDIA PROFILES (disk.list)");
        let _ = out.add_column(IdlColumnDesc::new("DISK", 6));
        let _ = out.add_column(IdlColumnDesc::new("MEDIA", 10));
        let _ = out.add_column(IdlColumnDesc::new("ALLOC_USED", 14));
        let _ = out.add_column(IdlColumnDesc::new("CAPACITY", 16));
        let _ = out.add_column(IdlColumnDesc::new("GEN", 5));
        let _ = out.add_column(IdlColumnDesc::new("STATE", 8));
        for dev in devices {
            let state = if dev.online { "ONLINE" } else { "OFFLINE" };
            let row = [
                IdlCell::U64(u64::from(dev.device_id)),
                IdlCell::text(Self::media_label(dev.kind)),
                IdlCell::Bytes(dev.used_blocks.saturating_mul(pgb)),
                IdlCell::Bytes(dev.capacity_blocks.saturating_mul(pgb)),
                IdlCell::U64(dev.gen_epoch),
                IdlCell::text(state),
            ];
            if out.push_row(&row).is_err() {
                break;
            }
        }
    }

    /// Zero-stack-copy in-place projection for storage pool inspection (`storage.pool.inspect`).
    pub fn query_pool_inspect_into(
        pool_epoch: u64,
        live_objects: u64,
        cap: &PoolCapacitySummary,
        used_bytes: u64,
        out: &mut IdlResultTable,
    ) {
        let pgb = ABI_PAGE_BYTES as u64;
        let total_bytes = cap.total_online_blocks.saturating_mul(pgb);
        out.reset_with_title_bytes(b"NATIVE STORAGE POOL (storage.pool.inspect)");
        let _ = out.add_column(IdlColumnDesc::new("METRIC", 22));
        let _ = out.add_column(IdlColumnDesc::new("VALUE", 22));
        let _ = out.add_column(IdlColumnDesc::new("DETAIL", 16));
        let _ = out.push_row(&[
            IdlCell::text("pool_epoch"),
            IdlCell::U64(pool_epoch),
            IdlCell::text("S0-CRC32C"),
        ]);
        let _ = out.push_row(&[
            IdlCell::text("online_fault_domains"),
            IdlCell::U64(u64::from(cap.online_fault_domains)),
            IdlCell::text(if cap.degraded { "DEGRADED" } else { "HEALTHY" }),
        ]);
        let _ = out.push_row(&[
            IdlCell::text("pool_used"),
            IdlCell::Bytes(used_bytes),
            IdlCell::text("CoW-live"),
        ]);
        let _ = out.push_row(&[
            IdlCell::text("pool_capacity"),
            IdlCell::Bytes(total_bytes),
            IdlCell::text("online-disk"),
        ]);
        let _ = out.push_row(&[
            IdlCell::text("r2_dual_capacity"),
            IdlCell::Bytes(cap.r2_dual_capacity_blocks.saturating_mul(pgb)),
            IdlCell::text("cross-domain"),
        ]);
        let _ = out.push_row(&[
            IdlCell::text("r1_single_capacity"),
            IdlCell::Bytes(cap.r1_single_capacity_blocks.saturating_mul(pgb)),
            IdlCell::text("reclaimable"),
        ]);
        let _ = out.push_row(&[
            IdlCell::text("live_objects"),
            IdlCell::U64(live_objects),
            IdlCell::text("CoW-CAS"),
        ]);
    }

    /// Zero-stack-copy in-place projection for `storage.growth`.
    pub fn query_storage_growth_into(
        entries: &[StorageGrowthAttributionEntry],
        window_secs: u64,
        out: &mut IdlResultTable,
    ) {
        out.reset_with_title_bytes(b"STORAGE GROWTH ATTRIBUTION (storage.growth)");
        let _ = out.add_column(IdlColumnDesc::new("DOMAIN", 7));
        let _ = out.add_column(IdlColumnDesc::new("PURPOSE", 12));
        let _ = out.add_column(IdlColumnDesc::new("ADDED", 14));
        let _ = out.add_column(IdlColumnDesc::new("FREED", 14));
        let _ = out.add_column(IdlColumnDesc::new("RETAINED", 14));
        let _ = out.add_column(IdlColumnDesc::new("STATUS", 12));
        for entry in entries {
            let row = [
                IdlCell::U64(u64::from(entry.owner_domain_id)),
                IdlCell::text(entry.purpose_label),
                IdlCell::Bytes(entry.added_bytes),
                IdlCell::Bytes(entry.freed_bytes),
                IdlCell::Bytes(entry.retained_ref_bytes),
                IdlCell::text(if entry.attributed {
                    "ATTRIBUTED"
                } else {
                    "UNATTRIBUTED"
                }),
            ];
            if out.push_row(&row).is_err() {
                break;
            }
        }
        let _ = out.push_row(&[
            IdlCell::U64(0),
            IdlCell::text("window"),
            IdlCell::DurationSecs(window_secs),
            IdlCell::Empty,
            IdlCell::Empty,
            IdlCell::text("PROVEN"),
        ]);
    }
}
