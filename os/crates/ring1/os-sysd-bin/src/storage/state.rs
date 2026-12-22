//! Persistent zero-`.data` Ring 1 storage runtime state (`SHT_NOBITS` `.bss`, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::block_abi::BlockTransportPort;
use os_abi::constants::{ABI_PAGE_BYTES, OP_STORAGE_MOUNT, OP_STORAGE_UNMOUNT};
use os_abi::storage_fs_abi::{PartitionDesc, PartitionScheme, StorageWatchKind};
use os_svc_storage::{
    BlockMediaProfileId, BlockPoolStore, CatalogTreeIndex, PhysicalDevice, PoolCapacitySummary,
};
use os_user_rt::Ring1PortalView;

use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, BlkDrvHandle};

const SNAPSHOT_OBJECT_ID_BASE: u64 = 0x534E_4150_0000_0000;

/// Deferred real-disk side effect executed immediately outside `portal.with_regions` borrow scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingBlkOp {
    None,
    FlushBlk0,
    PersistSnapshot(u32),
}

/// Persistent zero-`.data` Ring 1 storage state owned by `SysdRuntimeState` (`SHT_NOBITS` `.bss`).
#[derive(Debug, Clone)]
pub struct SysdStorageState {
    pub blk_handle: BlkDrvHandle,
    pub blk_store: BlockPoolStore<16>,
    pub catalog: CatalogTreeIndex<64>,
    pub partitions: [PartitionDesc; 8],
    pub partition_count: u8,
    pub partition_scheme: PartitionScheme,
    pub devices: [PhysicalDevice; 4],
    pub device_count: u8,
    pub snapshot_count: u32,
    pub r1_reclaimable_bytes: u64,
    pub pending_op: PendingBlkOp,
    pub pending_watch_kind: u8,
    pub pending_watch_vol: u16,
    pub pending_watch_parent: u64,
    pub pending_watch_entry: u64,
}

impl SysdStorageState {
    /// All-zero sentinel guaranteeing `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
    pub const ZERO: Self = Self {
        blk_handle: BlkDrvHandle::ZERO,
        blk_store: BlockPoolStore::ZERO,
        catalog: CatalogTreeIndex::ZERO,
        partitions: [PartitionDesc::ZERO; 8],
        partition_count: 0,
        partition_scheme: PartitionScheme::Raw,
        devices: [const { empty_phys_device() }; 4],
        device_count: 0,
        snapshot_count: 0,
        r1_reclaimable_bytes: 0,
        pending_op: PendingBlkOp::None,
        pending_watch_kind: 0,
        pending_watch_vol: 0,
        pending_watch_parent: 0,
        pending_watch_entry: 0,
    };

    pub fn init_zeroed(&mut self) {
        self.blk_store.init_zeroed(BOOT_PERSIST_POOL_UUID);
        self.catalog.init_zeroed();
        self.catalog.seed_default_hierarchy(1);
    }

    pub fn ensure_catalog_seeded(&mut self) {
        if self.catalog.catalog_epoch() == 0 {
            self.catalog.init_zeroed();
            self.catalog.seed_default_hierarchy(1);
        }
    }

    #[must_use]
    pub fn active_partitions(&self) -> &[PartitionDesc] {
        &self.partitions[..usize::from(self.partition_count).min(self.partitions.len())]
    }

    pub fn record_watch(
        &mut self,
        kind: StorageWatchKind,
        vol_id: u16,
        parent_id: u64,
        entry_id: u64,
    ) {
        self.pending_watch_kind = kind as u8;
        self.pending_watch_vol = vol_id;
        self.pending_watch_parent = parent_id;
        self.pending_watch_entry = entry_id;
    }

    pub fn record_mount_watch(&mut self, op_id: u32, is_preview: bool) {
        if is_preview {
            return;
        }
        if op_id == OP_STORAGE_MOUNT {
            self.record_watch(StorageWatchKind::Mounted, 1, 1, 0);
        } else if op_id == OP_STORAGE_UNMOUNT {
            self.record_watch(StorageWatchKind::Unmounted, 1, 1, 0);
        }
    }

    /// Publish any deferred storage change notification into Domain D `StorageWatchRing`.
    pub fn flush_pending_watch(&mut self, portal: &mut Ring1PortalView) {
        let Some(kind) = StorageWatchKind::from_u8(self.pending_watch_kind) else {
            return;
        };
        self.pending_watch_kind = 0;
        let gen_ep = self
            .blk_store
            .gen_epoch()
            .max(u64::from(self.catalog.catalog_epoch()));
        let (vol, parent, entry) = (
            self.pending_watch_vol,
            self.pending_watch_parent,
            self.pending_watch_entry,
        );
        portal.with_regions(|r| {
            let _ = r.storage_watch.publish(kind, vol, parent, entry, gen_ep);
        });
    }

    pub fn sync_online_blk0(&mut self, capacity_blocks: u64, used_bytes: u64, gen_epoch: u64) {
        if capacity_blocks == 0 {
            return;
        }
        self.devices[0] = PhysicalDevice {
            device_id: 1,
            fault_domain_id: 1,
            kind: BlockMediaProfileId::CONVENTIONAL,
            capacity_blocks,
            used_blocks: used_bytes.div_ceil(ABI_PAGE_BYTES as u64),
            online: true,
            gen_epoch: gen_epoch.max(1),
            dirty_bitmap: 0,
            zns_write_pointer: 0,
            zns_open_zones: 0,
            zns_max_open_zones: 0,
            fdp_placement_hint: 0,
        };
        if self.device_count == 0 {
            self.device_count = 1;
        }
    }

    /// Execute any deferred real `BLKDRV.ELF` sector flush or durable snapshot write.
    pub fn drain_pending_blk_op(&mut self, portal: &mut Ring1PortalView) {
        let op = self.pending_op;
        self.pending_op = PendingBlkOp::None;
        if !self.blk_handle.attached {
            return;
        }
        match op {
            PendingBlkOp::None => {}
            PendingBlkOp::FlushBlk0 => {
                let _ = self.blk_handle.with_port(portal, |blk| blk.flush());
            }
            PendingBlkOp::PersistSnapshot(snap_id) => {
                if !self.blk_store.is_formatted() {
                    return;
                }
                let mut tag = [0u8; 32];
                let mut tp = copy_ascii_at(&mut tag, 0, "COW-SNAP-");
                tp = write_u64_dec(&mut tag, tp, u64::from(snap_id));
                let obj_id = SNAPSHOT_OBJECT_ID_BASE | u64::from(snap_id);
                if let Some(Ok(_)) = self.blk_handle.with_port(portal, |blk| {
                    self.blk_store.put_durable_object(blk, obj_id, &tag[..tp])
                }) {
                    let cap = self.blk_handle.total_4k_blocks();
                    let live = self.live_used_bytes();
                    let ep = self.blk_store.gen_epoch();
                    self.sync_online_blk0(cap, live, ep);
                }
            }
        }
    }

    #[must_use]
    pub fn active_devices(&self) -> &[PhysicalDevice] {
        &self.devices[..usize::from(self.device_count).min(self.devices.len())]
    }

    #[must_use]
    pub fn capacity_summary(&self) -> PoolCapacitySummary {
        let mut total = 0u64;
        let mut domains = 0u16;
        let mut degraded = false;
        for d in self.active_devices() {
            if d.online {
                total = total.saturating_add(d.capacity_blocks);
                domains = domains.saturating_add(1);
            } else {
                degraded = true;
            }
        }
        PoolCapacitySummary {
            total_online_blocks: total,
            online_fault_domains: domains,
            r2_dual_capacity_blocks: if domains >= 2 { total / 2 } else { 0 },
            r1_single_capacity_blocks: total,
            degraded,
        }
    }

    #[must_use]
    pub const fn live_used_bytes(&self) -> u64 {
        self.blk_store.live_physical_bytes()
    }
}

const fn empty_phys_device() -> PhysicalDevice {
    PhysicalDevice {
        device_id: 0,
        fault_domain_id: 0,
        kind: BlockMediaProfileId::CONVENTIONAL,
        capacity_blocks: 0,
        used_blocks: 0,
        online: false,
        gen_epoch: 0,
        dirty_bitmap: 0,
        zns_write_pointer: 0,
        zns_open_zones: 0,
        zns_max_open_zones: 0,
        fdp_placement_hint: 0,
    }
}
