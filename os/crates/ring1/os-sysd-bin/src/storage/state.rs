//! Persistent zero-`.data` Ring 1 storage runtime state (`SHT_NOBITS` `.bss`, `<= 450` lines).

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::block_abi::BlockTransportPort;
use os_abi::constants::{ABI_PAGE_BYTES, DOMAIN_STORAGE, OP_STORAGE_MOUNT, OP_STORAGE_UNMOUNT};
use os_abi::crypto::sha256;
use os_abi::storage_fs_abi::{PartitionDesc, PartitionScheme, StorageEntryKind, StorageWatchKind};
use os_svc_storage::{
    BlockMediaProfileId, BlockPoolStore, CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex,
    GrowthPurposeKind, PhysicalDevice, PoolCapacitySummary, StorageGrowthLedger,
};
use os_user_rt::Ring1PortalView;

use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, BlkDrvHandle};

const SNAPSHOT_OBJECT_ID_BASE: u64 = 0x534E_4150_0000_0000;
/// Reserved durable object ID holding the CRC32C-sealed `<4 KiB` catalog journal.
pub const CATALOG_JOURNAL_OBJ_ID: u64 = 0x4341_544C_0000_0001;
/// Base durable object ID for user catalog objects (`USER_OBJECT_ID_BASE | entry_id`).
pub const USER_OBJECT_ID_BASE: u64 = 0x4F42_4A31_0000_0000;
const INLINE_OBJ_SLOTS: usize = 8;
const INLINE_OBJ_MAX_BYTES: usize = 256;

/// Deferred real-disk side effect executed immediately outside `portal.with_regions` borrow scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingBlkOp {
    None,
    FlushBlk0,
    PersistSnapshot(u32),
    PersistCatalogJournal,
    PersistObject { entry_id: u64, slot_idx: u8 },
}

/// Persistent zero-`.data` Ring 1 storage state owned by `SysdRuntimeState` (`SHT_NOBITS` `.bss`).
#[derive(Debug, Clone)]
pub struct SysdStorageState {
    pub blk_handle: BlkDrvHandle,
    pub blk_store: BlockPoolStore<16>,
    pub catalog: CatalogTreeIndex<64>,
    pub growth_ledger: StorageGrowthLedger<8>,
    pub partitions: [PartitionDesc; 8],
    pub partition_count: u8,
    pub partition_scheme: PartitionScheme,
    pub devices: [PhysicalDevice; 4],
    pub device_count: u8,
    pub snapshot_count: u32,
    pub r1_reclaimable_bytes: u64,
    pub pending_op: PendingBlkOp,
    pub last_flush_err: u16,
    pub pending_flush_failed: bool,
    pub pending_watch_kind: u8,
    pub pending_watch_vol: u16,
    pub pending_watch_parent: u64,
    pub pending_watch_entry: u64,
    pub obj_cache_ids: [u64; INLINE_OBJ_SLOTS],
    pub obj_cache_lens: [u16; INLINE_OBJ_SLOTS],
    pub obj_cache_sha256: [[u8; 32]; INLINE_OBJ_SLOTS],
    pub obj_cache_data: [[u8; INLINE_OBJ_MAX_BYTES]; INLINE_OBJ_SLOTS],
}

impl SysdStorageState {
    /// All-zero sentinel guaranteeing `SHT_NOBITS` `.bss` placement (`0 B` `.data`).
    pub const ZERO: Self = Self {
        blk_handle: BlkDrvHandle::ZERO,
        blk_store: BlockPoolStore::ZERO,
        catalog: CatalogTreeIndex::ZERO,
        growth_ledger: StorageGrowthLedger::ZERO,
        partitions: [PartitionDesc::ZERO; 8],
        partition_count: 0,
        partition_scheme: PartitionScheme::Raw,
        devices: [const { empty_phys_device() }; 4],
        device_count: 0,
        snapshot_count: 0,
        r1_reclaimable_bytes: 0,
        pending_op: PendingBlkOp::None,
        last_flush_err: 0,
        pending_flush_failed: false,
        pending_watch_kind: 0,
        pending_watch_vol: 0,
        pending_watch_parent: 0,
        pending_watch_entry: 0,
        obj_cache_ids: [0; INLINE_OBJ_SLOTS],
        obj_cache_lens: [0; INLINE_OBJ_SLOTS],
        obj_cache_sha256: [[0; 32]; INLINE_OBJ_SLOTS],
        obj_cache_data: [[0; INLINE_OBJ_MAX_BYTES]; INLINE_OBJ_SLOTS],
    };

    pub fn init_zeroed(&mut self) {
        self.blk_store.init_zeroed(BOOT_PERSIST_POOL_UUID);
        self.ensure_catalog_seeded();
    }

    #[inline(never)]
    pub fn ensure_catalog_seeded(&mut self) {
        if self.catalog.catalog_epoch() == 0 {
            self.catalog.init_zeroed();
            self.catalog.seed_default_hierarchy(1);
            self.seed_system_projection(1);
        }
    }

    /// Project real system/boot metadata into `/system` so top-level collections reflect live state.
    pub fn seed_system_projection(&mut self, now_tick: u64) {
        if let Some(sys_id) = self
            .catalog
            .find_child_id_by_name(CATALOG_ROOT_ENTRY_ID, "system")
        {
            self.upsert_catalog_entry(
                sys_id,
                "catalog.journal",
                StorageEntryKind::Object,
                1,
                ABI_PAGE_BYTES as u64,
                ABI_PAGE_BYTES as u64,
                now_tick,
            );
        }
    }

    // ALLOW_REASON: zero-heap catalog upsert takes flat scalars without intermediate descriptor allocation.
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(target_os = "none", inline(never))]
    fn upsert_catalog_entry(
        &mut self,
        dir_id: u64,
        name: &str,
        kind: StorageEntryKind,
        purpose: u16,
        logical: u64,
        phys: u64,
        now_tick: u64,
    ) {
        if let Some(existing) = self.catalog.find_child_id_by_name(dir_id, name) {
            if kind == StorageEntryKind::Object {
                let _ = self
                    .catalog
                    .update_object_size(existing, logical, phys, 0, now_tick);
            }
        } else {
            let _ = self
                .catalog
                .create_entry(dir_id, name, kind, purpose, logical, phys, now_tick);
        }
    }

    /// Project live `blk0` volume & probed partitions into `/volumes` so `storage.list` reflects disk state.
    pub fn project_online_blk0_into_catalog(
        &mut self,
        cap_bytes: u64,
        used_bytes: u64,
        now_tick: u64,
    ) {
        self.ensure_catalog_seeded();
        let Some(vol_dir) = self
            .catalog
            .find_child_id_by_name(CATALOG_ROOT_ENTRY_ID, "volumes")
        else {
            return;
        };
        let eff_logical = cap_bytes.max(used_bytes);
        let eff_phys = used_bytes.max(ABI_PAGE_BYTES as u64);
        self.upsert_catalog_entry(
            vol_dir,
            "blk0",
            StorageEntryKind::Object,
            2,
            eff_logical,
            eff_phys,
            now_tick,
        );
        let part_cnt = usize::from(self.partition_count).min(self.partitions.len());
        for i in 0..part_cnt {
            let p = self.partitions[i];
            let mut nbuf = [0u8; 24];
            let pname = fmt_prefixed_u64(&mut nbuf, "blk0p", u64::from(p.index));
            let pbytes = p.byte_len(512);
            self.upsert_catalog_entry(
                vol_dir,
                pname,
                StorageEntryKind::Object,
                2,
                pbytes,
                pbytes,
                now_tick,
            );
        }
    }

    /// Record a created CoW snapshot inside `/snapshots` with its real physical footprint.
    pub fn project_snapshot_into_catalog(&mut self, snap_id: u32, snap_bytes: u64, now_tick: u64) {
        self.ensure_catalog_seeded();
        let Some(snap_dir) = self
            .catalog
            .find_child_id_by_name(CATALOG_ROOT_ENTRY_ID, "snapshots")
        else {
            return;
        };
        let mut nbuf = [0u8; 24];
        let name = fmt_prefixed_u64(&mut nbuf, "snap-", u64::from(snap_id));
        self.upsert_catalog_entry(
            snap_dir,
            name,
            StorageEntryKind::Snapshot,
            3,
            snap_bytes,
            snap_bytes,
            now_tick,
        );
        self.growth_ledger.record_io(
            u32::from(DOMAIN_STORAGE),
            GrowthPurposeKind::SnapshotCow,
            snap_bytes,
            0,
            snap_bytes,
        );
    }

    /// Stage an object payload in the bounded Ring 1 SHA-256-verified cache; returns slot index.
    pub fn stage_object_payload(&mut self, entry_id: u64, data: &[u8]) -> Option<(u8, [u8; 32])> {
        let len = data.len().min(INLINE_OBJ_MAX_BYTES);
        let mut slot = (entry_id as usize) & (INLINE_OBJ_SLOTS - 1);
        let mut i = 0usize;
        while i < INLINE_OBJ_SLOTS {
            if self.obj_cache_ids[i] == entry_id {
                slot = i;
                break;
            }
            if self.obj_cache_ids[i] == 0 {
                slot = i;
            }
            i += 1;
        }
        let src = data.get(..len).unwrap_or(&[]);
        let digest = sha256(src);
        self.obj_cache_ids[slot] = entry_id;
        self.obj_cache_lens[slot] = len as u16;
        self.obj_cache_sha256[slot] = digest;
        os_abi::codec::write_bytes(&mut self.obj_cache_data[slot], 0, src);
        Some((slot as u8, digest))
    }

    /// Read and SHA-256 verify a staged object payload by `entry_id`.
    #[must_use]
    pub fn read_verified_object_payload(&self, entry_id: u64) -> Option<(&[u8], [u8; 32])> {
        let slot = self.obj_cache_ids.iter().position(|&id| id == entry_id)?;
        let len = usize::from(self.obj_cache_lens[slot]).min(INLINE_OBJ_MAX_BYTES);
        let bytes = self.obj_cache_data[slot].get(..len).unwrap_or(&[]);
        let actual = sha256(bytes);
        if os_abi::crypto::ct_eq(&actual, &self.obj_cache_sha256[slot]) {
            Some((bytes, actual))
        } else {
            None
        }
    }

    #[must_use]
    pub fn active_partitions(&self) -> &[PartitionDesc] {
        &self.partitions[..usize::from(self.partition_count).min(self.partitions.len())]
    }

    #[inline(never)]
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
    #[inline(never)]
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

    #[inline(never)]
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
            ..PhysicalDevice::empty()
        };
        if self.device_count == 0 {
            self.device_count = 1;
        }
        self.project_online_blk0_into_catalog(capacity_blocks << 12, used_bytes, gen_epoch.max(1));
    }

    fn persist_journal_on_blk(
        &mut self,
        blk: &mut crate::storage::blk_transport::IsolatedBlkDrvPort<'_>,
    ) {
        if self.blk_store.is_formatted() {
            let mut jbuf = [0u8; ABI_PAGE_BYTES];
            if let Ok(jn) = self.catalog.serialize_journal(&mut jbuf) {
                let _ = self.blk_store.put_durable_object(
                    blk,
                    CATALOG_JOURNAL_OBJ_ID,
                    jbuf.get(..jn).unwrap_or(&[]),
                );
            }
        }
    }

    fn sync_blk0_from_live(&mut self) {
        let cap = self.blk_handle.total_4k_blocks();
        let live = self.live_used_bytes();
        let ep = self.blk_store.gen_epoch();
        self.sync_online_blk0(cap, live, ep);
    }

    /// Record the outcome of an explicit block flush so Ring 1 propagates failures instead of swallowing them.
    pub fn record_flush_result(&mut self, res: Result<(), os_abi::error::KernelErrorCode>) {
        match res {
            Ok(()) => self.last_flush_err = 0,
            Err(e) => {
                self.last_flush_err = e.as_u16().max(1);
                self.pending_flush_failed = true;
            }
        }
    }

    /// Execute any deferred real `BLKDRV.ELF` sector flush or durable CoW object/journal write.
    #[inline(never)]
    pub fn drain_pending_blk_op(&mut self, portal: &mut Ring1PortalView) {
        let op = self.pending_op;
        self.pending_op = PendingBlkOp::None;
        if !self.blk_handle.attached
            || self.blk_handle.media_state
                != crate::storage::blk_transport::DiskMediaState::Recovered
            || !self.blk_store.is_formatted()
            || matches!(op, PendingBlkOp::None)
        {
            return;
        }
        let mut h = self.blk_handle;
        let mut flush_res = Err(os_abi::error::KernelErrorCode::InvalidTransfer);
        let sync_needed = h
            .with_port(portal, |blk| match op {
                PendingBlkOp::None => false,
                PendingBlkOp::FlushBlk0 | PendingBlkOp::PersistCatalogJournal => {
                    self.persist_journal_on_blk(blk);
                    if matches!(op, PendingBlkOp::FlushBlk0) {
                        flush_res = blk.flush();
                    }
                    false
                }
                PendingBlkOp::PersistObject { entry_id, slot_idx } => {
                    let idx = usize::from(slot_idx).min(INLINE_OBJ_SLOTS - 1);
                    let len = usize::from(self.obj_cache_lens[idx]).min(INLINE_OBJ_MAX_BYTES);
                    let ok = self.obj_cache_ids[idx] == entry_id
                        && len != 0
                        && self
                            .blk_store
                            .put_durable_object(
                                blk,
                                USER_OBJECT_ID_BASE | (entry_id & 0xFFFF_FFFF),
                                self.obj_cache_data[idx].get(..len).unwrap_or(&[]),
                            )
                            .is_ok();
                    if ok {
                        self.growth_ledger.record_io(
                            u32::from(DOMAIN_STORAGE),
                            GrowthPurposeKind::UserObject,
                            len as u64,
                            0,
                            0,
                        );
                        self.persist_journal_on_blk(blk);
                    }
                    ok
                }
                PendingBlkOp::PersistSnapshot(snap_id) => {
                    let mut tag = [0u8; 32];
                    let s = fmt_prefixed_u64(&mut tag, "COW-SNAP-", u64::from(snap_id));
                    self.blk_store
                        .put_durable_object(
                            blk,
                            SNAPSHOT_OBJECT_ID_BASE | u64::from(snap_id),
                            s.as_bytes(),
                        )
                        .is_ok()
                }
            })
            .unwrap_or(false);
        self.blk_handle = h;
        if matches!(op, PendingBlkOp::FlushBlk0) {
            self.record_flush_result(flush_res);
        }
        if sync_needed {
            self.sync_blk0_from_live();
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
                total = total.wrapping_add(d.capacity_blocks);
                domains = domains.wrapping_add(1);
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

#[cfg_attr(target_os = "none", inline(never))]
fn fmt_prefixed_u64<'a>(buf: &'a mut [u8], prefix: &str, v: u64) -> &'a str {
    let p = copy_ascii_at(buf, 0, prefix);
    let p = write_u64_dec(buf, p, v);
    os_abi::utf8::str_from_fixed(buf, p)
}

const fn empty_phys_device() -> PhysicalDevice {
    PhysicalDevice::empty()
}
