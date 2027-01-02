//! Persistent zero-`.data` Ring 1 storage runtime state (`SHT_NOBITS` `.bss`, `<= 450` lines).

//! # Consolidated Domain Module (`state`)
//!
//! Co-locates tightly coupled zero-heap subsystem logic inside a single
//! governed compilation unit (`P ∈ [600, 1200]`, `E_eff ∈ [300, 800]`):
//! - Inline submodules: `storaged_selfcheck`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - All public and crate-internal paths preserved via parent module re-exports.

//! # Consolidated Ring 1 Domain Module (`state`)
//!
//! Consolidates tightly coupled zero-heap Ring 1 state, handlers, and
//! protocol codecs inside one governed compilation unit (`P ∈ [600, 1200]`,
//! `E_eff ∈ [300, 800]`, line density `∈ [45%, 92%]`):
//! - Inline submodules: `storaged_selfcheck`.
//! - Zero heap allocation, `#![forbid(unsafe_code)]`, fail-closed bounds checks.
//! - Single-writer authority invariants preserved across all re-exported paths.
//! - Verified by `os-gates` (34 boundary gates), host contracts, and bare-metal CI.

use os_abi::ascii_fmt::{copy_ascii_at, write_u64_dec};
use os_abi::constants::{ABI_PAGE_BYTES, DOMAIN_STORAGE, OP_STORAGE_MOUNT, OP_STORAGE_UNMOUNT};
use os_abi::crypto::sha256;
use os_abi::storage_fs_abi::{PartitionDesc, PartitionScheme, StorageEntryKind, StorageWatchKind};
use os_svc_storage::{
    BlockMediaProfileId, BlockPoolStore, CATALOG_ROOT_ENTRY_ID, CatalogRecoveryState,
    CatalogTreeIndex, GrowthPurposeKind, PhysicalDevice, PoolCapacitySummary, StorageGrowthLedger,
};
use os_user_rt::Ring1PortalView;

use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, BlkDrvHandle};

/// Reserved durable object ID holding the CRC32C-sealed `<4 KiB` catalog journal.
pub const CATALOG_JOURNAL_OBJ_ID: u64 = 0x4341_544C_0000_0001;
/// Base durable object ID for user catalog objects (`USER_OBJECT_ID_BASE | entry_id`).
pub const USER_OBJECT_ID_BASE: u64 = 0x4F42_4A31_0000_0000;
pub(crate) const INLINE_OBJ_SLOTS: usize = 8;
pub(crate) const INLINE_OBJ_MAX_BYTES: usize = 256;

/// Deferred real-disk side effect executed immediately outside `portal.with_regions` borrow scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingBlkOp {
    None,
    FlushBlk0,
    PersistSnapshot(u32),
    PersistCatalogJournal,
    PersistObject {
        entry_id: u64,
        slot_idx: u8,
        session_id: u32,
    },
}

/// Persistent zero-`.data` Ring 1 storage state owned by `SysdRuntimeState` (`SHT_NOBITS` `.bss`).
#[derive(Debug, Clone)]
pub struct SysdStorageState {
    pub blk_handle: BlkDrvHandle,
    pub blk_store: BlockPoolStore<16>,
    pub catalog: CatalogTreeIndex<64>,
    pub catalog_state: CatalogRecoveryState,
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
        catalog_state: CatalogRecoveryState::Uninitialized,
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
            self.catalog_state = CatalogRecoveryState::FreshSeeded;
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

    /// Record the outcome of an explicit block flush so Ring 1 propagates failures instead of swallowing them.
    #[cfg_attr(target_os = "none", inline(never))]
    pub fn record_flush_result(&mut self, res: Result<(), os_abi::error::KernelErrorCode>) {
        match res {
            Ok(()) => self.last_flush_err = 0,
            Err(e) => {
                self.last_flush_err = e.as_u16().max(1);
                self.pending_flush_failed = true;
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

// ── Consolidated Submodule: `storaged_selfcheck` ─────────────────────────────────────
/// Dev-mode Mode 9 `STORAGED.ELF` persistence, RO snapshot, mount-plan, and strict
/// RW-mount bypass-denial selfcheck (`#![cfg(feature = "dev-mode")]`, `#![forbid(unsafe_code)]`).
#[cfg(feature = "dev-mode")]
pub(super) mod storaged_selfcheck {
    use os_abi::codec::crc32c_abi;
    use os_abi::daemon_portal::{
        DAEMON_SERVICE_STORAGED, DIAG_SELFCHECK_SENTINEL_OBJ_ID, STORAGED_FLAG_REQUIRE_RW_MOUNT,
        STORAGED_OP_ATTACH_RECOVER, STORAGED_OP_CREATE_ENTRY, STORAGED_OP_FLUSH_SYNC,
        STORAGED_OP_MOUNT_COMMIT, STORAGED_OP_MOUNT_PREVIEW, STORAGED_OP_PERSIST_JOURNAL,
        STORAGED_OP_UNMOUNT,
    };
    use os_abi::error::KernelErrorCode;
    use os_svc_storage::CATALOG_ROOT_ENTRY_ID;

    use crate::SysdRuntimeState;
    use crate::storage::blk_transport::{BOOT_PERSIST_POOL_UUID, DiskMediaState};

    const TRACE_CODE_STORAGED_PERSIST_OK: u16 = 0xD008;
    const TRACE_CODE_STORAGED_REBOOT_RECOVER_OK: u16 = 0xD009;

    impl SysdRuntimeState {
        #[cold]
        #[inline(never)]
        fn storaged_m9_status(
            &mut self,
            write_gen: u32,
            op_fl: u32,
            args: &[u64],
            pay: &[u8],
        ) -> u16 {
            self.rpc_daemon_flags(
                DAEMON_SERVICE_STORAGED,
                op_fl as u16,
                (op_fl >> 16) as u8,
                write_gen,
                args,
                pay,
                None,
            )
            .err()
            .unwrap_or(0)
        }

        #[cold]
        #[inline(never)]
        pub(crate) fn run_storaged_mode9_selfcheck(
            &mut self,
            pid: u16,
            slot: u16,
            dgen: u32,
            write_gen: u32,
            media_state: u8,
        ) {
            const SENTINEL_ID: u64 = DIAG_SELFCHECK_SENTINEL_OBJ_ID;
            const USER_DENY_ID: u32 = 0x2029;
            const SENTINEL: &[u8] = b"GATEOS_M2_SD_V1";
            const NAME43: &[u8] = b"a234567890123456789012345678901234567890123";
            const NAME_CJK: &[u8] =
                "\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}\u{4E2D}"
                    .as_bytes();
            const RO_PATH: &[u8] = b"/mnt/ro";
            const BAD_PATH: &[u8] = b"/mnt/rx";
            const TRAV_PATH: &[u8] = b"/mnt/../bad";

            // Strict RW-mount and path-validation matrix executed after RO mount commit.
            // Payload tags: `0=&[]`, `1=TRAV_PATH`, `2=SENTINEL`, `3=BAD_PATH`, `4=RO_PATH`, `5=NAME43`, `6=NAME_CJK`.
            const PAYS: [&[u8]; 7] = [
                &[],
                TRAV_PATH,
                SENTINEL,
                BAD_PATH,
                RO_PATH,
                NAME43,
                NAME_CJK,
            ];
            const RW_PERSIST_OP: u32 = (STORAGED_FLAG_REQUIRE_RW_MOUNT as u32) << 16
                | (STORAGED_OP_PERSIST_JOURNAL as u32);
            const STATIC_CHECKS: [(u32, u32, u8, u8, u8, u16); 10] = [
                (
                    STORAGED_OP_CREATE_ENTRY as u32,
                    CATALOG_ROOT_ENTRY_ID as u32,
                    1,
                    64,
                    5,
                    u16::MAX,
                ),
                (
                    STORAGED_OP_CREATE_ENTRY as u32,
                    CATALOG_ROOT_ENTRY_ID as u32,
                    1,
                    64,
                    6,
                    u16::MAX,
                ),
                (STORAGED_OP_PERSIST_JOURNAL as u32, 0, 0, 0, 0, 0),
                (STORAGED_OP_FLUSH_SYNC as u32, 0, 0, 0, 0, 0),
                (
                    STORAGED_OP_MOUNT_PREVIEW as u32,
                    1,
                    101,
                    1,
                    1,
                    KernelErrorCode::InvalidUri.as_u16(),
                ),
                (
                    STORAGED_OP_PERSIST_JOURNAL as u32,
                    USER_DENY_ID,
                    0,
                    0,
                    2,
                    KernelErrorCode::InvalidField.as_u16(),
                ),
                (
                    RW_PERSIST_OP,
                    USER_DENY_ID,
                    1,
                    0,
                    2,
                    KernelErrorCode::InvalidField.as_u16(),
                ),
                (
                    RW_PERSIST_OP,
                    USER_DENY_ID,
                    1,
                    1,
                    2,
                    KernelErrorCode::PermissionDenied.as_u16(),
                ),
                (
                    STORAGED_OP_UNMOUNT as u32,
                    100,
                    1,
                    0,
                    3,
                    KernelErrorCode::ResourceNotFound.as_u16(),
                ),
                (STORAGED_OP_UNMOUNT as u32, 100, 1, 0, 4, 0),
            ];

            // Phase 1: format blank media (boot #1) or recover existing media (boot #2).
            let mut raw = [0u8; 64];
            let (code, mut ok) = if media_state == DiskMediaState::BlankUninitialized as u8 {
                let mut cfg_blob = self.config.settings;
                cfg_blob.settings_epoch = 7;
                let cfg_raw = cfg_blob.encode_bytes();
                let ok = self
                    .storaged_simple(
                        STORAGED_OP_ATTACH_RECOVER,
                        write_gen,
                        &[BOOT_PERSIST_POOL_UUID, 1],
                    )
                    .is_ok_and(|r| r[0] == u64::from(DiskMediaState::Recovered as u8))
                    && self.storaged_persist_object(SENTINEL_ID, SENTINEL).is_ok()
                    && self.storaged_create_ro_snapshot().is_ok_and(|(sid, _)| {
                        self.storaged_persist_object(SENTINEL_ID, b"M9_OVERWRITE")
                            .is_ok()
                            && self
                                .storaged_read_snapshot_object(sid, SENTINEL_ID, &mut raw)
                                .is_some_and(|n| n == SENTINEL.len() && &raw[..n] == SENTINEL)
                            && self.storaged_persist_object(SENTINEL_ID, SENTINEL).is_ok()
                    })
                    && self
                        .storaged_persist_object(
                            os_abi::system_settings::SYSTEM_SETTINGS_OBJ_ID,
                            &cfg_raw,
                        )
                        .is_ok();
                if ok {
                    self.sync_logd_durability_state(true, 0);
                }
                (TRACE_CODE_STORAGED_PERSIST_OK, ok)
            } else if media_state == DiskMediaState::Recovered as u8 {
                (TRACE_CODE_STORAGED_REBOOT_RECOVER_OK, true)
            } else {
                return;
            };

            // Phase 2: preview RO mount, verify persisted settings & audit critical log, then commit.
            let exp_cat = if code == TRACE_CODE_STORAGED_PERSIST_OK {
                0
            } else {
                KernelErrorCode::ProviderConflict.as_u16()
            };
            let mut mnt = [1u64, 100, 0, 1, u64::from(crc32c_abi(RO_PATH)), 0];
            let digest = self
                .rpc_daemon(
                    DAEMON_SERVICE_STORAGED,
                    STORAGED_OP_MOUNT_PREVIEW,
                    write_gen,
                    &mnt[..5],
                    RO_PATH,
                    None,
                )
                .ok()
                .map_or(0, |(r, _)| r[2]);
            ok = ok
                && digest != 0
                && self
                    .read_storaged_settings()
                    .is_some_and(|b| b.settings_epoch == 7)
                && self
                    .record_audit_critical_to_logd(
                        os_abi::ports::LogSeverity::Warn,
                        os_abi::constants::DOMAIN_STORAGE,
                        0,
                        0xD00D,
                        u64::from(pid),
                        u64::from(write_gen),
                        1,
                    )
                    .is_ok_and(|ack| ack >= 1)
                && self
                    .storaged_read_object(SENTINEL_ID, &mut raw)
                    .is_some_and(|n| n == SENTINEL.len() && &raw[..n] == SENTINEL);

            // Phase 3: digest CAS commit, catalog UTF-8 entry bounds, and strict RW-mount denials.
            for &(d, exp) in &[
                (digest ^ 1, KernelErrorCode::StalePolicyEpoch.as_u16()),
                (digest, 0),
            ] {
                mnt[5] = d;
                ok &= self.storaged_m9_status(
                    write_gen,
                    u32::from(STORAGED_OP_MOUNT_COMMIT),
                    &mnt,
                    RO_PATH,
                ) == exp;
            }
            for &(op_fl, a0, a1, a2, ptag, raw_exp) in &STATIC_CHECKS {
                let pay = PAYS[usize::from(ptag).min(PAYS.len() - 1)];
                let crc = if pay.is_empty() {
                    0
                } else {
                    u64::from(crc32c_abi(pay))
                };
                let a64 = match ptag {
                    1 => [u64::from(a0), u64::from(a1), 0, u64::from(a2), crc],
                    2 => [u64::from(a0), crc, u64::from(a1), u64::from(a2), 0],
                    _ => [u64::from(a0), u64::from(a1), u64::from(a2), crc, 0],
                };
                let exp = if raw_exp == u16::MAX {
                    exp_cat
                } else {
                    raw_exp
                };
                ok &= self.storaged_m9_status(write_gen, op_fl, &a64, pay) == exp;
            }

            // Phase 4: emit signed completion trace upon 100% pass.
            if ok {
                self.emit_daemon_trace_packed(
                    pid,
                    slot,
                    dgen,
                    code,
                    write_gen,
                    SENTINEL.len() as u32,
                    0x7F,
                );
            }
        }
    }
}
