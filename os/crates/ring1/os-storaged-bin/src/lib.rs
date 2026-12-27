//! Isolated Ring 1 CPL3 Storage, CoW Catalog & Volume Daemon (`os-storaged-bin`, `\EFI\OS\STORAGED.ELF`).
//!
//! Strictly `#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` ELF `.data`:
//! - Owns `BlockPoolStore<16>`, `MemoryVolumeTable<8, 16>`, `StorageGrowthLedger<8>`, and
//!   `CatalogTreeIndex<64>` inside a dedicated `.bss` [`StaticBssSlot`].
//! - Zero dependency on compositor, desktop shell, or console UI crates.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use os_abi::console_shm::KERN_USER_EXIT_PORTAL_ERR;
use os_abi::constants::DOMAIN_STORAGE;
use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::StorageEntryKind;
use os_svc_storage::{
    BlockPoolStore, CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex, GrowthPurposeKind, MemoryVolumeTable,
    StorageGrowthLedger, validate_entry_name,
};
use os_user_rt::{StaticBssSlot, sys_exit_console, sys_wait_notify, user_monotonic_ticks};

/// Default pool UUID for isolated `STORAGED.ELF` cold-start initialization.
pub const STORAGED_DEFAULT_POOL_UUID: u64 = 0x4741_5445_4F53_5344;

/// Compact 32-byte zero-heap health snapshot exported by [`StorageDaemonService`].
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageDaemonDigest {
    pub pool_epoch: u64,
    pub live_physical_bytes: u64,
    pub catalog_epoch: u32,
    pub catalog_live_entries: u16,
    pub active_mounts: u16,
    pub service_ticks: u64,
}

const _: () = assert!(core::mem::size_of::<StorageDaemonDigest>() == 32);

/// Zero-`.data`, zero-heap Ring 1 Storage Daemon state hosted in `SHT_NOBITS` `.bss`.
pub struct StorageDaemonService {
    pub blk_store: BlockPoolStore<16>,
    pub volumes: MemoryVolumeTable<8, 16>,
    pub catalog: CatalogTreeIndex<64>,
    pub growth_ledger: StorageGrowthLedger<8>,
    pub service_ticks: u64,
    pub initialized: bool,
}

impl StorageDaemonService {
    /// All-zero sentinel guaranteeing `0 B` ELF `.data` (`SHT_NOBITS` `.bss`).
    pub const ZERO: Self = Self {
        blk_store: BlockPoolStore::ZERO,
        volumes: MemoryVolumeTable::ZERO,
        catalog: CatalogTreeIndex::ZERO,
        growth_ledger: StorageGrowthLedger::ZERO,
        service_ticks: 0,
        initialized: false,
    };

    /// Initialize an all-zero `.bss` storage daemon in-place and seed the hierarchical catalog root.
    pub fn init_zeroed(&mut self, pool_uuid: u64) {
        self.blk_store.init_zeroed(pool_uuid);
        self.volumes.init_zeroed();
        self.catalog.init_zeroed();
        self.catalog.seed_default_hierarchy(1);
        self.initialized = true;
    }

    /// Create a validated collection or object entry under `parent_id` and record storage growth.
    pub fn create_entry_tracked(
        &mut self,
        parent_id: u64,
        name: &str,
        kind: StorageEntryKind,
        logical_bytes: u64,
        now_tick: u64,
    ) -> Result<u64, KernelErrorCode> {
        validate_entry_name(name)?;
        let eid = self.catalog.create_entry(
            parent_id.max(CATALOG_ROOT_ENTRY_ID),
            name,
            kind,
            1,
            logical_bytes,
            logical_bytes,
            now_tick,
        )?;
        if logical_bytes > 0 {
            self.growth_ledger.record_io(
                u32::from(DOMAIN_STORAGE),
                GrowthPurposeKind::UserObject,
                logical_bytes,
                0,
                0,
            );
        }
        Ok(eid)
    }

    /// Serialize the CRC32C-sealed catalog journal into `out`.
    pub fn serialize_journal(&self, out: &mut [u8]) -> Result<usize, KernelErrorCode> {
        self.catalog.serialize_journal(out)
    }

    /// Advance one bounded daemon service tick.
    pub fn step_tick(&mut self, _now_tick: u64) {
        self.service_ticks = self.service_ticks.saturating_add(1);
    }

    /// Export a fixed 32-byte health & telemetry digest.
    #[must_use]
    pub fn health_digest(&self) -> StorageDaemonDigest {
        StorageDaemonDigest {
            pool_epoch: self.blk_store.gen_epoch(),
            live_physical_bytes: self.blk_store.live_physical_bytes(),
            catalog_epoch: self.catalog.catalog_epoch(),
            catalog_live_entries: self.catalog.live_count() as u16,
            active_mounts: self.volumes.active_mount_count() as u16,
            service_ticks: self.service_ticks,
        }
    }
}

static STORAGED_STATE: StaticBssSlot<StorageDaemonService> =
    StaticBssSlot::new(StorageDaemonService::ZERO);

/// Safe entry point executed by `_start(portal_va)` inside isolated Ring 1 CPL3 `STORAGED.ELF`.
pub fn run_storaged(_portal_va: u64) -> ! {
    let _ = STORAGED_STATE.with_exclusive(|svc| {
        svc.init_zeroed(STORAGED_DEFAULT_POOL_UUID);
        loop {
            let _ = sys_wait_notify(1);
            let now = user_monotonic_ticks();
            svc.step_tick(now);
        }
    });
    sys_exit_console(KERN_USER_EXIT_PORTAL_ERR);
}
