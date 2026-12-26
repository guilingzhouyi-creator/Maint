//! Hierarchical catalog tree, CRC32C catalog journal, volume mount table, and live query views.

pub mod growth_ledger;
pub mod journal;
pub mod mount_table;
pub(crate) mod mount_types;
pub mod query;
pub mod tree;

pub use growth_ledger::{GrowthLedgerSlot, GrowthPurposeKind, StorageGrowthLedger};

pub use mount_table::{ActiveMount, MemoryVolume, MemoryVolumeTable, MountPlan};
pub use query::{DiskStorageQueryService, StorageGrowthAttributionEntry};
pub use tree::{
    CATALOG_ROOT_ENTRY_ID, CatalogTreeIndex, CatalogTreeSizeSummary, validate_entry_name,
};
