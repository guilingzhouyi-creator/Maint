use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

use maint_core::VolumeScanBackend;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DedupExecutionMode {
    #[default]
    DryRun,
    RefsClone,
    NtfsImmutableHardlink,
    AutoByVolume,
}

impl DedupExecutionMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::RefsClone => "refs_clone",
            Self::NtfsImmutableHardlink => "ntfs_immutable_hardlink",
            Self::AutoByVolume => "auto_by_volume",
        }
    }

    #[must_use]
    pub fn from_str_opt(raw: Option<&str>) -> Self {
        match raw
            .unwrap_or("dry_run")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "refs_clone" | "refs" => Self::RefsClone,
            "ntfs_immutable_hardlink" | "ntfs_hardlink" | "hardlink" => Self::NtfsImmutableHardlink,
            "auto_by_volume" | "auto" => Self::AutoByVolume,
            _ => Self::DryRun,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DedupOpts {
    pub root: PathBuf,
    pub min_kb: u64,
    pub refs_clone: bool,
    pub execution_mode: DedupExecutionMode,
    pub dry_run: bool,
    pub ignore_hw_guard: bool,
    pub out_dir: Option<PathBuf>,
    pub cache_dir: Option<PathBuf>,
    pub scan_backend: VolumeScanBackend,
    pub max_groups_reported: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupGroup {
    #[serde(rename = "digest", default)]
    pub digest: String,
    #[serde(rename = "digestAlgo", default)]
    pub digest_algo: String,
    #[serde(rename = "fileBytes")]
    pub file_bytes: u64,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DedupReport {
    pub ok: bool,
    pub root: String,
    #[serde(rename = "digestAlgo", default)]
    pub digest_algo: String,
    #[serde(rename = "scanBackendUsed", default)]
    pub scan_backend_used: String,
    #[serde(rename = "lbaOrdered", default)]
    pub lba_ordered: bool,
    #[serde(rename = "isRefsVolume")]
    pub is_refs_volume: bool,
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "refsCloneRequested")]
    pub refs_clone_requested: bool,
    #[serde(rename = "minBytes")]
    pub min_bytes: u64,
    #[serde(rename = "scannedFiles")]
    pub scanned_files: usize,
    #[serde(rename = "hardlinksSkipped", default)]
    pub hardlinks_skipped: usize,
    #[serde(rename = "alreadySharedFiles", default)]
    pub already_shared_files: usize,
    #[serde(rename = "cloudPlaceholdersSkipped", default)]
    pub cloud_placeholders_skipped: usize,
    #[serde(rename = "sizeBuckets")]
    pub size_buckets: usize,
    #[serde(rename = "partialBuckets")]
    pub partial_buckets: usize,
    #[serde(rename = "duplicateGroups")]
    pub duplicate_groups: usize,
    #[serde(rename = "duplicateFiles")]
    pub duplicate_files: usize,
    #[serde(rename = "reclaimableBytes")]
    pub reclaimable_bytes: u64,
    #[serde(rename = "reclaimableMb")]
    pub reclaimable_mb: f64,
    #[serde(rename = "clonedFiles")]
    pub cloned_files: usize,
    #[serde(rename = "clonedBytes")]
    pub cloned_bytes: u64,
    #[serde(rename = "clonedMb")]
    pub cloned_mb: f64,
    #[serde(rename = "linkedFiles", default)]
    pub linked_files: usize,
    #[serde(rename = "linkedBytes", default)]
    pub linked_bytes: u64,
    #[serde(rename = "linkedMb", default)]
    pub linked_mb: f64,
    #[serde(rename = "executionMode", default)]
    pub execution_mode: String,
    #[serde(rename = "skippedReasons")]
    pub skipped_reasons: BTreeMap<String, usize>,
    pub groups: Vec<DedupGroup>,
}
