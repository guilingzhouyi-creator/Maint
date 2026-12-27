mod artifacts;
mod workspace;

pub use artifacts::{EngineeringArtifacts, ExtractArtifactsInput, extract_engineering_artifacts};
pub use maint_core::redaction::sha1_hex;
pub use workspace::{
    WorkspaceNormCfg, decode_uri_or_path, infer_workspace_from_text_slices_with,
    infer_workspace_from_texts_with, normalize_to_repo_root_with, parse_ts_flex, parse_ts_i64,
    parse_ts_str,
};

use super::redact::CompactTurn;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use maint_core::error::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct SubagentDescriptorMeta {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub type_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state: String,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub spawn_step_index: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase", default)]
pub struct ChildSubagentRollupItem {
    pub session_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role_label: String,
    pub signal_score: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conclusions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub file_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DistilledTokens {
    #[serde(rename = "in")]
    pub in_tok: i64,
    #[serde(rename = "out")]
    pub out_tok: i64,
    pub cache: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DistilledDigest {
    pub schema: u32,
    pub agent: String,
    pub id: String,
    pub title: String,
    pub role: String,
    #[serde(rename = "parentId")]
    pub parent_id: String,
    pub workspace: String,
    #[serde(rename = "lastModifiedTs")]
    pub last_modified_ts: f64,
    #[serde(rename = "stepCount")]
    pub step_count: usize,
    #[serde(rename = "transcriptLines")]
    pub transcript_lines: usize,
    pub requests: i64,
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub models: Vec<String>,
    pub tokens: DistilledTokens,
    #[serde(
        rename = "topTools",
        skip_serializing_if = "BTreeMap::is_empty",
        default
    )]
    pub top_tools: BTreeMap<String, usize>,
    pub headings: Vec<String>,
    #[serde(rename = "filePaths")]
    pub file_paths: Vec<String>,
    pub symbols: Vec<String>,
    pub commands: Vec<String>,
    #[serde(rename = "kindHint")]
    pub kind_hint: String,
    #[serde(rename = "signalScore")]
    pub signal_score: u32,
    #[serde(rename = "userHead")]
    pub user_head: Vec<String>,
    pub conclusions: Vec<String>,
    pub dialogue: Vec<CompactTurn>,
    #[serde(rename = "errorsCount")]
    pub errors_count: usize,
    #[serde(rename = "errorsSample")]
    pub errors_sample: Vec<String>,
    #[serde(
        rename = "subagentMeta",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub subagent_meta: Option<SubagentDescriptorMeta>,
    #[serde(
        rename = "subagentRollups",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub subagent_rollups: Vec<ChildSubagentRollupItem>,
}

/// Write compacted V3 dialogue digest atomically as `<out>.json.gz` (single-pass streaming encoder).
pub fn write_distilled_gz(digest: &DistilledDigest, out_gz: &Path) -> Result<()> {
    if let Some(parent) = out_gz.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = out_gz.with_extension("tmp");
    let write_res: Result<()> = (|| {
        let mut raw = maint_core::global_io_buffer_pool().acquire();
        raw.clear();
        serde_json::to_writer(&mut *raw, digest)?;
        let f = File::create(&tmp_path)?;
        let bw = std::io::BufWriter::with_capacity(8192, f);
        let mut gz = GzEncoder::new(bw, Compression::new(4));
        std::io::Write::write_all(&mut gz, &raw)?;
        let mut bw = gz.finish()?;
        std::io::Write::flush(&mut bw)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = std::fs::rename(&tmp_path, out_gz) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

/// Read and decode a distilled `.json.gz` capsule back into `DistilledDigest`.
pub fn read_distilled_gz(in_gz: &Path) -> Result<DistilledDigest> {
    let compressed = std::fs::read(in_gz)?;
    let mut dec = GzDecoder::new(compressed.as_slice());
    let mut json_buf = Vec::with_capacity(compressed.len().saturating_mul(3).max(4096));
    std::io::Read::read_to_end(&mut dec, &mut json_buf)?;
    let parsed: DistilledDigest = maint_core::from_json_bytes(&json_buf)?;
    Ok(parsed)
}
