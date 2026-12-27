use super::types::{PathOriginSpec, RuleMatcherSpec, SemanticAnchor};
use crate::config::compact_de::{
    FromJsonVal, deserialize_obj_with, expect_obj_map, take_opt_field, take_req_field,
};
use serde::Deserialize;

impl FromJsonVal for PathOriginSpec {
    fn from_json_val(val: serde_json::Value) -> std::result::Result<Self, String> {
        let mut map = expect_obj_map(val)?;
        let kind: String = take_req_field(&mut map, "kind")?;
        let out = match kind.as_str() {
            "anchor" => {
                let raw_anchor = map
                    .remove("anchor")
                    .ok_or_else(|| "field `anchor`: missing".to_owned())?;
                let anchor: SemanticAnchor = crate::json_val::from_json_value(raw_anchor)
                    .map_err(|e| format!("field `anchor`: {e}"))?;
                let rel = take_opt_field(&mut map, "rel")?.unwrap_or_default();
                Self::Anchor { anchor, rel }
            }
            "tool_cache" => Self::ToolCache {
                key: take_req_field(&mut map, "key")?,
                fallback: take_opt_field(&mut map, "fallback")?.flatten(),
                sub: take_opt_field(&mut map, "sub")?.unwrap_or_default(),
            },
            "env_var" => Self::EnvVar {
                key: take_req_field(&mut map, "key")?,
                sub: take_opt_field(&mut map, "sub")?.unwrap_or_default(),
                fallback: take_opt_field(&mut map, "fallback")?.flatten(),
            },
            "logical_uri" => Self::LogicalUri {
                uri: take_req_field(&mut map, "uri")?,
            },
            "absolute" => Self::Absolute {
                path: take_req_field(&mut map, "path")?,
            },
            other => return Err(format!("unknown PathOriginSpec `{other}`")),
        };
        if let Some(extra) = map.keys().next() {
            return Err(format!("unknown field `{extra}` in PathOriginSpec"));
        }
        Ok(out)
    }
}

impl<'de> Deserialize<'de> for PathOriginSpec {
    fn deserialize<D: serde::de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        deserialize_obj_with(deserializer, |map| {
            <Self as FromJsonVal>::from_json_val(serde_json::Value::Object(map))
        })
    }
}

impl FromJsonVal for RuleMatcherSpec {
    fn from_json_val(val: serde_json::Value) -> std::result::Result<Self, String> {
        let mut map = expect_obj_map(val)?;
        let kind: String = take_req_field(&mut map, "kind")?;
        match kind.as_str() {
            "dir_size" => Ok(Self::DirSize),
            "aged_entries" => Ok(Self::AgedEntries {
                min_age_days: take_req_field(&mut map, "minAgeDays")?,
                exclude_regex: take_opt_field(&mut map, "excludeRegex")?.unwrap_or_default(),
                stale_swap_vhdx_hours: take_opt_field(&mut map, "staleSwapVhdxHours")?.flatten(),
            }),
            "keep_newest_subdirs" => Ok(Self::KeepNewestSubdirs {
                keep: take_req_field(&mut map, "keep")?,
            }),
            "versioned_subdirs" => Ok(Self::VersionedSubdirs {
                regex: take_req_field(&mut map, "regex")?,
                min_count: take_req_field(&mut map, "minCount")?,
                clean_obsolete: take_opt_field(&mut map, "cleanObsolete")?.unwrap_or(false),
                numeric_tail: take_opt_field(&mut map, "numericTail")?.unwrap_or(false),
                readonly_patterns: take_opt_field(&mut map, "readonlyPatterns")?
                    .unwrap_or_default(),
            }),
            "stale_vscode_workspaces" => Ok(Self::StaleVscodeWorkspaces),
            "sqlite_table_prune" => Ok(Self::SqliteTablePrune {
                table: take_req_field(&mut map, "table")?,
                check_integrity: take_opt_field(&mut map, "checkIntegrity")?.unwrap_or(false),
            }),
            "sqlite_health" => Ok(Self::SqliteHealth {
                table: take_opt_field(&mut map, "table")?.flatten(),
                count_sql: take_opt_field(&mut map, "countSql")?.flatten(),
                check_integrity: take_opt_field(&mut map, "checkIntegrity")?.unwrap_or(false),
                min_size_mb: take_opt_field(&mut map, "minSizeMb")?.unwrap_or(0.0),
            }),
            "zombie_empty_dirs" => Ok(Self::ZombieEmptyDirs {
                min_age_hours: take_opt_field(&mut map, "minAgeHours")?.unwrap_or(0),
            }),
            "aged_logs_and_backups" => Ok(Self::AgedLogsAndBackups {
                extensions: take_req_field(&mut map, "extensions")?,
                min_size_bytes: take_opt_field(&mut map, "minSizeBytes")?.unwrap_or(0),
                min_age_days: take_opt_field(&mut map, "minAgeDays")?.unwrap_or(0),
                exclude_path_regex: take_opt_field(&mut map, "excludePathRegex")?
                    .unwrap_or_default(),
            }),
            "recycle_bin_query" => Ok(Self::RecycleBinQuery),
            "orphan_registry_and_path_audit" => Ok(Self::OrphanRegistryAndPathAudit),
            "read_only_notice" => Ok(Self::ReadOnlyNotice),
            "glob_files" => Ok(Self::GlobFiles {
                patterns: take_req_field(&mut map, "patterns")?,
                exclude_patterns: take_opt_field(&mut map, "excludePatterns")?.unwrap_or_default(),
                min_age_days: take_opt_field(&mut map, "minAgeDays")?.unwrap_or(0),
                recursive: take_opt_field(&mut map, "recursive")?.unwrap_or(false),
            }),
            other => Err(format!("unknown RuleMatcherSpec `{other}`")),
        }
    }
}

impl<'de> Deserialize<'de> for RuleMatcherSpec {
    fn deserialize<D: serde::de::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        deserialize_obj_with(deserializer, |map| {
            <Self as FromJsonVal>::from_json_val(serde_json::Value::Object(map))
        })
    }
}
