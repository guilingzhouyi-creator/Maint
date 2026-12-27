//! Compact JSON object deserialization for nested `LoggingPolicy` configuration structs.

use super::{
    ComponentRotationCfg, DistillCfg, DomainClassifierRuleSpec, LifecycleCfg, ThirdPartyLogCfg,
    WinEventLogCfg,
};
use crate::compact_json_struct;

compact_json_struct!(DomainClassifierRuleSpec {
    "pattern" => pattern,
    "domain" => domain,
    "scope" => scope,
    "hintCmd" => hint_cmd,
});

compact_json_struct!(DistillCfg {
    "enabled" => enabled,
    "adjacentDays" => adjacent_days,
    "maxBundleBytes" => max_bundle_bytes,
    "maxBundleCount" => max_bundle_count,
    "dedupSignatures" => dedup_signatures,
    "anomalyRegex" => anomaly_regex,
    "ignoreLineRegex" => ignore_line_regex,
    "maxContextFiles" => max_context_files,
    "contextTailLines" => context_tail_lines,
    "externalTailLines" => external_tail_lines,
    "externalNoiseRegex" => external_noise_regex;
    serde:
    "externalReadOnlySources" => external_read_only_sources,
});

compact_json_struct!(LifecycleCfg {
    "hotWindowDays" => hot_window_days,
    "compressAfterDays" => compress_after_days,
    "compressLargeClosedLogsBytes" => compress_large_closed_logs_bytes,
    "compressLargeClosedLogsAfterHours" => compress_large_closed_logs_after_hours,
    "reclaimCompressedAfterDays" => reclaim_compressed_after_days,
    "reclaimStalePlainLogsAfterDays" => reclaim_stale_plain_logs_after_days,
    "uncompressedLogWarnDays" => uncompressed_log_warn_days,
    "maxTotalStorageMb" => max_total_storage_mb,
    "neverDelete" => never_delete,
    "protectedPatterns" => protected_patterns,
});

compact_json_struct!(ComponentRotationCfg {
    "maxFileBytes" => max_file_bytes,
    "keepArchives" => keep_archives,
    "mirrorWarnErrorToCentral" => mirror_warn_error_to_central,
    "redactLines" => redact_lines,
});

compact_json_struct!(ThirdPartyLogCfg {
    "enabled" => enabled,
    "separateDir" => separate_dir,
    "defaultMinLevel" => default_min_level,
    "maxFileBytes" => max_file_bytes,
    "keepArchives" => keep_archives,
    "mirrorWarnErrorToCentral" => mirror_warn_error_to_central,
    "redactLines" => redact_lines,
});

compact_json_struct!(WinEventLogCfg {
    "enabled" => enabled,
    "sourceName" => source_name,
    "minLevel" => min_level,
});
