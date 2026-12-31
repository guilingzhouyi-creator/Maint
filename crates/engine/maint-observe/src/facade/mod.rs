//! Shared T0 read-only service facade consumed uniformly by CLI, Stdio MCP, Open Bus HTTP/MCP, and Named Pipe.
//! Must compile cleanly under `--no-default-features --features telemetry-digest` (`maintd-user.exe`) with zero SQLite coupling.

pub mod capabilities;
pub mod collect;
pub mod config_integrations;
pub mod config_read;
pub mod host_tables;
pub mod net_compiled;
pub mod probes;
pub mod telemetry_query;
mod telemetry_query_logs;
mod telemetry_query_memory_file_cache;
mod telemetry_query_types;
pub mod topology;

pub use capabilities::{
    CapabilitiesInput, build_capabilities_payload, read_live_telemetry_binding,
    register_remediation_rule_counts,
};
pub use config_read::{
    ConfigReadView, ConfigTargetKind, FILE_GOVERNANCE_PROFILE_JSON,
    FILE_GOVERNANCE_PROFILE_LOCAL_JSON, FILE_INTEGRATIONS_JSON, FILE_INTEGRATIONS_LOCAL_JSON,
    IntegrationsCfg, build_config_domains_payload, load_base_json, load_default_json,
    load_effective_target_json, load_overlay_json, read_config_slice_payload,
    resolve_target_and_domain, resolve_target_paths_with_out, target_from_domain,
};
pub use host_tables::{
    HOST_TABLE_SPECS, HostTableId, HostTableSpec, PlatformSummaryRow, PortableHostTablesSnapshot,
    lookup_host_table_spec, query_portable_host_tables,
};
pub use net_compiled::build_network_compiled_payload;
pub use probes::{
    build_portable_host_hardware_payload, probe_doh_status, probe_net_verify, probe_tz_status,
    read_cached_token_analytics, sample_live_memory_file_cache_value,
};
pub use telemetry_query::{
    CachedJsonSessionProvider, DigestCacheFn, SessionLedgerProvider, SessionSectionQuery,
    TelemetryQueryReq, query_telemetry_report, read_bounded_json_text,
};
pub use topology::build_extensions_topology_payload;
