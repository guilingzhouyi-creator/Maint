pub mod digest;
pub mod redact;

pub use digest::{
    decode_uri_or_path, extract_engineering_artifacts, infer_workspace_from_texts_with,
    normalize_to_repo_root_with, parse_ts_flex, sha1_hex, sha1_hex8_pub, write_distilled_gz,
    DistilledDigest, DistilledTokens, EngineeringArtifacts, ExtractArtifactsInput,
    WorkspaceNormCfg,
};
pub use redact::{
    compact_dialogue_turns, redact_secret_text, strip_boilerplate, strip_media_bloat,
    summarize_tool_call, CompactTurn, RawTurn, ToolCallSummary, DISTILL_SCHEMA_VERSION,
};

#[cfg(feature = "sqlite-sessions")]
/// Open an existing SQLite database in read-only, no-mutex mode with a bounded busy timeout.
pub fn open_readonly_sqlite(
    path: &std::path::Path,
    busy_timeout_ms: u64,
) -> std::result::Result<rusqlite::Connection, rusqlite::Error> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let con = rusqlite::Connection::open_with_flags(path, flags)?;
    let _ = con.busy_timeout(std::time::Duration::from_millis(busy_timeout_ms));
    Ok(con)
}
