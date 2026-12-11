pub mod brain;
pub mod collector;
pub mod protobuf_db;
mod transcript_distill;

pub use collector::{collect_antigravity_family, AntigravityCollectCtx};
pub use protobuf_db::{
    cached_dir_stats, dir_stats_full, gb_f, is_uuid_name, join_native_rel, magpie_gob_matches_any,
    magpie_gob_matches_sqlite_session, mb_f, sha256_hex_str, stat_file_ntfs, AgentCandidates,
    AgentStats, CachedDirStats, SessionIndexRow, STATIC_ASSET_DIRS,
};
