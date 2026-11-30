use std::path::PathBuf;
use thiserror::Error;

/// Canonical typed error hierarchy for `maint-*` crates.
#[derive(Debug, Error)]
pub enum MaintError {
    #[error("I/O error on {path}: {source}")]
    IoPath {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON parse/serialize error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Regex compile error: {0}")]
    Regex(#[from] regex::Error),

    #[error("Win32 API call `{api}` failed (code={code}): {detail}")]
    Win32 {
        api: &'static str,
        code: u32,
        detail: String,
    },

    #[error("Administrator privileges required for `{op}`")]
    RequiresAdmin { op: &'static str },

    #[error("Protected path refused `{path}`")]
    ProtectedPath { path: String },

    #[error("Invalid configuration or argument: {0}")]
    InvalidConfig(String),

    #[error("External process `{cmd}` failed (exit={exit_code}): {stderr}")]
    ExternalCommand {
        cmd: String,
        exit_code: i32,
        stderr: String,
    },

    #[error("Storage/database error: {0}")]
    Database(String),
}

#[cfg(feature = "sqlite")]
impl From<rusqlite::Error> for MaintError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Database(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, MaintError>;
