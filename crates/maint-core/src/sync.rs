use crate::error::{MaintError, Result};
use sha2::{Digest, Sha256};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::Path;

/// Derive PowerShell-compatible `Local\PCMaint_<hash16>` mutex name for file keys (`Save-MaintRuntimeTrendEntry`).
#[must_use]
pub fn path_mutex_name(key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(key.to_ascii_lowercase().as_bytes());
    let digest = hasher.finalize();
    let hex_full = hex::encode_upper(digest);
    format!("Local\\PCMaint_{}", &hex_full[..16])
}

/// Derive PowerShell-compatible `Local\PCMaint_<safeKey>` mutex name (`Invoke-MaintMutex`).
#[must_use]
pub fn named_mutex_key(key: &str) -> String {
    let mut out = String::with_capacity(10 + key.len());
    out.push_str("Local\\PCMaint_");
    for ch in key.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

/// Atomic UTF-8 (no BOM, LF) file write via same-directory staging file + flush + rename.
pub fn write_atomic_utf8(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let pid = std::process::id();
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "maint".to_owned());
    let tmp_path = path.with_file_name(format!(".{file_name}.{pid}.tmp"));

    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|source| MaintError::IoPath {
                path: tmp_path.clone(),
                source,
            })?;
        f.write_all(content.as_bytes())
            .map_err(|source| MaintError::IoPath {
                path: tmp_path.clone(),
                source,
            })?;
        f.flush().map_err(|source| MaintError::IoPath {
            path: tmp_path.clone(),
            source,
        })?;
    }

    if let Err(err) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(MaintError::IoPath {
            path: path.to_path_buf(),
            source: err,
        });
    }
    Ok(())
}
