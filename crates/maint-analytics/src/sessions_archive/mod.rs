//! Level 4 ultra-cold session sealing & 1-click lossless restoration
//! using FastCDC content-defined chunk deduplication and trained Zstd dictionary compression.

use crate::sessions_catalog::open_sessions_catalog;
use chrono::Utc;
use fastcdc::v2020::FastCDC;
use maint_core::config::{ArchiveVaultCfg, OutPaths};
use maint_core::error::{MaintError, Result};
use maint_core::sync::{sha256_bytes_raw, write_atomic_bytes};
use maint_core::{sha256_hex_bytes, FastHashMap};
use maint_win32::filesystem_ntfs::{
    walk_kernel_tree_with, DirVisitSink, KernelDirScanOpts, KernelEntryRef,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const PACK_MAGIC: &[u8; 8] = b"MAINTPK1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackedChunkRef {
    pub chunk_idx: usize,
    pub len: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackedFileEntry {
    pub original_path: String,
    pub rel_path: String,
    pub size_bytes: u64,
    pub sha256_hex: String,
    pub readonly: bool,
    pub chunks: Vec<PackedChunkRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ColdPackManifest {
    pub schema_version: u32,
    pub archive_id: String,
    pub agent: String,
    pub session_id: String,
    pub created_utc: String,
    pub dict_sha256_hex: String,
    pub zstd_level: i32,
    pub raw_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub chunk_sizes: Vec<usize>,
    pub files: Vec<PackedFileEntry>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedArchiveReceipt {
    pub archive_id: String,
    pub agent: String,
    pub session_id: String,
    pub pack_path: String,
    pub file_count: usize,
    pub raw_bytes: u64,
    pub packed_bytes: u64,
    pub dedup_saved_bytes: u64,
    pub used_dictionary: bool,
    pub removed_originals: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoredArchiveReceipt {
    pub archive_id: String,
    pub agent: String,
    pub session_id: String,
    pub files_restored: usize,
    pub bytes_restored: u64,
    pub verified_sha256: bool,
    pub restored_paths: Vec<String>,
}

fn sanitize_path_component(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn collect_source_files(sources: &[PathBuf]) -> Result<Vec<(PathBuf, String)>> {
    let mut out = Vec::new();
    for src in sources {
        if !src.exists() {
            continue;
        }
        if src.is_file() {
            let rel = src
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "session.dat".to_owned());
            out.push((src.clone(), rel));
        } else if src.is_dir() {
            let base_name = src
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "dir".to_owned());
            struct CollectSink<'a> {
                src: &'a Path,
                base_name: &'a str,
                out: std::sync::Mutex<Vec<(PathBuf, String)>>,
            }
            impl DirVisitSink for CollectSink<'_> {
                type Local = Vec<(PathBuf, String)>;
                fn on_file(&self, local: &mut Self::Local, entry: &KernelEntryRef<'_>) {
                    use std::os::windows::ffi::OsStringExt;
                    let p = entry
                        .parent_dir
                        .join(std::ffi::OsString::from_wide(entry.name_u16));
                    let rel_sub = p
                        .strip_prefix(self.src)
                        .map(|r| r.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_default();
                    local.push((p, format!("{}/{rel_sub}", self.base_name)));
                }
                fn merge(&self, locals: Vec<Self::Local>) {
                    if let Ok(mut g) = self.out.lock() {
                        for l in locals {
                            g.extend(l);
                        }
                    }
                }
            }
            let sink = CollectSink {
                src,
                base_name: &base_name,
                out: std::sync::Mutex::new(Vec::new()),
            };
            walk_kernel_tree_with(src, KernelDirScanOpts::default(), 1, false, &sink);
            if let Ok(collected) = sink.out.into_inner() {
                out.extend(collected);
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out.dedup_by(|a, b| a.0 == b.0);
    Ok(out)
}

fn ensure_session_zstd_dict(
    dict_path: &Path,
    samples: &[&[u8]],
    dict_kb: usize,
) -> Option<Vec<u8>> {
    if dict_path.is_file() {
        if let Ok(bytes) = fs::read(dict_path) {
            if !bytes.is_empty() {
                return Some(bytes);
            }
        }
    }
    let total_bytes: usize = samples.iter().map(|s| s.len()).sum();
    if total_bytes < 16 * 1024 || samples.len() < 4 {
        return None;
    }
    let max_size = (dict_kb.clamp(16, 256)) * 1024;
    if let Ok(dict) = zstd::dict::from_samples(samples, max_size) {
        if !dict.is_empty() {
            let _ = write_atomic_bytes(dict_path, &dict);
            return Some(dict);
        }
    }
    None
}

fn compress_payload_zstd(payload: &[u8], level: i32, dict: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity((payload.len() / 3).max(256));
    let lvl = level.clamp(1, 19);
    if let Some(d) = dict {
        let mut enc = zstd::stream::write::Encoder::with_dictionary(&mut out, lvl, d)
            .map_err(MaintError::Io)?;
        enc.write_all(payload).map_err(MaintError::Io)?;
        enc.finish().map_err(MaintError::Io)?;
    } else {
        let mut enc = zstd::stream::write::Encoder::new(&mut out, lvl).map_err(MaintError::Io)?;
        enc.write_all(payload).map_err(MaintError::Io)?;
        enc.finish().map_err(MaintError::Io)?;
    }
    Ok(out)
}

fn decompress_payload_zstd(compressed: &[u8], dict: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(d) = dict {
        let mut dec =
            zstd::stream::read::Decoder::with_dictionary(compressed, d).map_err(MaintError::Io)?;
        dec.read_to_end(&mut out).map_err(MaintError::Io)?;
    } else {
        let mut dec = zstd::stream::read::Decoder::new(compressed).map_err(MaintError::Io)?;
        dec.read_to_end(&mut out).map_err(MaintError::Io)?;
    }
    Ok(out)
}

fn encode_pack_bytes(manifest: &ColdPackManifest, compressed: &[u8]) -> Result<Vec<u8>> {
    let man_bytes = serde_json::to_vec(manifest)?;
    let man_len = u32::try_from(man_bytes.len()).map_err(|_| {
        MaintError::InvalidConfig("cold archive manifest exceeds u32 size limit".to_owned())
    })?;
    let mut blob = Vec::with_capacity(PACK_MAGIC.len() + 4 + man_bytes.len() + compressed.len());
    blob.extend_from_slice(PACK_MAGIC);
    blob.extend_from_slice(&man_len.to_le_bytes());
    blob.extend_from_slice(&man_bytes);
    blob.extend_from_slice(compressed);
    Ok(blob)
}

fn decode_pack_bytes(blob: &[u8]) -> Result<(ColdPackManifest, &[u8])> {
    if blob.len() < PACK_MAGIC.len() + 4 || &blob[..PACK_MAGIC.len()] != PACK_MAGIC {
        return Err(MaintError::InvalidConfig(
            "invalid .maintpack header magic".to_owned(),
        ));
    }
    let len_bytes: [u8; 4] = blob[PACK_MAGIC.len()..PACK_MAGIC.len() + 4]
        .try_into()
        .map_err(|_| MaintError::InvalidConfig("truncated .maintpack header".to_owned()))?;
    let man_len = u32::from_le_bytes(len_bytes) as usize;
    let man_start = PACK_MAGIC.len() + 4;
    let man_end = man_start
        .checked_add(man_len)
        .filter(|&end| end <= blob.len())
        .ok_or_else(|| MaintError::InvalidConfig("corrupted .maintpack manifest len".to_owned()))?;
    let manifest: ColdPackManifest = serde_json::from_slice(&blob[man_start..man_end])?;
    Ok((manifest, &blob[man_end..]))
}

/// Seal `sources` for `(agent, session_id)` into a FastCDC-deduplicated + Zstd-dictionary `.maintpack` archive,
/// verify round-trip SHA-256 reconstruction before optional original removal, and register in `sessions-catalog.sqlite`.
pub fn seal_cold_session<F>(
    out_dir: &Path,
    agent: &str,
    session_id: &str,
    sources: &[PathBuf],
    cfg: &ArchiveVaultCfg,
    remove_originals: bool,
    is_protected: F,
) -> Result<SealedArchiveReceipt>
where
    F: Fn(&Path) -> bool,
{
    let files = collect_source_files(sources)?;
    if files.is_empty() {
        return Err(MaintError::InvalidConfig(format!(
            "no files found to seal for {agent}/{session_id}"
        )));
    }
    for (p, _) in &files {
        if is_protected(p) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing to seal protected path {}",
                p.display()
            )));
        }
        if maint_win32::is_file_locked(p) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing to seal actively locked path {}",
                p.display()
            )));
        }
        let is_sqlite = p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
            ext.eq_ignore_ascii_case("db")
                || ext.eq_ignore_ascii_case("sqlite")
                || ext.eq_ignore_ascii_case("sqlite3")
        });
        if is_sqlite && maint_win32::sqlite_has_active_sidecar(p) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing to seal SQLite DB with active WAL/journal sidecar {}",
                p.display()
            )));
        }
    }

    let min_sz = (cfg.fastcdc_min_kb.clamp(2, 64) as usize) * 1024;
    let avg_sz = (cfg.fastcdc_avg_kb.clamp(cfg.fastcdc_min_kb, 128) as usize) * 1024;
    let max_sz = (cfg.fastcdc_max_kb.clamp(cfg.fastcdc_avg_kb, 512) as usize) * 1024;

    let mut raw_blobs: Vec<Vec<u8>> = Vec::with_capacity(files.len());
    for (p, _) in &files {
        let data = fs::read(p).map_err(|source| MaintError::IoPath {
            path: p.clone(),
            source,
        })?;
        raw_blobs.push(data);
    }

    // Build dictionary samples from small chunks/lines of source payloads when dictionary not yet trained.
    let mut chunk_slices: Vec<&[u8]> = Vec::new();
    for blob in &raw_blobs {
        if blob.len() >= 1024 {
            let cut = blob.len().min(64 * 1024);
            for win in blob[..cut].chunks(4096) {
                chunk_slices.push(win);
                if chunk_slices.len() >= 32 {
                    break;
                }
            }
        }
        if chunk_slices.len() >= 32 {
            break;
        }
    }

    let op = OutPaths::new(out_dir);
    let dict_path = op.session_zstd_dict();
    let dict_opt = ensure_session_zstd_dict(&dict_path, &chunk_slices, cfg.zstd_dict_kb);
    let dict_sha256_hex = dict_opt
        .as_deref()
        .map(sha256_hex_bytes)
        .unwrap_or_default();
    if let Some(ref d_bytes) = dict_opt {
        if let Some(parent) = dict_path.parent() {
            let ver_dict = parent.join("dicts").join(format!(
                "{}.zdict",
                &dict_sha256_hex[..16.min(dict_sha256_hex.len())]
            ));
            if !ver_dict.is_file() {
                let _ = write_atomic_bytes(&ver_dict, d_bytes);
            }
        }
    }

    let mut chunk_index_by_hash: FastHashMap<[u8; 32], usize> = FastHashMap::default();
    let mut unique_chunks: Vec<u8> = Vec::new();
    let mut chunk_sizes: Vec<usize> = Vec::new();
    let mut packed_entries: Vec<PackedFileEntry> = Vec::with_capacity(files.len());
    let mut raw_bytes = 0u64;
    let mut unique_bytes = 0u64;

    for ((src_path, rel_path), data) in files.iter().zip(raw_blobs.iter()) {
        raw_bytes = raw_bytes.saturating_add(data.len() as u64);
        let digest_hex = sha256_hex_bytes(data);
        let readonly = fs::metadata(src_path)
            .map(|m| m.permissions().readonly())
            .unwrap_or(false);
        let mut refs = Vec::new();
        if data.is_empty() {
            // Empty files require 0 chunks.
        } else if data.len() <= min_sz {
            let ch = sha256_bytes_raw(data);
            let idx = match chunk_index_by_hash.get(&ch) {
                Some(&existing) => existing,
                None => {
                    let ni = chunk_sizes.len();
                    chunk_sizes.push(data.len());
                    unique_chunks.extend_from_slice(data);
                    unique_bytes = unique_bytes.saturating_add(data.len() as u64);
                    chunk_index_by_hash.insert(ch, ni);
                    ni
                }
            };
            refs.push(PackedChunkRef {
                chunk_idx: idx,
                len: data.len(),
            });
        } else {
            let chunker = FastCDC::new(data, min_sz, avg_sz, max_sz);
            for chunk in chunker {
                let slice = &data[chunk.offset..chunk.offset + chunk.length];
                let ch = sha256_bytes_raw(slice);
                let idx = match chunk_index_by_hash.get(&ch) {
                    Some(&existing) => existing,
                    None => {
                        let ni = chunk_sizes.len();
                        chunk_sizes.push(slice.len());
                        unique_chunks.extend_from_slice(slice);
                        unique_bytes = unique_bytes.saturating_add(slice.len() as u64);
                        chunk_index_by_hash.insert(ch, ni);
                        ni
                    }
                };
                refs.push(PackedChunkRef {
                    chunk_idx: idx,
                    len: slice.len(),
                });
            }
        }
        packed_entries.push(PackedFileEntry {
            original_path: src_path.display().to_string(),
            rel_path: rel_path.clone(),
            size_bytes: data.len() as u64,
            sha256_hex: digest_hex,
            readonly,
            chunks: refs,
        });
    }

    let dedup_saved_bytes = raw_bytes.saturating_sub(unique_bytes);
    let now = Utc::now();
    let ym = now.format("%Y-%m").to_string();
    let archive_id = format!(
        "arch-{}-{}-{}",
        sanitize_path_component(agent),
        sanitize_path_component(session_id),
        now.format("%Y%m%d%H%M%S")
    );
    let manifest = ColdPackManifest {
        schema_version: 1,
        archive_id: archive_id.clone(),
        agent: agent.to_owned(),
        session_id: session_id.to_owned(),
        created_utc: now.to_rfc3339(),
        dict_sha256_hex,
        zstd_level: cfg.zstd_level,
        raw_bytes,
        dedup_saved_bytes,
        chunk_sizes,
        files: packed_entries,
    };

    let compressed = compress_payload_zstd(&unique_chunks, cfg.zstd_level, dict_opt.as_deref())?;
    let pack_blob = encode_pack_bytes(&manifest, &compressed)?;

    // Self-check round-trip integrity in memory before persisting/removing originals.
    verify_pack_blob_roundtrip(&pack_blob, dict_opt.as_deref())?;

    let pack_dir = op
        .session_archives_dir()
        .join(sanitize_path_component(agent))
        .join(ym);
    fs::create_dir_all(&pack_dir)?;
    let pack_path = pack_dir.join(format!("{archive_id}.maintpack"));
    write_atomic_bytes(&pack_path, &pack_blob)?;

    let con = open_sessions_catalog(out_dir)?;
    let man_json = serde_json::to_string(&manifest)?;
    con.execute(
        "INSERT OR REPLACE INTO cold_archives(
            archive_id, agent, session_id, pack_path, manifest_json,
            file_count, raw_bytes, packed_bytes, dedup_saved_bytes, created_utc, state
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'sealed')",
        params![
            archive_id,
            agent,
            session_id,
            pack_path.display().to_string(),
            man_json,
            files.len() as i64,
            raw_bytes as i64,
            pack_blob.len() as i64,
            dedup_saved_bytes as i64,
            manifest.created_utc,
        ],
    )?;

    let mut removed_originals = false;
    if remove_originals {
        for (p, _) in &files {
            if p.is_file() {
                if let Ok(m) = fs::metadata(p) {
                    if m.permissions().readonly() {
                        let mut perms = m.permissions();
                        #[allow(clippy::permissions_set_readonly_false)]
                        perms.set_readonly(false);
                        let _ = fs::set_permissions(p, perms);
                    }
                }
                if let Err(source) = fs::remove_file(p) {
                    return Err(MaintError::IoPath {
                        path: p.clone(),
                        source,
                    });
                }
            }
        }
        for src in sources {
            if src.is_dir() {
                struct HasFileSink {
                    has_file: std::sync::atomic::AtomicBool,
                }
                impl DirVisitSink for HasFileSink {
                    type Local = ();
                    fn should_enter_dir(
                        &self,
                        _local: &mut Self::Local,
                        _entry: &KernelEntryRef<'_>,
                    ) -> bool {
                        !self.has_file.load(std::sync::atomic::Ordering::Relaxed)
                    }
                    fn on_file(&self, _local: &mut Self::Local, _entry: &KernelEntryRef<'_>) {
                        self.has_file
                            .store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                    fn merge(&self, _locals: Vec<Self::Local>) {}
                }
                let sink = HasFileSink {
                    has_file: std::sync::atomic::AtomicBool::new(false),
                };
                walk_kernel_tree_with(src, KernelDirScanOpts::default(), 1, false, &sink);
                if !sink.has_file.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = fs::remove_dir_all(src);
                }
            }
        }
        con.execute(
            "UPDATE agent_sessions SET archive_state = 'sealed', archive_id = ?1
             WHERE agent = ?2 AND session_id = ?3",
            params![archive_id, agent, session_id],
        )?;
        removed_originals = true;
    }

    Ok(SealedArchiveReceipt {
        archive_id,
        agent: agent.to_owned(),
        session_id: session_id.to_owned(),
        pack_path: pack_path.display().to_string(),
        file_count: files.len(),
        raw_bytes,
        packed_bytes: pack_blob.len() as u64,
        dedup_saved_bytes,
        used_dictionary: dict_opt.is_some(),
        removed_originals,
    })
}

fn reconstruct_chunk_offsets(
    manifest: &ColdPackManifest,
    unique_buf: &[u8],
) -> Result<Vec<(usize, usize)>> {
    let mut offsets = Vec::with_capacity(manifest.chunk_sizes.len());
    let mut cursor = 0usize;
    for &sz in &manifest.chunk_sizes {
        let end = cursor
            .checked_add(sz)
            .filter(|&e| e <= unique_buf.len())
            .ok_or_else(|| {
                MaintError::InvalidConfig(
                    "cold archive chunk table exceeds payload size".to_owned(),
                )
            })?;
        offsets.push((cursor, end));
        cursor = end;
    }
    Ok(offsets)
}

fn verify_pack_blob_roundtrip(blob: &[u8], dict: Option<&[u8]>) -> Result<()> {
    let (manifest, comp) = decode_pack_bytes(blob)?;
    let unique_buf = decompress_payload_zstd(comp, dict)?;
    let offsets = reconstruct_chunk_offsets(&manifest, &unique_buf)?;
    for entry in &manifest.files {
        let mut reconstructed = Vec::with_capacity(entry.size_bytes as usize);
        for cr in &entry.chunks {
            let &(s, e) = offsets.get(cr.chunk_idx).ok_or_else(|| {
                MaintError::InvalidConfig("invalid chunk_idx in cold archive".to_owned())
            })?;
            reconstructed.extend_from_slice(&unique_buf[s..e]);
        }
        if sha256_hex_bytes(&reconstructed) != entry.sha256_hex {
            return Err(MaintError::InvalidConfig(format!(
                "round-trip SHA-256 mismatch on cold archive entry `{}`",
                entry.rel_path
            )));
        }
    }
    Ok(())
}

/// Losslessly restore a Level 4 sealed `.maintpack` archive back to exact original paths with SHA-256 verification.
pub fn restore_cold_session<F>(
    out_dir: &Path,
    archive_id: &str,
    dry_run: bool,
    verify_sha256: bool,
    is_protected: F,
) -> Result<RestoredArchiveReceipt>
where
    F: Fn(&Path) -> bool,
{
    let con = open_sessions_catalog(out_dir)?;
    let (pack_path_str, agent, session_id): (String, String, String) = con.query_row(
        "SELECT pack_path, agent, session_id FROM cold_archives WHERE archive_id = ?1",
        [archive_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let pack_path = PathBuf::from(pack_path_str);
    let blob = fs::read(&pack_path).map_err(|source| MaintError::IoPath {
        path: pack_path.clone(),
        source,
    })?;
    let (manifest, comp) = decode_pack_bytes(&blob)?;
    let dict_opt = if manifest.dict_sha256_hex.is_empty() {
        None
    } else {
        let dp = OutPaths::new(out_dir).session_zstd_dict();
        let ver_dp = dp.parent().map(|parent| {
            parent.join("dicts").join(format!(
                "{}.zdict",
                &manifest.dict_sha256_hex[..16.min(manifest.dict_sha256_hex.len())]
            ))
        });
        let chosen = ver_dp.filter(|vp| vp.is_file()).unwrap_or(dp);
        let bytes = fs::read(&chosen).map_err(|source| MaintError::IoPath {
            path: chosen,
            source,
        })?;
        if sha256_hex_bytes(&bytes) != manifest.dict_sha256_hex {
            return Err(MaintError::InvalidConfig(
                "Zstd dictionary SHA-256 mismatch during cold archive restore".to_owned(),
            ));
        }
        Some(bytes)
    };
    let unique_buf = decompress_payload_zstd(comp, dict_opt.as_deref())?;
    let offsets = reconstruct_chunk_offsets(&manifest, &unique_buf)?;

    let mut restored_paths = Vec::with_capacity(manifest.files.len());
    let mut bytes_restored = 0u64;
    for entry in &manifest.files {
        let dest = PathBuf::from(&entry.original_path);
        if is_protected(&dest) {
            return Err(MaintError::InvalidConfig(format!(
                "refusing cold archive restore into protected path {}",
                dest.display()
            )));
        }
        let mut buf = Vec::with_capacity(entry.size_bytes as usize);
        for cr in &entry.chunks {
            let &(s, e) = offsets.get(cr.chunk_idx).ok_or_else(|| {
                MaintError::InvalidConfig("invalid chunk_idx in cold archive".to_owned())
            })?;
            buf.extend_from_slice(&unique_buf[s..e]);
        }
        if verify_sha256 && sha256_hex_bytes(&buf) != entry.sha256_hex {
            return Err(MaintError::InvalidConfig(format!(
                "SHA-256 verification failed restoring {}",
                entry.original_path
            )));
        }
        if !dry_run {
            write_atomic_bytes(&dest, &buf)?;
            if entry.readonly {
                if let Ok(m) = fs::metadata(&dest) {
                    let mut p = m.permissions();
                    p.set_readonly(true);
                    let _ = fs::set_permissions(&dest, p);
                }
            }
        }
        bytes_restored = bytes_restored.saturating_add(buf.len() as u64);
        restored_paths.push(entry.original_path.clone());
    }

    if !dry_run {
        let now_utc = Utc::now().to_rfc3339();
        let _ = con.execute(
            "UPDATE cold_archives SET state = 'restored', restored_utc = ?1 WHERE archive_id = ?2",
            params![now_utc, archive_id],
        );
        let _ = con.execute(
            "UPDATE agent_sessions SET archive_state = 'active', archive_id = ''
             WHERE agent = ?1 AND session_id = ?2",
            params![agent, session_id],
        );
    }

    Ok(RestoredArchiveReceipt {
        archive_id: archive_id.to_owned(),
        agent,
        session_id,
        files_restored: restored_paths.len(),
        bytes_restored,
        verified_sha256: verify_sha256,
        restored_paths,
    })
}

/// Inspect cold archive entries in `sessions-catalog.sqlite` without reading `.maintpack` files.
pub fn open_readonly_pack_manifest(pack_path: &Path) -> Result<ColdPackManifest> {
    let mut f = File::open(pack_path).map_err(|source| MaintError::IoPath {
        path: pack_path.to_path_buf(),
        source,
    })?;
    let mut prefix = [0u8; 4096];
    let n = f.read(&mut prefix).map_err(MaintError::Io)?;
    if n < PACK_MAGIC.len() + 4 || &prefix[..PACK_MAGIC.len()] != PACK_MAGIC {
        return Err(MaintError::InvalidConfig(
            "invalid .maintpack header".to_owned(),
        ));
    }
    let lb: [u8; 4] = prefix[PACK_MAGIC.len()..PACK_MAGIC.len() + 4]
        .try_into()
        .map_err(|_| MaintError::InvalidConfig("truncated .maintpack header".to_owned()))?;
    let man_len = u32::from_le_bytes(lb) as usize;
    let total_need = PACK_MAGIC.len() + 4 + man_len;
    let mut full = Vec::with_capacity(total_need);
    full.extend_from_slice(&prefix[..n]);
    if full.len() < total_need {
        let rem = total_need - full.len();
        let mut tail = vec![0u8; rem];
        f.read_exact(&mut tail).map_err(MaintError::Io)?;
        full.extend_from_slice(&tail);
    }
    let manifest: ColdPackManifest =
        serde_json::from_slice(&full[PACK_MAGIC.len() + 4..total_need])?;
    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fastcdc_zstd_seal_and_lossless_restore_roundtrip() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let out_dir = td.path().join("out");
        let sess_dir = td.path().join("raw_session");
        let _ = fs::create_dir_all(&sess_dir);

        // Construct realistic repetitive session payloads (~180 KB) so FastCDC & Zstd dictionary both exercise deduplication.
        let preamble = "{\"role\":\"system\",\"content\":\"UNIVERSAL ENGINEERING GOVERNANCE RULES AND CONTEXT TEMPLATE\"}\n";
        let mut s1 = String::new();
        let mut s2 = String::new();
        for i in 0..400 {
            s1.push_str(preamble);
            s1.push_str(&format!(
                "{{\"role\":\"assistant\",\"step\":{i},\"text\":\"verified step outcome OK\"}}\n"
            ));
            s2.push_str(preamble);
            s2.push_str(&format!(
                "{{\"role\":\"assistant\",\"step\":{i},\"text\":\"verified step outcome OK\"}}\n"
            ));
        }
        let f1 = sess_dir.join("transcript.jsonl");
        let f2 = sess_dir.join("transcript_copy.jsonl");
        assert!(fs::write(&f1, s1.as_bytes()).is_ok());
        assert!(fs::write(&f2, s2.as_bytes()).is_ok());
        let expected_h1 = sha256_bytes_raw(s1.as_bytes());
        let expected_h2 = sha256_bytes_raw(s2.as_bytes());

        let cfg = ArchiveVaultCfg::default();
        let rec = seal_cold_session(
            &out_dir,
            "antigravity",
            "sess-roundtrip-01",
            &[f1.clone(), f2.clone()],
            &cfg,
            true,
            |_| false,
        );
        assert!(rec.is_ok(), "seal failed: {rec:?}");
        let Ok(sealed) = rec else { return };
        assert_eq!(sealed.file_count, 2);
        assert!(
            sealed.dedup_saved_bytes > 0,
            "expected FastCDC dedup across duplicate chunks"
        );
        assert!(sealed.packed_bytes < sealed.raw_bytes / 4);
        assert!(sealed.removed_originals);
        assert!(!f1.exists());
        assert!(!f2.exists());

        let rest = restore_cold_session(&out_dir, &sealed.archive_id, false, true, |_| false);
        assert!(rest.is_ok(), "restore failed: {rest:?}");
        let Ok(restored) = rest else { return };
        assert_eq!(restored.files_restored, 2);
        assert!(restored.verified_sha256);
        assert_eq!(
            fs::read(&f1).map(|b| sha256_bytes_raw(&b)).ok(),
            Some(expected_h1)
        );
        assert_eq!(
            fs::read(&f2).map(|b| sha256_bytes_raw(&b)).ok(),
            Some(expected_h2)
        );
    }
}
