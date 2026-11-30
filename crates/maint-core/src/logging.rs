use crate::config::{expand_env_vars, LoggingPolicy};
use crate::error::{MaintError, Result};
use crate::redaction::redact_text;
use crate::sync::{named_mutex_key, with_named_mutex};
use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use windows_sys::Win32::Globalization::{
    GetACP, GetOEMCP, MultiByteToWideChar, CP_ACP, CP_OEMCP, MB_ERR_INVALID_CHARS,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CheckTokenMembership, FreeSid, SID_IDENTIFIER_AUTHORITY,
};
use windows_sys::Win32::System::Console::{SetConsoleCP, SetConsoleOutputCP};
use winreg::enums::HKEY_LOCAL_MACHINE;
use winreg::RegKey;

const SECURITY_BUILTIN_DOMAIN_RID_U32: u32 = 0x0000_0020;
const DOMAIN_ALIAS_RID_ADMINS: u32 = 0x0000_0220;

/// Switch attached Windows console code pages to UTF-8 (65001) so CLI Chinese text renders cleanly in cmd/PS5.1.
pub fn enable_utf8_console() {
    // SAFETY: `SetConsoleOutputCP` and `SetConsoleCP` take a scalar codepage ID with no pointer arguments.
    unsafe {
        let _ = SetConsoleOutputCP(65001);
        let _ = SetConsoleCP(65001);
    }
}

fn try_decode_mbcs(bytes: &[u8], codepage: u32, flags: u32) -> Option<String> {
    let Ok(in_len) = i32::try_from(bytes.len()) else {
        return None;
    };
    if in_len == 0 {
        return Some(String::new());
    }
    // SAFETY: probe pass with `cchWideChar = 0` computes required UTF-16 units without writing.
    let wide_len = unsafe {
        MultiByteToWideChar(
            codepage,
            flags,
            bytes.as_ptr(),
            in_len,
            std::ptr::null_mut(),
            0,
        )
    };
    if wide_len <= 0 {
        return None;
    }
    let mut wide = vec![0u16; wide_len as usize];
    // SAFETY: `wide` holds `wide_len` elements and `bytes` holds `in_len` bytes.
    let written = unsafe {
        MultiByteToWideChar(
            codepage,
            flags,
            bytes.as_ptr(),
            in_len,
            wide.as_mut_ptr(),
            wide_len,
        )
    };
    if written <= 0 {
        return None;
    }
    wide.truncate(written as usize);
    Some(String::from_utf16_lossy(&wide))
}

fn decode_utf16le_bytes(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
        .collect();
    String::from_utf16_lossy(&units).replace('\0', "")
}

fn system_nls_codepages() -> (u32, u32) {
    static NLS: OnceLock<(u32, u32)> = OnceLock::new();
    *NLS.get_or_init(|| {
        let mut oem = 0u32;
        let mut acp = 0u32;
        if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Control\Nls\CodePage")
        {
            oem = k
                .get_value::<String, _>("OEMCP")
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            acp = k
                .get_value::<String, _>("ACP")
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
        }
        // SAFETY: scalar Win32 queries with no preconditions.
        unsafe {
            if oem == 0 {
                oem = GetOEMCP();
            }
            if acp == 0 {
                acp = GetACP();
            }
        }
        (oem, acp)
    })
}

/// Decode child-process stdout/stderr bytes cleanly across UTF-16LE, UTF-8, OS OEMCP/ACP (bypassing UTF-8 manifest override), and ACP.
#[must_use]
pub fn decode_win_cli_bytes(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return decode_utf16le_bytes(rest);
    }
    if bytes.len() >= 4 && bytes.len().is_multiple_of(2) {
        let pairs = bytes.len() / 2;
        let nul_odd = bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
        let non_nul_even = bytes.iter().step_by(2).filter(|&&b| b != 0).count();
        if non_nul_even > 0 && nul_odd * 2 >= pairs {
            return decode_utf16le_bytes(bytes);
        }
    }
    let clean = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if let Ok(utf8_s) = std::str::from_utf8(clean) {
        return utf8_s.to_owned();
    }
    let (nls_oem, nls_acp) = system_nls_codepages();
    for &cp in &[nls_oem, nls_acp] {
        if cp != 0 && cp != 65001 {
            if let Some(s) = try_decode_mbcs(clean, cp, MB_ERR_INVALID_CHARS) {
                return s;
            }
        }
    }
    // SAFETY: scalar Win32 query.
    let active_oem = unsafe { GetOEMCP() };
    // SAFETY: scalar Win32 query.
    let active_acp = unsafe { GetACP() };
    if active_oem != 65001 {
        if let Some(s) = try_decode_mbcs(clean, CP_OEMCP, MB_ERR_INVALID_CHARS) {
            return s;
        }
    }
    if active_acp != 65001 {
        if let Some(s) = try_decode_mbcs(clean, CP_ACP, MB_ERR_INVALID_CHARS)
            .or_else(|| try_decode_mbcs(clean, CP_ACP, 0))
        {
            return s;
        }
    }
    if nls_oem != 0 && nls_oem != 65001 {
        if let Some(s) = try_decode_mbcs(clean, nls_oem, 0) {
            return s;
        }
    }
    String::from_utf8_lossy(clean).into_owned()
}

/// Check whether current process token holds builtin Administrators membership (`IsInRole`).
#[must_use]
pub fn is_current_process_admin() -> bool {
    let nt_auth = SID_IDENTIFIER_AUTHORITY {
        Value: [0, 0, 0, 0, 0, 5],
    };
    let mut admin_sid: *mut std::ffi::c_void = std::ptr::null_mut();
    // SAFETY: valid SECURITY_NT_AUTHORITY `[0,0,0,0,0,5]` and two subauthorities (`SECURITY_BUILTIN_DOMAIN_RID`, `DOMAIN_ALIAS_RID_ADMINS`).
    let alloc_ok = unsafe {
        AllocateAndInitializeSid(
            &nt_auth,
            2,
            SECURITY_BUILTIN_DOMAIN_RID_U32,
            DOMAIN_ALIAS_RID_ADMINS,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut admin_sid,
        ) != 0
    };
    if !alloc_ok || admin_sid.is_null() {
        return false;
    }
    let mut is_member: i32 = 0;
    // SAFETY: `admin_sid` was initialized above; `FreeSid` matches `AllocateAndInitializeSid`.
    unsafe {
        let ok = CheckTokenMembership(std::ptr::null_mut(), admin_sid, &mut is_member) != 0;
        FreeSid(admin_sid);
        ok && is_member != 0
    }
}

/// Generate a monotonic-stamped operation identifier (`<prefix>-YYYYMMDD-HHMMSSZ-<4hex>`).
#[must_use]
pub fn new_op_id(prefix: &str) -> String {
    let now = Utc::now();
    let nanos = now.timestamp_subsec_nanos();
    let pid = std::process::id();
    let mix = ((nanos >> 4) ^ (pid.wrapping_mul(2654435761))) & 0xFFFF;
    format!("{}-{}Z-{:04x}", prefix, now.format("%Y%m%d-%H%M%S"), mix)
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
}

impl LogLevel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Serialize)]
struct MaintEventRecord<'a> {
    ts: String,
    level: &'static str,
    component: &'a str,
    event: &'a str,
    #[serde(rename = "opId")]
    op_id: &'a str,
    pid: u32,
    elevated: bool,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<&'a Value>,
}

/// Parameters packed cleanly for `write_maint_event`.
#[derive(Debug, Clone, Copy)]
pub struct MaintEvent<'a> {
    pub out_dir: Option<&'a Path>,
    pub main_dir: &'a Path,
    pub component: &'a str,
    pub event: &'a str,
    pub message: &'a str,
    pub level: LogLevel,
    pub op_id: &'a str,
    pub data: Option<&'a Value>,
}

/// Append a structured JSONL + aligned text event into `logs\{maintenance.jsonl,maintenance.log}` under `CentralLog` mutex.
pub fn write_maint_event(ev: MaintEvent<'_>) -> Result<()> {
    let cfg = LoggingPolicy::load_or_default(ev.main_dir);
    let log_dir = match ev.out_dir {
        Some(d) => d.join("logs"),
        None => PathBuf::from(expand_env_vars(&cfg.log_dir)),
    };
    if !log_dir.exists() {
        std::fs::create_dir_all(&log_dir).map_err(|source| MaintError::IoPath {
            path: log_dir.clone(),
            source,
        })?;
    }

    let now_iso = Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let clean_msg = redact_text(ev.message);
    let rec = MaintEventRecord {
        ts: now_iso.clone(),
        level: ev.level.as_str(),
        component: ev.component,
        event: ev.event,
        op_id: ev.op_id,
        pid: std::process::id(),
        elevated: is_current_process_admin(),
        message: clean_msg.clone(),
        data: ev.data,
    };
    let mut json_line = serde_json::to_string(&rec)?;
    json_line.push('\n');
    let text_line = format!(
        "{now_iso} [{:<5}] [{}] [{}] {clean_msg}\n",
        ev.level.as_str(),
        ev.component,
        ev.op_id
    );

    let jsonl_path = log_dir.join(&cfg.central_jsonl);
    let text_path = log_dir.join(&cfg.central_text);
    let mtx_name = named_mutex_key("CentralLog");

    with_named_mutex(&mtx_name, 1500, || {
        let _ = rotate_log_file(&jsonl_path, cfg.max_file_bytes, cfg.keep_archives, false);
        let _ = rotate_log_file(&text_path, cfg.max_file_bytes, cfg.keep_archives, false);
        append_raw(&jsonl_path, json_line.as_bytes())?;
        append_raw(&text_path, text_line.as_bytes())?;
        Ok(())
    })
}

pub fn append_raw(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent).map_err(|source| MaintError::IoPath {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
    f.write_all(bytes).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Compress a file to `.gz` via staging `.tmp` rename and return saved byte count.
pub fn compress_file_to_gz(path: &Path, delete_source: bool) -> Result<Option<(PathBuf, u64)>> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(None);
    };
    if !meta.is_file() || path.extension().is_some_and(|e| e == "gz") {
        return Ok(None);
    }
    let orig_len = meta.len();
    let mtime = meta.modified().ok();
    let mut gz_path = PathBuf::from(format!("{}.gz", path.display()));
    if gz_path.exists() {
        let stamp = mtime
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(Utc::now)
            .format("%Y%m%d%H%M%S");
        gz_path = PathBuf::from(format!("{}.{stamp}.gz", path.display()));
    }
    let tmp_path = PathBuf::from(format!("{}.tmp", gz_path.display()));
    {
        let mut src = File::open(path).map_err(|source| MaintError::IoPath {
            path: path.to_path_buf(),
            source,
        })?;
        let out_file = File::create(&tmp_path).map_err(|source| MaintError::IoPath {
            path: tmp_path.clone(),
            source,
        })?;
        let mut enc = GzEncoder::new(out_file, Compression::best());
        std::io::copy(&mut src, &mut enc)?;
        let out_file = enc.finish()?;
        out_file.sync_all()?;
    }
    let tmp_len = std::fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0);
    if tmp_len == 0 {
        let _ = std::fs::remove_file(&tmp_path);
        return Ok(None);
    }
    std::fs::rename(&tmp_path, &gz_path).map_err(|source| MaintError::IoPath {
        path: gz_path.clone(),
        source,
    })?;
    if let Some(mt) = mtime {
        if let Ok(f) = OpenOptions::new().write(true).open(&gz_path) {
            let _ = f.set_modified(mt);
        }
    }
    if delete_source {
        let _ = std::fs::remove_file(path);
    }
    Ok(Some((gz_path, orig_len.saturating_sub(tmp_len))))
}

/// Rotate file if length exceeds `max_bytes`; gzip-compress rotated shard and prune beyond `keep_archives`.
pub fn rotate_log_file(
    path: &Path,
    max_bytes: u64,
    keep_archives: usize,
    use_proxy_stamp_fmt: bool,
) -> Result<bool> {
    let Ok(meta) = std::fs::metadata(path) else {
        return Ok(false);
    };
    if !meta.is_file() || meta.len() <= max_bytes {
        return Ok(false);
    }
    let Some(dir) = path.parent() else {
        return Ok(false);
    };
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "log".to_owned());
    let ext = path
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();

    let stamp = if use_proxy_stamp_fmt {
        Utc::now().format("%Y%m%d-%H%M%S").to_string()
    } else {
        format!("{}Z", Utc::now().format("%Y%m%d-%H%M%S"))
    };

    let mut dest = dir.join(format!("{stem}.{stamp}{ext}"));
    let mut suffix = 1usize;
    while dest.exists() || PathBuf::from(format!("{}.gz", dest.display())).exists() {
        dest = dir.join(format!("{stem}.{stamp}-{suffix}{ext}"));
        suffix += 1;
    }
    if std::fs::rename(path, &dest).is_err() {
        return Ok(false);
    }
    let _ = compress_file_to_gz(&dest, true);

    let arch_rx_str = format!(
        r"^{}\.\d{{8}}-\d{{6}}(?:-\d+)?Z?{}(?:\.gz)?$",
        regex::escape(&stem),
        regex::escape(&ext)
    );
    if let Ok(rx) = Regex::new(&arch_rx_str) {
        if let Ok(entries) = std::fs::read_dir(dir) {
            let mut matched: Vec<(std::time::SystemTime, PathBuf)> = entries
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let p = e.path();
                    let name = p.file_name()?.to_string_lossy().into_owned();
                    if rx.is_match(&name) {
                        let m = e
                            .metadata()
                            .ok()
                            .and_then(|md| md.modified().ok())
                            .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                        Some((m, p))
                    } else {
                        None
                    }
                })
                .collect();
            matched.sort_by_key(|a| std::cmp::Reverse(a.0));
            for (_, p) in matched.into_iter().skip(keep_archives) {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    Ok(true)
}

/// Read lines transparently from plain UTF-8 or `.gz` file, stripping optional UTF-8 BOM on line 1.
pub fn read_any_log_lines(path: &Path) -> Result<Vec<String>> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let f = File::open(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let mut lines = Vec::new();
    if path.extension().is_some_and(|e| e == "gz") {
        let dec = GzDecoder::new(f);
        let reader = BufReader::new(dec);
        for (idx, line_res) in reader.lines().enumerate() {
            let Ok(mut ln) = line_res else { continue };
            if idx == 0 {
                if let Some(stripped) = ln.strip_prefix('\u{FEFF}') {
                    ln = stripped.to_owned();
                }
            }
            lines.push(ln);
        }
    } else {
        let reader = BufReader::new(f);
        for (idx, line_res) in reader.lines().enumerate() {
            let Ok(mut ln) = line_res else { continue };
            if idx == 0 {
                if let Some(stripped) = ln.strip_prefix('\u{FEFF}') {
                    ln = stripped.to_owned();
                }
            }
            lines.push(ln);
        }
    }
    Ok(lines)
}

/// Parse UTC ISO-8601 or `YYYY-MM-DD HH:MM:SS` timestamps strictly to `DateTime<Utc>`.
#[must_use]
pub fn parse_utc_datetime(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.fZ",
        "%Y-%m-%d %H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(Utc.from_utc_datetime(&naive));
        }
    }
    None
}

struct LineUtcRegexes {
    json_ts: Regex,
    any_ts: Regex,
}

fn line_utc_regexes() -> &'static LineUtcRegexes {
    static RX: OnceLock<LineUtcRegexes> = OnceLock::new();
    #[allow(clippy::expect_used)]
    RX.get_or_init(|| LineUtcRegexes {
        json_ts: Regex::new(
            r#""ts"\s*:\s*"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))""#,
        )
        .expect("static regex"),
        any_ts: Regex::new(
            r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?)(Z|[+-]\d{2}:\d{2})?",
        )
        .expect("static regex"),
    })
}

/// Extract UTC timestamp from JSON/text log line, falling back to `fallback`.
#[must_use]
pub fn get_line_utc(line: &str, fallback: DateTime<Utc>) -> DateTime<Utc> {
    let rxs = line_utc_regexes();
    if let Some(caps) = rxs.json_ts.captures(line) {
        if let Some(m) = caps.get(1) {
            if let Some(dt) = parse_utc_datetime(m.as_str()) {
                return dt;
            }
        }
    }
    if let Some(caps) = rxs.any_ts.captures(line) {
        if let Some(base) = caps.get(1) {
            let candidate = match caps.get(2) {
                Some(tz) => format!("{}{}", base.as_str(), tz.as_str()),
                None => base.as_str().to_owned(),
            };
            if let Some(dt) = parse_utc_datetime(&candidate) {
                return dt;
            }
        }
    }
    fallback
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn win_cli_decoder_preserves_utf8_utf16_and_oem_bytes() {
        assert_eq!(
            decode_win_cli_bytes("受信任的开发人员驱动器".as_bytes()),
            "受信任的开发人员驱动器"
        );
        // UTF-16LE "OK\n" without BOM
        assert_eq!(decode_win_cli_bytes(&[b'O', 0, b'K', 0, b'\n', 0]), "OK\n");
        // CP936 (GBK) bytes never produce U+FFFD replacement chars on Windows
        let gbk_bytes = [0xD5u8, 0xE2, 0xB2, 0xBB, 0xCA, 0xC7];
        let decoded = decode_win_cli_bytes(&gbk_bytes);
        assert!(!decoded.is_empty());
        assert!(
            !decoded.contains('\u{FFFD}'),
            "got replacement in {decoded}"
        );
    }
}
