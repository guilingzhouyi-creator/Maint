use crate::constants::{
    CREATE_NO_WINDOW_FLAG as WIN_CREATE_NO_WINDOW_FLAG, FILE_ATTR_REPARSE_POINT_U32,
    REG_NLS_CODEPAGE_SUBKEY,
};
use crate::sync::Win32LockPort;
use maint_core::config::catalog;
use maint_core::error::Result;
use maint_core::logging::{MaintEvent, MaintEventMeta, current_trace_context};
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::Duration;

pub const CREATE_NO_WINDOW_FLAG: u32 = WIN_CREATE_NO_WINDOW_FLAG;

/// Canonical Windows Known Folder identifiers usable without relying on process env vars.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinKnownFolder {
    Profile,
    LocalAppData,
    LocalAppDataLow,
    RoamingAppData,
    ProgramData,
    Windows,
    ProgramFiles,
    ProgramFilesX86,
}

/// Resolve a Windows Known Folder natively via `SHGetKnownFolderPath` + `CoTaskMemFree` fallback-safe cleanup.
#[must_use]
pub fn resolve_known_folder_path(folder: WinKnownFolder) -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_LocalAppData, FOLDERID_LocalAppDataLow, FOLDERID_Profile, FOLDERID_ProgramData,
        FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_RoamingAppData, FOLDERID_Windows,
        SHGetKnownFolderPath,
    };
    const KF_FLAG_DONT_VERIFY: u32 = 0x0000_4000;
    let rfid = match folder {
        WinKnownFolder::Profile => &FOLDERID_Profile,
        WinKnownFolder::LocalAppData => &FOLDERID_LocalAppData,
        WinKnownFolder::LocalAppDataLow => &FOLDERID_LocalAppDataLow,
        WinKnownFolder::RoamingAppData => &FOLDERID_RoamingAppData,
        WinKnownFolder::ProgramData => &FOLDERID_ProgramData,
        WinKnownFolder::Windows => &FOLDERID_Windows,
        WinKnownFolder::ProgramFiles => &FOLDERID_ProgramFiles,
        WinKnownFolder::ProgramFilesX86 => &FOLDERID_ProgramFilesX86,
    };
    let mut ptr: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: `rfid` points to static GUID, `ptr` receives CoTaskMem-allocated UTF-16 string freed below.
    let hr =
        unsafe { SHGetKnownFolderPath(rfid, KF_FLAG_DONT_VERIFY, std::ptr::null_mut(), &mut ptr) };
    if hr != 0 || ptr.is_null() {
        if !ptr.is_null() {
            // SAFETY: free allocated buffer even on non-zero HRESULT.
            unsafe { CoTaskMemFree(ptr.cast()) };
        }
        return None;
    }
    let mut len = 0usize;
    // SAFETY: `SHGetKnownFolderPath` returns NUL-terminated UTF-16LE pointer.
    unsafe {
        while *ptr.add(len) != 0 && len < 32_768 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let out = PathBuf::from(String::from_utf16_lossy(slice));
        CoTaskMemFree(ptr.cast());
        Some(out)
    }
}

pub(crate) use crate::handles::{OwnedScHandle as ScHandleGuard, OwnedWinHandle};

/// Multithreaded COM apartment RAII guard calling `CoUninitialize` only when initialized by this guard.
#[cfg(any(
    feature = "win32-admin-com",
    feature = "win32-tasks",
    feature = "win32-firewall"
))]
pub(crate) struct ComGuard(pub(crate) bool);

#[cfg(any(
    feature = "win32-admin-com",
    feature = "win32-tasks",
    feature = "win32-firewall"
))]
impl ComGuard {
    pub(crate) fn init_multithreaded() -> windows::core::Result<Self> {
        use windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx};
        use windows::core::HRESULT;
        const RPC_E_CHANGED_MODE_HR: HRESULT = HRESULT(0x8001_0106u32 as i32);
        // SAFETY: thread-safe COM apartment init; paired with `CoUninitialize` only when `hr.is_ok()`.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        if hr.is_err() && hr != RPC_E_CHANGED_MODE_HR {
            return Err(windows::core::Error::from(hr));
        }
        Ok(Self(hr.is_ok()))
    }
}

#[cfg(any(
    feature = "win32-admin-com",
    feature = "win32-tasks",
    feature = "win32-firewall"
))]
impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: balances successful `CoInitializeEx` on this thread.
            unsafe { windows::Win32::System::Com::CoUninitialize() };
        }
    }
}

/// Process-wide cached `%SystemRoot%` directory (`SHGetKnownFolderPath(Windows)` fallback -> `DEFAULT_SYSTEM_ROOT`).
pub fn cached_system_root() -> &'static Path {
    static SYS_ROOT: OnceLock<PathBuf> = OnceLock::new();
    SYS_ROOT.get_or_init(|| {
        std::env::var_os("SystemRoot")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| resolve_known_folder_path(WinKnownFolder::Windows))
            .unwrap_or_else(|| PathBuf::from(crate::constants::DEFAULT_SYSTEM_ROOT))
    })
}

/// Process-wide cached `%ProgramFiles%` directory (`SHGetKnownFolderPath(ProgramFiles)` fallback).
pub fn cached_program_files_dir() -> &'static Path {
    static PF: OnceLock<PathBuf> = OnceLock::new();
    PF.get_or_init(|| {
        std::env::var_os("ProgramFiles")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| resolve_known_folder_path(WinKnownFolder::ProgramFiles))
            .unwrap_or_else(|| PathBuf::from(crate::constants::DEFAULT_PROGRAM_FILES))
    })
}

/// Process-wide cached `%ProgramFiles(x86)%` directory (`SHGetKnownFolderPath(ProgramFilesX86)` fallback).
pub fn cached_program_files_x86_dir() -> &'static Path {
    static PF86: OnceLock<PathBuf> = OnceLock::new();
    PF86.get_or_init(|| {
        std::env::var_os("ProgramFiles(x86)")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| resolve_known_folder_path(WinKnownFolder::ProgramFilesX86))
            .unwrap_or_else(|| PathBuf::from(crate::constants::DEFAULT_PROGRAM_FILES_X86))
    })
}

/// Decode a NUL-terminated UTF-16 slice (trimmed) into an owned `String`.
#[inline]
#[cfg(feature = "win32-admin-com")]
pub(crate) fn wide_slice_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_owned()
}

/// Decode a NUL-terminated UTF-16LE raw pointer (`<= max_wchars`) into an owned `String`.
///
/// # Safety
/// When non-null, `ptr` must point to a valid NUL-terminated UTF-16LE buffer readable up to `max_wchars`.
pub(crate) unsafe fn wide_ptr_to_string(ptr: *const u16, max_wchars: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < max_wchars {
        // SAFETY: caller upholds readable UTF-16 buffer until NUL or `max_wchars`.
        if unsafe { *ptr.add(len) } == 0 {
            break;
        }
        len += 1;
    }
    // SAFETY: `len` bounds valid UTF-16 slice.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

/// Encode any OS string as NUL-terminated UTF-16LE for Win32 `*W` APIs.
#[inline]
#[must_use]
pub fn to_wide_nul(s: impl AsRef<OsStr>) -> Vec<u16> {
    to_wide_nul_os(s.as_ref())
}

#[inline(never)]
fn to_wide_nul_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

/// Zero-allocation stack-first UTF-16LE encoder (`[u16; 260]` inline, falling back to `global_u16_scratch_pool()`).
pub fn with_wide_nul<R>(s: &str, f: impl FnOnce(*const u16) -> R) -> R {
    let mut stack = [0u16; 260];
    let mut n = 0usize;
    for unit in s.encode_utf16() {
        if n + 1 >= stack.len() {
            let pooled = encode_wide_nul_pooled(s);
            return f(pooled.as_ptr());
        }
        stack[n] = unit;
        n += 1;
    }
    stack[n] = 0;
    f(stack.as_ptr())
}

#[inline(never)]
fn encode_wide_nul_pooled(s: &str) -> maint_core::PooledGuard<'static, Vec<u16>, fn() -> Vec<u16>> {
    let mut pooled = maint_core::global_u16_scratch_pool().acquire();
    pooled.extend(s.encode_utf16());
    pooled.push(0);
    pooled
}

/// Construct a `std::process::Command` pre-configured with `CREATE_NO_WINDOW` (`0x0800_0000`) and causal trace propagation.
#[inline]
#[must_use]
pub fn hidden_command(program: impl AsRef<OsStr>) -> Command {
    hidden_command_os(program.as_ref())
}

#[inline(never)]
fn hidden_command_os(program: &OsStr) -> Command {
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW_FLAG);
    // Strip hook-inherited Git repo-location env vars so explicit `-C`/cwd git calls
    // cannot be silently redirected into a parent repository during pre-push/hooks.
    let is_git = Path::new(program)
        .file_stem()
        .and_then(OsStr::to_str)
        .is_some_and(|s| s.eq_ignore_ascii_case("git"));
    if is_git {
        for var in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
            "GIT_PREFIX",
            "GIT_QUARANTINE_PATH",
        ] {
            cmd.env_remove(var);
        }
    }
    let trace_ctx = current_trace_context();
    if let Some(ref tid) = trace_ctx.trace_id {
        cmd.env(catalog::ENV_MAINT_TRACE_ID, tid);
    }
    if let Some(ref pid) = trace_ctx.parent_op_id {
        cmd.env(catalog::ENV_MAINT_PARENT_OP_ID, pid);
    }
    cmd
}

/// Run a non-windowed command and capture its decoded output with bounded waiting.
#[inline]
pub fn run_hidden_capture(
    program: impl AsRef<OsStr>,
    args: &[&str],
    cwd: Option<&Path>,
) -> std::io::Result<Output> {
    run_hidden_capture_os(program.as_ref(), args, cwd)
}

#[inline(never)]
fn run_hidden_capture_os(
    program: &OsStr,
    args: &[&str],
    cwd: Option<&Path>,
) -> std::io::Result<Output> {
    let mut cmd = hidden_command_os(program);
    cmd.args(args).stdin(Stdio::null());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.output()
}

/// Check whether file metadata indicates a Windows reparse point or symlink.
#[must_use]
pub fn metadata_is_reparse_or_symlink(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    (meta.file_attributes() & FILE_ATTR_REPARSE_POINT_U32) != 0 || meta.file_type().is_symlink()
}

/// Tag-aware link/reparse check: rejects all directory reparse points and file symlinks/cloud
/// placeholders while allowing transparent WOF/Dedup backing tags on regular files.
#[must_use]
pub fn path_metadata_is_link_or_reparse(path: &Path, meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{FindFirstFileW, WIN32_FIND_DATAW};
    let attrs = meta.file_attributes();
    if (attrs & crate::constants::FILE_ATTR_CLOUD_PLACEHOLDER_MASK) != 0 {
        return true;
    }
    if (attrs & FILE_ATTR_REPARSE_POINT_U32) == 0 {
        return meta.file_type().is_symlink();
    }
    if meta.is_dir() || meta.file_type().is_symlink() {
        return true;
    }
    let wide = crate::filesystem_ntfs::to_extended_wide(path);
    let mut fd = WIN32_FIND_DATAW::default();
    // SAFETY: `wide` is NUL-terminated UTF-16 path; `fd` is zero-initialized `WIN32_FIND_DATAW`.
    let raw = unsafe { FindFirstFileW(wide.as_ptr(), &raw mut fd) };
    let Some(_guard) = crate::handles::OwnedFindHandle::from_raw(raw) else {
        return true;
    };
    crate::constants::is_link_or_cloud_dehydrated(fd.dwFileAttributes, fd.dwReserved0)
}

/// Resolve an existing local disk path to its canonical on-disk casing and long name,
/// stripping `\\?\` verbatim prefixes while rejecting UNC / network paths.
#[must_use]
pub fn canonical_local_disk_path(path: &Path) -> Option<PathBuf> {
    let canon = std::fs::canonicalize(path).ok()?;
    let text = canon.to_str()?;
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return Some(PathBuf::from(rest));
        }
        return None;
    }
    if text.starts_with(r"\\") {
        return None;
    }
    Some(canon)
}

/// Update directory last-modified timestamp on Windows using backup semantics.
pub fn set_dir_modified(dir: &Path, time: std::time::SystemTime) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
    let dir_h = std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)?;
    dir_h.set_modified(time)
}

fn wait_child_bounded(child: &mut Child, timeout: Duration) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    let ms = u32::try_from(timeout.as_millis()).map_or(u32::MAX - 1, |v| v.min(u32::MAX - 1));
    // SAFETY: `child.as_raw_handle()` returns a valid Win32 process handle owned by `Child`.
    let rc = unsafe { WaitForSingleObject(child.as_raw_handle() as _, ms) };
    if rc == WAIT_OBJECT_0 {
        return child.wait().map(|s| s.success()).unwrap_or(false);
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

#[inline(never)]
fn run_command_capture_inner(
    program: &OsStr,
    args: &[&str],
    extra_env: Option<&[(&str, &str)]>,
    cwd: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Option<(bool, Vec<u8>)> {
    use std::io::{Read, Write};
    let mut cmd = hidden_command_os(program);
    cmd.args(args)
        .stdin(if stdin_bytes.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(envs) = extra_env {
        for &(k, v) in envs {
            cmd.env(k, v);
        }
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let mut child = cmd.spawn().ok()?;
    let out_h = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut o) = out_h {
            let _ = o.read_to_end(&mut buf);
        }
        buf
    });
    if let Some(bytes) = stdin_bytes
        && let Some(mut sin) = child.stdin.take()
    {
        let _ = sin.write_all(bytes);
    }
    let ok = wait_child_bounded(&mut child, timeout);
    let buf = reader.join().unwrap_or_default();
    Some((ok, buf))
}

/// Run a non-windowed external command with optional `extra_env`, `cwd`, stdin bytes, and bounded wall-clock timeout.
#[inline]
#[must_use]
pub fn run_command_capture_with_env_bounded(
    program: impl AsRef<OsStr>,
    args: &[&str],
    extra_env: Option<&[(&str, &str)]>,
    cwd: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Option<(bool, Vec<u8>)> {
    run_command_capture_inner(program.as_ref(), args, extra_env, cwd, stdin_bytes, timeout)
}

/// Run a non-windowed external command with optional `cwd`, stdin bytes, and bounded wall-clock timeout,
/// capturing stdout cleanly without deadlocks or orphaned child processes.
#[inline]
#[must_use]
pub fn run_command_capture_in_cwd_bounded(
    program: impl AsRef<OsStr>,
    args: &[&str],
    cwd: Option<&Path>,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Option<(bool, Vec<u8>)> {
    run_command_capture_inner(program.as_ref(), args, None, cwd, stdin_bytes, timeout)
}

/// Run a non-windowed external command with optional stdin bytes and bounded wall-clock timeout,
/// capturing stdout cleanly without deadlocks or orphaned child processes.
#[inline]
#[must_use]
pub fn run_command_capture_bounded(
    program: impl AsRef<OsStr>,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
) -> Option<(bool, Vec<u8>)> {
    run_command_capture_inner(program.as_ref(), args, None, None, stdin_bytes, timeout)
}

/// Spawn a non-windowed external command with bounded wall-clock timeout (kills runaway/stalled child processes).
#[must_use]
pub fn run_command_bounded(exe: &str, args: &[&str], timeout: Duration) -> Option<bool> {
    let mut child = hidden_command(exe)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    Some(wait_child_bounded(&mut child, timeout))
}

/// Spawn a non-windowed external command in `cwd` with custom environment pairs and bounded wall-clock timeout.
#[must_use]
pub fn run_command_in_bounded(
    exe: &Path,
    args: &[&str],
    cwd: Option<&Path>,
    envs: &[(&str, &Path)],
    timeout: Duration,
) -> Option<bool> {
    let mut cmd = hidden_command(exe);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().ok()?;
    Some(wait_child_bounded(&mut child, timeout))
}
use windows_sys::Win32::Globalization::{
    CP_ACP, CP_OEMCP, GetACP, GetOEMCP, MB_ERR_INVALID_CHARS, MultiByteToWideChar,
};
use windows_sys::Win32::Security::{
    AllocateAndInitializeSid, CheckTokenMembership, FreeSid, SID_IDENTIFIER_AUTHORITY,
};
use windows_sys::Win32::System::Console::{SetConsoleCP, SetConsoleOutputCP};
use winreg::RegKey;
use winreg::enums::HKEY_LOCAL_MACHINE;

const SECURITY_BUILTIN_DOMAIN_RID_U32: u32 = 0x0000_0020;
const DOMAIN_ALIAS_RID_ADMINS: u32 = 0x0000_0220;

/// Switch attached Windows console code pages to UTF-8 (65001) so CLI text renders cleanly in cmd/PS5.1.
pub fn enable_utf8_console() {
    // SAFETY: `SetConsoleOutputCP` and `SetConsoleCP` take a scalar codepage ID with no pointer arguments.
    unsafe {
        let _ = SetConsoleOutputCP(65001);
        let _ = SetConsoleCP(65001);
    }
}

#[doc(hidden)]
pub fn try_decode_mbcs(bytes: &[u8], codepage: u32, flags: u32) -> Option<String> {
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
        if let Ok(k) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(REG_NLS_CODEPAGE_SUBKEY) {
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

fn decode_win_cli_bytes_inner(bytes: &[u8], strict_cps: &[u32], fallback_cps: &[u32]) -> String {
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
    for &cp in strict_cps {
        if cp != 0
            && cp != 65001
            && let Some(s) = try_decode_mbcs(clean, cp, MB_ERR_INVALID_CHARS)
        {
            return s;
        }
    }
    for &cp in fallback_cps {
        if cp != 0
            && cp != 65001
            && let Some(s) = try_decode_mbcs(clean, cp, 0)
        {
            return s;
        }
    }
    String::from_utf8_lossy(clean).into_owned()
}

/// Decode child-process stdout/stderr bytes using explicit `(oem_cp, acp_cp)` Win32 code pages
/// after UTF-16LE and UTF-8 fast-paths.
#[must_use]
pub fn decode_win_cli_bytes_with_codepages(bytes: &[u8], oem_cp: u32, acp_cp: u32) -> String {
    decode_win_cli_bytes_inner(bytes, &[oem_cp, acp_cp], &[oem_cp, acp_cp])
}

/// Decode child-process stdout/stderr bytes cleanly across UTF-16LE, UTF-8, OS OEMCP/ACP, and ACP.
#[must_use]
pub fn decode_win_cli_bytes(bytes: &[u8]) -> String {
    let (nls_oem, nls_acp) = system_nls_codepages();
    // SAFETY: scalar Win32 queries.
    let active_oem = unsafe { GetOEMCP() };
    // SAFETY: scalar Win32 query.
    let active_acp = unsafe { GetACP() };
    let cp_oem = if active_oem != 65001 { CP_OEMCP } else { 0 };
    let cp_acp = if active_acp != 65001 { CP_ACP } else { 0 };
    decode_win_cli_bytes_inner(
        bytes,
        &[nls_oem, nls_acp, cp_oem, cp_acp],
        &[cp_acp, nls_oem],
    )
}

/// Check whether current process token holds builtin Administrators membership (`IsInRole`, cached once per process).
#[must_use]
pub fn is_current_process_admin() -> bool {
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(|| {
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
    })
}

/// Append a redacted JSONL + aligned text event guarded by Win32 `CentralLog` named mutex.
pub fn write_maint_event(ev: MaintEvent<'_>) -> Result<()> {
    write_maint_event_meta(ev, MaintEventMeta::default())
}

/// Append a redacted line into `logs\companions\<stem>.log` without central `WARN+` mirroring
/// (used when the caller already emits a domain-tagged structured `write_maint_event_meta`).
pub fn write_third_party_component_log_file_only(
    main_dir: &Path,
    out_dir: &Path,
    stem: &str,
    component: &str,
    level: &str,
    msg: &str,
) {
    maint_core::append_third_party_component_log(maint_core::ThirdPartyComponentLog {
        main_dir,
        out_dir,
        stem,
        component,
        level,
        msg,
        lock: &Win32LockPort,
        elevated: is_current_process_admin(),
        mirror_central: false,
    });
}

/// Append a causal-enriched structured JSONL + aligned text event and opt-in Win32 Event Log mirror.
pub fn write_maint_event_meta(ev: MaintEvent<'_>, meta: MaintEventMeta<'_>) -> Result<()> {
    let cfg = maint_core::cached_logging_policy(ev.main_dir);
    maint_core::write_maint_event_meta_with_cfg(
        ev,
        meta,
        &cfg,
        &Win32LockPort,
        is_current_process_admin(),
    )?;
    if cfg.win_event_log.enabled {
        crate::win_event_log::maybe_emit_win_event(
            &cfg.win_event_log,
            ev.component,
            ev.event,
            ev.level,
            ev.op_id,
            ev.message,
        );
    }
    Ok(())
}

/// Enable non-blocking bounded async ring log sink for resident daemon processes using default policy.
pub fn enable_daemon_async_logging() {
    maint_core::enable_async_log_sink(std::sync::Arc::new(Win32LockPort));
}

/// Enable non-blocking bounded async ring log sink using host [`maint_core::LoggingPolicy`].
pub fn enable_daemon_async_logging_with(policy: &maint_core::LoggingPolicy) {
    maint_core::enable_async_log_sink_with_policy(std::sync::Arc::new(Win32LockPort), policy);
}

/// Flush and stop the background daemon log writer thread prior to clean shutdown.
pub fn shutdown_daemon_async_logging() {
    maint_core::shutdown_async_log_sink();
}

/// Fill `out` with cryptographically strong random bytes via Win32 `BCryptGenRandom`.
#[must_use]
pub fn fill_csprng_bytes(out: &mut [u8]) -> bool {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    if out.is_empty() {
        return true;
    }
    let Ok(len) = u32::try_from(out.len()) else {
        return false;
    };
    // SAFETY: `out` provides writable slice of `len` bytes using system-preferred CSPRNG.
    unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            out.as_mut_ptr(),
            len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        ) == 0
    }
}
