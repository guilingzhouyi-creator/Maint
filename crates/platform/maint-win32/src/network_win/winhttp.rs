mod probe;
pub use probe::{probe_https_headers, probe_https_headers_with_cfg};

use super::probe_tables::{base64url_no_pad, build_dns_a_query};
use crate::os_env::to_wide_nul as to_wide_null;
use maint_core::config::HttpClientPolicyCfg;
use maint_core::error::{MaintError, Result};
use maint_core::pool::{BoundedLruCache, global_io_buffer_pool};
use std::ffi::c_void;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE,
    WINHTTP_PROXY_INFO, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE, WinHttpCloseHandle,
    WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetDefaultProxyConfiguration, WinHttpSetTimeouts,
};
use windows_sys::Win32::Networking::WinInet::InternetSetOptionW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
};

struct WinHttpHandle(*mut c_void);
// SAFETY: WinHTTP HINTERNET session handles support concurrent `WinHttpConnect` calls and safe teardown on last drop.
unsafe impl Send for WinHttpHandle {}
// SAFETY: Shared session handles are wrapped in `Arc` and mutated only internally by WinHTTP thread-safe primitives.
unsafe impl Sync for WinHttpHandle {}

impl Drop for WinHttpHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: closes non-null WinHTTP HINTERNET handle.
            unsafe {
                let _ = WinHttpCloseHandle(self.0);
            }
        }
    }
}

type SessionPoolKey = (Option<String>, String, String);

static WINHTTP_SESSION_POOL: std::sync::OnceLock<
    std::sync::Mutex<BoundedLruCache<SessionPoolKey, std::sync::Arc<WinHttpHandle>>>,
> = std::sync::OnceLock::new();

fn session_pool()
-> &'static std::sync::Mutex<BoundedLruCache<SessionPoolKey, std::sync::Arc<WinHttpHandle>>> {
    WINHTTP_SESSION_POOL.get_or_init(|| std::sync::Mutex::new(BoundedLruCache::new(8)))
}

/// Clear pooled WinHTTP session handles (e.g. after proxy port or DoH hot-reload).
pub fn invalidate_winhttp_sessions() {
    if let Ok(mut g) = session_pool().lock() {
        g.clear();
    }
    probe::invalidate_async_probe_sessions();
}

/// Adjust maximum cached WinHTTP session handles (clamped >= 1).
pub fn set_winhttp_session_pool_max_entries(max_entries: usize) {
    if let Ok(mut g) = session_pool().lock() {
        g.set_max_entries(max_entries);
    }
}

/// Inspect `(hits, misses, active_sessions)` in the shared WinHTTP session pool.
#[must_use]
pub fn winhttp_session_pool_stats() -> (u64, u64, usize) {
    session_pool().lock().map_or((0, 0, 0), |g| {
        let s = g.stats();
        (s.hits, s.misses, s.entries)
    })
}

fn acquire_pooled_winhttp_session(
    url: &str,
    proxy_host_port: Option<&str>,
    user_agent: &str,
    proxy_bypass: &str,
) -> Result<std::sync::Arc<WinHttpHandle>> {
    let ua = if user_agent.trim().is_empty() {
        maint_core::config::catalog::DEFAULT_HTTP_USER_AGENT
    } else {
        user_agent.trim()
    };
    let bypass = if proxy_bypass.trim().is_empty() {
        "<local>"
    } else {
        proxy_bypass.trim()
    };
    let key: SessionPoolKey = (
        proxy_host_port.map(str::to_owned),
        ua.to_owned(),
        bypass.to_owned(),
    );
    if let Ok(mut g) = session_pool().lock()
        && let Some(hit) = g.get(&key)
    {
        return Ok(hit);
    }

    let agent = to_wide_null(ua);
    let (access_type, proxy_w, bypass_w) = match proxy_host_port {
        Some(px) => (
            WINHTTP_ACCESS_TYPE_NAMED_PROXY,
            to_wide_null(px),
            to_wide_null(bypass),
        ),
        None => (WINHTTP_ACCESS_TYPE_NO_PROXY, Vec::new(), Vec::new()),
    };
    let p_proxy = if proxy_host_port.is_some() {
        proxy_w.as_ptr()
    } else {
        std::ptr::null()
    };
    let p_bypass = if proxy_host_port.is_some() {
        bypass_w.as_ptr()
    } else {
        std::ptr::null()
    };

    // SAFETY: UTF-16 NUL-terminated parameters; RAII wrapper closes handle cleanly when dropped.
    let session = std::sync::Arc::new(WinHttpHandle(unsafe {
        WinHttpOpen(agent.as_ptr(), access_type, p_proxy, p_bypass, 0)
    }));
    if session.0.is_null() {
        // SAFETY: immediate Win32 GetLastError.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "WinHttpOpen",
            code,
            detail: url.to_owned(),
        });
    }

    if let Ok(mut g) = session_pool().lock() {
        g.insert(key, std::sync::Arc::clone(&session));
    }
    Ok(session)
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u32,
    pub body: Vec<u8>,
}

#[inline]
#[doc(hidden)]
pub fn split_http_url(url: &str) -> Result<maint_core::net_url::HttpUrlParts<'_>> {
    maint_core::net_url::parse_http_url(url, true, true)
}

/// Zero-dependency Windows native HTTP(S) client via `winhttp.dll`.
/// Supports optional explicit proxy (`"127.0.0.1:8329"`) or direct bypass.
pub fn winhttp_request(
    method: &str,
    url: &str,
    proxy_host_port: Option<&str>,
    extra_headers: Option<&str>,
    timeout_ms: i32,
) -> Result<HttpResponse> {
    winhttp_request_with_policy_and_body(
        method,
        url,
        proxy_host_port,
        extra_headers,
        None,
        timeout_ms,
        &HttpClientPolicyCfg::default(),
    )
}

/// Config-driven Windows native HTTP(S) client using [`HttpClientPolicyCfg`] agent/bypass/size limits.
pub fn winhttp_request_with_policy(
    method: &str,
    url: &str,
    proxy_host_port: Option<&str>,
    extra_headers: Option<&str>,
    timeout_ms: i32,
    policy: &HttpClientPolicyCfg,
) -> Result<HttpResponse> {
    winhttp_request_with_policy_and_body(
        method,
        url,
        proxy_host_port,
        extra_headers,
        None,
        timeout_ms,
        policy,
    )
}

/// Post a UTF-8 JSON payload via Windows native `winhttp.dll` (zero external crates).
pub fn winhttp_post_json(
    url: &str,
    proxy_host_port: Option<&str>,
    json_body: &str,
    extra_headers: Option<&str>,
    timeout_ms: i32,
    policy: &HttpClientPolicyCfg,
) -> Result<HttpResponse> {
    let hdr = match extra_headers {
        Some(h) if !h.trim().is_empty() => {
            if maint_core::contains_ignore_ascii_case(h, "content-type:") {
                h.to_owned()
            } else {
                format!("Content-Type: application/json\r\n{h}")
            }
        }
        _ => "Content-Type: application/json".to_owned(),
    };
    winhttp_request_with_policy_and_body(
        "POST",
        url,
        proxy_host_port,
        Some(&hdr),
        Some(json_body.as_bytes()),
        timeout_ms,
        policy,
    )
}

fn send_winhttp_get_and_receive(
    url: &str,
    method: &str,
    proxy_host_port: Option<&str>,
    extra_headers: Option<&str>,
    request_body: Option<&[u8]>,
    timeout_ms: i32,
    policy: &HttpClientPolicyCfg,
) -> Result<(u32, WinHttpHandle, WinHttpHandle)> {
    if policy.session_pool_max > 0 {
        set_winhttp_session_pool_max_entries(policy.session_pool_max);
    }
    let parts = split_http_url(url)?;
    let (https, host, port, path) = (parts.https, parts.host, parts.port, parts.path);
    let session = acquire_pooled_winhttp_session(
        url,
        proxy_host_port,
        &policy.user_agent,
        &policy.proxy_bypass,
    )?;

    let host_w = to_wide_null(host);
    // SAFETY: `session.0` valid; `host_w` NUL-terminated.
    let conn = WinHttpHandle(unsafe { WinHttpConnect(session.0, host_w.as_ptr(), port, 0) });
    if conn.0.is_null() {
        // SAFETY: error code lookup.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "WinHttpConnect",
            code,
            detail: host.to_owned(),
        });
    }

    let verb_w = to_wide_null(method);
    let path_w = to_wide_null(path);
    let flags = if https { WINHTTP_FLAG_SECURE } else { 0 };
    // SAFETY: `conn.0` valid; `verb_w` and `path_w` NUL-terminated.
    let req = WinHttpHandle(unsafe {
        WinHttpOpenRequest(
            conn.0,
            verb_w.as_ptr(),
            path_w.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
        )
    });
    if req.0.is_null() {
        // SAFETY: error code lookup.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "WinHttpOpenRequest",
            code,
            detail: path.to_owned(),
        });
    }

    // SAFETY: configures resolve/connect/send/receive timeouts before sending request.
    unsafe {
        let _ = WinHttpSetTimeouts(req.0, timeout_ms, timeout_ms, timeout_ms, timeout_ms);
    }

    let hdr_w = extra_headers.map(to_wide_null);
    let (hdr_ptr, hdr_len) = match &hdr_w {
        Some(v) => (v.as_ptr(), (v.len().saturating_sub(1)) as u32),
        None => (std::ptr::null(), 0),
    };

    let (opt_ptr, opt_len) = match request_body {
        Some(b) if !b.is_empty() => (b.as_ptr().cast(), b.len() as u32),
        _ => (std::ptr::null(), 0),
    };
    // SAFETY: `req.0` valid request handle; headers and body slices stay live across synchronous call.
    if unsafe { WinHttpSendRequest(req.0, hdr_ptr, hdr_len, opt_ptr, opt_len, opt_len, 0) } == 0 {
        // SAFETY: error code lookup.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "WinHttpSendRequest",
            code,
            detail: url.to_owned(),
        });
    }

    // SAFETY: receives server response after send completes.
    if unsafe { WinHttpReceiveResponse(req.0, std::ptr::null_mut()) } == 0 {
        // SAFETY: error code lookup.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "WinHttpReceiveResponse",
            code,
            detail: url.to_owned(),
        });
    }

    let mut status_code = 0u32;
    let mut sc_sz = std::mem::size_of::<u32>() as u32;
    // SAFETY: queries numeric HTTP status code cleanly.
    unsafe {
        let _ = WinHttpQueryHeaders(
            req.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut status_code as *mut u32).cast(),
            &mut sc_sz,
            std::ptr::null_mut(),
        );
    }
    Ok((status_code, conn, req))
}

fn read_winhttp_body_into_until(
    req: &WinHttpHandle,
    url: &str,
    max_bytes: Option<usize>,
    stop: Option<&std::sync::atomic::AtomicBool>,
    mut sink: impl FnMut(&[u8]) -> std::io::Result<bool>,
) -> Result<usize> {
    let mut scratch = global_io_buffer_pool().acquire();
    let scratch_cap = scratch.len().max(1);
    let mut total = 0usize;
    loop {
        if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
            break;
        }
        let mut avail = 0u32;
        // SAFETY: queries chunk byte size ready to read.
        if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 {
            // SAFETY: immediate error code lookup.
            let code = unsafe { GetLastError() };
            return Err(MaintError::Win32 {
                api: "WinHttpQueryDataAvailable",
                code,
                detail: url.to_owned(),
            });
        }
        if avail == 0 {
            break;
        }
        if stop.is_some_and(|s| s.load(std::sync::atomic::Ordering::Acquire)) {
            break;
        }
        let remaining = max_bytes.map_or(usize::MAX, |lim| lim.saturating_sub(total));
        if remaining == 0 {
            return Err(MaintError::InvalidConfig(format!(
                "WinHTTP response from {url} exceeded max size limit ({} bytes)",
                max_bytes.unwrap_or(0)
            )));
        }
        let to_read = (avail as usize).min(scratch_cap).min(remaining);
        let mut downloaded = 0u32;
        // SAFETY: `scratch` holds at least `to_read` writable bytes.
        if unsafe {
            WinHttpReadData(
                req.0,
                scratch.as_mut_ptr().cast(),
                to_read as u32,
                &mut downloaded,
            )
        } == 0
        {
            // SAFETY: immediate error code lookup.
            let code = unsafe { GetLastError() };
            return Err(MaintError::Win32 {
                api: "WinHttpReadData",
                code,
                detail: url.to_owned(),
            });
        }
        let n = (downloaded as usize).min(to_read);
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if !sink(&scratch[..n])? {
            break;
        }
    }
    Ok(total)
}

fn read_winhttp_body_into(
    req: &WinHttpHandle,
    url: &str,
    max_bytes: usize,
    mut sink: impl FnMut(&[u8]) -> std::io::Result<()>,
) -> Result<usize> {
    read_winhttp_body_into_until(req, url, Some(max_bytes), None, |chunk| {
        sink(chunk)?;
        Ok(true)
    })
}

/// Stream an HTTP(S) GET response incrementally chunk-by-chunk (for zero-polling reverse-SSE wakeups).
pub fn winhttp_stream_get(
    url: &str,
    proxy_host_port: Option<&str>,
    extra_headers: Option<&str>,
    timeout_ms: i32,
    policy: &HttpClientPolicyCfg,
    stop: &std::sync::atomic::AtomicBool,
    mut on_chunk: impl FnMut(&[u8]) -> std::io::Result<bool>,
) -> Result<u32> {
    let (status_code, _conn, req) = send_winhttp_get_and_receive(
        url,
        "GET",
        proxy_host_port,
        extra_headers,
        None,
        timeout_ms,
        policy,
    )?;
    if (200..300).contains(&status_code) {
        let _ = read_winhttp_body_into_until(&req, url, None, Some(stop), |chunk| on_chunk(chunk))?;
    }
    Ok(status_code)
}

fn winhttp_request_with_policy_and_body(
    method: &str,
    url: &str,
    proxy_host_port: Option<&str>,
    extra_headers: Option<&str>,
    request_body: Option<&[u8]>,
    timeout_ms: i32,
    policy: &HttpClientPolicyCfg,
) -> Result<HttpResponse> {
    let (status_code, _conn, req) = send_winhttp_get_and_receive(
        url,
        method,
        proxy_host_port,
        extra_headers,
        request_body,
        timeout_ms,
        policy,
    )?;
    let mut body = Vec::new();
    let max_body = if policy.max_response_bytes > 0 {
        policy.max_response_bytes.clamp(4096, 16 * 1024 * 1024)
    } else {
        2 * 1024 * 1024
    };
    let _ = read_winhttp_body_into(&req, url, max_body, |chunk| {
        body.extend_from_slice(chunk);
        Ok(())
    })?;

    Ok(HttpResponse {
        status: status_code,
        body,
    })
}

/// Stream an HTTPS GET response directly to `dest_path` (atomic temp + rename) and return `(http_status, sha256_hex)`.
pub fn winhttp_download_to_file(
    url: &str,
    dest_path: &std::path::Path,
    proxy_host_port: Option<&str>,
    extra_headers: Option<&str>,
    timeout_ms: i32,
    max_bytes: usize,
    policy: &HttpClientPolicyCfg,
) -> Result<(u32, String)> {
    use std::io::Write as _;
    if !maint_core::starts_with_ignore_ascii_case(url.trim(), "https://") {
        return Err(MaintError::InvalidConfig(format!(
            "refusing non-HTTPS release download URL: {url}"
        )));
    }
    let (status_code, _conn, req) = send_winhttp_get_and_receive(
        url,
        "GET",
        proxy_host_port,
        extra_headers,
        None,
        timeout_ms,
        policy,
    )?;
    if !(200..300).contains(&status_code) {
        return Err(MaintError::ExternalCommand {
            cmd: format!("GET {url}"),
            exit_code: status_code as i32,
            stderr: format!("HTTP status {status_code}"),
        });
    }
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = dest_path.with_extension("dl-tmp");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|source| MaintError::IoPath {
            path: tmp_path.clone(),
            source,
        })?;
    let res = read_winhttp_body_into(&req, url, max_bytes.max(4096), |chunk| f.write_all(chunk));
    let flush_res = f.sync_all();
    drop(f);
    if let Err(err) = res.and_then(|_| flush_res.map_err(MaintError::from)) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    let (sha_hex, _) = maint_core::sha256_hex_file(&tmp_path)?;
    std::fs::rename(&tmp_path, dest_path).map_err(|source| MaintError::IoPath {
        path: dest_path.to_path_buf(),
        source,
    })?;
    Ok((status_code, sha_hex))
}

/// Structured RFC 8484 DoH probe sample preserving measured latency, HTTP status, and DNS RCODE.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DohProbeSample {
    pub ok: bool,
    pub elapsed_ms: u64,
    pub http_status: u32,
    pub rcode: Option<u8>,
}

/// Probe an RFC 8484 DoH template URL directly (`?dns=<base64url>`) returning latency and DNS RCODE.
#[must_use]
pub fn probe_doh_template_endpoint_for(
    template: &str,
    domain: &str,
    timeout_ms: i32,
) -> DohProbeSample {
    let q_dom = if domain.trim().is_empty() {
        "example.com"
    } else {
        domain.trim()
    };
    let q = build_dns_a_query(q_dom);
    let b64 = base64url_no_pad(&q);
    let url = format!("{}/?dns={b64}", template.trim_end_matches('/')).replace("/?dns=", "?dns=");
    let started = std::time::Instant::now();
    let Ok(resp) = winhttp_request(
        "GET",
        &url,
        None,
        Some("Accept: application/dns-message\r\n"),
        timeout_ms,
    ) else {
        return DohProbeSample {
            ok: false,
            elapsed_ms: started.elapsed().as_millis() as u64,
            http_status: 0,
            rcode: None,
        };
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;
    if !(200..300).contains(&resp.status) || resp.body.len() < 12 {
        return DohProbeSample {
            ok: false,
            elapsed_ms,
            http_status: resp.status,
            rcode: None,
        };
    }
    let rcode = Some(resp.body[3] & 0x0F);
    let ancount = u16::from_be_bytes([resp.body[6], resp.body[7]]);
    DohProbeSample {
        ok: ancount > 0 && rcode == Some(0),
        elapsed_ms,
        http_status: resp.status,
        rcode,
    }
}

/// Probe an RFC 8484 DoH template URL directly (`?dns=<base64url>`) for a specific domain.
#[must_use]
pub fn test_doh_template_endpoint_for(template: &str, domain: &str, timeout_ms: i32) -> bool {
    probe_doh_template_endpoint_for(template, domain, timeout_ms).ok
}

/// Notify WinINET (`INTERNET_OPTION_SETTINGS_CHANGED=39`, `INTERNET_OPTION_REFRESH=37`).
pub fn notify_wininet_proxy_changed() {
    // SAFETY: NULL internet handle applies globally per WinINET documented contract.
    unsafe {
        let _ = InternetSetOptionW(
            std::ptr::null(),
            crate::constants::INTERNET_OPTION_SETTINGS_CHANGED_U32,
            std::ptr::null(),
            0,
        );
        let _ = InternetSetOptionW(
            std::ptr::null(),
            crate::constants::INTERNET_OPTION_REFRESH_U32,
            std::ptr::null(),
            0,
        );
    }
}

/// Reset system-wide default WinHTTP proxy configuration to direct (`WINHTTP_ACCESS_TYPE_NO_PROXY`).
pub fn reset_winhttp_default_proxy() -> bool {
    let mut info = WINHTTP_PROXY_INFO {
        dwAccessType: WINHTTP_ACCESS_TYPE_NO_PROXY,
        lpszProxy: std::ptr::null_mut(),
        lpszProxyBypass: std::ptr::null_mut(),
    };
    // SAFETY: passes valid initialized `WINHTTP_PROXY_INFO` with `NO_PROXY` and null pointers.
    unsafe { WinHttpSetDefaultProxyConfiguration(&mut info) != 0 }
}

/// Broadcast `WM_SETTINGCHANGE` (`"Environment"` or `"intl"`) so shells/browsers pick up HKCU edits.
pub fn broadcast_setting_change(area: &str) {
    let w = to_wide_null(area);
    let mut res = 0usize;
    // SAFETY: synchronous timeout-bounded broadcast prevents hung windows from blocking caller.
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            w.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            crate::constants::DEFAULT_BROADCAST_SETTING_TIMEOUT_MS,
            &mut res,
        );
    }
}
