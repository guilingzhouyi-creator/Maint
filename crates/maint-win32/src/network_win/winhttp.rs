use super::probe_tables::{base64url_no_pad, build_dns_a_query};
use maint_core::error::{MaintError, Result};
use std::ffi::c_void;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetDefaultProxyConfiguration, WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NAMED_PROXY,
    WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_PROXY_INFO,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::Networking::WinInet::InternetSetOptionW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

fn to_wide_null(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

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

struct PooledSessionMap {
    map: std::collections::HashMap<Option<String>, std::sync::Arc<WinHttpHandle>>,
    max_entries: usize,
    hits: u64,
    misses: u64,
}

static WINHTTP_SESSION_POOL: std::sync::OnceLock<std::sync::Mutex<PooledSessionMap>> =
    std::sync::OnceLock::new();

fn session_pool() -> &'static std::sync::Mutex<PooledSessionMap> {
    WINHTTP_SESSION_POOL.get_or_init(|| {
        std::sync::Mutex::new(PooledSessionMap {
            map: std::collections::HashMap::new(),
            max_entries: 8,
            hits: 0,
            misses: 0,
        })
    })
}

/// Clear pooled WinHTTP session handles (e.g. after proxy port or DoH hot-reload).
pub fn invalidate_winhttp_sessions() {
    if let Ok(mut g) = session_pool().lock() {
        g.map.clear();
    }
}

/// Adjust maximum cached WinHTTP session handles (clamped >= 1).
pub fn set_winhttp_session_pool_max_entries(max_entries: usize) {
    if let Ok(mut g) = session_pool().lock() {
        g.max_entries = max_entries.max(1);
        while g.map.len() > g.max_entries {
            let Some(k) = g.map.keys().next().cloned() else {
                break;
            };
            g.map.remove(&k);
        }
    }
}

/// Inspect `(hits, misses, active_sessions)` in the shared WinHTTP session pool.
#[must_use]
pub fn winhttp_session_pool_stats() -> (u64, u64, usize) {
    session_pool()
        .lock()
        .map_or((0, 0, 0), |g| (g.hits, g.misses, g.map.len()))
}

fn acquire_pooled_winhttp_session(
    url: &str,
    proxy_host_port: Option<&str>,
) -> Result<std::sync::Arc<WinHttpHandle>> {
    let key = proxy_host_port.map(str::to_owned);
    if let Ok(mut g) = session_pool().lock() {
        if let Some(hit) = g.map.get(&key).map(std::sync::Arc::clone) {
            g.hits = g.hits.saturating_add(1);
            return Ok(hit);
        }
    }

    let agent = to_wide_null("PC-Maintenance-Rust/1.0");
    let (access_type, proxy_w, bypass_w) = match proxy_host_port {
        Some(px) => (
            WINHTTP_ACCESS_TYPE_NAMED_PROXY,
            to_wide_null(px),
            to_wide_null("<local>"),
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
        g.misses = g.misses.saturating_add(1);
        if g.map.len() >= g.max_entries {
            if let Some(evict) = g.map.keys().next().cloned() {
                g.map.remove(&evict);
            }
        }
        g.map.insert(key, std::sync::Arc::clone(&session));
    }
    Ok(session)
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u32,
    pub body: Vec<u8>,
}

fn split_http_url(url: &str) -> Result<(bool, String, u16, String)> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(MaintError::InvalidConfig(format!(
            "Unsupported URL scheme: {url}"
        )));
    };
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some(colon) = host_port.rfind(':') {
        let p_str = &host_port[colon + 1..];
        if let Ok(p) = p_str.parse::<u16>() {
            (&host_port[..colon], p)
        } else {
            (host_port, if https { 443 } else { 80 })
        }
    } else {
        (host_port, if https { 443 } else { 80 })
    };
    Ok((https, host.to_owned(), port, path.to_owned()))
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
    let (https, host, port, path) = split_http_url(url)?;
    let session = acquire_pooled_winhttp_session(url, proxy_host_port)?;

    let host_w = to_wide_null(&host);
    // SAFETY: `session.0` valid; `host_w` NUL-terminated.
    let conn = WinHttpHandle(unsafe { WinHttpConnect(session.0, host_w.as_ptr(), port, 0) });
    if conn.0.is_null() {
        // SAFETY: error code lookup.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "WinHttpConnect",
            code,
            detail: host,
        });
    }

    let verb_w = to_wide_null(method);
    let path_w = to_wide_null(&path);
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
            detail: path,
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

    // SAFETY: `req.0` valid request handle; headers optional.
    if unsafe { WinHttpSendRequest(req.0, hdr_ptr, hdr_len, std::ptr::null(), 0, 0, 0) } == 0 {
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

    let mut body = Vec::new();
    const MAX_BODY: usize = 2 * 1024 * 1024;
    loop {
        let mut avail = 0u32;
        // SAFETY: queries chunk byte size ready to read.
        if unsafe { WinHttpQueryDataAvailable(req.0, &mut avail) } == 0 || avail == 0 {
            break;
        }
        let to_read = (avail as usize).min(65_536);
        if body.len() + to_read > MAX_BODY {
            break;
        }
        let prev_len = body.len();
        body.resize(prev_len + to_read, 0);
        let mut downloaded = 0u32;
        // SAFETY: slice tail matches allocated space `to_read`.
        if unsafe {
            WinHttpReadData(
                req.0,
                body[prev_len..].as_mut_ptr().cast(),
                to_read as u32,
                &mut downloaded,
            )
        } == 0
        {
            body.truncate(prev_len);
            break;
        }
        body.truncate(prev_len + downloaded as usize);
        if downloaded == 0 {
            break;
        }
    }

    Ok(HttpResponse {
        status: status_code,
        body,
    })
}

/// Probe an RFC 8484 DoH template URL directly (`?dns=<base64url>`).
#[must_use]
pub fn test_doh_template_endpoint(template: &str, timeout_ms: i32) -> bool {
    let q = build_dns_a_query("example.com");
    let b64 = base64url_no_pad(&q);
    let url = format!("{}/?dns={b64}", template.trim_end_matches('/')).replace("/?dns=", "?dns=");
    let Ok(resp) = winhttp_request(
        "GET",
        &url,
        None,
        Some("Accept: application/dns-message\r\n"),
        timeout_ms,
    ) else {
        return false;
    };
    if !(200..300).contains(&resp.status) || resp.body.len() < 12 {
        return false;
    }
    let ancount = u16::from_be_bytes([resp.body[6], resp.body[7]]);
    ancount > 0
}

/// Notify WinINET (`INTERNET_OPTION_SETTINGS_CHANGED=39`, `INTERNET_OPTION_REFRESH=37`).
pub fn notify_wininet_proxy_changed() {
    // SAFETY: NULL internet handle applies globally per WinINET documented contract.
    unsafe {
        let _ = InternetSetOptionW(std::ptr::null(), 39, std::ptr::null(), 0);
        let _ = InternetSetOptionW(std::ptr::null(), 37, std::ptr::null(), 0);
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
            500,
            &mut res,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winhttp_session_pool_caps_and_invalidates_cleanly() {
        set_winhttp_session_pool_max_entries(4);
        invalidate_winhttp_sessions();
        let (_, _, active) = winhttp_session_pool_stats();
        assert_eq!(active, 0);
    }
}
