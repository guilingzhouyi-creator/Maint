use super::{to_wide_null, WinHttpHandle};
use maint_core::config::parse_https_probe_target;
use maint_core::error::{MaintError, Result};
use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of_val;
use std::net::SocketAddr;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_INVALID_PARAMETER, ERROR_IO_PENDING};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders, WinHttpQueryOption,
    WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetStatusCallback,
    WinHttpSetTimeouts, ERROR_WINHTTP_INVALID_SERVER_RESPONSE, ERROR_WINHTTP_TIMEOUT,
    WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ASYNC_RESULT, WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
    WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, WINHTTP_CALLBACK_STATUS_REQUEST_ERROR,
    WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, WINHTTP_DISABLE_AUTHENTICATION,
    WINHTTP_DISABLE_COOKIES, WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_ASYNC, WINHTTP_FLAG_SECURE,
    WINHTTP_OPTION_AUTOLOGON_POLICY, WINHTTP_OPTION_DISABLE_FEATURE,
    WINHTTP_OPTION_RECEIVE_PROXY_CONNECT_RESPONSE, WINHTTP_OPTION_SERVER_CERT_CONTEXT,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::Security::Cryptography::{CertFreeCertificateContext, CERT_CONTEXT};

const PROXY_AUTH_REQUIRED: u16 = 407;

#[derive(Clone, Copy)]
enum Notification {
    RequestSent,
    HeadersAvailable,
    Failure(u32),
}

// Use opaque IDs so the callback can race with closing the request without borrowing caller memory.
static CALLBACK_SENDERS: LazyLock<Mutex<HashMap<usize, Sender<Notification>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT_CONTEXT: AtomicUsize = AtomicUsize::new(1);

struct CallbackContext(usize);

impl CallbackContext {
    fn register() -> (Self, Receiver<Notification>) {
        let (sender, receiver) = mpsc::channel();
        let id = NEXT_CONTEXT.fetch_add(1, Ordering::Relaxed);
        CALLBACK_SENDERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, sender);
        (Self(id), receiver)
    }
}

impl Drop for CallbackContext {
    fn drop(&mut self) {
        CALLBACK_SENDERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.0);
    }
}

unsafe extern "system" fn status_callback(
    _request: *mut c_void,
    context: usize,
    status: u32,
    info: *mut c_void,
    info_length: u32,
) {
    let notification = match status {
        WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE => Notification::RequestSent,
        WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE => Notification::HeadersAvailable,
        WINHTTP_CALLBACK_STATUS_REQUEST_ERROR
            if !info.is_null() && info_length as usize >= size_of::<WINHTTP_ASYNC_RESULT>() =>
        {
            // SAFETY: WinHTTP supplies this structure for REQUEST_ERROR and owns it for the callback.
            Notification::Failure(unsafe { (*info.cast::<WINHTTP_ASYNC_RESULT>()).dwError })
        }
        _ => return,
    };
    let sender = CALLBACK_SENDERS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(&context)
        .cloned();
    if let Some(sender) = sender {
        let _ = sender.send(notification);
    }
}

fn winhttp_error(api: &'static str, code: u32) -> MaintError {
    MaintError::Win32 {
        api,
        code,
        detail: String::new(),
    }
}

fn last_error(api: &'static str) -> MaintError {
    // SAFETY: Immediately reads the error on the calling thread.
    winhttp_error(api, unsafe { GetLastError() })
}

fn request_option(request: &WinHttpHandle, option: u32, value: u32) -> Result<()> {
    // SAFETY: Each option used here accepts a 32-bit value and request owns a live handle.
    if unsafe {
        WinHttpSetOption(
            request.0,
            option,
            (&value as *const u32).cast(),
            size_of_val(&value) as u32,
        )
    } == 0
    {
        return Err(last_error("WinHttpSetOption"));
    }
    Ok(())
}

fn wait_for(
    receiver: &Receiver<Notification>,
    deadline: Instant,
    api: &'static str,
    operation_result: i32,
) -> Result<Notification> {
    if operation_result == 0 {
        // SAFETY: The caller just invoked the associated native operation on this thread.
        let error = unsafe { GetLastError() };
        if error != ERROR_IO_PENDING {
            return Err(winhttp_error(api, error));
        }
    }
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| winhttp_error(api, ERROR_WINHTTP_TIMEOUT))?;
    match receiver.recv_timeout(remaining) {
        Ok(Notification::Failure(error)) => Err(winhttp_error(api, error)),
        Ok(notification) => Ok(notification),
        Err(mpsc::RecvTimeoutError::Timeout) => Err(winhttp_error(api, ERROR_WINHTTP_TIMEOUT)),
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            Err(winhttp_error(api, ERROR_WINHTTP_INVALID_SERVER_RESPONSE))
        }
    }
}

fn parse_proxy(proxy: &str) -> Result<SocketAddr> {
    let invalid = || MaintError::InvalidConfig("expected a loopback HTTP proxy host:port".into());
    let endpoint = proxy.parse::<SocketAddr>().map_err(|_| invalid())?;
    if !endpoint.ip().is_loopback() || endpoint.port() == 0 {
        return Err(invalid());
    }
    Ok(endpoint)
}

fn response_status(request: &WinHttpHandle) -> Result<u16> {
    let mut status = 0u32;
    let mut status_len = size_of_val(&status) as u32;
    // SAFETY: A numeric query writes at most one DWORD to the supplied buffer.
    if unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&mut status as *mut u32).cast(),
            &mut status_len,
            null_mut(),
        )
    } == 0
    {
        return Err(last_error("WinHttpQueryHeaders"));
    }
    let status = u16::try_from(status)
        .map_err(|_| winhttp_error("WinHttpQueryHeaders", ERROR_WINHTTP_INVALID_SERVER_RESPONSE))?;
    if status == PROXY_AUTH_REQUIRED {
        return Ok(status);
    }

    // WinHTTP can surface CONNECT rejection headers here. A plaintext proxy cannot supply a
    // target certificate, so only report a target status once the TLS connection exists.
    let mut certificate: *const CERT_CONTEXT = null();
    let mut certificate_len = size_of_val(&certificate) as u32;
    // SAFETY: The option writes a PCCERT_CONTEXT and reports the size through certificate_len.
    let has_target_certificate = unsafe {
        WinHttpQueryOption(
            request.0,
            WINHTTP_OPTION_SERVER_CERT_CONTEXT,
            (&mut certificate as *mut *const CERT_CONTEXT).cast(),
            &mut certificate_len,
        )
    } != 0
        && !certificate.is_null();
    if !has_target_certificate {
        return Err(MaintError::Win32 {
            api: "WinHTTP proxy CONNECT",
            code: ERROR_WINHTTP_INVALID_SERVER_RESPONSE,
            detail: format!(" (HTTP {status})"),
        });
    }
    // SAFETY: WinHTTP returned an owned certificate context that must be released once.
    unsafe { CertFreeCertificateContext(certificate) };
    Ok(status)
}

static ASYNC_PROBE_POOL: std::sync::OnceLock<
    Mutex<maint_core::pool::BoundedLruCache<String, std::sync::Arc<WinHttpHandle>>>,
> = std::sync::OnceLock::new();

fn async_probe_pool(
) -> &'static Mutex<maint_core::pool::BoundedLruCache<String, std::sync::Arc<WinHttpHandle>>> {
    ASYNC_PROBE_POOL.get_or_init(|| Mutex::new(maint_core::pool::BoundedLruCache::new(8)))
}

pub(super) fn invalidate_async_probe_sessions() {
    if let Ok(mut g) = async_probe_pool().lock() {
        g.clear();
    }
}

fn acquire_async_probe_session(
    proxy_key: &str,
    timeout_ms: u64,
    user_agent: &str,
) -> Result<std::sync::Arc<WinHttpHandle>> {
    let ua = if user_agent.trim().is_empty() {
        maint_core::config::catalog::DEFAULT_HTTPS_PROBE_UA
    } else {
        user_agent.trim()
    };
    let clamped_ms = timeout_ms.clamp(500, 60_000);
    let cache_key = format!("{proxy_key}|{clamped_ms}|{ua}");
    if let Ok(mut g) = async_probe_pool().lock() {
        if let Some(hit) = g.get(&cache_key) {
            return Ok(hit);
        }
    }
    let proxy_w = to_wide_null(proxy_key);
    let agent = to_wide_null(ua);
    // SAFETY: The NUL-terminated strings live through the call; a null bypass list is empty.
    let session = std::sync::Arc::new(WinHttpHandle(unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_NAMED_PROXY,
            proxy_w.as_ptr(),
            null(),
            WINHTTP_FLAG_ASYNC,
        )
    }));
    if session.0.is_null() {
        return Err(last_error("WinHttpOpen"));
    }
    let timeout_i32 = clamped_ms as i32;
    // SAFETY: The session is valid, and timeout values are representable positive milliseconds.
    if unsafe {
        WinHttpSetTimeouts(
            session.0,
            timeout_i32,
            timeout_i32,
            timeout_i32,
            timeout_i32,
        )
    } == 0
    {
        return Err(last_error("WinHttpSetTimeouts"));
    }
    if let Ok(mut g) = async_probe_pool().lock() {
        g.insert(cache_key, std::sync::Arc::clone(&session));
    }
    Ok(session)
}

/// Probe an HTTPS URL through the specified loopback HTTP proxy. The request stops at response
/// headers and uses a single eight-second deadline. HTTP 407 represents proxy authentication.
pub fn probe_https_headers(proxy: &str, url: &str) -> Result<u16> {
    probe_https_headers_with_cfg(
        proxy,
        url,
        maint_core::config::catalog::DEFAULT_HTTPS_PROBE_TIMEOUT_MS,
        maint_core::config::catalog::DEFAULT_HTTPS_PROBE_UA,
    )
}

/// Probe an HTTPS URL using configured timeout (`ms`) and HTTP `User-Agent`.
pub fn probe_https_headers_with_cfg(
    proxy: &str,
    url: &str,
    timeout_ms: u64,
    user_agent: &str,
) -> Result<u16> {
    let clamped_ms = timeout_ms.clamp(500, 60_000);
    let deadline = Instant::now() + Duration::from_millis(clamped_ms);
    let proxy_key = parse_proxy(proxy)?.to_string();
    let (host, port, path) = parse_https_probe_target(url).ok_or_else(|| {
        MaintError::InvalidConfig(
            "expected an HTTPS target URL without credentials, query, or fragment".into(),
        )
    })?;
    let host = to_wide_null(host);
    let path = to_wide_null(path);
    let method = to_wide_null("HEAD");
    let (context, receiver) = CallbackContext::register();
    let session = acquire_async_probe_session(&proxy_key, clamped_ms, user_agent)?;
    // SAFETY: WinHttpConnect stores the host for the request; neither call starts network I/O.
    let connection = WinHttpHandle(unsafe { WinHttpConnect(session.0, host.as_ptr(), port, 0) });
    if connection.0.is_null() {
        return Err(last_error("WinHttpConnect"));
    }
    // SAFETY: The verb and path are NUL-terminated and the connection handle is valid.
    let request = WinHttpHandle(unsafe {
        WinHttpOpenRequest(
            connection.0,
            method.as_ptr(),
            path.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        )
    });
    if request.0.is_null() {
        return Err(last_error("WinHttpOpenRequest"));
    }
    request_option(
        &request,
        WINHTTP_OPTION_DISABLE_FEATURE,
        WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS,
    )?;
    request_option(
        &request,
        WINHTTP_OPTION_AUTOLOGON_POLICY,
        WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
    )?;
    request_option(&request, WINHTTP_OPTION_RECEIVE_PROXY_CONNECT_RESPONSE, 1)?;

    let callback_flags = WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE
        | WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE
        | WINHTTP_CALLBACK_STATUS_REQUEST_ERROR;
    // SAFETY: The callback has static lifetime and uses an opaque context ID. Compare the
    // documented WINHTTP_INVALID_STATUS_CALLBACK sentinel as a raw pointer.
    let previous =
        unsafe { WinHttpSetStatusCallback(request.0, Some(status_callback), callback_flags, 0) };
    if previous.is_some_and(|callback| callback as usize == usize::MAX) {
        return Err(last_error("WinHttpSetStatusCallback"));
    }

    // SAFETY: There are no caller-owned async request data or header buffers.
    let sent = unsafe { WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, context.0) };
    if !matches!(
        wait_for(&receiver, deadline, "WinHttpSendRequest", sent)?,
        Notification::RequestSent
    ) {
        return Err(winhttp_error("WinHttpSendRequest", ERROR_INVALID_PARAMETER));
    }
    // SAFETY: SENDREQUEST_COMPLETE was received, so WinHTTP is ready to receive the response.
    let received = unsafe { WinHttpReceiveResponse(request.0, null_mut()) };
    if !matches!(
        wait_for(&receiver, deadline, "WinHttpReceiveResponse", received)?,
        Notification::HeadersAvailable
    ) {
        return Err(winhttp_error(
            "WinHttpReceiveResponse",
            ERROR_INVALID_PARAMETER,
        ));
    }
    // On every exit, dropping the request calls WinHttpCloseHandle to cancel pending work.
    response_status(&request)
}
