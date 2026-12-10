use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, TCP_TABLE_OWNER_PID_LISTENER,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

#[inline]
#[must_use]
pub fn is_loopback_ip(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1" || ip.starts_with("127.")
}

/// Extract port from a local loopback HTTP(S) URL (`127.0.0.1`, `localhost`, `[::1]`). Returns `None` for non-loopback hosts.
#[must_use]
pub fn parse_loopback_http_port(url: &str) -> Option<u16> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))?;
    let host_port = rest.split('/').next().unwrap_or("");
    if let Some(after_v6) = host_port.strip_prefix("[::1]:") {
        return after_v6.parse::<u16>().ok().filter(|&p| p > 0);
    }
    if host_port.eq_ignore_ascii_case("[::1]") {
        return Some(if trimmed.starts_with("https://") {
            443
        } else {
            80
        });
    }
    let (host, port_str) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (host_port, None),
    };
    if !(host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host.starts_with("127."))
    {
        return None;
    }
    match port_str {
        Some(ps) => ps.parse::<u16>().ok().filter(|&p| p > 0),
        None => Some(if trimmed.starts_with("https://") {
            443
        } else {
            80
        }),
    }
}

/// Fast `<0.5ms` kernel TCP listener pre-check for loopback HTTP URLs to avoid ~2s Windows TCP SYN timeouts when idle.
#[must_use]
pub fn is_loopback_http_reachable(url: &str) -> bool {
    match parse_loopback_http_port(url) {
        Some(port) => query_listening_port_set().contains(&port),
        None => true,
    }
}

#[inline]
fn parse_host_socket_addr(host: &str, port: u16) -> Option<SocketAddr> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    clean
        .parse::<IpAddr>()
        .ok()
        .map(|ip| SocketAddr::new(ip, port))
}

/// Synchronous TCP connect reachability probe returning `(ok, elapsed_ms)`.
#[must_use]
pub fn tcp_connect_probe(host: &str, port: u16, timeout_ms: u64) -> (bool, u64) {
    let sw = Instant::now();
    let Some(sock_addr) = parse_host_socket_addr(host, port) else {
        return (false, sw.elapsed().as_millis() as u64);
    };
    let ok = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(timeout_ms)).is_ok();
    (ok, sw.elapsed().as_millis() as u64)
}

/// SOCKS5 unauthenticated greeting (`05 01 00` -> `05 xx`) verifying SOCKS5 readiness.
#[must_use]
pub fn test_socks5_upstream(host: &str, port: u16, timeout_ms: u64) -> bool {
    use std::io::{Read, Write};
    let Some(addr) = parse_host_socket_addr(host, port) else {
        return false;
    };
    let dur = Duration::from_millis(timeout_ms);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, dur) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(dur));
    let _ = stream.set_write_timeout(Some(dur));
    if stream.write_all(&[0x05, 0x01, 0x00]).is_err() {
        return false;
    }
    let mut buf = [0u8; 2];
    match stream.read(&mut buf) {
        Ok(n) => n == 2 && buf[0] == 0x05,
        Err(_) => false,
    }
}

/// Parse HTTP proxy `CONNECT 127.0.0.1:0` first status line to distinguish an HTTP forward proxy
/// from plain HTTP REST dashboards (e.g. external controller returning `404`/`401`).
#[must_use]
pub fn is_http_proxy_connect_response(resp_head: &str) -> bool {
    let first_line = resp_head.lines().next().unwrap_or("").trim();
    if !(first_line.starts_with("HTTP/1.0 ") || first_line.starts_with("HTTP/1.1 ")) {
        return false;
    }
    let code_str = first_line.split_whitespace().nth(1).unwrap_or("");
    let Ok(code) = code_str.parse::<u16>() else {
        return false;
    };
    matches!(code, 200 | 400 | 403 | 407 | 502 | 503)
}

/// Non-intrusive HTTP CONNECT proxy handshake probe (`CONNECT 127.0.0.1:0`, zero external traffic).
#[must_use]
pub fn test_http_proxy_connect(host: &str, port: u16, timeout_ms: u64) -> bool {
    use std::io::{Read, Write};
    let Some(addr) = parse_host_socket_addr(host, port) else {
        return false;
    };
    let dur = Duration::from_millis(timeout_ms);
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, dur) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(dur));
    let _ = stream.set_write_timeout(Some(dur));
    let req = b"CONNECT 127.0.0.1:0 HTTP/1.1\r\nHost: 127.0.0.1:0\r\nProxy-Connection: close\r\nConnection: close\r\n\r\n";
    if stream.write_all(req).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    match stream.read(&mut buf) {
        Ok(n) if n > 12 => {
            let head = String::from_utf8_lossy(&buf[..n]);
            is_http_proxy_connect_response(&head)
        }
        _ => false,
    }
}

/// Probe what proxy protocol (`Mixed`, `Socks5`, or `Http`) a loopback/target endpoint actually speaks.
#[must_use]
pub fn probe_proxy_port_protocol(
    host: &str,
    port: u16,
    timeout_ms: u64,
) -> Option<maint_core::config::ProxyTransportKind> {
    use maint_core::config::ProxyTransportKind;
    let socks = test_socks5_upstream(host, port, timeout_ms);
    let http = test_http_proxy_connect(host, port, timeout_ms);
    match (socks, http) {
        (true, true) => Some(ProxyTransportKind::Mixed),
        (true, false) => Some(ProxyTransportKind::Socks5),
        (false, true) => Some(ProxyTransportKind::Http),
        (false, false) => None,
    }
}

/// Parse an unauthenticated plain `http://` URL into `(target_host, target_port, path)`, supporting bracketed IPv6 literals.
fn parse_http_url_parts(url: &str) -> Option<(&str, u16, &str)> {
    let rest = url.trim().strip_prefix("http://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (target_host, target_port) = if let Some(after_bracket) = host_port.strip_prefix('[') {
        let end = after_bracket.find(']')?;
        let ip = &after_bracket[..end];
        let rem = &after_bracket[end + 1..];
        if rem.is_empty() {
            (ip, 80u16)
        } else {
            let p_str = rem.strip_prefix(':')?;
            (ip, p_str.parse::<u16>().ok().filter(|&p| p > 0)?)
        }
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        (h, p.parse::<u16>().ok().filter(|&p| p > 0)?)
    } else {
        (host_port, 80u16)
    };
    if target_host.is_empty() || target_host.len() > 250 {
        return None;
    }
    Some((target_host, target_port, path))
}

/// Decode an HTTP `Transfer-Encoding: chunked` body cleanly.
fn decode_chunked_http_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let rel_crlf = raw[pos..].windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf]).ok()?.trim();
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            return Some(out);
        }
        let end = pos.checked_add(chunk_len)?;
        if end + 2 > raw.len() || &raw[end..end + 2] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end + 2;
    }
    None
}

/// Perform a lightweight plain-HTTP GET directly over an unauthenticated SOCKS5 proxy (`socks5h` domain resolution).
pub fn socks5_http_get(
    proxy_host: &str,
    proxy_port: u16,
    url: &str,
    timeout_ms: u64,
) -> Option<(u32, Vec<u8>)> {
    use std::io::{Read, Write};
    let (target_host, target_port, path) = parse_http_url_parts(url)?;
    let proxy_addr = parse_host_socket_addr(proxy_host, proxy_port)?;
    let dur = Duration::from_millis(timeout_ms.max(500));
    let mut stream = TcpStream::connect_timeout(&proxy_addr, dur).ok()?;
    let _ = stream.set_read_timeout(Some(dur));
    let _ = stream.set_write_timeout(Some(dur));

    // SOCKS5 greeting (no auth = 0x00)
    stream.write_all(&[0x05, 0x01, 0x00]).ok()?;
    let mut auth_resp = [0u8; 2];
    stream.read_exact(&mut auth_resp).ok()?;
    if auth_resp != [0x05, 0x00] {
        return None;
    }

    // SOCKS5 CONNECT supporting IPv4 (0x01), IPv6 (0x04), and domain (`socks5h` = 0x03).
    let mut req = Vec::with_capacity(24 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let hb = target_host.as_bytes();
            req.push(0x03);
            req.push(hb.len() as u8);
            req.extend_from_slice(hb);
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).ok()?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).ok()?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return None;
    }
    let skip_len = match hdr[3] {
        0x01 => 6usize,
        0x04 => 18usize,
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).ok()?;
            usize::from(l[0]) + 2
        }
        _ => return None,
    };
    let mut drain = vec![0u8; skip_len];
    stream.read_exact(&mut drain).ok()?;

    let host_hdr = if target_host.contains(':') {
        if target_port == 80 {
            format!("[{target_host}]")
        } else {
            format!("[{target_host}]:{target_port}")
        }
    } else if target_port == 80 {
        target_host.to_owned()
    } else {
        format!("{target_host}:{target_port}")
    };
    let http_req = format!(
        "GET {path} HTTP/1.0\r\nHost: {host_hdr}\r\nUser-Agent: {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
        maint_core::config::catalog::DEFAULT_HTTP_USER_AGENT
    );
    stream.write_all(http_req.as_bytes()).ok()?;

    let mut raw = Vec::with_capacity(2048);
    let _ = stream.take(256 * 1024).read_to_end(&mut raw);
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u32>().ok())?;
    let body_raw = &raw[split + 4..];
    let is_chunked = head.lines().any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        })
    });
    let body = if is_chunked {
        decode_chunked_http_body(body_raw).unwrap_or_else(|| body_raw.to_vec())
    } else {
        body_raw.to_vec()
    };
    Some((status, body))
}

/// Build an RFC 1035 wireformat A-record DNS query packet cleanly.
#[must_use]
pub fn build_dns_a_query_with_id(domain: &str, txid: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    let [id_hi, id_lo] = txid.to_be_bytes();
    pkt.extend_from_slice(&[
        id_hi, id_lo, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in domain.split('.').filter(|l| !l.is_empty()) {
        let bytes = label.as_bytes();
        let l = bytes.len().min(63);
        pkt.push(l as u8);
        pkt.extend_from_slice(&bytes[..l]);
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    pkt
}

/// Build an RFC 1035 wireformat A-record DNS query packet cleanly.
#[must_use]
pub fn build_dns_a_query(domain: &str) -> Vec<u8> {
    build_dns_a_query_with_id(domain, 0x1234)
}

/// Native UDP DNS A-record latency/health probe against a specific resolver (`::1`, `127.0.0.1`, etc.).
#[must_use]
pub fn probe_dns_udp_server(server_ip: &str, query_name: &str, timeout_ms: u64) -> (bool, u64) {
    use std::sync::atomic::{AtomicU16, Ordering};
    static DNS_TXID_SEQ: AtomicU16 = AtomicU16::new(0x1001);

    let sw = Instant::now();
    let bind_addr = if server_ip.contains(':') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let target_str = if server_ip.contains(':') {
        format!("[{server_ip}]:53")
    } else {
        format!("{server_ip}:53")
    };
    let Ok(target_addr) = target_str.parse::<std::net::SocketAddr>() else {
        return (false, sw.elapsed().as_millis() as u64);
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return (false, sw.elapsed().as_millis() as u64);
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
    let txid = DNS_TXID_SEQ.fetch_add(1, Ordering::Relaxed);
    let pkt = build_dns_a_query_with_id(query_name, txid);
    if sock.send_to(&pkt, target_addr).is_err() {
        return (false, sw.elapsed().as_millis() as u64);
    }
    let mut resp = [0u8; 512];
    match sock.recv_from(&mut resp) {
        Ok((n, src)) if n >= 12 && src.ip() == target_addr.ip() => {
            let rx_id = u16::from_be_bytes([resp[0], resp[1]]);
            let is_response = (resp[2] & 0x80) != 0;
            let rcode = resp[3] & 0x0F;
            let ancount = u16::from_be_bytes([resp[6], resp[7]]);
            let ok = rx_id == txid && is_response && rcode == 0 && ancount > 0;
            (ok, sw.elapsed().as_millis() as u64)
        }
        _ => (false, sw.elapsed().as_millis() as u64),
    }
}

/// Pure-Rust URL-safe Base64 encoder (no `=` padding, RFC 8484 DoH GET `?dns=`).
#[must_use]
pub fn base64url_no_pad(data: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((data.len() * 4).div_ceil(3));
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 63) as usize] as char);
        out.push(TBL[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TBL[((n >> 6) & 63) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TBL[(n & 63) as usize] as char);
        }
    }
    out
}

#[derive(Debug, Clone)]
pub struct TcpRow {
    pub family: &'static str,
    pub state: u32,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub pid: u32,
}

#[derive(Debug, Clone)]
pub struct UdpEndpointRow {
    pub family: &'static str,
    pub local_addr: String,
    pub local_port: u16,
    pub pid: u32,
}

#[derive(Debug, Clone, Default)]
pub struct TcpStatsSummary {
    pub total: usize,
    pub listen: usize,
    pub established: usize,
    pub time_wait: usize,
    pub close_wait: usize,
}

/// Enumerate all IPv4 + IPv6 TCP connections/listeners cleanly via `iphlpapi::GetExtendedTcpTable`.
#[must_use]
pub fn query_tcp_table() -> (Vec<TcpRow>, TcpStatsSummary) {
    let mut rows = Vec::with_capacity(256);
    query_tcp_v4_with_class(TCP_TABLE_OWNER_PID_ALL, &mut rows);
    query_tcp_v6_with_class(TCP_TABLE_OWNER_PID_ALL, &mut rows);
    let mut stats = TcpStatsSummary {
        total: rows.len(),
        ..Default::default()
    };
    for r in &rows {
        match r.state {
            2 => stats.listen += 1,
            5 => stats.established += 1,
            8 => stats.close_wait += 1,
            11 => stats.time_wait += 1,
            _ => {}
        }
    }
    (rows, stats)
}

/// Enumerate only IPv4 + IPv6 listening TCP sockets (`TCP_TABLE_OWNER_PID_LISTENER`), skipping active/TIME_WAIT churn.
#[must_use]
pub fn query_tcp_listener_rows() -> Vec<TcpRow> {
    let mut rows = Vec::with_capacity(64);
    query_tcp_v4_with_class(TCP_TABLE_OWNER_PID_LISTENER, &mut rows);
    query_tcp_v6_with_class(TCP_TABLE_OWNER_PID_LISTENER, &mut rows);
    rows
}

#[must_use]
pub fn query_listening_port_set() -> HashSet<u16> {
    let mut ports = HashSet::new();
    let mut buf = maint_core::global_io_buffer_pool().acquire();
    for af in [AF_INET as u32, AF_INET6 as u32] {
        let mut act_sz = buf.len() as u32;
        // SAFETY: `buf` is a pre-sized pooled buffer (64 KiB+); try single-call `TCP_TABLE_OWNER_PID_LISTENER` first.
        let mut rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut act_sz,
                0,
                af,
                TCP_TABLE_OWNER_PID_LISTENER,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER && (act_sz as usize) > buf.len() {
            buf.resize((act_sz as usize).saturating_add(4096), 0);
            act_sz = buf.len() as u32;
            // SAFETY: resized `buf` fits `act_sz` bytes cleanly.
            rc = unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut act_sz,
                    0,
                    af,
                    TCP_TABLE_OWNER_PID_LISTENER,
                    0,
                )
            };
        }
        if rc != 0 || (act_sz as usize) < 4 {
            continue;
        }
        let num = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if af == AF_INET as u32 {
            let row_sz = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
            let avail = (buf.len().saturating_sub(4)) / row_sz;
            for i in 0..num.min(avail) {
                // SAFETY: bounded read_unaligned within initialized table buffer.
                let row = unsafe {
                    std::ptr::read_unaligned(
                        buf.as_ptr()
                            .add(4 + i * row_sz)
                            .cast::<MIB_TCPROW_OWNER_PID>(),
                    )
                };
                ports.insert(u16::from_be((row.dwLocalPort & 0xFFFF) as u16));
            }
        } else {
            let row_sz = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
            let avail = (buf.len().saturating_sub(4)) / row_sz;
            for i in 0..num.min(avail) {
                // SAFETY: bounded read_unaligned within initialized table buffer.
                let row = unsafe {
                    std::ptr::read_unaligned(
                        buf.as_ptr()
                            .add(4 + i * row_sz)
                            .cast::<MIB_TCP6ROW_OWNER_PID>(),
                    )
                };
                ports.insert(u16::from_be((row.dwLocalPort & 0xFFFF) as u16));
            }
        }
    }
    ports
}

fn query_tcp_v4_with_class(table_class: i32, out: &mut Vec<TcpRow>) {
    let mut sz = 0u32;
    // SAFETY: first call determines required table buffer size.
    unsafe {
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut sz,
            0,
            AF_INET as u32,
            table_class,
            0,
        );
    }
    if sz < 4 {
        return;
    }
    let mut buf = maint_core::global_io_buffer_pool().acquire();
    let need = sz as usize + 4096;
    if buf.len() < need {
        buf.resize(need, 0);
    }
    let mut act_sz = buf.len() as u32;
    // SAFETY: `buf` is generously sized for requested IPv4 TCP owner table class.
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut act_sz,
            0,
            AF_INET as u32,
            table_class,
            0,
        )
    };
    if rc != 0 || (act_sz as usize) < 4 {
        return;
    }
    let num = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_sz = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let avail = (buf.len().saturating_sub(4)) / row_sz;
    for i in 0..num.min(avail) {
        // SAFETY: offset stays strictly within `[4..buf.len()]` with `read_unaligned`.
        let row = unsafe {
            std::ptr::read_unaligned(
                buf.as_ptr()
                    .add(4 + i * row_sz)
                    .cast::<MIB_TCPROW_OWNER_PID>(),
            )
        };
        out.push(TcpRow {
            family: "IPv4",
            state: row.dwState,
            local_addr: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
            local_port: u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
            remote_addr: Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string(),
            remote_port: u16::from_be((row.dwRemotePort & 0xFFFF) as u16),
            pid: row.dwOwningPid,
        });
    }
}

fn query_tcp_v6_with_class(table_class: i32, out: &mut Vec<TcpRow>) {
    let mut sz = 0u32;
    // SAFETY: size probe for IPv6 TCP owner table class.
    unsafe {
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut sz,
            0,
            AF_INET6 as u32,
            table_class,
            0,
        );
    }
    if sz < 4 {
        return;
    }
    let mut buf = maint_core::global_io_buffer_pool().acquire();
    let need = sz as usize + 4096;
    if buf.len() < need {
        buf.resize(need, 0);
    }
    let mut act_sz = buf.len() as u32;
    // SAFETY: `buf` fits requested table class cleanly.
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut act_sz,
            0,
            AF_INET6 as u32,
            table_class,
            0,
        )
    };
    if rc != 0 || (act_sz as usize) < 4 {
        return;
    }
    let num = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_sz = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    let avail = (buf.len().saturating_sub(4)) / row_sz;
    for i in 0..num.min(avail) {
        // SAFETY: bounds checked by `min(avail)` and `read_unaligned`.
        let row = unsafe {
            std::ptr::read_unaligned(
                buf.as_ptr()
                    .add(4 + i * row_sz)
                    .cast::<MIB_TCP6ROW_OWNER_PID>(),
            )
        };
        out.push(TcpRow {
            family: "IPv6",
            state: row.dwState,
            local_addr: Ipv6Addr::from(row.ucLocalAddr).to_string(),
            local_port: u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
            remote_addr: Ipv6Addr::from(row.ucRemoteAddr).to_string(),
            remote_port: u16::from_be((row.dwRemotePort & 0xFFFF) as u16),
            pid: row.dwOwningPid,
        });
    }
}

/// Enumerate active IPv4 UDP endpoints cleanly via `iphlpapi::GetExtendedUdpTable`.
#[must_use]
pub fn query_udp_v4_table() -> Vec<UdpEndpointRow> {
    let mut sz = 0u32;
    // SAFETY: size probe.
    unsafe {
        let _ = GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut sz,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if sz < 4 {
        return Vec::new();
    }
    let mut buf = maint_core::global_io_buffer_pool().acquire();
    let need = sz as usize + 2048;
    if buf.len() < need {
        buf.resize(need, 0);
    }
    let mut act_sz = buf.len() as u32;
    // SAFETY: valid writable buffer for `GetExtendedUdpTable`.
    let rc = unsafe {
        GetExtendedUdpTable(
            buf.as_mut_ptr().cast(),
            &mut act_sz,
            0,
            AF_INET as u32,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != 0 || (act_sz as usize) < 4 {
        return Vec::new();
    }
    let num = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_sz = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    let avail = (buf.len().saturating_sub(4)) / row_sz;
    let mut out = Vec::with_capacity(num.min(avail));
    for i in 0..num.min(avail) {
        // SAFETY: validated bounds with `read_unaligned`.
        let row = unsafe {
            std::ptr::read_unaligned(
                buf.as_ptr()
                    .add(4 + i * row_sz)
                    .cast::<MIB_UDPROW_OWNER_PID>(),
            )
        };
        out.push(UdpEndpointRow {
            family: "IPv4",
            local_addr: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
            local_port: u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
            pid: row.dwOwningPid,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn http_url_and_chunked_body_parsers_handle_edge_cases() {
        assert_eq!(
            parse_http_url_parts("http://ip-api.com/json/?fields=timezone"),
            Some(("ip-api.com", 80, "/json/?fields=timezone"))
        );
        assert_eq!(
            parse_http_url_parts("http://[::1]:8080/status"),
            Some(("::1", 8080, "/status"))
        );
        assert_eq!(parse_http_url_parts("http://[::1]"), Some(("::1", 80, "/")));
        assert_eq!(parse_http_url_parts("https://ipwho.is/"), None);
        assert_eq!(parse_http_url_parts("http://[::1]:0/x"), None);

        let chunked = b"7;ext=1\r\n{\"ip\":\"\r\na\r\n1.2.3.4\"}\n\r\n0\r\n\r\n";
        assert_eq!(
            decode_chunked_http_body(chunked),
            Some(b"{\"ip\":\"1.2.3.4\"}\n".to_vec())
        );
        assert_eq!(decode_chunked_http_body(b"zzzz\r\n"), None);
    }

    #[test]
    fn loopback_socks5_mock_verifies_protocol_discovery_and_chunked_get() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let port = addr.port();
        let jh = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut hdr = [0u8; 3];
                if s.read(&mut hdr).unwrap_or(0) < 2 {
                    continue;
                }
                if hdr[0] == 0x05 {
                    let _ = s.write_all(&[0x05, 0x00]);
                    let mut req_head = [0u8; 4];
                    if s.read_exact(&mut req_head).is_err() {
                        continue;
                    }
                    let rest_len = match req_head[3] {
                        0x01 => 6usize,
                        0x04 => 18usize,
                        0x03 => {
                            let mut d = [0u8; 1];
                            if s.read_exact(&mut d).is_err() {
                                continue;
                            }
                            usize::from(d[0]) + 2
                        }
                        _ => continue,
                    };
                    let mut sink = vec![0u8; rest_len];
                    if s.read_exact(&mut sink).is_err() {
                        continue;
                    }
                    let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]);
                    let mut http_buf = [0u8; 512];
                    let _ = s.read(&mut http_buf);
                    let resp = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Transfer-Encoding: chunked\r\n\r\n",
                        "13\r\n{\"query\":\"9.9.9.9\"}\r\n",
                        "0\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else {
                    // Reject CONNECT so protocol prober sees pure SOCKS5, not Mixed.
                    let _ = s.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
                }
            }
        });

        assert_eq!(
            probe_proxy_port_protocol("127.0.0.1", port, 600),
            Some(maint_core::config::ProxyTransportKind::Socks5)
        );
        let res = socks5_http_get("127.0.0.1", port, "http://127.0.0.1:80/json", 1000);
        assert_eq!(res, Some((200, br#"{"query":"9.9.9.9"}"#.to_vec())));
        let _ = jh.join();
    }
}
