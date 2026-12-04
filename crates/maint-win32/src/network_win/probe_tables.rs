use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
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

/// Shared matcher identifying Clash GUI/core binaries across daemons.
#[inline]
#[must_use]
pub fn is_clash_gui_proc(name_lower: &str) -> bool {
    matches!(name_lower, "clash-verge" | "clash-verge.exe" | "clash.exe")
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

/// SOCKS5 unauthenticated greeting (`05 01 00` -> `05 xx`) verifying real Mihomo/Clash readiness (filters zombie LISTEN sockets).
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
    query_tcp_v4(&mut rows);
    query_tcp_v6(&mut rows);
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

#[must_use]
pub fn query_listening_port_set() -> HashSet<u16> {
    let mut ports = HashSet::new();
    let mut buf = maint_core::global_io_buffer_pool().acquire();
    for af in [AF_INET as u32, AF_INET6 as u32] {
        let mut sz = 0u32;
        // SAFETY: probe buffer size for extended TCP table.
        unsafe {
            let _ = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut sz,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }
        if sz < 4 {
            continue;
        }
        let need = sz as usize + 4096;
        if buf.len() < need {
            buf.resize(need, 0);
        }
        let mut act_sz = buf.len() as u32;
        // SAFETY: `buf` sized cleanly for `GetExtendedTcpTable`.
        let rc = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut act_sz,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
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
                if row.dwState == crate::constants::TCP_STATE_LISTEN {
                    ports.insert(u16::from_be((row.dwLocalPort & 0xFFFF) as u16));
                }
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
                if row.dwState == crate::constants::TCP_STATE_LISTEN {
                    ports.insert(u16::from_be((row.dwLocalPort & 0xFFFF) as u16));
                }
            }
        }
    }
    ports
}

fn query_tcp_v4(out: &mut Vec<TcpRow>) {
    let mut sz = 0u32;
    // SAFETY: first call determines required table buffer size.
    unsafe {
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut sz,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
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
    // SAFETY: `buf` is generously sized for full IPv4 TCP owner table.
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut act_sz,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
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

fn query_tcp_v6(out: &mut Vec<TcpRow>) {
    let mut sz = 0u32;
    // SAFETY: size probe for IPv6 TCP owner table.
    unsafe {
        let _ = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut sz,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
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
    // SAFETY: `buf` fits full table cleanly.
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut act_sz,
            0,
            AF_INET6 as u32,
            TCP_TABLE_OWNER_PID_ALL,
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
