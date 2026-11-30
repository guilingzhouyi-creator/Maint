use maint_core::error::{MaintError, Result};
use maint_core::sync::NamedEvent;
use std::collections::HashSet;
use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE, HMODULE};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, FreeMibTable, GetAdaptersAddresses, GetBestInterfaceEx,
    GetExtendedTcpTable, GetExtendedUdpTable, GetIpForwardTable2, NotifyIpInterfaceChange,
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpSetTimeouts, WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY,
    WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_STATUS_CODE,
};
use windows_sys::Win32::Networking::WinInet::InternetSetOptionW;
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW,
    SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS_PROCESS, SERVICE_STOPPED,
    SERVICE_STOP_PENDING,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
};

fn to_wide_null(s: &str) -> Vec<u16> {
    let mut v: Vec<u16> = s.encode_utf16().collect();
    v.push(0);
    v
}

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: caller ensures NUL-terminated UTF-16 string within readable buffer.
    while unsafe { *ptr.add(len) } != 0 && len < 1024 {
        len += 1;
    }
    // SAFETY: bounds checked above.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

#[inline]
#[must_use]
pub fn is_loopback_ip(ip: &str) -> bool {
    ip == "127.0.0.1" || ip == "::1" || ip.starts_with("127.")
}

/// Synchronous TCP connect reachability probe returning `(ok, elapsed_ms)`.
#[must_use]
pub fn tcp_connect_probe(host: &str, port: u16, timeout_ms: u64) -> (bool, u64) {
    let sw = Instant::now();
    let addr = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let Ok(sock_addr) = addr.parse::<SocketAddr>() else {
        return (false, sw.elapsed().as_millis() as u64);
    };
    let ok = TcpStream::connect_timeout(&sock_addr, Duration::from_millis(timeout_ms)).is_ok();
    (ok, sw.elapsed().as_millis() as u64)
}

/// SOCKS5 unauthenticated greeting (`05 01 00` -> `05 xx`) verifying real Mihomo/Clash readiness (filters zombie LISTEN sockets).
#[must_use]
pub fn test_socks5_upstream(host: &str, port: u16, timeout_ms: u64) -> bool {
    use std::io::{Read, Write};
    let Ok(addr) = format!("{host}:{port}").parse::<SocketAddr>() else {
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
pub fn build_dns_a_query(domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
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

/// Native UDP DNS A-record latency/health probe against a specific resolver (`::1`, `127.0.0.1`, etc.).
#[must_use]
pub fn probe_dns_udp_server(server_ip: &str, query_name: &str, timeout_ms: u64) -> (bool, u64) {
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
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return (false, sw.elapsed().as_millis() as u64);
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    let _ = sock.set_write_timeout(Some(Duration::from_millis(timeout_ms)));
    let pkt = build_dns_a_query(query_name);
    if sock.send_to(&pkt, &target_str).is_err() {
        return (false, sw.elapsed().as_millis() as u64);
    }
    let mut resp = [0u8; 512];
    match sock.recv(&mut resp) {
        Ok(n) if n >= 12 => {
            let rcode = resp[3] & 0x0F;
            let ancount = u16::from_be_bytes([resp[6], resp[7]]);
            let ok = rcode == 0 && ancount > 0;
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
    let (rows, _) = query_tcp_table();
    rows.into_iter()
        .filter(|r| r.state == 2)
        .map(|r| r.local_port)
        .collect()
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
    let mut buf = vec![0u8; sz as usize + 4096];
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
    let mut buf = vec![0u8; sz as usize + 4096];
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
    let mut buf = vec![0u8; sz as usize + 2048];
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

#[derive(Debug, Clone)]
pub struct NetworkAdapterInfo {
    pub if_index: u32,
    pub guid: String,
    pub name: String,
    pub if_type: u32,
    pub speed_mbps: u64,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub gateways: Vec<String>,
    pub dns_servers: Vec<String>,
    pub apipa: bool,
}

/// Enumerate active Up non-loopback network adapters using `GetAdaptersAddresses`.
#[must_use]
pub fn query_active_adapters() -> Vec<NetworkAdapterInfo> {
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX;
    let mut sz = 32_768u32;
    let mut buf = vec![0u8; sz as usize];
    // SAFETY: `sz` matches `buf.len()`; retries once if ERROR_BUFFER_OVERFLOW (111).
    let mut rc = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut sz,
        )
    };
    if rc == 111 && (sz as usize) > buf.len() {
        buf.resize(sz as usize + 4096, 0);
        sz = buf.len() as u32;
        // SAFETY: resized buffer now fits full adapter table.
        rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut sz,
            )
        };
    }
    if rc != 0 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut cur = buf.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
    while !cur.is_null() {
        // SAFETY: linked list validated by non-zero return of `GetAdaptersAddresses` within `buf`.
        let ad = unsafe { &*cur };
        // IfOperStatusUp == 1; skip IfType 24 (SoftwareLoopback)
        if ad.OperStatus == 1 && ad.IfType != 24 {
            // SAFETY: Windows populates valid NUL-terminated UTF-16 `FriendlyName` inside `buf`.
            let name = unsafe { wide_ptr_to_string(ad.FriendlyName) };
            let is_filter = name.contains("-Filter")
                || name.contains("-QoS")
                || name.contains("-Npcap")
                || name.starts_with("vSwitch ");
            if !is_filter {
                let mut guid = String::new();
                if !ad.AdapterName.is_null() {
                    // SAFETY: ANSI GUID string `{...}` NUL-terminated inside `buf`.
                    if let Ok(s) =
                        unsafe { std::ffi::CStr::from_ptr(ad.AdapterName.cast()) }.to_str()
                    {
                        guid = s.to_owned();
                    }
                }
                let if_index = unsafe { ad.Anonymous1.Anonymous.IfIndex };
                let (ipv4, ipv6, apipa) = collect_unicast(ad.FirstUnicastAddress);
                let gateways = collect_gateways(ad.FirstGatewayAddress);
                let dns_servers = collect_dns(ad.FirstDnsServerAddress);
                let speed_mbps = ad.TransmitLinkSpeed / 1_000_000;
                out.push(NetworkAdapterInfo {
                    if_index,
                    guid,
                    name,
                    if_type: ad.IfType,
                    speed_mbps,
                    ipv4,
                    ipv6,
                    gateways,
                    dns_servers,
                    apipa,
                });
            }
        }
        cur = ad.Next;
    }
    out
}

fn sockaddr_to_ip(
    sa_ptr: *const windows_sys::Win32::Networking::WinSock::SOCKADDR,
) -> Option<(bool, String)> {
    if sa_ptr.is_null() {
        return None;
    }
    // SAFETY: `sa_ptr` comes from valid Win32 adapter linked list node with matching `sa_family`.
    let fam = unsafe { (*sa_ptr).sa_family };
    if fam == AF_INET {
        // SAFETY: `AF_INET` layout matches `SOCKADDR_IN`.
        let sin = unsafe { &*(sa_ptr.cast::<SOCKADDR_IN>()) };
        let raw = unsafe { sin.sin_addr.S_un.S_addr };
        return Some((true, Ipv4Addr::from(raw.to_ne_bytes()).to_string()));
    }
    if fam == AF_INET6 {
        // SAFETY: `AF_INET6` `SOCKADDR_IN6` bytes start at offset +8 (`u16` family, `u16` port, `u32` flowinfo, `[u8;16]` addr).
        let bytes = unsafe { std::slice::from_raw_parts(sa_ptr.cast::<u8>().add(8), 16) };
        let mut arr = [0u8; 16];
        arr.copy_from_slice(bytes);
        let addr = Ipv6Addr::from(arr);
        if !addr.is_unicast_link_local() && !addr.is_unspecified() {
            return Some((false, addr.to_string()));
        }
    }
    None
}

fn collect_unicast(
    mut ptr: *mut windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_UNICAST_ADDRESS_LH,
) -> (Vec<String>, Vec<String>, bool) {
    let (mut v4, mut v6, mut apipa) = (Vec::new(), Vec::new(), false);
    while !ptr.is_null() {
        // SAFETY: linked list node inside `GetAdaptersAddresses` buffer.
        let node = unsafe { &*ptr };
        if let Some((is_v4, ip)) = sockaddr_to_ip(node.Address.lpSockaddr) {
            let entry = format!("{ip}/{}", node.OnLinkPrefixLength);
            if is_v4 {
                if ip.starts_with("169.254.") {
                    apipa = true;
                }
                v4.push(entry);
            } else {
                v6.push(entry);
            }
        }
        ptr = node.Next;
    }
    (v4, v6, apipa)
}

fn collect_gateways(
    mut ptr: *mut windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_GATEWAY_ADDRESS_LH,
) -> Vec<String> {
    let mut gws = Vec::new();
    while !ptr.is_null() {
        // SAFETY: linked list node inside `GetAdaptersAddresses` buffer.
        let node = unsafe { &*ptr };
        if let Some((_, ip)) = sockaddr_to_ip(node.Address.lpSockaddr) {
            if ip != "0.0.0.0" && ip != "::" {
                gws.push(ip);
            }
        }
        ptr = node.Next;
    }
    gws
}

fn collect_dns(
    mut ptr: *mut windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_DNS_SERVER_ADDRESS_XP,
) -> Vec<String> {
    let mut raw = Vec::new();
    while !ptr.is_null() {
        // SAFETY: linked list node inside `GetAdaptersAddresses` buffer.
        let node = unsafe { &*ptr };
        if let Some((_, ip)) = sockaddr_to_ip(node.Address.lpSockaddr) {
            if !ip.starts_with("fec0:0:0:ffff::") {
                raw.push(ip);
            }
        }
        ptr = node.Next;
    }
    raw
}

/// Find active IPv4 default gateway interface index via `GetBestInterfaceEx` (`8.8.8.8` route lookup, zero packet sent).
#[must_use]
pub fn query_best_ipv4_interface_index() -> Option<u32> {
    // SAFETY: zeroed `SOCKADDR_IN` representing public non-local IPv4 `1.1.1.1` only for routing table lookup.
    let mut addr: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    addr.sin_family = AF_INET;
    addr.sin_addr.S_un.S_addr = u32::from_ne_bytes([1, 1, 1, 1]);
    let mut idx = 0u32;
    // SAFETY: stack `SOCKADDR_IN` and stack `u32` index output.
    let rc = unsafe { GetBestInterfaceEx((&addr as *const SOCKADDR_IN).cast(), &mut idx) };
    if rc == 0 && idx > 0 {
        Some(idx)
    } else {
        None
    }
}

#[derive(Debug, Clone)]
pub struct DefaultRouteRow {
    pub family: &'static str,
    pub if_index: u32,
    pub next_hop: String,
    pub metric: u32,
}

#[must_use]
pub fn query_default_routes() -> Vec<DefaultRouteRow> {
    let mut tbl_ptr: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: stack pointer receives allocated MIB table freed immediately via `FreeMibTable`.
    let rc = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut tbl_ptr) };
    if rc != 0 || tbl_ptr.is_null() {
        return Vec::new();
    }
    let mut out = Vec::new();
    // SAFETY: `tbl_ptr` allocated by `GetIpForwardTable2`, valid for `NumEntries` rows, freed before return.
    unsafe {
        let num = (*tbl_ptr).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*tbl_ptr).Table.as_ptr(), num);
        for row in rows {
            if row.DestinationPrefix.PrefixLength == 0 {
                let fam = row.DestinationPrefix.Prefix.si_family;
                if fam == AF_INET {
                    let ip = Ipv4Addr::from(row.NextHop.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                    out.push(DefaultRouteRow {
                        family: "IPv4",
                        if_index: row.InterfaceIndex,
                        next_hop: ip.to_string(),
                        metric: row.Metric,
                    });
                } else if fam == AF_INET6 {
                    let ip = Ipv6Addr::from(row.NextHop.Ipv6.sin6_addr.u.Byte);
                    out.push(DefaultRouteRow {
                        family: "IPv6",
                        if_index: row.InterfaceIndex,
                        next_hop: ip.to_string(),
                        metric: row.Metric,
                    });
                }
            }
        }
        FreeMibTable(tbl_ptr.cast());
    }
    let _ = std::mem::size_of::<MIB_IPFORWARD_ROW2>();
    out
}

struct WinHttpHandle(*mut c_void);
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

    // SAFETY: UTF-16 NUL-terminated parameters; RAII wrapper closes handle cleanly.
    let session =
        WinHttpHandle(unsafe { WinHttpOpen(agent.as_ptr(), access_type, p_proxy, p_bypass, 0) });
    if session.0.is_null() {
        // SAFETY: immediate Win32 GetLastError.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "WinHttpOpen",
            code,
            detail: url.to_owned(),
        });
    }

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinServiceState {
    Running,
    Stopped,
    StartPending,
    StopPending,
    Missing,
    Other(u32),
}

impl WinServiceState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "Running",
            Self::Stopped => "Stopped",
            Self::StartPending => "StartPending",
            Self::StopPending => "StopPending",
            Self::Missing => "Missing",
            Self::Other(_) => "Unknown",
        }
    }
}

struct ScHandleGuard(SC_HANDLE);
impl Drop for ScHandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: valid SCM or service handle.
            unsafe {
                let _ = CloseServiceHandle(self.0);
            }
        }
    }
}

/// Query Windows service / kernel driver (`WinDivert`, `SysMain`) status natively via SCM without CIM/sc.exe.
#[must_use]
pub fn query_service_state(service_name: &str) -> WinServiceState {
    // SAFETY: connects to local SCM with `SC_MANAGER_CONNECT`.
    let scm = ScHandleGuard(unsafe {
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    });
    if scm.0.is_null() {
        return WinServiceState::Missing;
    }
    let wname = to_wide_null(service_name);
    // SAFETY: `scm.0` valid; queries status only.
    let svc = ScHandleGuard(unsafe { OpenServiceW(scm.0, wname.as_ptr(), SERVICE_QUERY_STATUS) });
    if svc.0.is_null() {
        return WinServiceState::Missing;
    }
    let mut ssp: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed = 0u32;
    // SAFETY: `svc.0` valid; buffer sized cleanly to `SERVICE_STATUS_PROCESS`.
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        ) != 0
    };
    if !ok {
        return WinServiceState::Missing;
    }
    match ssp.dwCurrentState {
        SERVICE_RUNNING => WinServiceState::Running,
        SERVICE_STOPPED => WinServiceState::Stopped,
        SERVICE_START_PENDING => WinServiceState::StartPending,
        SERVICE_STOP_PENDING => WinServiceState::StopPending,
        other => WinServiceState::Other(other),
    }
}

/// Attempt to start a Windows service/driver via SCM (requires admin rights for kernel drivers).
pub fn start_service_by_name(service_name: &str) -> Result<()> {
    // SAFETY: connects to local SCM.
    let scm = ScHandleGuard(unsafe {
        OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT)
    });
    if scm.0.is_null() {
        // SAFETY: error lookup.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "OpenSCManagerW",
            code,
            detail: service_name.to_owned(),
        });
    }
    let wname = to_wide_null(service_name);
    // SAFETY: requests `SERVICE_START | SERVICE_QUERY_STATUS`.
    let svc = ScHandleGuard(unsafe {
        OpenServiceW(scm.0, wname.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS)
    });
    if svc.0.is_null() {
        // SAFETY: error lookup.
        let code = unsafe { GetLastError() };
        return Err(MaintError::Win32 {
            api: "OpenServiceW",
            code,
            detail: service_name.to_owned(),
        });
    }
    // SAFETY: starts service with zero extra CLI args.
    if unsafe { StartServiceW(svc.0, 0, std::ptr::null()) } == 0 {
        // SAFETY: error lookup (note ERROR_SERVICE_ALREADY_RUNNING = 1056 is non-fatal).
        let code = unsafe { GetLastError() };
        if code != 1056 {
            return Err(MaintError::Win32 {
                api: "StartServiceW",
                code,
                detail: service_name.to_owned(),
            });
        }
    }
    Ok(())
}

/// RAII IP interface change subscription using `iphlpapi::NotifyIpInterfaceChange`.
/// Signals `wake_event` whenever Windows adds, removes, or changes network interfaces.
pub struct IpInterfaceWatcher {
    handle: HANDLE,
    ctx_raw: *mut Arc<NamedEvent>,
}

impl IpInterfaceWatcher {
    pub fn register(wake_event: Arc<NamedEvent>) -> Result<Self> {
        let boxed = Box::new(wake_event);
        let ctx_raw = Box::into_raw(boxed);

        unsafe extern "system" fn cb(
            ctx: *const c_void,
            _row: *const MIB_IPINTERFACE_ROW,
            _notify_type: MIB_NOTIFICATION_TYPE,
        ) {
            if !ctx.is_null() {
                // SAFETY: `ctx` is `Arc<NamedEvent>` owned by `IpInterfaceWatcher` until after `CancelMibChangeNotify2`.
                let ev_ref = unsafe { &*(ctx.cast::<Arc<NamedEvent>>()) };
                let _ = ev_ref.signal();
            }
        }

        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: `cb` handles interface change callbacks safely; initial notification skipped (`0`).
        let rc = unsafe {
            NotifyIpInterfaceChange(AF_UNSPEC, Some(cb), ctx_raw.cast(), false, &mut handle)
        };
        if rc != 0 || handle.is_null() {
            // SAFETY: recover leaked `Box` because callback registration failed.
            unsafe {
                drop(Box::from_raw(ctx_raw));
            }
            return Err(MaintError::Win32 {
                api: "NotifyIpInterfaceChange",
                code: rc,
                detail: "failed to register interface watcher".to_owned(),
            });
        }
        Ok(Self { handle, ctx_raw })
    }
}

impl Drop for IpInterfaceWatcher {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `CancelMibChangeNotify2` guarantees no further callbacks invoke `cb` after return.
            unsafe {
                let _ = CancelMibChangeNotify2(self.handle);
            }
        }
        if !self.ctx_raw.is_null() {
            // SAFETY: notification canceled above, safe to reclaim `Box<Arc<NamedEvent>>`.
            unsafe {
                drop(Box::from_raw(self.ctx_raw));
            }
        }
        let _ = std::mem::size_of::<HMODULE>();
        let _ = CloseHandle;
    }
}
