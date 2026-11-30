use std::net::{Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetBestInterfaceEx, GetIpForwardTable2,
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN};

unsafe fn wide_ptr_to_string(ptr: *const u16) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    // SAFETY: `GetAdaptersAddresses` guarantees NUL-terminated UTF-16 string pointer.
    while unsafe { *ptr.add(len) } != 0 && len < 512 {
        len += 1;
    }
    // SAFETY: bounds checked above.
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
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
