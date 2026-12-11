use crate::os_env::wide_ptr_to_string;
use std::net::{Ipv4Addr, Ipv6Addr};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetBestInterfaceEx, GetIpForwardTable2,
    GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX, IP_ADAPTER_ADDRESSES_LH,
    MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN};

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
    let mut buf = vec![0u64; (sz as usize).div_ceil(8)];
    // SAFETY: `sz` matches byte capacity of 8-byte aligned `buf`; retries once if ERROR_BUFFER_OVERFLOW (111).
    let mut rc = unsafe {
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut sz,
        )
    };
    if rc == 111 && (sz as usize) > buf.len() * 8 {
        buf.resize((sz as usize + 4096).div_ceil(8), 0);
        sz = (buf.len() * 8) as u32;
        // SAFETY: resized 8-byte aligned buffer now fits full adapter table.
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
            let name = unsafe { wide_ptr_to_string(ad.FriendlyName, 512) };
            let is_filter = name.contains("-Filter")
                || name.contains("-QoS")
                || name.contains("-Npcap")
                || name.starts_with("vSwitch ");
            if !is_filter {
                let mut guid = String::new();
                if !ad.AdapterName.is_null() {
                    // SAFETY: ANSI GUID string `{...}` NUL-terminated inside `buf`.
                    let cstr = unsafe { std::ffi::CStr::from_ptr(ad.AdapterName.cast()) };
                    if let Ok(s) = cstr.to_str() {
                        guid = s.to_owned();
                    }
                }
                // SAFETY: union variant `Anonymous` always holds `IfIndex` for `IP_ADAPTER_ADDRESSES_LH`.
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
    // SAFETY: `sa_ptr` comes from valid Win32 adapter linked list node; `read_unaligned` handles packed sockaddrs safely.
    let fam = unsafe { std::ptr::read_unaligned(&raw const (*sa_ptr).sa_family) };
    if fam == AF_INET {
        // SAFETY: `AF_INET` layout matches `SOCKADDR_IN`.
        let sin = unsafe { std::ptr::read_unaligned(sa_ptr.cast::<SOCKADDR_IN>()) };
        // SAFETY: `S_un.S_addr` is plain `u32` representation inside `IN_ADDR` union.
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

/// Find active IPv4 default gateway interface index via `GetBestInterfaceEx` (`1.1.1.1` fallback route lookup, zero packet sent).
#[must_use]
pub fn query_best_ipv4_interface_index() -> Option<u32> {
    query_best_ipv4_interface_index_for("1.1.1.1")
}

/// Find active IPv4 default gateway interface index via `GetBestInterfaceEx` for `probe_ipv4` (default `1.1.1.1`).
#[must_use]
pub fn query_best_ipv4_interface_index_for(probe_ipv4: &str) -> Option<u32> {
    let octets = probe_ipv4
        .trim()
        .parse::<Ipv4Addr>()
        .unwrap_or(Ipv4Addr::new(1, 1, 1, 1))
        .octets();
    // SAFETY: zeroed `SOCKADDR_IN` representing caller-configured public non-local IPv4 only for routing table lookup.
    let mut addr: SOCKADDR_IN = unsafe { std::mem::zeroed() };
    addr.sin_family = AF_INET;
    addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(octets);
    let mut idx = 0u32;
    // SAFETY: stack `SOCKADDR_IN` and stack `u32` index output.
    let rc = unsafe { GetBestInterfaceEx((&addr as *const SOCKADDR_IN).cast(), &mut idx) };
    if rc == 0 && idx > 0 {
        Some(idx)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultRouteRow {
    pub family: &'static str,
    pub if_index: u32,
    pub next_hop: String,
    pub metric: u32,
}

struct MibIpForwardTableGuard(std::ptr::NonNull<MIB_IPFORWARD_TABLE2>);

impl Drop for MibIpForwardTableGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` was allocated by `GetIpForwardTable2` and has not yet been freed.
        unsafe { FreeMibTable(self.0.as_ptr().cast()) };
    }
}

fn parse_default_route_row(row: &MIB_IPFORWARD_ROW2) -> Option<DefaultRouteRow> {
    if row.DestinationPrefix.PrefixLength != 0 {
        return None;
    }
    // SAFETY: reading the `si_family` tag of the `SOCKADDR_INET` union is valid for any initialized route row.
    let fam = unsafe { row.DestinationPrefix.Prefix.si_family };
    if fam == AF_INET {
        // SAFETY: `fam == AF_INET` guarantees `NextHop.Ipv4` is valid; route table rows are aligned.
        let ip = Ipv4Addr::from(unsafe { row.NextHop.Ipv4.sin_addr.S_un.S_addr }.to_ne_bytes());
        return Some(DefaultRouteRow {
            family: "IPv4",
            if_index: row.InterfaceIndex,
            next_hop: ip.to_string(),
            metric: row.Metric,
        });
    }
    if fam == AF_INET6 {
        // SAFETY: `fam == AF_INET6` guarantees `NextHop.Ipv6` is valid.
        let ip = Ipv6Addr::from(unsafe { row.NextHop.Ipv6.sin6_addr.u.Byte });
        return Some(DefaultRouteRow {
            family: "IPv6",
            if_index: row.InterfaceIndex,
            next_hop: ip.to_string(),
            metric: row.Metric,
        });
    }
    None
}

/// Extract default routes from an OS-allocated `MIB_IPFORWARD_TABLE2` using offset-based reads so
/// provenance stays valid beyond the 1-element C flexible array declaration `Table: [MIB_IPFORWARD_ROW2; 1]`.
///
/// # Safety
/// `table` must point to a valid `MIB_IPFORWARD_TABLE2` header followed by `NumEntries` initialized
/// `MIB_IPFORWARD_ROW2` elements.
unsafe fn extract_default_routes_from_table(
    table: std::ptr::NonNull<MIB_IPFORWARD_TABLE2>,
) -> Vec<DefaultRouteRow> {
    let base = table.as_ptr().cast_const().cast::<u8>();
    // SAFETY: caller guarantees `table` points to an initialized `MIB_IPFORWARD_TABLE2`.
    let num_entries = unsafe {
        std::ptr::read(
            base.add(std::mem::offset_of!(MIB_IPFORWARD_TABLE2, NumEntries))
                .cast::<u32>(),
        )
    } as usize;
    if num_entries == 0 {
        return Vec::new();
    }
    // SAFETY: `Table` offset holds `num_entries` contiguous `MIB_IPFORWARD_ROW2` entries.
    let table_base = unsafe { base.add(std::mem::offset_of!(MIB_IPFORWARD_TABLE2, Table)) }
        .cast::<MIB_IPFORWARD_ROW2>();
    let mut out = Vec::new();
    for idx in 0..num_entries {
        // SAFETY: `idx < num_entries` stays within the `GetIpForwardTable2` allocation.
        let row = unsafe { std::ptr::read(table_base.add(idx)) };
        if let Some(parsed) = parse_default_route_row(&row) {
            out.push(parsed);
        }
    }
    out
}

#[must_use]
pub fn query_default_routes() -> Vec<DefaultRouteRow> {
    let mut tbl_slot = std::mem::MaybeUninit::<*mut MIB_IPFORWARD_TABLE2>::uninit();
    // SAFETY: `tbl_slot` is a valid stack out-pointer populated by `GetIpForwardTable2` when `rc == 0`.
    let rc = unsafe { GetIpForwardTable2(AF_UNSPEC, tbl_slot.as_mut_ptr()) };
    if rc != 0 {
        return Vec::new();
    }
    // SAFETY: `GetIpForwardTable2` returned `NO_ERROR` (`0`), initializing `tbl_slot`.
    let tbl_ptr = unsafe { tbl_slot.assume_init() };
    let Some(tbl_nn) = std::ptr::NonNull::new(tbl_ptr) else {
        return Vec::new();
    };
    let guard = MibIpForwardTableGuard(tbl_nn);
    // SAFETY: `guard.0` points to a valid OS-allocated `MIB_IPFORWARD_TABLE2` freed on drop.
    unsafe { extract_default_routes_from_table(guard.0) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    struct SyntheticRouteTable2 {
        num_entries: u32,
        table: [MIB_IPFORWARD_ROW2; 3],
    }

    #[test]
    fn extract_default_routes_reads_multiple_rows_without_slice_ub() {
        // SAFETY: zeroed C ABI structs are valid default states for test synthesis.
        let mut table: SyntheticRouteTable2 = unsafe { std::mem::zeroed() };
        table.num_entries = 3;

        // Row 0: IPv4 default route (prefix_len = 0)
        table.table[0].InterfaceIndex = 11;
        table.table[0].Metric = 25;
        table.table[0].DestinationPrefix.PrefixLength = 0;
        table.table[0].DestinationPrefix.Prefix.si_family = AF_INET;
        table.table[0].NextHop.Ipv4.sin_family = AF_INET;
        table.table[0].NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 168, 1, 1]);

        // Row 1: non-default IPv4 route (prefix_len = 24 -> skipped)
        table.table[1].InterfaceIndex = 12;
        table.table[1].Metric = 10;
        table.table[1].DestinationPrefix.PrefixLength = 24;
        table.table[1].DestinationPrefix.Prefix.si_family = AF_INET;

        // Row 2: IPv6 default route beyond 1-element C array bound (index 2)
        table.table[2].InterfaceIndex = 13;
        table.table[2].Metric = 30;
        table.table[2].DestinationPrefix.PrefixLength = 0;
        table.table[2].DestinationPrefix.Prefix.si_family = AF_INET6;
        table.table[2].NextHop.Ipv6.sin6_family = AF_INET6;
        table.table[2].NextHop.Ipv6.sin6_addr.u.Byte =
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

        assert_eq!(
            std::mem::offset_of!(SyntheticRouteTable2, table),
            std::mem::offset_of!(MIB_IPFORWARD_TABLE2, Table)
        );
        let nn = std::ptr::NonNull::from(&table).cast::<MIB_IPFORWARD_TABLE2>();
        // SAFETY: `SyntheticRouteTable2` matches `MIB_IPFORWARD_TABLE2` header layout with 3 initialized rows.
        let rows = unsafe { extract_default_routes_from_table(nn) };
        assert_eq!(
            rows,
            vec![
                DefaultRouteRow {
                    family: "IPv4",
                    if_index: 11,
                    next_hop: "192.168.1.1".to_owned(),
                    metric: 25,
                },
                DefaultRouteRow {
                    family: "IPv6",
                    if_index: 13,
                    next_hop: "fe80::1".to_owned(),
                    metric: 30,
                },
            ]
        );
    }
}
