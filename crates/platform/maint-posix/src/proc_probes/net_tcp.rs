//! Parsing helpers for `/proc/net/tcp` and `/proc/net/tcp6` listening sockets.

use super::TcpListenerRow;

fn decode_proc_ip(hex_ip: &str, ipv6: bool) -> Option<String> {
    if !ipv6 {
        let raw = u32::from_str_radix(hex_ip, 16).ok()?;
        let [a, b, c, d] = raw.to_le_bytes();
        return Some(format!("{a}.{b}.{c}.{d}"));
    }
    if hex_ip.len() != 32 {
        return None;
    }
    let mut octets = [0u8; 16];
    for word_idx in 0..4 {
        let start = word_idx * 8;
        let word = u32::from_str_radix(&hex_ip[start..start + 8], 16).ok()?;
        let le = word.to_le_bytes();
        let out_off = word_idx * 4;
        octets[out_off] = le[0];
        octets[out_off + 1] = le[1];
        octets[out_off + 2] = le[2];
        octets[out_off + 3] = le[3];
    }
    Some(std::net::Ipv6Addr::from(octets).to_string())
}

/// Parse `/proc/net/tcp` or `/proc/net/tcp6` extracting listening (`st == 0A`) endpoints.
#[must_use]
pub fn parse_proc_net_tcp(text: &str, ipv6: bool) -> Vec<TcpListenerRow> {
    let mut rows = Vec::new();
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let Some(endpoint) = cols.nth(1) else {
            continue;
        };
        if cols.nth(1) != Some("0A") {
            continue;
        }
        let Some((hex_ip, hex_port)) = endpoint.split_once(':') else {
            continue;
        };
        let Ok(local_port) = u16::from_str_radix(hex_port, 16) else {
            continue;
        };
        let Some(local_addr) = decode_proc_ip(hex_ip, ipv6) else {
            continue;
        };
        rows.push(TcpListenerRow {
            local_addr,
            local_port,
            pid: 0,
        });
    }
    rows
}
