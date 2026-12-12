use crate::error::{MaintError, Result};
use std::net::Ipv4Addr;

/// Zero-allocation parsed HTTP/HTTPS URL authority and path components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpUrlParts<'a> {
    pub https: bool,
    pub host: &'a str,
    pub port: u16,
    pub path: &'a str,
}

/// Return `true` when `host` (with optional IPv6 brackets) resolves strictly to local loopback.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let clean = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    clean == "127.0.0.1"
        || clean == "::1"
        || clean.eq_ignore_ascii_case("localhost")
        || (clean.starts_with("127.") && clean.parse::<Ipv4Addr>().is_ok())
}

/// Parse an HTTP/HTTPS URL into zero-allocation borrowed `(https, host, port, path)` slices.
pub fn parse_http_url<'a>(
    url: &'a str,
    allow_http: bool,
    allow_https: bool,
) -> Result<HttpUrlParts<'a>> {
    let trimmed = url.trim();
    let (https, rest) = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        if !allow_https {
            return Err(MaintError::InvalidConfig(format!(
                "HTTPS URL scheme disabled for: {trimmed}"
            )));
        }
        (true, &trimmed[8..])
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        if !allow_http {
            return Err(MaintError::InvalidConfig(format!(
                "HTTP URL scheme disabled for: {trimmed}"
            )));
        }
        (false, &trimmed[7..])
    } else {
        return Err(MaintError::InvalidConfig(format!(
            "Unsupported URL scheme: {trimmed}"
        )));
    };

    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host_port.contains('@') {
        return Err(MaintError::InvalidConfig(format!(
            "URL userinfo is not supported: {trimmed}"
        )));
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((ip6_host, suffix)) = after_open.split_once(']') else {
            return Err(MaintError::InvalidConfig(format!(
                "Invalid IPv6 host in URL: {trimmed}"
            )));
        };
        if let Some(p_str) = suffix.strip_prefix(':') {
            let port = p_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| {
                    MaintError::InvalidConfig(format!("Invalid port in URL: {trimmed}"))
                })?;
            (ip6_host, port)
        } else if suffix.is_empty() {
            (ip6_host, default_port)
        } else {
            return Err(MaintError::InvalidConfig(format!(
                "Invalid host suffix in URL: {trimmed}"
            )));
        }
    } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
        let port = p_str
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| MaintError::InvalidConfig(format!("Invalid port in URL: {trimmed}")))?;
        (h, port)
    } else {
        (host_port, default_port)
    };
    if host.is_empty() || host.len() > 253 {
        return Err(MaintError::InvalidConfig(format!(
            "Invalid hostname in URL: {trimmed}"
        )));
    }
    Ok(HttpUrlParts {
        https,
        host,
        port,
        path,
    })
}

/// Extract `(host, port)` from a bare `host[:port]` or `[ipv6][:port]` authority segment on loopback without allocation.
///
/// When `default_port` is `None`, an explicit `:port` suffix is required.
#[must_use]
pub fn parse_loopback_host_port_str(
    host_port: &str,
    default_port: Option<u16>,
) -> Option<(&str, u16)> {
    let trimmed = host_port.trim();
    if trimmed.is_empty() || trimmed.contains('@') {
        return None;
    }
    let (host, port) = if let Some(after_open) = trimmed.strip_prefix('[') {
        let (ip6, suffix) = after_open.split_once(']')?;
        let p = if let Some(ps) = suffix.strip_prefix(':') {
            ps.parse::<u16>().ok().filter(|&v| v > 0)?
        } else if suffix.is_empty() {
            default_port?
        } else {
            return None;
        };
        (ip6, p)
    } else if let Some((h, ps)) = trimmed.rsplit_once(':') {
        (h, ps.parse::<u16>().ok().filter(|&v| v > 0)?)
    } else {
        (trimmed, default_port?)
    };
    is_loopback_host(host).then_some((host, port))
}

/// Extract `(host, port)` from an `http://`, `https://`, or optional `socks5://` loopback URL without heap allocation.
#[must_use]
pub fn parse_loopback_url_host_port(url: &str, allow_socks5: bool) -> Option<(&str, u16)> {
    let trimmed = url.trim();
    if allow_socks5 && trimmed.len() >= 9 && trimmed[..9].eq_ignore_ascii_case("socks5://") {
        let rest = &trimmed[9..];
        let host_port = rest.split('/').next().unwrap_or("");
        return parse_loopback_host_port_str(host_port, Some(1080));
    }
    let parts = parse_http_url(trimmed, true, true).ok()?;
    is_loopback_host(parts.host).then_some((parts.host, parts.port))
}

/// Return `true` when `url` targets a strictly validated loopback host (`127.x.y.z`, `localhost`, or `[::1]`).
#[inline]
#[must_use]
pub fn is_loopback_url(url: &str, allow_socks5: bool) -> bool {
    parse_loopback_url_host_port(url, allow_socks5).is_some()
}

/// Extract listening port from an `http://` or `https://` loopback URL (`None` for non-loopback hosts).
#[inline]
#[must_use]
pub fn parse_loopback_http_port(url: &str) -> Option<u16> {
    parse_loopback_url_host_port(url, false).map(|(_, port)| port)
}

/// Replace any non-`[A-Za-z0-9_.-]` characters in a path/filename segment with `'_'`.
#[must_use]
pub fn sanitize_path_component(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_checks_reject_spoofed_localhost_domains() {
        assert!(is_loopback_url("http://127.0.0.1:8329/health", false));
        assert!(is_loopback_url("HTTPS://localhost:443/api", false));
        assert!(is_loopback_url("http://[::1]:34020/v1/health", false));
        assert!(is_loopback_url("socks5://127.0.0.1:1080", true));
        assert!(!is_loopback_url("http://localhost.evil.com:8080/", false));
        assert!(!is_loopback_url("https://127.example.com/", false));
        assert!(!is_loopback_url("socks5://127.0.0.1:1080", false));
        assert_eq!(parse_loopback_http_port("http://[::1]"), Some(80));
        assert_eq!(parse_loopback_http_port("https://127.0.0.2"), Some(443));
        assert_eq!(sanitize_path_component("a/b:c?d.log"), "a_b_c_d.log");
    }
}
