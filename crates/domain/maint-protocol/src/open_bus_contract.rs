//! Single Source of Truth (SSOT) for Open Telemetry Bus HTTP routes, protocols, and CloudEvent types
//! (re-exported from `maint_core::open_bus` without a second resource catalog).

pub use maint_core::open_bus::{
    CLOUD_EVENT_AUDIT_COMPLETED, CLOUD_EVENT_CONFIG_RELOADED, CLOUD_EVENT_CONNECTED,
    CLOUD_EVENT_DIGEST_READY, CLOUD_EVENT_GC_COMPLETED, CLOUD_EVENT_LOG_ALERT, CLOUD_EVENT_OVERRUN,
    CLOUD_EVENT_PEER_WAKE, OPEN_BUS_CLOUD_EVENT_TYPES, OPEN_BUS_DISCOVERY_MCP_RESOURCES,
    OPEN_BUS_DISCOVERY_SCHEMA_VERSION, OPEN_BUS_PROTOCOLS, OPEN_BUS_ROUTES, OpenBusRouteSpec,
    WELL_KNOWN_AGENT_CARD_PATH, WELL_KNOWN_MCP_PATH, canonical_open_bus_resource_uris,
};

/// Strict push-stream resource query. Parse the raw query before a map can
/// collapse duplicate parameters, including percent-encoded duplicates.
#[derive(Debug, PartialEq, Eq)]
pub struct PushQuery {
    pub after: u64,
    pub limit: usize,
}

impl PushQuery {
    pub fn parse(uri: &str) -> Result<Self, &'static str> {
        use maint_core::open_bus::{PUSH_CURSOR, STREAM_PAGE_MAX_ITEMS, TELEMETRY_PAGE_SIZE};
        let mut after = None;
        let mut limit = None;
        if let Some((_, query)) = uri.split_once('?') {
            for pair in query.split('&') {
                let (k, v) = pair.split_once('=').ok_or("expected key=value")?;
                let value = maint_core::percent_decode(v);
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("expected an unsigned decimal");
                }
                match maint_core::percent_decode(k).as_str() {
                    PUSH_CURSOR if after.is_none() => {
                        after = Some(value.parse().map_err(|_| "invalid afterSeq")?)
                    }
                    "limit" if limit.is_none() => {
                        limit = Some(
                            value
                                .parse::<usize>()
                                .ok()
                                .filter(|n| (1..=STREAM_PAGE_MAX_ITEMS).contains(n))
                                .ok_or("invalid page limit")?,
                        )
                    }
                    _ => return Err("duplicate or unknown push-stream parameter"),
                }
            }
        }
        Ok(Self {
            after: after.unwrap_or(0),
            limit: limit.unwrap_or(TELEMETRY_PAGE_SIZE),
        })
    }
}

/// Keep JSON-RPC errors and media types outside the journal reader.
pub fn push_resource(
    uri: &str,
    read: impl FnOnce(u64, usize) -> std::io::Result<String>,
) -> Result<(&'static str, String), (i64, String)> {
    let q = PushQuery::parse(uri).map_err(|e| (-32602, e.to_owned()))?;
    let page =
        read(q.after, q.limit).map_err(|_| (-32603, "cannot read telemetry page".to_owned()))?;
    Ok((crate::strings::MIME_APPLICATION_NDJSON, page))
}
