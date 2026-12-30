//! Project a bounded replay batch directly to JSON-RPC lines, without a DOM.
#[cfg(feature = "telemetry-digest")]
use serde::Serialize;
use std::{collections::BTreeSet, io, path::Path};

#[cfg(feature = "telemetry-digest")]
#[derive(Serialize)]
struct Notification<T> {
    jsonrpc: &'static str,
    method: &'static str,
    params: T,
}

#[cfg(feature = "telemetry-digest")]
fn append(buf: &mut Vec<u8>, method: &'static str, params: impl Serialize) -> io::Result<()> {
    serde_json::to_writer(
        &mut *buf,
        &Notification {
            jsonrpc: "2.0",
            method,
            params,
        },
    )?;
    buf.push(b'\n');
    Ok(())
}

/// Return a proposed cursor and the number of events. Only the writer can
/// acknowledge the batch, after it has flushed all the lines successfully.
pub fn drain_async_push_notifications(
    out_dir: &Path,
    subscribed: &BTreeSet<String>,
    after: u64,
    buf: &mut Vec<u8>,
) -> io::Result<(u64, usize)> {
    buf.clear();
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = (out_dir, subscribed);
        Ok((after, 0))
    }
    #[cfg(feature = "telemetry-digest")]
    {
        use maint_core::open_bus::{MCP_EVENT_BATCH, TelemetryOverrunEvent};
        use maint_observe::telemetry_digest::PushReplay;
        #[derive(Serialize)]
        struct Message<T> {
            level: &'static str,
            logger: &'static str,
            data: T,
        }
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Wake<'a> {
            event_type: &'a str,
            seq: u64,
            subject: &'a str,
            time: &'a str,
            highlights: &'a [String],
        }
        #[derive(Serialize)]
        struct Updated<'a> {
            uri: &'a str,
        }
        const METHOD: &str = "notifications/message";
        const LOGGER: &str = "maint.async_wake";
        let Some(mut replay) = PushReplay::open(out_dir, after)? else {
            return Ok((after, 0));
        };
        let mut cursor = after;
        let mut count = 0;
        while count < MCP_EVENT_BATCH
            && buf.len() < maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES
        {
            let Some(ev) = replay.next_event()? else {
                break;
            };
            if cursor != 0 && ev.maintseq > cursor.saturating_add(1) {
                append(
                    buf,
                    METHOD,
                    Message {
                        level: "warning",
                        logger: LOGGER,
                        data: TelemetryOverrunEvent::new(&ev.time, cursor + 1, ev.maintseq),
                    },
                )?;
            }
            append(
                buf,
                METHOD,
                Message {
                    level: "info",
                    logger: LOGGER,
                    data: Wake {
                        event_type: &ev.event_type,
                        seq: ev.maintseq,
                        subject: &ev.subject,
                        time: &ev.time,
                        highlights: &ev.data.delta_highlights,
                    },
                },
            )?;
            cursor = ev.maintseq;
            count += 1;
        }
        if count > 0 {
            for uri in subscribed
                .iter()
                .filter(|s| s.starts_with("maint://telemetry/"))
            {
                append(buf, "notifications/resources/updated", Updated { uri })?;
            }
        }
        Ok((cursor, count))
    }
}
