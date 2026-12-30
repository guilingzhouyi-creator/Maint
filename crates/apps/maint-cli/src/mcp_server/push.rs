//! One delivery cursor per stdio connection. Request workers never acknowledge events.
use super::{SharedStdioSession, flush_stdio, write_stdio_raw_line};
use maint_ops::mcp::{drain_async_push_notifications, push_notifications_enabled};
use std::{
    io::{BufWriter, Stdout},
    path::Path,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

const RESCAN: Duration = Duration::from_secs(2);
const RETRY: Duration = Duration::from_millis(500);
const ACTIVE: Duration = Duration::from_millis(50);

pub(super) fn run(
    (home, out): (&Path, &Path),
    mut cursor: u64,
    session: &Mutex<SharedStdioSession>,
    writer: &Arc<Mutex<BufWriter<Stdout>>>,
    stop: &AtomicBool,
    wake: &(Mutex<u64>, Condvar),
) {
    let mut buffer = Vec::new();
    let mut seen = 0;
    let path = maint_core::OutPaths::new(out).telemetry_push_stream_jsonl();
    let mut signature = None;
    let mut checked = Instant::now();
    let mut delay = ACTIVE;
    while !stop.load(Ordering::Acquire) {
        let mut force = delay.is_zero();
        if !force {
            let Ok(guard) = wake.0.lock() else { return };
            let Ok((guard, _)) = wake.1.wait_timeout_while(guard, delay, |g| {
                *g == seen && !stop.load(Ordering::Acquire)
            }) else {
                return;
            };
            force = *guard != seen;
            seen = *guard;
        }
        if stop.load(Ordering::Acquire) {
            return;
        }
        // A quiet journal costs one metadata lookup. Periodically recheck
        // the contents for filesystems with coarse modification timestamps.
        let current = maint_core::pool::files_stat_sig(&[&path]);
        delay = ACTIVE;
        if !force && signature == Some(current) && checked.elapsed() < RESCAN {
            continue;
        }
        signature = Some(current);
        checked = Instant::now();
        if !push_notifications_enabled(home) {
            cursor = cursor.max(maint_ops::services::read_latest_push_seq(out));
            continue;
        }
        let Ok(subs) = session.lock().map(|s| s.subscribed_uris.clone()) else {
            return;
        };
        let Ok((next, count)) = drain_async_push_notifications(out, &subs, cursor, &mut buffer)
        else {
            signature = None;
            delay = RETRY;
            continue;
        };
        if count == 0 {
            continue;
        }
        if write_stdio_raw_line(writer, &buffer).is_err() || flush_stdio(writer).is_err() {
            return;
        }
        cursor = next;
        delay = if count == maint_core::open_bus::MCP_EVENT_BATCH
            || buffer.len() >= maint_core::config::catalog::MAX_MCP_RESOURCE_BYTES
        {
            Duration::ZERO
        } else {
            ACTIVE
        };
    }
}
