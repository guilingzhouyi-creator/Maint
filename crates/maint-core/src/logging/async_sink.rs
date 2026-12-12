use crate::arena::FastHashMap;
use crate::config::catalog::{
    self, DEFAULT_ASYNC_LOG_BATCH_LIMIT as DEFAULT_ASYNC_BATCH_LIMIT,
    DEFAULT_ASYNC_LOG_FLUSH_TIMEOUT_SEC, DEFAULT_ASYNC_LOG_LINGER_MS as DEFAULT_ASYNC_LINGER_MS,
    DEFAULT_ASYNC_LOG_LOCK_WAIT_MS as DEFAULT_ASYNC_LOCK_WAIT_MS,
    DEFAULT_ASYNC_LOG_RING_CAPACITY as DEFAULT_ASYNC_RING_CAPACITY,
};
use crate::error::MaintError;
use crate::pal::LockPort;
use crate::redaction::sha1_hex8;
use crate::sync::named_mutex_key;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

pub(super) enum AsyncLogItem {
    Central {
        jsonl_path: PathBuf,
        text_path: PathBuf,
        json_line: Vec<u8>,
        text_line: Vec<u8>,
        max_bytes: u64,
        keep_archives: usize,
    },
    Component {
        log_path: PathBuf,
        bytes: Vec<u8>,
        max_bytes: u64,
        keep_archives: usize,
    },
    FlushFence(Arc<(Mutex<bool>, Condvar)>),
}

struct RingQueueState {
    queue: VecDeque<AsyncLogItem>,
    stopped: bool,
    worker_started: bool,
    lock: Option<Arc<dyn LockPort + Send + Sync>>,
    ring_capacity: usize,
    batch_limit: usize,
    linger_ms: u64,
    lock_wait_ms: u64,
}

struct AsyncRingHandle {
    state: Mutex<RingQueueState>,
    cvar: Condvar,
    worker: Mutex<Option<JoinHandle<()>>>,
}

static ASYNC_SINK: OnceLock<AsyncRingHandle> = OnceLock::new();

fn ring_handle() -> &'static AsyncRingHandle {
    ASYNC_SINK.get_or_init(|| AsyncRingHandle {
        state: Mutex::new(RingQueueState {
            queue: VecDeque::with_capacity(DEFAULT_ASYNC_RING_CAPACITY),
            stopped: false,
            worker_started: false,
            lock: None,
            ring_capacity: DEFAULT_ASYNC_RING_CAPACITY,
            batch_limit: DEFAULT_ASYNC_BATCH_LIMIT,
            linger_ms: DEFAULT_ASYNC_LINGER_MS,
            lock_wait_ms: DEFAULT_ASYNC_LOCK_WAIT_MS,
        }),
        cvar: Condvar::new(),
        worker: Mutex::new(None),
    })
}

/// Enable the non-blocking bounded ring sink & background writer/compressor thread using default policy bounds.
pub fn enable_async_log_sink(lock: Arc<dyn LockPort + Send + Sync>) {
    enable_async_log_sink_with_bounds(
        lock,
        DEFAULT_ASYNC_RING_CAPACITY,
        DEFAULT_ASYNC_BATCH_LIMIT,
        DEFAULT_ASYNC_LINGER_MS,
        DEFAULT_ASYNC_LOCK_WAIT_MS,
    );
}

/// Enable the non-blocking bounded ring sink configured by [`crate::config::LoggingPolicy`].
pub fn enable_async_log_sink_with_policy(
    lock: Arc<dyn LockPort + Send + Sync>,
    policy: &crate::config::LoggingPolicy,
) {
    enable_async_log_sink_with_bounds(
        lock,
        policy.resolved_async_ring_capacity(),
        policy.resolved_async_batch_limit(),
        policy.resolved_async_linger_ms(),
        policy.resolved_lock_wait_ms(),
    );
}

fn enable_async_log_sink_with_bounds(
    lock: Arc<dyn LockPort + Send + Sync>,
    ring_capacity: usize,
    batch_limit: usize,
    linger_ms: u64,
    lock_wait_ms: u64,
) {
    let h = ring_handle();
    let should_spawn = {
        let mut guard = h.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.lock = Some(lock);
        guard.stopped = false;
        guard.ring_capacity = ring_capacity.max(32);
        guard.batch_limit = batch_limit.max(4);
        guard.linger_ms = linger_ms.max(10);
        guard.lock_wait_ms = lock_wait_ms.max(100);
        if guard.worker_started {
            false
        } else {
            guard.worker_started = true;
            true
        }
    };
    if should_spawn {
        if let Ok(jh) = std::thread::Builder::new()
            .name("maint-log-sink".to_owned())
            .spawn(run_async_sink_loop)
        {
            let mut wg = h.worker.lock().unwrap_or_else(|e| e.into_inner());
            *wg = Some(jh);
        } else {
            let mut guard = h.state.lock().unwrap_or_else(|e| e.into_inner());
            guard.worker_started = false;
        }
    }
}

/// Flush all currently buffered async log entries to disk (used on clean daemon shutdown).
pub fn flush_async_log_sink() {
    let Some(h) = ASYNC_SINK.get() else {
        return;
    };
    let fence = Arc::new((Mutex::new(false), Condvar::new()));
    let pushed = {
        let mut guard = h.state.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.worker_started || guard.stopped {
            false
        } else {
            guard
                .queue
                .push_back(AsyncLogItem::FlushFence(Arc::clone(&fence)));
            h.cvar.notify_one();
            true
        }
    };
    if pushed {
        let (done_mtx, done_cv) = &*fence;
        let mut done = done_mtx.lock().unwrap_or_else(|e| e.into_inner());
        let deadline =
            std::time::Instant::now() + Duration::from_secs(DEFAULT_ASYNC_LOG_FLUSH_TIMEOUT_SEC);
        while !*done {
            let rem = deadline.saturating_duration_since(std::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            let (next, _) = done_cv
                .wait_timeout(done, rem)
                .unwrap_or_else(|e| e.into_inner());
            done = next;
        }
    }
}

/// Flush and join the background daemon log sink cleanly before process exit.
pub fn shutdown_async_log_sink() {
    flush_async_log_sink();
    let Some(h) = ASYNC_SINK.get() else {
        return;
    };
    {
        let mut guard = h.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.stopped = true;
        h.cvar.notify_all();
    }
    let jh = {
        let mut wg = h.worker.lock().unwrap_or_else(|e| e.into_inner());
        wg.take()
    };
    if let Some(handle) = jh {
        let _ = handle.join();
    }
}

pub(super) enum EnqueueOutcome {
    Enqueued,
    NotEnabled(AsyncLogItem),
    Full(AsyncLogItem),
}

#[inline]
pub(super) fn is_enabled() -> bool {
    let Some(h) = ASYNC_SINK.get() else {
        return false;
    };
    let guard = h.state.lock().unwrap_or_else(|e| e.into_inner());
    guard.worker_started && !guard.stopped
}

pub(super) fn try_enqueue(item: AsyncLogItem) -> EnqueueOutcome {
    let Some(h) = ASYNC_SINK.get() else {
        return EnqueueOutcome::NotEnabled(item);
    };
    let mut guard = h.state.lock().unwrap_or_else(|e| e.into_inner());
    if !guard.worker_started || guard.stopped {
        return EnqueueOutcome::NotEnabled(item);
    }
    if guard.queue.len() >= guard.ring_capacity {
        super::LOG_ASYNC_RING_DROPPED.fetch_add(1, Ordering::Relaxed);
        return EnqueueOutcome::Full(item);
    }
    guard.queue.push_back(item);
    h.cvar.notify_one();
    EnqueueOutcome::Enqueued
}

fn run_async_sink_loop() {
    let h = ring_handle();
    let mut batch: Vec<AsyncLogItem> = Vec::with_capacity(DEFAULT_ASYNC_BATCH_LIMIT);
    loop {
        let (lock_opt, lock_wait_ms, stop_after) = {
            let mut guard = h.state.lock().unwrap_or_else(|e| e.into_inner());
            let linger = guard.linger_ms.max(10);
            let limit = guard.batch_limit.max(4);
            while guard.queue.is_empty() && !guard.stopped {
                let (next, _) = h
                    .cvar
                    .wait_timeout(guard, Duration::from_millis(linger))
                    .unwrap_or_else(|e| e.into_inner());
                guard = next;
            }
            for _ in 0..limit {
                let Some(it) = guard.queue.pop_front() else {
                    break;
                };
                batch.push(it);
            }
            (
                guard.lock.clone(),
                guard.lock_wait_ms.max(100),
                guard.stopped && guard.queue.is_empty(),
            )
        };

        if !batch.is_empty() {
            if let Some(lock) = lock_opt.as_deref() {
                drain_batch(&mut batch, lock, lock_wait_ms);
            } else {
                for it in batch.drain(..) {
                    if let AsyncLogItem::FlushFence(f) = it {
                        signal_fence(&f);
                    }
                }
            }
        }

        if stop_after {
            break;
        }
    }
}

fn signal_fence(fence: &Arc<(Mutex<bool>, Condvar)>) {
    let (m, cv) = &**fence;
    if let Ok(mut done) = m.lock() {
        *done = true;
        cv.notify_all();
    }
}

fn record_write_error(err: &MaintError) {
    if matches!(err, MaintError::LockTimeout { .. }) {
        super::LOG_DROPPED_LOCK_TIMEOUT.fetch_add(1, Ordering::Relaxed);
    } else {
        super::LOG_IO_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
}

fn drain_batch(batch: &mut Vec<AsyncLogItem>, lock: &dyn LockPort, lock_wait_ms: u64) {
    struct CentralAcc {
        jsonl_path: PathBuf,
        text_path: PathBuf,
        json_bytes: Vec<u8>,
        text_bytes: Vec<u8>,
        max_bytes: u64,
        keep_archives: usize,
        count: u64,
    }
    struct CompAcc {
        log_path: PathBuf,
        bytes: Vec<u8>,
        max_bytes: u64,
        keep_archives: usize,
    }

    let mut central_groups: FastHashMap<(PathBuf, PathBuf), CentralAcc> = FastHashMap::default();
    let mut comp_groups: FastHashMap<PathBuf, CompAcc> = FastHashMap::default();
    let mut fences: Vec<Arc<(Mutex<bool>, Condvar)>> = Vec::new();

    for item in batch.drain(..) {
        match item {
            AsyncLogItem::Central {
                jsonl_path,
                text_path,
                json_line,
                text_line,
                max_bytes,
                keep_archives,
            } => {
                let key = (jsonl_path.clone(), text_path.clone());
                let acc = central_groups.entry(key).or_insert_with(|| CentralAcc {
                    jsonl_path,
                    text_path,
                    json_bytes: Vec::with_capacity(json_line.len()),
                    text_bytes: Vec::with_capacity(text_line.len()),
                    max_bytes,
                    keep_archives,
                    count: 0,
                });
                acc.json_bytes.extend_from_slice(&json_line);
                acc.text_bytes.extend_from_slice(&text_line);
                acc.max_bytes = max_bytes;
                acc.keep_archives = keep_archives;
                acc.count += 1;
            }
            AsyncLogItem::Component {
                log_path,
                bytes,
                max_bytes,
                keep_archives,
            } => {
                let acc = comp_groups
                    .entry(log_path.clone())
                    .or_insert_with(|| CompAcc {
                        log_path,
                        bytes: Vec::with_capacity(bytes.len()),
                        max_bytes,
                        keep_archives,
                    });
                acc.bytes.extend_from_slice(&bytes);
                acc.max_bytes = max_bytes;
                acc.keep_archives = keep_archives;
            }
            AsyncLogItem::FlushFence(f) => fences.push(f),
        }
    }

    let mut pending_shards: Vec<PathBuf> = Vec::new();
    let central_mtx = named_mutex_key(catalog::IPC_MUTEX_CENTRAL_LOG);

    for (_, acc) in central_groups {
        let mut pending_jsonl = None;
        let mut pending_text = None;
        let lock_wait_u32 = u32::try_from(lock_wait_ms).unwrap_or(u32::MAX);
        let res = lock.with_lock(&central_mtx, lock_wait_u32, &mut || {
            pending_jsonl = super::rotate_log_file_defer_compress(
                &acc.jsonl_path,
                acc.max_bytes,
                acc.keep_archives,
            )
            .ok()
            .flatten();
            pending_text = super::rotate_log_file_defer_compress(
                &acc.text_path,
                acc.max_bytes,
                acc.keep_archives,
            )
            .ok()
            .flatten();
            super::append_raw(&acc.jsonl_path, &acc.json_bytes)?;
            super::append_raw(&acc.text_path, &acc.text_bytes)?;
            Ok(())
        });
        match res {
            Ok(()) => {
                super::LOG_WRITTEN.fetch_add(acc.count, Ordering::Relaxed);
                if let Some(p) = pending_jsonl {
                    pending_shards.push(p);
                }
                if let Some(p) = pending_text {
                    pending_shards.push(p);
                }
            }
            Err(err) => record_write_error(&err),
        }
    }

    for (_, acc) in comp_groups {
        let leaf = acc
            .log_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("component");
        let mtx_name = named_mutex_key(&format!(
            "{}_{}",
            catalog::IPC_MUTEX_COMPONENT_LOG,
            sha1_hex8(leaf)
        ));
        let mut pending = None;
        let lock_wait_u32 = u32::try_from(lock_wait_ms.min(1000)).unwrap_or(1000);
        let res = lock.with_lock(&mtx_name, lock_wait_u32, &mut || {
            pending = super::rotate_log_file_defer_compress(
                &acc.log_path,
                acc.max_bytes,
                acc.keep_archives,
            )
            .ok()
            .flatten();
            super::append_raw(&acc.log_path, &acc.bytes)
        });
        match res {
            Ok(()) => {
                super::LOG_COMPONENT_WRITES.fetch_add(1, Ordering::Relaxed);
                if let Some(p) = pending {
                    pending_shards.push(p);
                }
            }
            Err(err) => record_write_error(&err),
        }
    }

    for shard in pending_shards {
        let _ = super::compress_pending_shard_best_effort(&shard);
    }

    for f in fences {
        signal_fence(&f);
    }
}
