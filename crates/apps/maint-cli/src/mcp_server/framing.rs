use maint_protocol::MAX_MCP_STDIO_LINE_BYTES;
use serde_json::Value;
use std::io::{self, BufRead, BufWriter, Stdout, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

pub(super) enum StdinFrame {
    Request {
        req: Value,
        id_key: Option<String>,
        cancel: Arc<AtomicBool>,
    },
    ParseError(String),
    LineOverflow,
}

pub(super) struct CancelRegistry {
    inner: Mutex<maint_core::FastHashMap<String, Arc<AtomicBool>>>,
}

impl CancelRegistry {
    #[inline(never)]
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(maint_core::FastHashMap::default()),
        })
    }

    #[inline(never)]
    pub(super) fn insert(&self, key: String, flag: Arc<AtomicBool>) {
        if let Ok(mut map) = self.inner.lock() {
            map.insert(key, flag);
        }
    }

    #[inline(never)]
    pub(super) fn cancel(&self, key: &str) {
        if let Ok(map) = self.inner.lock()
            && let Some(flag) = map.get(key)
        {
            flag.store(true, Ordering::Release);
        }
    }

    #[inline(never)]
    pub(super) fn remove(&self, key: &str) {
        if let Ok(mut map) = self.inner.lock() {
            map.remove(key);
        }
    }
}

pub(super) fn jsonrpc_id_key(id: &Value) -> Option<String> {
    match id {
        Value::String(s) => Some(format!("s:{s}")),
        Value::Number(n) => Some(format!("n:{n}")),
        _ => None,
    }
}

pub(super) fn write_stdio_json_line<T: serde::Serialize>(
    out: &Arc<Mutex<BufWriter<Stdout>>>,
    val: &T,
) -> io::Result<()> {
    let mut line = serde_json::to_vec(val).map_err(io::Error::other)?;
    line.push(b'\n');
    write_stdio_raw_line(out, &line)
}

pub(super) fn write_stdio_raw_line(
    out: &Arc<Mutex<BufWriter<Stdout>>>,
    line: &[u8],
) -> io::Result<()> {
    let mut guard = out
        .lock()
        .map_err(|_| io::Error::other("stdout lock poisoned"))?;
    guard.write_all(line)?;
    Ok(())
}

pub(super) fn flush_stdio(out: &Arc<Mutex<BufWriter<Stdout>>>) -> io::Result<()> {
    let mut guard = out
        .lock()
        .map_err(|_| io::Error::other("stdout lock poisoned"))?;
    guard.flush()
}

pub(super) fn write_progress_notif(
    out: &Arc<Mutex<BufWriter<Stdout>>>,
    token: &Value,
    progress: u64,
    total: Option<u64>,
    message: &str,
    meta: Option<&Value>,
) -> io::Result<()> {
    #[derive(serde::Serialize)]
    struct Params<'a> {
        #[serde(rename = "progressToken")]
        progress_token: &'a Value,
        #[serde(rename = "_meta", skip_serializing_if = "Option::is_none")]
        meta: Option<&'a Value>,
        progress: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        total: Option<u64>,
        message: &'a str,
    }
    #[derive(serde::Serialize)]
    struct Envelope<'a> {
        jsonrpc: &'static str,
        method: &'static str,
        params: Params<'a>,
    }
    write_stdio_json_line(
        out,
        &Envelope {
            jsonrpc: "2.0",
            method: "notifications/progress",
            params: Params {
                progress_token: token,
                meta,
                progress,
                total,
                message,
            },
        },
    )
}

/// Read a UTF-8 newline-delimited JSON-RPC frame bounded by `max_bytes`.
///
/// Buffers raw bytes until `\n` (or EOF) and validates UTF-8 once for the whole line so
/// multi-byte UTF-8 sequences split across `BufReader` refills are never corrupted.
pub fn read_bounded_stdio_line<R: BufRead>(
    reader: &mut R,
    buf: &mut String,
    max_bytes: usize,
) -> io::Result<Option<bool>> {
    buf.clear();
    let mut raw = Vec::new();
    let mut overflow = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if raw.is_empty() && !overflow {
                return Ok(None);
            }
            if overflow {
                return Ok(Some(false));
            }
            let text = std::str::from_utf8(&raw).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid UTF-8 in stdio JSON-RPC line: {e}"),
                )
            })?;
            buf.push_str(text);
            return Ok(Some(true));
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..=nl];
            if !overflow && raw.len().saturating_add(chunk.len()) <= max_bytes {
                raw.extend_from_slice(chunk);
            } else {
                overflow = true;
            }
            reader.consume(nl + 1);
            if overflow {
                return Ok(Some(false));
            }
            let text = std::str::from_utf8(&raw).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid UTF-8 in stdio JSON-RPC line: {e}"),
                )
            })?;
            buf.push_str(text);
            return Ok(Some(true));
        }
        let n = avail.len();
        if !overflow && raw.len().saturating_add(n) <= max_bytes {
            raw.extend_from_slice(avail);
        } else {
            overflow = true;
        }
        reader.consume(n);
    }
}

pub(super) fn spawn_stdin_reader(
    tx: mpsc::Sender<StdinFrame>,
    reader_cancels: Arc<CancelRegistry>,
) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("maint-mcp-stdin-reader".to_owned())
        .spawn(move || {
            let stdin = io::stdin();
            let mut locked_in = io::BufReader::with_capacity(
                maint_core::config::catalog::DEFAULT_STREAM_BUF_BYTES,
                stdin.lock(),
            );
            let mut req_buf = String::new();
            loop {
                let within_cap = match read_bounded_stdio_line(
                    &mut locked_in,
                    &mut req_buf,
                    MAX_MCP_STDIO_LINE_BYTES,
                ) {
                    Ok(Some(v)) => v,
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                        if tx.send(StdinFrame::ParseError(e.to_string())).is_err() {
                            break;
                        }
                        continue;
                    }
                    Ok(None) | Err(_) => break,
                };
                if !within_cap {
                    if tx.send(StdinFrame::LineOverflow).is_err() {
                        break;
                    }
                    continue;
                }
                let trimmed = req_buf.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match maint_core::from_json_bytes::<Value>(trimmed.as_bytes()) {
                    Ok(req) => {
                        if req.get("method").and_then(Value::as_str)
                            == Some("notifications/cancelled")
                        {
                            if let Some(key) =
                                req.pointer("/params/requestId").and_then(jsonrpc_id_key)
                            {
                                reader_cancels.cancel(&key);
                            }
                            continue;
                        }
                        let cancel = Arc::new(AtomicBool::new(false));
                        let id_key = req.get("id").and_then(jsonrpc_id_key);
                        if let Some(ref k) = id_key {
                            reader_cancels.insert(k.clone(), Arc::clone(&cancel));
                        }
                        if tx
                            .send(StdinFrame::Request {
                                req,
                                id_key,
                                cancel,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(e) => {
                        if tx.send(StdinFrame::ParseError(e.to_string())).is_err() {
                            break;
                        }
                    }
                }
            }
        })
}
