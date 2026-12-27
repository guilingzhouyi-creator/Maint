//! Job-isolated host supervisor for `maint.exe --internal-handle-scan` workers.
//!
//! Enforces `KILL_ON_JOB_CLOSE`, 256 MiB memory cap, 1-byte stdin start gate, and three
//! independent timeouts (`startup`, `per_handle`, `total`) with monotonic cursor restarts.

use crate::job_supervisor::{JobObjectConfig, Win32JobGuard};
use crate::os_env::{cached_system_root, hidden_command};
use maint_core::{
    HANDLE_SCAN_START_GATE, HandleScanConfig, HandleScanCursor, HandleScanEvent, HandleScanHit,
    HandleScanOutcome, HandleScanRequest, MAX_HANDLE_SCAN_LINE_BYTES,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

fn read_bounded_events(stdout: std::process::ChildStdout, tx: mpsc::SyncSender<HandleScanEvent>) {
    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::with_capacity(256);
    loop {
        buf.clear();
        let mut limited = reader
            .by_ref()
            .take((MAX_HANDLE_SCAN_LINE_BYTES as u64) + 1);
        let Ok(n) = limited.read_until(b'\n', &mut buf) else {
            break;
        };
        if n == 0 || buf.len() > MAX_HANDLE_SCAN_LINE_BYTES {
            break;
        }
        let Ok(ev) = maint_core::from_json_bytes::<HandleScanEvent>(buf.trim_ascii()) else {
            continue;
        };
        let is_done = matches!(ev, HandleScanEvent::Done { .. });
        if tx.send(ev).is_err() || is_done {
            break;
        }
    }
}

fn spawn_and_gate_worker(
    scan_exe: &Path,
    req: &HandleScanRequest,
    cfg: &HandleScanConfig,
) -> std::io::Result<(Child, Win32JobGuard, mpsc::Receiver<HandleScanEvent>)> {
    let jcfg = JobObjectConfig {
        name: None,
        kill_on_job_close: true,
        allow_silent_breakaway: false,
        memory_limit_bytes: Some(cfg.job_memory_limit_bytes),
        cpu_rate_percent: None,
    };
    let job = Win32JobGuard::create(&jcfg)?;

    let mut cmd = hidden_command(scan_exe);
    cmd.arg("--internal-handle-scan")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let sys32 = cached_system_root().join("System32");
    if sys32.is_dir() {
        cmd.current_dir(sys32);
    }

    let mut child = cmd.spawn()?;
    if let Err(e) = job.assign_process_raw(child.as_raw_handle()) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }

    let json = serde_json::to_string(req)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&[HANDLE_SCAN_START_GATE])?;
        stdin.write_all(json.as_bytes())?;
        stdin.write_all(b"\n")?;
        stdin.flush()?;
    }

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("missing worker stdout pipe"))?;
    let (tx, rx) = mpsc::sync_channel(256);
    std::thread::Builder::new()
        .name("maint-hscan-rx".to_owned())
        .stack_size(256 * 1024)
        .spawn(move || read_bounded_events(stdout, tx))?;

    Ok((child, job, rx))
}

fn kill_and_reap(job: &Win32JobGuard, child: &mut Child) {
    let _ = job.terminate_tree(124);
    let _ = child.kill();
    let _ = child.wait();
}

/// Scan open disk-file handles matching `paths` inside a Job-isolated `maint --internal-handle-scan` worker.
pub fn scan_locking_handles_isolated(
    scan_exe: &Path,
    paths: &[&Path],
    cfg: &HandleScanConfig,
) -> std::io::Result<HandleScanOutcome> {
    let path_strings: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    if path_strings.is_empty() {
        return Ok(HandleScanOutcome::default());
    }
    let start = Instant::now();
    let total_budget = Duration::from_millis(cfg.total_timeout_ms.max(100));
    let startup_timeout = Duration::from_millis(cfg.startup_timeout_ms.max(50));
    let per_handle_timeout = Duration::from_millis(cfg.per_handle_timeout_ms.max(25));

    let mut cursor = HandleScanCursor::default();
    let mut hits: Vec<HandleScanHit> = Vec::new();
    let mut restarts = 0usize;
    let mut truncated = false;

    loop {
        let elapsed = start.elapsed();
        if elapsed >= total_budget {
            truncated = true;
            break;
        }
        let remaining = cfg.max_entries.saturating_sub(hits.len());
        if remaining == 0 {
            truncated = true;
            break;
        }
        let req = HandleScanRequest {
            paths: path_strings.clone(),
            after_pid: cursor.after_pid,
            after_handle: cursor.after_handle,
            max_entries: remaining.max(1),
        };
        let (mut child, job, rx) = spawn_and_gate_worker(scan_exe, &req, cfg)?;
        let mut saw_first_event = false;
        let mut finished = false;
        let mut startup_failed = false;

        loop {
            let left = total_budget.saturating_sub(start.elapsed());
            if left.is_zero() {
                truncated = true;
                break;
            }
            let wait = if saw_first_event {
                per_handle_timeout.min(left)
            } else {
                startup_timeout.min(left)
            };
            match rx.recv_timeout(wait) {
                Ok(HandleScanEvent::Progress { pid, handle }) => {
                    saw_first_event = true;
                    cursor = HandleScanCursor {
                        after_pid: pid,
                        after_handle: handle,
                    };
                }
                Ok(HandleScanEvent::Hit {
                    pid,
                    handle,
                    path_index,
                }) => {
                    saw_first_event = true;
                    cursor = HandleScanCursor {
                        after_pid: pid,
                        after_handle: handle,
                    };
                    if hits.len() < cfg.max_entries {
                        hits.push(HandleScanHit {
                            pid,
                            handle,
                            path_index,
                        });
                    }
                }
                Ok(HandleScanEvent::Done { truncated: t }) => {
                    truncated = t;
                    finished = true;
                    break;
                }
                Err(RecvTimeoutError::Timeout) => {
                    if !saw_first_event {
                        startup_failed = true;
                        truncated = true;
                    }
                    break;
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }

        if finished {
            let _ = child.wait();
            break;
        }
        kill_and_reap(&job, &mut child);
        if startup_failed || truncated || restarts >= cfg.max_restarts {
            truncated = true;
            break;
        }
        restarts += 1;
    }

    Ok(HandleScanOutcome {
        hits,
        truncated,
        restarts,
        last_cursor: cursor,
    })
}
