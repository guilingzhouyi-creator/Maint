//! Direct, non-shell execution of explicitly configured service commands.
use maint_core::{config::CompanionSupervisorSpec, network_stacks::ResolvedCompanionNetwork};
use std::{
    fs::{File, OpenOptions},
    io,
    os::unix::{fs::OpenOptionsExt, process::CommandExt},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const POLL: Duration = Duration::from_millis(20);
const MAX_STDERR_TAIL: usize = 4096;

pub struct CommandExit {
    pub code: i32,
    pub diagnostic: Option<String>,
}

pub fn lock_service(out: &Path, id: &str) -> io::Result<File> {
    if !maint_core::rules::is_valid_registry_id(id) {
        return Err(io::Error::other("invalid service id"));
    }
    let dir = out.join("state");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("companion-{}.lock", id.to_ascii_lowercase()));
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("invalid service lock"));
    }
    file.try_lock()
        .map_err(|_| io::Error::other("service operation in progress"))?;
    Ok(file)
}

pub fn supports_isolation(spec: &CompanionSupervisorSpec) -> bool {
    let isolation = &spec.isolation;
    !(isolation.use_job_object
        || isolation.kill_on_daemon_exit
        || spec.stop_on_daemon_exit
        || isolation.cpu_rate_pct.is_some()
        || isolation.memory_limit_mb.is_some())
}

fn arguments(text: &str) -> io::Result<Vec<String>> {
    let text = text.trim();
    if text.starts_with('[') {
        return serde_json::from_str(text)
            .map_err(|_| io::Error::other("expected JSON string array for arguments"));
    }
    if text.contains(['\'', '"', '\\', '\n', '\r']) {
        return Err(io::Error::other(
            "use a JSON string array for quoted arguments",
        ));
    }
    Ok(text.split_ascii_whitespace().map(str::to_owned).collect())
}

fn spawn_stderr_tail(stderr: std::process::ChildStderr) -> Option<std::thread::JoinHandle<String>> {
    use std::io::Read;
    std::thread::Builder::new()
        .name("companion-stderr".into())
        .spawn(move || {
            let mut reader = stderr;
            let mut tail = Vec::new();
            let mut chunk = [0u8; 1024];
            while let Ok(n) = reader.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                tail.extend_from_slice(&chunk[..n]);
                if tail.len() > MAX_STDERR_TAIL {
                    let drop_len = tail.len() - MAX_STDERR_TAIL;
                    tail.drain(..drop_len);
                }
            }
            String::from_utf8_lossy(&tail).trim().to_owned()
        })
        .ok()
}

/// Do not silently drop isolation or alias requirements on unsupported hosts.
pub fn execute(
    spec: &CompanionSupervisorSpec,
    network: Option<&ResolvedCompanionNetwork>,
    start: bool,
) -> io::Result<CommandExit> {
    let isolation = &spec.isolation;
    if !supports_isolation(spec) {
        return Err(io::Error::other(
            "unsupported process isolation on this host",
        ));
    }
    let (program, raw) = if start {
        (&spec.start_command, &spec.start_arguments)
    } else {
        (&spec.stop_command, &spec.stop_arguments)
    };
    maint_core::third_party::validate_no_shell_injection(
        "companion",
        program,
        raw,
        &spec.working_dir,
    )
    .map_err(|_| io::Error::other("service command rejected by policy"))?;
    let executable = Path::new(program.trim());
    if !executable.is_absolute() || !executable.is_file() {
        return Err(io::Error::other(
            "service requires an absolute executable path",
        ));
    }
    let detached = start && spec.resolved_spawn_mode() == "detached";
    let mut cmd = Command::new(executable);
    cmd.args(arguments(raw)?)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(if detached {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .process_group(0);
    if !spec.working_dir.trim().is_empty() {
        let dir = Path::new(spec.working_dir.trim());
        if !dir.is_absolute() {
            return Err(io::Error::other("absolute working directory required"));
        }
        cmd.current_dir(dir);
    }
    if let Some(net) = network {
        if !net.process_aliases.is_empty() {
            return Err(io::Error::other(
                "process aliases require a native alias provider",
            ));
        }
        for key in &net.unset_vars {
            cmd.env_remove(key);
        }
        for (key, value) in &net.set_vars {
            if key.is_empty() || key.contains(['=', '\0']) || value.contains('\0') {
                return Err(io::Error::other("invalid environment entry"));
            }
            cmd.env(key, value);
        }
    }
    let mut child = cmd.spawn()?;
    if detached {
        // Reap children while the MCP host remains alive. Retain ownership
        // on thread startup failure so the operation can be rolled back.
        let (tx, rx) = std::sync::mpsc::sync_channel::<std::process::Child>(1);
        if let Err(e) = std::thread::Builder::new()
            .name("companion-wait".into())
            .spawn(move || {
                if let Ok(mut child) = rx.recv() {
                    let _ = child.wait();
                }
            })
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        if let Err(mut e) = tx.send(child) {
            let _ = e.0.kill();
            let _ = e.0.wait();
            return Err(io::Error::other("service reaper unavailable"));
        }
        return Ok(CommandExit {
            code: 0,
            diagnostic: None,
        });
    }
    let stderr_handle = child.stderr.take().and_then(spawn_stderr_tail);
    let deadline = Instant::now() + Duration::from_secs(isolation.resolved_execution_timeout_sec());
    loop {
        if let Some(status) = child.try_wait()? {
            let code = status.code().unwrap_or(-1);
            let diagnostic = stderr_handle
                .and_then(|h| h.join().ok())
                .filter(|s| code != 0 && !s.is_empty());
            return Ok(CommandExit { code, diagnostic });
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            if let Some(h) = stderr_handle {
                let _ = h.join();
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "service command timed out",
            ));
        }
        std::thread::sleep(POLL);
    }
}
