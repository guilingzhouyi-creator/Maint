//! Fixed local plumbing only. Bound stdout before buffering, reap the child on
//! cancellation, and never forward Git diagnostics, helper settings or credentials.
use super::{Failure, Probe};
use std::{
    io::Read,
    path::Path,
    process::{Child, Stdio},
    sync::mpsc,
    time::Duration,
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

impl Probe<'_, '_> {
    pub(super) fn git(&mut self, dir: &Path, args: &[&str]) -> Result<String, Failure> {
        let (code, out) = self.query(dir, args)?;
        if code != 0 {
            return Err("gitError");
        }
        Ok(out)
    }

    pub(super) fn query(&mut self, dir: &Path, args: &[&str]) -> Result<(i32, String), Failure> {
        self.running()?;
        if self.commands >= self.cfg.max_commands {
            return Err("maxCommands");
        }
        self.commands += 1;
        let cap = self.remaining;
        if cap == 0 {
            return Err("outputBudget");
        }
        let mut cmd = maint_core::platform_ports()
            .process_spawn
            .command_hidden(self.cfg.executable.as_os_str());
        for (name, _) in std::env::vars_os() {
            if name
                .to_string_lossy()
                .to_ascii_uppercase()
                .starts_with("GIT_")
            {
                cmd.env_remove(name);
            }
        }
        cmd.current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "")
            .env("GIT_ATTR_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ALLOW_PROTOCOL", "")
            .env("GIT_NO_LAZY_FETCH", "1")
            .env("GIT_NO_REPLACE_OBJECTS", "1")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("LC_ALL", "C")
            .args([
                "--no-pager",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.untrackedCache=false",
                "-c",
                "core.hooksPath=",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "-c",
                "status.showUntrackedFiles=normal",
                "-c",
                "color.ui=false",
            ])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut proc = Process(cmd.spawn().map_err(|_| "gitUnavailable")?);
        let stdout = proc.0.stdout.take().ok_or("gitUnavailable")?;
        let (tx, rx) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("maint-git-output".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                let mut bytes = Vec::new();
                let result = stdout
                    .take(cap as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map(|_| bytes);
                let _ = tx.send(result);
            })
            .map_err(|_| "gitUnavailable")?;
        let bytes = loop {
            self.running()?;
            match rx.recv_timeout(Duration::from_millis(10)) {
                Ok(Ok(data)) => break data,
                Err(mpsc::RecvTimeoutError::Timeout) => (),
                _ => return Err("gitError"),
            }
        };
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or("outputBudget")?;
        loop {
            self.running()?;
            if let Some(status) = proc.0.try_wait().map_err(|_| "gitError")? {
                return Ok((
                    status.code().ok_or("gitError")?,
                    String::from_utf8(bytes).map_err(|_| "invalidEncoding")?,
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}
