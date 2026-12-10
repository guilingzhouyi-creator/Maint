//! Win32 Job Object + I/O Completion Port (IOCP) process-tree supervisor and bounded
//! timeout-guarded companion execution (`maint-win32`).

use crate::companion::{split_cli_args, CompanionSpawnEnv};
use crate::os_env::hidden_command;
use maint_core::config::{expand_env_vars, ProcessIsolationCfg};
use serde::Serialize;
use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicAndIoAccountingInformation, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
    JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK,
};
use windows_sys::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus};

const JOB_MSG_EXIT_PROCESS: usize = 7;
const JOB_MSG_ABNORMAL_EXIT_PROCESS: usize = 8;
const JOB_MSG_NEW_PROCESS: usize = 6;

#[derive(Debug, Clone)]
pub struct JobObjectConfig {
    pub name: Option<String>,
    pub kill_on_job_close: bool,
    pub allow_silent_breakaway: bool,
    pub memory_limit_bytes: Option<usize>,
    pub cpu_rate_percent: Option<u32>,
}

impl Default for JobObjectConfig {
    fn default() -> Self {
        Self {
            name: None,
            kill_on_job_close: false,
            allow_silent_breakaway: true,
            memory_limit_bytes: None,
            cpu_rate_percent: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct JobAccountingSnapshot {
    pub active_processes: u32,
    pub total_processes: u32,
    pub total_terminated: u32,
    pub new_process_events: u32,
    pub exit_events: u32,
    pub abnormal_exit_events: u32,
}

#[derive(Debug)]
struct SendHandle(usize);

impl SendHandle {
    #[inline]
    fn from_raw(h: HANDLE) -> Self {
        Self(h as usize)
    }

    #[inline]
    fn as_raw(&self) -> HANDLE {
        self.0 as HANDLE
    }

    #[inline]
    fn is_valid(&self) -> bool {
        self.0 != 0 && (self.0 as HANDLE) != INVALID_HANDLE_VALUE
    }
}

/// RAII Win32 Job Object bound to a non-inheritable handle and optional IOCP event port.
pub struct Win32JobGuard {
    job: SendHandle,
    iocp: Option<SendHandle>,
}

impl Win32JobGuard {
    /// Create and configure a non-inheritable Win32 Job Object + IOCP completion monitor.
    pub fn create(cfg: &JobObjectConfig) -> std::io::Result<Self> {
        let sa = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(24),
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 0,
        };
        let wide_name: Option<Vec<u16>> = cfg
            .name
            .as_deref()
            .map(|n| n.trim().encode_utf16().chain(std::iter::once(0)).collect());
        let name_ptr = wide_name.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());

        // SAFETY: `sa` is initialized on stack with `bInheritHandle=0`; `name_ptr` is either null or NUL-terminated UTF-16.
        let h_job = unsafe { CreateJobObjectW(&sa, name_ptr) };
        if h_job.is_null() {
            return Err(std::io::Error::last_os_error());
        }

        let mut limit_flags: u32 = 0;
        if cfg.allow_silent_breakaway {
            limit_flags |= JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
        }
        if cfg.kill_on_job_close {
            limit_flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        }
        let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
            // SAFETY: POD C struct zero-initialized before populating valid fields and size.
            unsafe { std::mem::zeroed() };
        if let Some(mem_bytes) = cfg.memory_limit_bytes.filter(|&m| m > 0) {
            limit_flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            ext.ProcessMemoryLimit = mem_bytes;
        }
        ext.BasicLimitInformation.LimitFlags = limit_flags;

        if limit_flags != 0 {
            // SAFETY: `h_job` is valid and `ext` matches `JobObjectExtendedLimitInformation`.
            let ok = unsafe {
                SetInformationJobObject(
                    h_job,
                    JobObjectExtendedLimitInformation,
                    (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                    u32::try_from(std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>())
                        .unwrap_or(144),
                )
            };
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: clean up newly opened handle on setup error.
                unsafe { CloseHandle(h_job) };
                return Err(err);
            }
        }

        if let Some(pct) = cfg.cpu_rate_percent.filter(|&p| (1..=100).contains(&p)) {
            let mut cpu_info: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION =
                // SAFETY: POD C union zero-initialized before populating `ControlFlags` and `CpuRate`.
                unsafe { std::mem::zeroed() };
            cpu_info.ControlFlags =
                JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
            cpu_info.Anonymous.CpuRate = pct.saturating_mul(100);
            // SAFETY: `h_job` is valid and `cpu_info` matches `JobObjectCpuRateControlInformation`.
            let _ = unsafe {
                SetInformationJobObject(
                    h_job,
                    JobObjectCpuRateControlInformation,
                    (&cpu_info as *const JOBOBJECT_CPU_RATE_CONTROL_INFORMATION).cast::<c_void>(),
                    u32::try_from(std::mem::size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>())
                        .unwrap_or(8),
                )
            };
        }

        // SAFETY: Create standalone IOCP to receive asynchronous Job Object process lifecycle messages.
        let h_iocp =
            unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1) };
        let iocp_wrap = if !h_iocp.is_null() {
            let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
                CompletionKey: h_job.cast::<c_void>(),
                CompletionPort: h_iocp,
            };
            // SAFETY: `h_job` and `h_iocp` are valid; `assoc` lives across the syscall.
            let assoc_ok = unsafe {
                SetInformationJobObject(
                    h_job,
                    JobObjectAssociateCompletionPortInformation,
                    (&assoc as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast::<c_void>(),
                    u32::try_from(std::mem::size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>())
                        .unwrap_or(16),
                )
            };
            if assoc_ok != 0 {
                Some(SendHandle::from_raw(h_iocp))
            } else {
                // SAFETY: Close unused IOCP handle when association fails.
                unsafe { CloseHandle(h_iocp) };
                None
            }
        } else {
            None
        };

        Ok(Self {
            job: SendHandle::from_raw(h_job),
            iocp: iocp_wrap,
        })
    }

    /// Assign an open Win32 process handle to this Job Object.
    pub fn assign_process_raw(&self, proc_handle: *mut c_void) -> std::io::Result<()> {
        if proc_handle.is_null() || !self.job.is_valid() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "null process or job handle",
            ));
        }
        // SAFETY: `self.job` and `proc_handle` are valid kernel handles owned by caller/RAII.
        let ok = unsafe { AssignProcessToJobObject(self.job.as_raw(), proc_handle as HANDLE) };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Non-blocking drain of queued IOCP job events (`(new_procs, exits, abnormal_exits)`).
    #[must_use]
    pub fn drain_iocp_events(&self) -> (u32, u32, u32) {
        let Some(ref iocp) = self.iocp else {
            return (0, 0, 0);
        };
        let mut new_ev = 0u32;
        let mut exit_ev = 0u32;
        let mut abnormal_ev = 0u32;
        for _ in 0..128 {
            let mut msg_id: u32 = 0;
            let mut key: usize = 0;
            let mut overlapped = std::ptr::null_mut();
            // SAFETY: Non-blocking poll (timeout=0) on valid IOCP handle with initialized out-ptrs.
            let ok = unsafe {
                GetQueuedCompletionStatus(iocp.as_raw(), &mut msg_id, &mut key, &mut overlapped, 0)
            };
            if ok == 0 {
                break;
            }
            match usize::try_from(msg_id).unwrap_or(0) {
                JOB_MSG_NEW_PROCESS => new_ev = new_ev.saturating_add(1),
                JOB_MSG_EXIT_PROCESS => exit_ev = exit_ev.saturating_add(1),
                JOB_MSG_ABNORMAL_EXIT_PROCESS => abnormal_ev = abnormal_ev.saturating_add(1),
                _ => {}
            }
        }
        (new_ev, exit_ev, abnormal_ev)
    }

    /// Query kernel accounting counters for processes inside this Job Object.
    #[must_use]
    pub fn query_accounting(&self) -> JobAccountingSnapshot {
        let mut snap = JobAccountingSnapshot::default();
        if !self.job.is_valid() {
            return snap;
        }
        let mut acct: JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION =
            // SAFETY: POD C struct zeroed prior to kernel `QueryInformationJobObject`.
            unsafe { std::mem::zeroed() };
        let mut ret_len: u32 = 0;
        // SAFETY: `self.job` is valid and buffer matches `JobObjectBasicAndIoAccountingInformation`.
        let ok = unsafe {
            QueryInformationJobObject(
                self.job.as_raw(),
                JobObjectBasicAndIoAccountingInformation,
                (&mut acct as *mut JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION).cast::<c_void>(),
                u32::try_from(std::mem::size_of::<
                    JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION,
                >())
                .unwrap_or(96),
                &mut ret_len,
            )
        };
        if ok != 0 {
            snap.active_processes = acct.BasicInfo.ActiveProcesses;
            snap.total_processes = acct.BasicInfo.TotalProcesses;
            snap.total_terminated = acct.BasicInfo.TotalTerminatedProcesses;
        }
        let (new_ev, exit_ev, abnormal_ev) = self.drain_iocp_events();
        snap.new_process_events = new_ev;
        snap.exit_events = exit_ev;
        snap.abnormal_exit_events = abnormal_ev;
        snap
    }

    /// Terminate every process currently inside this Job Object with `exit_code`.
    pub fn terminate_tree(&self, exit_code: u32) -> std::io::Result<()> {
        if !self.job.is_valid() {
            return Ok(());
        }
        // SAFETY: `self.job` is a valid Job Object handle owned by `self`.
        let ok = unsafe { TerminateJobObject(self.job.as_raw(), exit_code) };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl Drop for Win32JobGuard {
    fn drop(&mut self) {
        if let Some(ref iocp) = self.iocp {
            if iocp.is_valid() {
                // SAFETY: Close IOCP handle owned solely by this `Win32JobGuard`.
                unsafe { CloseHandle(iocp.as_raw()) };
            }
        }
        if self.job.is_valid() {
            // SAFETY: Close Job Object handle owned solely by this `Win32JobGuard`.
            unsafe { CloseHandle(self.job.as_raw()) };
        }
    }
}

/// Options bundle for isolated windowless companion command execution.
pub struct CompanionExecOpts<'a> {
    pub raw_cmd: &'a str,
    pub raw_args: &'a str,
    pub raw_work_dir: &'a str,
    pub env_cfg: &'a CompanionSpawnEnv,
    pub isolation: &'a ProcessIsolationCfg,
    pub stop_on_daemon_exit: bool,
    pub job_name: Option<&'a str>,
    pub cancel_flag: Option<&'a AtomicBool>,
}

/// Execute a companion lifecycle/reload command windowlessly with optional Win32 Job containment
/// and hard execution timeout enforcement (`execution_timeout_sec`).
pub fn exec_companion_command_isolated(
    opts: &CompanionExecOpts<'_>,
) -> std::io::Result<(i32, JobAccountingSnapshot)> {
    let cmd_str = expand_env_vars(opts.raw_cmd.trim());
    if cmd_str.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty companion command",
        ));
    }
    let expanded_args = expand_env_vars(opts.raw_args.trim());
    let arg_vec = split_cli_args(&expanded_args);
    let mut cmd = hidden_command(&cmd_str);
    for k in &opts.env_cfg.unset_vars {
        cmd.env_remove(k);
    }
    for (k, v) in &opts.env_cfg.set_vars {
        cmd.env(k, v);
    }
    if !opts.raw_work_dir.trim().is_empty() {
        let wd = expand_env_vars(opts.raw_work_dir.trim());
        if Path::new(&wd).is_dir() {
            cmd.current_dir(wd);
        }
    }
    cmd.args(&arg_vec)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let mut child = cmd.spawn()?;
    let job_opt = if opts.isolation.use_job_object {
        let jcfg = JobObjectConfig {
            name: opts.job_name.map(ToOwned::to_owned),
            kill_on_job_close: opts.isolation.kill_on_daemon_exit && opts.stop_on_daemon_exit,
            allow_silent_breakaway: true,
            memory_limit_bytes: opts
                .isolation
                .memory_limit_mb
                .and_then(|mb| usize::try_from(mb.saturating_mul(1_048_576)).ok()),
            cpu_rate_percent: opts.isolation.cpu_rate_pct,
        };
        match Win32JobGuard::create(&jcfg) {
            Ok(jg) => {
                let _ = jg.assign_process_raw(child.as_raw_handle());
                Some(jg)
            }
            Err(_) => None,
        }
    } else {
        None
    };

    let timeout = Duration::from_secs(opts.isolation.resolved_execution_timeout_sec());
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            let acct = job_opt.as_ref().map_or_else(
                JobAccountingSnapshot::default,
                Win32JobGuard::query_accounting,
            );
            return Ok((status.code().unwrap_or(1), acct));
        }
        let cancelled = opts.cancel_flag.is_some_and(|f| f.load(Ordering::Acquire));
        if cancelled || start.elapsed() >= timeout {
            if let Some(ref jg) = job_opt {
                let _ = jg.terminate_tree(124);
            }
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                if cancelled {
                    "companion command cancelled"
                } else {
                    "companion command exceeded execution_timeout_sec"
                },
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Bounded concurrency worker pool preventing unbounded OS thread proliferation.
#[derive(Clone)]
pub struct CompanionWorkerPool {
    state: Arc<(Mutex<usize>, Condvar)>,
    max_workers: usize,
}

impl CompanionWorkerPool {
    #[must_use]
    pub fn new(max_workers: usize) -> Self {
        Self {
            state: Arc::new((Mutex::new(0), Condvar::new())),
            max_workers: max_workers.clamp(1, 32),
        }
    }

    #[must_use]
    pub fn active_count(&self) -> usize {
        self.state.0.lock().map_or(0, |g| *g)
    }

    /// Try spawning a named bounded worker immediately; returns `false` if pool is saturated.
    pub fn try_spawn<F>(&self, name: &str, f: F) -> bool
    where
        F: FnOnce() + Send + 'static,
    {
        let Ok(mut active) = self.state.0.lock() else {
            return false;
        };
        if *active >= self.max_workers {
            return false;
        }
        *active += 1;
        drop(active);

        let shared = Arc::clone(&self.state);
        let spawned = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(move || {
                struct PoolPermitGuard(Arc<(Mutex<usize>, Condvar)>);
                impl Drop for PoolPermitGuard {
                    fn drop(&mut self) {
                        if let Ok(mut g) = self.0 .0.lock() {
                            *g = g.saturating_sub(1);
                            self.0 .1.notify_all();
                        }
                    }
                }
                let _permit = PoolPermitGuard(shared);
                f();
            });
        if spawned.is_err() {
            if let Ok(mut g) = self.state.0.lock() {
                *g = g.saturating_sub(1);
                self.state.1.notify_all();
            }
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn job_object_assigns_and_terminates_isolated_child_cleanly() {
        let Ok(jg) = Win32JobGuard::create(&JobObjectConfig {
            name: None,
            kill_on_job_close: true,
            allow_silent_breakaway: true,
            memory_limit_bytes: Some(256 * 1024 * 1024),
            cpu_rate_percent: None,
        }) else {
            return;
        };
        let Ok(mut child) = Command::new("cmd.exe")
            .args(["/C", "timeout", "/T", "10", "/NOBREAK"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        assert!(jg.assign_process_raw(child.as_raw_handle()).is_ok());
        let acct = jg.query_accounting();
        assert!(acct.total_processes >= 1);
        assert!(jg.terminate_tree(0).is_ok());
        let _ = child.wait();
    }

    #[test]
    fn worker_pool_enforces_max_concurrency_bound() {
        let pool = CompanionWorkerPool::new(1);
        let (tx, rx) = std::sync::mpsc::channel();
        let (tx2, rx2) = std::sync::mpsc::channel();
        assert!(pool.try_spawn("test-slot-1", move || {
            let _ = tx.send(());
            let _ = rx2.recv_timeout(Duration::from_secs(2));
        }));
        assert!(rx.recv_timeout(Duration::from_secs(2)).is_ok());
        assert!(!pool.try_spawn("test-slot-2", || {}));
        let _ = tx2.send(());
    }
}
