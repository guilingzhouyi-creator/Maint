//! 21-Mode pure-QMP + `GOS1` binary-telemetry QEMU/OVMF regression runner (`modes 1..=21`)
//! replacing legacy `os/scripts/run-qemu-console.sh` with zero external dependencies and
//! optional bounded parallel execution.

pub mod core_modes;
pub mod desktop_modes;
pub mod mode21_obs_replay;
pub mod mode22_fullscreen_scroll;
pub mod modern_modes_a;
pub mod modern_modes_b;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use os_abi::gos1::{Gos1ExecEvent, Gos1Payload};
use os_abi::trace_log::{TraceEventKind, TraceRing};

use crate::engine::audit::EXIT_CLEAN;
use crate::frame::ppm_diff::PpmImage;
use crate::runtime::qemu_runner::{QemuLaunchSpec, RunningQemu, spawn_qemu};
use crate::runtime::qmp_hub::QmpClient;
use crate::runtime::serial_mux::{Com1SerialClient, RunBundleSnapshot, load_and_audit_bundle};

/// Canonical GateOS CI mode sequence (`4` runs Mode 4+5, `16` runs Mode 16A+16B -> 21 test cases),
/// ordered Longest-Processing-Time-First so `--parallel 2` avoids tail CPU contention.
pub const ALL_CI_MODES: &[u8] = &[
    2, 7, 16, 19, 20, 22, 15, 17, 14, 18, 12, 13, 11, 9, 4, 21, 10, 1, 6, 8,
];

/// Configuration shared across single-mode and full-CI runs.
#[derive(Debug, Clone)]
pub struct ModeRunConfig {
    pub os_root: PathBuf,
    pub parallel: usize,
    pub force_tcg: bool,
    pub keep_bundles: bool,
}

/// Outcome summary for one executed CI mode.
#[derive(Debug, Clone)]
pub struct ModeOutcome {
    pub mode_id: u8,
    pub name: &'static str,
    pub passed: bool,
    pub elapsed_ms: u64,
    pub gos1_frames: u64,
    pub audit_exit_code: i32,
    pub detail: String,
    pub bundle_dir: Option<PathBuf>,
}

/// Aggregated summary for a full CI run.
#[derive(Debug, Clone)]
pub struct CiSummary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub elapsed_ms: u64,
    pub outcomes: Vec<ModeOutcome>,
}

/// Execute a single CI mode by ID (`1, 2, 4|5, 6..=21`).
#[must_use]
pub fn run_single_mode(cfg: &ModeRunConfig, mode_id: u8) -> ModeOutcome {
    let t0 = Instant::now();
    let (name, res) = match mode_id {
        1 => ("Dual-CPL3 Selfcheck", core_modes::run_mode_1(cfg)),
        2 => (
            "Interactive Console + IDL + T2 + GOP",
            core_modes::run_mode_2(cfg),
        ),
        4 | 5 => (
            "VT-d VirtIO-Blk 3-Boot Persistence + #PF Containment",
            core_modes::run_mode_4_5(cfg),
        ),
        6 => (
            "Real SMP -smp 2 Selfcheck + TLB Shootdown",
            core_modes::run_mode_6(cfg),
        ),
        7 => (
            "Desktop Shell Lifecycle + T2 ttl=0 + Roundtrip + Atomic Replace",
            desktop_modes::run_mode_7(cfg),
        ),
        8 => (
            "GEX2 Catalog + LOGD & COMPD 5-Step Single-Writer Cutover",
            core_modes::run_mode_8(cfg),
        ),
        9 => (
            "BLKDRV Transfer + STORAGED 2-Boot Cutover & Cold Persistence",
            core_modes::run_mode_9(cfg),
        ),
        10 => (
            "Full-Stack 5-Daemon Desktop 720p + Layer 2 T2 Halt",
            desktop_modes::run_mode_10(cfg),
        ),
        11 => (
            "200Hz PS/2 AA Shadowed Cursor Zero-Ghosting + 5-Daemon",
            desktop_modes::run_mode_11(cfg),
        ),
        12 => (
            "VT-d PCIe NVMe 3-Boot Persistence + #PF Containment",
            core_modes::run_mode_12(cfg),
        ),
        13 => (
            "VirtIO-GPU 2D + VirtIO-Input + Smooth AA Cursor Zero-Ghosting",
            desktop_modes::run_mode_13(cfg),
        ),
        14 => (
            "M5 Pixel-Accurate Z-Order (Tier 5 > Tier 1) + COM2 GOS1",
            desktop_modes::run_mode_14(cfg),
        ),
        15 => (
            "M8 VirtIO-Tablet 1:1 Pointer (<=1px) + AA Wallpaper + Badge Click",
            modern_modes_a::run_mode_15(cfg),
        ),
        16 => (
            "16A 14-ELF virtio-vga 1080p FONTD A8 + 16B 2560x1600 GOP ShadowScanout",
            modern_modes_a::run_mode_16(cfg),
        ),
        17 => (
            "M10-B1 EnterDesktop Anti-Freeze + Strict Boot 1080p",
            modern_modes_a::run_mode_17(cfg),
        ),
        18 => (
            "M12 Real SMP -smp 2 14-ELF Desktop GUI + Targeted Shootdown",
            modern_modes_b::run_mode_18(cfg),
        ),
        19 => (
            "M15-A 3x Desktop<->Fullscreen Console + Offline ISO-UTC/TZ",
            modern_modes_b::run_mode_19(cfg),
        ),
        20 => (
            "M15-B 4-Domain HSM + 22-Click Cliff + GUI-Only Pointer + Cursor DAG",
            modern_modes_b::run_mode_20(cfg),
        ),
        21 => (
            "M16-B GOS1 Index + Deduplicated FrameStream + Deterministic QMP Replay",
            mode21_obs_replay::run_mode_21(cfg),
        ),
        22 => (
            "M20-B Fullscreen Console Scroll (Wheel + Modifiers + Kbd + Serial CSI)",
            mode22_fullscreen_scroll::run_mode_22(cfg),
        ),
        _ => (
            "Unknown Mode",
            Err(ModeError::msg(format!(
                "unsupported mode id {mode_id} (valid: 1, 2, 4|5, 6..=22)"
            ))),
        ),
    };
    let elapsed_ms = t0.elapsed().as_millis() as u64;
    match res {
        Ok(ok) => {
            if !cfg.keep_bundles {
                for dir in &ok.cleanup_dirs {
                    let _ = fs::remove_dir_all(dir);
                }
            }
            ModeOutcome {
                mode_id,
                name,
                passed: true,
                elapsed_ms,
                gos1_frames: ok.gos1_frames,
                audit_exit_code: ok.audit_exit_code,
                detail: ok.detail,
                bundle_dir: if cfg.keep_bundles {
                    ok.cleanup_dirs.into_iter().next()
                } else {
                    None
                },
            }
        }
        Err(err) => ModeOutcome {
            mode_id,
            name,
            passed: false,
            elapsed_ms,
            gos1_frames: err.gos1_frames,
            audit_exit_code: err.audit_exit_code,
            detail: err.message,
            bundle_dir: err.bundle_dir,
        },
    }
}

/// Execute all 21 GateOS CI cases (sequential or bounded `--parallel N` workers).
#[must_use]
pub fn run_all_modes(cfg: &ModeRunConfig) -> CiSummary {
    let t0 = Instant::now();
    let workers = cfg.parallel.clamp(1, 4);
    let next_idx = Arc::new(AtomicUsize::new(0));
    let outcomes: Arc<Mutex<Vec<ModeOutcome>>> = Arc::new(Mutex::new(Vec::new()));

    if workers == 1 {
        for &m in ALL_CI_MODES {
            let out = run_single_mode(cfg, m);
            print_mode_line(&out);
            if let Ok(mut g) = outcomes.lock() {
                g.push(out);
            }
        }
    } else {
        let mut handles = Vec::new();
        for _ in 0..workers {
            let cfg_c = cfg.clone();
            let idx_c = Arc::clone(&next_idx);
            let out_c = Arc::clone(&outcomes);
            handles.push(thread::spawn(move || {
                loop {
                    let i = idx_c.fetch_add(1, Ordering::Relaxed);
                    if i >= ALL_CI_MODES.len() {
                        break;
                    }
                    let m = ALL_CI_MODES[i];
                    let res = run_single_mode(&cfg_c, m);
                    print_mode_line(&res);
                    if let Ok(mut g) = out_c.lock() {
                        g.push(res);
                    }
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    }

    let mut list = outcomes.lock().map(|g| g.clone()).unwrap_or_default();
    list.sort_by_key(|o| o.mode_id);
    let passed = list.iter().filter(|o| o.passed).count();
    let failed = list.len().saturating_sub(passed);
    CiSummary {
        total: list.len(),
        passed,
        failed,
        elapsed_ms: t0.elapsed().as_millis() as u64,
        outcomes: list,
    }
}

fn print_mode_line(out: &ModeOutcome) {
    let status = if out.passed { "PASS" } else { "FAIL" };
    println!(
        "[mode {:02}] {status} | {} ({:.1}s, gos1={} frames, audit={})",
        out.mode_id,
        out.name,
        out.elapsed_ms as f64 / 1000.0,
        out.gos1_frames,
        out.audit_exit_code,
    );
    if !out.detail.is_empty() {
        println!("          {}", out.detail);
    }
    if let Some(dir) = &out.bundle_dir {
        println!("          bundle={}", dir.display());
    }
}

/// Successful single-mode payload returned to the runner.
#[derive(Debug)]
pub struct ModePass {
    pub gos1_frames: u64,
    pub audit_exit_code: i32,
    pub detail: String,
    pub cleanup_dirs: Vec<PathBuf>,
}

/// Typed failure with optional preserved bundle directory for post-mortem triage.
#[derive(Debug)]
pub struct ModeError {
    pub message: String,
    pub gos1_frames: u64,
    pub audit_exit_code: i32,
    pub bundle_dir: Option<PathBuf>,
}

impl ModeError {
    pub fn msg(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            gos1_frames: 0,
            audit_exit_code: 1,
            bundle_dir: None,
        }
    }

    pub fn with_bundle(mut self, dir: PathBuf) -> Self {
        self.bundle_dir = Some(dir);
        self
    }
}

impl From<io::Error> for ModeError {
    fn from(e: io::Error) -> Self {
        Self::msg(format!("io error: {e}"))
    }
}

pub type ModeResult = Result<ModePass, ModeError>;

/// Live interactive QEMU session wrapping pure QMP + interactive COM1 UNIX socket + COM2 `GOS1`.
pub struct InteractiveSession {
    pub vm: RunningQemu,
    pub qmp: QmpClient,
    pub com1: Com1SerialClient,
    pub width: u32,
    pub height: u32,
    pub strict_dims: bool,
}

impl InteractiveSession {
    pub fn launch(spec: &QemuLaunchSpec, width: u32, height: u32) -> Result<Self, ModeError> {
        let strict_dims = !matches!(
            spec.display,
            crate::runtime::qemu_runner::DisplayBackend::Std
        );
        let mut vm = spawn_qemu(spec)?;
        let qmp = match QmpClient::connect_retry(&vm.qmp_path, Duration::from_secs(12)) {
            Ok(q) => q,
            Err(e) => {
                vm.kill_and_reap();
                return Err(ModeError::msg(format!("QMP connect failed: {e}"))
                    .with_bundle(vm.bundle_dir.clone()));
            }
        };
        let sock = match vm.com1_sock_path.as_deref() {
            Some(p) => p.to_path_buf(),
            None => {
                vm.kill_and_reap();
                return Err(ModeError::msg("spec.com1_interactive must be true"));
            }
        };
        let com1 = match Com1SerialClient::connect_retry(&sock, Duration::from_secs(12)) {
            Ok(c) => c,
            Err(e) => {
                vm.kill_and_reap();
                return Err(ModeError::msg(format!("COM1 socket connect failed: {e}"))
                    .with_bundle(vm.bundle_dir.clone()));
            }
        };
        let _ = fs::create_dir_all(vm.bundle_dir.join("ppms"));
        Ok(Self {
            vm,
            qmp,
            com1,
            width,
            height,
            strict_dims,
        })
    }

    pub fn wait_ready(&mut self, timeout_secs: u64) -> Result<(), ModeError> {
        if self.com1.wait_for(
            "OS_KERNEL_INTERACTIVE_READY",
            Duration::from_secs(timeout_secs),
        ) {
            return Ok(());
        }
        let _ = self.com1.save_to_file(&self.vm.com1_path);
        let tx = self.com1.transcript_lossy();
        let tail = tail_str(&tx, 800);
        Err(ModeError::msg(format!(
            "timed out waiting for OS_KERNEL_INTERACTIVE_READY; COM1 tail: {tail}"
        ))
        .with_bundle(self.vm.bundle_dir.clone()))
    }

    fn qmp_io_err(&mut self, op: &str, err: io::Error) -> ModeError {
        let rc = self
            .vm
            .child
            .try_wait()
            .ok()
            .flatten()
            .and_then(|s| s.code());
        let _ = self.com1.save_to_file(&self.vm.com1_path);
        ModeError::msg(format!(
            "QMP {op} failed: {err} (qemu_rc={rc:?}); COM1 tail: {}",
            tail_str(&self.com1.transcript_lossy(), 400)
        ))
        .with_bundle(self.vm.bundle_dir.clone())
    }

    pub fn send_keys(&mut self, chord: &str, hold_ms: u32, wait_ms: u64) -> Result<(), ModeError> {
        self.qmp
            .send_key(chord, hold_ms)
            .map_err(|e| self.qmp_io_err(&format!("send_key({chord})"), e))?;
        self.com1.drain(Duration::from_millis(wait_ms));
        Ok(())
    }

    /// Send a T2 halt-confirmation key (`a`) expected to trigger immediate `isa-debug-exit` (rc=33).
    /// Under 2-vCPU TCG scheduling, QEMU's vCPU can execute `power.halt` before the QMP main loop
    /// flushes `{"return":{}}`, closing the QMP socket with `ECONNRESET`/`EPIPE`/`EOF`; the
    /// subsequent `wait_exit_and_audit(33, ...)` still strictly enforces rc=33, COM1 & GOS1 audit.
    pub fn send_halt_confirm_key(
        &mut self,
        chord: &str,
        hold_ms: u32,
        wait_ms: u64,
    ) -> Result<(), ModeError> {
        match self.qmp.send_key(chord, hold_ms) {
            Ok(()) => {
                self.com1.drain(Duration::from_millis(wait_ms));
                Ok(())
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionReset
                        | io::ErrorKind::BrokenPipe
                        | io::ErrorKind::UnexpectedEof
                ) =>
            {
                self.com1.drain(Duration::from_millis(wait_ms.min(200)));
                Ok(())
            }
            Err(e) => Err(self.qmp_io_err(&format!("send_halt_confirm_key({chord})"), e)),
        }
    }

    pub fn send_abs(&mut self, px: u32, py: u32, wait_ms: u64) -> Result<(), ModeError> {
        let ax = ((u64::from(px) * 32_767 + u64::from(self.width.saturating_sub(1)) / 2)
            / u64::from(self.width.saturating_sub(1).max(1))) as u32;
        let ay = ((u64::from(py) * 32_767 + u64::from(self.height.saturating_sub(1)) / 2)
            / u64::from(self.height.saturating_sub(1).max(1))) as u32;
        self.qmp.mouse_move_abs(ax, ay)?;
        self.com1.drain(Duration::from_millis(wait_ms));
        Ok(())
    }

    pub fn send_rel(&mut self, dx: i32, dy: i32, wait_ms: u64) -> Result<(), ModeError> {
        self.qmp.mouse_move_rel(dx, dy)?;
        self.com1.drain(Duration::from_millis(wait_ms));
        Ok(())
    }

    pub fn send_wheel(&mut self, steps: i32, wait_ms: u64) -> Result<(), ModeError> {
        self.qmp.mouse_wheel(steps)?;
        self.com1.drain(Duration::from_millis(wait_ms));
        Ok(())
    }

    pub fn send_click(
        &mut self,
        px: u32,
        py: u32,
        hold_ms: u64,
        post_ms: u64,
    ) -> Result<(), ModeError> {
        let ax = ((u64::from(px) * 32_767 + u64::from(self.width.saturating_sub(1)) / 2)
            / u64::from(self.width.saturating_sub(1).max(1))) as u32;
        let ay = ((u64::from(py) * 32_767 + u64::from(self.height.saturating_sub(1)) / 2)
            / u64::from(self.height.saturating_sub(1).max(1))) as u32;
        self.qmp.mouse_click_abs(ax, ay, "left", hold_ms)?;
        self.com1.drain(Duration::from_millis(post_ms));
        Ok(())
    }

    pub fn send_ser(&mut self, text: &str, wait_ms: u64) -> Result<(), ModeError> {
        self.com1
            .send_bytes(text.as_bytes(), Duration::from_millis(wait_ms))?;
        Ok(())
    }

    pub fn screendump(&mut self, name: &str) -> Result<PpmImage, ModeError> {
        let path = self.vm.bundle_dir.join("ppms").join(format!("{name}.ppm"));
        self.qmp.screendump(&path)?;
        self.com1.drain(Duration::from_millis(280));
        let img = PpmImage::load_p6_file(&path).map_err(|e| {
            ModeError::msg(format!("screendump `{name}` load error: {e}"))
                .with_bundle(self.vm.bundle_dir.clone())
        })?;
        if self.strict_dims && (img.width != self.width || img.height != self.height) {
            return Err(ModeError::msg(format!(
                "screendump `{name}` geometry mismatch: got {}x{}, expected {}x{}",
                img.width, img.height, self.width, self.height
            ))
            .with_bundle(self.vm.bundle_dir.clone()));
        }
        Ok(img)
    }

    /// Execute authorized Tier 7 T2 Halt (`hotkey` -> `u` -> `a`), wait for exit 33, save COM1,
    /// and run full COM1 + COM2 `GOS1` audit. Scales TCG spacing for >1080p software GOP FBs and
    /// retries once with wider spacing if slow software rendering delayed the T2 modal paint.
    pub fn t2_halt_and_audit(
        mut self,
        menu_chord: &str,
        timeout_secs: u64,
    ) -> Result<(RunBundleSnapshot, PathBuf), ModeError> {
        let hi_res = u64::from(self.width) * u64::from(self.height) > 2_200_000;
        let (w_menu, w_u, w_a) = if hi_res {
            (800, 1_300, 900)
        } else {
            (500, 650, 650)
        };
        self.send_keys(menu_chord, 80, w_menu)?;
        self.send_keys("u", 80, w_u)?;
        self.send_halt_confirm_key("a", 80, w_a)?;
        let first_wait = (timeout_secs / 2).clamp(3, 6);
        let saw_halt = self
            .com1
            .wait_for("OS_USER_CONSOLE_HALT_REQ", Duration::from_secs(first_wait));
        if !saw_halt && self.vm.child.try_wait().ok().flatten().is_none() {
            // Reset any partially-open menu/modal and retry once with wider TCG-safe spacing.
            let _ = self.send_keys("esc", 80, 500);
            let _ = self.send_keys(menu_chord, 90, w_menu + 400);
            let _ = self.send_keys("u", 90, w_u + 600);
            let _ = self.send_halt_confirm_key("a", 90, w_a + 400);
        }
        self.wait_exit_and_audit(33, timeout_secs)
    }

    pub fn wait_exit_and_audit(
        mut self,
        expected_rc: i32,
        timeout_secs: u64,
    ) -> Result<(RunBundleSnapshot, PathBuf), ModeError> {
        let _ = self.com1.wait_for(
            "OS_USER_CONSOLE_HALT_REQ",
            Duration::from_secs(timeout_secs),
        );
        let rc = self
            .vm
            .wait_with_timeout(Duration::from_secs(timeout_secs))?;
        self.com1.drain(Duration::from_millis(120));
        let _ = self.com1.save_to_file(&self.vm.com1_path);
        let dir = self.vm.bundle_dir.clone();
        if rc != Some(expected_rc) {
            let (gos1_frames, gos1_tail) =
                match load_and_audit_bundle(&self.vm.com1_path, &self.vm.com2_path) {
                    Ok(b) => {
                        let all_evs: Vec<_> = exec_events(&b).collect();
                        let hb23 = all_evs.iter().filter(|e| e.event_kind == 23).count();
                        let sig: Vec<_> = all_evs.iter().filter(|e| e.event_kind != 23).collect();
                        let start = sig.len().saturating_sub(10);
                        let evs: Vec<String> = sig[start..]
                            .iter()
                            .map(|e| {
                                format!(
                                    "#{} k={} c=0x{:X} pid={}",
                                    e.seq, e.event_kind, e.code, e.pid
                                )
                            })
                            .collect();
                        (
                            b.audit.total_frames,
                            format!("; GOS1 tail(hb23={hb23}): [{}]", evs.join(", ")),
                        )
                    }
                    Err(_) => (0, String::new()),
                };
            let mut err = ModeError::msg(format!(
                "expected QEMU exit {expected_rc}, got {rc:?}{gos1_tail}; COM1 tail: {}",
                tail_str(&self.com1.transcript_lossy(), 800)
            ))
            .with_bundle(dir);
            err.gos1_frames = gos1_frames;
            return Err(err);
        }
        let bundle = load_and_audit_bundle(&self.vm.com1_path, &self.vm.com2_path)?;
        Ok((bundle, dir))
    }
}

impl Drop for InteractiveSession {
    fn drop(&mut self) {
        if self.vm.child.try_wait().ok().flatten().is_none() {
            self.vm.kill_and_reap();
        }
    }
}

pub fn run_batch_boot(
    spec: &QemuLaunchSpec,
    timeout_secs: u64,
    expected_rc: i32,
) -> Result<(RunBundleSnapshot, PathBuf), ModeError> {
    let mut vm = spawn_qemu(spec)?;
    let rc = vm.wait_with_timeout(Duration::from_secs(timeout_secs))?;
    let dir = vm.bundle_dir.clone();
    let bundle = load_and_audit_bundle(&vm.com1_path, &vm.com2_path)?;
    if rc != Some(expected_rc) {
        return Err(ModeError::msg(format!(
            "expected exit {expected_rc}, got {rc:?}; COM1 tail: {}",
            tail_str(&bundle.com1_text, 800)
        ))
        .with_bundle(dir));
    }
    Ok((bundle, dir))
}

pub fn assert_com1_markers(
    bundle: &RunBundleSnapshot,
    markers: &[&str],
    dir: &Path,
) -> Result<(), ModeError> {
    for &m in markers {
        if !bundle.com1_text.contains(m) {
            return Err(
                ModeError::msg(format!("missing COM1 marker `{m}`")).with_bundle(dir.to_path_buf())
            );
        }
    }
    Ok(())
}

pub fn assert_no_trap_and_gos1_clean(
    bundle: &RunBundleSnapshot,
    tag: &str,
    dir: &Path,
) -> Result<(), ModeError> {
    if bundle.com1_text.contains("OS_KERNEL_TRAP_UNHANDLED")
        || bundle.com1_text.contains("RESCUE_EVT")
    {
        return Err(ModeError::msg(format!(
            "{tag}: encountered unhandled kernel trap or RESCUE_EVT on COM1"
        ))
        .with_bundle(dir.to_path_buf()));
    }
    if bundle.audit.total_frames == 0 {
        return Err(
            ModeError::msg(format!("{tag}: COM2 com2.gos1 emitted 0 valid GOS1 frames"))
                .with_bundle(dir.to_path_buf()),
        );
    }
    let code = bundle.audit.semantic_exit_code();
    if code != EXIT_CLEAN {
        return Err(ModeError {
            message: format!(
                "{tag}: GOS1 audit exit={code} (corrupt={}, unresolved={}, dup={}, gap={}, ooo={}, leaks={}, drops=({},{},{},{},txf={}), samples={:?})",
                bundle.audit.decode_stats.corrupt_bytes_skipped,
                bundle.audit.unresolved_parent_edges,
                bundle.audit.duplicate_seq_count,
                bundle.audit.seq_gap_count,
                bundle.audit.out_of_order_count,
                bundle.audit.mem_leak_violations,
                bundle.audit.max_upcall_drops,
                bundle.audit.max_gpu_drops,
                bundle.audit.max_input_drops,
                bundle.audit.max_com2_tx_drops,
                bundle.audit.flag_tx_drop_frames,
                bundle.audit.samples.iter().take(4).collect::<Vec<_>>(),
            ),
            gos1_frames: bundle.audit.total_frames,
            audit_exit_code: code,
            bundle_dir: Some(dir.to_path_buf()),
        });
    }
    Ok(())
}

pub fn assert_fault_injection_boot_clean(
    bundle: &RunBundleSnapshot,
    tag: &str,
    dir: &Path,
) -> Result<(), ModeError> {
    let a = &bundle.audit;
    if a.com1_traps_seen > 0 || a.silent_hang_detected {
        return Err(ModeError::msg(format!(
            "{tag}: fatal kernel trap/panic or silent hang detected (traps={}, hang={})",
            a.com1_traps_seen, a.silent_hang_detected
        ))
        .with_bundle(dir.to_path_buf()));
    }
    if a.total_frames == 0 {
        return Err(ModeError::msg(format!(
            "{tag}: COM2 com2.gos1 emitted 0 valid GOS1 frames during fault-injection boot"
        ))
        .with_bundle(dir.to_path_buf()));
    }
    if a.decode_stats.corrupt_bytes_skipped > 0
        || a.decode_stats.crc_mismatch_drops > 0
        || a.decode_stats.bad_header_drops > 0
        || a.decode_stats.trailing_incomplete_bytes > 0
        || a.unresolved_parent_edges > 0
        || a.duplicate_seq_count > 0
        || a.seq_gap_count > 0
        || a.out_of_order_count > 0
        || a.hsm_illegal_edges > 0
        || a.mem_leak_violations > 0
        || a.max_upcall_drops > 0
        || a.max_gpu_drops > 0
        || a.max_input_drops > 0
        || a.max_com2_tx_drops > 0
        || a.max_logd_unresolved > 0
        || a.flag_decode_drop_frames > 0
        || a.flag_tx_drop_frames > 0
    {
        return Err(ModeError::msg(format!(
            "{tag}: GOS1 integrity failed during fault-injection boot (corrupt={}, unres={}, dup={}, gap={}, ooo={}, hsm_ill={}, leaks={}, drops=({},{},{},{},txf={},decf={}))",
            a.decode_stats.corrupt_bytes_skipped,
            a.unresolved_parent_edges,
            a.duplicate_seq_count,
            a.seq_gap_count,
            a.out_of_order_count,
            a.hsm_illegal_edges,
            a.mem_leak_violations,
            a.max_upcall_drops,
            a.max_gpu_drops,
            a.max_input_drops,
            a.max_com2_tx_drops,
            a.flag_tx_drop_frames,
            a.flag_decode_drop_frames,
        ))
        .with_bundle(dir.to_path_buf()));
    }
    Ok(())
}

pub fn exec_events(bundle: &RunBundleSnapshot) -> impl Iterator<Item = &Gos1ExecEvent> {
    bundle
        .frames
        .iter()
        .filter_map(|rec| match &rec.frame.payload {
            Gos1Payload::ExecEvent(ev) => Some(ev),
            _ => None,
        })
}

pub fn find_r1_spawn_code(bundle: &RunBundleSnapshot, code: u16) -> Option<Gos1ExecEvent> {
    exec_events(bundle)
        .find(|ev| {
            ev.ring == TraceRing::Ring1 as u8
                && ev.event_kind == TraceEventKind::ProcSpawn as u8
                && ev.code == code
        })
        .copied()
}

pub fn rect_diff_px(a: &PpmImage, b: &PpmImage, x0: u32, y0: u32, x1: u32, y1: u32) -> u64 {
    if a.width != b.width || a.height != b.height {
        return u64::MAX;
    }
    let w = a.width as usize;
    let mut cnt = 0u64;
    for y in (y0 as usize)..(y1.min(a.height) as usize) {
        let row = y * w * 3;
        let s0 = row + (x0.min(a.width) as usize) * 3;
        let s1 = row + (x1.min(a.width) as usize) * 3;
        if s0 < s1 && a.rgb[s0..s1] != b.rgb[s0..s1] {
            for x in (x0.min(a.width) as usize)..(x1.min(a.width) as usize) {
                let p = row + x * 3;
                if a.rgb[p..p + 3] != b.rgb[p..p + 3] {
                    cnt += 1;
                }
            }
        }
    }
    cnt
}

pub fn sample_diff_box(
    a: &PpmImage,
    b: &PpmImage,
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
    step: u32,
) -> u64 {
    if a.width != b.width || a.height != b.height {
        return 0;
    }
    let w = a.width as usize;
    let st = step.max(1) as usize;
    let mut cnt = 0u64;
    let mut y = y0 as usize;
    let ymax = y1.min(a.height) as usize;
    let xmax = x1.min(a.width) as usize;
    while y < ymax {
        let row = y * w * 3;
        let mut x = x0.min(a.width) as usize;
        while x < xmax {
            let p = row + x * 3;
            if a.rgb[p..p + 3] != b.rgb[p..p + 3] {
                cnt += 1;
            }
            x += st;
        }
        y += st;
    }
    cnt
}

pub fn diff_bbox(
    a: &PpmImage,
    b: &PpmImage,
    x0: u32,
    y0: u32,
    x1: u32,
    y1: u32,
) -> (u64, (u32, u32, u32, u32)) {
    if a.width != b.width || a.height != b.height {
        return (0, (0, 0, 0, 0));
    }
    let w = a.width as usize;
    let (mut mnx, mut mny, mut mxx, mut mxy) = (a.width, a.height, 0u32, 0u32);
    let mut cnt = 0u64;
    for y in y0..y1.min(a.height) {
        let row = (y as usize) * w * 3;
        let s0 = row + (x0.min(a.width) as usize) * 3;
        let s1 = row + (x1.min(a.width) as usize) * 3;
        if s0 < s1 && a.rgb[s0..s1] != b.rgb[s0..s1] {
            for x in x0.min(a.width)..x1.min(a.width) {
                let p = row + (x as usize) * 3;
                if a.rgb[p..p + 3] != b.rgb[p..p + 3] {
                    cnt += 1;
                    mnx = mnx.min(x);
                    mny = mny.min(y);
                    mxx = mxx.max(x);
                    mxy = mxy.max(y);
                }
            }
        }
    }
    (cnt, (mnx, mny, mxx, mxy))
}

pub fn non_black_sampled(img: &PpmImage, byte_stride: usize) -> u64 {
    let step = byte_stride.max(3);
    let mut cnt = 0u64;
    let mut i = 0usize;
    while i + 2 < img.rgb.len() {
        if (img.rgb[i] | img.rgb[i + 1] | img.rgb[i + 2]) != 0 {
            cnt += 1;
        }
        i += step;
    }
    cnt
}

pub fn pixel_rgb(img: &PpmImage, x: u32, y: u32) -> [u8; 3] {
    if x >= img.width || y >= img.height {
        return [0, 0, 0];
    }
    let o = ((y as usize) * (img.width as usize) + (x as usize)) * 3;
    [img.rgb[o], img.rgb[o + 1], img.rgb[o + 2]]
}

pub fn tail_str(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut idx = s.len() - max_bytes;
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    &s[idx..]
}
