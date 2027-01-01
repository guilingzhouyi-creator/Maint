//! Run-isolated QEMU/OVMF launcher (`headless` CI, live `gui`, `gui-mon`, `gui-record`) with
//! 14-ELF preflight validation, FAT ESP staging (`EFI/OS/*.ELF` + `EFI/OS/BOOTMODE.CFG`),
//! KVM auto-detect, dual-channel COM1 (file or interactive UNIX socket) + COM2 `GOS1` binary
//! serial wiring, and pure-QMP control socket.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::engine::audit::escape_json_str;

/// Core bare-metal GateOS binaries always staged into FAT ESP (`EFI/BOOT` + `EFI/OS`).
pub const CORE_ESP_BINARIES: &[(&str, &str)] = &[
    (
        "x86_64-unknown-uefi/release-baremetal/os-boot-uefi.efi",
        "EFI/BOOT/BOOTX64.EFI",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-kernel",
        "EFI/OS/KERNEL.ELF",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-sysd-bin",
        "EFI/OS/SYSD.ELF",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-console-bin",
        "EFI/OS/CONSOLE.ELF",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-desktop-bin",
        "EFI/OS/DESKTOP.ELF",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-explorer-bin",
        "EFI/OS/EXPLORER.ELF",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-inputdrv-bin",
        "EFI/OS/INPUTDRV.ELF",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-gpudrv-bin",
        "EFI/OS/GPUDRV.ELF",
    ),
];

/// Block driver binary (`EFI/OS/BLKDRV.ELF`), staged when `include_blkdrv == true`.
pub const BLKDRV_ESP_BINARY: (&str, &str) = (
    "x86_64-unknown-none/release-baremetal/os-blkdrv-bin",
    "EFI/OS/BLKDRV.ELF",
);

/// 5 modular Ring 1/user daemons staged when `include_daemons == true`.
pub const DAEMON_ESP_BINARIES: &[(&str, &str)] = &[
    (
        "x86_64-unknown-none/release-baremetal/os-logd-bin",
        "EFI/OS/LOGD.ELF",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-storaged-bin",
        "EFI/OS/STORAGED.ELF",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-compd-bin",
        "EFI/OS/COMPD.ELF",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-devmgrd-bin",
        "EFI/OS/DEVMGRD.ELF",
    ),
    (
        "x86_64-unknown-none/release-baremetal/os-fontd-bin",
        "EFI/OS/FONTD.ELF",
    ),
];

/// Display adapter topology for a QEMU/OVMF GateOS run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayBackend {
    Std,
    Bochs {
        width: u32,
        height: u32,
        vgamem_mb: Option<u32>,
    },
    BochsPlusVirtioGpu {
        width: u32,
        height: u32,
    },
    VirtioVga {
        width: u32,
        height: u32,
        iommu: bool,
    },
}

/// Block device topology for a QEMU/OVMF GateOS run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskBackend {
    None,
    VirtioBlk {
        path: Option<PathBuf>,
        iommu: bool,
    },
    Nvme {
        path: Option<PathBuf>,
        serial: String,
    },
}

/// VirtIO input topology for a QEMU/OVMF GateOS run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputBackend {
    None,
    VirtioKbdMouse,
    VirtioKbdTablet { iommu: bool },
}

/// Hardware & display topology for a QEMU/OVMF GateOS run.
#[derive(Debug, Clone)]
pub struct QemuLaunchSpec {
    pub run_label: String,
    pub os_root: PathBuf,
    pub target_dir: PathBuf,
    pub ovmf_code: PathBuf,
    pub bundle_dir: PathBuf,
    pub bootmode_cfg: Option<String>,
    pub extra_esp_files: Vec<(String, Vec<u8>)>,
    pub include_blkdrv: bool,
    pub include_daemons: bool,
    pub omit_external_daemons: Vec<String>,
    pub display: DisplayBackend,
    pub disk: DiskBackend,
    pub input: InputBackend,
    pub smp: u32,
    pub mem_mb: u32,
    pub gui: bool,
    pub enable_iommu: bool,
    pub boot_strict_ide: bool,
    pub com1_interactive: bool,
    pub force_tcg: bool,
}

impl QemuLaunchSpec {
    #[must_use]
    pub fn default_for(os_root: PathBuf, run_label: &str, gui: bool) -> Self {
        let target_dir = resolve_os_target_dir(&os_root);
        let ovmf_code = resolve_ovmf_code();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis());
        let pid = std::process::id();
        let slug: String = run_label
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let bundle_dir = std::env::temp_dir().join(format!("gateos-obs-{slug}-{pid}-{ts}"));
        Self {
            run_label: run_label.to_owned(),
            os_root,
            target_dir,
            ovmf_code,
            bundle_dir,
            bootmode_cfg: if gui {
                Some("DESKTOP 1920x1080 DEV\n".to_owned())
            } else {
                None
            },
            extra_esp_files: Vec::new(),
            include_blkdrv: gui,
            include_daemons: gui,
            omit_external_daemons: Vec::new(),
            display: if gui {
                DisplayBackend::VirtioVga {
                    width: 1920,
                    height: 1080,
                    iommu: true,
                }
            } else {
                DisplayBackend::Std
            },
            disk: if gui {
                DiskBackend::VirtioBlk {
                    path: None,
                    iommu: true,
                }
            } else {
                DiskBackend::None
            },
            input: if gui {
                InputBackend::VirtioKbdTablet { iommu: true }
            } else {
                InputBackend::None
            },
            smp: 1,
            mem_mb: 256,
            gui,
            enable_iommu: gui,
            boot_strict_ide: gui,
            com1_interactive: false,
            force_tcg: false,
        }
    }

    /// Standard 14-ELF Desktop 1920x1080 VirtIO-VGA + VT-d + VirtIO-Blk + VirtIO-Tablet CI profile.
    #[must_use]
    pub fn desktop_1080p_ci(os_root: PathBuf, label: &str, force_tcg: bool) -> Self {
        let mut spec = Self::default_for(os_root, label, false);
        spec.bootmode_cfg = Some("DESKTOP 1920x1080 DEV\n".to_owned());
        spec.include_blkdrv = true;
        spec.include_daemons = true;
        spec.enable_iommu = true;
        spec.boot_strict_ide = true;
        spec.com1_interactive = true;
        spec.display = DisplayBackend::VirtioVga {
            width: 1920,
            height: 1080,
            iommu: true,
        };
        spec.disk = DiskBackend::VirtioBlk {
            path: None,
            iommu: true,
        };
        spec.input = InputBackend::VirtioKbdTablet { iommu: true };
        spec.force_tcg = force_tcg;
        spec
    }
}

/// Active QEMU instance paired with its run-isolated artifact paths.
pub struct RunningQemu {
    pub child: Child,
    pub bundle_dir: PathBuf,
    pub esp_dir: PathBuf,
    pub com1_path: PathBuf,
    pub com1_sock_path: Option<PathBuf>,
    pub com2_path: PathBuf,
    pub qmp_path: PathBuf,
    pub stderr_path: PathBuf,
    pub kvm_enabled: bool,
    detached: bool,
}

impl RunningQemu {
    /// Detach the child QEMU process so dropping `RunningQemu` will NOT kill it (`--detach`).
    pub fn detach(&mut self) {
        self.detached = true;
    }
    /// Wait for QEMU process exit with bounded timeout, killing on timeout.
    pub fn wait_with_timeout(&mut self, timeout: Duration) -> io::Result<Option<i32>> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status.code());
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                return Ok(None);
            }
            thread::sleep(Duration::from_millis(40));
        }
    }

    pub fn kill_and_reap(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for RunningQemu {
    fn drop(&mut self) {
        if !self.detached && self.child.try_wait().ok().flatten().is_none() {
            self.kill_and_reap();
        }
    }
}

/// Resolve OVMF firmware code path (`OVMF_CODE` env -> 4M -> legacy fallback).
#[must_use]
pub fn resolve_ovmf_code() -> PathBuf {
    if let Ok(v) = std::env::var("OVMF_CODE")
        && !v.is_empty()
    {
        return PathBuf::from(v);
    }
    let p4m = PathBuf::from("/usr/share/OVMF/OVMF_CODE_4M.fd");
    if p4m.is_file() {
        return p4m;
    }
    let p_alt = PathBuf::from("/usr/share/OVMF/OVMF_CODE.fd");
    if p_alt.is_file() {
        return p_alt;
    }
    p4m
}

/// Resolve `os/` cargo target directory (`CARGO_TARGET_DIR`, `os/target`, or metadata fallback).
#[must_use]
pub fn resolve_os_target_dir(os_root: &Path) -> PathBuf {
    if let Ok(env_dir) = std::env::var("CARGO_TARGET_DIR")
        && !env_dir.is_empty()
    {
        return PathBuf::from(env_dir);
    }
    let local = os_root.join("target");
    if local
        .join("x86_64-unknown-none/release-baremetal/os-kernel")
        .is_file()
    {
        return local;
    }
    if let Ok(out) = Command::new("cargo")
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(os_root)
        .output()
        && out.status.success()
    {
        let txt = String::from_utf8_lossy(&out.stdout);
        if let Some(td) = crate::runtime::replay::parse_json_str(&txt, "target_directory") {
            return PathBuf::from(td);
        }
    }
    local
}

/// Verify all 14 bare-metal ELF/EFI binaries exist in `target_dir` before launching QEMU.
pub fn preflight_verify_all_14_binaries(target_dir: &Path) -> io::Result<()> {
    for &(rel_src, _) in CORE_ESP_BINARIES
        .iter()
        .chain(std::iter::once(&BLKDRV_ESP_BINARY))
        .chain(DAEMON_ESP_BINARIES.iter())
    {
        let src = target_dir.join(rel_src);
        if !src.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(
                    "Missing bare-metal artifact `{}` (build all 14 release-baremetal ELFs first)",
                    src.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Stage a clean FAT ESP directory (`EFI/BOOT/BOOTX64.EFI` + `EFI/OS/*.ELF` + `EFI/OS/BOOTMODE.CFG`).
pub fn stage_esp_dir(spec: &QemuLaunchSpec) -> io::Result<PathBuf> {
    preflight_verify_all_14_binaries(&spec.target_dir)?;
    let esp = spec.bundle_dir.join("esp");
    if esp.exists() {
        let _ = fs::remove_dir_all(&esp);
    }
    fs::create_dir_all(esp.join("EFI/BOOT"))?;
    fs::create_dir_all(esp.join("EFI/OS"))?;

    let mut stage_list: Vec<(&str, &str)> = CORE_ESP_BINARIES.to_vec();
    if spec.include_blkdrv {
        stage_list.push(BLKDRV_ESP_BINARY);
    }
    if spec.include_daemons {
        stage_list.extend_from_slice(DAEMON_ESP_BINARIES);
    }

    for (rel_src, rel_dst) in stage_list {
        let fname = Path::new(rel_dst)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(rel_dst);
        if spec
            .omit_external_daemons
            .iter()
            .any(|o| o.eq_ignore_ascii_case(fname) || o.eq_ignore_ascii_case(rel_dst))
        {
            continue;
        }
        let src = spec.target_dir.join(rel_src);
        let dst = esp.join(rel_dst);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::copy(&src, &dst)?;
    }
    if let Some(cfg) = &spec.bootmode_cfg {
        fs::write(esp.join("EFI/OS/BOOTMODE.CFG"), cfg.as_bytes())?;
    }
    for (rel_name, content) in &spec.extra_esp_files {
        let dst = esp.join(rel_name);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dst, content)?;
    }
    Ok(esp)
}

/// Detect whether `/dev/kvm` is accessible for hardware acceleration.
#[must_use]
pub fn kvm_available(force_tcg: bool) -> bool {
    if force_tcg
        || std::env::var("GATEOS_FORCE_TCG").as_deref() == Ok("1")
        || std::env::var("GUI_ACCEL").as_deref() == Ok("tcg")
    {
        return false;
    }
    #[cfg(unix)]
    {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Build WSLg/Linux GUI display string (`sdl,show-cursor=off[,full-screen=on]` or `gtk,...`).
#[must_use]
pub fn resolve_gui_display_opt() -> String {
    let is_wslg = std::env::var_os("WSL_DISTRO_NAME").is_some() || Path::new("/mnt/wslg").is_dir();
    let backend = std::env::var("GUI_DISPLAY_BACKEND").unwrap_or_else(|_| {
        if is_wslg {
            "sdl".to_owned()
        } else {
            "gtk".to_owned()
        }
    });
    let fullscreen = std::env::var("GUI_FULLSCREEN")
        .map(|v| v != "0")
        .unwrap_or(!(is_wslg && backend == "gtk"));
    if backend == "sdl" {
        if fullscreen {
            "sdl,show-cursor=off,full-screen=on".to_owned()
        } else {
            "sdl,show-cursor=off".to_owned()
        }
    } else {
        let mut opt = "gtk,show-menubar=off,zoom-to-fit=off,show-cursor=off".to_owned();
        if std::env::var("GUI_GRAB_ON_HOVER").as_deref() == Ok("1") {
            opt.push_str(",grab-on-hover=on");
        }
        if fullscreen {
            opt.push_str(",full-screen=on");
        }
        opt
    }
}

/// Spawn QEMU/OVMF with isolated `com1.log` (or `com1.sock`), `com2.gos1`, `qmp.sock`, `stderr.log`,
/// and `manifest.json`.
pub fn spawn_qemu(spec: &QemuLaunchSpec) -> io::Result<RunningQemu> {
    if !spec.ovmf_code.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Missing OVMF firmware at `{}`", spec.ovmf_code.display()),
        ));
    }
    fs::create_dir_all(&spec.bundle_dir)?;
    let esp_dir = stage_esp_dir(spec)?;
    let com1_path = spec.bundle_dir.join("com1.log");
    let com1_sock_path = spec
        .com1_interactive
        .then(|| spec.bundle_dir.join("com1.sock"));
    let com2_path = spec.bundle_dir.join("com2.gos1");
    let qmp_path = spec.bundle_dir.join("qmp.sock");
    let stderr_path = spec.bundle_dir.join("qemu-stderr.log");
    let _ = File::create(&com1_path)?;
    let _ = File::create(&com2_path)?;
    if let Some(sp) = &com1_sock_path {
        let _ = fs::remove_file(sp);
    }
    let _ = fs::remove_file(&qmp_path);

    let use_kvm = kvm_available(spec.force_tcg);

    let mut cmd = Command::new("qemu-system-x86_64");
    cmd.args(["-machine", "q35"]);
    if use_kvm {
        cmd.args(["-enable-kvm", "-cpu", "host"]);
    } else {
        cmd.args(["-cpu", "max"]);
    }
    if spec.smp > 1 {
        cmd.args(["-smp", &spec.smp.to_string()]);
    }
    cmd.args([
        "-m",
        &format!("{}M", spec.mem_mb.max(256)),
        "-no-reboot",
        "-drive",
        &format!(
            "if=pflash,format=raw,readonly=on,file={}",
            spec.ovmf_code.display()
        ),
    ]);

    if spec.boot_strict_ide {
        cmd.args([
            "-boot",
            "strict=on",
            "-drive",
            &format!(
                "if=none,id=esp0,format=raw,file=fat:rw:{}",
                esp_dir.display()
            ),
            "-device",
            "ide-hd,drive=esp0,bus=ide.0,bootindex=1",
        ]);
    } else {
        cmd.args([
            "-drive",
            &format!("format=raw,file=fat:rw:{}", esp_dir.display()),
        ]);
    }

    if spec.enable_iommu {
        cmd.args(["-device", "intel-iommu,caching-mode=on,intremap=off"]);
    }

    match &spec.display {
        DisplayBackend::Std => {
            cmd.args(["-vga", "std"]);
        }
        DisplayBackend::Bochs {
            width,
            height,
            vgamem_mb,
        } => {
            let mut dev = format!("bochs-display,xres={width},yres={height},edid=on");
            if let Some(mb) = vgamem_mb {
                dev.push_str(&format!(",vgamem={}", u64::from(*mb) * 1024 * 1024));
            }
            cmd.args(["-vga", "none", "-device", &dev]);
        }
        DisplayBackend::BochsPlusVirtioGpu { width, height } => {
            cmd.args([
                "-vga",
                "none",
                "-device",
                &format!("bochs-display,xres={width},yres={height},edid=on,vgamem=33554432"),
                "-device",
                "virtio-gpu-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
            ]);
        }
        DisplayBackend::VirtioVga {
            width,
            height,
            iommu,
        } => {
            let dev = if *iommu {
                format!(
                    "virtio-vga,xres={width},yres={height},edid=on,iommu_platform=on,disable-legacy=on,disable-modern=off"
                )
            } else {
                format!(
                    "virtio-vga,xres={width},yres={height},edid=on,disable-legacy=on,disable-modern=off"
                )
            };
            cmd.args(["-vga", "none", "-device", &dev]);
        }
    }

    match &spec.input {
        InputBackend::None => {}
        InputBackend::VirtioKbdMouse => {
            cmd.args([
                "-device",
                "virtio-keyboard-pci",
                "-device",
                "virtio-mouse-pci",
            ]);
        }
        InputBackend::VirtioKbdTablet { iommu } => {
            if *iommu {
                cmd.args([
                    "-device",
                    "virtio-keyboard-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
                    "-device",
                    "virtio-tablet-pci,iommu_platform=on,disable-legacy=on,disable-modern=off",
                ]);
            } else {
                cmd.args([
                    "-device",
                    "virtio-keyboard-pci,disable-legacy=on,disable-modern=off",
                    "-device",
                    "virtio-tablet-pci,disable-legacy=on,disable-modern=off",
                ]);
            }
        }
    }

    match &spec.disk {
        DiskBackend::None => {}
        DiskBackend::VirtioBlk { path, iommu } => {
            let disk = ensure_disk_image(path.as_deref(), &spec.bundle_dir.join("blk0.img"), 16)?;
            cmd.args([
                "-drive",
                &format!("if=none,id=d0,format=raw,file={}", disk.display()),
            ]);
            if *iommu {
                cmd.args([
                    "-device",
                    "virtio-blk-pci,drive=d0,iommu_platform=on,disable-legacy=on,disable-modern=off",
                ]);
            } else {
                cmd.args([
                    "-device",
                    "virtio-blk-pci,drive=d0,disable-legacy=on,disable-modern=off",
                ]);
            }
        }
        DiskBackend::Nvme { path, serial } => {
            let disk = ensure_disk_image(path.as_deref(), &spec.bundle_dir.join("nvme0.img"), 16)?;
            cmd.args([
                "-drive",
                &format!("if=none,id=nv0,format=raw,file={}", disk.display()),
                "-device",
                &format!("nvme,serial={serial},drive=nv0"),
            ]);
        }
    }

    cmd.args(["-device", "isa-debug-exit,iobase=0xf4,iosize=0x04"]);
    if let Some(sp) = &com1_sock_path {
        cmd.args(["-serial", &format!("unix:{},server,nowait", sp.display())]);
    } else {
        cmd.args([
            "-chardev",
            &format!("file,id=ser0,path={},logappend=off", com1_path.display()),
            "-serial",
            "chardev:ser0",
        ]);
    }
    cmd.args([
        "-chardev",
        &format!("file,id=ser1,path={},logappend=off", com2_path.display()),
        "-serial",
        "chardev:ser1",
        "-qmp",
        &format!("unix:{},server,nowait", qmp_path.display()),
    ]);

    if spec.gui {
        let disp = resolve_gui_display_opt();
        cmd.args(["-display", &disp]);
    } else {
        cmd.args(["-display", "none"]);
    }

    let stderr_file = File::create(&stderr_path)?;
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file));

    let manifest = format!(
        "{{\n  \"schema\": \"gateos-obs-run-v1\",\n  \"label\": \"{}\",\n  \"kvm\": {},\n  \"gui\": {},\n  \"smp\": {},\n  \"mem_mb\": {},\n  \"com1\": \"{}\",\n  \"com2\": \"{}\",\n  \"qmp\": \"{}\"\n}}\n",
        escape_json_str(&spec.run_label),
        use_kvm,
        spec.gui,
        spec.smp,
        spec.mem_mb,
        escape_json_str(&com1_path.to_string_lossy()),
        escape_json_str(&com2_path.to_string_lossy()),
        escape_json_str(&qmp_path.to_string_lossy()),
    );
    let mut mf = File::create(spec.bundle_dir.join("manifest.json"))?;
    mf.write_all(manifest.as_bytes())?;

    let child = cmd.spawn()?;
    Ok(RunningQemu {
        child,
        bundle_dir: spec.bundle_dir.clone(),
        esp_dir,
        com1_path,
        com1_sock_path,
        com2_path,
        qmp_path,
        stderr_path,
        kvm_enabled: use_kvm,
        detached: false,
    })
}

fn ensure_disk_image(
    existing: Option<&Path>,
    fallback: &Path,
    size_mb: u64,
) -> io::Result<PathBuf> {
    let target = existing.unwrap_or(fallback);
    if !target.is_file() {
        let f = File::create(target)?;
        f.set_len(size_mb * 1024 * 1024)?;
    }
    Ok(target.to_path_buf())
}

/// Poll `com1_path` until `needle` appears or `timeout` elapses.
pub fn wait_for_com1_marker(com1_path: &Path, needle: &str, timeout: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(raw) = fs::read(com1_path)
            && String::from_utf8_lossy(&raw).contains(needle)
        {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        thread::sleep(Duration::from_millis(60));
    }
}
