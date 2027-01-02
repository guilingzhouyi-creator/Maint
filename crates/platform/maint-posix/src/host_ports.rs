use crate::POSIX_PLATFORM_IDENTITY;
#[cfg(unix)]
use crate::proc_probes;
#[cfg(unix)]
use maint_core::error::MaintError;
use maint_core::error::Result;
use maint_core::{
    DaemonControlPort, EntropyPort, HostPathsPort, PlatformProfilePort, PortOutcome, PrivilegePort,
    ProcessSpawnPort, VolumeSpaceInfo,
};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixEntropyPort;

impl EntropyPort for PosixEntropyPort {
    fn fill_csprng_bytes(&self, out: &mut [u8]) -> bool {
        #[cfg(unix)]
        {
            use std::io::Read;
            if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
                return f.read_exact(out).is_ok();
            }
        }
        let _ = out;
        false
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixPrivilegePort;

impl PrivilegePort for PosixPrivilegePort {
    fn is_elevated(&self) -> bool {
        #[cfg(unix)]
        {
            if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
                for line in status.lines() {
                    if let Some(rest) = line.strip_prefix("Uid:") {
                        let euid = rest.split_whitespace().nth(1);
                        return euid == Some("0");
                    }
                }
            }
        }
        false
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixHostPathsPort;

const POSIX_PROTECTED_ROOTS: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib64",
    "/proc",
    "/root",
    "/sbin",
    "/sys",
    "/usr",
    "/var",
    "/System",
    "/Library",
    "/Applications",
];

impl HostPathsPort for PosixHostPathsPort {
    fn default_data_dir(&self) -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return PathBuf::from(xdg).join("maint");
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("maint");
        }
        PathBuf::from("/var/lib/maint")
    }

    fn resolve_anchor_table(&self) -> maint_core::HostAnchorTable {
        let u = self.user_dirs();
        let mut table = maint_core::HostAnchorTable::new();
        table.set(maint_core::SemanticAnchor::SystemRoot, PathBuf::from("/"));
        table.set(
            maint_core::SemanticAnchor::SystemData,
            PathBuf::from("/var/lib"),
        );
        table.set(
            maint_core::SemanticAnchor::SystemTemp,
            PathBuf::from("/tmp"),
        );
        table.set(maint_core::SemanticAnchor::UserHome, u.home);
        table.set(maint_core::SemanticAnchor::UserConfig, u.config_dir);
        table.set(maint_core::SemanticAnchor::UserData, u.data_dir);
        table.set(maint_core::SemanticAnchor::UserCache, u.cache_dir);
        table
    }

    fn protected_system_roots(&self) -> &'static [&'static str] {
        POSIX_PROTECTED_ROOTS
    }

    fn restrict_secret_permissions(&self, path: &Path) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(not(unix))]
        let _ = path;
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixDaemonControlPort;

impl DaemonControlPort for PosixDaemonControlPort {
    fn build_daemon_status_payload(&self, main_dir: &Path, out_dir: &Path) -> serde_json::Value {
        serde_json::json!({
            "ok": true,
            "platform": POSIX_PLATFORM_IDENTITY.id,
            "family": POSIX_PLATFORM_IDENTITY.family,
            "mainDir": main_dir.display().to_string(),
            "outDir": out_dir.display().to_string(),
            "sysDaemon": { "running": false, "pids": [] },
            "userDaemon": { "running": false, "pids": [] },
            "daemons": []
        })
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixProcessSpawnPort;

impl ProcessSpawnPort for PosixProcessSpawnPort {}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixFsVolumePort;

impl maint_core::FsVolumePort for PosixFsVolumePort {
    #[cfg(target_os = "linux")]
    fn sweep_staging(&self, dir: &Path, policy: &maint_core::sync::StageSweep) -> Option<usize> {
        Some(crate::staging::sweep(dir, policy))
    }
    #[cfg(unix)]
    fn prefetch_entry_metadata(&self) -> bool {
        true
    }
    #[cfg(unix)]
    fn entry_is_link(&self, _entry: &std::fs::DirEntry, meta: &std::fs::Metadata) -> bool {
        self.metadata_is_link(meta)
    }
    #[cfg(unix)]
    fn supports_cheap_file_links(&self) -> bool {
        true
    }
    #[cfg(unix)]
    fn cheap_file_links(
        &self,
        meta: &std::fs::Metadata,
    ) -> Option<maint_core::pal::cache::FileLinks> {
        use std::os::unix::fs::MetadataExt;
        Some(maint_core::pal::cache::FileLinks {
            key: maint_core::pal::cache::FileKey {
                volume: meta.dev(),
                index: meta.ino(),
            },
            count: meta.nlink(),
        })
    }
    #[cfg(unix)]
    fn file_links(
        &self,
        _path: &std::path::Path,
        meta: &std::fs::Metadata,
    ) -> Option<maint_core::pal::cache::FileLinks> {
        self.cheap_file_links(meta)
    }
    #[cfg(target_os = "linux")]
    fn directory_watch(
        &self,
        _root: &std::path::Path,
    ) -> Option<Box<dyn maint_core::pal::cache::DirectoryWatch>> {
        crate::cache::watch()
    }
    #[cfg(target_os = "linux")]
    fn file_activity(
        &self,
        budget: maint_core::pal::cache::ActivityBudget,
    ) -> Option<Box<dyn maint_core::pal::cache::FileActivity>> {
        crate::cache::activity(budget)
    }

    fn is_supported(&self) -> bool {
        cfg!(unix)
    }

    fn query_fixed_volumes(&self) -> PortOutcome<Vec<VolumeSpaceInfo>> {
        #[cfg(unix)]
        {
            let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
                return PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                    capability: "fs_volume.query_fixed_volumes",
                    platform_id: POSIX_PLATFORM_IDENTITY.id,
                    reason: "/proc/self/mountinfo not available on this host".to_owned(),
                });
            };
            let entries = proc_probes::parse_proc_mountinfo(&mountinfo);
            let mut out = Vec::with_capacity(entries.len());
            for entry in entries {
                if let Ok(st) = rustix::fs::statvfs(entry.mount_point.as_str()) {
                    let frsize = st.f_frsize as f64;
                    let total_bytes = (st.f_blocks as f64) * frsize;
                    let avail_bytes = (st.f_bavail as f64) * frsize;
                    if total_bytes <= 0.0 {
                        continue;
                    }
                    let gib = 1024.0 * 1024.0 * 1024.0;
                    let size_gb = total_bytes / gib;
                    let free_gb = avail_bytes / gib;
                    let free_pct = ((avail_bytes / total_bytes) * 100.0).clamp(0.0, 100.0);
                    let used_pct = (100.0 - free_pct).clamp(0.0, 100.0);
                    out.push(VolumeSpaceInfo {
                        drive: entry.mount_point,
                        fs: entry.fs_type,
                        size_gb,
                        free_gb,
                        free_pct,
                        used_pct,
                    });
                }
            }
            PortOutcome::Ok(out)
        }
        #[cfg(not(unix))]
        PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
            capability: "fs_volume.query_fixed_volumes",
            platform_id: POSIX_PLATFORM_IDENTITY.id,
            reason: "POSIX statvfs requires Unix host".to_owned(),
        })
    }

    fn query_drive_free_gb(&self, drive: &str) -> PortOutcome<f64> {
        #[cfg(unix)]
        {
            let target = if drive.trim().is_empty() {
                "/"
            } else {
                drive.trim()
            };
            if let Ok(st) = rustix::fs::statvfs(target) {
                let avail_bytes = (st.f_bavail as f64) * (st.f_frsize as f64);
                return PortOutcome::Ok(avail_bytes / (1024.0 * 1024.0 * 1024.0));
            }
            PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                capability: "fs_volume.query_drive_free_gb",
                platform_id: POSIX_PLATFORM_IDENTITY.id,
                reason: format!("statvfs failed for POSIX path `{target}`"),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = drive;
            PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                capability: "fs_volume.query_drive_free_gb",
                platform_id: POSIX_PLATFORM_IDENTITY.id,
                reason: "POSIX statvfs requires Unix host".to_owned(),
            })
        }
    }

    fn clear_readonly_attr(&self, path: &Path) -> maint_core::PortOutcome<bool> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let Ok(meta) = std::fs::symlink_metadata(path) else {
                return maint_core::PortOutcome::Ok(false);
            };
            let mode = meta.permissions().mode();
            if (mode & 0o200) != 0 {
                return maint_core::PortOutcome::Ok(false);
            }
            let next = std::fs::Permissions::from_mode(mode | 0o200);
            match std::fs::set_permissions(path, next) {
                Ok(()) => maint_core::PortOutcome::Ok(true),
                Err(source) => maint_core::PortOutcome::Err(MaintError::IoPath {
                    path: path.to_path_buf(),
                    source,
                }),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            maint_core::PortOutcome::Unsupported(maint_core::CapabilityUnavailable {
                capability: "fs_volume.clear_readonly_attr",
                platform_id: POSIX_PLATFORM_IDENTITY.id,
                reason: "POSIX chmod requires Unix host".to_owned(),
            })
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PosixPlatformProfilePort;

impl PlatformProfilePort for PosixPlatformProfilePort {
    fn target_bundle_triple(&self) -> &'static str {
        "linux-x64"
    }
}

/// Pure-Rust POSIX `/proc/self/status` + `/proc/self/fd` self-process resource probe.
#[must_use]
pub fn query_self_process_resources_posix() -> maint_core::platform_dto::SelfProcessResourceSnapshot
{
    let mut snap = maint_core::platform_dto::SelfProcessResourceSnapshot::default();
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            let parse_kb = |val: &str| -> u64 {
                val.split_whitespace()
                    .next()
                    .and_then(|n| n.parse::<u64>().ok())
                    .unwrap_or(0)
                    .saturating_mul(1024)
            };
            if let Some(rest) = line.strip_prefix("VmData:") {
                snap.private_bytes = parse_kb(rest);
            } else if let Some(rest) = line.strip_prefix("VmRSS:") {
                snap.working_set_bytes = parse_kb(rest);
            } else if let Some(rest) = line.strip_prefix("VmHWM:") {
                snap.peak_working_set_bytes = parse_kb(rest);
            }
        }
    }
    if let Ok(rd) = std::fs::read_dir("/proc/self/fd") {
        snap.handle_count = u32::try_from(rd.count()).unwrap_or(u32::MAX);
    }
    snap
}
