//! Adaptive quarantine volume routing state machine (`P1 same-vol -> P2 configured -> P3 largest/sys -> P4 fail-closed`)
//! and crash-safe pre-delete rollback checkpointing.

use super::placement_roots::{is_equal_or_within, paths_equal_norm, verify_owner_marker_matches};
use maint_core::OutPaths;
use maint_core::config::catalog::{DIR_MAINT_QUARANTINE_HIDDEN, FILE_QUARANTINE_OWNER_JSON};
use maint_core::config::{Policy, QuarantinePlacementMode, expand_env_vars};
use maint_core::error::{MaintError, Result};
use maint_win32::filesystem_ntfs::{
    FixedVolumeCandidate, probe_dir_writable, query_fixed_volume_candidates, query_volume_key_upper,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementMode {
    SameVolumeAtomic,
    ConfiguredCrossVolume,
    SystemDefault,
    LargestFreeVolume,
    LegacyOutDir,
}

impl PlacementMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SameVolumeAtomic => "same_volume_atomic",
            Self::ConfiguredCrossVolume => "configured_cross_volume",
            Self::SystemDefault => "system_default",
            Self::LargestFreeVolume => "largest_free_volume",
            Self::LegacyOutDir => "legacy_out_dir",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PlacementDiagnostic {
    pub volume: String,
    pub root: String,
    pub free_bytes: u64,
    pub required_bytes: u64,
    pub skip_reason: String,
}

#[derive(Debug, Clone)]
pub struct PlacementDecision {
    pub mode: PlacementMode,
    pub container_root: PathBuf,
    pub plan_dir: PathBuf,
    pub volume_id: String,
    pub diagnostics: Vec<PlacementDiagnostic>,
}

pub trait VolumeProbePort {
    fn fixed_volumes(&self) -> Vec<FixedVolumeCandidate>;
    fn volume_key_for_path(&self, path: &Path) -> Option<String>;
    fn ensure_writable(&self, dir: &Path) -> std::io::Result<()>;
    fn is_reparse(&self, path: &Path) -> bool;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct HostVolumeProbe;

impl VolumeProbePort for HostVolumeProbe {
    fn fixed_volumes(&self) -> Vec<FixedVolumeCandidate> {
        query_fixed_volume_candidates()
    }
    fn volume_key_for_path(&self, path: &Path) -> Option<String> {
        query_volume_key_upper(path)
    }
    fn ensure_writable(&self, dir: &Path) -> std::io::Result<()> {
        probe_dir_writable(dir)
    }
    fn is_reparse(&self, path: &Path) -> bool {
        fs::symlink_metadata(path).is_ok_and(|m| maint_win32::metadata_is_reparse_or_symlink(&m))
    }
}

pub struct PlacementRequest<'a> {
    pub main_dir: &'a Path,
    pub out_dir: &'a Path,
    pub plan_id: &'a str,
    pub target_path: &'a Path,
    pub estimated_bytes: u64,
    pub allow_same_volume: bool,
}

fn required_cross_vol_bytes(policy: &Policy, estimated_bytes: u64) -> u64 {
    let factor = policy.clean_behavior.resolved_copy_safety_factor();
    let scaled = (estimated_bytes as f64 * factor).ceil();
    let scaled_u64 = if scaled.is_finite() && scaled >= 0.0 {
        scaled as u64
    } else {
        estimated_bytes
    };
    scaled_u64.saturating_add(policy.clean_behavior.resolved_cross_vol_headroom_bytes())
}

fn validate_container(
    container: &Path,
    target_path: &Path,
    policy: &Policy,
    probe: &dyn VolumeProbePort,
    is_default: bool,
    main_dir: &Path,
) -> std::result::Result<(), String> {
    if is_equal_or_within(container, target_path) {
        return Err("inside_or_equal_target".to_owned());
    }
    if !is_default && policy.is_protected_path(container) {
        return Err("protected_prefix".to_owned());
    }
    if container.exists() && probe.is_reparse(container) {
        return Err("reparse_point".to_owned());
    }
    if !is_default
        && container.join(FILE_QUARANTINE_OWNER_JSON).exists()
        && !verify_owner_marker_matches(container, main_dir)
    {
        return Err("owner_mismatch".to_owned());
    }
    probe
        .ensure_writable(container)
        .map_err(|e| format!("not_writable:{e}"))
}

fn push_diag(
    diags: &mut Vec<PlacementDiagnostic>,
    volume: &str,
    root: &Path,
    free_bytes: u64,
    required_bytes: u64,
    skip_reason: impl Into<String>,
) {
    diags.push(PlacementDiagnostic {
        volume: volume.to_owned(),
        root: root.display().to_string(),
        free_bytes,
        required_bytes,
        skip_reason: skip_reason.into(),
    });
}

struct EvalCtx<'a> {
    req: &'a PlacementRequest<'a>,
    policy: &'a Policy,
    probe: &'a dyn VolumeProbePort,
    default_container: &'a Path,
}

fn try_candidate(
    ctx: &EvalCtx<'_>,
    mode: PlacementMode,
    vinfo: &FixedVolumeCandidate,
    container: PathBuf,
    req_bytes: u64,
    diags: &mut Vec<PlacementDiagnostic>,
) -> Option<PlacementDecision> {
    if vinfo.is_read_only || vinfo.available_bytes < req_bytes {
        let reason = if vinfo.is_read_only {
            "read_only_volume"
        } else if mode == PlacementMode::SameVolumeAtomic {
            "insufficient_same_vol_meta_headroom"
        } else {
            "insufficient_space"
        };
        push_diag(
            diags,
            &vinfo.drive_prefix,
            &container,
            vinfo.available_bytes,
            req_bytes,
            reason,
        );
        return None;
    }
    let is_def = paths_equal_norm(&container, ctx.default_container);
    match validate_container(
        &container,
        ctx.req.target_path,
        ctx.policy,
        ctx.probe,
        is_def,
        ctx.req.main_dir,
    ) {
        Ok(()) => Some(PlacementDecision {
            mode,
            plan_dir: container.join(ctx.req.plan_id),
            container_root: container,
            volume_id: vinfo.drive_prefix.clone(),
            diagnostics: std::mem::take(diags),
        }),
        Err(reason) => {
            push_diag(
                diags,
                &vinfo.drive_prefix,
                &container,
                vinfo.available_bytes,
                req_bytes,
                reason,
            );
            None
        }
    }
}

/// Deterministic P1 -> P2 -> P3 -> P4(Fail-Closed) quarantine placement state machine.
pub fn select_quarantine_placement(
    req: &PlacementRequest<'_>,
    policy: &Policy,
    probe: &dyn VolumeProbePort,
) -> Result<PlacementDecision> {
    let mut diags = Vec::new();
    let vols = probe.fixed_volumes();
    let default_container = OutPaths::new(req.out_dir).quarantine_dir();
    let default_vol = probe
        .volume_key_for_path(req.out_dir)
        .unwrap_or_else(|| policy.resolved_system_drive().to_ascii_uppercase());
    let sys_vol = policy.resolved_system_drive().to_ascii_uppercase();
    let cross_req = required_cross_vol_bytes(policy, req.estimated_bytes);
    let meta_req = policy
        .clean_behavior
        .resolved_same_vol_meta_headroom_bytes();
    let ctx = EvalCtx {
        req,
        policy,
        probe,
        default_container: &default_container,
    };

    if policy.clean_behavior.quarantine_placement == QuarantinePlacementMode::LegacyOutDir {
        let avail = vols
            .iter()
            .find(|v| v.drive_prefix.eq_ignore_ascii_case(&default_vol))
            .map_or(0, |v| v.available_bytes);
        if !vols.is_empty() && avail < cross_req {
            push_diag(
                &mut diags,
                &default_vol,
                &default_container,
                avail,
                cross_req,
                "insufficient_space",
            );
            return Err(fail_closed_err(&diags));
        }
        return match validate_container(
            &default_container,
            req.target_path,
            policy,
            probe,
            true,
            req.main_dir,
        ) {
            Ok(()) => Ok(PlacementDecision {
                mode: PlacementMode::LegacyOutDir,
                plan_dir: default_container.join(req.plan_id),
                container_root: default_container,
                volume_id: default_vol,
                diagnostics: diags,
            }),
            Err(r) => {
                push_diag(
                    &mut diags,
                    &default_vol,
                    &default_container,
                    avail,
                    cross_req,
                    r,
                );
                Err(fail_closed_err(&diags))
            }
        };
    }

    // P1: Same-volume atomic rename.
    if req.allow_same_volume
        && let Some(src_vol) = probe.volume_key_for_path(req.target_path)
        && let Some(vinfo) = vols
            .iter()
            .find(|v| v.drive_prefix.eq_ignore_ascii_case(&src_vol))
    {
        let container = if src_vol.eq_ignore_ascii_case(&default_vol) {
            default_container.clone()
        } else {
            PathBuf::from(&vinfo.drive_root).join(DIR_MAINT_QUARANTINE_HIDDEN)
        };
        if let Some(d) = try_candidate(
            &ctx,
            PlacementMode::SameVolumeAtomic,
            vinfo,
            container,
            meta_req,
            &mut diags,
        ) {
            return Ok(d);
        }
    }

    // P2: Configured cross-volume fallback roots in declaration order.
    for raw in &policy.clean_behavior.quarantine_fallback_roots {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let container = PathBuf::from(expand_env_vars(trimmed));
        let Some(vkey) = probe.volume_key_for_path(&container) else {
            push_diag(&mut diags, "", &container, 0, cross_req, "unknown_volume");
            continue;
        };
        let Some(vinfo) = vols
            .iter()
            .find(|v| v.drive_prefix.eq_ignore_ascii_case(&vkey))
        else {
            push_diag(
                &mut diags,
                &vkey,
                &container,
                0,
                cross_req,
                "not_fixed_local_volume",
            );
            continue;
        };
        if let Some(d) = try_candidate(
            &ctx,
            PlacementMode::ConfiguredCrossVolume,
            vinfo,
            container,
            cross_req,
            &mut diags,
        ) {
            return Ok(d);
        }
    }

    // P3: Adaptive largest-free fixed local volume descending (system volume preferred on tie).
    let mut ranked: Vec<&FixedVolumeCandidate> = vols.iter().collect();
    ranked.sort_by(|a, b| {
        b.available_bytes
            .cmp(&a.available_bytes)
            .then_with(|| {
                let a_sys = a.drive_prefix.eq_ignore_ascii_case(&sys_vol)
                    || a.drive_prefix.eq_ignore_ascii_case(&default_vol);
                let b_sys = b.drive_prefix.eq_ignore_ascii_case(&sys_vol)
                    || b.drive_prefix.eq_ignore_ascii_case(&default_vol);
                b_sys.cmp(&a_sys)
            })
            .then_with(|| a.drive_prefix.cmp(&b.drive_prefix))
    });
    let mut seen = BTreeSet::new();
    for vinfo in ranked {
        if !seen.insert(vinfo.drive_prefix.clone()) {
            continue;
        }
        let is_sys = vinfo.drive_prefix.eq_ignore_ascii_case(&sys_vol)
            || vinfo.drive_prefix.eq_ignore_ascii_case(&default_vol);
        let container = if vinfo.drive_prefix.eq_ignore_ascii_case(&default_vol) {
            default_container.clone()
        } else {
            PathBuf::from(&vinfo.drive_root).join(DIR_MAINT_QUARANTINE_HIDDEN)
        };
        let mode = if is_sys {
            PlacementMode::SystemDefault
        } else {
            PlacementMode::LargestFreeVolume
        };
        if let Some(d) = try_candidate(&ctx, mode, vinfo, container, cross_req, &mut diags) {
            return Ok(d);
        }
    }

    Err(fail_closed_err(&diags))
}

fn fail_closed_err(diags: &[PlacementDiagnostic]) -> MaintError {
    let summary = serde_json::to_string(diags).unwrap_or_else(|_| "[]".to_owned());
    MaintError::InvalidConfig(format!(
        "quarantine placement fail-closed: no writable volume with required headroom; diagnostics={summary}"
    ))
}
