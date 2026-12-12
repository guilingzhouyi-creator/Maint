use maint_core::config::{Policy, WslCleanCfg, WslGovCfg};
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_win32::os_env::{decode_win_cli_bytes, hidden_command};
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WslCleanAction {
    pub id: String,
    pub target: String,
    pub freed_mb: f64,
    pub status: String,
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WslCleanReport {
    pub skipped: bool,
    pub skip_reason: String,
    pub distro: String,
    pub total_freed_mb: f64,
    pub actions: Vec<WslCleanAction>,
}

fn running_wsl_distros_set() -> Vec<String> {
    let Some((ok, stdout)) = maint_win32::os_env::run_command_capture_bounded(
        maint_core::config::catalog::EXE_WSL,
        &["--list", "--running", "--quiet"],
        None,
        Duration::from_secs(maint_core::config::catalog::DEFAULT_WSL_TZ_TIMEOUT_SEC),
    ) else {
        return Vec::new();
    };
    if !ok {
        return Vec::new();
    }
    crate::discovery::parse_wsl_distro_list(&stdout)
}

fn build_wsl_clean_script(cfg: &WslCleanCfg, gov: &WslGovCfg, dry_run: bool) -> String {
    let keep_vsc = cfg.keep_vsc_versions.max(1);
    let dry_flag = if dry_run { "1" } else { "0" };
    let clean_wt = if cfg.clean_merged_worktrees { "1" } else { "0" };
    let clean_oc = if cfg.clean_opencode_events { "1" } else { "0" };
    let sanitize_sh = |raw: &str| -> String {
        raw.trim()
            .chars()
            .filter(|&c| {
                c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '.' | '$' | '~' | '*')
            })
            .collect()
    };
    let default_branch = {
        let b = sanitize_sh(&gov.default_branch);
        if b.is_empty() {
            "main".to_owned()
        } else {
            b
        }
    };
    let oc_db_expr = gov
        .agent_db_probes
        .iter()
        .map(|s| sanitize_sh(s))
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "$HOME/.local/share/opencode/opencode.db".to_owned());
    let ws_roots_sh = if gov.workspace_roots.is_empty() {
        "\"$HOME/dev\"".to_owned()
    } else {
        gov.workspace_roots
            .iter()
            .map(|r| sanitize_sh(r))
            .filter(|r| !r.is_empty())
            .map(|r| format!("\"{}\"", r.trim_end_matches('/')))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let min_cache_bytes = maint_core::config::catalog::DEFAULT_WSL_CLEAN_MIN_BYTES;
    format!(
        r#"#!/bin/bash
set -u
DRY={dry_flag}
CLEAN_WT={clean_wt}
CLEAN_OC={clean_oc}
KEEP_VSC={keep_vsc}
DEF_BRANCH='{default_branch}'

dir_bytes() {{
  [ -e "$1" ] || {{ echo 0; return; }}
  du -sb "$1" 2>/dev/null | awk '{{print $1+0}}'
}}

# B3 safe user caches (no root/sudo, no active workspace deletion)
for d in "$HOME/.cache/pre-commit" "$HOME/.cache/go-build" "$HOME/.cache/pip" "$HOME/.cache/node-gyp" "$HOME/.npm/_npx"; do
  [ -d "$d" ] || continue
  b=$(dir_bytes "$d")
  if [ "$b" -gt {min_cache_bytes} ]; then
    if [ "$DRY" = "1" ]; then
      echo "ACT|B3|$d|$b|DRYRUN|safe cache candidate"
    else
      rm -rf "$d" 2>/dev/null || true
      after=$(dir_bytes "$d")
      echo "ACT|B3|$d|$((b - after))|CLEANED|cache pruned"
    fi
  fi
done

# B4 .codex/.tmp and .codex/cache (strictly preserving sessions/ & packages/)
for d in "$HOME/.codex/.tmp" "$HOME/.codex/cache"; do
  [ -d "$d" ] || continue
  b=$(dir_bytes "$d")
  if [ "$b" -gt 0 ]; then
    if [ "$DRY" = "1" ]; then
      echo "ACT|B4|$d|$b|DRYRUN|.codex scratch/cache"
    else
      rm -rf "$d"/* 2>/dev/null || true
      after=$(dir_bytes "$d")
      echo "ACT|B4|$d|$((b - after))|CLEANED|.codex scratch/cache pruned"
    fi
  fi
done

# A10_WSL old .vscode-server versions beyond keep_vsc_versions
for sub in "$HOME/.vscode-server/bin" "$HOME/.vscode-server/cli/servers"; do
  [ -d "$sub" ] || continue
  cnt=$(find "$sub" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l)
  if [ "$cnt" -gt "$KEEP_VSC" ]; then
    ls -1dt "$sub"/*/ 2>/dev/null | tail -n +$((KEEP_VSC + 1)) | while read -r old_d; do
      b=$(dir_bytes "$old_d")
      if [ "$DRY" = "1" ]; then
        echo "ACT|A10|$old_d|$b|DRYRUN|stale vscode-server"
      else
        rm -rf "$old_d" 2>/dev/null || true
        echo "ACT|A10|$old_d|$b|CLEANED|stale vscode-server pruned"
      fi
    done
  fi
done

# A5/B4 WSL agent sqlite event-only prune (never touch session/message/part per R6)
OC="{oc_db_expr}"
if [ "$CLEAN_OC" = "1" ] && [ -f "$OC" ] && ! pgrep -x opencode >/dev/null 2>&1; then
  out=$(OC_PATH="$OC" DRY_FLAG="$DRY" python3 - <<'PY' 2>/dev/null || true
import os, sqlite3
p = os.environ["OC_PATH"]
dry = os.environ["DRY_FLAG"] == "1"
b0 = os.path.getsize(p)
c = sqlite3.connect(p, timeout=5)
try:
    row = c.execute("SELECT COUNT(*) FROM event").fetchone()
    cnt = row[0] if row else 0
    if cnt > 0:
        if dry:
            print(f"DRY|{{b0}}|{{cnt}}")
        else:
            c.execute("DELETE FROM event")
            c.commit()
            c.execute("VACUUM")
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            b1 = os.path.getsize(p)
            print(f"OK|{{max(0, b0 - b1)}}|{{cnt}}")
except Exception:
    pass
finally:
    c.close()
PY
)
  if [ -n "$out" ]; then
    mode=$(echo "$out" | cut -d'|' -f1)
    freed=$(echo "$out" | cut -d'|' -f2)
    cnt=$(echo "$out" | cut -d'|' -f3)
    [ "$mode" = "DRY" ] && echo "ACT|B4|$OC|${{freed:-0}}|DRYRUN|opencode.db event=${{cnt:-0}}"
    [ "$mode" = "OK" ] && echo "ACT|B4|$OC|${{freed:-0}}|CLEANED|opencode.db event=${{cnt:-0}} pruned"
  fi
fi

# B1 merged+clean worktrees only (never remove dirty or unmerged worktrees)
if [ "$CLEAN_WT" = "1" ]; then
  for ws_root in {ws_roots_sh}; do
    [ -d "$ws_root" ] || continue
    for d in "$ws_root"/*/; do
      [ -f "${{d}}.git" ] || continue
      cd "$d" || continue
      dirty=$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')
      [ "${{dirty:-1}}" -eq 0 ] || continue
      merged=no
      if git rev-parse --verify "origin/$DEF_BRANCH" >/dev/null 2>&1; then
        git merge-base --is-ancestor HEAD "origin/$DEF_BRANCH" 2>/dev/null && merged=yes
      elif git rev-parse --verify "$DEF_BRANCH" >/dev/null 2>&1; then
        git merge-base --is-ancestor HEAD "$DEF_BRANCH" 2>/dev/null && merged=yes
      fi
      [ "$merged" = "yes" ] || continue
      common=$(git rev-parse --git-common-dir 2>/dev/null || echo "")
      main_repo=$(cd "$(dirname "$common")" 2>/dev/null && pwd || echo "")
      [ -n "$main_repo" ] || continue
      b=$(dir_bytes "$d")
      if [ "$DRY" = "1" ]; then
        echo "ACT|B1|$d|$b|DRYRUN|clean merged worktree"
      else
        git -C "$main_repo" worktree remove "$d" 2>/dev/null && git -C "$main_repo" worktree prune >/dev/null 2>&1 && \
          echo "ACT|B1|$d|$b|CLEANED|merged worktree removed"
      fi
    done
  done
fi
"#
    )
}

#[must_use]
pub fn parse_wsl_clean_stdout(distro: &str, stdout: &str) -> WslCleanReport {
    let mut rep = WslCleanReport {
        distro: distro.to_owned(),
        ..Default::default()
    };
    for line in stdout.lines() {
        let Some(rest) = line.trim().strip_prefix("ACT|") else {
            continue;
        };
        let mut it = rest.splitn(5, '|');
        let (Some(id), Some(target), Some(bytes_s), Some(status), Some(note)) =
            (it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        let freed_bytes = bytes_s.parse::<u64>().unwrap_or(0);
        let freed_mb = round_n(freed_bytes as f64 / 1_048_576.0, 2);
        if status == "CLEANED" {
            rep.total_freed_mb = round_n(rep.total_freed_mb + freed_mb, 2);
        }
        rep.actions.push(WslCleanAction {
            id: id.to_owned(),
            target: target.to_owned(),
            freed_mb,
            status: status.to_owned(),
            note: note.to_owned(),
        });
    }
    rep
}

fn run_wsl_safe_clean_single(
    policy: &Policy,
    out_dir: &Path,
    distro: &str,
    dry_run: bool,
) -> Result<WslCleanReport> {
    let script_dir = maint_core::OutPaths::new(out_dir).tmp_dir();
    fs::create_dir_all(&script_dir)?;
    let script_path = script_dir.join(format!("wsl-clean-{}.sh", std::process::id()));
    let body = build_wsl_clean_script(&policy.wsl_clean, &policy.wsl_governor, dry_run);
    fs::write(&script_path, body.as_bytes())?;

    let wsl_path = script_path.to_string_lossy().replace('\\', "/");
    let mnt_path = if wsl_path.len() >= 2 && wsl_path.as_bytes()[1] == b':' {
        let drv = wsl_path[..1].to_ascii_lowercase();
        format!("/mnt/{drv}{}", &wsl_path[2..])
    } else {
        wsl_path
    };

    let mut cmd = hidden_command(maint_core::config::catalog::EXE_WSL);
    cmd.env("WSL_UTF8", "1").args([
        "-d",
        distro,
        "--",
        "bash",
        "-c",
        &format!("tr -d '\\r' < '{mnt_path}' | bash"),
    ]);

    let started = Instant::now();
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&script_path);
            return Ok(WslCleanReport {
                skipped: true,
                skip_reason: format!("wsl_spawn_failed: {e}"),
                distro: distro.to_owned(),
                ..Default::default()
            });
        }
    };
    let timeout_sec = maint_core::config::catalog::DEFAULT_WSL_CLEAN_TIMEOUT_SEC;
    let timeout = Duration::from_secs(timeout_sec);
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_file(&script_path);
                return Ok(WslCleanReport {
                    skipped: true,
                    skip_reason: format!("wsl_clean_timeout_{timeout_sec}s"),
                    distro: distro.to_owned(),
                    ..Default::default()
                });
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(60)),
        }
    }
    let out = child.wait_with_output();
    let _ = fs::remove_file(&script_path);
    match out {
        Ok(o) => Ok(parse_wsl_clean_stdout(
            distro,
            &decode_win_cli_bytes(&o.stdout),
        )),
        Err(e) => Ok(WslCleanReport {
            skipped: true,
            skip_reason: format!("wsl_output_err: {e}"),
            distro: distro.to_owned(),
            ..Default::default()
        }),
    }
}

/// Run bounded opt-in T1-safe WSL cleanup (`B3/B4/A10/merged B1`) across target/all WSL distributions without violating `CON-WSL-01`.
pub fn run_wsl_safe_clean(
    policy: &Policy,
    out_dir: &Path,
    dry_run: bool,
    only_if_running: bool,
) -> Result<WslCleanReport> {
    let configured = policy.wsl_governor.distro.trim();
    let candidates: Vec<String> =
        if configured.is_empty() || configured.eq_ignore_ascii_case("auto") {
            crate::discovery::discover_wsl_distros()
        } else {
            vec![configured.to_owned()]
        };
    if candidates.is_empty() {
        return Ok(WslCleanReport {
            skipped: true,
            skip_reason: "no_wsl_distro_installed".to_owned(),
            ..Default::default()
        });
    }
    let targets: Vec<String> = if only_if_running {
        let running = running_wsl_distros_set();
        let active: Vec<String> = candidates
            .iter()
            .filter(|d| running.iter().any(|r| r.eq_ignore_ascii_case(d)))
            .cloned()
            .collect();
        if active.is_empty() {
            return Ok(WslCleanReport {
                skipped: true,
                skip_reason: "wsl_stopped_con_wsl_01".to_owned(),
                distro: candidates[0].clone(),
                ..Default::default()
            });
        }
        active
    } else {
        candidates
    };

    let mut agg = WslCleanReport {
        distro: targets.join(","),
        ..Default::default()
    };
    for d in &targets {
        let sub = run_wsl_safe_clean_single(policy, out_dir, d, dry_run)?;
        agg.total_freed_mb = round_n(agg.total_freed_mb + sub.total_freed_mb, 2);
        agg.actions.extend(sub.actions);
    }
    Ok(agg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_wsl_clean_stdout_collects_actions_and_freed_totals() {
        let sample = "\
ACT|B3|/home/u/.cache/pip|10485760|CLEANED|cache pruned
ACT|A10|/home/u/.vscode-server/bin/old|20971520|DRYRUN|stale vscode-server
";
        let rep = parse_wsl_clean_stdout("Ubuntu", sample);
        assert_eq!(rep.distro, "Ubuntu");
        assert_eq!(rep.actions.len(), 2);
        assert!((rep.total_freed_mb - 10.0).abs() < 0.01);
        assert_eq!(rep.actions[1].status, "DRYRUN");
    }
}
