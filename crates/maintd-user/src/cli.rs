use maint_core::config::catalog::BIN_MAINT_EXE;
#[cfg(feature = "testing")]
use maint_win32::network_win::{tcp_connect_probe, test_socks5_upstream};
#[cfg(feature = "testing")]
use maint_win32::sync::NamedMutex;
#[cfg(feature = "testing")]
use maint_win32::tz_lookup::query_current_windows_tz;
#[cfg(feature = "testing")]
use serde::Serialize;
#[cfg(feature = "testing")]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;

#[derive(Debug, Default)]
pub(crate) struct Args {
    #[cfg(feature = "testing")]
    pub self_test: bool,
    pub once: bool,
    pub dry_run: bool,
    pub skip_governor: bool,
    pub root_dir: Option<PathBuf>,
    pub main_dir: Option<PathBuf>,
    /// Execute sibling `maint.exe` completely windowless (`CREATE_NO_WINDOW`) for Scheduled Tasks.
    pub bg_exec: bool,
    pub bg_args: Vec<String>,
}

impl Args {
    pub fn try_parse_from<I, T>(iter: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = T>,
        T: Into<String>,
    {
        let mut out = Self::default();
        let mut it = iter.into_iter().map(Into::into);
        let _prog = it.next();
        while let Some(arg) = it.next() {
            if out.bg_exec {
                out.bg_args.push(arg);
                continue;
            }
            match arg.as_str() {
                #[cfg(feature = "testing")]
                "--self-test" => out.self_test = true,
                "--once" => out.once = true,
                "--dry-run" => out.dry_run = true,
                "--skip-governor" => out.skip_governor = true,
                "--bg-exec" => out.bg_exec = true,
                "--root-dir" => {
                    let v = it
                        .next()
                        .ok_or_else(|| "missing --root-dir value".to_owned())?;
                    out.root_dir = Some(PathBuf::from(v));
                }
                "--home" => {
                    let v = it.next().ok_or_else(|| format!("missing {arg} value"))?;
                    out.main_dir = Some(PathBuf::from(v));
                }
                "-V" | "--version" => {
                    return Err(format!("maintd-user {}", env!("CARGO_PKG_VERSION")));
                }
                "-h" | "--help" => {
                    return Err("maintd-user [--once] [--dry-run] [--skip-governor] [--root-dir PATH] [--home PATH] [--bg-exec ...]".to_owned());
                }
                other => return Err(format!("unknown flag: {other}")),
            }
        }
        Ok(out)
    }

    pub fn parse_cli() -> Self {
        let raw: Vec<String> = std::env::args().collect();
        match Self::try_parse_from(raw.iter().cloned()) {
            Ok(a) => a,
            Err(msg) => {
                if raw
                    .iter()
                    .any(|a| matches!(a.as_str(), "-V" | "--version" | "-h" | "--help"))
                {
                    println!("{msg}");
                    std::process::exit(0);
                }
                eprintln!("{msg}");
                std::process::exit(2);
            }
        }
    }
}

#[cfg(feature = "testing")]
#[derive(Debug, Serialize)]
pub(crate) struct UserSelfTest {
    pub ok: bool,
    pub proxy_upstream: bool,
    pub bridge_port_open: bool,
    pub current_tz: String,
    pub supervisor_alive: bool,
}

#[cfg(feature = "testing")]
pub(crate) fn run_testing_self_test(upstream_port: u16, bridge_port: u16, sup_mutex_name: &str) {
    let out = UserSelfTest {
        ok: true,
        proxy_upstream: upstream_port > 0 && test_socks5_upstream("127.0.0.1", upstream_port, 400),
        bridge_port_open: bridge_port > 0 && tcp_connect_probe("127.0.0.1", bridge_port, 400).0,
        current_tz: query_current_windows_tz(),
        supervisor_alive: NamedMutex::is_existing(sup_mutex_name),
    };
    if let Ok(js) = serde_json::to_string(&out) {
        let mut line = js;
        line.push('\n');
        let _ = std::io::stdout().write_all(line.as_bytes());
    }
}

pub(crate) fn run_windowless_maint_exec(
    exe_p: Option<&Path>,
    main_dir: &Path,
    bg_args: &[String],
) -> i32 {
    if bg_args.is_empty() {
        return 30;
    }
    let Some(maint_exe) = exe_p
        .and_then(Path::parent)
        .map(|d| d.join(BIN_MAINT_EXE))
        .filter(|p| p.is_file())
    else {
        return 1;
    };
    let has_home_flag = bg_args
        .iter()
        .any(|a| a == "--home" || a.starts_with("--home="));
    let mut cmd = maint_win32::hidden_command(&maint_exe);
    if !has_home_flag {
        cmd.arg("--home").arg(main_dir);
    }
    cmd.args(bg_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    match cmd.status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn args_parse_covers_flags_help_version_and_bg_exec() {
        let parsed = Args::try_parse_from([
            "maintd-user.exe",
            "--once",
            "--dry-run",
            "--skip-governor",
            "--home",
            r"C:\Maint",
            "--root-dir",
            r"C:\Root",
            "--bg-exec",
            "audit",
            "--scope",
            "Quick",
        ]);
        assert!(parsed.is_ok());
        if let Ok(a) = parsed {
            assert!(a.once);
            assert!(a.dry_run);
            assert!(a.skip_governor);
            assert_eq!(a.main_dir.as_deref(), Some(Path::new(r"C:\Maint")));
            assert_eq!(a.root_dir.as_deref(), Some(Path::new(r"C:\Root")));
            assert!(a.bg_exec);
            assert_eq!(a.bg_args, vec!["audit", "--scope", "Quick"]);
        }

        assert!(Args::try_parse_from(["maintd-user.exe", "-V"])
            .err()
            .is_some_and(|e| e.contains("maintd-user")));
        assert!(Args::try_parse_from(["maintd-user.exe", "--help"])
            .err()
            .is_some_and(|e| e.contains("--bg-exec")));
        assert!(Args::try_parse_from(["maintd-user.exe", "--home"]).is_err());
        assert!(Args::try_parse_from(["maintd-user.exe", "--bogus"]).is_err());
    }

    #[test]
    fn run_windowless_maint_exec_rejects_empty_and_missing_exe() {
        let missing = Path::new(r"Z:\nonexistent-dir\maintd-user.exe");
        assert_eq!(
            run_windowless_maint_exec(Some(missing), Path::new("."), &[]),
            30
        );
        assert_eq!(
            run_windowless_maint_exec(Some(missing), Path::new("."), &["status".to_owned()]),
            1
        );
    }
}
