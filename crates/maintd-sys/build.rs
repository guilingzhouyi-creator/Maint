use std::path::{Path, PathBuf};
use std::process::Command;

fn find_windres() -> Option<PathBuf> {
    let fixed = Path::new(r"C:\Program Files\mingw64\bin\windres.exe");
    if fixed.is_file() {
        return Some(fixed.to_path_buf());
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join("windres.exe");
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn main() {
    println!("cargo:rerun-if-env-changed=PROFILE");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu") {
        return;
    }
    let Some(windres) = find_windres() else {
        return;
    };
    let Some(out_dir) = std::env::var_os("OUT_DIR").map(PathBuf::from) else {
        return;
    };

    // Only embed requireAdministrator in release builds so `cargo test -p maintd-sys` works in Medium IL.
    let level = if std::env::var("PROFILE").as_deref() == Ok("release") {
        "requireAdministrator"
    } else {
        "asInvoker"
    };
    let manifest_tpl = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="__LEVEL__" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
</assembly>
"#;
    let manifest = manifest_tpl.replace("__LEVEL__", level);

    if std::fs::write(out_dir.join("app.manifest"), manifest).is_err() {
        return;
    }
    if std::fs::write(out_dir.join("app.rc"), "1 24 \"app.manifest\"\n").is_err() {
        return;
    }
    let status = Command::new(&windres)
        .current_dir(&out_dir)
        .args([
            "--target=pe-x86-64",
            "-O",
            "coff",
            "-i",
            "app.rc",
            "-o",
            "app_res.o",
        ])
        .status();
    if status.is_ok_and(|s| s.success()) {
        println!(
            "cargo:rustc-link-arg-bins={}",
            out_dir.join("app_res.o").display()
        );
    }
}
