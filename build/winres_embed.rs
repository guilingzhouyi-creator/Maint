use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn parse_ver_parts(raw: &str) -> (u64, u64, u64) {
    let core = raw.split(['-', '+']).next().unwrap_or(raw);
    let mut it = core.split('.');
    let maj = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let min = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    let pat = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
    (maj, min, pat)
}

fn sat_u16(v: u64) -> u16 {
    u16::try_from(v).unwrap_or(u16::MAX)
}

fn escape_rc_str(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\"\"")
}

fn find_tool(candidates: &[&str], fixed_fallbacks: &[&str]) -> Option<PathBuf> {
    if let Some(paths) = env::var_os("PATH") {
        let dirs: Vec<PathBuf> = env::split_paths(&paths).collect();
        for name in candidates {
            for dir in &dirs {
                let cand = dir.join(name);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
    }
    for fixed in fixed_fallbacks {
        let p = Path::new(fixed);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

fn try_compile_gnu(out_dir: &Path) -> bool {
    let candidates = [
        "x86_64-w64-mingw32-windres.exe",
        "windres.exe",
        "x86_64-w64-mingw32-windres",
        "windres",
    ];
    let mut fallbacks: Vec<String> = Vec::new();
    if let Ok(prefix) = env::var("MINGW_PREFIX") {
        let p = PathBuf::from(prefix).join("bin");
        fallbacks.extend(
            candidates
                .iter()
                .map(|name| p.join(name).display().to_string()),
        );
    }
    fallbacks.push(r"C:\Program Files\mingw64\bin\windres.exe".to_owned());
    let fallback_refs: Vec<&str> = fallbacks.iter().map(String::as_str).collect();
    let Some(windres) = find_tool(&candidates, &fallback_refs) else {
        return false;
    };
    let target_flag = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86") => "--target=pe-i386",
        Ok("aarch64") => "--target=pe-aarch64",
        _ => "--target=pe-x86-64",
    };
    let obj_path = out_dir.join("app_res.o");
    let status = Command::new(&windres)
        .current_dir(out_dir)
        .args([target_flag, "-O", "coff", "-i", "app.rc", "-o", "app_res.o"])
        .status();
    if status.is_ok_and(|s| s.success()) && obj_path.is_file() {
        println!("cargo:rustc-link-arg-bins={}", obj_path.display());
        true
    } else {
        false
    }
}

fn try_compile_msvc(out_dir: &Path) -> bool {
    let Some(rc_tool) = find_tool(&["rc.exe", "llvm-rc.exe"], &[]) else {
        return false;
    };
    let res_path = out_dir.join("app_res.res");
    let status = Command::new(&rc_tool)
        .current_dir(out_dir)
        .args(["/fo", "app_res.res", "app.rc"])
        .status();
    if status.is_ok_and(|s| s.success()) && res_path.is_file() {
        println!("cargo:rustc-link-arg-bins={}", res_path.display());
        true
    } else {
        false
    }
}

pub fn emit(original_filename: &str, file_description: &str, require_admin_in_release: bool) {
    println!("cargo:rerun-if-env-changed=PROFILE");
    println!("cargo:rerun-if-env-changed=CARGO_PKG_VERSION");
    println!("cargo:rerun-if-env-changed=MAINT_SKIP_WINRES");
    println!("cargo:rerun-if-changed=../../../build/winres_embed.rs");

    if env::var("CARGO_CFG_TARGET_OS").ok().as_deref() != Some("windows") {
        return;
    }
    if env::var("MAINT_SKIP_WINRES").ok().as_deref() == Some("1") {
        return;
    }

    let Ok(out_dir_str) = env::var("OUT_DIR") else {
        return;
    };
    let out_dir = PathBuf::from(out_dir_str);

    // Only embed requireAdministrator in release builds so `cargo test -p maintd-sys` works in Medium IL.
    let level = if require_admin_in_release && env::var("PROFILE").as_deref() == Ok("release") {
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
    if fs::write(out_dir.join("app.manifest"), manifest).is_err() {
        return;
    }

    let ver_str = env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_owned());
    let (maj, min, pat) = parse_ver_parts(&ver_str);
    let (maj16, min16, pat16) = (sat_u16(maj), sat_u16(min), sat_u16(pat));

    let desc_esc = escape_rc_str(file_description);
    let ver_esc = escape_rc_str(&ver_str);
    let orig_esc = escape_rc_str(original_filename);

    let company_esc = escape_rc_str(
        &env::var("MAINT_COMPANY_NAME").unwrap_or_else(|_| "Maint Project".to_owned()),
    );
    let rc_content = format!(
        "#pragma code_page(65001)\r\n\
         \r\n\
         1 24 \"app.manifest\"\r\n\
         \r\n\
         1 VERSIONINFO\r\n\
         FILEVERSION {maj16},{min16},{pat16},0\r\n\
         PRODUCTVERSION {maj16},{min16},{pat16},0\r\n\
         FILEFLAGSMASK 0x3fL\r\n\
         FILEFLAGS 0x0L\r\n\
         FILEOS 0x40004L\r\n\
         FILETYPE 0x1L\r\n\
         FILESUBTYPE 0x0L\r\n\
         BEGIN\r\n\
             BLOCK \"StringFileInfo\"\r\n\
             BEGIN\r\n\
                 BLOCK \"040904b0\"\r\n\
                 BEGIN\r\n\
                     VALUE \"CompanyName\", \"{company_esc}\\0\"\r\n\
                     VALUE \"FileDescription\", \"{desc_esc}\\0\"\r\n\
                     VALUE \"FileVersion\", \"{ver_esc}\\0\"\r\n\
                     VALUE \"InternalName\", \"{orig_esc}\\0\"\r\n\
                     VALUE \"OriginalFilename\", \"{orig_esc}\\0\"\r\n\
                     VALUE \"ProductName\", \"Maint\\0\"\r\n\
                     VALUE \"ProductVersion\", \"{ver_esc}\\0\"\r\n\
                 END\r\n\
             END\r\n\
             BLOCK \"VarFileInfo\"\r\n\
             BEGIN\r\n\
                 VALUE \"Translation\", 0x409, 1200\r\n\
             END\r\n\
         END\r\n"
    );

    if fs::write(out_dir.join("app.rc"), rc_content).is_err() {
        return;
    }

    let env_name = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if env_name == "msvc" {
        // Align MSVC default bin stack reserve (1 MiB) with MinGW/std::thread (2 MiB) so
        // unoptimized debug test runs of CLI binaries never overflow on config structs.
        println!("cargo:rustc-link-arg-bins=/STACK:2097152");
        if env::var("PROFILE").as_deref() == Ok("release") {
            // Suppress external .pdb emission and CodeView RSDS paths on MSVC release binaries.
            println!("cargo:rustc-link-arg-bins=/DEBUG:NONE");
        }
    }
    let compiled = match env_name.as_str() {
        "gnu" => try_compile_gnu(&out_dir),
        "msvc" => try_compile_msvc(&out_dir),
        _ => false,
    };

    if !compiled {
        if env::var("PROFILE").as_deref() == Ok("release") {
            println!(
                "cargo:error=Missing Windows resource compiler for `{env_name}` in release build: cannot omit PE manifest/VERSIONINFO for {original_filename}"
            );
            std::process::exit(1);
        }
        println!(
            "cargo:warning=No Windows resource compiler available for {env_name}; skipping PE manifest/VERSIONINFO embedding for {original_filename}"
        );
    }
}
