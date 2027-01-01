//! Gates #20 & #21:
//! - #20 `OS_NO_JARGON_OR_DUMMY_SECRETS`: forbids third-party theme brand names, marketing/phase
//!   jargon, and hardcoded dummy hex nonces/salts in non-dev production `src/`.
//! - #21 `OS_COLOR_ISOLATION_STRICT`: enforces strict physical separation of Ring 1 trusted
//!   palettes, approval cards, and supervisor authorities out of Ring 2 `os-console`/`os-console-bin`.

use std::fs;
use std::path::Path;

use crate::checks::{GateViolation, collect_rs_files, rel_path};

const FORBIDDEN_BRAND_AND_JARGON: &[(&str, &str)] = &[
    ("Catppuccin", "third-party theme brand `Catppuccin`"),
    ("catppuccin", "third-party theme brand `catppuccin`"),
    ("Agnoster", "third-party prompt brand `Agnoster`"),
    ("agnoster", "third-party prompt brand `agnoster`"),
    ("Oh-My-Posh", "third-party shell brand `Oh-My-Posh`"),
    ("PSReadLine", "third-party shell brand `PSReadLine`"),
    ("SOTA", "non-engineering buzzword `SOTA`"),
    ("NextGen", "non-engineering buzzword `NextGen`"),
];

const FORBIDDEN_DUMMY_SECRETS: &[(&str, &str)] = &[
    ("[0x11; 32]", "hardcoded dummy hash `[0x11; 32]`"),
    ("[0x22; 32]", "hardcoded dummy hash `[0x22; 32]`"),
    ("[0x33; 32]", "hardcoded dummy hash `[0x33; 32]`"),
    ("[0x44; 16]", "hardcoded dummy nonce `[0x44; 16]`"),
    ("0x5A17_9001", "hardcoded dummy salt `0x5A17_9001`"),
    ("0xC0DE_BEEF", "hardcoded dummy seed `0xC0DE_BEEF`"),
];

const FORBIDDEN_IN_RING2_CONSOLE: &[(&str, &str)] = &[
    ("TrustedPalette", "Ring 1 exclusive `TrustedPalette`"),
    ("TrustedColorSlot", "Ring 1 exclusive `TrustedColorSlot`"),
    (
        "ApprovalCardOverlay",
        "Ring 1 exclusive `ApprovalCardOverlay`",
    ),
    ("ApprovalAuthority", "Ring 1 exclusive `ApprovalAuthority`"),
    (
        "ApprovalProxyQueue",
        "Ring 1 exclusive `ApprovalProxyQueue`",
    ),
    (
        "sys_input_focus_bump",
        "Ring 1 exclusive focus bump syscall (except live selfcheck escalation probe)",
    ),
];

pub(crate) fn check_jargon_secrets_and_color_isolation(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, pkg, dir) in crates {
        if tier == "dev" {
            continue;
        }
        let src_dir = dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let is_ring2_unprivileged = tier == "ring2" && pkg != "os-mcp-bridge";
        for file in collect_rs_files(&src_dir) {
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            let rel = rel_path(os_root, &file);
            for (idx, line) in raw.lines().enumerate() {
                let t = line.trim();
                let code = t.split("//").next().unwrap_or("");

                for (pat, desc) in FORBIDDEN_BRAND_AND_JARGON {
                    if code.contains(pat) {
                        out.push(GateViolation {
                            code: "OS_NO_JARGON_OR_DUMMY_SECRETS",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Forbidden {desc} in production code `{pkg}`; use neutral technical naming."
                            ),
                        });
                    }
                }
                for (pat, desc) in FORBIDDEN_DUMMY_SECRETS {
                    if code.contains(pat) {
                        out.push(GateViolation {
                            code: "OS_NO_JARGON_OR_DUMMY_SECRETS",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Forbidden {desc} in production code `{pkg}`; derive from hardware entropy or measured inputs."
                            ),
                        });
                    }
                }
                if is_ring2_unprivileged {
                    for (pat, desc) in FORBIDDEN_IN_RING2_CONSOLE {
                        if code.contains(pat) {
                            out.push(GateViolation {
                                code: "OS_COLOR_ISOLATION_STRICT",
                                file: rel.clone(),
                                line: idx + 1,
                                message: format!(
                                    "Forbidden {desc} inside unprivileged Ring 2 crate `{pkg}`."
                                ),
                            });
                        }
                    }
                }
            }
        }
    }
    check_no_versioned_type_suffix_or_phase_files(os_root, crates, out);
    check_catalog_and_mount_string_hygiene(os_root, crates, out);
    check_ring0_zero_xmm_source_gate(os_root, out);
    check_no_scattered_magic_colors(os_root, crates, out);
}

/// Gate #35 `OS_NO_SCATTERED_MAGIC`: forbids duplicated raw cursor RGB hex literals and raw
/// `*_rgb`/`*_px`/`*_bgrx` color field literals outside the 2 designated color SSOT files
/// (`os-abi/src/display/display_geom.rs` and `os-gfx-raster/src/palettes.rs`).
fn check_no_scattered_magic_colors(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    const FORBIDDEN_SCATTERED_CURSOR_RGB: &[(&str, &str)] = &[
        (
            "0x00F4_F6FA",
            "use `os_abi::color_abi::CURSOR_DEFAULT_FILL_RGB`",
        ),
        (
            "0x0005_0810",
            "use `os_abi::color_abi::CURSOR_DEFAULT_OUTLINE_RGB`",
        ),
        (
            "0x00E8_9A3C",
            "use `os_abi::color_abi::CURSOR_DEFAULT_ACCENT_RGB`",
        ),
    ];
    const FORBIDDEN_RAW_RGB_FIELDS: &[&str] = &[
        "bg_rgb: 0x00",
        "border_rgb: 0x00",
        "stamp_rgb: 0x00",
        "title_rgb: 0x00",
        "rule_rgb: 0x00",
        "body_rgb: 0x00",
        "fill_px: 0x00",
        "outline_px: 0x00",
        "accent_px: 0x00",
        "fill_bgrx: 0x00",
        "outline_bgrx: 0x00",
        "accent_bgrx: 0x00",
        "shadow_bgrx: 0x00",
        "cursor_fill_px = 0x00",
        "cursor_outline_px = 0x00",
    ];
    for (tier, pkg, dir) in crates {
        if tier == "dev" {
            continue;
        }
        let src_dir = dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        for file in collect_rs_files(&src_dir) {
            let rel = rel_path(os_root, &file);
            let is_color_ssot = rel == "crates/kernel/os-abi/src/display/display_geom.rs"
                || rel == "crates/user/os-gfx-raster/src/palettes.rs";
            if is_color_ssot {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            for (idx, line) in raw.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("").trim();
                if code.is_empty() {
                    continue;
                }
                for (lit, hint) in FORBIDDEN_SCATTERED_CURSOR_RGB {
                    if code.contains(lit) {
                        out.push(GateViolation {
                            code: "OS_NO_SCATTERED_MAGIC",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Scattered cursor RGB literal `{lit}` in `{pkg}`; {hint}."
                            ),
                        });
                    }
                }
                for pat in FORBIDDEN_RAW_RGB_FIELDS {
                    if code.contains(pat) {
                        out.push(GateViolation {
                            code: "OS_NO_SCATTERED_MAGIC",
                            file: rel.clone(),
                            line: idx + 1,
                            message: format!(
                                "Raw RGB color field literal `{pat}..` in `{pkg}`; centralize in `os-abi::color_abi` or `os-gfx-raster::palettes`."
                            ),
                        });
                    }
                }
            }
        }
    }
}

/// Gate #33 `OS_RING0_ELF_ZERO_XMM` (source half): forbids SIMD target features, `_mm*` vector
/// intrinsics, and floating-point types in Ring 0 `os-kernel/src/` (paired with `objdump -d` ELF
/// verification in `os-baremetal-ci.yml`).
fn check_ring0_zero_xmm_source_gate(os_root: &Path, out: &mut Vec<GateViolation>) {
    let kernel_src = os_root.join("crates/boot/os-kernel/src");
    if !kernel_src.is_dir() {
        return;
    }
    const FORBIDDEN_RING0_SIMD: &[(&str, &str)] = &[
        ("target_feature", "SIMD target_feature attribute in Ring 0"),
        ("_mm_", "SSE intrinsic `_mm_*` in Ring 0"),
        ("_mm256_", "AVX/AVX2 intrinsic `_mm256_*` in Ring 0"),
        ("_mm512_", "AVX-512 intrinsic `_mm512_*` in Ring 0"),
    ];
    for file in collect_rs_files(&kernel_src) {
        let rel = rel_path(os_root, &file);
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        for (idx, line) in raw.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("").trim();
            if code.is_empty() {
                continue;
            }
            for (pat, desc) in FORBIDDEN_RING0_SIMD {
                if code.contains(pat) {
                    out.push(GateViolation {
                        code: "OS_RING0_ELF_ZERO_XMM",
                        file: rel.clone(),
                        line: idx + 1,
                        message: format!(
                            "Forbidden {desc}; Ring 0 must execute zero XMM/YMM/ZMM instructions."
                        ),
                    });
                }
            }
        }
    }
}

/// Gate #22b `OS_CATALOG_AND_MOUNT_STRING_HYGIENE`: prevents regressions to silent 26 B catalog
/// name truncation, swallowed `deserialize_journal` errors, or lossy `copy_fixed_ascii` mount paths.
fn check_catalog_and_mount_string_hygiene(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, _pkg, dir) in crates {
        if tier == "dev" {
            continue;
        }
        let src_dir = dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        for file in collect_rs_files(&src_dir) {
            let rel = rel_path(os_root, &file);
            let Ok(raw) = fs::read_to_string(&file) else {
                continue;
            };
            for (idx, line) in raw.lines().enumerate() {
                let code = line.split("//").next().unwrap_or("").trim();
                if code.is_empty() {
                    continue;
                }
                if code.contains("let _ =") && code.contains("deserialize_journal") {
                    out.push(GateViolation {
                        code: "OS_CATALOG_AND_MOUNT_STRING_HYGIENE",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Swallowing `deserialize_journal` with `let _ =` is forbidden; propagate orthogonal `CatalogRecoveryState`.".to_owned(),
                    });
                }
                if rel.ends_with("catalog/journal.rs") && code.contains(".min(26)") {
                    out.push(GateViolation {
                        code: "OS_CATALOG_AND_MOUNT_STRING_HYGIENE",
                        file: rel.clone(),
                        line: idx + 1,
                        message:
                            "Silent 26-byte catalog filename truncation `.min(26)` is forbidden."
                                .to_owned(),
                    });
                }
                if rel.ends_with("catalog/mount_table.rs") && code.contains("copy_fixed_ascii") {
                    out.push(GateViolation {
                        code: "OS_CATALOG_AND_MOUNT_STRING_HYGIENE",
                        file: rel.clone(),
                        line: idx + 1,
                        message: "Lossy `copy_fixed_ascii` in `mount_table.rs` is forbidden; use `MountTargetPath` / `VolumeAlias`.".to_owned(),
                    });
                }
            }
        }
    }
}

fn is_phase_prefixed_filename(name: &str) -> bool {
    let b = name.as_bytes();
    if b.len() < 3 {
        return false;
    }
    let prefix_ok = matches!(b[0], b'm' | b'p' | b'q' | b'v' | b'w');
    if !prefix_ok || !b[1].is_ascii_digit() {
        return false;
    }
    let mut i = 2usize;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i < b.len() && b[i].is_ascii_lowercase() {
        i += 1;
    }
    i < b.len() && b[i] == b'_'
}

fn has_forbidden_version_type_def(code: &str) -> bool {
    for kw in ["struct ", "enum ", "trait ", "type "] {
        if let Some(pos) = code.find(kw) {
            let rest = &code[pos + kw.len()..];
            let ident: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if (ident.ends_with("V2") || ident.ends_with("V3")) && ident.len() > 2 {
                return true;
            }
        }
    }
    false
}

/// Gate #22 `OS_NO_VERSIONED_TYPE_SUFFIX`: forbids reintroducing legacy `*V2`/`*V3` type
/// definitions or phase-prefixed source/test filenames (`m3_*`, `v6_*`, `q5_*`, `v9_*`, etc.).
fn check_no_versioned_type_suffix_or_phase_files(
    os_root: &Path,
    crates: &[(String, String, std::path::PathBuf)],
    out: &mut Vec<GateViolation>,
) {
    for (tier, _pkg, dir) in crates {
        if tier == "dev" {
            continue;
        }
        for sub in ["src", "tests"] {
            let sub_dir = dir.join(sub);
            if !sub_dir.is_dir() {
                continue;
            }
            for file in collect_rs_files(&sub_dir) {
                let rel = rel_path(os_root, &file);
                if let Some(fname) = file.file_name().and_then(|s| s.to_str())
                    && is_phase_prefixed_filename(fname)
                {
                    out.push(GateViolation {
                        code: "OS_NO_VERSIONED_TYPE_SUFFIX",
                        file: rel.clone(),
                        line: 1,
                        message: format!(
                            "Phase-prefixed filename `{fname}` forbidden; name files strictly by subsystem responsibility."
                        ),
                    });
                }
                if sub != "src" {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(&file) else {
                    continue;
                };
                for (idx, line) in raw.lines().enumerate() {
                    let t = line.trim();
                    if t.starts_with("//") {
                        continue;
                    }
                    let code = t.split("//").next().unwrap_or("");
                    if has_forbidden_version_type_def(code) {
                        out.push(GateViolation {
                            code: "OS_NO_VERSIONED_TYPE_SUFFIX",
                            file: rel.clone(),
                            line: idx + 1,
                            message: "Legacy `*V2`/`*V3` type suffix forbidden; express wire version via `abi_version`/`format_version`.".to_owned(),
                        });
                    }
                }
            }
        }
    }
}
