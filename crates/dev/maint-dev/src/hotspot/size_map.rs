//! Binary section, LLD GNU linker map, `cargo-llvm-lines`, and `cargo-bloat` JSON aggregation.

use crate::hidden_command;
use maint_core::TempStageDir;
use maint_core::config::catalog::{
    BIN_MAINT_EXE, BIN_MAINTD_SYS_EXE, BIN_MAINTD_USER_EXE, EXE_RUSTC,
};
use maint_ops::deploy::resolve_repo_root;
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct SizeHotspotOpts {
    pub package: String,
    pub bin_name: String,
    pub profile: String,
    pub top_n: usize,
    pub with_lld_map: bool,
    pub with_llvm_lines: bool,
    pub with_cargo_bloat: bool,
}

impl Default for SizeHotspotOpts {
    fn default() -> Self {
        Self {
            package: "maint-cli".to_owned(),
            bin_name: "maint".to_owned(),
            profile: "size-audit".to_owned(),
            top_n: 20,
            with_lld_map: false,
            with_llvm_lines: false,
            with_cargo_bloat: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct PeSectionRow {
    pub name: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BinarySectionReport {
    pub binary: String,
    pub exists: bool,
    pub file_bytes: u64,
    pub sections: Vec<PeSectionRow>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CrateSizeRow {
    pub crate_name: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SymbolSizeRow {
    pub symbol: String,
    pub section: String,
    pub crate_name: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LldMapSummary {
    pub total_mapped_bytes: u64,
    pub top_crates: Vec<CrateSizeRow>,
    pub top_symbols: Vec<SymbolSizeRow>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct LlvmLinesRow {
    pub lines: u64,
    pub lines_pct: f64,
    pub copies: u64,
    pub copies_pct: f64,
    pub function: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LlvmLinesSummary {
    pub total_lines: u64,
    pub total_copies: u64,
    pub top_functions: Vec<LlvmLinesRow>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SizeHotspotReport {
    pub ok: bool,
    pub schema: u32,
    pub package: String,
    pub bin_name: String,
    pub profile: String,
    pub binaries: Vec<BinarySectionReport>,
    pub lld_map: Option<LldMapSummary>,
    pub icf_folded_count: Option<usize>,
    pub llvm_lines: Option<LlvmLinesSummary>,
    pub cargo_bloat: Option<Value>,
    pub warnings: Vec<String>,
}

fn resolve_rustlib_bin_tool(tool_name: &str) -> Option<PathBuf> {
    let sysroot_out = hidden_command(EXE_RUSTC)
        .args(["--print", "sysroot"])
        .output()
        .ok()?;
    if !sysroot_out.status.success() {
        return None;
    }
    let sysroot = String::from_utf8_lossy(&sysroot_out.stdout)
        .trim()
        .to_owned();
    let vv_out = hidden_command(EXE_RUSTC).arg("-vV").output().ok()?;
    let host = String::from_utf8_lossy(&vv_out.stdout)
        .lines()
        .find_map(|ln| ln.trim().strip_prefix("host:"))
        .map(str::trim)
        .unwrap_or("x86_64-pc-windows-gnu")
        .to_owned();
    let candidate = PathBuf::from(sysroot)
        .join("lib")
        .join("rustlib")
        .join(host)
        .join("bin")
        .join(tool_name);
    candidate.is_file().then_some(candidate)
}

#[must_use]
pub fn parse_llvm_size_sections(stdout: &str) -> Vec<PeSectionRow> {
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.ends_with(':')
            || trimmed.starts_with("section")
            || trimmed.starts_with("Total")
        {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(name) = parts.next() else {
            continue;
        };
        let Some(size_str) = parts.next() else {
            continue;
        };
        if !name.starts_with('.') {
            continue;
        }
        if let Ok(sz) = size_str.parse::<u64>() {
            rows.push(PeSectionRow {
                name: name.to_owned(),
                size_bytes: sz,
            });
        }
    }
    rows
}

fn extract_crate_from_object_path(in_obj: &str) -> String {
    let norm = in_obj.replace('\\', "/");
    let file_part = norm.rsplit('/').next().unwrap_or(&norm);
    // Rust ThinLTO object names look like `<bin>.<crate>-<hash>.<crate>.<cgu>.rcgu.o` or `lib<crate>-<hash>.rlib(file.o)`.
    if let Some(rest_after_bin) = file_part.split('.').nth(1)
        && let Some((prefix, hash)) = rest_after_bin.rsplit_once('-')
        && !prefix.is_empty()
        && hash.len() >= 8
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return prefix.to_owned();
    }
    let stem = file_part.split('(').next().unwrap_or(file_part);
    let base = stem
        .strip_prefix("lib")
        .unwrap_or(stem)
        .trim_end_matches(".rlib")
        .trim_end_matches(".a")
        .trim_end_matches(".o");
    if let Some((prefix, hash)) = base.rsplit_once('-')
        && !prefix.is_empty()
        && hash.len() >= 8
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return prefix.to_owned();
    }
    if base.is_empty() {
        "<linker>".to_owned()
    } else {
        base.to_owned()
    }
}

fn parse_hex_u64(tok: &str) -> Option<u64> {
    tok.strip_prefix("0x")
        .and_then(|h| u64::from_str_radix(h, 16).ok())
}

fn flush_section_symbols(
    sec_end: u64,
    sec_name: &str,
    crate_name: &str,
    pending: &mut Vec<(u64, String)>,
    out_syms: &mut Vec<SymbolSizeRow>,
) {
    if pending.is_empty() {
        return;
    }
    for idx in 0..pending.len() {
        let addr = pending[idx].0;
        let next_addr = if idx + 1 < pending.len() {
            pending[idx + 1].0
        } else {
            sec_end
        };
        let sz = next_addr.saturating_sub(addr);
        if sz > 0 {
            out_syms.push(SymbolSizeRow {
                symbol: std::mem::take(&mut pending[idx].1),
                section: sec_name.to_owned(),
                crate_name: crate_name.to_owned(),
                bytes: sz,
            });
        }
    }
    pending.clear();
}

#[must_use]
pub fn parse_lld_gnu_map(map_text: &str, top_n: usize) -> LldMapSummary {
    let mut crate_bytes: HashMap<String, u64> = HashMap::new();
    let mut sym_rows: Vec<SymbolSizeRow> = Vec::new();
    let mut total_mapped_bytes = 0u64;
    let mut in_memory_map = !map_text.contains("Linker script and memory map");
    let mut current_out = String::new();
    let mut current_crate = String::from("<unknown>");
    let mut current_sec_end = 0u64;
    let mut pending_syms: Vec<(u64, String)> = Vec::new();

    for line in map_text.lines() {
        let trimmed_end = line.trim_end();
        if !in_memory_map {
            if trimmed_end.trim() == "Linker script and memory map" {
                in_memory_map = true;
            }
            continue;
        }
        if trimmed_end.is_empty() {
            continue;
        }
        // Output section line (col 0 starts with `.`): `.text  0x140001000  0x805600`
        if trimmed_end.starts_with('.') {
            flush_section_symbols(
                current_sec_end,
                &current_out,
                &current_crate,
                &mut pending_syms,
                &mut sym_rows,
            );
            if let Some(name) = trimmed_end.split_whitespace().next() {
                current_out = name.to_owned();
            }
            continue;
        }
        // Input object section line (` .text  0x1400017fc  0x20725  path/to/obj.o`)
        if let Some(after_sp) = trimmed_end.strip_prefix(' ')
            && after_sp.starts_with('.')
        {
            flush_section_symbols(
                current_sec_end,
                &current_out,
                &current_crate,
                &mut pending_syms,
                &mut sym_rows,
            );
            let mut iter = after_sp.split_whitespace();
            let sec = iter.next().unwrap_or("");
            let Some(vma) = iter.next().and_then(parse_hex_u64) else {
                continue;
            };
            let Some(size_bytes) = iter.next().and_then(parse_hex_u64) else {
                continue;
            };
            let obj_path = iter.collect::<Vec<_>>().join(" ");
            current_crate = extract_crate_from_object_path(&obj_path);
            current_sec_end = vma.saturating_add(size_bytes);
            if size_bytes > 0
                && matches!(
                    current_out.as_str(),
                    ".text" | ".rdata" | ".data" | ".pdata" | ".xdata"
                )
                && !sec.starts_with(".debug")
            {
                *crate_bytes.entry(current_crate.clone()).or_insert(0) += size_bytes;
                total_mapped_bytes = total_mapped_bytes.saturating_add(size_bytes);
            }
            continue;
        }
        // Indented symbol line: `                0x0000000140001873                symbol_name`
        let trimmed = trimmed_end.trim_start();
        if let Some((addr_tok, sym_rest)) = trimmed.split_once(char::is_whitespace)
            && let Some(addr) = parse_hex_u64(addr_tok)
        {
            let sym = sym_rest.trim();
            if !sym.is_empty()
                && !sym.starts_with(". =")
                && matches!(
                    current_out.as_str(),
                    ".text" | ".rdata" | ".pdata" | ".xdata"
                )
                && addr <= current_sec_end
            {
                pending_syms.push((addr, sym.to_owned()));
            }
        }
    }
    flush_section_symbols(
        current_sec_end,
        &current_out,
        &current_crate,
        &mut pending_syms,
        &mut sym_rows,
    );

    let mut top_crates: Vec<CrateSizeRow> = crate_bytes
        .into_iter()
        .map(|(crate_name, bytes)| CrateSizeRow { crate_name, bytes })
        .collect();
    top_crates.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| a.crate_name.cmp(&b.crate_name))
    });
    top_crates.truncate(top_n);

    sym_rows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.symbol.cmp(&b.symbol)));
    sym_rows.truncate(top_n);

    LldMapSummary {
        total_mapped_bytes,
        top_crates,
        top_symbols: sym_rows,
    }
}

fn take_pct_paren(s: &str) -> Option<(f64, &str)> {
    let trimmed = s.trim_start();
    let inner = trimmed.strip_prefix('(')?;
    let end = inner.find(')')?;
    let first_pct = inner[..end].split(',').next()?.trim().trim_end_matches('%');
    let pct = first_pct.parse::<f64>().ok()?;
    Some((pct, &inner[end + 1..]))
}

#[must_use]
pub fn parse_cargo_llvm_lines(stdout: &str, top_n: usize) -> LlvmLinesSummary {
    let mut total_lines = 0u64;
    let mut total_copies = 0u64;
    let mut rows = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Lines") || trimmed.starts_with("---") {
            continue;
        }
        let Some((lines_tok, after_lines)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(lines) = lines_tok.parse::<u64>() else {
            continue;
        };
        if let Some((copies_tok, rest_total)) =
            after_lines.trim_start().split_once(char::is_whitespace)
            && rest_total.trim() == "(TOTAL)"
            && let Ok(copies) = copies_tok.parse::<u64>()
        {
            total_lines = lines;
            total_copies = copies;
            continue;
        }
        let Some((lines_pct, after_pct1)) = take_pct_paren(after_lines) else {
            continue;
        };
        let after_pct1 = after_pct1.trim_start();
        let Some((copies_tok, after_copies)) = after_pct1.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(copies) = copies_tok.parse::<u64>() else {
            continue;
        };
        let Some((copies_pct, after_pct2)) = take_pct_paren(after_copies) else {
            continue;
        };
        let func = after_pct2.trim();
        if func.is_empty() {
            continue;
        }
        rows.push(LlvmLinesRow {
            lines,
            lines_pct,
            copies,
            copies_pct,
            function: func.to_owned(),
        });
    }
    rows.truncate(top_n);
    LlvmLinesSummary {
        total_lines,
        total_copies,
        top_functions: rows,
    }
}

pub fn run_hotspot_size(opts: &SizeHotspotOpts) -> anyhow::Result<SizeHotspotReport> {
    let root = resolve_repo_root()?;
    let mut warnings = Vec::new();
    let llvm_size = resolve_rustlib_bin_tool("llvm-size.exe");
    if llvm_size.is_none() {
        warnings.push("llvm-size.exe not found under rustup llvm-tools component".to_owned());
    }

    let mut binaries = Vec::new();
    for bin_file in [BIN_MAINT_EXE, BIN_MAINTD_USER_EXE, BIN_MAINTD_SYS_EXE] {
        let p = root.join("target").join("release").join(bin_file);
        if p.is_file() {
            let file_bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            let sections = if let Some(ref tool) = llvm_size {
                let out = hidden_command(tool).args(["-A"]).arg(&p).output()?;
                parse_llvm_size_sections(&String::from_utf8_lossy(&out.stdout))
            } else {
                Vec::new()
            };
            binaries.push(BinarySectionReport {
                binary: bin_file.to_owned(),
                exists: true,
                file_bytes,
                sections,
            });
        } else {
            binaries.push(BinarySectionReport {
                binary: bin_file.to_owned(),
                exists: false,
                file_bytes: 0,
                sections: Vec::new(),
            });
        }
    }

    let mut lld_map = None;
    let mut icf_folded_count = None;
    if opts.with_lld_map {
        let td = TempStageDir::create("maint-hotspot-size")?;
        let map_path = td.path().join("lld.map");
        let map_arg = format!("-Clink-arg=-Wl,-Map,{}", map_path.display());
        let out = hidden_command("cargo")
            .current_dir(&root)
            .args([
                "rustc",
                "--locked",
                "--profile",
                &opts.profile,
                "-p",
                &opts.package,
                "--bin",
                &opts.bin_name,
                "--features",
                "mimalloc-alloc",
                "--",
                &map_arg,
            ])
            .output()?;
        if out.status.success() && map_path.is_file() {
            let map_text = fs::read_to_string(&map_path)?;
            lld_map = Some(parse_lld_gnu_map(&map_text, opts.top_n));
            icf_folded_count = None;
        } else {
            warnings.push(format!(
                "size-audit LLD map failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
    }

    let mut llvm_lines = None;
    if opts.with_llvm_lines {
        let out = hidden_command("cargo")
            .current_dir(&root)
            .args([
                "llvm-lines",
                "--locked",
                "-p",
                &opts.package,
                "--lib",
                "--features",
                "mimalloc-alloc",
            ])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                llvm_lines = Some(parse_cargo_llvm_lines(
                    &String::from_utf8_lossy(&o.stdout),
                    opts.top_n,
                ));
            }
            Ok(o) => warnings.push(format!(
                "cargo llvm-lines failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => warnings.push(format!("cargo llvm-lines unavailable: {e}")),
        }
    }

    let mut cargo_bloat = None;
    if opts.with_cargo_bloat {
        let n_str = opts.top_n.to_string();
        let out = hidden_command("cargo")
            .current_dir(&root)
            .args([
                "bloat",
                "--locked",
                "--profile",
                &opts.profile,
                "-p",
                &opts.package,
                "--bin",
                &opts.bin_name,
                "--features",
                "mimalloc-alloc",
                "--crates",
                "-n",
                &n_str,
                "--message-format",
                "json",
            ])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                let raw = String::from_utf8_lossy(&o.stdout);
                cargo_bloat = raw
                    .lines()
                    .rev()
                    .find_map(|ln| serde_json::from_str::<Value>(ln).ok());
            }
            Ok(o) => warnings.push(format!(
                "cargo bloat failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            )),
            Err(e) => warnings.push(format!("cargo bloat unavailable: {e}")),
        }
    }

    Ok(SizeHotspotReport {
        ok: warnings.iter().all(|w| !w.contains("failed:")),
        schema: 1,
        package: opts.package.clone(),
        bin_name: opts.bin_name.clone(),
        profile: opts.profile.clone(),
        binaries,
        lld_map,
        icf_folded_count,
        llvm_lines,
        cargo_bloat,
        warnings,
    })
}
