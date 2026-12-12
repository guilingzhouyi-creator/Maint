use crate::os_env::to_wide_nul;
use maint_core::error::{MaintError, Result};
use std::fs;
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeAuditInfo {
    pub bytes: u64,
    pub is_pe32_plus: bool,
    pub pointer_to_symbol_table: u32,
    pub number_of_symbols: u32,
    pub debug_rva: u32,
    pub debug_size: u32,
}

impl PeAuditInfo {
    #[cfg(test)]
    #[must_use]
    const fn is_clean_stripped(&self) -> bool {
        self.is_pe32_plus
            && self.pointer_to_symbol_table == 0
            && self.number_of_symbols == 0
            && self.debug_rva == 0
            && self.debug_size == 0
    }
}

/// Inspect raw PE32+ bytes for COFF symbols and DebugDirectory cleanliness without external tools.
pub fn inspect_pe_bytes(bytes: &[u8], label: &str) -> Result<PeAuditInfo> {
    if bytes.len() < 0x40 || bytes[0] != b'M' || bytes[1] != b'Z' {
        return Err(MaintError::InvalidConfig(format!(
            "Invalid DOS MZ header in {label}"
        )));
    }
    let pe_off = i32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]);
    if pe_off < 0 {
        return Err(MaintError::InvalidConfig(format!(
            "Negative PE offset in {label}"
        )));
    }
    let pe = pe_off as usize;
    if pe + 24 + 168 > bytes.len()
        || bytes[pe] != b'P'
        || bytes[pe + 1] != b'E'
        || bytes[pe + 2] != 0
        || bytes[pe + 3] != 0
    {
        return Err(MaintError::InvalidConfig(format!(
            "Invalid PE signature or truncated header in {label}"
        )));
    }
    let opt_hdr_size = u16::from_le_bytes([bytes[pe + 20], bytes[pe + 21]]);
    let magic = u16::from_le_bytes([bytes[pe + 24], bytes[pe + 25]]);
    let num_rva = if magic == 0x020B && opt_hdr_size >= 112 {
        u32::from_le_bytes([
            bytes[pe + 24 + 108],
            bytes[pe + 24 + 109],
            bytes[pe + 24 + 110],
            bytes[pe + 24 + 111],
        ])
    } else {
        0
    };
    if magic == 0x020B && (opt_hdr_size < 168 || num_rva < 7) {
        return Err(MaintError::InvalidConfig(format!(
            "Truncated PE32+ OptionalHeader/DataDirectories in {label}: optSize={opt_hdr_size} numRva={num_rva}"
        )));
    }
    let ptr_sym = u32::from_le_bytes([
        bytes[pe + 12],
        bytes[pe + 13],
        bytes[pe + 14],
        bytes[pe + 15],
    ]);
    let num_sym = u32::from_le_bytes([
        bytes[pe + 16],
        bytes[pe + 17],
        bytes[pe + 18],
        bytes[pe + 19],
    ]);
    // OptionalHeader64 offset 136 inside PE+24+136 = Debug DataDirectory[6], identical to offset 160 from PE signature.
    let dbg_rva = u32::from_le_bytes([
        bytes[pe + 24 + 160],
        bytes[pe + 24 + 161],
        bytes[pe + 24 + 162],
        bytes[pe + 24 + 163],
    ]);
    let dbg_sz = u32::from_le_bytes([
        bytes[pe + 24 + 164],
        bytes[pe + 24 + 165],
        bytes[pe + 24 + 166],
        bytes[pe + 24 + 167],
    ]);
    Ok(PeAuditInfo {
        bytes: bytes.len() as u64,
        is_pe32_plus: magic == 0x020B,
        pointer_to_symbol_table: ptr_sym,
        number_of_symbols: num_sym,
        debug_rva: dbg_rva,
        debug_size: dbg_sz,
    })
}

/// Benign MSVC linker structural debug directory types that carry zero symbol/PDB paths
/// (`VC_FEATURE = 12`, `POGO = 13`, `REPRO = 16`, `EX_DLLCHARACTERISTICS = 20`).
const ALLOWED_STRUCTURAL_DEBUG_TYPES: [u32; 4] = [12, 13, 16, 20];

fn rva_to_file_offset(bytes: &[u8], pe: usize, rva: u32) -> Option<usize> {
    if rva == 0 {
        return None;
    }
    let num_sections = u16::from_le_bytes([bytes[pe + 6], bytes[pe + 7]]) as usize;
    let opt_hdr_size = u16::from_le_bytes([bytes[pe + 20], bytes[pe + 21]]) as usize;
    let sec_base = pe.checked_add(24)?.checked_add(opt_hdr_size)?;
    for idx in 0..num_sections {
        let off = sec_base.checked_add(idx * 40)?;
        if off + 40 > bytes.len() {
            break;
        }
        let vsize = u32::from_le_bytes([
            bytes[off + 8],
            bytes[off + 9],
            bytes[off + 10],
            bytes[off + 11],
        ]);
        let va = u32::from_le_bytes([
            bytes[off + 12],
            bytes[off + 13],
            bytes[off + 14],
            bytes[off + 15],
        ]);
        let raw_sz = u32::from_le_bytes([
            bytes[off + 16],
            bytes[off + 17],
            bytes[off + 18],
            bytes[off + 19],
        ]);
        let raw_ptr = u32::from_le_bytes([
            bytes[off + 20],
            bytes[off + 21],
            bytes[off + 22],
            bytes[off + 23],
        ]);
        let span = raw_sz.max(vsize);
        if rva >= va && rva - va < span && rva - va < raw_sz {
            return (raw_ptr as usize).checked_add((rva - va) as usize);
        }
    }
    None
}

fn verify_debug_directory_clean(bytes: &[u8], info: PeAuditInfo, label: &str) -> Result<()> {
    const ENTRY_LEN: usize = 28;
    if info.debug_rva == 0 && info.debug_size == 0 {
        return Ok(());
    }
    let dbg_sz = info.debug_size as usize;
    if info.debug_rva == 0 || dbg_sz == 0 || !dbg_sz.is_multiple_of(ENTRY_LEN) {
        return Err(MaintError::InvalidConfig(format!(
            "Unexpected PE DebugDirectory in {label}: rva={} size={}",
            info.debug_rva, info.debug_size
        )));
    }
    let pe = i32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let Some(file_off) = rva_to_file_offset(bytes, pe, info.debug_rva) else {
        return Err(MaintError::InvalidConfig(format!(
            "Unmappable PE DebugDirectory in {label}: rva={} size={}",
            info.debug_rva, info.debug_size
        )));
    };
    if file_off.saturating_add(dbg_sz) > bytes.len() {
        return Err(MaintError::InvalidConfig(format!(
            "Truncated PE DebugDirectory in {label}: rva={} size={}",
            info.debug_rva, info.debug_size
        )));
    }
    for entry_off in (file_off..file_off + dbg_sz).step_by(ENTRY_LEN) {
        let dbg_type = u32::from_le_bytes([
            bytes[entry_off + 12],
            bytes[entry_off + 13],
            bytes[entry_off + 14],
            bytes[entry_off + 15],
        ]);
        if !ALLOWED_STRUCTURAL_DEBUG_TYPES.contains(&dbg_type) {
            return Err(MaintError::InvalidConfig(format!(
                "Forbidden PE DebugDirectory entry type {dbg_type} in {label} (CodeView/PDB or debug symbols not allowed)"
            )));
        }
        let data_sz = u32::from_le_bytes([
            bytes[entry_off + 16],
            bytes[entry_off + 17],
            bytes[entry_off + 18],
            bytes[entry_off + 19],
        ]) as usize;
        let data_ptr = u32::from_le_bytes([
            bytes[entry_off + 24],
            bytes[entry_off + 25],
            bytes[entry_off + 26],
            bytes[entry_off + 27],
        ]) as usize;
        if data_ptr > 0 && data_sz > 0 {
            if data_sz > 65_536 || data_ptr.saturating_add(data_sz) > bytes.len() {
                return Err(MaintError::InvalidConfig(format!(
                    "Suspicious PE DebugDirectory payload bounds in {label}: type={dbg_type} ptr={data_ptr} size={data_sz}"
                )));
            }
            let payload = &bytes[data_ptr..data_ptr + data_sz];
            if payload.windows(4).any(|w| w == b"RSDS" || w == b"NB10")
                || payload
                    .windows(5)
                    .any(|w| w.eq_ignore_ascii_case(b".pdb\0"))
            {
                return Err(MaintError::InvalidConfig(format!(
                    "Forbidden CodeView/PDB reference leaked inside PE DebugDirectory payload in {label}"
                )));
            }
        }
    }
    Ok(())
}

fn verify_pe_sections_clean(bytes: &[u8], label: &str) -> Result<()> {
    let pe = i32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    let num_sections = u16::from_le_bytes([bytes[pe + 6], bytes[pe + 7]]) as usize;
    let opt_hdr_size = u16::from_le_bytes([bytes[pe + 20], bytes[pe + 21]]) as usize;
    let Some(sec_base) = pe.checked_add(24).and_then(|v| v.checked_add(opt_hdr_size)) else {
        return Err(MaintError::InvalidConfig(format!(
            "Overflow computing PE section header offset in {label}"
        )));
    };
    for idx in 0..num_sections {
        let Some(off) = sec_base.checked_add(idx * 40) else {
            break;
        };
        if off + 40 > bytes.len() {
            break;
        }
        let raw_name = &bytes[off..off + 8];
        let end = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&raw_name[..end]);
        let low = name.to_ascii_lowercase();
        if low.starts_with(".debug_") || low.starts_with(".zdebug_") || low.starts_with(".gnu_deb")
        {
            return Err(MaintError::InvalidConfig(format!(
                "Forbidden DWARF/GNU debug section `{name}` present in {label}"
            )));
        }
    }
    Ok(())
}

/// Verify embedded Win32 PE application manifest declares the expected `requestedExecutionLevel` (`asInvoker` or `requireAdministrator`).
pub fn verify_pe_execution_level(path: &Path, expected_level: &str) -> Result<()> {
    let bytes = fs::read(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let label = path.display().to_string();
    let needle = format!("level=\"{expected_level}\"");
    let has_match = bytes.windows(needle.len()).any(|w| w == needle.as_bytes());
    if !has_match {
        return Err(MaintError::InvalidConfig(format!(
            "PE manifest in {label} missing expected requestedExecutionLevel (`{needle}`)"
        )));
    }
    Ok(())
}

/// Read an executable from disk and enforce stripped PE32+ (zero COFF symbols, zero DWARF sections, and zero PDB/CodeView debug info).
pub fn verify_stripped_pe32_plus(path: &Path) -> Result<PeAuditInfo> {
    let bytes = fs::read(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let label = path.display().to_string();
    let info = inspect_pe_bytes(&bytes, &label)?;
    if !info.is_pe32_plus {
        return Err(MaintError::InvalidConfig(format!(
            "Expected PE32+ (0x20B) in {label}"
        )));
    }
    if info.pointer_to_symbol_table != 0 || info.number_of_symbols != 0 {
        return Err(MaintError::InvalidConfig(format!(
            "Unexpected COFF symbols in {label}: ptr={} num={}",
            info.pointer_to_symbol_table, info.number_of_symbols
        )));
    }
    verify_pe_sections_clean(&bytes, &label)?;
    verify_debug_directory_clean(&bytes, info, &label)?;
    Ok(info)
}

const PE_MARKER_XOR: u8 = 0x5A;

const fn xor_encode<const N: usize>(plain: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = plain[i] ^ PE_MARKER_XOR;
        i += 1;
    }
    out
}

const fn xor_decode_len(masked: &[u8]) -> usize {
    masked.len()
}

fn contains_xor_marker(bytes: &[u8], masked: &[u8]) -> bool {
    let Some(&first_masked) = masked.first() else {
        return false;
    };
    let first = first_masked ^ PE_MARKER_XOR;
    let total = xor_decode_len(masked);
    if bytes.len() < total {
        return false;
    }
    let mut i = 0;
    let max_start = bytes.len() - total;
    while i <= max_start {
        let Some(rel) = bytes[i..=max_start].iter().position(|&b| b == first) else {
            break;
        };
        let pos = i + rel;
        if bytes[pos..pos + total]
            .iter()
            .zip(masked.iter())
            .all(|(&b, &m)| (b ^ PE_MARKER_XOR) == m)
        {
            return true;
        }
        i = pos + 1;
    }
    false
}

fn decode_xor_marker(masked: &[u8]) -> String {
    let decoded: Vec<u8> = masked.iter().map(|&b| b ^ PE_MARKER_XOR).collect();
    String::from_utf8_lossy(&decoded).into_owned()
}

const M_PAL_TESTING: &[u8] = &xor_encode(b"pal::testing");
const M_FAKE_FS: &[u8] = &xor_encode(b"FakeFileSystem");
const M_FAKE_REG: &[u8] = &xor_encode(b"FakeRegistry");
const M_FIXED_CLOCK: &[u8] = &xor_encode(b"FixedClockPort");
const M_VEC_SINK: &[u8] = &xor_encode(b"VecStreamSink");
const M_SELF_TEST: &[u8] = &xor_encode(b"--self-test");
const M_MOCK_STATE: &[u8] = &xor_encode(b"mock_state");

/// Inspect raw PE bytes and reject leaked `testing` harness/mock/self-test markers.
/// Needles are XOR-encoded at compile time so LLVM/LLD literal pooling cannot emit contiguous marker bytes in `.rdata`.
pub fn inspect_prod_pe_markers(bytes: &[u8], label: &str, is_daemon: bool) -> Result<()> {
    const COMMON_MARKERS: &[&[u8]] = &[
        M_PAL_TESTING,
        M_FAKE_FS,
        M_FAKE_REG,
        M_FIXED_CLOCK,
        M_VEC_SINK,
    ];
    const DAEMON_MARKERS: &[&[u8]] = &[M_SELF_TEST, M_MOCK_STATE];

    for &masked in COMMON_MARKERS {
        if contains_xor_marker(bytes, masked) {
            return Err(MaintError::InvalidConfig(format!(
                "Production PE `{label}` leaked test/mock marker `{}`",
                decode_xor_marker(masked),
            )));
        }
    }
    if is_daemon {
        for &masked in DAEMON_MARKERS {
            if contains_xor_marker(bytes, masked) {
                return Err(MaintError::InvalidConfig(format!(
                    "Production daemon PE `{label}` leaked test marker `{}`",
                    decode_xor_marker(masked),
                )));
            }
        }
    }
    Ok(())
}

/// Read an executable from disk and verify zero leaked `testing`/mock/daemon self-test markers without executing it.
pub fn verify_prod_pe_hygiene(path: &Path, is_daemon: bool) -> Result<()> {
    let bytes = fs::read(path).map_err(|source| MaintError::IoPath {
        path: path.to_path_buf(),
        source,
    })?;
    let label = path.display().to_string();
    inspect_prod_pe_markers(&bytes, &label, is_daemon)
}

fn query_ver_string(buf: &[u32], sub_block: &str) -> Option<String> {
    let query_w = to_wide_nul(sub_block);
    let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    // SAFETY: `buf` is a 4-byte aligned buffer populated by `GetFileVersionInfoW` and `query_w` is NUL-terminated.
    let ok = unsafe { VerQueryValueW(buf.as_ptr().cast(), query_w.as_ptr(), &mut ptr, &mut len) };
    if ok == 0 || ptr.is_null() || len == 0 {
        return None;
    }
    // SAFETY: `VerQueryValueW` points inside 4-byte aligned `buf` to a UTF-16 string of `len` WCHARs.
    let slice = unsafe { std::slice::from_raw_parts(ptr.cast::<u16>(), len as usize) };
    let trimmed = slice
        .iter()
        .position(|&c| c == 0)
        .map_or(slice, |i| &slice[..i]);
    let s = String::from_utf16_lossy(trimmed).trim().to_owned();
    (!s.is_empty()).then_some(s)
}

/// Read the embedded Win32 PE `FileVersion` string resource without executing the target binary.
#[must_use]
pub fn read_pe_file_version(path: &Path) -> Option<String> {
    let path_w = to_wide_nul(path);
    let mut dummy: u32 = 0;
    // SAFETY: `path_w` is NUL-terminated UTF-16; `dummy` receives zero per Win32 docs.
    let sz = unsafe { GetFileVersionInfoSizeW(path_w.as_ptr(), &mut dummy) };
    if sz == 0 {
        return None;
    }
    let mut buf = vec![0u32; (sz as usize).div_ceil(4)];
    // SAFETY: 4-byte aligned `buf` has byte capacity `>= sz` as required by `GetFileVersionInfoW`.
    let got = unsafe { GetFileVersionInfoW(path_w.as_ptr(), 0, sz, buf.as_mut_ptr().cast()) };
    if got == 0 {
        return None;
    }

    let trans_q = to_wide_nul(r"\VarFileInfo\Translation");
    let mut t_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
    let mut t_len: u32 = 0;
    // SAFETY: `buf` holds valid version info bytes and `trans_q` is NUL-terminated.
    if unsafe {
        VerQueryValueW(
            buf.as_ptr().cast(),
            trans_q.as_ptr(),
            &mut t_ptr,
            &mut t_len,
        )
    } != 0
        && !t_ptr.is_null()
        && t_len >= 4
    {
        let pair_cnt = (t_len as usize) / 4;
        // SAFETY: `VerQueryValueW` guarantees `pair_cnt` `(u16, u16)` translation pairs inside 4-byte aligned `buf`.
        let pairs = unsafe { std::slice::from_raw_parts(t_ptr.cast::<u16>(), pair_cnt * 2) };
        for chunk in pairs.as_chunks::<2>().0 {
            let sub = format!(
                r"\StringFileInfo\{:04x}{:04x}\FileVersion",
                chunk[0], chunk[1]
            );
            if let Some(v) = query_ver_string(&buf, &sub) {
                return Some(v);
            }
        }
    }

    query_ver_string(&buf, r"\StringFileInfo\040904b0\FileVersion")
        .or_else(|| query_ver_string(&buf, r"\StringFileInfo\040904E4\FileVersion"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synthetic_clean_pe32_plus() -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0] = b'M';
        buf[1] = b'Z';
        let pe = 0x80usize;
        buf[0x3C..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        buf[pe + 20..pe + 22].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        buf[pe + 24..pe + 26].copy_from_slice(&0x020Bu16.to_le_bytes());
        buf[pe + 24 + 108..pe + 24 + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        buf
    }

    #[test]
    fn pe_audit_accepts_clean_pe32_plus_and_rejects_debug_or_symbols() {
        let clean = synthetic_clean_pe32_plus();
        let info = inspect_pe_bytes(&clean, "clean.exe");
        assert!(info.is_ok());
        assert!(info.is_ok_and(|v| v.is_clean_stripped()));

        let mut with_dbg = clean.clone();
        let pe = 0x80usize;
        with_dbg[pe + 24 + 164..pe + 24 + 168].copy_from_slice(&28u32.to_le_bytes());
        let dbg_info = inspect_pe_bytes(&with_dbg, "dbg.exe");
        assert!(dbg_info.is_ok());
        assert!(!dbg_info.map_or(true, |v| v.is_clean_stripped()));

        let mut with_sym = clean;
        with_sym[pe + 16..pe + 20].copy_from_slice(&5u32.to_le_bytes());
        let sym_info = inspect_pe_bytes(&with_sym, "sym.exe");
        assert!(sym_info.is_ok());
        assert!(!sym_info.map_or(true, |v| v.is_clean_stripped()));

        // Structural MSVC DebugDirectory tags (REPRO=16, EX_DLLCHARACTERISTICS=20) are allowed,
        // whereas CodeView (2) must always be rejected.
        let mut pe_sec = synthetic_clean_pe32_plus();
        pe_sec.resize(1024, 0);
        pe_sec[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        pe_sec[pe + 20..pe + 22].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        let sec = pe + 24 + 240;
        pe_sec[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
        pe_sec[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        pe_sec[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        pe_sec[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        pe_sec[pe + 24 + 160..pe + 24 + 164].copy_from_slice(&0x1000u32.to_le_bytes());
        pe_sec[pe + 24 + 164..pe + 24 + 168].copy_from_slice(&56u32.to_le_bytes());
        pe_sec[0x200 + 12..0x200 + 16].copy_from_slice(&16u32.to_le_bytes()); // REPRO
        pe_sec[0x200 + 28 + 12..0x200 + 28 + 16].copy_from_slice(&20u32.to_le_bytes()); // EX_DLLCHARACTERISTICS
        let sec_info = inspect_pe_bytes(&pe_sec, "msvc.exe");
        assert!(sec_info
            .and_then(|v| verify_debug_directory_clean(&pe_sec, v, "msvc.exe"))
            .is_ok());
        pe_sec[0x200 + 28 + 12..0x200 + 28 + 16].copy_from_slice(&2u32.to_le_bytes()); // CODEVIEW
        let cv_info = inspect_pe_bytes(&pe_sec, "cv.exe");
        assert!(cv_info
            .and_then(|v| verify_debug_directory_clean(&pe_sec, v, "cv.exe"))
            .is_err());

        // DWARF `.debug_info` section must always be rejected even when DebugDirectory is empty.
        let mut dwarf_pe = synthetic_clean_pe32_plus();
        dwarf_pe.resize(1024, 0);
        dwarf_pe[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
        let d_sec = pe + 24 + 240;
        dwarf_pe[d_sec..d_sec + 8].copy_from_slice(b".debug_i");
        assert!(verify_pe_sections_clean(&dwarf_pe, "dwarf.exe").is_err());
    }

    #[test]
    fn read_pe_file_version_reads_system_binary_without_executing() {
        let cmd_exe = Path::new(r"C:\Windows\System32\cmd.exe");
        if cmd_exe.is_file() {
            let ver = read_pe_file_version(cmd_exe);
            assert!(ver.is_some(), "expected FileVersion on cmd.exe");
        }
    }

    #[test]
    fn prod_pe_marker_scan_detects_leaked_testing_and_daemon_flags() {
        let mut clean = synthetic_clean_pe32_plus();
        assert!(inspect_prod_pe_markers(&clean, "maint.exe", false).is_ok());
        assert!(inspect_prod_pe_markers(&clean, "maintd-sys.exe", true).is_ok());

        clean.extend_from_slice(b"pal::");
        clean.extend_from_slice(b"testing");
        assert!(inspect_prod_pe_markers(&clean, "maint.exe", false).is_err());

        let mut daemon_pe = synthetic_clean_pe32_plus();
        daemon_pe.extend_from_slice(b"--self");
        daemon_pe.extend_from_slice(b"-test");
        // Allowed inside `maint.exe` (probe strings), strictly banned inside daemons.
        assert!(inspect_prod_pe_markers(&daemon_pe, "maint.exe", false).is_ok());
        assert!(inspect_prod_pe_markers(&daemon_pe, "maintd-sys.exe", true).is_err());
    }
}
