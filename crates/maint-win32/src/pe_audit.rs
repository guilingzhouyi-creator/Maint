use maint_core::error::{MaintError, Result};
use std::fs;
use std::path::Path;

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
    #[must_use]
    pub const fn is_clean_stripped(&self) -> bool {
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
    let magic = u16::from_le_bytes([bytes[pe + 24], bytes[pe + 25]]);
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

/// Read an executable from disk and enforce stripped PE32+ (`DebugDirectory == 0` and zero COFF symbols).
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
    if info.debug_rva != 0 || info.debug_size != 0 {
        return Err(MaintError::InvalidConfig(format!(
            "Unexpected PE DebugDirectory in {label}: rva={} size={}",
            info.debug_rva, info.debug_size
        )));
    }
    Ok(info)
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
        buf[pe + 24..pe + 26].copy_from_slice(&0x020Bu16.to_le_bytes());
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
    }
}
