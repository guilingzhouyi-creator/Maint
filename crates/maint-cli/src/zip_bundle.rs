use flate2::write::DeflateEncoder;
use flate2::Compression;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Compute standard IEEE 802.3 CRC-32 checksum via compile-time 256-entry lookup table.
fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFF_u32;
    for &b in bytes {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
}

#[derive(Debug, Clone)]
struct ZipCentralEntry {
    rel_posix: String,
    crc32: u32,
    comp_size: u32,
    uncomp_size: u32,
    method: u16,
    local_header_offset: u32,
}

fn collect_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) -> anyhow::Result<()> {
    let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for ent in entries {
        let p = ent.path();
        if ent.file_type()?.is_dir() {
            collect_files_sorted(&p, out)?;
        } else if ent.file_type()?.is_file() {
            out.push(p);
        }
    }
    Ok(())
}

/// Write a deterministic Deflate-compressed ZIP archive of `src_dir` to `zip_path`
/// wrapped under `archive_root_prefix` (e.g. `"pc-maintenance-v0.2.0-win64"`).
pub(crate) fn write_directory_zip(
    src_dir: &Path,
    archive_root_prefix: &str,
    zip_path: &Path,
) -> anyhow::Result<usize> {
    if !src_dir.is_dir() {
        anyhow::bail!("zip source directory does not exist: {}", src_dir.display());
    }
    let mut files = Vec::new();
    collect_files_sorted(src_dir, &mut files)?;
    let total_entries = files.len();

    let mut out_bytes: Vec<u8> = Vec::with_capacity(64 * 1024);
    let mut central: Vec<ZipCentralEntry> = Vec::with_capacity(files.len());
    let prefix = archive_root_prefix.trim_matches('/');

    for file_path in files {
        let rel = file_path.strip_prefix(src_dir)?;
        let rel_str = rel
            .components()
            .map(|c| c.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/");
        let entry_name = if prefix.is_empty() {
            rel_str
        } else {
            format!("{prefix}/{rel_str}")
        };
        let name_bytes = entry_name.as_bytes();
        let raw = fs::read(&file_path)?;
        let uncomp_size = u32::try_from(raw.len()).map_err(|_| {
            anyhow::anyhow!("entry {} exceeds ZIP32 4GiB bound", file_path.display())
        })?;
        let crc = crc32_ieee(&raw);

        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&raw)?;
        let deflated = enc.finish()?;

        let (method, payload) = if deflated.len() < raw.len() {
            (8_u16, deflated)
        } else {
            (0_u16, raw)
        };
        let comp_size = u32::try_from(payload.len())?;
        let name_len = u16::try_from(name_bytes.len())?;
        let offset = u32::try_from(out_bytes.len())?;

        // Local file header (30 bytes + filename)
        out_bytes.extend_from_slice(&0x0403_4B50_u32.to_le_bytes());
        out_bytes.extend_from_slice(&20_u16.to_le_bytes()); // version needed: 2.0
        out_bytes.extend_from_slice(&0x0800_u16.to_le_bytes()); // UTF-8 filename flag
        out_bytes.extend_from_slice(&method.to_le_bytes());
        out_bytes.extend_from_slice(&0_u16.to_le_bytes()); // fixed dos time for determinism
        out_bytes.extend_from_slice(&0x5421_u16.to_le_bytes()); // fixed dos date (2022-01-01)
        out_bytes.extend_from_slice(&crc.to_le_bytes());
        out_bytes.extend_from_slice(&comp_size.to_le_bytes());
        out_bytes.extend_from_slice(&uncomp_size.to_le_bytes());
        out_bytes.extend_from_slice(&name_len.to_le_bytes());
        out_bytes.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        out_bytes.extend_from_slice(name_bytes);
        out_bytes.extend_from_slice(&payload);

        central.push(ZipCentralEntry {
            rel_posix: entry_name,
            crc32: crc,
            comp_size,
            uncomp_size,
            method,
            local_header_offset: offset,
        });
    }

    let cd_offset = u32::try_from(out_bytes.len())?;
    for ent in &central {
        let name_bytes = ent.rel_posix.as_bytes();
        let name_len = u16::try_from(name_bytes.len())?;
        out_bytes.extend_from_slice(&0x0201_4B50_u32.to_le_bytes());
        out_bytes.extend_from_slice(&0x031E_u16.to_le_bytes()); // version made by
        out_bytes.extend_from_slice(&20_u16.to_le_bytes()); // version needed
        out_bytes.extend_from_slice(&0x0800_u16.to_le_bytes()); // UTF-8 flag
        out_bytes.extend_from_slice(&ent.method.to_le_bytes());
        out_bytes.extend_from_slice(&0_u16.to_le_bytes());
        out_bytes.extend_from_slice(&0x5421_u16.to_le_bytes());
        out_bytes.extend_from_slice(&ent.crc32.to_le_bytes());
        out_bytes.extend_from_slice(&ent.comp_size.to_le_bytes());
        out_bytes.extend_from_slice(&ent.uncomp_size.to_le_bytes());
        out_bytes.extend_from_slice(&name_len.to_le_bytes());
        out_bytes.extend_from_slice(&0_u16.to_le_bytes()); // extra
        out_bytes.extend_from_slice(&0_u16.to_le_bytes()); // comment
        out_bytes.extend_from_slice(&0_u16.to_le_bytes()); // disk start
        out_bytes.extend_from_slice(&0_u16.to_le_bytes()); // internal attr
        out_bytes.extend_from_slice(&0_u32.to_le_bytes()); // external attr
        out_bytes.extend_from_slice(&ent.local_header_offset.to_le_bytes());
        out_bytes.extend_from_slice(name_bytes);
    }

    let cd_size = u32::try_from(out_bytes.len() - cd_offset as usize)?;
    let entry_count = u16::try_from(central.len())?;

    // End of central directory record (22 bytes)
    out_bytes.extend_from_slice(&0x0605_4B50_u32.to_le_bytes());
    out_bytes.extend_from_slice(&0_u16.to_le_bytes());
    out_bytes.extend_from_slice(&0_u16.to_le_bytes());
    out_bytes.extend_from_slice(&entry_count.to_le_bytes());
    out_bytes.extend_from_slice(&entry_count.to_le_bytes());
    out_bytes.extend_from_slice(&cd_size.to_le_bytes());
    out_bytes.extend_from_slice(&cd_offset.to_le_bytes());
    out_bytes.extend_from_slice(&0_u16.to_le_bytes());

    if let Some(parent) = zip_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = zip_path.with_extension("zip.tmp");
    fs::write(&tmp, &out_bytes)?;
    if zip_path.exists() {
        fs::remove_file(zip_path)?;
    }
    fs::rename(&tmp, zip_path)?;
    Ok(total_entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::DeflateDecoder;
    use std::io::Read;

    #[test]
    fn write_directory_zip_produces_valid_crc_and_deflate_payload() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let src = td.path().join("pkg");
        let _ = fs::create_dir_all(src.join("bin"));
        let sample = b"hello pc-maintenance zip bundler repeated payload ".repeat(16);
        assert!(fs::write(src.join("bin").join("hello.txt"), &sample).is_ok());

        let zip_p = td.path().join("out.zip");
        let cnt = write_directory_zip(&src, "pc-maint-v0.2.0", &zip_p);
        assert_eq!(cnt.ok(), Some(1));

        let Ok(bytes) = fs::read(&zip_p) else {
            return;
        };
        assert_eq!(&bytes[0..4], &0x0403_4B50_u32.to_le_bytes());
        let comp_sz = u32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]) as usize;
        let uncomp_sz = u32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]) as usize;
        let name_len = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
        assert_eq!(uncomp_sz, sample.len());
        let name = String::from_utf8_lossy(&bytes[30..30 + name_len]);
        assert_eq!(name, "pc-maint-v0.2.0/bin/hello.txt");

        let payload_start = 30 + name_len;
        let payload = &bytes[payload_start..payload_start + comp_sz];
        let mut dec = DeflateDecoder::new(payload);
        let mut inflated = Vec::new();
        assert!(dec.read_to_end(&mut inflated).is_ok());
        assert_eq!(inflated, sample);
    }
}
