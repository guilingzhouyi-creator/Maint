//! Zero-heap, `#![no_std]`, `#![forbid(unsafe_code)]` read-only UEFI GPT & legacy MBR partition
//! table prober over any [`BlockTransportPort`] (`os-svc-storage`, `<= 450` lines).

use os_abi::block_abi::BlockTransportPort;
use os_abi::codec::{read_u32_le, read_u64_le};
use os_abi::error::KernelErrorCode;
use os_abi::storage_fs_abi::{PartitionDesc, PartitionScheme};

const SECTOR_BYTES: usize = 512;
const GPT_SIGNATURE: &[u8; 8] = b"EFI PART";
const GPT_MIN_HEADER_SIZE: usize = 92;
const GPT_MAX_ENTRIES: usize = 128;
const MBR_PROTECTIVE_TYPE: u8 = 0xEE;

/// Compact 16-entry reflected IEEE 802.3 CRC32 nibble lookup table (`0xEDB8_8320`, 64 B `.rodata`).
const CRC32_IEEE_NIBBLE_LUT: [u32; 16] = {
    let mut lut = [0u32; 16];
    let mut i = 0u32;
    while i < 16 {
        let mut c = i;
        let mut b = 0u8;
        while b < 4 {
            c = if (c & 1) != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
            b += 1;
        }
        lut[i as usize] = c;
        i += 1;
    }
    lut
};

/// Incremental IEEE 802.3 CRC32 (standard UEFI GPT polynomial `0xEDB8_8320`, `const fn`).
#[inline]
#[must_use]
pub const fn crc32_ieee_update(mut crc: u32, bytes: &[u8]) -> u32 {
    crc = !crc;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        crc = (crc >> 4) ^ CRC32_IEEE_NIBBLE_LUT[((crc ^ (b as u32)) & 0x0F) as usize];
        crc = (crc >> 4) ^ CRC32_IEEE_NIBBLE_LUT[((crc ^ ((b >> 4) as u32)) & 0x0F) as usize];
        i += 1;
    }
    !crc
}

/// One-shot IEEE 802.3 CRC32 (`const fn`, matches UEFI GPT header & partition-array checksums).
#[inline]
#[must_use]
pub const fn crc32_ieee(bytes: &[u8]) -> u32 {
    crc32_ieee_update(0, bytes)
}

#[inline]
fn decode_utf16le_name(raw: &[u8], out: &mut [u8; 32]) -> u8 {
    let mut pos = 0usize;
    let mut i = 0usize;
    while i + 1 < raw.len() && pos < out.len() {
        let unit = u16::from_le_bytes([raw[i], raw[i + 1]]);
        i += 2;
        if unit == 0 {
            break;
        }
        if (0x20..=0x7E).contains(&unit) {
            out[pos] = unit as u8;
            pos += 1;
        } else {
            out[pos] = b'?';
            pos += 1;
        }
    }
    pos as u8
}

#[inline]
fn is_zero_guid(guid: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in guid {
        acc |= b;
    }
    acc == 0
}

/// Strictly read-only GPT / MBR partition table probe over any [`BlockTransportPort`].
///
/// - Unpartitioned disks (e.g. raw `SuperblockRecord` GateOS disks) return `Ok((Raw, 0))`.
/// - Protective MBR (`0xEE`) triggers full GPT header + partition array IEEE CRC32 validation;
///   corrupted/truncated GPT headers fail closed with `InvalidMagic` / `InvalidCrc` / `InvalidField`.
/// - Non-protective MBR returns up to 4 active primary partitions as `Ok((Mbr, count))`.
pub fn probe_partition_table<B: BlockTransportPort>(
    transport: &mut B,
    out: &mut [PartitionDesc],
) -> Result<(PartitionScheme, usize), KernelErrorCode> {
    let geom = transport.geometry();
    geom.validate()?;
    if geom.sector_bytes as usize != SECTOR_BYTES || geom.total_sectors < 2 {
        return Err(KernelErrorCode::InvalidField);
    }

    let mut lba0 = [0u8; SECTOR_BYTES];
    transport.read_sectors(0, &mut lba0)?;
    if lba0[510] != 0x55 || lba0[511] != 0xAA {
        return Ok((PartitionScheme::Raw, 0));
    }

    let mut has_protective_mbr = false;
    for idx in 0..4usize {
        let base = 446 + idx * 16;
        if lba0[base + 4] == MBR_PROTECTIVE_TYPE {
            has_protective_mbr = true;
            break;
        }
    }

    if !has_protective_mbr {
        let mut written = 0usize;
        for idx in 0..4usize {
            let base = 446 + idx * 16;
            let ptype = lba0[base + 4];
            let start = u64::from(read_u32_le(&lba0, base + 8));
            let count = u64::from(read_u32_le(&lba0, base + 12));
            if ptype == 0 || count == 0 {
                continue;
            }
            if start
                .checked_add(count)
                .is_none_or(|e| e > geom.total_sectors)
            {
                return Err(KernelErrorCode::InvalidLength);
            }
            if written < out.len() {
                let mut name = [0u8; 32];
                name[..3].copy_from_slice(b"mbr");
                name[3] = b'1' + (idx as u8);
                out[written] = PartitionDesc {
                    start_lba: start,
                    sector_count: count,
                    type_guid_crc32: u32::from(ptype),
                    part_guid_crc32: 0,
                    index: (idx + 1) as u16,
                    scheme: PartitionScheme::Mbr as u8,
                    flags: lba0[base],
                    name_len: 4,
                    reserved0: [0; 3],
                    name,
                };
                written += 1;
            }
        }
        return Ok((PartitionScheme::Mbr, written));
    }

    // Protective MBR present -> parse and strictly validate UEFI GPT Header at LBA 1.
    let mut lba1 = [0u8; SECTOR_BYTES];
    transport.read_sectors(1, &mut lba1)?;
    if &lba1[0..8] != GPT_SIGNATURE {
        return Err(KernelErrorCode::InvalidMagic);
    }
    let header_size = read_u32_le(&lba1, 12) as usize;
    if !(GPT_MIN_HEADER_SIZE..=SECTOR_BYTES).contains(&header_size) {
        return Err(KernelErrorCode::InvalidLength);
    }
    let stored_hdr_crc = read_u32_le(&lba1, 16);
    let mut hdr_copy = lba1;
    hdr_copy[16..20].fill(0);
    if crc32_ieee(&hdr_copy[..header_size]) != stored_hdr_crc {
        return Err(KernelErrorCode::InvalidCrc);
    }
    let my_lba = read_u64_le(&lba1, 24);
    let first_usable = read_u64_le(&lba1, 40);
    let last_usable = read_u64_le(&lba1, 48);
    let entries_lba = read_u64_le(&lba1, 72);
    let num_entries = read_u32_le(&lba1, 80) as usize;
    let entry_size = read_u32_le(&lba1, 84) as usize;
    let stored_entries_crc = read_u32_le(&lba1, 88);

    if my_lba != 1
        || first_usable > last_usable
        || last_usable >= geom.total_sectors
        || entries_lba < 2
        || num_entries == 0
        || num_entries > GPT_MAX_ENTRIES
        || !(128..=SECTOR_BYTES).contains(&entry_size)
        || !SECTOR_BYTES.is_multiple_of(entry_size)
    {
        return Err(KernelErrorCode::InvalidField);
    }

    let entries_per_sec = SECTOR_BYTES / entry_size;
    let array_bytes = num_entries
        .checked_mul(entry_size)
        .ok_or(KernelErrorCode::InvalidLength)?;
    let array_sectors = array_bytes.div_ceil(SECTOR_BYTES) as u64;
    if entries_lba
        .checked_add(array_sectors)
        .is_none_or(|end| end > geom.total_sectors)
    {
        return Err(KernelErrorCode::InvalidLength);
    }

    // Stream partition entry sectors once: verify full IEEE CRC32 AND extract active partitions.
    let mut running_crc = 0u32;
    let mut remaining_bytes = array_bytes;
    let mut sec_buf = [0u8; SECTOR_BYTES];
    let mut written = 0usize;
    let mut entry_idx = 0usize;

    for s in 0..array_sectors {
        transport.read_sectors(entries_lba + s, &mut sec_buf)?;
        let take_bytes = remaining_bytes.min(SECTOR_BYTES);
        running_crc = crc32_ieee_update(running_crc, &sec_buf[..take_bytes]);
        remaining_bytes -= take_bytes;

        for slot in 0..entries_per_sec {
            if entry_idx >= num_entries {
                break;
            }
            let off = slot * entry_size;
            let raw = &sec_buf[off..off + 128];
            let cur_idx = entry_idx;
            entry_idx += 1;
            if is_zero_guid(&raw[0..16]) {
                continue;
            }
            let start_lba = read_u64_le(raw, 32);
            let end_lba = read_u64_le(raw, 40);
            if start_lba == 0 || end_lba < start_lba || end_lba >= geom.total_sectors {
                return Err(KernelErrorCode::InvalidLength);
            }
            let sector_count = end_lba - start_lba + 1;
            let attrs = read_u64_le(raw, 48);
            if written < out.len() {
                let mut name = [0u8; 32];
                let name_len = decode_utf16le_name(&raw[56..128], &mut name);
                out[written] = PartitionDesc {
                    start_lba,
                    sector_count,
                    type_guid_crc32: crc32_ieee(&raw[0..16]),
                    part_guid_crc32: crc32_ieee(&raw[16..32]),
                    index: (cur_idx + 1) as u16,
                    scheme: PartitionScheme::Gpt as u8,
                    flags: (attrs & 0xFF) as u8,
                    name_len,
                    reserved0: [0; 3],
                    name,
                };
                written += 1;
            }
        }
    }

    if running_crc != stored_entries_crc {
        return Err(KernelErrorCode::InvalidCrc);
    }
    Ok((PartitionScheme::Gpt, written))
}
