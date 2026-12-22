//! Zero-unsafe read-only ACPI firmware table parsers (`FADT`, `HPET`, `TPM2`) and sealed
//! `FirmwareNodeDesc` projection for Ring 1 non-TCB firmware drivers.

use os_abi::boot_handoff::validate_acpi_sdt_table;
use os_abi::codec::{read_u16_le, read_u32_le, read_u64_le};
use os_abi::constants::{
    ACPI_SDT_HEADER_BYTES, ACPI_SIG_FADT, ACPI_SIG_HPET, ACPI_SIG_TPM2, SVC_COMPAT_ACPI_POWER,
    SVC_COMPAT_TPM2_TIS, SVC_FW_FLAG_NON_TCB_DELEGABLE, SVC_FW_FLAG_READ_ONLY,
    SVC_FW_FLAG_REQUIRES_ATTEST, SVC_FW_NODE_ACPI_POWER, SVC_FW_NODE_HPET_TIMER,
    SVC_FW_NODE_TPM2_TIS,
};
use os_abi::error::KernelErrorCode;
use os_abi::firmware_abi::FirmwareNodeDesc;

/// Parsed ACPI `FACP` (FADT) power-management & SCI interrupt summary (`0` unsafe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FadtInfo {
    pub sci_interrupt: u16,
    pub pm1a_cnt_blk: u32,
    pub pm_tmr_blk: u32,
    pub flags: u32,
    pub low_power_s0_idle: bool,
}

/// Parse ACPI `FACP` (`FADT`) after strict SDT checksum & signature verification.
pub fn parse_fadt(raw: &[u8]) -> Result<FadtInfo, KernelErrorCode> {
    validate_acpi_sdt_table(raw, ACPI_SIG_FADT)?;
    // Minimum FADT v1+ length covering flags at offset 112..116.
    if raw.len() < 116 {
        return Err(KernelErrorCode::InvalidLength);
    }
    let sci_interrupt = read_u16_le(raw, 46);
    let pm1a_cnt_blk = read_u32_le(raw, 64);
    let pm_tmr_blk = read_u32_le(raw, 76);
    let flags = read_u32_le(raw, 112);
    Ok(FadtInfo {
        sci_interrupt,
        pm1a_cnt_blk,
        pm_tmr_blk,
        flags,
        low_power_s0_idle: (flags & (1 << 21)) != 0,
    })
}

/// Parsed ACPI `HPET` high-precision timer block summary (`0` unsafe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HpetInfo {
    pub event_timer_block_id: u32,
    pub base_addr_phys: u64,
    pub hpet_number: u8,
    pub min_clock_tick: u16,
    pub comparator_count: u8,
}

/// Parse ACPI `HPET` table after strict SDT checksum & signature verification.
pub fn parse_hpet(raw: &[u8]) -> Result<HpetInfo, KernelErrorCode> {
    validate_acpi_sdt_table(raw, ACPI_SIG_HPET)?;
    if raw.len() < 56 {
        return Err(KernelErrorCode::InvalidLength);
    }
    let event_timer_block_id = read_u32_le(raw, ACPI_SDT_HEADER_BYTES);
    let base_addr_phys = read_u64_le(raw, ACPI_SDT_HEADER_BYTES + 8);
    if base_addr_phys == 0 || !base_addr_phys.is_multiple_of(4096) {
        return Err(KernelErrorCode::InvalidField);
    }
    let hpet_number = raw[ACPI_SDT_HEADER_BYTES + 16];
    let min_clock_tick = read_u16_le(raw, ACPI_SDT_HEADER_BYTES + 17);
    let comparator_count = (((event_timer_block_id >> 8) & 0x1F) as u8).saturating_add(1);
    Ok(HpetInfo {
        event_timer_block_id,
        base_addr_phys,
        hpet_number,
        min_clock_tick,
        comparator_count,
    })
}

/// Parsed ACPI `TPM2` Trusted Platform Module control-area descriptor (`0` unsafe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Tpm2Info {
    pub platform_class: u16,
    pub control_area_phys: u64,
    pub start_method: u32,
}

/// Parse ACPI `TPM2` table after strict SDT checksum & signature verification.
pub fn parse_tpm2(raw: &[u8]) -> Result<Tpm2Info, KernelErrorCode> {
    validate_acpi_sdt_table(raw, ACPI_SIG_TPM2)?;
    if raw.len() < 52 {
        return Err(KernelErrorCode::InvalidLength);
    }
    let platform_class = read_u16_le(raw, ACPI_SDT_HEADER_BYTES);
    let control_area_phys = read_u64_le(raw, ACPI_SDT_HEADER_BYTES + 4);
    let start_method = read_u32_le(raw, ACPI_SDT_HEADER_BYTES + 12);
    if control_area_phys == 0 || !control_area_phys.is_multiple_of(4096) || start_method == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(Tpm2Info {
        platform_class,
        control_area_phys,
        start_method,
    })
}

/// Project validated ACPI firmware summaries into sealed read-only `FirmwareNodeDesc` records.
pub fn emit_firmware_nodes(
    fadt: Option<&FadtInfo>,
    hpet: Option<&HpetInfo>,
    tpm2: Option<&Tpm2Info>,
    start_uid: u32,
    out: &mut [FirmwareNodeDesc],
) -> Result<usize, KernelErrorCode> {
    if start_uid == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut written = 0usize;
    let mut next_uid = start_uid;
    if let Some(f) = fadt
        && written < out.len()
    {
        out[written] = FirmwareNodeDesc {
            node_uid: next_uid,
            node_kind: SVC_FW_NODE_ACPI_POWER,
            flags: SVC_FW_FLAG_READ_ONLY | SVC_FW_FLAG_NON_TCB_DELEGABLE,
            irq_hint: f.sci_interrupt,
            acpi_sig: *ACPI_SIG_FADT,
            compat_hash: SVC_COMPAT_ACPI_POWER,
            reg_base_phys: u64::from(f.pm1a_cnt_blk),
            reg_len: u64::from(f.pm_tmr_blk != 0) * 4,
            aux_meta: u64::from(f.flags),
            ..FirmwareNodeDesc::empty()
        }
        .seal();
        written += 1;
        next_uid = next_uid
            .checked_add(1)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
    }
    if let Some(h) = hpet
        && written < out.len()
    {
        out[written] = FirmwareNodeDesc {
            node_uid: next_uid,
            node_kind: SVC_FW_NODE_HPET_TIMER,
            flags: SVC_FW_FLAG_READ_ONLY,
            acpi_sig: *ACPI_SIG_HPET,
            reg_base_phys: h.base_addr_phys,
            reg_len: 4096,
            aux_meta: u64::from(h.comparator_count) | (u64::from(h.min_clock_tick) << 16),
            ..FirmwareNodeDesc::empty()
        }
        .seal();
        written += 1;
        next_uid = next_uid
            .checked_add(1)
            .ok_or(KernelErrorCode::QuotaExceeded)?;
    }
    if let Some(t) = tpm2
        && written < out.len()
    {
        out[written] = FirmwareNodeDesc {
            node_uid: next_uid,
            node_kind: SVC_FW_NODE_TPM2_TIS,
            flags: SVC_FW_FLAG_READ_ONLY
                | SVC_FW_FLAG_REQUIRES_ATTEST
                | SVC_FW_FLAG_NON_TCB_DELEGABLE,
            acpi_sig: *ACPI_SIG_TPM2,
            compat_hash: SVC_COMPAT_TPM2_TIS,
            reg_base_phys: t.control_area_phys,
            reg_len: 4096,
            aux_meta: u64::from(t.start_method) | (u64::from(t.platform_class) << 32),
            ..FirmwareNodeDesc::empty()
        }
        .seal();
        written += 1;
    }
    Ok(written)
}
