//! Pure-safe `#![no_std]` UEFI boot-handoff, template-segment, and `BOOTMODE.CFG` validators
//! shared between `os-boot-uefi.efi` runtime and host contract tests (`0` unsafe, `0` heap).

use os_abi::boot::MemoryMapEntry;
use os_abi::boot_handoff::{ELF_PF_W, ELF_PF_X};
use os_abi::codec::{read_u32_le, read_u64_le};
use os_abi::constants::{
    ABI_PAGE_BYTES, KERN_MEM_TYPE_ACPI_RECLAIM, KERN_MEM_TYPE_FW_RESERVED, KERN_MEM_TYPE_MMIO,
    KERN_MEM_TYPE_RESERVED, KERN_MEM_TYPE_USABLE,
};
use os_abi::error::KernelErrorCode;

use crate::Elf64ParsedImage;

const EFI_MEM_DESC_MIN_BYTES: usize = 40;

/// Parse raw UEFI `GetMemoryMap` bytes into `MemoryMapEntry` records with strict fail-closed checks:
/// - Rejects `desc_size < 40`, empty buffers, or trailing partial descriptor bytes.
/// - Rejects `num_pages * 4096` or `phys_start + len` overflow.
/// - Rejects entry overflow past `out.len()` (never silently truncates 65+ entries).
#[inline(never)]
pub fn parse_efi_memmap_raw(
    bytes: &[u8],
    desc_size: usize,
    out: &mut [MemoryMapEntry],
) -> Result<usize, KernelErrorCode> {
    if raw_slice_err(bytes, desc_size) {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut written = 0usize;
    let mut off = 0usize;
    while off < bytes.len() {
        let mem_type_raw = read_u32_le(bytes, off);
        let phys_start = read_u64_le(bytes, off + 8);
        let num_pages = read_u64_le(bytes, off + 24);
        let len = num_pages
            .checked_mul(ABI_PAGE_BYTES as u64)
            .ok_or(KernelErrorCode::InvalidLength)?;
        if len > 0 {
            phys_start
                .checked_add(len)
                .ok_or(KernelErrorCode::InvalidLength)?;
            let Some(slot) = out.get_mut(written) else {
                return Err(KernelErrorCode::QuotaExceeded);
            };
            let mem_type = match mem_type_raw {
                7 => KERN_MEM_TYPE_USABLE,
                9 => KERN_MEM_TYPE_ACPI_RECLAIM,
                11 | 12 => KERN_MEM_TYPE_MMIO,
                1..=6 => KERN_MEM_TYPE_FW_RESERVED,
                _ => KERN_MEM_TYPE_RESERVED,
            };
            *slot = MemoryMapEntry {
                base_phys: phys_start,
                len_bytes: len,
                mem_type,
                flags: 0,
                reserved0: 0,
                entry_crc32c: 0,
                reserved1: [0; 24],
            };
            let raw = slot.to_le_bytes();
            slot.entry_crc32c = read_u32_le(&raw, 20);
            written += 1;
        }
        off += desc_size;
    }
    if written == 0 {
        return Err(KernelErrorCode::InvalidLength);
    }
    Ok(written)
}

#[inline(always)]
const fn raw_slice_err(bytes: &[u8], desc_size: usize) -> bool {
    desc_size < EFI_MEM_DESC_MIN_BYTES || bytes.is_empty() || !bytes.len().is_multiple_of(desc_size)
}

/// Strictly validate ELF64 `PT_LOAD` segments staged as a `BootImageCatalog` template:
/// - At most 1 `RO`, 1 `RX`, and 1 `RW` segment (no silent overwrite of duplicate classes).
/// - Mandatory `RX` segment.
/// - Zero-`.data` law: any `RW` segment MUST have `file_len == 0` (`.bss` only).
/// - Overflow-safe page count `1..=u16::MAX`.
#[inline(never)]
pub fn validate_template_segments(parsed: &Elf64ParsedImage) -> Result<(), KernelErrorCode> {
    if parsed.load_count == 0 || parsed.load_count > parsed.load_segments.len() {
        return Err(KernelErrorCode::InvalidLength);
    }
    let mut seen = 0u8;
    for &seg in &parsed.load_segments[..parsed.load_count] {
        let page_off = (seg.vaddr & (ABI_PAGE_BYTES as u64 - 1)) as usize;
        let mem_len = usize::try_from(seg.mem_len).map_err(|_| KernelErrorCode::InvalidLength)?;
        let pages = page_off
            .checked_add(mem_len)
            .ok_or(KernelErrorCode::InvalidLength)?
            .div_ceil(ABI_PAGE_BYTES);
        if pages == 0 || pages > usize::from(u16::MAX) {
            return Err(KernelErrorCode::InvalidLength);
        }
        let bit = if (seg.flags & ELF_PF_W) != 0 {
            if seg.file_len != 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            1u8
        } else if (seg.flags & ELF_PF_X) != 0 {
            2u8
        } else {
            4u8
        };
        if (seen & bit) != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        seen |= bit;
    }
    if (seen & 2) == 0 {
        return Err(KernelErrorCode::InvalidField);
    }
    Ok(())
}

#[inline(never)]
fn parse_strict_u16(b: &[u8]) -> Option<u16> {
    if b.is_empty() {
        return None;
    }
    let mut v = 0u16;
    for &c in b {
        let d = c.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u16::from(d))?;
    }
    Some(v)
}

#[inline(never)]
fn eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// Strictly parse `\EFI\OS\BOOTMODE.CFG` using exact ASCII whitespace-delimited tokens.
///
/// Accepts either:
/// - Positional form: `<DESKTOP|INTERACTIVE|DIRECT_CONSOLE|SELFCHECK> [WxH] [DEV|PROD]`
/// - Strict KV form: `mode=<...> [res=WxH] [profile=DEV|PROD]` (rejects unknown/duplicate keys)
///
/// Returns `(mode_flags, req_w, req_h)` where bit 7 (`0x80`) enables `dev_mode` ONLY when an
/// exact `DEV` token/profile is present without any conflicting `PROD` or unknown token.
#[inline(never)]
#[must_use]
pub fn parse_bootmode_cfg_strict(raw: &[u8]) -> (u8, u16, u16) {
    let (mut i, n) = (0usize, raw.len());
    let (mut mode, mut mode_set, mut tok_idx) = (0u8, false, 0u8);
    let (mut rw, mut rh) = (0u16, 0u16);
    let (mut saw_kv, mut saw_pos, mut profile_set) = (false, false, false);
    let mut flags = 0u8; // bit0=DEV, bit1=PROD, bit2=INVALID
    while i < n {
        while i < n && raw[i] <= b' ' {
            i += 1;
        }
        let start = i;
        while i < n && raw[i] > b' ' {
            i += 1;
        }
        if start == i {
            break;
        }
        let tok = &raw[start..i];
        if let Some((k, v)) = split_kv_token(tok) {
            if saw_pos {
                return (0, 0, 0);
            }
            saw_kv = true;
            if eq_bytes(k, b"mode") {
                if mode_set {
                    return (0, 0, 0);
                }
                let Some(m) = parse_mode_value(v) else {
                    return (0, 0, 0);
                };
                mode = m;
                mode_set = true;
            } else if eq_bytes(k, b"res") {
                if rw != 0 {
                    return (0, 0, 0);
                }
                let Some((w, h)) = parse_res_token(v) else {
                    return (0, 0, 0);
                };
                rw = w;
                rh = h;
            } else if eq_bytes(k, b"profile") {
                if profile_set {
                    return (0, 0, 0);
                }
                profile_set = true;
                if eq_bytes(v, b"PROD") {
                    flags |= 2;
                } else if eq_bytes(v, b"DEV") {
                    flags |= 1;
                } else {
                    return (0, 0, 0);
                }
            } else {
                flags |= 4;
            }
        } else {
            if saw_kv {
                return (0, 0, 0);
            }
            saw_pos = true;
            if tok_idx == 0 && !mode_set {
                let Some(m) = parse_mode_value(tok) else {
                    return (0, 0, 0);
                };
                mode = m;
                mode_set = true;
            } else if eq_bytes(tok, b"PROD") {
                flags |= 2;
            } else if eq_bytes(tok, b"DEV") {
                flags |= 1;
            } else if rw == 0
                && let Some((w, h)) = parse_res_token(tok)
            {
                rw = w;
                rh = h;
            } else {
                flags |= 4;
            }
        }
        tok_idx = tok_idx.saturating_add(1);
    }
    if tok_idx == 0 || !mode_set {
        return (0, 0, 0);
    }
    (mode | if flags == 1 { 0x80 } else { 0 }, rw, rh)
}

#[inline(never)]
fn parse_mode_value(tok: &[u8]) -> Option<u8> {
    if eq_bytes(tok, b"DESKTOP") {
        Some(2)
    } else if eq_bytes(tok, b"INTERACTIVE") || eq_bytes(tok, b"DIRECT_CONSOLE") {
        Some(1)
    } else if eq_bytes(tok, b"SELFCHECK") {
        Some(0)
    } else {
        None
    }
}

#[inline(never)]
fn split_kv_token(tok: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut eq = 0usize;
    while eq < tok.len() {
        if tok[eq] == b'=' {
            return (eq > 0 && eq + 1 < tok.len()).then_some((&tok[..eq], &tok[eq + 1..]));
        }
        eq += 1;
    }
    None
}

#[inline(never)]
fn parse_res_token(tok: &[u8]) -> Option<(u16, u16)> {
    let mut xp = 0usize;
    while xp < tok.len() {
        if (tok[xp] | 0x20) == b'x' {
            let w = parse_strict_u16(&tok[..xp])?;
            let h = parse_strict_u16(&tok[xp + 1..])?;
            return (w > 0 && h > 0).then_some((w, h));
        }
        xp += 1;
    }
    None
}

// ── Consolidated Submodule: `slot_select` ─────────────────────────────────────
/// A/B boot slot selector with monotonic `min_security_version` anti-rollback and rescue fallback.
pub mod slot_select {
    use os_abi::crypto::ct_eq;
    use os_abi::error::KernelErrorCode;

    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum BootSlotId {
        SlotA = 0,
        SlotB = 1,
        Rescue = 2,
    }

    /// Sealed boot slot metadata verified against hardware/policy `min_security_version`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BootSlotMeta {
        pub slot: BootSlotId,
        pub security_version: u32,
        pub kernel_sha256: [u8; 32],
        pub expected_sha256: [u8; 32],
        pub verified_signature: bool,
        pub boot_attempts_left: u8,
        pub marked_good: bool,
    }

    impl BootSlotMeta {
        #[must_use]
        pub fn is_bootable(&self, min_security_version: u32) -> bool {
            self.verified_signature
                && self.security_version >= min_security_version
                && (self.marked_good || self.boot_attempts_left > 0)
                && ct_eq(&self.kernel_sha256, &self.expected_sha256)
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SlotSelection {
        pub chosen: BootSlotId,
        pub security_version: u32,
        pub fell_back: bool,
    }

    /// Select the highest-priority valid slot obeying `min_security_version` anti-rollback:
    /// preferred slot -> alternate A/B slot -> read-only rescue slot -> fail-closed `InvalidPolicy`.
    pub fn select_boot_slot(
        preferred: BootSlotId,
        slot_a: &BootSlotMeta,
        slot_b: &BootSlotMeta,
        rescue: &BootSlotMeta,
        min_security_version: u32,
    ) -> Result<SlotSelection, KernelErrorCode> {
        let order: [&BootSlotMeta; 3] = match preferred {
            BootSlotId::SlotA => [slot_a, slot_b, rescue],
            BootSlotId::SlotB => [slot_b, slot_a, rescue],
            BootSlotId::Rescue => [rescue, slot_a, slot_b],
        };
        for (idx, candidate) in order.iter().enumerate() {
            if candidate.is_bootable(min_security_version) {
                return Ok(SlotSelection {
                    chosen: candidate.slot,
                    security_version: candidate.security_version,
                    fell_back: idx > 0,
                });
            }
        }
        Err(KernelErrorCode::InvalidPolicy)
    }

    /// Magic header for CRC32C-sealed A/B boot health commit records (`"GBH1"`).
    pub const BOOT_HEALTH_RECORD_MAGIC: u32 = 0x3148_4247;
    /// Default trial boot budget before an unconfirmed A/B slot falls back automatically.
    pub const BOOT_DEFAULT_TRIAL_ATTEMPTS: u8 = 3;

    /// Stateful A/B + Rescue boot-slot table with trial attempt accounting, monotonic anti-rollback
    /// ratchet (`min_security_version`), and CRC32C-sealed health commit persistence.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BootSlotTable {
        pub preferred: BootSlotId,
        pub active: BootSlotId,
        pub min_security_version: u32,
        pub commit_epoch: u64,
        pub slots: [BootSlotMeta; 3],
    }

    impl BootSlotTable {
        #[must_use]
        pub const fn new(
            preferred: BootSlotId,
            slot_a: BootSlotMeta,
            slot_b: BootSlotMeta,
            rescue: BootSlotMeta,
            min_security_version: u32,
        ) -> Self {
            Self {
                preferred,
                active: preferred,
                min_security_version,
                commit_epoch: 1,
                slots: [slot_a, slot_b, rescue],
            }
        }

        #[must_use]
        pub const fn slot(&self, id: BootSlotId) -> &BootSlotMeta {
            &self.slots[id as usize]
        }

        /// Select the highest-priority bootable slot and consume one trial attempt if it is not yet
        /// confirmed healthy (`!marked_good`). Automatically falls back when attempts reach 0.
        pub fn begin_boot_attempt(&mut self) -> Result<SlotSelection, KernelErrorCode> {
            let sel = select_boot_slot(
                self.preferred,
                &self.slots[0],
                &self.slots[1],
                &self.slots[2],
                self.min_security_version,
            )?;
            self.active = sel.chosen;
            let meta = &mut self.slots[sel.chosen as usize];
            if !meta.marked_good && meta.boot_attempts_left > 0 {
                meta.boot_attempts_left -= 1;
            }
            Ok(sel)
        }

        /// Commit post-boot health for `slot`: marks it good, refreshes trial attempts, advances
        /// `commit_epoch`, updates `preferred`, and ratchets `min_security_version` monotonically.
        pub fn commit_boot_healthy(
            &mut self,
            slot: BootSlotId,
            new_min_security_version: u32,
        ) -> Result<u64, KernelErrorCode> {
            if new_min_security_version < self.min_security_version {
                return Err(KernelErrorCode::PolicyDowngradeDenied);
            }
            let meta = &mut self.slots[slot as usize];
            if !meta.verified_signature
                || meta.security_version < new_min_security_version
                || !ct_eq(&meta.kernel_sha256, &meta.expected_sha256)
            {
                return Err(KernelErrorCode::InvalidPolicy);
            }
            let next_epoch = self
                .commit_epoch
                .checked_add(1)
                .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
            meta.marked_good = true;
            meta.boot_attempts_left = BOOT_DEFAULT_TRIAL_ATTEMPTS;
            self.min_security_version = new_min_security_version;
            if slot != BootSlotId::Rescue {
                self.preferred = slot;
            }
            self.active = slot;
            self.commit_epoch = next_epoch;
            Ok(self.commit_epoch)
        }

        /// Record an explicit post-handoff boot failure on `slot`: clears `marked_good` and zeroes
        /// remaining trial attempts so the next boot automatically rolls back to the alternate slot.
        pub fn mark_slot_failed(&mut self, slot: BootSlotId) -> Result<u64, KernelErrorCode> {
            let next_epoch = self
                .commit_epoch
                .checked_add(1)
                .ok_or(KernelErrorCode::PolicyEpochOverflow)?;
            let meta = &mut self.slots[slot as usize];
            meta.marked_good = false;
            meta.boot_attempts_left = 0;
            self.commit_epoch = next_epoch;
            Ok(self.commit_epoch)
        }

        /// Encode compact CRC32C-sealed 40-byte boot health summary for NVRAM / ESP persistence.
        #[must_use]
        pub fn encode_health_record(&self) -> [u8; 40] {
            let mut out = [0u8; 40];
            out[0..4].copy_from_slice(&BOOT_HEALTH_RECORD_MAGIC.to_le_bytes());
            out[4] = self.preferred as u8;
            out[5] = self.active as u8;
            out[6] = (u8::from(self.slots[0].marked_good))
                | (u8::from(self.slots[1].marked_good) << 1)
                | (u8::from(self.slots[2].marked_good) << 2);
            out[7] = 0;
            out[8..12].copy_from_slice(&self.min_security_version.to_le_bytes());
            out[12..20].copy_from_slice(&self.commit_epoch.to_le_bytes());
            out[20..24].copy_from_slice(&self.slots[0].security_version.to_le_bytes());
            out[24..28].copy_from_slice(&self.slots[1].security_version.to_le_bytes());
            out[28..32].copy_from_slice(&self.slots[2].security_version.to_le_bytes());
            out[32] = self.slots[0].boot_attempts_left;
            out[33] = self.slots[1].boot_attempts_left;
            out[34] = self.slots[2].boot_attempts_left;
            let crc = os_abi::codec::crc32c_abi(&out[..36]);
            out[36..40].copy_from_slice(&crc.to_le_bytes());
            out
        }

        /// Verify and apply a persisted 40-byte health record (rejects bad magic/CRC, reserved bits,
        /// epoch/SV rollback, per-slot SV mismatch, or promoting an unverified slot to `marked_good`).
        pub fn apply_sealed_health_record(
            &mut self,
            raw: &[u8; 40],
        ) -> Result<(), KernelErrorCode> {
            let magic = os_abi::codec::read_u32_le(raw, 0);
            if magic != BOOT_HEALTH_RECORD_MAGIC || raw[7] != 0 || raw[35] != 0 {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if (raw[6] & !0x07) != 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let expected_crc = os_abi::codec::read_u32_le(raw, 36);
            if os_abi::codec::crc32c_abi(&raw[..36]) != expected_crc {
                return Err(KernelErrorCode::InvalidCrc);
            }
            let min_sv = os_abi::codec::read_u32_le(raw, 8);
            if min_sv < self.min_security_version {
                return Err(KernelErrorCode::PolicyDowngradeDenied);
            }
            let epoch = os_abi::codec::read_u64_le(raw, 12);
            if epoch == 0 || epoch < self.commit_epoch {
                return Err(KernelErrorCode::PolicyDowngradeDenied);
            }
            if epoch == u64::MAX {
                return Err(KernelErrorCode::PolicyEpochOverflow);
            }
            let pref = match raw[4] {
                0 => BootSlotId::SlotA,
                1 => BootSlotId::SlotB,
                2 => BootSlotId::Rescue,
                _ => return Err(KernelErrorCode::InvalidField),
            };
            let active = match raw[5] {
                0 => BootSlotId::SlotA,
                1 => BootSlotId::SlotB,
                2 => BootSlotId::Rescue,
                _ => return Err(KernelErrorCode::InvalidField),
            };
            // Validate per-slot sealed security_version & promotion eligibility BEFORE mutating `self`.
            for (i, slot_meta) in self.slots.iter().enumerate() {
                let sealed_sv = os_abi::codec::read_u32_le(raw, 20 + i * 4);
                if sealed_sv != slot_meta.security_version {
                    return Err(KernelErrorCode::IdentityMismatch);
                }
                let wants_good = ((raw[6] >> i) & 1) != 0;
                if wants_good
                    && (!slot_meta.verified_signature
                        || slot_meta.security_version < min_sv
                        || !ct_eq(&slot_meta.kernel_sha256, &slot_meta.expected_sha256))
                {
                    return Err(KernelErrorCode::InvalidPolicy);
                }
            }
            self.preferred = pref;
            self.active = active;
            self.min_security_version = min_sv;
            self.commit_epoch = epoch;
            for i in 0..3 {
                self.slots[i].marked_good = ((raw[6] >> i) & 1) != 0;
                self.slots[i].boot_attempts_left = raw[32 + i];
            }
            Ok(())
        }
    }
}

// ── Consolidated Submodule: `chain_verify` ─────────────────────────────────────
/// End-to-end measured boot chain verifier (`BootChainVerifier`, zero unsafe, `#![no_std]`).
///
/// Combines A/B anti-rollback slot selection, live SHA-256 measurement of `KERNEL.ELF`,
/// strict ELF64 W^X validation, normalized memory map verification, and CRC32C sealing of
/// `FirmwareAttest` and `KernelBootInfo`.
pub mod chain_verify {
    use os_abi::boot::{BootRingTable, MemoryMapEntry};
    use os_abi::boot_handoff::normalize_memory_map;
    use os_abi::boot_info::{FirmwareAttest, KernelBootInfo};
    use os_abi::constants::{
        ABI_BOOT_MAGIC, ABI_FW_ATTEST_MAGIC, ABI_PAGE_SHIFT_4K, ABI_VERSION, KERN_ARCH_X86_64,
        KERN_BOOT_FLAG_STRICT_ABI, KERN_BOOT_FLAG_ZERO_PTY,
    };
    use os_abi::crypto::{ct_eq, is_entropy_healthy, sha256};
    use os_abi::error::KernelErrorCode;

    use crate::elf64::{Elf64ParsedImage, parse_and_validate_elf64};
    use crate::slot_select::{BootSlotId, BootSlotMeta, SlotSelection, select_boot_slot};

    /// Input bundle passed to [`BootChainVerifier::verify_and_seal`].
    #[derive(Debug, Clone, Copy)]
    pub struct BootChainInput<'a> {
        pub preferred_slot: BootSlotId,
        pub slot_a: BootSlotMeta,
        pub slot_b: BootSlotMeta,
        pub rescue: BootSlotMeta,
        pub min_security_version: u32,
        pub kernel_elf_bytes: &'a [u8],
        pub expected_kernel_sha256: Option<[u8; 32]>,
        pub raw_memmap: &'a [MemoryMapEntry],
        pub hhdm_offset: u64,
        pub boot_epoch_secs: u64,
        pub entropy_seed: [u8; 32],
        pub boot_policy_sha256: [u8; 32],
        pub mem_map_phys_addr: u64,
        pub boot_ring_table_phys: u64,
        pub root_cnode_phys: u64,
        pub acpi_or_dtb_phys: u64,
        pub firmware_attest_phys: u64,
        pub hw_topology_phys: u64,
        pub kernel_cmd_ring_phys: u64,
    }

    /// Verified & CRC32C-sealed artifacts ready for `ExitBootServices` + higher-half kernel jump.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct VerifiedBootArtifacts {
        pub slot_selection: SlotSelection,
        pub kernel_sha256: [u8; 32],
        pub elf: Elf64ParsedImage,
        pub normalized_memmap_count: usize,
        pub attest: FirmwareAttest,
        pub boot_info: KernelBootInfo,
    }

    /// Stateless measured-boot chain verifier.
    pub struct BootChainVerifier;

    impl BootChainVerifier {
        /// Execute full measured boot verification and emit sealed `FirmwareAttest` & `KernelBootInfo`.
        pub fn verify_and_seal(
            input: &BootChainInput<'_>,
            normalized_memmap_out: &mut [MemoryMapEntry],
        ) -> Result<VerifiedBootArtifacts, KernelErrorCode> {
            if !is_entropy_healthy(&input.entropy_seed) {
                return Err(KernelErrorCode::EntropyUnavailable);
            }
            let slot_selection = select_boot_slot(
                input.preferred_slot,
                &input.slot_a,
                &input.slot_b,
                &input.rescue,
                input.min_security_version,
            )?;
            let kernel_sha256 = sha256(input.kernel_elf_bytes);
            if let Some(expected) = input.expected_kernel_sha256
                && !ct_eq(&kernel_sha256, &expected)
            {
                return Err(KernelErrorCode::InvalidCrc);
            }
            let elf = parse_and_validate_elf64(input.kernel_elf_bytes)?;
            let normalized_memmap_count =
                normalize_memory_map(input.raw_memmap, normalized_memmap_out)?;
            if normalized_memmap_count == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            // Derive deterministic PCR root digest chaining kernel digest and boot policy digest.
            let mut pcr_input = [0u8; 64];
            pcr_input[..32].copy_from_slice(&kernel_sha256);
            pcr_input[32..64].copy_from_slice(&input.boot_policy_sha256);
            let tpm2_pcr_root = sha256(&pcr_input);

            let attest = FirmwareAttest {
                magic: ABI_FW_ATTEST_MAGIC,
                abi_version: ABI_VERSION,
                flags: 1,
                kernel_image_sha256: kernel_sha256,
                tpm2_pcr_root,
                boot_policy_sha256: input.boot_policy_sha256,
                reserved0: 0,
                attested_tick: input.boot_epoch_secs,
                crc32c: 0,
                reserved1: 0,
            }
            .seal_const();
            attest.validate()?;

            let boot_info = KernelBootInfo {
                magic: ABI_BOOT_MAGIC,
                abi_version: ABI_VERSION,
                arch_id: KERN_ARCH_X86_64,
                page_shift: ABI_PAGE_SHIFT_4K,
                hw_caps_flags: 0,
                reserved0: 0,
                mem_map_entries: normalized_memmap_count as u32,
                mem_map_phys_addr: input.mem_map_phys_addr,
                boot_ring_table_phys: input.boot_ring_table_phys,
                root_cnode_phys: input.root_cnode_phys,
                hhdm_offset: input.hhdm_offset,
                acpi_or_dtb_phys: input.acpi_or_dtb_phys,
                boot_epoch_secs: input.boot_epoch_secs,
                boot_flags: KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI,
                firmware_attest_phys: input.firmware_attest_phys,
                hw_topology_phys: input.hw_topology_phys,
                root_cnode_slot_count: 64,
                root_cnode_radix_bits: 6,
                root_cnode_guard_bits: 0,
                boot_ring_count: 1,
                entropy_seed: input.entropy_seed,
                mem_map_entry_size: core::mem::size_of::<MemoryMapEntry>() as u16,
                boot_ring_entry_size: core::mem::size_of::<BootRingTable>() as u16,
                reserved1: 0,
                kernel_cmd_ring_phys: input.kernel_cmd_ring_phys,
                kernel_cmd_ring_len: 64,
                reserved2: 0,
                framebuffer_desc_phys: 0,
                init_bundle_phys: 0,
                init_bundle_len: 0,
                reserved3_tail: [0; 12],
                header_crc32c: 0,
                reserved4: 0,
            }
            .seal_const();
            boot_info.validate()?;

            Ok(VerifiedBootArtifacts {
                slot_selection,
                kernel_sha256,
                elf,
                normalized_memmap_count,
                attest,
                boot_info,
            })
        }
    }
}
