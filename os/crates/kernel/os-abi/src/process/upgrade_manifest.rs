//! Signed A/B upgrade manifest wire codec (`"GUP1"`, HMAC-SHA256 + CRC32C) split from
//! `version_upgrade.rs` (`#![no_std]`, `#![forbid(unsafe_code)]`, `0` heap, `0 B` `.data`).

use crate::codec::{crc32c_abi, read_u16_le, read_u32_le, read_u64_le, write_bytes};
use crate::crypto::{ct_eq, hmac_sha256_domain, is_entropy_healthy, verify_hmac_sha256_domain};
use crate::error::KernelErrorCode;
use crate::process::version_upgrade::{
    SemVerPacked, UPGRADE_MANIFEST_BYTES, UPGRADE_MANIFEST_MAGIC, UPGRADE_SIG_DOMAIN,
    UpgradeTargetKind,
};

/// 128-byte signed, anti-downgrade A/B upgrade manifest (`"GUP1"`, HMAC-SHA256 + CRC32C).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedUpgradeManifest {
    pub magic: u32,
    pub target_kind: u8,
    pub target_slot: u8,
    pub abi_version: u16,
    pub version: SemVerPacked,
    pub min_peer_ver: SemVerPacked,
    pub max_peer_major: u16,
    pub flags: u16,
    pub key_id: u32,
    pub security_epoch: u32,
    pub payload_bytes: u32,
    pub capabilities_mask: u64,
    pub reserved: [u32; 5],
    pub payload_sha256: [u8; 32],
    pub signature_tag: [u8; 32],
    pub crc32c: u32,
}
const _: () = assert!(core::mem::size_of::<SignedUpgradeManifest>() == UPGRADE_MANIFEST_BYTES);

impl SignedUpgradeManifest {
    /// Byte offset where `signature_tag` begins (`92 B` authenticated header + payload SHA-256).
    const SIG_BODY_END: usize = 92;

    const fn write_signed_body(&self, out: &mut [u8; UPGRADE_MANIFEST_BYTES]) {
        let _ = write_bytes(out, 0, &self.magic.to_le_bytes());
        out[4] = self.target_kind;
        out[5] = self.target_slot;
        let _ = write_bytes(out, 6, &self.abi_version.to_le_bytes());
        let _ = write_bytes(out, 8, &self.version.to_u32().to_le_bytes());
        let _ = write_bytes(out, 12, &self.min_peer_ver.to_u32().to_le_bytes());
        let _ = write_bytes(out, 16, &self.max_peer_major.to_le_bytes());
        let _ = write_bytes(out, 18, &self.flags.to_le_bytes());
        let _ = write_bytes(out, 20, &self.key_id.to_le_bytes());
        let _ = write_bytes(out, 24, &self.security_epoch.to_le_bytes());
        let _ = write_bytes(out, 28, &self.payload_bytes.to_le_bytes());
        let _ = write_bytes(out, 32, &self.capabilities_mask.to_le_bytes());
        let _ = write_bytes(out, 40, &self.reserved[0].to_le_bytes());
        let _ = write_bytes(out, 44, &self.reserved[1].to_le_bytes());
        let _ = write_bytes(out, 48, &self.reserved[2].to_le_bytes());
        let _ = write_bytes(out, 52, &self.reserved[3].to_le_bytes());
        let _ = write_bytes(out, 56, &self.reserved[4].to_le_bytes());
        let _ = write_bytes(out, 60, &self.payload_sha256);
    }

    /// Sign manifest in-place with an active high-entropy 32-byte signing key and seal CRC32C.
    pub fn sign_with_key(&mut self, key: &[u8; 32]) -> Result<(), KernelErrorCode> {
        if !is_entropy_healthy(key) || self.key_id == 0 || self.version.is_zero() {
            return Err(KernelErrorCode::InvalidField);
        }
        self.magic = UPGRADE_MANIFEST_MAGIC;
        let mut raw = [0u8; UPGRADE_MANIFEST_BYTES];
        self.write_signed_body(&mut raw);
        self.signature_tag =
            hmac_sha256_domain(key, UPGRADE_SIG_DOMAIN, &raw[..Self::SIG_BODY_END]);
        let _ = write_bytes(&mut raw, Self::SIG_BODY_END, &self.signature_tag);
        self.crc32c = crc32c_abi(&raw[..UPGRADE_MANIFEST_BYTES - 4]);
        Ok(())
    }

    /// Verify both outer CRC32C integrity and constant-time domain-separated HMAC-SHA256 tag.
    #[must_use]
    pub fn verify_with_key(&self, key: &[u8; 32]) -> bool {
        if self.magic != UPGRADE_MANIFEST_MAGIC
            || !is_entropy_healthy(key)
            || self.key_id == 0
            || self.version.is_zero()
            || self.target_slot > 1
            || UpgradeTargetKind::from_u8(self.target_kind).is_none()
        {
            return false;
        }
        let mut raw = [0u8; UPGRADE_MANIFEST_BYTES];
        self.write_signed_body(&mut raw);
        let _ = write_bytes(&mut raw, Self::SIG_BODY_END, &self.signature_tag);
        if crc32c_abi(&raw[..UPGRADE_MANIFEST_BYTES - 4]) != self.crc32c {
            return false;
        }
        verify_hmac_sha256_domain(
            key,
            UPGRADE_SIG_DOMAIN,
            &raw[..Self::SIG_BODY_END],
            &self.signature_tag,
        )
    }

    /// Encode this signed manifest into canonical 128-byte wire format.
    pub fn encode_bytes(&self, out: &mut [u8]) -> Option<usize> {
        if out.len() < UPGRADE_MANIFEST_BYTES {
            return None;
        }
        let mut raw = [0u8; UPGRADE_MANIFEST_BYTES];
        self.write_signed_body(&mut raw);
        let _ = write_bytes(&mut raw, Self::SIG_BODY_END, &self.signature_tag);
        let _ = write_bytes(
            &mut raw,
            UPGRADE_MANIFEST_BYTES - 4,
            &self.crc32c.to_le_bytes(),
        );
        let _ = write_bytes(out, 0, &raw);
        Some(UPGRADE_MANIFEST_BYTES)
    }

    /// Decode and CRC32C-verify a 128-byte wire manifest (caller still verifies HMAC key tag).
    #[must_use]
    pub fn decode_and_verify_crc(raw: &[u8]) -> Option<Self> {
        let b = raw.first_chunk::<UPGRADE_MANIFEST_BYTES>()?;
        let magic = read_u32_le(b, 0);
        let crc = read_u32_le(b, UPGRADE_MANIFEST_BYTES - 4);
        if magic != UPGRADE_MANIFEST_MAGIC || crc32c_abi(&b[..UPGRADE_MANIFEST_BYTES - 4]) != crc {
            return None;
        }
        let mut payload_sha256 = [0u8; 32];
        let mut signature_tag = [0u8; 32];
        payload_sha256.copy_from_slice(&b[60..92]);
        signature_tag.copy_from_slice(&b[92..124]);
        Some(Self {
            magic,
            target_kind: b[4],
            target_slot: b[5],
            abi_version: read_u16_le(b, 6),
            version: SemVerPacked::from_u32(read_u32_le(b, 8)),
            min_peer_ver: SemVerPacked::from_u32(read_u32_le(b, 12)),
            max_peer_major: read_u16_le(b, 16),
            flags: read_u16_le(b, 18),
            key_id: read_u32_le(b, 20),
            security_epoch: read_u32_le(b, 24),
            payload_bytes: read_u32_le(b, 28),
            capabilities_mask: read_u64_le(b, 32),
            reserved: [
                read_u32_le(b, 40),
                read_u32_le(b, 44),
                read_u32_le(b, 48),
                read_u32_le(b, 52),
                read_u32_le(b, 56),
            ],
            payload_sha256,
            signature_tag,
            crc32c: crc,
        })
    }
}

/// Trusted signing key slot supporting rotation and fail-closed revocation (`0 B` `.data`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpgradeKeySlot {
    pub key_id: u32,
    pub active: bool,
    pub revoked: bool,
    pub key_bytes: [u8; 32],
}

impl UpgradeKeySlot {
    pub const ZERO: Self = Self {
        key_id: 0,
        active: false,
        revoked: false,
        key_bytes: [0; 32],
    };
}

/// Bounded zero-heap key ring verifying signed A/B upgrade manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpgradeKeyRing<const CAP: usize = 4> {
    slots: [UpgradeKeySlot; CAP],
}

impl<const CAP: usize> UpgradeKeyRing<CAP> {
    pub const ZERO: Self = Self {
        slots: [UpgradeKeySlot::ZERO; CAP],
    };

    /// Install a high-entropy signing key (`key_id != 0`; never resurrects a revoked `key_id`
    /// and never silently overwrites an active key's bytes with a different key).
    pub fn register_key(
        &mut self,
        key_id: u32,
        key_bytes: [u8; 32],
    ) -> Result<(), KernelErrorCode> {
        if key_id == 0 || !is_entropy_healthy(&key_bytes) {
            return Err(KernelErrorCode::InvalidField);
        }
        let mut free_idx: Option<usize> = None;
        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.key_id == key_id {
                if s.revoked {
                    return Err(KernelErrorCode::PermissionDenied);
                }
                if s.active && !ct_eq(&s.key_bytes, &key_bytes) {
                    return Err(KernelErrorCode::ProviderConflict);
                }
                s.key_bytes = key_bytes;
                s.active = true;
                return Ok(());
            }
            if !s.active && s.key_id == 0 && free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        let idx = free_idx.ok_or(KernelErrorCode::QuotaExceeded)?;
        self.slots[idx] = UpgradeKeySlot {
            key_id,
            active: true,
            revoked: false,
            key_bytes,
        };
        Ok(())
    }

    /// Permanently revoke `key_id` (scrubbing key material in-place; rejects `key_id == 0`).
    pub fn revoke_key(&mut self, key_id: u32) -> Result<(), KernelErrorCode> {
        if key_id == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        for s in &mut self.slots {
            if s.key_id == key_id {
                s.active = false;
                s.revoked = true;
                s.key_bytes = [0; 32];
                return Ok(());
            }
        }
        Err(KernelErrorCode::ResourceNotFound)
    }

    /// Record a persisted revoked `key_id` tombstone recovered from `GUV1` across reboot.
    pub fn mark_revoked_tombstone(&mut self, key_id: u32) {
        if key_id == 0 {
            return;
        }
        for s in &mut self.slots {
            if s.key_id == key_id {
                s.active = false;
                s.revoked = true;
                s.key_bytes = [0; 32];
                return;
            }
        }
        for s in &mut self.slots {
            if s.key_id == 0 && !s.active && !s.revoked {
                s.key_id = key_id;
                s.revoked = true;
                return;
            }
        }
    }

    /// Look up an active, non-revoked signing key by `key_id`.
    #[must_use]
    pub fn lookup_active(&self, key_id: u32) -> Option<&[u8; 32]> {
        if key_id == 0 {
            return None;
        }
        for s in &self.slots {
            if s.key_id == key_id && s.active && !s.revoked {
                return Some(&s.key_bytes);
            }
        }
        None
    }
}
