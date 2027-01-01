//! Bounded Kani symbolic proofs for M18 decoupled OS/Terminal version negotiation,
//! durable cross-reboot `EffectReceipt` idempotency, signed A/B upgrade LKG rollback,
//! and `LOGD` durable audit + read/export capability separation.

use os_abi::constants::ABI_VERSION;
use os_abi::daemon_portal::{
    LOGD_FLAG_AUDIT_CRITICAL, LOGD_FLAG_CAP_EXPORT, LOGD_FLAG_CAP_READ, LOGD_FLAG_EMERGENCY_REVOKE,
};
use os_abi::durable_receipt::{
    DurableEffectReceipt, DurableEffectReceiptLedger, EFFECT_STATE_APPLIED, EFFECT_STATE_FAILED,
    EFFECT_STATE_UNKNOWN, LOGD_MAX_UNFLUSHED_AUDIT, LogdAuditBoundary, ReceiptUpsertOutcome,
};
use os_abi::error::KernelErrorCode;
use os_abi::upgrade_fsm::{AbUpgradeFsm, BootCheckOutcome, UPGRADE_VAULT_WIRE_BYTES};
use os_abi::version_upgrade::{
    AbTrackPhase, GATEOS_DEFAULT_TERMINAL_VERSION, GATEOS_OS_VERSION, OS_CAPS_ALL_M18,
    OsVersionDesc, SemVerPacked, TERM_CAPS_ALL_M18, TerminalVersionDesc,
    UPGRADE_REQUIRED_HEALTH_MASK, UpgradeTargetKind, VersionCompatReason, VersionCompatVerdict,
    negotiate_os_terminal_compat,
};

/// Zero-loop O(1) CRC stub for fast structural Kani proofs (real Castagnoli CRC32C is verified
/// by `os-abi` golden vectors; this samples spread bytes with zero CBMC loop unwinding).
fn stub_crc32c_o1(bytes: &[u8]) -> u32 {
    let n = bytes.len();
    let mut h = 0x9E37_79B9u32 ^ (n as u32);
    if n > 0 {
        h = h.rotate_left(5) ^ u32::from(bytes[0]);
        h = h.rotate_left(5) ^ u32::from(bytes[n / 4]);
        h = h.rotate_left(5) ^ u32::from(bytes[n / 2]);
        h = h.rotate_left(5) ^ u32::from(bytes[(n * 3) / 4]);
        h = h.rotate_left(5) ^ u32::from(bytes[n - 1]);
    }
    h
}

#[kani::proof]
#[kani::unwind(68)]
// ALLOW_REASON: O(1) spread-byte CRC stub avoids CBMC loop explosion on structural version-negotiation proofs; real Castagnoli CRC32C is verified by golden vectors in `os-abi` tests.
#[kani::stub(os_abi::codec::crc32c::crc32c_abi, stub_crc32c_o1)]
pub fn proof_decoupled_version_negotiation_fail_closed() {
    let os_maj: u16 = kani::any();
    let os_min: u8 = kani::any();
    let term_maj: u16 = kani::any();
    let term_min: u8 = kani::any();
    let min_os_maj: u16 = kani::any();
    let min_term_maj: u16 = kani::any();
    let max_term_maj: u16 = kani::any();
    let os_caps: u64 = kani::any();
    let term_caps: u64 = kani::any();
    kani::assume(os_maj > 0 && term_maj > 0);

    let os = OsVersionDesc::new_sealed(
        SemVerPacked::new(os_maj, os_min, 0),
        SemVerPacked::new(min_term_maj, 0, 0),
        max_term_maj,
        0,
        0,
        1,
        os_caps,
        [0; 16],
    );
    let term = TerminalVersionDesc::new_sealed(
        SemVerPacked::new(term_maj, term_min, 0),
        SemVerPacked::new(min_os_maj, 0, 0),
        2,
        0,
        0,
        1,
        term_caps,
        term_caps,
        [0; 16],
    );

    let verdict = negotiate_os_terminal_compat(&os, &term);
    if !os.os_version.ge(term.min_os_ver) {
        assert_eq!(
            verdict,
            VersionCompatVerdict::Incompatible {
                reason: VersionCompatReason::OsTooOldForTerminal
            }
        );
    } else if !term.terminal_version.ge(os.min_terminal_ver) {
        assert_eq!(
            verdict,
            VersionCompatVerdict::Incompatible {
                reason: VersionCompatReason::TerminalTooOldForOs
            }
        );
    } else if max_term_maj != 0 && term_maj > max_term_maj {
        assert_eq!(
            verdict,
            VersionCompatVerdict::Incompatible {
                reason: VersionCompatReason::TerminalMajorExceedsOs
            }
        );
    } else {
        let neg = os_caps & term_caps;
        let miss = term_caps & !neg;
        if miss == 0 {
            assert_eq!(
                verdict,
                VersionCompatVerdict::Compatible {
                    negotiated_caps: neg
                }
            );
        } else {
            assert_eq!(
                verdict,
                VersionCompatVerdict::DegradedFeatures {
                    negotiated_caps: neg,
                    missing_caps: miss
                }
            );
        }
    }

    // Both OS and Terminal CRC corruption MUST fail closed as CorruptDescriptor.
    let mut corrupt_os = os;
    corrupt_os.crc32c ^= 1;
    assert_eq!(
        negotiate_os_terminal_compat(&corrupt_os, &term),
        VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::CorruptDescriptor
        }
    );
    let mut corrupt_term = term;
    corrupt_term.crc32c ^= 1;
    assert_eq!(
        negotiate_os_terminal_compat(&os, &corrupt_term),
        VersionCompatVerdict::Incompatible {
            reason: VersionCompatReason::CorruptDescriptor
        }
    );

    // ABI version mismatch MUST fail closed as AbiMismatch.
    let mut bad_abi_term = term;
    bad_abi_term.abi_version = ABI_VERSION.wrapping_add(1);
    let mut raw_t = [0u8; os_abi::version_upgrade::TERMINAL_VERSION_DESC_BYTES];
    let _ = bad_abi_term.encode_bytes(&mut raw_t);
    if let Some(sealed_bad_abi) = TerminalVersionDesc::decode_and_verify(&raw_t) {
        assert_eq!(
            negotiate_os_terminal_compat(&os, &sealed_bad_abi),
            VersionCompatVerdict::Incompatible {
                reason: VersionCompatReason::AbiMismatch
            }
        );
    } else {
        assert!(false, "re-sealed TerminalVersionDesc must decode");
    }
}

#[kani::proof]
#[kani::unwind(12)]
// ALLOW_REASON: O(1) spread-byte CRC stub avoids CBMC loop explosion on durable receipt idempotency/roundtrip proofs; real Castagnoli CRC32C is verified by golden vectors in `os-abi` tests.
#[kani::stub(os_abi::codec::crc32c::crc32c_abi, stub_crc32c_o1)]
pub fn proof_durable_effect_receipt_idempotency_and_reconcile() {
    let ck: u64 = kani::any();
    let iid: u64 = kani::any();
    let ek: u64 = kani::any();
    let pd: u64 = kani::any();
    let cv: u64 = kani::any();
    let spoof_field: u8 = kani::any();
    let test_unknown_branch: bool = kani::any();
    kani::assume(ck != 0 && iid != 0 && ek != 0 && pd != 0 && spoof_field < 3);
    kani::assume((iid ^ 1) != 0 && (ek ^ 1) != 0 && (pd ^ 1) != 0);

    let mut ledger = DurableEffectReceiptLedger::<2>::ZERO;
    let rec = DurableEffectReceipt::new_sealed(
        ck,
        iid,
        ek,
        pd,
        cv,
        1000,
        EFFECT_STATE_APPLIED,
        0,
        5,
        0x0502,
    );
    assert!(matches!(
        ledger.upsert_idempotent(rec),
        Ok(ReceiptUpsertOutcome::Inserted(0))
    ));

    if !test_unknown_branch {
        // Identical retry returns AlreadyApplied without mutating state.
        assert!(matches!(
            ledger.upsert_idempotent(rec),
            Ok(ReceiptUpsertOutcome::AlreadyApplied(r))
                if r.commit_version == cv && r.state == EFFECT_STATE_APPLIED
        ));
        // Anti-aliasing: mismatch on ANY of (instance_id, effect_key, plan_digest) fails closed.
        let (s_iid, s_ek, s_pd) = match spoof_field {
            0 => (iid ^ 1, ek, pd),
            1 => (iid, ek ^ 1, pd),
            _ => (iid, ek, pd ^ 1),
        };
        let spoof = DurableEffectReceipt::new_sealed(
            ck,
            s_iid,
            s_ek,
            s_pd,
            cv,
            1000,
            EFFECT_STATE_APPLIED,
            0,
            5,
            0x0502,
        );
        assert_eq!(
            ledger.upsert_idempotent(spoof),
            Err(KernelErrorCode::InvalidRequest)
        );
    } else {
        // Unknown receipt rejects blind retry (Busy) and settles strictly via reconcile_unknown.
        let ck2 = ck.wrapping_add(1).max(1);
        kani::assume(ck2 != ck);
        let unk = DurableEffectReceipt::new_sealed(
            ck2,
            iid,
            ek,
            pd,
            0,
            2000,
            EFFECT_STATE_UNKNOWN,
            0,
            5,
            0x0503,
        );
        assert!(matches!(
            ledger.upsert_idempotent(unk),
            Ok(ReceiptUpsertOutcome::Inserted(1))
        ));
        assert_eq!(ledger.upsert_idempotent(unk), Err(KernelErrorCode::Busy));
        let resolved_applied: bool = kani::any();
        let rec2 = ledger.reconcile_unknown(ck2, resolved_applied, 42);
        assert!(rec2.is_ok());
        if let Ok(r) = rec2 {
            assert_eq!(
                r.state,
                if resolved_applied {
                    EFFECT_STATE_APPLIED
                } else {
                    EFFECT_STATE_FAILED
                }
            );
        }
    }
}

#[kani::proof]
#[kani::unwind(12)]
// ALLOW_REASON: O(1) spread-byte CRC stub avoids CBMC loop explosion on durable receipt idempotency/roundtrip proofs; real Castagnoli CRC32C is verified by golden vectors in `os-abi` tests.
#[kani::stub(os_abi::codec::crc32c::crc32c_abi, stub_crc32c_o1)]
pub fn proof_durable_effect_receipt_vault_cross_reboot_roundtrip() {
    let ck: u64 = kani::any();
    let iid: u64 = kani::any();
    let ek: u64 = kani::any();
    let pd: u64 = kani::any();
    let cv: u64 = kani::any();
    kani::assume(ck != 0 && iid != 0 && ek != 0 && pd != 0);

    let mut ledger = DurableEffectReceiptLedger::<1>::ZERO;
    let rec = DurableEffectReceipt::new_sealed(
        ck,
        iid,
        ek,
        pd,
        cv,
        1000,
        EFFECT_STATE_APPLIED,
        0,
        5,
        0x0502,
    );
    assert!(matches!(
        ledger.upsert_idempotent(rec),
        Ok(ReceiptUpsertOutcome::Inserted(0))
    ));

    // Exact 1-entry GRV1 vault (16 B header + 64 B receipt + 4 B CRC = 84 B) cold-reboot roundtrip.
    let mut vault = [0u8; 84];
    assert_eq!(ledger.encode_vault(&mut vault), Ok(84));
    let mut recovered = DurableEffectReceiptLedger::<1>::ZERO;
    assert_eq!(recovered.decode_vault(&vault), Ok(1));
    assert!(matches!(
        recovered.upsert_idempotent(rec),
        Ok(ReceiptUpsertOutcome::AlreadyApplied(r))
            if r.commit_version == cv && r.state == EFFECT_STATE_APPLIED
    ));
    // Vault CRC corruption MUST fail closed with InternalCorruption.
    vault[83] ^= 1;
    let mut bad = DurableEffectReceiptLedger::<1>::ZERO;
    assert_eq!(
        bad.decode_vault(&vault),
        Err(KernelErrorCode::InternalCorruption)
    );
}

fn assert_track_unchanged(
    a: &os_abi::upgrade_fsm::AbSlotTrack,
    b: &os_abi::upgrade_fsm::AbSlotTrack,
) {
    assert_eq!(a.active_slot, b.active_slot);
    assert_eq!(a.lkg_slot, b.lkg_slot);
    assert_eq!(a.staged_slot, b.staged_slot);
    assert_eq!(a.phase, b.phase);
    assert_eq!(a.boot_attempts_left, b.boot_attempts_left);
    assert_eq!(a.slot_versions[0], b.slot_versions[0]);
    assert_eq!(a.slot_versions[1], b.slot_versions[1]);
    assert_eq!(a.slot_security_epochs[0], b.slot_security_epochs[0]);
    assert_eq!(a.slot_security_epochs[1], b.slot_security_epochs[1]);
    assert_eq!(a.commit_count, b.commit_count);
    assert_eq!(a.lkg_rollback_count, b.lkg_rollback_count);
}

#[kani::proof]
#[kani::unwind(36)]
// ALLOW_REASON: O(1) spread-byte CRC stub avoids CBMC loop explosion on decoupled A/B upgrade FSM and GUV1 vault proofs; real Castagnoli CRC32C is verified by golden vectors in `os-abi` tests.
#[kani::stub(os_abi::codec::crc32c::crc32c_abi, stub_crc32c_o1)]
pub fn proof_ab_upgrade_fsm_decoupled_t2_and_lkg_auto_rollback() {
    let budget_raw: u8 = kani::any();
    let t2_ok: bool = kani::any();
    let confirm_ok: bool = kani::any();
    let target_is_term: bool = kani::any();
    kani::assume((1..=3).contains(&budget_raw));

    let target = if target_is_term {
        UpgradeTargetKind::TerminalBundle
    } else {
        UpgradeTargetKind::OsImage
    };
    let peer = if target_is_term {
        UpgradeTargetKind::OsImage
    } else {
        UpgradeTargetKind::TerminalBundle
    };

    let mut fsm = AbUpgradeFsm::ZERO;
    fsm.init_defaults(GATEOS_OS_VERSION, GATEOS_DEFAULT_TERMINAL_VERSION);
    let peer_before = *fsm.track(peer);

    {
        let tr = if target_is_term {
            &mut fsm.terminal_track
        } else {
            &mut fsm.os_track
        };
        tr.staged_slot = 1;
        tr.slot_versions[1] = if target_is_term {
            SemVerPacked::new(1, 1, 0)
        } else {
            SemVerPacked::new(5, 6, 0)
        };
        tr.slot_security_epochs[1] = 2;
        tr.phase = AbTrackPhase::StagedVerified as u8;
    }

    let cmt = fsm.commit_staged(target, t2_ok, 0xABCD, budget_raw);
    if !t2_ok {
        assert_eq!(cmt, Err(KernelErrorCode::ApprovalRequired));
        assert_eq!(fsm.track(target).active_slot, 0);
        assert_track_unchanged(fsm.track(peer), &peer_before);
        return;
    }
    assert_eq!(cmt, Ok(1));
    assert_eq!(fsm.track(target).active_slot, 1);
    assert_eq!(fsm.track(target).lkg_slot, 0);
    assert_track_unchanged(fsm.track(peer), &peer_before);

    // GUV1 vault persistence roundtrip preserves staged_idempotency_key + revoked keys across reboot.
    assert_eq!(fsm.record_revoked_key_id(77), Ok(()));
    let mut vbuf = [0u8; UPGRADE_VAULT_WIRE_BYTES];
    assert_eq!(fsm.encode_vault(&mut vbuf), Ok(UPGRADE_VAULT_WIRE_BYTES));
    let mut recovered = AbUpgradeFsm::ZERO;
    assert_eq!(recovered.decode_vault(&vbuf), Ok(()));
    assert!(recovered.is_key_revoked(77));
    // Replaying CommitT2 with same idempotency_key across reboot is idempotent (no double commit).
    let commits_before = recovered.track(target).commit_count;
    assert_eq!(
        recovered.commit_staged(target, true, 0xABCD, budget_raw),
        Ok(1)
    );
    assert_eq!(recovered.track(target).commit_count, commits_before);

    if confirm_ok {
        assert_eq!(
            recovered.confirm_boot_health(target, UPGRADE_REQUIRED_HEALTH_MASK),
            Ok(1)
        );
        assert_eq!(recovered.track(target).lkg_slot, 1);
        assert_eq!(recovered.track(target).track_phase(), AbTrackPhase::Idle);
        // No-op manual rollback while already Idle on LKG MUST fail closed.
        assert_eq!(
            recovered.manual_rollback(target, true),
            Err(KernelErrorCode::InvalidRequest)
        );
    } else {
        // Exactly `budget_raw` full boot attempts stay on Slot 1; the `(budget_raw + 1)`-th unconfirmed
        // boot exhausts budget (0 left) and deterministically auto-rolls back to LKG Slot 0!
        let mut i = 0u8;
        while i < budget_raw {
            assert_eq!(
                recovered.on_boot_start(target),
                BootCheckOutcome::BootAttemptArmed {
                    active_slot: 1,
                    remaining_attempts: budget_raw - 1 - i,
                }
            );
            i += 1;
        }
        assert!(matches!(
            recovered.on_boot_start(target),
            BootCheckOutcome::AutoRolledBackToLkg {
                restored_slot: 0,
                rollback_count: 1,
                ..
            }
        ));
        assert_eq!(recovered.track(target).active_slot, 0);
        assert_eq!(
            recovered.track(target).track_phase(),
            AbTrackPhase::RolledBackToLkg
        );
    }
    assert_track_unchanged(recovered.track(peer), &peer_before);
    let _ = (ABI_VERSION, OS_CAPS_ALL_M18, TERM_CAPS_ALL_M18);
}

#[kani::proof]
#[kani::unwind(4)]
pub fn proof_logd_durable_audit_and_read_export_split() {
    let flags: u8 = kani::any();
    let sink_ready: bool = kani::any();
    let pending: u32 = kani::any();
    let flushed_raw: u64 = kani::any();
    kani::assume(pending <= LOGD_MAX_UNFLUSHED_AUDIT + 2);

    let mut gate = LogdAuditBoundary::ZERO;
    gate.durable_sink_ready = sink_ready;
    gate.audit_ack_seq = pending;
    gate.audit_pending_flush = pending;

    let is_crit = (flags & LOGD_FLAG_AUDIT_CRITICAL) != 0;
    let is_emerg = (flags & LOGD_FLAG_EMERGENCY_REVOKE) != 0;
    let chk = gate.check_audit_critical_gate(flags);
    if !is_crit {
        assert_eq!(chk, Ok((false, false)));
    } else if is_emerg {
        assert_eq!(chk, Ok((true, true)));
        assert_eq!(gate.emergency_revoke_accepted, 0);
    } else if !sink_ready || pending >= LOGD_MAX_UNFLUSHED_AUDIT {
        assert_eq!(chk, Err(KernelErrorCode::Suspended));
        assert_eq!(gate.audit_denied_unavailable, 1);
    } else {
        assert_eq!(chk, Ok((true, false)));
    }

    // Strict READ vs EXPORT privilege separation: holding one never grants the other.
    let read_res = gate.require_read_cap(flags);
    assert_eq!(read_res.is_ok(), (flags & LOGD_FLAG_CAP_READ) != 0);
    let export_res = gate.require_export_cap(flags);
    assert_eq!(export_res.is_ok(), (flags & LOGD_FLAG_CAP_EXPORT) != 0);

    // Narrowing guard: flushed watermark > u32::MAX MUST fail closed with InvalidField.
    let dur_res = gate.set_durability_state(sink_ready, flushed_raw);
    if flushed_raw > u64::from(u32::MAX) {
        assert_eq!(dur_res, Err(KernelErrorCode::InvalidField));
    } else {
        assert!(dur_res.is_ok());
    }
}
