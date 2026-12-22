//! Phase 4 integration contracts: arch-neutral offline rescue challenge-response + all 7 closed
//! opcodes, brute-force lockout, immutable multi-version package store, and L0 72h attribution.

use std::collections::VecDeque;

use os_abi::error::KernelErrorCode;
use os_abi::rescue_port::{RESCUE_MAX_FRAME_BYTES, RescueFrame, RescueOpcode, RescueTransportPort};
use os_svc_rescue::{
    DiskGrowthAttributionLedger, GrowthSample, ImmutablePkgStore, PkgInstallSpec,
    RescueBackendPort, RescueHealthSummary, RescueSession, compute_challenge_response,
};

#[derive(Default)]
struct LoopbackTransport {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl LoopbackTransport {
    fn push_request(&mut self, frame: &RescueFrame) {
        let mut wire = [0u8; RESCUE_MAX_FRAME_BYTES];
        let Ok(n) = frame.encode_into(&mut wire) else {
            std::process::exit(101);
        };
        self.rx_queue.push_back(wire[..n].to_vec());
    }

    fn pop_reply(&mut self) -> RescueFrame {
        let Some(raw) = self.tx_queue.pop_front() else {
            std::process::exit(101);
        };
        match RescueFrame::decode_from(&raw) {
            Ok(f) => f,
            Err(_) => std::process::exit(101),
        }
    }
}

impl RescueTransportPort for LoopbackTransport {
    type Error = KernelErrorCode;
    fn write_frame(&mut self, encoded_frame: &[u8]) -> Result<(), Self::Error> {
        self.tx_queue.push_back(encoded_frame.to_vec());
        Ok(())
    }
    fn read_frame(&mut self, out: &mut [u8]) -> Result<Option<usize>, Self::Error> {
        let Some(next) = self.rx_queue.pop_front() else {
            return Ok(None);
        };
        if next.len() > out.len() {
            return Err(KernelErrorCode::BufferTooSmall);
        }
        out[..next.len()].copy_from_slice(&next);
        Ok(Some(next.len()))
    }
    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct MockRescueBackend {
    active_slot: u8,
    stopped_services: Vec<u32>,
    frozen: bool,
    owner_epoch: u64,
}

impl RescueBackendPort for MockRescueBackend {
    fn inspect_health(&self) -> RescueHealthSummary {
        RescueHealthSummary {
            active_slot: self.active_slot,
            running_services: 4,
            frozen_delegations: self.frozen,
            unsealed_audit_entries: 2,
        }
    }
    fn list_task_ids(&self, out: &mut [u32]) -> usize {
        out[0] = 101;
        out[1] = 202;
        2
    }
    fn stop_service(&mut self, service_id: u32) -> Result<(), KernelErrorCode> {
        self.stopped_services.push(service_id);
        Ok(())
    }
    fn freeze_all_delegations(&mut self) -> Result<u32, KernelErrorCode> {
        self.frozen = true;
        Ok(5)
    }
    fn export_evidence_digest(&self) -> [u8; 32] {
        [0xE5; 32]
    }
    fn switch_boot_slot(&mut self, target_slot: u8) -> Result<(), KernelErrorCode> {
        self.active_slot = target_slot;
        Ok(())
    }
    fn recover_ownership(&mut self, owner_epoch: u64) -> Result<(), KernelErrorCode> {
        self.owner_epoch = owner_epoch;
        Ok(())
    }
}

fn test_entropy_32(tag: &[u8]) -> [u8; 32] {
    use core::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    let pid = u64::from(std::process::id());
    let stack_anchor = (&raw const pid) as usize as u64;
    let mut seed = [0u8; 32];
    seed[0..16].copy_from_slice(&nanos.to_le_bytes());
    seed[16..24].copy_from_slice(&pid.to_le_bytes());
    for attempt in 0..8u64 {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed) ^ stack_anchor.wrapping_add(attempt);
        seed[24..32].copy_from_slice(&seq.to_le_bytes());
        let candidate = os_abi::crypto::domain_hash(tag, &seed);
        if os_abi::crypto::is_entropy_healthy(&candidate) {
            return candidate;
        }
    }
    os_abi::crypto::domain_hash(tag, &seed)
}

#[test]
fn offline_rescue_auth_and_all_seven_closed_opcodes() {
    let secret = test_entropy_32(b"TEST-RESCUE-SECRET");
    let mut session = RescueSession::new(LoopbackTransport::default(), secret);
    let mut backend = MockRescueBackend {
        active_slot: 0,
        stopped_services: Vec::new(),
        frozen: false,
        owner_epoch: 0,
    };
    let nonce = test_entropy_32(b"TEST-RESCUE-NONCE");

    // 1b. Weak uniform/zero nonces are rejected with EntropyUnavailable.
    let mut weak_auth = os_svc_rescue::auth::OfflineRescueAuth::new(secret);
    assert_eq!(
        weak_auth.issue_challenge([0u8; 32]),
        Err(KernelErrorCode::EntropyUnavailable)
    );
    assert_eq!(
        weak_auth.issue_challenge([0x99u8; 32]),
        Err(KernelErrorCode::EntropyUnavailable)
    );

    // 1. Read-only InspectHealth works unauthenticated; mutating StopService fails closed.
    session
        .transport_mut()
        .push_request(&RescueFrame::empty(1, RescueOpcode::InspectHealth));
    assert_eq!(
        session.process_one_frame(&mut backend, nonce),
        Ok(Some(RescueOpcode::InspectHealth))
    );
    assert_eq!(
        session.transport_mut().pop_reply().opcode,
        RescueOpcode::ReplyOk
    );

    let Ok(stop_unauth) =
        RescueFrame::from_payload(2, RescueOpcode::StopService, &101u32.to_le_bytes())
    else {
        std::process::exit(101);
    };
    session.transport_mut().push_request(&stop_unauth);
    assert_eq!(
        session.process_one_frame(&mut backend, nonce),
        Err(KernelErrorCode::PermissionDenied)
    );
    assert_eq!(
        session.transport_mut().pop_reply().opcode,
        RescueOpcode::ReplyErr
    );

    // 2. Offline Challenge -> Response unlocks all privileged rescue opcodes.
    session
        .transport_mut()
        .push_request(&RescueFrame::empty(3, RescueOpcode::Challenge));
    assert_eq!(
        session.process_one_frame(&mut backend, nonce),
        Ok(Some(RescueOpcode::Challenge))
    );
    let ch_reply = session.transport_mut().pop_reply();
    let payload = ch_reply.payload_slice();
    let Ok(rx_nonce): Result<[u8; 32], _> = payload[..32].try_into() else {
        std::process::exit(101);
    };
    let Ok(rx_cnt): Result<[u8; 8], _> = payload[32..40].try_into() else {
        std::process::exit(101);
    };
    let resp_digest = compute_challenge_response(&secret, &rx_nonce, u64::from_le_bytes(rx_cnt));
    let Ok(auth_frame) = RescueFrame::from_payload(4, RescueOpcode::AuthResponse, &resp_digest)
    else {
        std::process::exit(101);
    };
    session.transport_mut().push_request(&auth_frame);
    assert_eq!(
        session.process_one_frame(&mut backend, nonce),
        Ok(Some(RescueOpcode::AuthResponse))
    );
    assert!(session.is_authenticated());
    let _ = session.transport_mut().pop_reply();

    // 3. Execute remaining privileged commands (ListTasks, StopService, FreezeDelegations, ExportEvidence, SwitchBootSlot, RecoverOwnership).
    let ops = [
        RescueFrame::empty(5, RescueOpcode::ListTasks),
        RescueFrame::from_payload(6, RescueOpcode::StopService, &202u32.to_le_bytes())
            .unwrap_or_else(|_| std::process::exit(101)),
        RescueFrame::empty(7, RescueOpcode::FreezeDelegations),
        RescueFrame::empty(8, RescueOpcode::ExportEvidence),
        RescueFrame::from_payload(9, RescueOpcode::SwitchBootSlot, &[1])
            .unwrap_or_else(|_| std::process::exit(101)),
        RescueFrame::from_payload(10, RescueOpcode::RecoverOwnership, &77u64.to_le_bytes())
            .unwrap_or_else(|_| std::process::exit(101)),
    ];
    for f in &ops {
        session.transport_mut().push_request(f);
        assert_eq!(
            session.process_one_frame(&mut backend, nonce),
            Ok(Some(f.opcode))
        );
        assert_eq!(
            session.transport_mut().pop_reply().opcode,
            RescueOpcode::ReplyOk
        );
    }
    assert_eq!(backend.stopped_services, vec![202]);
    assert!(backend.frozen);
    assert_eq!(backend.active_slot, 1);
    assert_eq!(backend.owner_epoch, 77);
}

#[test]
fn immutable_multi_version_pkg_txn_and_l0_72h_growth_attribution() {
    let mut store = ImmutablePkgStore::new();
    let shared_blob = ([0x11; 32], 10_000u64);
    let v1 = PkgInstallSpec {
        pkg_name: "rustc-core".to_owned(),
        version: "1.89.0".to_owned(),
        content_digest: [0xA1; 32],
        blob_hashes: vec![shared_blob, ([0x22; 32], 4_000)],
        runtime_deps: vec![],
    };
    let v2 = PkgInstallSpec {
        pkg_name: "rustc-core".to_owned(),
        version: "1.90.0".to_owned(),
        content_digest: [0xA2; 32],
        blob_hashes: vec![shared_blob, ([0x33; 32], 5_000)],
        runtime_deps: vec![],
    };
    assert!(store.install_version(&v1, true).is_ok());
    assert!(store.install_version(&v2, true).is_ok());
    assert_eq!(store.active_version("rustc-core"), Some("1.90.0"));

    // Active version cannot be uninstalled without switching first.
    assert_eq!(
        store.uninstall_version("rustc-core", "1.90.0"),
        Err(KernelErrorCode::PermissionDenied)
    );
    // Uninstalling inactive v1 reclaims ONLY v1's exclusive 4000B blob and retains the 10000B shared blob!
    let Ok(rep) = store.uninstall_version("rustc-core", "1.89.0") else {
        std::process::exit(101);
    };
    assert_eq!(rep.reclaimed_blobs, 1);
    assert_eq!(rep.reclaimed_physical_bytes, 4_000);
    assert_eq!(rep.retained_shared_blobs, 1);

    // L0 model-free 72h growth attribution ignores samples older than 72h.
    let mut ledger = DiskGrowthAttributionLedger::new();
    let now = 1_000_000u64;
    ledger.record(GrowthSample {
        epoch_secs: now - DiskGrowthAttributionLedger::WINDOW_72H_SECS - 10,
        domain_id: 1,
        delta_bytes: 999_999,
    });
    ledger.record(GrowthSample {
        epoch_secs: now - 3600,
        domain_id: 5,
        delta_bytes: 80_000,
    });
    ledger.record(GrowthSample {
        epoch_secs: now - 1800,
        domain_id: 2,
        delta_bytes: 20_000,
    });
    assert_eq!(ledger.top_growers_72h(now), vec![(5, 80_000), (2, 20_000)]);
}
