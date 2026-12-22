//! Strictly arch-neutral 7-opcode offline rescue session dispatcher over `RescueTransportPort`.

use os_abi::codec::read_u32_le;
use os_abi::constants::{DOMAIN_RESCUE, SVC_TAG_RESCUE_AUTH_OK};
use os_abi::error::KernelErrorCode;
use os_abi::proc_snapshot::ProcessSnapshotEntry;
use os_abi::rescue_diag::{
    RescueDiagClass, RescueDiagnosticRecord, RescueErrorPayload, RescueHintCode, RescueLayer,
};
use os_abi::rescue_port::{RESCUE_MAX_FRAME_BYTES, RescueFrame, RescueOpcode, RescueTransportPort};

use crate::auth::OfflineRescueAuth;

/// Compact health snapshot returned by `RescueOpcode::InspectHealth` (zero PTY formatting).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RescueHealthSummary {
    pub active_slot: u8,
    pub running_services: u16,
    pub frozen_delegations: bool,
    pub unsealed_audit_entries: u32,
}

/// Host/Kernel backend implemented by Ring 1 supervisor/bootloader bridge.
pub trait RescueBackendPort {
    fn inspect_health(&self) -> RescueHealthSummary;
    fn list_task_ids(&self, out: &mut [u32]) -> usize;
    fn stop_service(&mut self, service_id: u32) -> Result<(), KernelErrorCode>;
    fn freeze_all_delegations(&mut self) -> Result<u32, KernelErrorCode>;
    fn export_evidence_digest(&self) -> [u8; 32];
    fn switch_boot_slot(&mut self, target_slot: u8) -> Result<(), KernelErrorCode>;
    fn recover_ownership(&mut self, owner_epoch: u64) -> Result<(), KernelErrorCode>;
    fn read_diagnostics(&self, _out: &mut [RescueDiagnosticRecord]) -> usize {
        0
    }
    fn dump_process_table(&self, _out: &mut [ProcessSnapshotEntry]) -> usize {
        0
    }
}

/// Architecture-neutral offline rescue protocol handler driving any `RescueTransportPort`.
#[derive(Debug)]
pub struct RescueSession<T: RescueTransportPort> {
    transport: T,
    auth: OfflineRescueAuth,
    last_seq: u32,
}

impl<T: RescueTransportPort> RescueSession<T> {
    #[must_use]
    pub const fn new(transport: T, recovery_secret: [u8; 32]) -> Self {
        Self {
            transport,
            auth: OfflineRescueAuth::new(recovery_secret),
            last_seq: 0,
        }
    }

    #[must_use]
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    #[must_use]
    pub const fn is_authenticated(&self) -> bool {
        self.auth.is_authenticated()
    }

    /// Read one strongly-typed `RescueFrame` from `transport`, dispatch strictly among the
    /// closed 7 recovery commands + offline auth, and write a CRC32C-sealed reply frame.
    pub fn process_one_frame<B: RescueBackendPort>(
        &mut self,
        backend: &mut B,
        fresh_nonce: [u8; 32],
    ) -> Result<Option<RescueOpcode>, KernelErrorCode> {
        let mut rx = [0u8; RESCUE_MAX_FRAME_BYTES];
        let Some(len) = self
            .transport
            .read_frame(&mut rx)
            .map_err(|_| KernelErrorCode::ProtocolError)?
        else {
            return Ok(None);
        };
        let req = RescueFrame::decode_from(&rx[..len])?;
        if req.seq <= self.last_seq {
            self.send_error(req.seq, KernelErrorCode::ApprovalConflict)?;
            return Err(KernelErrorCode::ApprovalConflict);
        }
        self.last_seq = req.seq;

        if req.opcode.requires_auth() && !self.auth.is_authenticated() {
            self.send_error(req.seq, KernelErrorCode::PermissionDenied)?;
            return Err(KernelErrorCode::PermissionDenied);
        }

        let res = match req.opcode {
            RescueOpcode::Challenge => match self.auth.issue_challenge(fresh_nonce) {
                Ok((nonce, counter)) => {
                    let mut body = [0u8; 40];
                    body[0..32].copy_from_slice(&nonce);
                    body[32..40].copy_from_slice(&counter.to_le_bytes());
                    self.send_ok(req.seq, &body)
                }
                Err(e) => self.send_error(req.seq, e).and(Err(e)),
            },
            RescueOpcode::AuthResponse => {
                if req.payload_slice().len() != 32 {
                    self.send_error(req.seq, KernelErrorCode::InvalidLength)?;
                    return Err(KernelErrorCode::InvalidLength);
                }
                let mut presented = [0u8; 32];
                presented.copy_from_slice(req.payload_slice());
                match self.auth.verify_response(&presented) {
                    Ok(()) => self.send_ok(req.seq, SVC_TAG_RESCUE_AUTH_OK),
                    Err(e) => self.send_error(req.seq, e).and(Err(e)),
                }
            }
            RescueOpcode::InspectHealth => {
                let h = backend.inspect_health();
                let mut body = [0u8; 8];
                body[0] = h.active_slot;
                body[1] = u8::from(h.frozen_delegations);
                body[2..4].copy_from_slice(&h.running_services.to_le_bytes());
                body[4..8].copy_from_slice(&h.unsealed_audit_entries.to_le_bytes());
                self.send_ok(req.seq, &body)
            }
            RescueOpcode::ListTasks => {
                let mut ids = [0u32; 32];
                let count = backend.list_task_ids(&mut ids);
                let mut body = [0u8; 130];
                body[0..2].copy_from_slice(&(count as u16).to_le_bytes());
                for (i, &id) in ids.iter().take(count).enumerate() {
                    let off = 2 + i * 4;
                    body[off..off + 4].copy_from_slice(&id.to_le_bytes());
                }
                self.send_ok(req.seq, &body[..2 + count * 4])
            }
            RescueOpcode::StopService => {
                if req.payload_slice().len() < 4 {
                    self.send_error(req.seq, KernelErrorCode::InvalidLength)?;
                    return Err(KernelErrorCode::InvalidLength);
                }
                let svc_id = read_u32_le(req.payload_slice(), 0);
                match backend.stop_service(svc_id) {
                    Ok(()) => self.send_ok(req.seq, &svc_id.to_le_bytes()),
                    Err(e) => self.send_error(req.seq, e).and(Err(e)),
                }
            }
            RescueOpcode::FreezeDelegations => match backend.freeze_all_delegations() {
                Ok(frozen) => self.send_ok(req.seq, &frozen.to_le_bytes()),
                Err(e) => self.send_error(req.seq, e).and(Err(e)),
            },
            RescueOpcode::ExportEvidence => {
                let digest = backend.export_evidence_digest();
                self.send_ok(req.seq, &digest)
            }
            RescueOpcode::SwitchBootSlot => {
                let Some(&slot) = req.payload_slice().first() else {
                    self.send_error(req.seq, KernelErrorCode::InvalidLength)?;
                    return Err(KernelErrorCode::InvalidLength);
                };
                match backend.switch_boot_slot(slot) {
                    Ok(()) => self.send_ok(req.seq, &[slot]),
                    Err(e) => self.send_error(req.seq, e).and(Err(e)),
                }
            }
            RescueOpcode::RecoverOwnership => {
                if req.payload_slice().len() < 8 {
                    self.send_error(req.seq, KernelErrorCode::InvalidLength)?;
                    return Err(KernelErrorCode::InvalidLength);
                }
                let mut raw_epoch = [0u8; 8];
                raw_epoch.copy_from_slice(&req.payload_slice()[..8]);
                let epoch = u64::from_le_bytes(raw_epoch);
                match backend.recover_ownership(epoch) {
                    Ok(()) => self.send_ok(req.seq, &epoch.to_le_bytes()),
                    Err(e) => self.send_error(req.seq, e).and(Err(e)),
                }
            }
            RescueOpcode::ReadDiagnostics => {
                let mut recs = [RescueDiagnosticRecord::EMPTY; 7];
                let count = backend.read_diagnostics(&mut recs).min(7);
                let mut body = [0u8; 2 + 7 * 64];
                body[0..2].copy_from_slice(&(count as u16).to_le_bytes());
                for (i, rec) in recs.iter().take(count).enumerate() {
                    let mut raw = [0u8; 64];
                    rec.encode_bytes(&mut raw);
                    let off = 2 + i * 64;
                    body[off..off + 64].copy_from_slice(&raw);
                }
                self.send_ok(req.seq, &body[..2 + count * 64])
            }
            RescueOpcode::DumpProcessTable => {
                let mut procs = [ProcessSnapshotEntry::EMPTY; 7];
                let count = backend.dump_process_table(&mut procs).min(7);
                let mut body = [0u8; 2 + 7 * 64];
                body[0..2].copy_from_slice(&(count as u16).to_le_bytes());
                for (i, proc_row) in procs.iter().take(count).enumerate() {
                    let mut raw = [0u8; 64];
                    proc_row.encode_bytes(&mut raw);
                    let off = 2 + i * 64;
                    body[off..off + 64].copy_from_slice(&raw);
                }
                self.send_ok(req.seq, &body[..2 + count * 64])
            }
            RescueOpcode::ReplyOk | RescueOpcode::ReplyErr => {
                self.send_error(req.seq, KernelErrorCode::InvalidRequest)?;
                return Err(KernelErrorCode::InvalidRequest);
            }
        };
        res?;
        Ok(Some(req.opcode))
    }

    fn send_ok(&mut self, seq: u32, payload: &[u8]) -> Result<(), KernelErrorCode> {
        let frame = RescueFrame::from_payload(seq, RescueOpcode::ReplyOk, payload)?;
        let mut wire = [0u8; RESCUE_MAX_FRAME_BYTES];
        let n = frame.encode_into(&mut wire)?;
        self.transport
            .write_frame(&wire[..n])
            .map_err(|_| KernelErrorCode::ProtocolError)?;
        self.transport
            .flush()
            .map_err(|_| KernelErrorCode::ProtocolError)
    }

    fn send_error(&mut self, seq: u32, err: KernelErrorCode) -> Result<(), KernelErrorCode> {
        let (cls, hint) = match err {
            KernelErrorCode::PermissionDenied => {
                (RescueDiagClass::CapDenied, RescueHintCode::VerifyAuthToken)
            }
            KernelErrorCode::QuotaExceeded => (
                RescueDiagClass::QuotaExceeded,
                RescueHintCode::RaiseMemQuota,
            ),
            _ => (RescueDiagClass::ProtocolErr, RescueHintCode::InspectHealth),
        };
        let payload = RescueErrorPayload::from_error(
            err,
            RescueLayer::Ring1,
            cls,
            DOMAIN_RESCUE,
            0,
            seq,
            seq,
            hint,
        )
        .encode_le();
        let frame = RescueFrame::from_payload(seq, RescueOpcode::ReplyErr, &payload)?;
        let mut wire = [0u8; RESCUE_MAX_FRAME_BYTES];
        let n = frame.encode_into(&mut wire)?;
        self.transport
            .write_frame(&wire[..n])
            .map_err(|_| KernelErrorCode::ProtocolError)?;
        self.transport
            .flush()
            .map_err(|_| KernelErrorCode::ProtocolError)
    }
}
