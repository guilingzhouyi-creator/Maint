//! Ring 1 Governance async approval, WNF-style public notification, and 4-ring persistent
//! diagnostic log providers (`approval.{list,decide}`, `notify.{list,dismiss}`, `diag.log`).

use os_abi::constants::{OP_GOV_APPROVAL_LIST, OP_GOV_DIAG_LOG, OP_GOV_NOTIFY_LIST};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::process::sys_log::{AnomalyLogRecord, DualTierSystemLog};
use os_abi::public_notify::{PublicNotificationKind, SystemNotificationRecord};
use os_svc_bus::QueryContext;
use os_svc_governance::{AsyncApprovalState, PendingAsyncApprovalQueue};

use crate::boot::services::read_arg_str;

use crate::providers::telemetry::nth_pipe_key;

const APPR_COLS: &[u8] = b"ID\x05DOM\x05OP\x0aPID\x05OBJ_VER\x08STATE\x0dSUMMARY\x1c";
const NOTIFY_COLS: &[u8] = b"ID\x05KIND\x0bDOM\x05REF\x07TICK\x09MESSAGE\x20";
const DIAG_COLS: &[u8] = b"RING\x05SEV\x05SUB\x05ERR\x06SITE\x0aCNT\x05DETAIL\x12";

fn sev_label(s: u8) -> &'static str {
    nth_pipe_key("TRC|DBG|INF|WRN|ERR|CRT|FTL", usize::from(s).min(6)).unwrap_or("FTL")
}

fn ring_label(subj: u64) -> &'static str {
    nth_pipe_key("R0|R1|R2|DRV|SYS", (((subj >> 24) & 0x0F) as usize).min(4)).unwrap_or("SYS")
}

/// Read-only query provider for `approval.list`, `notify.list`, and `diag.log` (`pidx = 7`).
pub struct GovAsyncDiagQueryProvider<'a> {
    pub async_approvals: &'a PendingAsyncApprovalQueue<8>,
    pub notifications: &'a [SystemNotificationRecord],
    pub sys_log: &'a DualTierSystemLog<64, 32>,
    pub persisted_anomalies: &'a [AnomalyLogRecord],
}

impl GovAsyncDiagQueryProvider<'_> {
    pub fn query(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<bool, KernelErrorCode> {
        match ctx.operation_id {
            OP_GOV_APPROVAL_LIST => self.query_approvals(out),
            OP_GOV_NOTIFY_LIST => self.query_notifications(out),
            OP_GOV_DIAG_LOG => self.query_diag_log(ctx, out),
            _ => return Ok(false),
        }?;
        Ok(true)
    }

    fn query_approvals(&self, out: &mut IdlResultTable) -> Result<(), KernelErrorCode> {
        out.reset_with_packed_columns(b"ASYNC APPROVALS", APPR_COLS);
        for e in self.async_approvals.entries() {
            if e.state == AsyncApprovalState::Empty {
                continue;
            }
            if let Some(mut w) = out.begin_row() {
                w.u64(e.id)
                    .u64(u64::from(e.domain_id))
                    .hex32(e.operation_id)
                    .u64(u64::from(e.caller_pid))
                    .u64(e.object_ref.expected_version)
                    .str(e.state.label())
                    .str(e.summary_str());
            }
        }
        Ok(())
    }

    fn query_notifications(&self, out: &mut IdlResultTable) -> Result<(), KernelErrorCode> {
        out.reset_with_packed_columns(b"NOTIFICATIONS", NOTIFY_COLS);
        for n in self.notifications {
            if !n.is_active() {
                continue;
            }
            if let Some(mut w) = out.begin_row() {
                w.u64(u64::from(n.id))
                    .str(PublicNotificationKind::from_u8(n.kind).label())
                    .u64(u64::from(n.source_domain_id))
                    .u64(n.ref_id)
                    .u64(n.tick)
                    .str(n.message_str());
            }
        }
        Ok(())
    }

    fn query_diag_log(
        &self,
        ctx: &QueryContext<'_>,
        out: &mut IdlResultTable,
    ) -> Result<(), KernelErrorCode> {
        let src_arg = read_arg_str(ctx.wire_args, 3)?;
        let persisted = src_arg.is_some_and(|s| s == "persisted");
        let ring_filter = read_arg_str(ctx.wire_args, 2)?;
        let title: &[u8] = if persisted {
            b"DIAG PERSISTED"
        } else {
            b"DIAG LIVE"
        };
        out.reset_with_packed_columns(title, DIAG_COLS);
        let slice = if persisted {
            self.persisted_anomalies
        } else {
            self.sys_log.anomalies()
        };
        for a in slice {
            let rlbl = ring_label(a.subject_id);
            if let Some(rf) = ring_filter
                && rf != "all"
                && !rf.eq_ignore_ascii_case(rlbl)
            {
                continue;
            }
            if let Some(mut w) = out.begin_row() {
                w.str(rlbl)
                    .str(sev_label(a.severity))
                    .u64(u64::from(a.subsystem_id))
                    .u64(u64::from(a.err_code))
                    .hex32(a.site_hash)
                    .u64(u64::from(a.repeat_count))
                    .hex32(a.sample_addr as u32);
            }
        }
        Ok(())
    }
}
