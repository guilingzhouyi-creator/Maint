//! Ring 1 Governance async approval, WNF-style public notification, and 4-ring persistent
//! diagnostic log providers (`approval.{list,decide}`, `notify.{list,dismiss}`, `diag.log`).

use os_abi::constants::{OP_GOV_APPROVAL_LIST, OP_GOV_DIAG_LOG, OP_GOV_NOTIFY_LIST};
use os_abi::error::KernelErrorCode;
use os_abi::idl::IdlResultTable;
use os_abi::public_notify::PublicNotificationKind;
use os_svc_bus::QueryContext;
use os_svc_governance::AsyncApprovalState;

use crate::SysdRuntimeState;
use crate::boot::services::read_arg_str;

use crate::providers::telemetry::nth_pipe_key;

const APPR_COLS: &[u8] = b"ID\x05DOM\x05OP\x0aPID\x05OBJ_VER\x08STATE\x0dSUMMARY\x1c";
const NOTIFY_COLS: &[u8] = b"ID\x05KIND\x0bDOM\x05REF\x07TICK\x09MESSAGE\x20";
const DIAG_COLS: &[u8] = b"RING\x05SEV\x05SUB\x05ERR\x06SITE\x0aCNT\x05DETAIL\x12";

fn dag_edge_label(e: u8) -> &'static str {
    nth_pipe_key("ISS|ACC|OK|REJ|FLT", usize::from(e & 0x07).min(4)).unwrap_or("FLT")
}

fn sev_label(s: u8) -> &'static str {
    nth_pipe_key("TRC|DBG|INF|WRN|ERR|CRT|FTL", usize::from(s).min(6)).unwrap_or("FTL")
}

fn ring_label_u8(r: u8) -> &'static str {
    nth_pipe_key("R0|R1|R2|DRV|SYS", usize::from(r & 0x0F).min(4)).unwrap_or("SYS")
}

fn ring_label(subj: u64) -> &'static str {
    ring_label_u8((subj >> 24) as u8)
}

// ALLOW_REASON: zero-heap bare-metal diag table helper passes scalar columns directly.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn push_diag_row(
    out: &mut IdlResultTable,
    ring_filter: Option<&str>,
    rlbl: &str,
    tag: &str,
    sub: u64,
    err: u64,
    site: u32,
    cnt: u64,
    detail: u32,
) {
    if ring_filter.is_some_and(|rf| rf != "all" && !rf.eq_ignore_ascii_case(rlbl)) {
        return;
    }
    if let Some(mut w) = out.begin_row() {
        w.str(rlbl)
            .str(tag)
            .u64(sub)
            .u64(err)
            .hex32(site)
            .u64(cnt)
            .hex32(detail);
    }
}

/// Read-only query provider for `approval.list`, `notify.list`, and `diag.log` (`pidx = 7`).
pub struct GovAsyncDiagQueryProvider<'a> {
    pub state: &'a SysdRuntimeState,
}

impl GovAsyncDiagQueryProvider<'_> {
    #[inline(never)]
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
        for e in self.state.async_approvals.entries() {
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
        let n_cnt =
            usize::from(self.state.notify_snapshot_count).min(self.state.notify_snapshot.len());
        for n in &self.state.notify_snapshot[..n_cnt] {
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
        let st = self.state;
        let src_arg = read_arg_str(ctx.wire_args, 3)?;
        let ring_filter = read_arg_str(ctx.wire_args, 2)?;
        if src_arg.is_some_and(|s| s == "dag" || s == "dag-persisted") {
            let is_p = src_arg == Some("dag-persisted");
            let d_cnt = usize::from(st.persisted_dag_count).min(st.persisted_dag.len());
            let total = if is_p {
                d_cnt
            } else {
                st.op_dag.recent_count(16)
            };
            out.reset_with_packed_columns(
                if is_p {
                    b"OP DAG PERSISTED"
                } else {
                    b"OP DAG LIVE"
                },
                DIAG_COLS,
            );
            let mut i = 0usize;
            while i < total {
                if let Some(n) = if is_p {
                    st.persisted_dag.get(i)
                } else {
                    st.op_dag.get_recent(total, i)
                } {
                    push_diag_row(
                        out,
                        ring_filter,
                        ring_label_u8(n.ring()),
                        dag_edge_label(n.state_edge),
                        u64::from(n.ring_and_kind & 0x0F),
                        u64::from(n.err_code),
                        n.op_or_vec,
                        u64::from(n.pid),
                        n.arg_a as u32,
                    );
                }
                i += 1;
            }
            return Ok(());
        }
        let persisted = src_arg.is_some_and(|s| s == "persisted");
        out.reset_with_packed_columns(
            if persisted {
                b"DIAG PERSISTED"
            } else {
                b"DIAG LIVE"
            },
            DIAG_COLS,
        );
        let p_cnt = usize::from(st.persisted_diag_count).min(st.persisted_diags.len());
        let slice = if persisted {
            &st.persisted_diags[..p_cnt]
        } else {
            st.sys_log.anomalies()
        };
        for a in slice {
            push_diag_row(
                out,
                ring_filter,
                ring_label(a.subject_id),
                sev_label(a.severity),
                u64::from(a.subsystem_id),
                u64::from(a.err_code),
                a.site_hash,
                u64::from(a.repeat_count),
                a.sample_addr as u32,
            );
        }
        Ok(())
    }
}
