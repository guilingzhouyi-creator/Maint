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

#[cfg_attr(target_os = "none", inline(never))]
fn sev_label(s: u8) -> &'static str {
    nth_pipe_key("TRC|DBG|INF|WRN|ERR|CRT|FTL", usize::from(s).min(6)).unwrap_or("FTL")
}

fn ring_label_u8(r: u8) -> &'static str {
    nth_pipe_key("R0|R1|R2|DRV|SYS", usize::from(r & 0x0F).min(4)).unwrap_or("SYS")
}

// ALLOW_REASON: zero-heap bare-metal diag table helper passes scalar columns directly.
#[allow(clippy::too_many_arguments)]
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

    #[inline(never)]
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
        let src = crate::providers::telemetry::read_choice_arg(
            ctx.wire_args,
            3,
            "live|persisted|dag|dag-persisted|trace",
        )?
        .unwrap_or(0);
        let ring_filter = read_arg_str(ctx.wire_args, 2)?;
        let title = nth_pipe_key(
            "DIAG LIVE|DIAG PERSISTED|OP DAG LIVE|OP DAG PERSISTED|DIAG TRACE",
            src.min(4),
        )
        .unwrap_or("DIAG LIVE");
        let p_cnt = usize::from(st.persisted_diag_count).min(st.persisted_diags.len());
        let d_cnt = usize::from(st.persisted_dag_count).min(st.persisted_dag.len());
        let total = match src {
            0 => st.sys_log.anomalies().len(),
            1 => p_cnt,
            2 => st.op_dag.recent_count(16),
            3 => d_cnt,
            _ => st.trace_ring.recent_count(16),
        };
        out.reset_with_packed_columns(title.as_bytes(), DIAG_COLS);
        let logd_extra = usize::from(src == 4 && !st.logd_cutover.can_old_writer_commit());
        for raw_i in 0..(total + logd_extra) {
            let (ru, tag, sub, err, site, cnt, det) = if logd_extra != 0 && raw_i == 0 {
                (
                    1u8,
                    sev_label(if st.logd_cutover.is_active_new_writer() {
                        2
                    } else {
                        3
                    }),
                    u64::from(os_abi::constants::DOMAIN_LOGD),
                    u64::from(st.logd_cutover.state as u8),
                    (st.logd_cutover.new_write_gen << 16) | (st.logd_digest[0] & 0xFFFF),
                    u64::from(st.logd_digest[1]),
                    (st.logd_cutover.dropped_records << 16) | (st.logd_digest[3] & 0xFFFF),
                )
            } else {
                let i = raw_i - logd_extra;
                match src {
                    0 | 1 => {
                        let s = if src == 1 {
                            st.persisted_diags.get(..p_cnt).unwrap_or(&[])
                        } else {
                            st.sys_log.anomalies()
                        };
                        let Some(a) = s.get(i) else {
                            continue;
                        };
                        (
                            (a.subject_id >> 24) as u8,
                            sev_label(a.severity),
                            u64::from(a.subsystem_id),
                            u64::from(a.err_code),
                            a.site_hash,
                            u64::from(a.repeat_count),
                            a.sample_addr as u32,
                        )
                    }
                    2 | 3 => {
                        let Some(n) = (if src == 3 {
                            st.persisted_dag.get(i)
                        } else {
                            st.op_dag.get_recent(total, i)
                        }) else {
                            continue;
                        };
                        (
                            n.ring(),
                            dag_edge_label(n.state_edge),
                            u64::from(n.ring_and_kind & 0x0F),
                            u64::from(n.err_code),
                            n.op_or_vec,
                            u64::from(n.pid),
                            n.arg_a as u32,
                        )
                    }
                    _ => {
                        let Some(tr) = st.trace_ring.get_recent(total, i) else {
                            continue;
                        };
                        (
                            tr.event.ring,
                            sev_label(tr.event.sev),
                            u64::from(tr.event.event_kind),
                            u64::from(tr.event.code),
                            (tr.event.seq << 16) | (tr.event.parent_seq & 0xFFFF),
                            u64::from(tr.event.pid),
                            tr.event.arg0,
                        )
                    }
                }
            };
            push_diag_row(
                out,
                ring_filter,
                ring_label_u8(ru),
                tag,
                sub,
                err,
                site,
                cnt,
                det,
            );
        }
        Ok(())
    }
}
