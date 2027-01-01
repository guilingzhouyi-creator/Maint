//! Run-to-run structural diff comparing two audited `GOS1` sessions (`exec`, `data`, `mem`, `timing`).

use crate::engine::audit::AuditReport;

#[derive(Debug, Clone)]
pub struct RunDiffSummary {
    pub frames_delta: i64,
    pub max_used_pages_delta: i64,
    pub unresolved_edges_delta: i64,
    pub tick_p50_delta: i64,
    pub tick_p99_delta: i64,
    pub exit_code_a: i32,
    pub exit_code_b: i32,
    pub regressed: bool,
}

#[must_use]
pub fn diff_audit_reports(a: &AuditReport, b: &AuditReport) -> RunDiffSummary {
    let p50_a = a.inter_frame_tick_hist.percentile_upper(50) as i64;
    let p50_b = b.inter_frame_tick_hist.percentile_upper(50) as i64;
    let p99_a = a.inter_frame_tick_hist.percentile_upper(99) as i64;
    let p99_b = b.inter_frame_tick_hist.percentile_upper(99) as i64;
    let exit_code_a = a.semantic_exit_code();
    let exit_code_b = b.semantic_exit_code();
    let regressed = exit_code_b > exit_code_a
        || b.unresolved_parent_edges > a.unresolved_parent_edges
        || b.mem_leak_violations > a.mem_leak_violations
        || b.hsm_illegal_edges > a.hsm_illegal_edges;
    RunDiffSummary {
        frames_delta: (b.total_frames as i64) - (a.total_frames as i64),
        max_used_pages_delta: i64::from(b.max_used_pages) - i64::from(a.max_used_pages),
        unresolved_edges_delta: (b.unresolved_parent_edges as i64)
            - (a.unresolved_parent_edges as i64),
        tick_p50_delta: p50_b - p50_a,
        tick_p99_delta: p99_b - p99_a,
        exit_code_a,
        exit_code_b,
        regressed,
    }
}

impl RunDiffSummary {
    #[must_use]
    pub fn to_json(&self) -> String {
        format!(
            "{{\n  \"exit_code_a\": {},\n  \"exit_code_b\": {},\n  \"regressed\": {},\n  \"frames_delta\": {},\n  \"max_used_pages_delta\": {},\n  \"unresolved_edges_delta\": {},\n  \"tick_p50_delta\": {},\n  \"tick_p99_delta\": {}\n}}\n",
            self.exit_code_a,
            self.exit_code_b,
            self.regressed,
            self.frames_delta,
            self.max_used_pages_delta,
            self.unresolved_edges_delta,
            self.tick_p50_delta,
            self.tick_p99_delta,
        )
    }
}
