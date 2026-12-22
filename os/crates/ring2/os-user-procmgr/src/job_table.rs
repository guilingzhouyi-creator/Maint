//! Table export projection for [`UserProcessManager`] (`jobs.list`, kept modular `<= 450` lines).

use os_abi::idl::{IdlCell, IdlColumnDesc, IdlResultTable};
use os_abi::pipeline_abi::UserJobState;

use crate::job_mgr::UserProcessManager;

#[inline]
const fn job_state_label(state: UserJobState) -> &'static str {
    match state {
        UserJobState::Queued => "queued",
        UserJobState::RunningForeground => "running_fg",
        UserJobState::RunningBackground => "running_bg",
        UserJobState::Suspended => "suspended",
        UserJobState::Completed => "completed",
        UserJobState::Cancelled => "cancelled",
        UserJobState::Failed => "failed",
    }
}

impl<const JOBS: usize, const SESSIONS: usize> UserProcessManager<JOBS, SESSIONS> {
    #[must_use]
    pub fn job(&self, job_id: u32) -> Option<&crate::job_types::UserJobRecord> {
        let slot = self.find_job_in_mask(self.occupied_mask, job_id)?;
        Some(&self.jobs[slot])
    }

    #[must_use]
    pub const fn stats(&self) -> crate::job_types::UserProcStats {
        let active = self.active_mask.count_ones() as usize;
        let fg = (self.fg_mask & self.active_mask).count_ones() as usize;
        crate::job_types::UserProcStats {
            live_sessions: self.sessions.live_count(),
            active_jobs: active,
            foreground_jobs: fg,
            background_jobs: active.saturating_sub(fg),
            total_spawned: self.total_spawned,
            total_cancelled: self.total_cancelled,
            total_completed: self.total_completed,
        }
    }

    /// Stream rich Ring 2 job records directly to a caller callback (`0 B` stack table copy).
    pub fn for_each_session_job_record(
        &self,
        session_id: u32,
        mut f: impl FnMut(&crate::job_types::UserJobRecord, &'static str),
    ) {
        let mut mask = self.occupied_mask;
        while mask != 0 {
            let slot = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if session_id != 0 && self.hot_session_ids[slot] != session_id {
                continue;
            }
            let r = &self.jobs[slot];
            f(r, job_state_label(r.state));
        }
    }

    /// Stream live Ring 2 jobs directly to a caller callback with zero 7.7 KiB table stack frame.
    pub fn for_each_session_job(
        &self,
        session_id: u32,
        mut f: impl FnMut(u32, &'static str, u8, &str),
    ) {
        self.for_each_session_job_record(session_id, |r, st| {
            f(r.job_id, st, r.stage_count, r.label_str());
        });
    }

    /// Export live Ring 2 jobs into a caller-provided [`IdlResultTable`] (zero by-value return copy).
    pub fn export_jobs_table_into(&self, session_id: u32, t: &mut IdlResultTable) {
        let _ = t.add_column(IdlColumnDesc::new("JOB_ID", 6));
        let _ = t.add_column(IdlColumnDesc::new("STATE", 10));
        let _ = t.add_column(IdlColumnDesc::new("STAGES", 6));
        let _ = t.add_column(IdlColumnDesc::new("EXIT", 5));
        let _ = t.add_column(IdlColumnDesc::new("RECEIPT", 8));
        let _ = t.add_column(IdlColumnDesc::new("COMMAND", 28));
        self.for_each_session_job_record(session_id, |r, state_str| {
            let _ = t.push_row(&[
                IdlCell::U64(u64::from(r.job_id)),
                IdlCell::text(state_str),
                IdlCell::U64(u64::from(r.stage_count)),
                IdlCell::U64(r.exit_code.unsigned_abs() as u64),
                if r.receipt_id > 0 {
                    IdlCell::U64(r.receipt_id)
                } else {
                    IdlCell::text("-")
                },
                IdlCell::text(r.label_str()),
            ]);
        });
    }

    /// Export live Ring 2 jobs into a zero-alloc [`IdlResultTable`] for `jobs.list`.
    #[must_use]
    pub fn export_jobs_table(&self, session_id: u32) -> IdlResultTable {
        let mut t = IdlResultTable::new("RING 2 USER JOBS (os-user-procmgr)");
        self.export_jobs_table_into(session_id, &mut t);
        t
    }
}
