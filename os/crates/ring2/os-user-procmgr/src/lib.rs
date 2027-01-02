//! `os-user-procmgr`: bare-metal `#![no_std]`, `#![forbid(unsafe_code)]`, zero-heap
//! Ring 2 User-Space Session, Job, and Plan 9 Pipeline Group Manager.
//!
//! Strictly separated from:
//! - Ring 0 `os-tcb::sched` (`ProcessArena` / `ThreadArena` hardware execution mechanism)
//! - Ring 1 `os-svc-procmgr` (`SystemProcManager` system services & isolated driver orchestration)
//!
//! Owns interactive human/agent sessions, monotonic capability attenuation envelopes,
//! Focus-Free foreground vs background job governance, workspace quotas, and `Ctrl+C`
//! atomic pipeline job-group cancellation.

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

use job_types::eviction;
pub mod job_mgr;
pub mod job_types;
pub use job_types::session;

pub use job_mgr::UserProcessManager;
pub use job_types::{
    JOB_FLAG_FORBID_FOREGROUND, SessionDrainReceipt, UserJobKind, UserJobRecord, UserJobSpawnSpec,
    UserProcBackendPort, UserProcStats,
};
pub use session::UserSessionTable;
