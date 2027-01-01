//! Immutable, expiring, process-local evidence. No lock is held across a scan.
//! Only the newest snapshot per scope can own a live watch.
use super::{DispatchErr, McpExposureContext};
use maint_observe::project_cache::{Report, Watch};
use std::{
    collections::VecDeque,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const SLOTS: usize = 8;
const LIFETIME: Duration = Duration::from_secs(60);
static REAPER: AtomicBool = AtomicBool::new(false);
static STORE: Mutex<VecDeque<Entry>> = Mutex::new(VecDeque::new());
static SERIAL: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Scope {
    pub home: PathBuf,
    pub budget: Option<maint_core::config::policy::resource_gc::ResourceGc>,
    pub output: PathBuf,
    pub access: McpExposureContext,
    pub policy: Arc<str>,
    pub root: PathBuf,
    pub index: usize,
    pub rules: u64,
}
pub(super) struct Snapshot {
    pub id: String,
    pub report: Report,
    pub created: Instant,
}
struct Entry {
    scope: Scope,
    data: Arc<Snapshot>,
    watch: Option<Watch>,
    deadline: Instant,
}

fn with_store<R>(op: impl FnOnce(&mut VecDeque<Entry>) -> R) -> R {
    let mut entries = STORE.lock().unwrap_or_else(|e| e.into_inner());
    entries.retain_mut(|e| {
        if Instant::now() >= e.deadline {
            e.watch = None;
        }
        e.data.created.elapsed()
            < e.scope
                .budget
                .map_or(LIFETIME, |gc| Duration::from_secs(gc.snapshot_ttl_secs))
    });
    op(&mut entries)
}

// One short-lived worker also drops watches when a long-lived MCP host goes idle.
// Expiry on lookup is authoritative, even if no worker can be scheduled.
fn start_reaper() {
    if REAPER.swap(true, Ordering::AcqRel) {
        return;
    }
    let worker = std::thread::Builder::new()
        .name("maint-cache-expiry".into())
        .stack_size(512 * 1024)
        .spawn(|| {
            loop {
                std::thread::sleep(Duration::from_secs(1));
                if with_store(|entries| {
                    entries.len() > 1 && entries.iter().any(|e| e.scope.budget.is_some())
                }) && let maint_core::PortOutcome::Ok(sample) = maint_core::platform_ports()
                    .host_telemetry
                    .physical_memory()
                {
                    with_store(|entries| {
                        // Retain the newest observation per home during pressure.
                        for i in (0..entries.len()).rev() {
                            let e = &entries[i];
                            if e.scope.budget.is_some_and(|gc| gc.memory_low(&sample))
                                && entries
                                    .iter()
                                    .skip(i + 1)
                                    .any(|new| new.scope.home == e.scope.home)
                            {
                                entries.remove(i);
                            }
                        }
                    });
                }
                if with_store(|entries| {
                    if entries.is_empty() {
                        REAPER.store(false, Ordering::Release);
                        true
                    } else {
                        false
                    }
                }) {
                    break;
                }
            }
        });
    if worker.is_err() {
        REAPER.store(false, Ordering::Release);
    }
}

pub(super) fn lookup(scope: &Scope, id: &str) -> Result<Arc<Snapshot>, DispatchErr> {
    with_store(|entries| {
        entries
            .iter()
            .find(|e| &e.scope == scope && e.data.id == id)
            .map(|e| Arc::clone(&e.data))
    })
    .ok_or_else(|| super::invalid("expired or unknown cache snapshot; start a fresh scan"))
}

pub(super) fn reuse(
    scope: &Scope,
    policy: &maint_core::Policy,
    exec: &maint_core::ExecutionContext<'_>,
) -> Result<Option<(Arc<Snapshot>, &'static str)>, DispatchErr> {
    use maint_core::pal::cache::Changes;
    // Move dirty watches out of the registry. No consumer can reuse an
    // observation whose change events have been consumed.
    let pending = with_store(|entries| {
        let entry = entries.iter_mut().rev().find(|e| &e.scope == scope)?;
        let current = Arc::clone(&entry.data);
        match entry.watch.as_mut()?.changes() {
            Changes::Quiet => Some((current, None)),
            Changes::Reset => {
                entry.watch = None;
                None
            }
            Changes::Units(ids) => {
                Some((current, Some((entry.watch.take()?, ids, entry.deadline))))
            }
        }
    });
    let Some((current, pending)) = pending else {
        return Ok(None);
    };
    let Some((mut watch, ids, deadline)) = pending else {
        return Ok(Some((current, "watch")));
    };
    let Some(report) = maint_observe::project_cache::refresh_units(
        policy,
        &current.report,
        &ids,
        exec,
        &mut watch,
    )?
    else {
        return Ok(None);
    };
    if Instant::now() >= deadline {
        return Ok(None);
    }
    Ok(Some((
        publish_inner(
            scope.clone(),
            report,
            Some(watch),
            deadline,
            Some(&current.id),
        ),
        "refresh",
    )))
}

pub(super) fn publish(
    scope: Scope,
    report: Report,
    watch: Option<Watch>,
    deadline: Instant,
) -> Arc<Snapshot> {
    publish_inner(scope, report, watch, deadline, None)
}

fn pick_global_eviction_idx(entries: &VecDeque<Entry>) -> usize {
    entries
        .iter()
        .position(|cand| {
            entries
                .iter()
                .filter(|other| other.scope.home == cand.scope.home)
                .count()
                > 1
        })
        .unwrap_or(0)
}

fn publish_inner(
    scope: Scope,
    mut report: Report,
    mut watch: Option<Watch>,
    deadline: Instant,
    refresh_of: Option<&str>,
) -> Arc<Snapshot> {
    let cap = scope
        .budget
        .map(|g| g.snapshot_budget_kib * 1024)
        .unwrap_or(usize::MAX);
    if report.complete && report.budget_bytes > cap {
        report.complete = false;
        report.stopped_by = Some("snapshotBudget");
    }
    let created = Instant::now();
    let seq = SERIAL.fetch_add(1, Ordering::Relaxed);
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let id = format!("{time:016x}{seq:016x}");
    let data = Arc::new(Snapshot {
        id,
        report,
        created,
    });

    let mut need_reaper = false;
    with_store(|entries| {
        if data.report.complete {
            let superseded = refresh_of.is_some_and(|base_id| {
                entries
                    .iter()
                    .rev()
                    .find(|e| e.scope == scope)
                    .is_some_and(|latest| latest.data.id != base_id && latest.watch.is_some())
            });
            if superseded {
                // A concurrent full scan already installed a newer watch; never clobber it.
                watch = None;
            } else {
                for e in entries.iter_mut().filter(|e| e.scope == scope) {
                    e.watch = None;
                }
            }
            if let Some(gc) = scope.budget {
                let mut slots = gc.snapshot_slots - 1;
                let mut bytes = cap - data.report.budget_bytes;
                // Preserve a contiguous history of the newest snapshots for this home.
                for i in (0..entries.len()).rev() {
                    let e = &entries[i];
                    if e.scope.home != scope.home {
                        continue;
                    }
                    if slots == 0 || e.data.report.budget_bytes > bytes {
                        slots = 0;
                        entries.remove(i);
                    } else {
                        bytes -= e.data.report.budget_bytes;
                        slots -= 1;
                    }
                }
            }
            if entries.len() >= SLOTS {
                let evict = pick_global_eviction_idx(entries);
                entries.remove(evict);
            }
            need_reaper = true;
            entries.push_back(Entry {
                scope,
                data: Arc::clone(&data),
                watch,
                deadline,
            });
        }
    });
    if need_reaper {
        start_reaper();
    }
    data
}
