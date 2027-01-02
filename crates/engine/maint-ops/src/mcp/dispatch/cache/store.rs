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

// Closing the last watch or releasing thousands of strings can block other
// homes. Keep ownership until after unlocking. Quiet lookups allocate nothing.
#[derive(Default)]
struct Retired {
    watches: Vec<Watch>,
    entries: Vec<Entry>,
}
impl Retired {
    fn revoke(&mut self, e: &mut Entry) {
        if let Some(watch) = e.watch.take() {
            self.watches.push(watch);
        }
    }
    fn evict(&mut self, entries: &mut VecDeque<Entry>, index: usize) {
        if let Some(entry) = entries.remove(index) {
            self.entries.push(entry);
        }
    }
}

fn with_store<R>(op: impl FnOnce(&mut VecDeque<Entry>, &mut Retired) -> R) -> R {
    let mut retired = Retired::default();
    let mut entries = STORE.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    for i in (0..entries.len()).rev() {
        let e = &mut entries[i];
        let ttl = e
            .scope
            .budget
            .map_or(LIFETIME, |gc| Duration::from_secs(gc.snapshot_ttl_secs));
        if now.duration_since(e.data.created) >= ttl {
            retired.evict(&mut entries, i);
        } else if now >= e.deadline {
            retired.revoke(e);
        }
    }
    let result = op(&mut entries, &mut retired);
    drop(entries);
    result
}

fn has_newer(entries: &VecDeque<Entry>, i: usize) -> bool {
    entries
        .iter()
        .skip(i + 1)
        .any(|new| new.scope.home == entries[i].scope.home)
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
                if with_store(|entries, _| {
                    entries
                        .iter()
                        .enumerate()
                        .any(|(i, e)| e.scope.budget.is_some() && has_newer(entries, i))
                }) && let maint_core::PortOutcome::Ok(sample) = maint_core::platform_ports()
                    .host_telemetry
                    .physical_memory()
                {
                    with_store(|entries, retired| {
                        // Retain the newest observation per home during pressure.
                        for i in (0..entries.len()).rev() {
                            let e = &entries[i];
                            if e.scope.budget.is_some_and(|gc| gc.memory_low(&sample))
                                && has_newer(entries, i)
                            {
                                retired.evict(entries, i);
                            }
                        }
                    });
                }
                if with_store(|entries, _| {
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
    with_store(|entries, _| {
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
    let pending = with_store(|entries, retired| {
        let entry = entries.iter_mut().rev().find(|e| &e.scope == scope)?;
        let current = Arc::clone(&entry.data);
        match entry.watch.as_mut()?.changes() {
            Changes::Quiet if Instant::now() < entry.deadline => Some((current, None)),
            Changes::Quiet | Changes::Reset => {
                retired.revoke(entry);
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
    let (data, published) = publish_inner(
        scope.clone(),
        report,
        Some(watch),
        deadline,
        Some(&current.id),
    );
    Ok(published.then_some((data, "refresh")))
}

pub(super) fn publish(
    scope: Scope,
    report: Report,
    watch: Option<Watch>,
    deadline: Instant,
) -> Arc<Snapshot> {
    publish_inner(scope, report, watch, deadline, None).0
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
    watch: Option<Watch>,
    deadline: Instant,
    refresh_of: Option<&str>,
) -> (Arc<Snapshot>, bool) {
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

    let mut watch = watch;
    let published = with_store(|entries, retired| {
        if data.report.complete {
            // A late refresh must not hide a newer scan, even with one slot.
            if let Some(id) = refresh_of
                && (Instant::now() >= deadline
                    || entries
                        .iter()
                        .rev()
                        .find(|e| e.scope == scope)
                        .is_none_or(|latest| latest.data.id != id))
            {
                return false;
            }
            for e in entries.iter_mut().filter(|e| e.scope == scope) {
                retired.revoke(e);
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
                        retired.evict(entries, i);
                    } else {
                        bytes -= e.data.report.budget_bytes;
                        slots -= 1;
                    }
                }
            }
            if entries.len() >= SLOTS {
                let evict = pick_global_eviction_idx(entries);
                retired.evict(entries, evict);
            }
            entries.push_back(Entry {
                scope,
                data: Arc::clone(&data),
                watch: watch.take(),
                deadline,
            });
        }
        data.report.complete
    });
    if published {
        start_reaper();
    }
    (data, published)
}
