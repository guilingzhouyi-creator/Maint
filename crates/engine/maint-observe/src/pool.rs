#[cfg(windows)]
use maint_win32::BackgroundThreadPriorityGuard;
use std::sync::{Arc, Mutex, OnceLock};

/// Update the active scan thread and background-priority hints used by [`run_in_default_bounded_pool`].
pub fn set_guard_pool_hints(threads: usize, bg_priority: bool) {
    maint_core::set_guard_pool_hints(threads, bg_priority);
}

#[must_use]
pub fn active_guard_pool_hints() -> (usize, bool) {
    maint_core::active_guard_pool_hints()
}

type PoolCacheMap = Mutex<maint_core::FastHashMap<(usize, bool), Arc<rayon::ThreadPool>>>;

fn bounded_pools() -> &'static PoolCacheMap {
    static POOLS: OnceLock<PoolCacheMap> = OnceLock::new();
    POOLS.get_or_init(|| Mutex::new(Default::default()))
}

pub(crate) fn acquire_bounded_pool(
    threads: usize,
    bg_priority: bool,
) -> (bool, Option<Arc<rayon::ThreadPool>>) {
    let clamped = threads.clamp(1, 8);
    if clamped <= 1 {
        return (false, None);
    }
    let cached = bounded_pools()
        .lock()
        .ok()
        .and_then(|g| g.get(&(clamped, bg_priority)).cloned());
    if let Some(p) = cached {
        return (true, Some(p));
    }
    #[cfg(windows)]
    let builder = {
        let mut b = rayon::ThreadPoolBuilder::new()
            .num_threads(clamped)
            .thread_name(move |idx| format!("maint-hwg-{clamped}-{idx}"));
        if bg_priority {
            b = b.start_handler(|_| {
                // Keep dedicated background pool worker threads in `THREAD_MODE_BACKGROUND_BEGIN` across their lifetime.
                let _ = std::mem::ManuallyDrop::new(BackgroundThreadPriorityGuard::enter(true));
            });
        }
        b
    };
    #[cfg(not(windows))]
    let builder = rayon::ThreadPoolBuilder::new()
        .num_threads(clamped)
        .thread_name(move |idx| format!("maint-hwg-{clamped}-{idx}"));
    let built = builder.build().ok().map(|pool| {
        let arc = Arc::new(pool);
        if let Ok(mut g) = bounded_pools().lock()
            && g.len() < 16
        {
            g.insert((clamped, bg_priority), Arc::clone(&arc));
        }
        arc
    });
    (true, built)
}

/// Run parallel Rayon work inside a cached bounded worker pool (`1..=8` threads), optionally setting `THREAD_MODE_BACKGROUND_BEGIN`.
pub fn run_in_bounded_pool<R: Send>(
    threads: usize,
    bg_priority: bool,
    f: impl FnOnce() -> R + Send,
) -> R {
    if let (_, Some(pool)) = acquire_bounded_pool(threads, bg_priority) {
        pool.install(f)
    } else {
        #[cfg(windows)]
        let _bg = BackgroundThreadPriorityGuard::enter(bg_priority);
        f()
    }
}

/// Run parallel Rayon work using the most recently evaluated hardware-guard pool limits (`4` threads, background I/O by default).
pub fn run_in_default_bounded_pool<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    let (threads, bg_priority) = active_guard_pool_hints();
    run_in_bounded_pool(threads, bg_priority, f)
}
