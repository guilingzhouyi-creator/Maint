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

/// Run parallel Rayon work inside a cached bounded worker pool (`1..=8` threads), optionally setting `THREAD_MODE_BACKGROUND_BEGIN`.
pub fn run_in_bounded_pool<R: Send>(
    threads: usize,
    bg_priority: bool,
    f: impl FnOnce() -> R + Send,
) -> R {
    let clamped = threads.clamp(1, 8);
    if clamped <= 1 {
        let _bg = BackgroundThreadPriorityGuard::enter(bg_priority);
        return f();
    }
    let cached = bounded_pools()
        .lock()
        .ok()
        .and_then(|g| g.get(&(clamped, bg_priority)).cloned());
    let pool_opt = if let Some(p) = cached {
        Some(p)
    } else {
        let mut builder = rayon::ThreadPoolBuilder::new()
            .num_threads(clamped)
            .thread_name(move |idx| format!("maint-hwg-{clamped}-{idx}"));
        if bg_priority {
            builder = builder.start_handler(|_| {
                // Keep dedicated background pool worker threads in `THREAD_MODE_BACKGROUND_BEGIN` across their lifetime.
                let _ = std::mem::ManuallyDrop::new(BackgroundThreadPriorityGuard::enter(true));
            });
        }
        builder.build().ok().map(|built| {
            let arc = Arc::new(built);
            if let Ok(mut g) = bounded_pools().lock() {
                if g.len() < 16 {
                    g.insert((clamped, bg_priority), Arc::clone(&arc));
                }
            }
            arc
        })
    };
    if let Some(pool) = pool_opt {
        pool.install(f)
    } else {
        let _bg = BackgroundThreadPriorityGuard::enter(bg_priority);
        f()
    }
}

/// Run parallel Rayon work using the most recently evaluated hardware-guard pool limits (`4` threads, background I/O by default).
pub fn run_in_default_bounded_pool<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    let (threads, bg_priority) = active_guard_pool_hints();
    run_in_bounded_pool(threads, bg_priority, f)
}
