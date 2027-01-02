mod dangling;
mod dir_engine;
mod dir_walker;
mod hotspots;
mod query_batch;
mod sinks;

pub use dangling::find_dangling_reparse_points;
pub use dir_engine::drop_idle_dfs_scratch;
pub use dir_walker::{walk_kernel_tree_dyn, walk_kernel_tree_with};
pub use hotspots::{
    DirHotspotNode, HotspotScanOpts, probe_dir_hotspot_tree, select_adaptive_hotspot_nodes,
};
pub use query_batch::{KernelSizeQuery, resolve_kernel_entry_sizes};
pub(crate) use query_batch::{for_each_nt_dir_entry_with_scratch, scan_dir_handle_nt};
pub use sinks::{
    get_dir_stats_kernel, get_dir_stats_kernel_simple, get_dir_stats_parallel,
    list_top_level_entries_win32, stat_file_physical, walk_files_worksteal,
};
