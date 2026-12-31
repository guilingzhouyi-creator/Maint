mod extents;
mod sparse_punch;
mod unbuffered_io;
mod volume_props;

pub(crate) use extents::handles_share_same_extents;
pub use extents::{
    align_up_cluster, files_share_same_extents, query_file_allocated_ranges,
    query_file_extents_lcns, query_file_first_lcn, query_volume_cluster_bytes,
};
pub use sparse_punch::{punch_zero_ranges_sparse, trim_file_allocated_ranges};
pub(crate) use sparse_punch::{query_cache_links, query_file_identity};
pub(super) use unbuffered_io::get_physical_file_size_wide;
pub use unbuffered_io::{
    UnbufferedSequentialReader, get_physical_file_size, is_ntfs_or_wof_compressed,
    is_ntfs_or_wof_compressed_with_attrs, open_file_sequential_read,
    open_unbuffered_sequential_reader,
};
pub use volume_props::{
    is_refs_volume_path, is_rotational_disk, query_file_sparse_flag, sample_dir_hardlink_sharing,
};
