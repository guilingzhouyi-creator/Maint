use super::*;

#[test]
fn remove_tree_safe_blocks_ancestors_and_preserves_protected_descendants() {
    let td = tempfile::tempdir().ok();
    assert!(td.is_some());
    if let Some(root) = td {
        let parent = root.path().join("parent");
        let protected = parent.join("keep");
        let safe_sub = parent.join("temp_trash");
        assert!(std::fs::create_dir_all(&protected).is_ok());
        assert!(std::fs::create_dir_all(&safe_sub).is_ok());
        assert!(std::fs::write(protected.join("keep.txt"), "important").is_ok());
        assert!(std::fs::write(safe_sub.join("old.tmp"), "trash").is_ok());

        let policy = Policy {
            protected_prefixes: vec![protected.display().to_string()],
            ..Default::default()
        };
        // Recursive delete on ancestor dir must fail closed
        assert!(remove_tree_safe(&policy, &parent, false).is_err());
        assert!(protected.join("keep.txt").is_file());

        // Contents-only cleanup skips protected subdir but cleans safe sibling
        let res = remove_tree_safe(&policy, &parent, true);
        assert!(res.is_ok());
        assert!(protected.join("keep.txt").is_file());
        assert!(!safe_sub.exists());
    }
}

#[test]
fn schedule_delete_on_reboot_rejects_empty_and_checks_privilege() {
    let empty_err = schedule_delete_on_reboot(Path::new(""));
    assert!(empty_err.is_err());
    if let Err(e) = empty_err {
        assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    }

    if !crate::os_env::is_current_process_admin() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let target = td.path().join("sub").join("..").join("locked.old-sync");
        assert!(std::fs::write(&target, b"x").is_ok());
        let res = schedule_delete_on_reboot(&target);
        assert!(res.is_err());
        if let Err(e) = res {
            assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(e.raw_os_error(), Some(5));
        }
    }
}

#[test]
fn kernel_dir_stats_deduplicates_hardlinked_file_ids() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let orig = td.path().join("orig.bin");
    let link = td.path().join("link.bin");
    let payload = vec![0x5Au8; 65_536];
    if std::fs::write(&orig, &payload).is_err() {
        return;
    }
    if std::fs::hard_link(&orig, &link).is_err() {
        return;
    }
    let no_dedup = get_dir_stats_kernel(
        td.path(),
        KernelDirScanOpts {
            compute_physical: true,
            probe_wof_physical: false,
            dedup_hardlinks: false,
            max_tracked_file_ids: 1024,
            max_depth: None,
        },
    );
    let dedup = get_dir_stats_kernel(
        td.path(),
        KernelDirScanOpts {
            compute_physical: true,
            probe_wof_physical: false,
            dedup_hardlinks: true,
            max_tracked_file_ids: 1024,
            max_depth: None,
        },
    );
    assert_eq!(no_dedup.file_count, 2);
    assert_eq!(dedup.file_count, 2);
    assert_eq!(no_dedup.logical_bytes, 131_072);
    assert_eq!(dedup.logical_bytes, 65_536);
    assert_eq!(dedup.hardlink_dedup_skipped, 1);
    assert_eq!(dedup.hardlink_saved_bytes, 65_536);

    let par = get_dir_stats_parallel(td.path(), true);
    assert_eq!(par.file_count, 2);
    assert_eq!(par.logical_bytes, 65_536);
    assert_eq!(par.hardlink_dedup_skipped, 1);
    let walked = walk_files_worksteal(td.path(), 2, &|_, _| true);
    assert_eq!(walked.len(), 2);
    let _ = is_rotational_disk(td.path());
    let _ = query_file_first_lcn(&orig);

    let sparse_f = td.path().join("zero_heavy.log");
    let mut zdata = vec![0u8; 512 * 1024];
    zdata[0..4].copy_from_slice(b"HEAD");
    zdata[512 * 1024 - 4..].copy_from_slice(b"TAIL");
    if std::fs::write(&sparse_f, &zdata).is_ok() {
        let reclaimed = punch_zero_ranges_sparse(&sparse_f, 128 * 1024).unwrap_or(0);
        let _ = reclaimed;
    }

    // Dense non-zero file must NOT be stamped with sparse attribute needlessly
    let dense_f = td.path().join("dense.bin");
    let dense_data = vec![0xA5u8; 256 * 1024];
    if std::fs::write(&dense_f, &dense_data).is_ok() {
        assert_eq!(punch_zero_ranges_sparse(&dense_f, 65_536).ok(), Some(0));
        assert_eq!(query_file_sparse_flag(&dense_f), Some(false));
    }

    // Read-only file must NOT be misclassified as actively locked by another process
    let ro_f = td.path().join("readonly_probe.txt");
    if std::fs::write(&ro_f, b"read-only-probe").is_ok() {
        if let Ok(mut perm) = std::fs::metadata(&ro_f).map(|m| m.permissions()) {
            perm.set_readonly(true);
            let _ = std::fs::set_permissions(&ro_f, perm);
            assert!(!is_file_locked(&ro_f));
            assert_eq!(
                remove_tree_safe(&Policy::default(), &ro_f, false).ok(),
                Some(0)
            );
            assert!(!ro_f.exists());
        }
    }

    // UNC conversion + reparse tag separation tests
    let unc_wide = to_extended_wide(Path::new(r"\\server\share\dir\file.bin"));
    let unc_str = String::from_utf16_lossy(&unc_wide[..unc_wide.len().saturating_sub(1)]);
    assert_eq!(unc_str, r"\\?\UNC\server\share\dir\file.bin");
    assert!(crate::constants::is_link_or_cloud_dehydrated(
        crate::constants::FILE_ATTR_REPARSE_POINT_U32,
        crate::constants::IO_REPARSE_TAG_MOUNT_POINT_U32
    ));
    assert!(!crate::constants::is_link_or_cloud_dehydrated(
        crate::constants::FILE_ATTR_REPARSE_POINT_U32 | crate::constants::FILE_ATTR_PINNED_U32,
        crate::constants::IO_REPARSE_TAG_CLOUD_BASE
    ));
}

#[test]
fn cloud_placeholder_mask_is_detected_on_walk_file_meta() {
    let local = WalkFileMeta {
        path: PathBuf::from("local.bin"),
        len: 4096,
        write_ft: 1,
        file_id: 1,
        attributes: 0x20,
    };
    assert!(!local.is_cloud_placeholder());

    let recall_open = WalkFileMeta {
        attributes: crate::constants::FILE_ATTR_RECALL_ON_OPEN_U32,
        ..local.clone()
    };
    assert!(recall_open.is_cloud_placeholder());

    let recall_data = WalkFileMeta {
        attributes: crate::constants::FILE_ATTR_RECALL_ON_DATA_ACCESS_U32,
        ..local.clone()
    };
    assert!(recall_data.is_cloud_placeholder());

    let offline = WalkFileMeta {
        attributes: crate::constants::FILE_ATTR_OFFLINE_U32,
        ..local
    };
    assert!(offline.is_cloud_placeholder());

    if let Ok(td) = tempfile::tempdir() {
        let sub = td.path().join("z");
        if std::fs::create_dir_all(&sub).is_ok() {
            let _ = std::fs::write(td.path().join("a"), b"123");
            let _ = std::fs::write(sub.join("x"), b"4567");
            let st = get_dir_stats_kernel(
                td.path(),
                KernelDirScanOpts {
                    compute_physical: false,
                    probe_wof_physical: false,
                    dedup_hardlinks: true,
                    max_tracked_file_ids: 64,
                    max_depth: None,
                },
            );
            assert_eq!(st.file_count, 2);
            assert_eq!(st.logical_bytes, 7);
            let w = walk_files_worksteal(td.path(), 2, &|_, _| true);
            assert_eq!(w.len(), 2);

            let store_a = td.path().join("cas_pool.dat");
            let nm_dir = td.path().join("node_modules").join("dep");
            if std::fs::create_dir_all(&nm_dir).is_ok()
                && std::fs::write(&store_a, vec![b'P'; 8192]).is_ok()
            {
                let hl_created = std::fs::hard_link(&store_a, nm_dir.join("index.js")).is_ok();
                let cas = sample_dir_hardlink_sharing(&td.path().join("node_modules"), 16);
                assert_eq!(cas.sampled_files, 1);
                if hl_created {
                    assert_eq!(cas.external_hardlinked_files, 1);
                }
            }
        }
    }
}

#[test]
fn kernel_entry_size_resolution_handles_wof_allocation_and_nested_utf16_stack() {
    let (log, phys_uncomp) = resolve_kernel_entry_sizes(
        &KernelSizeQuery {
            attrs: 0x20,
            reparse_tag: 0,
            logical_eof: 65_536,
            alloc_size: 65_536,
            compute_physical: true,
            probe_wof: true,
            is_refs: false,
            dir_wide: &[],
            name_u16: &[],
        },
        &mut Vec::new(),
    );
    assert_eq!(log, 65_536);
    assert_eq!(phys_uncomp, 65_536);

    let (log2, phys_wof) = resolve_kernel_entry_sizes(
        &KernelSizeQuery {
            attrs: 0x20,
            reparse_tag: crate::constants::IO_REPARSE_TAG_WOF_U32,
            logical_eof: 754_790,
            alloc_size: 229_376,
            compute_physical: true,
            probe_wof: true,
            is_refs: false,
            dir_wide: &[],
            name_u16: &[],
        },
        &mut Vec::new(),
    );
    assert_eq!(log2, 754_790);
    assert_eq!(phys_wof, 229_376);

    assert!(!crate::constants::is_link_or_cloud_dehydrated(
        crate::constants::FILE_ATTR_REPARSE_POINT_U32,
        crate::constants::IO_REPARSE_TAG_WOF_U32
    ));
    assert!(!crate::constants::is_link_or_cloud_dehydrated(
        crate::constants::FILE_ATTR_REPARSE_POINT_U32,
        crate::constants::IO_REPARSE_TAG_DEDUP_U32
    ));
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let deep = td.path().join("lvl1").join("lvl2").join("lvl3_中文目录");
    if std::fs::create_dir_all(&deep).is_ok() {
        let p1 = deep.join("large.bin");
        let p2 = td.path().join("lvl1").join("small.bin");
        let _ = std::fs::write(&p1, vec![0x5Au8; 16_384]);
        let _ = std::fs::write(&p2, vec![0x11u8; 512]);
        let st = get_dir_stats_kernel_simple(td.path(), true);
        assert_eq!(st.file_count, 2);
        assert_eq!(st.logical_bytes, 16_896);
        assert!(st.physical_bytes > 0);
        use maint_core::pal::FileSystemPort;
        assert!(Win32KernelFsPort.exists(&deep));
        assert!(Win32KernelFsPort.is_dir(&deep));
        assert!(Win32KernelFsPort.is_file(&p1));
        if let Ok(entries) = Win32KernelFsPort.read_dir_entries(&deep) {
            assert!(entries
                .iter()
                .any(|e| e.name == "large.bin" && e.physical_bytes.is_some()));
        }
        let d0 = get_dir_stats_kernel(
            td.path(),
            KernelDirScanOpts {
                max_depth: Some(0),
                ..Default::default()
            },
        );
        assert_eq!(d0.file_count, 0);
        let d1 = get_dir_stats_kernel(
            td.path(),
            KernelDirScanOpts {
                max_depth: Some(1),
                ..Default::default()
            },
        );
        assert_eq!(d1.file_count, 1);
        assert_eq!(d1.logical_bytes, 512);

        let par = get_dir_stats_parallel(td.path(), true);
        assert_eq!(st.file_count, par.file_count);
        assert_eq!(st.logical_bytes, par.logical_bytes);
        assert_eq!(st.physical_bytes, par.physical_bytes);
    }
}

#[test]
fn posix_delete_rename_and_resilient_quarantine_handle_readonly_and_locks() {
    use std::os::windows::fs::OpenOptionsExt;
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let ro_file = td.path().join("readonly_item.txt");
    assert!(std::fs::write(&ro_file, b"readonly-payload").is_ok());
    if let Ok(meta) = std::fs::metadata(&ro_file) {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        let _ = std::fs::set_permissions(&ro_file, perms);
    }
    let ro_renamed = td.path().join("readonly_renamed.txt");
    assert!(rename_posix_or_std(&ro_file, &ro_renamed).is_ok());
    assert!(!ro_file.exists());
    assert!(ro_renamed.is_file());
    assert!(delete_path_posix_or_clear_readonly(&ro_renamed).is_ok());
    assert!(!ro_renamed.exists());

    // Verify resilient quarantine transfers unlocked siblings even if one child is exclusively locked.
    let src_dir = td.path().join("uv_cache_sim");
    let dst_dir = td.path().join("quar_out");
    assert!(std::fs::create_dir_all(&src_dir).is_ok());
    let unlocked = src_dir.join("ok.bin");
    let locked = src_dir.join("locked.bin");
    assert!(std::fs::write(&unlocked, b"ok").is_ok());
    assert!(std::fs::write(&locked, b"busy").is_ok());
    let Ok(hold_lock) = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&locked)
    else {
        return;
    };
    let rep = move_to_quarantine_resilient(&src_dir, &dst_dir);
    assert!(rep.is_ok(), "resilient quarantine failed: {rep:?}");
    if let Ok(r) = rep {
        assert_eq!(r.moved_files, 1);
        assert_eq!(r.skipped_locked.len(), 1);
        assert!(dst_dir.join("ok.bin").is_file());
        assert!(!unlocked.exists());
        assert!(locked.is_file());
    }
    drop(hold_lock);
}

#[test]
fn unbuffered_sequential_reader_matches_standard_read_on_unaligned_size() {
    use std::io::Read;
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    let p = td.path().join("unaligned_1m.bin");
    let len = 1_048_579usize; // 1 MiB + 3 bytes (not sector-aligned)
    let mut expected = vec![0u8; len];
    for (i, b) in expected.iter_mut().enumerate() {
        *b = ((i * 31 + 7) & 0xFF) as u8;
    }
    if std::fs::write(&p, &expected).is_err() {
        return;
    }
    let reader = open_unbuffered_sequential_reader(&p);
    assert!(reader.is_ok(), "unbuffered open failed: {reader:?}");
    if let Ok(mut r) = reader {
        let mut actual = Vec::with_capacity(len);
        assert!(r.read_to_end(&mut actual).is_ok());
        assert_eq!(actual.len(), expected.len());
        assert_eq!(actual, expected);
    }
}

#[test]
fn deep_long_path_and_hotspot_tree_probe_roll_up_all_levels() {
    let Ok(td) = tempfile::tempdir() else {
        return;
    };
    // Build a deep >260-char nested tree using `\\?\` prefix for test creation, then verify unprefixed `root` probes work cleanly.
    let mut cur_ext = wide_to_display_path(&to_extended_wide(td.path()), true);
    for lvl in 0..10usize {
        cur_ext = cur_ext.join(format!("deep_segment_{lvl}_padding_1234567890"));
    }
    let leaf_node_mods = cur_ext.join("node_modules");
    let ok_mkdir = std::fs::create_dir_all(&leaf_node_mods).is_ok();
    assert!(ok_mkdir, "create deep >260 char directory failed");
    let big_file = leaf_node_mods.join("bundle.bin");
    let pdb_file = cur_ext.join("app.pdb");
    assert!(std::fs::write(&big_file, vec![0xABu8; 32_768]).is_ok());
    assert!(std::fs::write(&pdb_file, vec![0xCDu8; 4096]).is_ok());

    // Confirm unprefixed `collect_pdb_files_in` finds the >260 char `.pdb` iteratively.
    let mut pdbs = Vec::new();
    collect_pdb_files_in(td.path(), false, &mut pdbs);
    assert_eq!(pdbs.len(), 1);

    // Confirm `probe_dir_hotspot_tree` exposes multi-level nodes and rolls deep bytes past max_hotspot_depth.
    let nodes = probe_dir_hotspot_tree(
        td.path(),
        HotspotScanOpts {
            max_hotspot_depth: 4,
            compute_physical: false,
            probe_wof_physical: false,
            dedup_hardlinks: false,
            workers: 2,
            ..Default::default()
        },
    );
    assert!(nodes
        .iter()
        .any(|n| n.depth == 0 && n.logical_bytes >= 36_864));
    let drilled = select_adaptive_hotspot_nodes(
        &nodes,
        16_384,
        10,
        |n| n.rel_path.starts_with("deep_segment_0"),
        |n| n.rel_path.ends_with("node_modules"),
    );
    assert!(!drilled.is_empty());
    assert!(drilled
        .iter()
        .all(|n| n.depth >= 4 && n.logical_bytes >= 36_864));

    // Confirm iterative `remove_tree_safe` removes >260 char nested directories cleanly.
    let pol = maint_core::config::Policy::default();
    let rm_res = remove_tree_safe(&pol, td.path(), true);
    assert!(rm_res.is_ok());
    assert_eq!(get_dir_stats_kernel_simple(td.path(), false).file_count, 0);
}
