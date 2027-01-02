//! Migrated external unit/contract tests for `maint-win32` (zero `#[cfg(test)]` in `src/`).

mod filesystem_ntfs_tests {
    use maint_core::config::Policy;
    use maint_win32::filesystem_ntfs::*;
    use std::path::{Path, PathBuf};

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

        if !maint_win32::os_env::is_current_process_admin() {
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
        if std::fs::write(&ro_f, b"read-only-probe").is_ok()
            && let Ok(mut perm) = std::fs::metadata(&ro_f).map(|m| m.permissions())
        {
            perm.set_readonly(true);
            let _ = std::fs::set_permissions(&ro_f, perm);
            assert!(!is_file_locked(&ro_f));
            assert_eq!(
                remove_tree_safe(&Policy::default(), &ro_f, false).ok(),
                Some(0)
            );
            assert!(!ro_f.exists());
        }

        // UNC conversion + reparse tag separation tests
        let unc_wide = to_extended_wide(Path::new(r"\\server\share\dir\file.bin"));
        let unc_str = String::from_utf16_lossy(&unc_wide[..unc_wide.len().saturating_sub(1)]);
        assert_eq!(unc_str, r"\\?\UNC\server\share\dir\file.bin");
        assert!(maint_win32::constants::is_link_or_cloud_dehydrated(
            maint_win32::constants::FILE_ATTR_REPARSE_POINT_U32,
            maint_win32::constants::IO_REPARSE_TAG_MOUNT_POINT_U32
        ));
        assert!(!maint_win32::constants::is_link_or_cloud_dehydrated(
            maint_win32::constants::FILE_ATTR_REPARSE_POINT_U32
                | maint_win32::constants::FILE_ATTR_PINNED_U32,
            maint_win32::constants::IO_REPARSE_TAG_CLOUD_BASE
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
            attributes: maint_win32::constants::FILE_ATTR_RECALL_ON_OPEN_U32,
            ..local.clone()
        };
        assert!(recall_open.is_cloud_placeholder());

        let recall_data = WalkFileMeta {
            attributes: maint_win32::constants::FILE_ATTR_RECALL_ON_DATA_ACCESS_U32,
            ..local.clone()
        };
        assert!(recall_data.is_cloud_placeholder());

        let offline = WalkFileMeta {
            attributes: maint_win32::constants::FILE_ATTR_OFFLINE_U32,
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
                reparse_tag: maint_win32::constants::IO_REPARSE_TAG_WOF_U32,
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

        assert!(!maint_win32::constants::is_link_or_cloud_dehydrated(
            maint_win32::constants::FILE_ATTR_REPARSE_POINT_U32,
            maint_win32::constants::IO_REPARSE_TAG_WOF_U32
        ));
        assert!(!maint_win32::constants::is_link_or_cloud_dehydrated(
            maint_win32::constants::FILE_ATTR_REPARSE_POINT_U32,
            maint_win32::constants::IO_REPARSE_TAG_DEDUP_U32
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
                assert!(
                    entries
                        .iter()
                        .any(|e| e.name == "large.bin" && e.physical_bytes.is_some())
                );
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

        // Tag-aware fallback guard must allow WOF-backed regular files on NTFS while still deleting cleanly.
        let wof_file = td.path().join("wof_item.bin");
        assert!(std::fs::write(&wof_file, vec![b'W'; 64 * 1024]).is_ok());
        if let Some((fs_name, _)) = maint_win32::wof::query_volume_fs_flags_by_handle(&wof_file)
            && fs_name.eq_ignore_ascii_case("NTFS")
            && let Ok(out) = maint_win32::wof::compress_file_wof(
                &wof_file,
                maint_win32::wof::WofAlgorithm::Lzx,
                None,
            )
            && out.compressed
            && let Ok(meta) = std::fs::symlink_metadata(&wof_file)
        {
            assert!(
                !maint_win32::os_env::path_metadata_is_link_or_reparse(&wof_file, &meta),
                "WOF-backed regular file must not be treated as a link/reparse redirect"
            );
        }
        assert!(delete_path_posix_or_clear_readonly(&wof_file).is_ok());
        assert!(!wof_file.exists());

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
        assert!(
            nodes
                .iter()
                .any(|n| n.depth == 0 && n.logical_bytes >= 36_864)
        );
        let drilled = select_adaptive_hotspot_nodes(
            &nodes,
            16_384,
            10,
            |n| n.rel_path.starts_with("deep_segment_0"),
            |n| n.rel_path.ends_with("node_modules"),
        );
        assert!(!drilled.is_empty());
        assert!(
            drilled
                .iter()
                .all(|n| n.depth >= 4 && n.logical_bytes >= 36_864)
        );

        // Confirm iterative `remove_tree_safe` removes >260 char nested directories cleanly.
        let pol = maint_core::config::Policy::default();
        let rm_res = remove_tree_safe(&pol, td.path(), true);
        assert!(rm_res.is_ok());
        assert_eq!(get_dir_stats_kernel_simple(td.path(), false).file_count, 0);
    }
}

mod companion {
    use maint_core::config::{CompanionLivenessProbeSpec, CompanionWatchReloadCfg};
    use maint_win32::companion::*;

    #[test]
    fn split_cli_args_preserves_quoted_paths() {
        let parsed = split_cli_args(
            r#"-NoProfile -WindowStyle Hidden -File "R:\CODE\qq agent\start-stack.ps1" --fast"#,
        );
        assert_eq!(
            parsed,
            vec![
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-File",
                r"R:\CODE\qq agent\start-stack.ps1",
                "--fast",
            ]
        );
    }

    #[test]
    fn check_pause_flag_supports_json_enabled_and_sentinel_files() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let mj = td.path().join("maintenance.json");
        let _ = std::fs::write(&mj, r#"{"enabled":false}"#);
        assert!(!check_pause_flag_active(&mj));
        let _ = std::fs::write(&mj, r#"{"enabled":true}"#);
        assert!(check_pause_flag_active(&mj));
        let _ = std::fs::write(&mj, r#"{"enabled":true,"expiresAt":1700000000}"#);
        assert!(!check_pause_flag_active_at(&mj, 1_700_000_010));
        assert!(check_pause_flag_active_at(&mj, 1_699_999_990));

        let sentinel = td.path().join("manual-stop.flag");
        assert!(!check_pause_flag_active(&sentinel));
        let _ = std::fs::write(&sentinel, "1");
        assert!(check_pause_flag_active(&sentinel));
    }

    #[test]
    fn evaluate_liveness_response_checks_status_and_json_pointers() {
        let mut chk = CompanionLivenessProbeSpec {
            id: "onebot".to_owned(),
            url: "http://127.0.0.1:3000/get_status".to_owned(),
            expected_status: 200,
            ..Default::default()
        };
        chk.json_equals
            .insert("/retcode".to_owned(), serde_json::json!(0));
        chk.json_equals
            .insert("/data/online".to_owned(), serde_json::json!(true));
        chk.json_equals
            .insert("/data/good".to_owned(), serde_json::json!(true));

        let good = br#"{"status":"ok","retcode":0,"data":{"online":true,"good":true}}"#;
        assert!(evaluate_liveness_response(&chk, 200, good).0);

        let logged_out = br#"{"status":"ok","retcode":0,"data":{"online":false,"good":true}}"#;
        let res_bad = evaluate_liveness_response(&chk, 200, logged_out);
        assert!(!res_bad.0);
        assert_eq!(res_bad.1, "json_assertion_failed");

        assert!(!evaluate_liveness_response(&chk, 503, good).0);
    }

    #[test]
    fn disabled_spec_skips_active_tcp_probe() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0");
        let Ok(sock) = listener else {
            return;
        };
        let Ok(addr) = sock.local_addr() else {
            return;
        };
        let spec = maint_core::config::CompanionSupervisorSpec {
            id: "disabled_worker".to_owned(),
            enabled: false,
            probe_mode: "auto".to_owned(),
            readiness_ports: vec![addr.port()],
            depends_on: vec![maint_core::DependencySpec {
                target: maint_core::DependencyKind::TcpPortOpen {
                    host: "127.0.0.1".to_owned(),
                    port: addr.port(),
                },
                required: true,
                startup_only: false,
            }],
            ..Default::default()
        };
        let probe = probe_companion_health_in(None, &spec, None);
        assert!(!probe.enabled);
        assert!(!probe.dependency_up);
        assert!(!probe.any_companion_up);
        assert!(!probe.all_companions_up);
        assert!(probe.listening_ports.is_empty());
    }

    #[test]
    fn watch_tree_snapshot_and_json_validation_work_and_ignore_caches() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let cache_dir = td.path().join("__pycache__");
        let _ = std::fs::create_dir_all(&cache_dir);
        let _ = std::fs::write(cache_dir.join("ignored.py"), "x = 1\n");
        let plugin_py = td.path().join("plugin.py");
        let cfg_json = td.path().join("config.json");
        let _ = std::fs::write(&plugin_py, "def hello(): pass\n");
        let _ = std::fs::write(&cfg_json, r#"{"enabled": true}"#);

        let wr = CompanionWatchReloadCfg {
            enabled: true,
            watch_paths: vec![td.path().display().to_string()],
            ..Default::default()
        };
        let snap1 = snapshot_watch_tree(&wr);
        assert_eq!(snap1.file_count, 2);
        assert_eq!(snap1.json_files.len(), 1);
        assert!(validate_json_watch_files(&snap1.json_files).is_ok());

        let _ = std::fs::write(&cfg_json, r#"{"enabled": invalid"#);
        let snap2 = snapshot_watch_tree(&wr);
        assert_ne!(snap1.fingerprint, snap2.fingerprint);
        assert!(validate_json_watch_files(&snap2.json_files).is_err());
    }
}

mod doh_resolver {
    use maint_win32::doh::dns_wire::DnsBaseline;
    use maint_win32::doh::resolver::*;

    #[test]
    fn collect_static_ipv6_restore_servers_preserves_all_entries() {
        let bl = DnsBaseline {
            interface_index: 1,
            interface_alias: "Ethernet".to_owned(),
            ipv4_mode: "dhcp".to_owned(),
            ipv6_mode: "static".to_owned(),
            ipv6: vec![
                "2001:4860:4860::8888".to_owned(),
                "2001:4860:4860::8844".to_owned(),
                " ".to_owned(),
            ],
            ..Default::default()
        };
        assert_eq!(
            collect_static_ipv6_restore_servers(Some(&bl)),
            vec![
                "2001:4860:4860::8888".to_owned(),
                "2001:4860:4860::8844".to_owned()
            ]
        );
        assert!(collect_static_ipv6_restore_servers(None).is_empty());
    }
}

mod doh_verify {
    use maint_core::config::{ClientBindingFormat, ClientPortBinding, PortRole};
    use maint_win32::doh::verify::*;
    use std::collections::BTreeMap;
    use std::fs;

    #[test]
    fn verify_client_binding_parses_yaml_and_json_pointer() {
        let Ok(td) = tempfile::tempdir() else { return };
        let yaml_p = td.path().join("client.yaml");
        let json_p = td.path().join("studio.json");
        let _ = fs::write(&yaml_p, "mode: rule\nmixed-port: 7897\n");
        let _ = fs::write(&json_p, r#"{"outbound_proxy":{"port":7897}}"#);

        let mut roles = BTreeMap::new();
        roles.insert(
            "upstream".to_owned(),
            PortRole {
                port: 7897,
                ..Default::default()
            },
        );
        let c1 = verify_client_binding(
            td.path(),
            &ClientPortBinding {
                label: "yaml check".to_owned(),
                path: yaml_p.display().to_string(),
                format: ClientBindingFormat::YamlPrefix,
                query: "mixed-port:".to_owned(),
                expected_role: "upstream".to_owned(),
                alt_query: String::new(),
            },
            &roles,
        );
        let c2 = verify_client_binding(
            td.path(),
            &ClientPortBinding {
                label: "json ptr check".to_owned(),
                path: json_p.display().to_string(),
                format: ClientBindingFormat::JsonPointer,
                query: "/outbound_proxy/port".to_owned(),
                expected_role: "upstream".to_owned(),
                alt_query: String::new(),
            },
            &roles,
        );
        assert!(c1.is_some_and(|x| x.ok));
        assert!(c2.is_some_and(|x| x.ok));
    }
}

#[cfg(feature = "win32-admin-com")]
mod dxgi_gpu {
    use maint_win32::dxgi_gpu::*;

    #[test]
    fn query_video_adapters_fast_returns_sane_list_without_panicking() {
        let adapters = query_video_adapters_fast();
        for a in &adapters {
            assert!(!a.name.trim().is_empty());
            if let Some(budget) = a.vram_budget_mb {
                assert!(budget > 0);
                assert!(a.vram_used_mb.is_some());
            }
        }
    }
}

mod event_ring {
    use maint_win32::event_ring::*;

    #[test]
    fn lock_free_ring_preserves_fifo_order_under_spsc_concurrency() {
        let mut ring: LockFreeRing<u64, 64> = LockFreeRing::new();
        assert_eq!(ring.capacity(), 64);
        assert!(ring.is_empty());

        const TOTAL: u64 = 20_000;
        {
            let (prod_end, cons_end) = ring.split();
            std::thread::scope(|s| {
                let prod = s.spawn(move || {
                    for i in 1..=TOTAL {
                        let mut v = i;
                        while let Err(back) = prod_end.try_push(v) {
                            v = back;
                            std::thread::yield_now();
                        }
                    }
                });
                let cons = s.spawn(move || {
                    let mut sum = 0u64;
                    let mut expected = 1u64;
                    while expected <= TOTAL {
                        if let Some(v) = cons_end.try_pop() {
                            assert_eq!(v, expected);
                            sum += v;
                            expected += 1;
                        } else {
                            std::thread::yield_now();
                        }
                    }
                    sum
                });
                assert!(prod.join().is_ok());
                assert_eq!(cons.join().ok(), Some(TOTAL * (TOTAL + 1) / 2));
            });
        }
        assert!(ring.is_empty());

        let ev = KernelEventSample::now(KernelEventKind::UsnDirtyTick, 42);
        assert!(ring.try_push(ev.count_or_pid as u64).is_ok());
        let mut drained = Vec::new();
        assert_eq!(ring.drain_batch(&mut drained, 8), 1);
        assert_eq!(drained, vec![42]);
    }
}

mod fs_watch {
    use maint_core::config::CompanionWatchReloadCfg;
    use maint_win32::fs_watch::*;

    #[test]
    fn native_dir_watcher_detects_file_writes_and_ignores_excluded_dirs() {
        let Ok(sb) = tempfile::tempdir() else {
            return;
        };
        let watch_root = sb.path().join("plugins");
        let cache_dir = watch_root.join("__pycache__");
        assert!(std::fs::create_dir_all(&cache_dir).is_ok());
        let cfg = CompanionWatchReloadCfg {
            enabled: true,
            watch_paths: vec![watch_root.display().to_string()],
            include_extensions: vec![".py".to_owned(), ".json".to_owned()],
            ignore_dirs: vec!["__pycache__".to_owned()],
            ..Default::default()
        };
        let mut watcher = NativeDirWatcher::start(&cfg);
        assert!(watcher.is_active());
        std::thread::sleep(std::time::Duration::from_millis(80));

        // Ignored directory write should not trigger.
        assert!(std::fs::write(cache_dir.join("ignored.py"), b"x=1").is_ok());
        std::thread::sleep(std::time::Duration::from_millis(80));
        assert!(!watcher.poll_changes(&cfg).changed);

        // Tracked JSON file write triggers and reports touched_json_files.
        let json_f = watch_root.join("config.json");
        assert!(std::fs::write(&json_f, br#"{"ok":true}"#).is_ok());
        let mut detected = false;
        for _ in 0..20 {
            let res = watcher.poll_changes(&cfg);
            if res.changed {
                detected = res.touched_json_files.iter().any(|p| p == &json_f);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert!(detected);
    }
}

mod git_probe {
    use maint_win32::git_probe::*;
    use std::fs;
    use std::io::Write;
    use std::path::Path;
    use std::time::Duration;
    use std::time::SystemTime;

    #[test]
    fn kernel_git_probe_collects_loose_tmp_lfs_worktrees_and_lock_state() {
        let td = tempfile::tempdir().ok();
        assert!(td.is_some());
        let Some(dir) = td else { return };

        let repo = dir.path().join("sample-repo");
        let git_dir = repo.join(".git");
        let obj_aa = git_dir.join("objects").join("aa");
        let obj_pack = git_dir.join("objects").join("pack");
        let lfs_tmp = git_dir.join("lfs").join("tmp");
        let lfs_obj = git_dir.join("lfs").join("objects").join("01").join("02");
        let wt_dead = git_dir.join("worktrees").join("dead-wt");
        let wt_alive = git_dir.join("worktrees").join("alive-wt");
        let alive_wt_dir = dir.path().join("alive-wt-checkout");
        assert!(fs::create_dir_all(&obj_aa).is_ok());
        assert!(fs::create_dir_all(&obj_pack).is_ok());
        assert!(fs::create_dir_all(&lfs_tmp).is_ok());
        assert!(fs::create_dir_all(&lfs_obj).is_ok());
        assert!(fs::create_dir_all(&wt_dead).is_ok());
        assert!(fs::create_dir_all(&wt_alive).is_ok());
        assert!(fs::create_dir_all(&alive_wt_dir).is_ok());

        let write_bytes = |p: &Path, data: &[u8]| {
            if let Ok(mut f) = fs::File::create(p) {
                let _ = f.write_all(data);
            }
        };
        write_bytes(&obj_aa.join("deadbeef001"), &[b'a'; 128]);
        write_bytes(&obj_aa.join("deadbeef002"), &[b'b'; 256]);
        write_bytes(&obj_pack.join("pack-111.pack"), &[b'p'; 512]);
        write_bytes(&obj_pack.join("pack-222.pack"), &[b'q'; 512]);

        let old_tm = SystemTime::now()
            .checked_sub(Duration::from_secs(10 * 3600))
            .unwrap_or_else(SystemTime::now);
        let tmp_pack_old = obj_pack.join("tmp_pack_old");
        write_bytes(&tmp_pack_old, &[b't'; 1024]);
        if let Ok(f) = fs::OpenOptions::new().write(true).open(&tmp_pack_old) {
            let _ = f.set_modified(old_tm);
        }
        let lfs_tmp_old = lfs_tmp.join("part-01.tmp");
        write_bytes(&lfs_tmp_old, &[b'l'; 640]);
        if let Ok(f) = fs::OpenOptions::new().write(true).open(&lfs_tmp_old) {
            let _ = f.set_modified(old_tm);
        }
        write_bytes(&lfs_obj.join("abcdef1234"), &[b'o'; 2048]);
        write_bytes(&git_dir.join("gc.log"), b"gc failed previously\n");

        let missing_wt_git = dir.path().join("gone-wt").join(".git");
        let alive_wt_git = alive_wt_dir.join(".git");
        write_bytes(
            &alive_wt_git,
            b"gitdir: ../sample-repo/.git/worktrees/alive-wt\n",
        );
        write_bytes(
            &wt_dead.join("gitdir"),
            missing_wt_git
                .to_string_lossy()
                .replace('\\', "/")
                .as_bytes(),
        );
        write_bytes(
            &wt_alive.join("gitdir"),
            alive_wt_git.to_string_lossy().replace('\\', "/").as_bytes(),
        );

        let now_ft = current_windows_filetime();
        let st = probe_git_dir_kernel(&repo, &git_dir, now_ft);
        assert_eq!(st.loose_objects, 2);
        assert_eq!(st.pack_files, 2);
        assert_eq!(st.tmp_pack_entries.len(), 1);
        assert!(st.tmp_pack_entries[0].age_hours >= 9.0);
        assert_eq!(st.lfs_tmp_entries.len(), 1);
        assert!(st.lfs_tmp_entries[0].age_hours >= 9.0);
        assert_eq!(st.lfs_objects_count, 1);
        assert!(st.lfs_objects_bytes >= 2048);
        assert!(st.gc_log_bytes > 0);
        assert!(st.lock_reason.is_none());
        assert_eq!(st.worktrees.len(), 2);
        let dead = st.worktrees.iter().find(|w| w.name == "dead-wt");
        let alive = st.worktrees.iter().find(|w| w.name == "alive-wt");
        assert!(dead.is_some_and(|w| !w.target_alive && !w.locked));
        assert!(alive.is_some_and(
            |w| w.target_alive && w.worktree_root.as_deref() == Some(alive_wt_dir.as_path())
        ));

        write_bytes(&git_dir.join("index.lock"), b"");
        let st_locked = probe_git_dir_kernel(&repo, &git_dir, now_ft);
        assert_eq!(st_locked.lock_reason.as_deref(), Some("index.lock"));
    }
}

mod hw_guard {
    use maint_win32::hw_guard::*;

    #[test]
    fn background_thread_priority_guard_enters_and_drops_cleanly() {
        let _disabled = BackgroundThreadPriorityGuard::enter(false);
        let _enabled = BackgroundThreadPriorityGuard::enter(true);
        let _eco_off = ProcessEcoQosGuard::enter(false);
        let _eco_on = ProcessEcoQosGuard::enter(true);
        let _mem_off = ProcessMemoryPriorityGuard::enter(false);
        let _mem_on = ProcessMemoryPriorityGuard::enter(true);
        update_win32_scan_hints(2, true);
        assert_eq!(win32_scan_hints(), (2, true));
        update_win32_scan_hints(4, true);
    }

    #[test]
    fn apply_file_very_low_io_priority_handles_temp_file() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let p = td.path().join("io_prio.bin");
        if std::fs::write(&p, b"maint-low-io-prio-test").is_ok()
            && let Ok(f) = std::fs::File::open(&p)
        {
            let _ = apply_file_very_low_io_priority(&f);
        }
    }

    #[test]
    fn nvme_health_log_parser_and_eco_qos_guard_reject_invalid_bounds() {
        let mut raw = [0u8; 512];
        // 318 K -> 45 C, wear 7%, 1234h power-on, 2 media errors.
        let k_bytes = 318u16.to_le_bytes();
        raw[1] = k_bytes[0];
        raw[2] = k_bytes[1];
        raw[5] = 7;
        raw[128..144].copy_from_slice(&1234u128.to_le_bytes());
        raw[160..176].copy_from_slice(&2u128.to_le_bytes());
        let parsed = parse_nvme_health_info_log(&raw);
        assert_eq!(
            parsed,
            Some(NvmeSmartHealthSample {
                temperature_c: Some(45),
                wear_pct: Some(7),
                power_on_hours: Some(1234),
                media_errors: Some(2),
            })
        );
        assert_eq!(parse_nvme_health_info_log(&raw[..64]), None);
        assert!(!set_process_eco_qos_and_mem_priority(0, true));
        assert!(!set_process_eco_qos_and_mem_priority(4, false));
        let self_pid = std::process::id();
        let _ = set_process_eco_qos_and_mem_priority(self_pid, false);
    }
}

mod job_supervisor {
    use maint_win32::job_supervisor::*;
    use std::process::Command;
    use std::process::Stdio;
    use std::time::Duration;

    #[test]
    fn job_object_assigns_and_terminates_isolated_child_cleanly() {
        let Ok(jg) = Win32JobGuard::create(&JobObjectConfig {
            name: None,
            kill_on_job_close: true,
            allow_silent_breakaway: true,
            memory_limit_bytes: Some(256 * 1024 * 1024),
            cpu_rate_percent: None,
        }) else {
            return;
        };
        let Ok(mut child) = Command::new("cmd.exe")
            .args(["/C", "timeout", "/T", "10", "/NOBREAK"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        else {
            return;
        };
        use std::os::windows::io::AsRawHandle as _;
        assert!(jg.assign_process_raw(child.as_raw_handle()).is_ok());
        let acct = jg.query_accounting();
        assert!(acct.total_processes >= 1);
        assert!(jg.terminate_tree(0).is_ok());
        let _ = child.wait();
    }

    #[test]
    fn worker_pool_enforces_max_concurrency_bound() {
        let pool = CompanionWorkerPool::new(1);
        let (tx, rx) = std::sync::mpsc::channel();
        let (tx2, rx2) = std::sync::mpsc::channel();
        assert!(pool.try_spawn("test-slot-1", move || {
            let _ = tx.send(());
            let _ = rx2.recv_timeout(Duration::from_secs(2));
        }));
        assert!(rx.recv_timeout(Duration::from_secs(2)).is_ok());
        assert!(!pool.try_spawn("test-slot-2", || {}));
        let _ = tx2.send(());
    }
}

mod tests {
    use maint_core::config::RuntimeMonCfg;
    use maint_win32::*;

    #[test]
    fn loopback_http_port_parser_distinguishes_local_and_remote_urls() {
        assert_eq!(
            parse_loopback_http_port("http://127.0.0.1:3435/health"),
            Some(3435)
        );
        assert_eq!(
            parse_loopback_http_port("http://localhost:8080"),
            Some(8080)
        );
        assert_eq!(
            parse_loopback_http_port("https://[::1]:8443/v1"),
            Some(8443)
        );
        assert_eq!(
            parse_loopback_http_port("https://api.example.com:443"),
            None
        );
        assert!(is_loopback_http_reachable("https://api.example.com/health"));
    }

    #[test]
    fn memory_and_cpu_win32_queries_return_valid_live_host_values() {
        let mem = query_os_memory_quick();
        assert!(mem.is_ok());
        if let Ok(m) = mem {
            assert!(m.total_gb >= 4.0);
            assert!(m.commit_pct > 0.0 && m.commit_pct <= 100.0);
            assert!(m.handle_count > 0 && m.process_count > 0 && m.thread_count > 0);
        }
        let pwr = query_power_and_idle_status();
        assert!(pwr.battery_pct.is_none_or(|b| b <= 100));
        let cpu = query_cpu_hardware_info();
        assert!(cpu.logical_procs >= 1);
        assert!(cpu.cores >= 1);
    }

    #[test]
    fn pdh_english_counters_sample_without_wmi_errors() {
        let pdh = PdhSampler::open_system_monitor(true);
        assert!(pdh.is_ok());
        if let Ok(sampler) = pdh {
            let s0 = sampler.collect();
            assert!(s0.is_ok());
            std::thread::sleep(std::time::Duration::from_millis(120));
            let s1 = sampler.collect();
            assert!(s1.is_ok());
            if let (Ok(t0), Ok(t1)) = (s0, s1) {
                let delta =
                    compute_mem_cache_delta(&t0, &t1, 10.0, 50.0, &RuntimeMonCfg::default());
                assert!(delta.standby_gb >= 0.0);
                assert!(!delta.cache_regime.is_empty());
            }
        }
    }

    #[test]
    fn process_snapshot_sees_current_pid_and_windows_paths() {
        let procs = snapshot_processes_soa();
        let me = std::process::id();
        assert!(procs.contains_pid(me));
        let vols = query_fixed_volumes();
        assert!(vols.iter().any(|v| v.drive.eq_ignore_ascii_case("C:")));
    }

    #[test]
    fn dir_stats_parallel_matches_single_threaded_stats() {
        let Ok(td) = tempfile::tempdir() else { return };
        let sub1 = td.path().join("alpha");
        let sub2 = td.path().join("beta").join("nested");
        assert!(std::fs::create_dir_all(&sub1).is_ok());
        assert!(std::fs::create_dir_all(&sub2).is_ok());
        assert!(std::fs::write(td.path().join("root.bin"), [1u8; 512]).is_ok());
        assert!(std::fs::write(sub1.join("a.bin"), [2u8; 2048]).is_ok());
        assert!(std::fs::write(sub2.join("b.bin"), [3u8; 10240]).is_ok());

        let seq = get_dir_stats_kernel_simple(td.path(), true);
        let par = get_dir_stats_parallel(td.path(), true);
        assert_eq!(seq.file_count, 3);
        assert_eq!(par.file_count, seq.file_count);
        assert_eq!(par.logical_bytes, seq.logical_bytes);
        assert_eq!(par.physical_bytes, seq.physical_bytes);
        assert_eq!(par.max_write_ft, seq.max_write_ft);
    }

    #[test]
    fn network_iphlpapi_and_tz_lookup_work() {
        let (tcp, stats) = query_tcp_table();
        assert!(stats.total == tcp.len());
        let adapters = query_active_adapters();
        assert!(!adapters.is_empty());
        assert_eq!(
            iana_to_windows_tz("Asia/Shanghai"),
            Some("China Standard Time")
        );
        assert_eq!(
            iana_to_windows_tz("America/Chicago"),
            Some("Central Standard Time")
        );
        let cur_tz = query_current_windows_tz();
        assert!(!cur_tz.is_empty());
    }

    #[test]
    fn doh_decision_and_sys_info_contracts_hold() {
        assert_eq!(doh_guard_decision(false, true, true), "cooldown");
        assert_eq!(doh_guard_decision(true, false, false), "failopen");
        assert_eq!(doh_guard_decision(false, false, false), "skip");
        assert_eq!(doh_guard_decision(true, true, false), "continue");

        let (_boot, up_min, up_hr) = query_os_boot_and_uptime();
        assert!(up_min >= 0.0 && up_hr >= 0.0);
        let (pf_cur, pf_peak) = query_pagefile_usage();
        assert!(pf_peak >= pf_cur);
    }

    #[test]
    fn compute_proc_perf_deltas_soa_ranks_delta_rates() {
        let mut pbase = maint_core::FastHashMap::default();
        pbase.insert(
            10u32,
            ProcPerfBaseline {
                cpu_total_ms: 100.0,
                page_faults: 500,
                io_bytes: 0,
            },
        );
        let mut cur = ProcessTableSoA::with_capacity(2);
        cur.pids.push(10);
        cur.ppids.push(1);
        cur.names
            .push(maint_core::CompactName::from_str_slice("alpha"));
        cur.names_lower
            .push(maint_core::CompactName::from_str_slice("alpha.exe"));
        cur.private_kb.push(1024);
        cur.working_set_kb.push(1024);
        cur.peak_ws_kb.push(1024);
        cur.handle_counts.push(10);
        cur.threads.push(1);
        cur.page_faults.push(1500);
        cur.create_filetime_100ns.push(0);
        cur.cpu_total_ms.push(500.0);
        cur.io_read_bytes.push(1_048_576);
        cur.io_write_bytes.push(0);
        let empty_io = maint_core::FastHashMap::default();
        let deltas = compute_proc_perf_deltas_soa(&pbase, &cur, &empty_io, 1.0, 2);
        assert_eq!(deltas.top_io3, vec!["alpha#10:1MBs"]);
        assert_eq!(deltas.top_cpu3, vec!["alpha#10:20%"]);
        assert_eq!(deltas.top_faults3, vec!["alpha#10:1000/s"]);
    }
}

mod lock_probe {
    use maint_win32::lock_probe::*;
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    #[test]
    fn restart_manager_identifies_live_file_handle_owner() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let fp = td.path().join("locked_sample.dat");
        {
            let Ok(_locked) = OpenOptions::new()
                .create(true)
                .truncate(true)
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&fp)
            else {
                return;
            };
            let owners = query_locking_processes(&fp, 8);
            assert!(
                owners.iter().any(|o| o.pid == std::process::id()),
                "expected self PID in Restart Manager list, got: {owners:?}"
            );
        }
        let after = query_locking_processes(&fp, 8);
        assert!(after.is_empty());
    }
}

mod memory_pdh_os_cpu {
    use maint_win32::memory_pdh::os_cpu::*;

    #[test]
    fn trim_working_set_guards_system_pids() {
        assert!(!trim_process_working_set(0));
        assert!(!trim_process_working_set(4));
    }

    #[test]
    fn kuser_interrupt_time_is_monotonic_and_nonzero() {
        let t1 = read_kuser_interrupt_time_ms();
        let t2 = read_kuser_interrupt_time_ms();
        assert!(t1 > 0);
        assert!(t2 >= t1);
        if let Some(lists) = query_system_memory_lists() {
            assert!(lists.standby_total_gb >= 0.0);
        }
    }

    #[test]
    fn query_cpu_perf_nt_and_combine_memory_pages_behave_safely() {
        let cpu = query_cpu_perf_nt();
        assert!(cpu.is_some());
        if let Some(c) = cpu {
            assert!(c.cpu_count >= 1);
            assert!(c.ts_100ns > 0);
        }
        let comb = combine_physical_memory_pages();
        assert!(comb.is_ok());
    }
}

mod memory_pdh_pdh_sampler {
    use maint_win32::memory_pdh::pdh_sampler::*;

    #[test]
    fn gpu_engine_bucket_and_utilization_compute_cleanly() {
        assert_eq!(
            gpu_engine_bucket("pid_1234_luid_0x00000000_0x00010A4F_phys_0_eng_0_engtype_3D"),
            "luid_0x00000000_0x00010A4F_phys_0_eng_0_engtype_3D"
        );
        let mut t0 = PerfSnapshot::default();
        t0.gpu_engine_ticks.insert(
            "luid_0_phys_0_eng_0_engtype_3D".to_owned(),
            (1_000_000, 10_000_000),
        );
        let mut t1 = PerfSnapshot::default();
        t1.gpu_engine_ticks.insert(
            "luid_0_phys_0_eng_0_engtype_3D".to_owned(),
            (3_500_000, 20_000_000),
        );
        assert_eq!(compute_gpu_engine_max_pct(&t0, &t1), Some(25.0));
        assert_eq!(
            compute_gpu_engine_max_pct(&PerfSnapshot::default(), &t1),
            None
        );
    }
}

mod memory_pdh_processes {
    use maint_win32::memory_pdh::processes::*;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{GetProcessIoCounters, IO_COUNTERS};
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    #[test]
    fn process_table_soa_captures_live_processes_with_inline_names() {
        let soa = snapshot_processes_soa();
        assert!(!soa.is_empty());
        assert_eq!(soa.pids.len(), soa.names.len());
        assert_eq!(soa.pids.len(), soa.private_kb.len());
        assert!(soa.contains_pid(std::process::id()));
        assert!(soa.total_private_mb() > 0.0);
        let idx = soa.build_pid_index();
        let my_pid = std::process::id();
        assert!(idx.contains_key(&my_pid));
        assert!(soa.row(idx[&my_pid]).is_some_and(|r| r.pid == my_pid));
        if let Some(&row_i) = idx.get(&my_pid) {
            // Verify SYSTEM_PROCESS_INFORMATION::Reserved7[3..=4] agrees closely with GetProcessIoCounters.
            // SAFETY: opens current process with query-only access; handle closed below.
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, my_pid) };
            if !h.is_null() {
                let mut io = IO_COUNTERS::default();
                // SAFETY: `h` is non-null process handle and `io` is valid out-struct.
                let ok = unsafe { GetProcessIoCounters(h, &mut io) };
                // SAFETY: `h` is owned open handle from `OpenProcess`.
                unsafe {
                    let _ = CloseHandle(h);
                }
                if ok != 0 {
                    assert!(soa.io_read_bytes[row_i] <= io.ReadTransferCount + 1_048_576);
                    assert!(soa.io_write_bytes[row_i] <= io.WriteTransferCount + 1_048_576);
                }
            }
        }
        let exe = query_pid_exe_path(std::process::id());
        assert!(exe.is_some());
        assert!(is_pid_alive_fast(std::process::id()));
        assert!(!is_pid_alive_fast(u32::MAX - 1));
    }
}

mod network_win_adapters_routes {
    use maint_win32::network_win::adapters_routes::*;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    #[repr(C)]
    struct SyntheticRouteTable2 {
        num_entries: u32,
        table: [MIB_IPFORWARD_ROW2; 3],
    }

    #[test]
    fn extract_default_routes_reads_multiple_rows_without_slice_ub() {
        // SAFETY: zeroed C ABI structs are valid default states for test synthesis.
        let mut table: SyntheticRouteTable2 = unsafe { std::mem::zeroed() };
        table.num_entries = 3;

        // Row 0: IPv4 default route (prefix_len = 0)
        table.table[0].InterfaceIndex = 11;
        table.table[0].Metric = 25;
        table.table[0].DestinationPrefix.PrefixLength = 0;
        table.table[0].DestinationPrefix.Prefix.si_family = AF_INET;
        table.table[0].NextHop.Ipv4.sin_family = AF_INET;
        table.table[0].NextHop.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 168, 1, 1]);

        // Row 1: non-default IPv4 route (prefix_len = 24 -> skipped)
        table.table[1].InterfaceIndex = 12;
        table.table[1].Metric = 10;
        table.table[1].DestinationPrefix.PrefixLength = 24;
        table.table[1].DestinationPrefix.Prefix.si_family = AF_INET;

        // Row 2: IPv6 default route beyond 1-element C array bound (index 2)
        table.table[2].InterfaceIndex = 13;
        table.table[2].Metric = 30;
        table.table[2].DestinationPrefix.PrefixLength = 0;
        table.table[2].DestinationPrefix.Prefix.si_family = AF_INET6;
        table.table[2].NextHop.Ipv6.sin6_family = AF_INET6;
        table.table[2].NextHop.Ipv6.sin6_addr.u.Byte =
            [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

        assert_eq!(
            std::mem::offset_of!(SyntheticRouteTable2, table),
            std::mem::offset_of!(MIB_IPFORWARD_TABLE2, Table)
        );
        let nn = std::ptr::NonNull::from(&table).cast::<MIB_IPFORWARD_TABLE2>();
        // SAFETY: `SyntheticRouteTable2` matches `MIB_IPFORWARD_TABLE2` header layout with 3 initialized rows.
        let rows = unsafe { extract_default_routes_from_table(nn) };
        assert_eq!(
            rows,
            vec![
                DefaultRouteRow {
                    family: "IPv4",
                    if_index: 11,
                    next_hop: "192.168.1.1".to_owned(),
                    metric: 25,
                },
                DefaultRouteRow {
                    family: "IPv6",
                    if_index: 13,
                    next_hop: "fe80::1".to_owned(),
                    metric: 30,
                },
            ]
        );
    }
}

mod network_win_cascade {
    use maint_core::{ExitInfo, TzSwitchDecision, TzSwitchStabilizer, parse_geoip_json};
    use maint_win32::network_win::cascade::plan_curlrc_write;

    #[test]
    fn plan_curlrc_write_preserves_custom_user_directives() {
        let want = "proxy = \"http://127.0.0.1:8329\"\n";
        assert_eq!(plan_curlrc_write(None, want), (true, false));
        assert_eq!(plan_curlrc_write(Some("  \n"), want), (true, false));
        assert_eq!(plan_curlrc_write(Some(want), want), (false, false));
        assert_eq!(
            plan_curlrc_write(Some("proxy = \"http://127.0.0.1:7897\"\n"), want),
            (true, false)
        );
        assert_eq!(
            plan_curlrc_write(
                Some("proxy = \"http://127.0.0.1:8329\"\ninsecure\nconnect-timeout = 10\n"),
                want
            ),
            (false, true)
        );
        assert_eq!(
            plan_curlrc_write(Some("proxy = \"http://corp-proxy.internal:8080\"\n"), want),
            (false, true)
        );
    }

    #[test]
    fn parse_geoip_json_supports_multiple_provider_schemas() {
        let ipwho = br#"{"ip":"1.2.3.4","success":true,"country_code":"JP","timezone":{"id":"Asia/Tokyo"}}"#;
        assert_eq!(
            parse_geoip_json(ipwho),
            Some(ExitInfo {
                ip: "1.2.3.4".to_owned(),
                iana: "Asia/Tokyo".to_owned(),
                country_code: Some("JP".to_owned()),
            })
        );
        let ipapi = br#"{"status":"success","query":"5.6.7.8","countryCode":"us","timezone":"America/Los_Angeles"}"#;
        assert_eq!(
            parse_geoip_json(ipapi),
            Some(ExitInfo {
                ip: "5.6.7.8".to_owned(),
                iana: "America/Los_Angeles".to_owned(),
                country_code: Some("US".to_owned()),
            })
        );
    }

    #[test]
    fn tz_switch_stabilizer_enforces_hysteresis_and_circuit_breaker() {
        let mut st = TzSwitchStabilizer::new(12, 2, 2, 180, 120);
        let jp = ExitInfo {
            ip: "1.1.1.1".to_owned(),
            iana: "Asia/Tokyo".to_owned(),
            country_code: Some("JP".to_owned()),
        };
        let us = ExitInfo {
            ip: "2.2.2.2".to_owned(),
            iana: "America/New_York".to_owned(),
            country_code: Some("US".to_owned()),
        };
        let uk = ExitInfo {
            ip: "3.3.3.3".to_owned(),
            iana: "Europe/London".to_owned(),
            country_code: Some("GB".to_owned()),
        };
        assert!(matches!(
            st.observe(100, &jp),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
        assert!(matches!(
            st.observe(108, &jp),
            TzSwitchDecision::Stabilizing { hits: 2, .. }
        ));
        assert_eq!(st.observe(113, &jp), TzSwitchDecision::Commit(jp.clone()));
        assert_eq!(st.observe(120, &jp), TzSwitchDecision::SameAsActive);

        assert!(matches!(
            st.observe(130, &us),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
        assert_eq!(st.observe(134, &jp), TzSwitchDecision::SameAsActive);

        assert!(matches!(
            st.observe(140, &us),
            TzSwitchDecision::Stabilizing { .. }
        ));
        assert_eq!(st.observe(155, &us), TzSwitchDecision::Commit(us.clone()));

        assert!(matches!(
            st.observe(170, &uk),
            TzSwitchDecision::Stabilizing { .. }
        ));
        assert_eq!(st.observe(185, &uk), TzSwitchDecision::Commit(uk));

        assert!(matches!(
            st.observe(195, &jp),
            TzSwitchDecision::Stabilizing { .. }
        ));
        assert!(matches!(
            st.observe(210, &jp),
            TzSwitchDecision::CircuitOpen {
                cooldown_remaining_sec: 120,
                ..
            }
        ));
        assert!(matches!(
            st.observe(250, &us),
            TzSwitchDecision::CircuitOpen { .. }
        ));
        assert!(matches!(
            st.observe(340, &us),
            TzSwitchDecision::Stabilizing { hits: 1, .. }
        ));
    }
}

mod network_win_dns_config {
    use maint_win32::network_win::dns_config::*;

    #[test]
    fn parse_guid_handles_braced_unbraced_and_invalid() {
        let g = parse_guid("{6BA7B810-9DAD-11D1-80B4-00C04FD430C8}");
        assert_eq!(
            g.map(|v| (v.data1, v.data2, v.data3, v.data4)),
            Some((
                0x6BA7_B810,
                0x9DAD,
                0x11D1,
                [0x80, 0xB4, 0x00, 0xC0, 0x4F, 0xD4, 0x30, 0xC8]
            ))
        );
        assert!(parse_guid("6ba7b810-9dad-11d1-80b4-00c04fd430c8").is_some());
        assert!(parse_guid("not-a-guid").is_none());
    }

    #[test]
    fn adapter_dns_by_family_partitions_v4_and_v6_with_zones() {
        let raw = vec![
            "223.5.5.5".to_owned(),
            "fe80::1%12".to_owned(),
            "invalid".to_owned(),
            "1.1.1.1".to_owned(),
        ];
        let (v4, v6) = adapter_dns_by_family(&raw);
        assert_eq!(v4, vec!["223.5.5.5", "1.1.1.1"]);
        assert_eq!(v6, vec!["fe80::1"]);
    }
}

#[cfg(feature = "win32-firewall")]
mod network_win_firewall {
    use maint_win32::network_win::firewall::*;

    #[test]
    fn firewall_empty_rule_name_returns_false_safely() {
        assert!(!delete_firewall_rule("   "));
        assert!(!set_firewall_rule_remote_addresses("", "127.0.0.1"));
        assert!(!set_firewall_rule_remote_addresses("SomeRule", ""));
    }
}

mod network_win_https_probe {
    use maint_core::config::HttpsProbeCfg;
    use maint_win32::network_win::https_probe::*;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::Instant;

    fn failed() -> Sample {
        Sample::from_result(200, Ok(407))
    }

    #[test]
    fn consecutive_failures_and_recovery_emit_one_transition_per_target() {
        let cfg = HttpsProbeCfg::default();
        let mut target = HttpsProbeTargetState::new("first".into());
        let mut other = HttpsProbeTargetState::new("other".into());
        assert_eq!(target.record(failed(), &cfg), [None, None]);
        assert_eq!(target.record(failed(), &cfg), [None, None]);
        assert_eq!(
            target.record(failed(), &cfg),
            [Some(HttpsProbeTransition::Failed), None]
        );
        assert_eq!(target.record(failed(), &cfg), [None, None]);
        assert_eq!(
            other.record(Sample::from_result(20, Ok(404)), &cfg),
            [None, None]
        );
        assert_eq!(other.consecutive_failures, 0);
        assert_eq!(
            target.record(Sample::from_result(20, Ok(404)), &cfg),
            [None, None]
        );
        assert_eq!(target.record(failed(), &cfg), [None, None]);
        assert_eq!(
            target.record(Sample::from_result(20, Ok(429)), &cfg),
            [None, None]
        );
        assert_eq!(
            target.record(Sample::from_result(20, Ok(503)), &cfg),
            [Some(HttpsProbeTransition::Recovered), None]
        );
        assert!(target.last_recovery_utc.is_some());
    }

    #[test]
    fn latency_warning_has_its_own_recovery_streak() {
        let cfg = HttpsProbeCfg {
            slow_threshold_ms: Some(100),
            ..HttpsProbeCfg::default()
        };
        let mut target = HttpsProbeTargetState::new("slow".into());
        assert_eq!(
            target.record(Sample::from_result(101, Ok(200)), &cfg),
            [None, None]
        );
        assert_eq!(
            target.record(Sample::from_result(101, Ok(200)), &cfg),
            [None, None]
        );
        assert_eq!(
            target.record(Sample::from_result(101, Ok(200)), &cfg),
            [None, Some(HttpsProbeTransition::Slow)]
        );
        assert_eq!(
            target.record(Sample::from_result(100, Ok(200)), &cfg),
            [None, None]
        );
        assert_eq!(target.record(failed(), &cfg), [None, None]);
        assert_eq!(
            target.record(Sample::from_result(100, Ok(200)), &cfg),
            [None, None]
        );
        assert_eq!(
            target.record(Sample::from_result(100, Ok(200)), &cfg),
            [None, Some(HttpsProbeTransition::FastAgain)]
        );
    }

    #[test]
    fn changed_generation_discards_completed_results_and_resume_delays_next_batch() {
        let cfg = HttpsProbeCfg::default();
        let mut runtime = HttpsProbeRuntime {
            cfg: Some(cfg.clone()),
            generation: 1,
            targets: vec![HttpsProbeTargetState::new("old".into())],
            batch: Some(Batch {
                cancelled: Arc::new(AtomicBool::new(false)),
                handle: thread::spawn(|| vec![failed()]),
            }),
            ..HttpsProbeRuntime::default()
        };
        let mut alarm_count = 0;
        assert!(
            !runtime.tick(Some(&cfg), 2, true, |transitions, _| alarm_count +=
                transitions.into_iter().flatten().count())
        );
        assert_eq!(alarm_count, 0);
        assert!(runtime.targets[0].last_sample.is_none());
        assert!(
            runtime
                .next_sample
                .is_some_and(|next| next > Instant::now())
        );
        assert!(runtime.tick(None, 3, false, |transitions, _| alarm_count +=
            transitions.into_iter().flatten().count()));
        assert!(runtime.snapshot().is_none());
        assert!(runtime.next_sample.is_none());
        assert_eq!(alarm_count, 0);
        runtime.shutdown();
    }

    #[test]
    fn worker_thread_is_reused_and_identical_steady_state_sample_keeps_changed_false() {
        let replay_cfg = HttpsProbeCfg {
            enabled: true,
            mode: maint_core::config::HttpsProbeMode::HttpProxy,
            proxy: "http://127.0.0.1:1".into(),
            interval_secs: 60,
            failure_threshold: 3,
            recovery_threshold: 2,
            slow_threshold_ms: None,
            targets: vec![maint_core::config::HttpsProbeTarget {
                id: "loopback-dead".into(),
                url: "https://example.invalid/".into(),
            }],
        };
        let mut rt = HttpsProbeRuntime::default();
        assert!(rt.tick_with_http_policy(Some(&replay_cfg), 1, false, 500, "test", |_, _| {}));
        let first_tid = rt.worker.as_ref().and_then(ProbeWorkerHandle::thread_id);
        assert!(first_tid.is_some());
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let mut first_sample_changed = false;
        while Instant::now() < deadline {
            if rt.tick_with_http_policy(Some(&replay_cfg), 1, false, 500, "test", |_, _| {}) {
                first_sample_changed = true;
                break;
            }
            thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(first_sample_changed);
        rt.next_sample = Some(Instant::now());
        assert!(!rt.tick_with_http_policy(Some(&replay_cfg), 1, false, 500, "test", |_, _| {}));
        assert_eq!(
            rt.worker.as_ref().and_then(ProbeWorkerHandle::thread_id),
            first_tid
        );
        let deadline2 = Instant::now() + std::time::Duration::from_secs(5);
        let mut completed_second = false;
        while Instant::now() < deadline2 {
            let changed =
                rt.tick_with_http_policy(Some(&replay_cfg), 1, false, 500, "test", |_, _| {});
            assert!(
                !changed,
                "identical steady-state error sample must not mark state changed"
            );
            if rt.targets[0].consecutive_failures >= 2 {
                completed_second = true;
                break;
            }
            thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(completed_second);
        rt.shutdown();
    }
}

mod network_win_probe_tables {
    use maint_win32::network_win::probe_tables::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn http_url_and_chunked_body_parsers_handle_edge_cases() {
        assert_eq!(
            parse_http_url_parts("http://ip-api.com/json/?fields=timezone"),
            Some(("ip-api.com", 80, "/json/?fields=timezone"))
        );
        assert_eq!(
            parse_http_url_parts("http://[::1]:8080/status"),
            Some(("::1", 8080, "/status"))
        );
        assert_eq!(parse_http_url_parts("http://[::1]"), Some(("::1", 80, "/")));
        assert_eq!(parse_http_url_parts("https://ipwho.is/"), None);
        assert_eq!(parse_http_url_parts("http://[::1]:0/x"), None);

        let chunked = b"7;ext=1\r\n{\"ip\":\"\r\na\r\n1.2.3.4\"}\n\r\n0\r\n\r\n";
        assert_eq!(
            decode_chunked_http_body(chunked),
            Some(b"{\"ip\":\"1.2.3.4\"}\n".to_vec())
        );
        assert_eq!(decode_chunked_http_body(b"zzzz\r\n"), None);
    }

    #[test]
    fn loopback_socks5_mock_verifies_protocol_discovery_and_chunked_get() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return;
        };
        let Ok(addr) = listener.local_addr() else {
            return;
        };
        let port = addr.port();
        let jh = std::thread::spawn(move || {
            for _ in 0..3 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut hdr = [0u8; 3];
                if s.read(&mut hdr).unwrap_or(0) < 2 {
                    continue;
                }
                if hdr[0] == 0x05 {
                    let _ = s.write_all(&[0x05, 0x00]);
                    let mut req_head = [0u8; 4];
                    if s.read_exact(&mut req_head).is_err() {
                        continue;
                    }
                    let rest_len = match req_head[3] {
                        0x01 => 6usize,
                        0x04 => 18usize,
                        0x03 => {
                            let mut d = [0u8; 1];
                            if s.read_exact(&mut d).is_err() {
                                continue;
                            }
                            usize::from(d[0]) + 2
                        }
                        _ => continue,
                    };
                    let mut sink = vec![0u8; rest_len];
                    if s.read_exact(&mut sink).is_err() {
                        continue;
                    }
                    let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]);
                    let mut http_buf = [0u8; 512];
                    let _ = s.read(&mut http_buf);
                    let resp = concat!(
                        "HTTP/1.1 200 OK\r\n",
                        "Transfer-Encoding: chunked\r\n\r\n",
                        "13\r\n{\"query\":\"9.9.9.9\"}\r\n",
                        "0\r\n\r\n"
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else {
                    // Reject CONNECT so protocol prober sees pure SOCKS5, not Mixed.
                    let _ = s.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
                }
            }
        });

        assert_eq!(
            probe_proxy_port_protocol("127.0.0.1", port, 600),
            Some(maint_core::config::ProxyTransportKind::Socks5)
        );
        let res = socks5_http_get("127.0.0.1", port, "http://127.0.0.1:80/json", 1000);
        assert_eq!(res, Some((200, br#"{"query":"9.9.9.9"}"#.to_vec())));
        let _ = jh.join();
    }
}

mod network_win_proxy_discovery {
    use maint_win32::memory_pdh::ProcessTableSoA;
    use maint_win32::network_win::proxy_discovery::*;

    #[test]
    fn tun_and_proxy_process_matchers_are_config_driven() {
        assert!(classify_tun_adapter_name("Wintun Userspace Tunnel", 53));
        assert!(!classify_tun_adapter_name("custom tun0", 1));
        assert!(classify_tun_adapter_name_with(
            "custom tun0",
            1,
            &["tun".to_owned()],
            &[]
        ));
        assert!(!classify_tun_adapter_name("vEthernet (WSL)", 53));
        assert!(!classify_tun_adapter_name(
            "Realtek Gaming 2.5GbE Family Controller",
            6
        ));

        // Emptied default catalog matches nothing without explicit configuration or overrides.
        assert_eq!(is_known_proxy_process_lower("local-proxy.exe", &[]), None);
        assert_eq!(is_known_proxy_process_lower("explorer.exe", &[]), None);
        assert_eq!(
            is_known_proxy_process_lower("custom-tun-proxy.exe", &["custom-tun".to_owned()]),
            Some("configured")
        );

        let overrides = maint_core::ProxyStackCatalogOverrideCfg {
            stacks: vec![maint_core::ProxyStackOverrideSpec {
                id: "custom-stack".to_owned(),
                process_names: vec!["local-proxy.exe".to_owned()],
                ..Default::default()
            }],
            disable_ids: Vec::new(),
        };
        assert_eq!(
            is_known_proxy_process_lower_with_overrides("local-proxy.exe", &[], Some(&overrides)),
            Some("custom-stack".to_owned())
        );

        let procs = ProcessTableSoA {
            pids: vec![101, 202],
            names: vec!["local-proxy.exe".into(), "unrelated.exe".into()],
            names_lower: vec!["local-proxy.exe".into(), "unrelated.exe".into()],
            ..Default::default()
        };
        use maint_win32::network_win::probe_tables::TcpRow;
        let rows = vec![
            TcpRow {
                family: "IPv4",
                state: 2,
                local_addr: "192.168.1.10".to_owned(),
                local_port: 10801,
                remote_addr: String::new(),
                remote_port: 0,
                pid: 101,
            },
            TcpRow {
                family: "IPv4",
                state: 5,
                local_addr: "127.0.0.1".to_owned(),
                local_port: 10802,
                remote_addr: String::new(),
                remote_port: 0,
                pid: 101,
            },
            TcpRow {
                family: "IPv6",
                state: 2,
                local_addr: "::1".to_owned(),
                local_port: 10809,
                remote_addr: String::new(),
                remote_port: 0,
                pid: 101,
            },
            TcpRow {
                family: "IPv6",
                state: 2,
                local_addr: "::".to_owned(),
                local_port: 10808,
                remote_addr: String::new(),
                remote_port: 0,
                pid: 101,
            },
            TcpRow {
                family: "IPv4",
                state: 2,
                local_addr: "127.0.0.1".to_owned(),
                local_port: 10808,
                remote_addr: String::new(),
                remote_port: 0,
                pid: 101,
            },
        ];
        let cands = collect_candidate_ports_from_processes(
            &procs,
            &rows,
            &["local-proxy.exe".to_owned()],
            None,
        );
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0].0, 10808);
        assert_eq!(cands[0].1, "127.0.0.1");
        assert_eq!(cands[1].0, 10809);
        assert_eq!(cands[1].1, "::1");
    }
}

mod network_win_proxy_hygiene {
    use maint_win32::network_win::proxy_hygiene::*;
    use std::collections::HashSet;

    #[test]
    fn parse_loopback_proxy_port_handles_urls_bare_and_wininet_lists() {
        assert_eq!(
            parse_loopback_proxy_port("http://127.0.0.1:8329"),
            Some(8329)
        );
        assert_eq!(
            parse_loopback_proxy_port("\"https://localhost:7897/\""),
            Some(7897)
        );
        assert_eq!(parse_loopback_proxy_port("127.0.0.1:8329"), Some(8329));
        assert_eq!(
            parse_loopback_proxy_port("http=127.0.0.1:8329;https=127.0.0.1:8329"),
            Some(8329)
        );
        assert_eq!(parse_loopback_proxy_port("socks5://[::1]:1080"), Some(1080));
        assert_eq!(parse_loopback_proxy_port("http://10.0.0.2:8080"), None);
        assert_eq!(parse_loopback_proxy_port("127.0.0.1"), None);
        assert_eq!(parse_loopback_proxy_port(""), None);
    }

    #[test]
    fn parse_curlrc_distinguishes_managed_single_entry_vs_custom_file() {
        assert_eq!(
            parse_curlrc_loopback_proxy("proxy = \"http://127.0.0.1:8329\"\n"),
            (Some(8329), true)
        );
        assert_eq!(
            parse_curlrc_loopback_proxy("proxy = \"http://127.0.0.1:8329\"\nsilent\n"),
            (Some(8329), false)
        );
        assert_eq!(
            parse_curlrc_loopback_proxy("proxy = \"http://proxy.corp:8080\"\n"),
            (None, false)
        );
    }

    #[test]
    fn evaluate_proxy_hygiene_flags_orphan_cascade_even_when_port_is_live() {
        let mut live = HashSet::new();
        live.insert(8329);
        let snap = ProxyHygieneSnapshot {
            network_profile_enabled: false,
            cascade_marker_active: false,
            wsl_proxy_script: "/etc/profile.d/wsl_proxy.sh".to_owned(),
            wininet_proxy_enable: 1,
            wininet_proxy_server: "127.0.0.1:8329".to_owned(),
            env_http_proxy: "http://127.0.0.1:8329".to_owned(),
            env_https_proxy: "http://127.0.0.1:8329".to_owned(),
            env_all_proxy: "http://127.0.0.1:8329".to_owned(),
            env_node_options: "--use-env-proxy".to_owned(),
            env_bash_env: "/etc/profile.d/wsl_proxy.sh".to_owned(),
            curlrc_content: Some("proxy = \"http://127.0.0.1:8329\"\n".to_owned()),
            listening_ports: live,
            ..Default::default()
        };
        let rep = evaluate_proxy_hygiene(&snap);
        assert!(!rep.ok);
        assert!(rep.orphan_cascade_detected);
        assert!(rep.dead_wininet_proxy_port.is_none());
        assert!(rep.issues.iter().any(|i| i == "orphan_cascade_state"));
    }

    #[test]
    fn evaluate_proxy_hygiene_flags_dead_wininet_env_and_curlrc_when_port_down() {
        let snap = ProxyHygieneSnapshot {
            network_profile_enabled: false,
            wininet_proxy_enable: 1,
            wininet_proxy_server: "127.0.0.1:8329".to_owned(),
            env_http_proxy: "http://127.0.0.1:8329".to_owned(),
            underscore_curlrc_content: Some("proxy = \"http://127.0.0.1:8329\"\n".to_owned()),
            ..Default::default()
        };
        let rep = evaluate_proxy_hygiene(&snap);
        assert!(!rep.ok);
        assert_eq!(rep.dead_wininet_proxy_port, Some(8329));
        assert_eq!(rep.dead_env_proxy_vars, vec!["HTTP_PROXY".to_owned()]);
        assert_eq!(rep.stale_curlrc_files, vec!["_curlrc".to_owned()]);
    }

    #[test]
    fn evaluate_proxy_hygiene_passes_clean_or_user_owned_live_wininet() {
        let mut live = HashSet::new();
        live.insert(8329);
        let snap = ProxyHygieneSnapshot {
            network_profile_enabled: false,
            wininet_proxy_enable: 1,
            wininet_proxy_server: "127.0.0.1:8329".to_owned(),
            listening_ports: live,
            ..Default::default()
        };
        let rep = evaluate_proxy_hygiene(&snap);
        assert!(rep.ok, "unexpected issues: {:?}", rep.issues);
    }
}

mod network_win_services {
    use maint_win32::network_win::services::*;

    #[test]
    fn service_state_labels_and_allowlist_fail_closed() {
        assert_eq!(WinServiceState::Running.as_str(), "Running");
        assert_eq!(WinServiceState::Stopped.as_str(), "Stopped");
        assert_eq!(WinServiceState::StartPending.as_str(), "StartPending");
        assert_eq!(WinServiceState::StopPending.as_str(), "StopPending");
        assert_eq!(WinServiceState::Missing.as_str(), "Missing");
        assert_eq!(WinServiceState::Other(99).as_str(), "Unknown");

        assert_eq!(
            query_service_state("MaintNonExistentServiceTest123"),
            WinServiceState::Missing
        );
        assert!(
            ScopedServicePauseGuard::pause_allowlisted(
                "non_allowlisted_service_name",
                std::time::Duration::from_millis(50)
            )
            .is_none()
        );
    }
}

mod network_win_winhttp {
    use maint_win32::network_win::winhttp::*;

    #[test]
    fn winhttp_session_pool_caps_and_invalidates_cleanly() {
        set_winhttp_session_pool_max_entries(4);
        invalidate_winhttp_sessions();
        let (_, _, active) = winhttp_session_pool_stats();
        assert_eq!(active, 0);
    }

    #[test]
    fn split_http_url_handles_ipv6_literals_and_ports() {
        let p1 = split_http_url("https://[::1]:8443/v1/test").ok();
        assert_eq!(
            p1.map(|p| (p.https, p.host, p.port, p.path)),
            Some((true, "::1", 8443, "/v1/test"))
        );
        let p2 = split_http_url("https://[2001:4860:4860::8888]/dns-query").ok();
        assert_eq!(
            p2.map(|p| (p.https, p.host, p.port, p.path)),
            Some((true, "2001:4860:4860::8888", 443, "/dns-query"))
        );
        let p3 = split_http_url("http://127.0.0.1:8329/metrics").ok();
        assert_eq!(
            p3.map(|p| (p.https, p.host, p.port, p.path)),
            Some((false, "127.0.0.1", 8329, "/metrics"))
        );
    }
}

mod ntfs_dedup {
    use maint_win32::filesystem_ntfs::is_refs_volume_path;
    use maint_win32::ntfs_dedup::*;
    use std::fs::{self, OpenOptions};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    #[test]
    fn immutable_hardlink_checks_content_and_locks() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let root = td.path();
        if is_refs_volume_path(root) {
            return;
        }
        let a = root.join("a.bin");
        let b = root.join("b.bin");
        let c = root.join("c.bin");
        let _ = fs::write(&a, vec![0x5A; 16 * 1024]);
        let _ = fs::write(&b, vec![0x5A; 16 * 1024]);
        let _ = fs::write(&c, vec![0x5B; 16 * 1024]);

        assert_eq!(
            link_immutable_duplicate_ntfs(&a, &c).ok(),
            Some(NtfsImmutableLinkOutcome::Skipped("content_mismatch"))
        );

        {
            let Ok(_lock) = OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&b)
            else {
                return;
            };
            assert_eq!(
                link_immutable_duplicate_ntfs(&a, &b).ok(),
                Some(NtfsImmutableLinkOutcome::Skipped("file_locked"))
            );
        }

        assert_eq!(
            link_immutable_duplicate_ntfs(&a, &b).ok(),
            Some(NtfsImmutableLinkOutcome::Linked {
                saved_bytes: 16 * 1024
            })
        );
        assert_eq!(
            link_immutable_duplicate_ntfs(&a, &b).ok(),
            Some(NtfsImmutableLinkOutcome::Skipped("already_hardlinked"))
        );
        assert!(fs::metadata(&a).is_ok_and(|m| m.permissions().readonly()));
        assert_eq!(fs::read(&b).map(|v| v.len()).ok(), Some(16 * 1024));

        // Preverified hardlink validates metadata & timestamp atomically without re-hashing
        let d = root.join("d.bin");
        let _ = fs::write(&d, vec![0x5A; 16 * 1024]);
        let m_a = fs::metadata(&a).ok();
        let m_d = fs::metadata(&d).ok();
        if let (Some(ma), Some(md)) = (m_a, m_d) {
            assert_eq!(
                link_immutable_duplicate_ntfs_preverified(
                    &a,
                    &d,
                    ma.len(),
                    ma.last_write_time(),
                    md.last_write_time(),
                )
                .ok(),
                Some(NtfsImmutableLinkOutcome::Linked {
                    saved_bytes: 16 * 1024
                })
            );
        }
    }
}

mod os_env {
    use maint_win32::os_env::*;
    use windows_sys::Win32::Globalization::MB_ERR_INVALID_CHARS;

    #[test]
    fn win_cli_decoder_preserves_utf8_utf16_and_oem_bytes() {
        assert_eq!(
            decode_win_cli_bytes("受信任的开发人员驱动器".as_bytes()),
            "受信任的开发人员驱动器"
        );
        // UTF-16LE "OK\n" without BOM
        assert_eq!(decode_win_cli_bytes(&[b'O', 0, b'K', 0, b'\n', 0]), "OK\n");
        // CP936 (GBK) bytes never produce U+FFFD replacement chars on Windows
        let gbk_bytes = [0xD5u8, 0xE2, 0xB2, 0xBB, 0xCA, 0xC7];
        let decoded = decode_win_cli_bytes(&gbk_bytes);
        assert!(!decoded.is_empty());
        assert!(
            !decoded.contains('\u{FFFD}'),
            "got replacement in {decoded}"
        );
        // Explicit code page decoding works identically on en-US and zh-CN Windows runners
        assert_eq!(
            decode_win_cli_bytes_with_codepages(b"caf\xE9", 1252, 1252), // typos:ignore
            "café"
        );
        if try_decode_mbcs(&[0xD5, 0xE2], 936, MB_ERR_INVALID_CHARS).is_some() {
            assert_eq!(
                decode_win_cli_bytes_with_codepages(&gbk_bytes, 936, 936),
                "这不是"
            );
        }
    }

    #[test]
    fn known_folder_resolver_returns_valid_windows_and_profile_dirs() {
        let win = resolve_known_folder_path(WinKnownFolder::Windows);
        assert!(win.is_some_and(|p| p.is_dir()));
        let prof = resolve_known_folder_path(WinKnownFolder::Profile);
        assert!(prof.is_some_and(|p| p.is_dir()));
    }
}

mod pal_ports {
    use maint_core::KernelPathProbePort;
    use maint_win32::pal_ports::*;

    #[test]
    fn win32_kernel_probe_port_probes_sandbox_files_and_trees() {
        init_win32_pal_ports();
        let Ok(tmp) = tempfile::tempdir() else {
            return;
        };
        let sub = tmp.path().join("nested");
        assert!(std::fs::create_dir_all(&sub).is_ok());
        let file_p = sub.join("sample.txt");
        assert!(std::fs::write(&file_p, b"hello-pal").is_ok());

        let port = &WIN32_KERNEL_PROBE_PORT;
        let st = port.stat_file_physical(&file_p);
        assert_eq!(st.logical, 9);
        assert!(!port.is_file_locked(&file_p));
        assert!(!port.sqlite_has_active_sidecar(&file_p));

        let dir_st = port.get_dir_stats(tmp.path(), false);
        assert_eq!(dir_st.file_count, 1);
        assert_eq!(dir_st.logical_bytes, 9);

        let mut seen = Vec::new();
        port.walk_tree(tmp.path(), true, Some(4), &mut |ent| {
            seen.push((ent.name.to_owned(), ent.is_dir));
        });
        assert!(seen.iter().any(|(n, is_dir)| n == "nested" && *is_dir));
        assert!(seen.iter().any(|(n, is_dir)| n == "sample.txt" && !*is_dir));

        assert!(port.filetime_to_utc(0).is_none());
        assert!(port.filetime_to_utc(133_000_000_000_000_000).is_some());
        assert_eq!(port.decode_cli_bytes(b"utf8-ok"), "utf8-ok");
    }
}

mod pe_audit {
    use maint_win32::pe_audit::*;
    use std::path::Path;

    fn synthetic_clean_pe32_plus() -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[0] = b'M';
        buf[1] = b'Z';
        let pe = 0x80usize;
        buf[0x3C..0x40].copy_from_slice(&(pe as u32).to_le_bytes());
        buf[pe..pe + 4].copy_from_slice(b"PE\0\0");
        buf[pe + 20..pe + 22].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        buf[pe + 24..pe + 26].copy_from_slice(&0x020Bu16.to_le_bytes());
        buf[pe + 24 + 108..pe + 24 + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        buf
    }

    #[test]
    fn pe_audit_accepts_clean_pe32_plus_and_rejects_debug_or_symbols() {
        let clean = synthetic_clean_pe32_plus();
        let info = inspect_pe_bytes(&clean, "clean.exe");
        assert!(info.is_ok());
        assert!(info.is_ok_and(|v| v.is_clean_stripped()));

        let mut with_dbg = clean.clone();
        let pe = 0x80usize;
        with_dbg[pe + 24 + 164..pe + 24 + 168].copy_from_slice(&28u32.to_le_bytes());
        let dbg_info = inspect_pe_bytes(&with_dbg, "dbg.exe");
        assert!(dbg_info.is_ok());
        assert!(!dbg_info.map_or(true, |v| v.is_clean_stripped()));

        let mut with_sym = clean;
        with_sym[pe + 16..pe + 20].copy_from_slice(&5u32.to_le_bytes());
        let sym_info = inspect_pe_bytes(&with_sym, "sym.exe");
        assert!(sym_info.is_ok());
        assert!(!sym_info.map_or(true, |v| v.is_clean_stripped()));

        // Structural MSVC DebugDirectory tags (REPRO=16, EX_DLLCHARACTERISTICS=20) are allowed,
        // whereas CodeView (2) must always be rejected.
        let mut pe_sec = synthetic_clean_pe32_plus();
        pe_sec.resize(1024, 0);
        pe_sec[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        pe_sec[pe + 20..pe + 22].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        let sec = pe + 24 + 240;
        pe_sec[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
        pe_sec[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        pe_sec[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        pe_sec[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        pe_sec[pe + 24 + 160..pe + 24 + 164].copy_from_slice(&0x1000u32.to_le_bytes());
        pe_sec[pe + 24 + 164..pe + 24 + 168].copy_from_slice(&56u32.to_le_bytes());
        pe_sec[0x200 + 12..0x200 + 16].copy_from_slice(&16u32.to_le_bytes()); // REPRO
        pe_sec[0x200 + 28 + 12..0x200 + 28 + 16].copy_from_slice(&20u32.to_le_bytes()); // EX_DLLCHARACTERISTICS
        let sec_info = inspect_pe_bytes(&pe_sec, "msvc.exe");
        assert!(
            sec_info
                .and_then(|v| verify_debug_directory_clean(&pe_sec, v, "msvc.exe"))
                .is_ok()
        );
        pe_sec[0x200 + 28 + 12..0x200 + 28 + 16].copy_from_slice(&2u32.to_le_bytes()); // CODEVIEW
        let cv_info = inspect_pe_bytes(&pe_sec, "cv.exe");
        assert!(
            cv_info
                .and_then(|v| verify_debug_directory_clean(&pe_sec, v, "cv.exe"))
                .is_err()
        );

        // DWARF `.debug_info` section must always be rejected even when DebugDirectory is empty.
        let mut dwarf_pe = synthetic_clean_pe32_plus();
        dwarf_pe.resize(1024, 0);
        dwarf_pe[pe + 6..pe + 8].copy_from_slice(&1u16.to_le_bytes());
        let d_sec = pe + 24 + 240;
        dwarf_pe[d_sec..d_sec + 8].copy_from_slice(b".debug_i");
        assert!(verify_pe_sections_clean(&dwarf_pe, "dwarf.exe").is_err());
    }

    #[test]
    fn read_pe_file_version_reads_system_binary_without_executing() {
        let cmd_exe = Path::new(r"C:\Windows\System32\cmd.exe");
        if cmd_exe.is_file() {
            let ver = read_pe_file_version(cmd_exe);
            assert!(ver.is_some(), "expected FileVersion on cmd.exe");
        }
    }

    #[test]
    fn prod_pe_marker_scan_detects_leaked_testing_and_daemon_flags() {
        let mut clean = synthetic_clean_pe32_plus();
        assert!(inspect_prod_pe_markers(&clean, "maint.exe", false).is_ok());
        assert!(inspect_prod_pe_markers(&clean, "maintd-sys.exe", true).is_ok());

        clean.extend_from_slice(b"pal::");
        clean.extend_from_slice(b"testing");
        assert!(inspect_prod_pe_markers(&clean, "maint.exe", false).is_err());

        let mut daemon_pe = synthetic_clean_pe32_plus();
        daemon_pe.extend_from_slice(b"--self");
        daemon_pe.extend_from_slice(b"-test");
        // Strictly banned across ALL 3 production binaries (`maint.exe`, `maintd-user.exe`, `maintd-sys.exe`).
        assert!(inspect_prod_pe_markers(&daemon_pe, "maint.exe", false).is_err());
        assert!(inspect_prod_pe_markers(&daemon_pe, "maintd-sys.exe", true).is_err());

        for (a, b) in [
            (&b"dev-docs-"[..], &b"hooks"[..]),
            (&b"no_internal_"[..], &b"jargon"[..]),
            (&b"maint_dev"[..], &b"::"[..]),
            (&b"maint_testkit"[..], &b"::"[..]),
            (&b"maint_prof"[..], &b"::"[..]),
            (&b"maint_formal_proofs"[..], &b"::"[..]),
            (&b"kani::"[..], &b"unwind"[..]),
        ] {
            let mut leaked = synthetic_clean_pe32_plus();
            leaked.extend_from_slice(a);
            leaked.extend_from_slice(b);
            assert!(inspect_prod_pe_markers(&leaked, "maint.exe", false).is_err());
        }
    }
}

mod refs_clone {
    use maint_win32::filesystem_ntfs::is_refs_volume_path;
    use maint_win32::refs_clone::*;

    #[test]
    fn clone_file_extents_skips_cleanly_on_non_refs_or_mismatched_files() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let a = td.path().join("a.bin");
        let b = td.path().join("b.bin");
        let payload = vec![0x5Au8; 128 * 1024];
        assert!(std::fs::write(&a, &payload).is_ok());
        assert!(std::fs::write(&b, &payload).is_ok());

        let res = clone_file_extents_refs(&a, &b);
        assert!(res.is_ok(), "unexpected error: {res:?}");
        if let Ok(outcome) = res {
            if is_refs_volume_path(td.path()) {
                assert!(matches!(outcome, RefsCloneOutcome::Cloned { .. }));
            } else {
                assert!(matches!(
                    outcome,
                    RefsCloneOutcome::SkippedUnsupported("not_refs_volume")
                ));
            }
        }
    }
}

mod reg_helpers {
    use maint_win32::reg_helpers::extract_leading_exe_path;

    #[test]
    fn extract_leading_exe_strips_quotes_args_and_skips_msiexec() {
        assert_eq!(
            extract_leading_exe_path(r#""C:\Program Files\Demo\unins000.exe" /S"#),
            Some(r"C:\Program Files\Demo\unins000.exe".to_owned())
        );
        assert_eq!(
            extract_leading_exe_path(r"C:\Tools\svc.exe -k netsvcs"),
            Some(r"C:\Tools\svc.exe".to_owned())
        );
        assert_eq!(extract_leading_exe_path("MsiExec.exe /X{1234}"), None);
    }
}

mod simd_utf16 {
    use maint_win32::simd_utf16::*;

    #[test]
    fn simd_utf16_matches_scalar_across_all_lengths_and_boundaries() {
        for len in 0..=129usize {
            let mut ascii_units: Vec<u16> = (0..len)
                .map(|i| {
                    let b = match i % 5 {
                        0 => b'A' + (i % 26) as u8,
                        1 => b'a' + (i % 26) as u8,
                        2 => b'0' + (i % 10) as u8,
                        3 => b'_',
                        _ => b'.',
                    };
                    u16::from(b)
                })
                .collect();
            let expect_orig = String::from_utf16_lossy(&ascii_units);
            let expect_lower = expect_orig.to_ascii_lowercase();
            let expect_lower_bytes = expect_lower.as_bytes();

            assert!(utf16_is_ascii(&ascii_units));
            assert!(utf16_is_ascii_scalar(&ascii_units));
            assert!(utf16_eq_ignore_ascii_case(&ascii_units, expect_lower_bytes));
            #[cfg(target_arch = "x86_64")]
            {
                if std::arch::is_x86_feature_detected!("sse2") {
                    // SAFETY: runtime checked sse2.
                    assert!(unsafe { x86::utf16_is_ascii_sse2(&ascii_units) });
                    // SAFETY: runtime checked sse2.
                    assert!(unsafe {
                        x86::utf16_eq_ignore_ascii_case_sse2(&ascii_units, expect_lower_bytes)
                    });
                    let mut s_sse2 = String::new();
                    // SAFETY: runtime checked sse2 and pure ASCII.
                    unsafe { x86::utf16_push_lower_ascii_sse2(&ascii_units, &mut s_sse2) };
                    assert_eq!(s_sse2, expect_lower);
                }
                if std::arch::is_x86_feature_detected!("avx2") {
                    // SAFETY: runtime checked avx2.
                    assert!(unsafe { x86::utf16_is_ascii_avx2(&ascii_units) });
                    // SAFETY: runtime checked avx2.
                    assert!(unsafe {
                        x86::utf16_eq_ignore_ascii_case_avx2(&ascii_units, expect_lower_bytes)
                    });
                    let mut s_avx2 = String::new();
                    // SAFETY: runtime checked avx2 and pure ASCII.
                    unsafe { x86::utf16_push_lower_ascii_avx2(&ascii_units, &mut s_avx2) };
                    assert_eq!(s_avx2, expect_lower);
                }
            }

            let (dec_o, dec_l) = utf16_decode_with_lower(&ascii_units);
            assert_eq!(dec_o, expect_orig);
            assert_eq!(dec_l, expect_lower);

            if !ascii_units.is_empty() {
                // Non-ASCII character at trailing position must reject pure-ASCII & CI match
                let last_idx = ascii_units.len() - 1;
                ascii_units[last_idx] = 0x4E2D; // '中'
                assert!(!utf16_is_ascii(&ascii_units));
                assert!(!utf16_eq_ignore_ascii_case(
                    &ascii_units,
                    expect_lower_bytes
                ));
                let mut mixed_out = String::new();
                utf16_push_lower_lossy(&ascii_units, &mut mixed_out);
                assert_eq!(
                    mixed_out,
                    String::from_utf16_lossy(&ascii_units).to_ascii_lowercase()
                );
            }
        }
    }

    #[test]
    fn utf16_suffix_match_handles_exe_and_boundaries() {
        let exe_upper: Vec<u16> = "MyDaemonService.EXE".encode_utf16().collect();
        assert!(utf16_ends_with_ascii_lower(&exe_upper, b".exe"));
        assert!(!utf16_ends_with_ascii_lower(&exe_upper, b".dll"));
        let non_ascii_exe: Vec<u16> = "测试应用.ExE".encode_utf16().collect();
        assert!(utf16_ends_with_ascii_lower(&non_ascii_exe, b".exe"));

        let short_ok: Vec<u16> = "Cargo".encode_utf16().collect();
        let mut r = [0u8; 16];
        let mut l = [0u8; 16];
        assert_eq!(
            utf16_ascii_lower_to_stack(&short_ok, &mut r, &mut l),
            Some(5)
        );
        assert_eq!(&r[..5], b"Cargo");
        assert_eq!(&l[..5], b"cargo");

        let short_non_ascii = [b'a' as u16, 0x4E2D, b'b' as u16];
        assert_eq!(
            utf16_ascii_lower_to_stack(&short_non_ascii, &mut r, &mut l),
            None
        );
    }
}

mod sync {
    use maint_core::error::MaintError;
    use maint_win32::sync::*;

    #[test]
    fn named_mutex_acquire_and_timeout_fail_closed() {
        let m = NamedMutex::acquire("Local\\MaintUnitTestMutex_01", 500);
        assert!(m.is_ok());
        drop(m);

        let mtx_name = "Local\\MaintUnitTestTimeout_01";
        let guard = NamedMutex::acquire(mtx_name, 200).ok().flatten();
        assert!(guard.is_some());
        let handle = std::thread::spawn(move || with_named_mutex(mtx_name, 50, || Ok(42)));
        let joined = handle.join();
        drop(guard);
        assert!(matches!(
            joined,
            Ok(Err(MaintError::LockTimeout { timeout_ms: 50, .. }))
        ));
    }

    #[test]
    fn named_event_wait_any_returns_signaled_index() {
        let Ok(ev0) = NamedEvent::create_auto_reset("Local\\MaintWaitAny0") else {
            return;
        };
        let Ok(ev1) = NamedEvent::create_auto_reset("Local\\MaintWaitAny1") else {
            return;
        };
        assert_eq!(NamedEvent::wait_any(&[&ev0, &ev1], 5), None);
        assert!(ev1.signal());
        assert_eq!(NamedEvent::wait_any(&[&ev0, &ev1], 50), Some(1));
    }

    #[test]
    fn pipe_control_utf8_and_capacity_boundaries() {
        use std::io::Write;
        let name = format!(r"\\.\pipe\MaintFrameTest_{}", std::process::id());
        let listener = TelemetryPipeListener::bind(&name);
        assert!(listener.is_ok());
        let Ok(mut srv) = listener else { return };
        let client = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&name);
        assert!(client.is_ok());
        let Ok(mut client) = client else { return };
        let ids = srv.poll_accept_all();
        assert_eq!(ids.len(), 1);
        let line = "订阅\n".as_bytes();
        assert!(client.write_all(&line[..2]).is_ok());
        assert!(srv.poll_inbound_lines().is_empty());
        assert!(client.write_all(&line[2..]).is_ok());
        assert_eq!(srv.poll_inbound_lines(), ["订阅"]);
        for _ in 0..8 {
            assert!(client.write_all(&[b'a'; 4096]).is_ok());
            assert!(srv.poll_inbound_lines().is_empty());
        }
        assert!(client.write_all(b"z\n").is_ok());
        assert!(srv.poll_inbound_lines().is_empty());
        assert_eq!(srv.connected_count(), 0);
    }

    #[test]
    fn telemetry_pipe_listener_binds_and_pushes_ndjson() {
        let name = format!(r"\\.\pipe\MaintTelemetryTest_{}", std::process::id());
        let Ok(mut srv) = TelemetryPipeListener::bind(&name) else {
            return;
        };
        assert!(!srv.poll_connected());
        let Ok(mut client) = std::fs::OpenOptions::new().read(true).open(&name) else {
            return;
        };
        assert!(srv.poll_connected());
        assert!(srv.try_push_line(r#"{"seq":1}"#));
        use std::io::Read;
        let mut buf = [0u8; 32];
        let n = client.read(&mut buf).unwrap_or(0);
        assert!(String::from_utf8_lossy(&buf[..n]).contains(r#""seq":1"#));

        let duplex_name = format!(r"\\.\pipe\MaintTelemetryDuplexTest_{}", std::process::id());
        if let Ok(mut dsrv) = TelemetryPipeListener::bind(&duplex_name)
            && let Ok(mut dclient) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&duplex_name)
        {
            use std::io::Write;
            assert!(dsrv.poll_connected());
            assert!(dclient.write_all(b"{\"op\":\"ping\"}\n").is_ok());
            let cmds = dsrv.poll_inbound_lines();
            assert_eq!(cmds, vec![r#"{"op":"ping"}"#.to_owned()]);

            if let Ok(mut dclient2) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&duplex_name)
            {
                let accepted = dsrv.poll_accept_all();
                assert!(!accepted.is_empty());
                assert!(dsrv.connected_count() >= 2);
                assert!(dclient2.write_all(b"{\"op\":\"subscribe\"}\n").is_ok());
                let tagged = dsrv.poll_inbound_client_lines();
                assert_eq!(tagged.len(), 1);
                assert!(tagged[0].1.contains("subscribe"));
            }
        }
    }
}

mod sys_info {
    use maint_core::{TimeDelta, UtcTimestamp};
    use maint_win32::constants::{REG_DEFENDER_EXCL_PATHS_SUBKEY, REG_DEFENDER_EXCL_PROCS_SUBKEY};
    use maint_win32::sys_info::*;
    use winreg::RegKey;
    use winreg::enums::HKEY_LOCAL_MACHINE;

    #[test]
    fn power_transition_and_boot_uptime_helpers_return_valid_values() {
        let (boot_utc, up_min, up_hr) = query_os_boot_and_uptime();
        assert!(boot_utc <= UtcTimestamp::now() + TimeDelta::seconds(2));
        assert!(up_min >= 0.0 && up_hr >= 0.0);
        let pwr = query_power_transition();
        assert!(pwr.last_suspend_epoch_ms >= 0);
        assert!(!take_wake_requested());
        let shadows = scan_path_executable_collisions(8);
        assert_eq!(shadows.groups.len(), shadows.groups.len().min(8));
    }

    #[test]
    fn defender_telemetry_distinguishes_unknown_exclusions_from_zero() {
        let tel = query_defender_telemetry();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let reg_paths_readable = hklm.open_subkey(REG_DEFENDER_EXCL_PATHS_SUBKEY).is_ok();
        let reg_procs_readable = hklm.open_subkey(REG_DEFENDER_EXCL_PROCS_SUBKEY).is_ok();
        // When HKLM registry access is denied in Medium IL, exclusion counts must stay `None`
        // unless WMI returns unmasked non-"N/A:" entries, never silently coercing Access Denied -> 0.
        if !reg_paths_readable {
            assert_ne!(tel.exclusion_paths_count, Some(0));
        }
        if !reg_procs_readable {
            assert_ne!(tel.exclusion_procs_count, Some(0));
        }
    }

    #[test]
    fn os_readiness_telemetry_and_rename_helper_behave_deterministically() {
        assert!(!is_pending_file_rename_nonempty(&[]));
        assert!(!is_pending_file_rename_nonempty(&[
            "".to_owned(),
            "  ".to_owned()
        ]));
        assert!(is_pending_file_rename_nonempty(&[
            "".to_owned(),
            r"\??\C:\temp\old.dll".to_owned()
        ]));
        let _ = query_os_readiness_telemetry();
        assert_eq!(
            canonical_power_scheme_label("{381B4222-F694-41F0-9685-FF5BB260DF2E}"),
            "Balanced"
        );
        assert_eq!(
            canonical_power_scheme_label("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"),
            "HighPerformance"
        );
        let _ = query_active_power_scheme_name();
    }
}

mod sys_store_audit {
    use maint_win32::sys_store_audit::*;
    use std::collections::HashSet;
    use std::path::PathBuf;

    #[test]
    fn diff_orphaned_msi_files_excludes_registered_and_keeps_unreferenced() {
        let mut reg = HashSet::new();
        reg.insert(r"c:\windows\installer\11111.msi".to_owned());
        reg.insert("22222.msp".to_owned());
        let disk = vec![
            (PathBuf::from(r"C:\Windows\Installer\11111.msi"), 1_000_000),
            (PathBuf::from(r"C:\Windows\Installer\22222.msp"), 2_000_000),
            (PathBuf::from(r"C:\Windows\Installer\dead9.msi"), 9_500_000),
            (PathBuf::from(r"C:\Windows\Installer\notes.txt"), 500),
        ];
        let orphans = diff_orphaned_msi_files(&disk, &reg);
        assert_eq!(orphans.len(), 1);
        assert_eq!(
            orphans[0].path,
            PathBuf::from(r"C:\Windows\Installer\dead9.msi")
        );
        assert_eq!(orphans[0].kind, "msi");
        assert_eq!(orphans[0].size_bytes, 9_500_000);
    }

    #[test]
    fn driver_db_subkey_and_stale_filter_retains_newest_and_active_infs() {
        assert_eq!(
            parse_driver_db_original_inf("nv_dispig.inf_amd64_8b9f12a34c5d"),
            Some("nv_dispig.inf".to_owned())
        );
        let sample = vec![
            ParsedPnpDriver {
                published_name: "oem57.inf".to_owned(),
                original_name: "acpivpc.inf".to_owned(),
                provider: "Lenovo".to_owned(),
                version_str: "05/19/2026 15.11.30.14".to_owned(),
            },
            ParsedPnpDriver {
                published_name: "oem54.inf".to_owned(),
                original_name: "acpivpc.inf".to_owned(),
                provider: "Lenovo".to_owned(),
                version_str: "08/14/2025 15.11.30.11".to_owned(),
            },
            ParsedPnpDriver {
                published_name: "oem12.inf".to_owned(),
                original_name: "nv_dispig.inf".to_owned(),
                provider: "NVIDIA".to_owned(),
                version_str: "01/10/2025 32.0.15.6636".to_owned(),
            },
            ParsedPnpDriver {
                published_name: "oem19.inf".to_owned(),
                original_name: "nv_dispig.inf".to_owned(),
                provider: "NVIDIA".to_owned(),
                version_str: "03/01/2026 32.0.15.7216".to_owned(),
            },
        ];
        let mut active = HashSet::new();
        active.insert("oem12.inf".to_owned()); // Active bound older NV driver must NEVER be flagged.
        let stale = find_stale_from_parsed_drivers(sample, &active);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].published_name, "oem54.inf");
    }
}

#[cfg(feature = "win32-tasks")]
mod tasks {
    use maint_win32::tasks::*;

    #[test]
    fn build_task_xml_escapes_arguments_and_sets_hidden_runlevel() {
        let spec = MaintTaskSpec {
            task_path: r"\Maint-BootMemProbe".to_owned(),
            description: "Boot & Probe <v1>".to_owned(),
            command: r"C:\Maint Home\bin\maintd-user.exe".to_owned(),
            arguments: r"--bg-exec audit --scope Quick --no-wsl".to_owned(),
            working_dir: r"C:\Maint Home".to_owned(),
            highest_run_level: false,
            hidden: true,
            multiple_instances_ignore_new: true,
            trigger: MaintTaskTrigger::Logon {
                delay_iso: Some("PT3M".to_owned()),
                include_network_profile_event: false,
                event_subscription: None,
            },
            ..Default::default()
        };
        let xml = build_task_xml(&spec);
        assert!(xml.contains("Boot &amp; Probe &lt;v1&gt;"));
        assert!(xml.contains("<Hidden>true</Hidden>"));
        assert!(xml.contains("<RunLevel>LeastPrivilege</RunLevel>"));
        assert!(xml.contains("<Delay>PT3M</Delay>"));
        assert!(xml.contains("--bg-exec audit"));
    }

    #[test]
    fn build_task_xml_supports_interval_boot_idle_and_restart_on_failure() {
        let iv_xml = build_task_xml(&MaintTaskSpec {
            task_path: r"\Maint-IntervalProbe".to_owned(),
            description: "Interval probe".to_owned(),
            command: "cmd.exe".to_owned(),
            arguments: "/c exit 0".to_owned(),
            execution_time_limit_iso: Some("PT10M".to_owned()),
            restart_on_failure_count: 3,
            restart_on_failure_interval_iso: Some("PT2M".to_owned()),
            trigger: MaintTaskTrigger::Interval {
                start_time_hms: Some("01:30:00".to_owned()),
                interval_iso: "PT15M".to_owned(),
                duration_iso: None,
            },
            ..Default::default()
        });
        assert!(iv_xml.contains("<TimeTrigger><Repetition><Interval>PT15M</Interval>"));
        assert!(iv_xml.contains("T01:30:00</StartBoundary>"));
        assert!(iv_xml.contains("<ExecutionTimeLimit>PT10M</ExecutionTimeLimit>"));
        assert!(iv_xml.contains(
            "<RestartOnFailure><Interval>PT2M</Interval><Count>3</Count></RestartOnFailure>"
        ));

        let boot_xml = build_task_xml(&MaintTaskSpec {
            trigger: MaintTaskTrigger::Boot {
                delay_iso: Some("PT45S".to_owned()),
            },
            ..Default::default()
        });
        assert!(
            boot_xml
                .contains("<BootTrigger><Enabled>true</Enabled><Delay>PT45S</Delay></BootTrigger>")
        );

        let idle_xml = build_task_xml(&MaintTaskSpec {
            trigger: MaintTaskTrigger::Idle,
            ..Default::default()
        });
        assert!(idle_xml.contains("<IdleTrigger><Enabled>true</Enabled></IdleTrigger>"));
    }

    #[test]
    fn ole_date_to_rfc3339_filters_sentinels_and_formats_valid_dates() {
        assert!(ole_date_to_rfc3339(0.0).is_none());
        assert!(ole_date_to_rfc3339(2.0).is_none()); // 1900-01-01 sentinel
        assert!(ole_date_to_rfc3339(36494.0).is_none()); // 1999-11-30 Task Scheduler never-ran sentinel
        assert!(ole_date_to_rfc3339(f64::NAN).is_none());
        let formatted = ole_date_to_rfc3339(46000.5);
        assert!(formatted.is_some());
        if let Some(s) = formatted {
            assert!(maint_core::parse_rfc3339(&s).is_some());
        }
    }

    #[test]
    fn custom_specs_preserve_defaults_and_support_external_working_dir() {
        let mut pol = maint_core::config::Policy::default();
        let net_prof = maint_core::config::NetworkProfileCfg::default();
        let base = build_default_task_specs(
            std::path::Path::new(r"C:\Maintenance"),
            &pol,
            &net_prof,
            true,
        );
        pol.tasks_catalog
            .custom_specs
            .push(maint_core::config::ScheduledTaskTemplateSpec {
                id: "qq_agent_stack".to_owned(),
                task_path: r"\Maint-QQAgentStack".to_owned(),
                description: "Magpie-coupled QQ agent stack".to_owned(),
                target_binary: r"R:\CODE\qq-agent-stack\scripts\dummy.exe".to_owned(),
                arguments: "--wait-sec 90".to_owned(),
                working_dir: r"R:\CODE\qq-agent-stack".to_owned(),
                highest_run_level: false,
                trigger_kind: "logon".to_owned(),
                delay_iso: Some("PT8S".to_owned()),
                ..Default::default()
            });
        let built = build_default_task_specs(
            std::path::Path::new(r"C:\Maintenance"),
            &pol,
            &net_prof,
            true,
        );
        assert_eq!(built.len(), base.len() + 1);
        assert!(
            built
                .iter()
                .any(|s| s.task_path == r"\Maint-RuntimeGovernor")
        );
        let qq = built.iter().find(|s| s.task_path == r"\Maint-QQAgentStack");
        assert!(qq.is_some());
        if let Some(spec) = qq {
            assert_eq!(spec.command, r"R:\CODE\qq-agent-stack\scripts\dummy.exe");
            assert_eq!(spec.working_dir, r"R:\CODE\qq-agent-stack");
            assert_eq!(spec.arguments, "--wait-sec 90");
        }
    }
}

mod tasks_lite {
    use maint_win32::tasks_lite::*;

    #[test]
    fn tasks_lite_batch_handles_empty_and_missing() {
        let empty = query_tasks_batch(&[], false);
        assert!(matches!(empty, Ok(ref v) if v.is_empty()));

        let res = query_tasks_batch(&[r"\NonExistent-Maint-Lite-Test-99999"], false);
        if let Ok(rows) = res {
            assert_eq!(rows.len(), 1);
            assert!(rows[0].is_none());
        }
    }

    #[test]
    fn resolve_catalog_templates_applies_declarative_path_bindings() {
        let mut policy = maint_core::config::Policy::default();
        policy.daemon_schedule.user_daemon_task_name = r"\Custom-UserDaemon".to_owned();
        let net = maint_core::config::NetworkProfileCfg {
            supervisor_task_name: r"\Custom-ProxySupervisor".to_owned(),
            ..Default::default()
        };
        let resolved = resolve_catalog_templates(&policy, &net);
        let gov = resolved
            .iter()
            .find(|t| t.id == maint_core::config::catalog::TASK_ID_RUNTIME_GOVERNOR);
        let sup = resolved
            .iter()
            .find(|t| t.id == maint_core::config::catalog::TASK_ID_PROXY_SUPERVISOR);
        assert_eq!(
            gov.map(|t| t.task_path.as_str()),
            Some(r"\Custom-UserDaemon")
        );
        assert_eq!(
            sup.map(|t| t.task_path.as_str()),
            Some(r"\Custom-ProxySupervisor")
        );
    }
}

mod tz_lookup {
    use maint_win32::tz_lookup::*;

    #[test]
    fn lookup_and_dynamic_tz_enum_behave_safely() {
        assert_eq!(
            iana_to_windows_tz("Asia/Shanghai"),
            Some("China Standard Time")
        );
        assert_eq!(iana_to_windows_tz("UTC"), Some("UTC"));
        assert_eq!(iana_to_windows_tz("Invalid/Zone_999"), None);
        assert!(find_dynamic_tz_by_key("UTC").is_some());
        assert!(!set_windows_tz(""));
        assert!(!set_windows_tz("NonExistent/Zone_999"));
        assert_eq!(
            resolve_iana_to_windows_tz("America/New_York").as_deref(),
            Some("Eastern Standard Time")
        );
        assert_eq!(
            country_code_to_region_info("US").map(|r| r.geo_nation_id),
            Some(244)
        );
        assert_eq!(
            country_code_to_region_info("jp").map(|r| (r.geo_nation_id, r.locale_name)),
            Some((122, "ja-JP"))
        );
    }

    #[test]
    fn evaluate_tz_conflicts_catches_us_exit_vs_cn_toolchain_probe() {
        let issues = evaluate_tz_conflicts(
            Some("America/New_York"),
            Some("Eastern Standard Time"),
            "China Standard Time",
            Some("Asia/Shanghai"),
            Some("Asia/Shanghai"),
            Some("Asia/Shanghai"),
            Some("Asia/Shanghai"),
        );
        assert!(issues.iter().any(|r| r.contains("os_win_tz_mismatch")));
        assert!(issues.iter().any(|r| r.contains("hkcu_env_tz_conflict")));
        assert!(issues.iter().any(|r| r.contains("process_env_tz_conflict")));
        assert!(issues.iter().any(|r| r.contains("wsl_tz_conflict")));

        let aligned = evaluate_tz_conflicts(
            Some("America/New_York"),
            Some("Eastern Standard Time"),
            "Eastern Standard Time",
            Some("America/New_York"),
            Some("America/New_York"),
            None,
            Some("America/New_York"),
        );
        assert!(aligned.is_empty());

        // Background mode: skip HKCU check when toolchain override disabled, and skip inherited process TZ.
        let daemon_ok = evaluate_tz_conflicts_for_mode(&TzConflictInput {
            expected_exit_iana: Some("America/New_York"),
            expected_win_tz: Some("Eastern Standard Time"),
            os_win_tz: "Eastern Standard Time",
            os_inferred_iana: Some("America/New_York"),
            hkcu_env_tz: None,
            process_env_tz: Some("Asia/Shanghai"),
            wsl_tz: Some("America/New_York"),
            require_hkcu_tz: false,
            include_process_env: false,
        });
        assert!(daemon_ok.is_empty());

        // Neutral mode detects orphan HKCU TZ divergence against OS TZ.
        let orphan = evaluate_tz_conflicts(
            None,
            None,
            "China Standard Time",
            Some("Asia/Shanghai"),
            Some("America/New_York"),
            None,
            None,
        );
        assert!(orphan.iter().any(|r| r.contains("hkcu_env_tz_mismatch")));
    }

    #[test]
    fn wslenv_list_and_icu_tz_boundaries() {
        assert_eq!(update_wslenv_tz_list("", true), Some("TZ/u".to_owned()));
        assert_eq!(
            update_wslenv_tz_list("BASH_ENV", true),
            Some("BASH_ENV:TZ/u".to_owned())
        );
        assert_eq!(update_wslenv_tz_list("BASH_ENV:TZ/u", true), None);
        assert_eq!(
            update_wslenv_tz_list("BASH_ENV:TZ/u", false),
            Some("BASH_ENV".to_owned())
        );
        assert_eq!(update_wslenv_tz_list("TZ/u", false), Some(String::new()));
        assert_eq!(update_wslenv_tz_list("BASH_ENV", false), None);

        // Verify ICU DLL resolves non-CLDR-table zones cleanly on Windows.
        assert_eq!(resolve_iana_to_windows_tz("").as_deref(), None);
        assert!(resolve_iana_to_windows_tz("Europe/Berlin").is_some());
        assert!(windows_tz_to_iana("China Standard Time").is_some());
        assert_eq!(windows_tz_to_iana(""), None);
    }
}

mod usn_journal {
    use maint_win32::usn_journal::*;
    use std::time::Duration;

    #[test]
    fn usn_head_rejects_invalid_drive_without_panic() {
        assert!(query_ntfs_usn_head("").is_none());
        assert!(query_ntfs_usn_head("invalid").is_none());
        // On host C:, either returns valid head (when elevated) or None (Medium IL).
        let _ = query_ntfs_usn_head("C:");
    }

    #[test]
    fn refs_dir_watcher_reports_file_writes_and_drops_cleanly() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let sub = td.path().join("pkg");
        let _ = std::fs::create_dir_all(&sub);
        let Some(mut watcher) = RefsDirWatcher::start(td.path()) else {
            return;
        };
        let _ = std::fs::write(sub.join("hello.txt"), b"world");
        let mut saw_sub = false;
        for _ in 0..10 {
            let dirty = watcher.poll_dirty_prefixes(16);
            if dirty.iter().any(|p| p.to_ascii_lowercase().contains("pkg")) {
                saw_sub = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(saw_sub);
    }

    #[test]
    fn mft_arena_index_and_batch_dir_stat_work() {
        let mut arena = maint_core::PathTrieArena::with_capacity(8);
        let root_n = arena.push_child(None, "C:");
        let dir_a = arena.push_path_str(Some(root_n), r"Users\dev\cache");
        let dir_b = arena.push_path_str(Some(root_n), r"Windows\Temp");
        let idx = MftArenaIndex {
            drive_root: "C:\\".to_owned(),
            arena,
            entries: vec![
                MftArenaEntry {
                    parent_frn: 10,
                    dir_node: dir_a,
                    name: maint_core::CompactName::from_str_slice("blob.bin"),
                    frn: 101,
                    attributes: 0x20,
                },
                MftArenaEntry {
                    parent_frn: 20,
                    dir_node: dir_b,
                    name: maint_core::CompactName::from_str_slice("tmp.log"),
                    frn: 102,
                    attributes: 0x20,
                },
            ],
        };
        assert_eq!(idx.len(), 2);
        assert_eq!(
            idx.materialize_entry_path(&idx.entries[0]),
            std::path::PathBuf::from(r"C:\Users\dev\cache\blob.bin")
        );
        assert!(idx.dir_has_component(dir_a, |seg| seg.eq_ignore_ascii_case("cache")));
        assert!(!idx.dir_has_component(dir_b, |seg| seg.eq_ignore_ascii_case("cache")));

        assert!(
            idx.matching_dir_nodes(std::path::Path::new(r"C:\"))
                .is_none()
        );
        let sub_match = idx.matching_dir_nodes(std::path::Path::new(r"C:\users\dev"));
        assert!(
            sub_match
                .as_ref()
                .is_some_and(|s| s.contains(&dir_a) && !s.contains(&dir_b))
        );
        let deep_cache_dirs =
            idx.find_paths_by_leaf_names(std::path::Path::new(r"C:\Users\dev"), &["cache"], true);
        assert_eq!(
            deep_cache_dirs,
            vec![std::path::PathBuf::from(r"C:\Users\dev\cache")]
        );
        let deep_files = idx.find_paths_by_leaf_names(
            std::path::Path::new(r"C:\Users\dev"),
            &["blob.bin"],
            false,
        );
        assert_eq!(
            deep_files,
            vec![std::path::PathBuf::from(r"C:\Users\dev\cache\blob.bin")]
        );

        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let sub = td.path().join("batch_sub");
        let _ = std::fs::create_dir_all(&sub);
        let _ = std::fs::write(sub.join("sample.dat"), vec![0x7Au8; 4096]);
        let children = query_dir_children_meta_batch(&sub);
        let meta = children.get("sample.dat");
        assert!(meta.is_some_and(|m| !m.is_dir && m.logical_eof == 4096));

        let mut fs_arena = maint_core::PathTrieArena::with_capacity(4);
        let fs_node = fs_arena.push_path(None, &sub);
        let fs_idx = MftArenaIndex {
            drive_root: "C:\\".to_owned(),
            arena: fs_arena,
            entries: vec![MftArenaEntry {
                parent_frn: 1,
                dir_node: fs_node,
                name: maint_core::CompactName::from_str_slice("sample.dat"),
                frn: 2,
                attributes: 0x20,
            }],
        };
        let batch = stat_mft_parent_dirs_batch(&fs_idx, &[fs_node, fs_node]);
        assert_eq!(batch.len(), 1);
        assert!(
            batch
                .get(&fs_node)
                .and_then(|m| m.get("sample.dat"))
                .is_some_and(|m| m.logical_eof == 4096)
        );
    }

    #[test]
    fn usn_tracker_filters_transient_noise_prefixes() {
        let mut tracker = UsnDirtyTracker::new();
        assert!(!tracker.push_dirty_prefix(
            r"C:\Users\demo\AppData\Local\Microsoft\Edge\User Data\Default\GPUCache".to_owned(),
        ));
        assert!(
            !tracker.push_dirty_prefix(r"C:\Users\demo\AppData\Local\Temp\cargo-tmp".to_owned())
        );
        assert!(tracker.push_dirty_prefix(r"D:\src\Maint\target".to_owned()));
        assert_eq!(tracker.sticky_dirty_prefixes.len(), 1);
        tracker.set_noise_substrings(vec![r"\custom_noise".to_owned()]);
        assert!(!tracker.push_dirty_prefix(r"D:\work\CUSTOM_NOISE\bin".to_owned()));
        assert!(tracker.push_dirty_prefix(r"C:\Users\demo\AppData\Local\Temp\ok".to_owned()));
    }

    #[test]
    fn refs_dir_watcher_extended_detects_new_file_dir() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let sub = td.path().join("watched_sub");
        assert!(std::fs::create_dir_all(&sub).is_ok());
        let Some(mut watcher) = RefsDirWatcher::start(td.path()) else {
            return;
        };
        let target = sub.join("hello.txt");
        assert!(std::fs::write(&target, b"ping").is_ok());
        let mut seen = Vec::new();
        for _ in 0..20 {
            let batch = watcher.poll_dirty_prefixes(16);
            if !batch.is_empty() {
                seen.extend(batch);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        assert!(
            seen.iter()
                .any(|p| p.eq_ignore_ascii_case(&sub.to_string_lossy())),
            "expected dirty prefix {}, got {:?}",
            sub.display(),
            seen
        );
    }
}

mod vhd_compact {
    use maint_win32::vhd_compact::*;

    #[test]
    fn compact_vhdx_native_rejects_non_vhdx_or_missing_safely() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let txt = td.path().join("not_a_disk.txt");
        let _ = std::fs::write(&txt, b"hello");
        assert!(compact_vhdx_native(&txt).is_err());
        let missing = td.path().join("missing.vhdx");
        assert!(compact_vhdx_native(&missing).is_err());
    }
}

mod win_event_log {
    use maint_core::config::WinEventLogCfg;
    use maint_core::logging::LogLevel;
    use maint_win32::win_event_log::*;
    use windows_sys::Win32::System::EventLog::{
        EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE,
    };

    #[test]
    fn disabled_win_event_log_noops_and_type_mapping_matches() {
        let cfg = WinEventLogCfg::default();
        assert!(!cfg.enabled);
        maybe_emit_win_event(&cfg, "unit", "ev", LogLevel::Error, "op-1", "boom");
        assert_eq!(event_log_type(LogLevel::Error), EVENTLOG_ERROR_TYPE);
        assert_eq!(event_log_type(LogLevel::Fatal), EVENTLOG_ERROR_TYPE);
        assert_eq!(event_log_type(LogLevel::Warn), EVENTLOG_WARNING_TYPE);
        assert_eq!(event_log_type(LogLevel::Info), EVENTLOG_INFORMATION_TYPE);
    }
}

#[cfg(feature = "win32-admin-com")]
mod wmi_storage {
    use maint_win32::wmi_storage::*;

    #[test]
    fn wmi_readonly_volume_and_mmagent_queries_execute_safely() {
        let vols = query_volumes_devdrive_info();
        assert!(!vols.is_empty());
        let _mm = query_mmagent_status();
    }

    #[test]
    fn mp_preference_exclusion_sentinel_returns_none_not_fake_zero_or_one() {
        let masked = vec!["N/A: Must be an administrator to view exclusions".to_owned()];
        assert_eq!(parse_mp_preference_exclusion_items(&masked), None);
        assert_eq!(parse_mp_preference_exclusion_items(&[]), Some(0));
        assert_eq!(
            parse_mp_preference_exclusion_items(&[
                r"C:\Maintenance".to_owned(),
                "   ".to_owned(),
                r"R:\cargo-build".to_owned()
            ]),
            Some(2)
        );
    }
}

mod wof {
    use maint_win32::filesystem_ntfs::is_ntfs_or_wof_compressed;
    use maint_win32::wof::*;

    #[test]
    fn compress_file_wof_handles_compressible_file_and_missing_path() {
        let dir = std::env::temp_dir().join(format!("maint_wof_test_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let target = dir.join("compressible.txt");
        let payload = vec![b'A'; 64 * 1024];
        assert!(std::fs::write(&target, payload).is_ok());

        let res = compress_file_wof(&target, WofAlgorithm::Lzx, None);
        assert!(res.is_ok(), "unexpected error: {res:?}");
        if let Some((fs, _flags)) = query_volume_fs_flags_by_handle(&target)
            && fs.eq_ignore_ascii_case("NTFS")
        {
            assert!(res.as_ref().is_ok_and(|o| o.compressed));
            assert!(compressed_file_size(&target) < 64 * 1024);
        }

        let missing = dir.join("does_not_exist.bin");
        assert!(compress_file_wof(&missing, WofAlgorithm::Lzx, None).is_err());
        assert!(should_skip_lzx_file(
            &dir.join("photo.png"),
            128 * 1024,
            0,
            DEFAULT_LZX_MIN_BYTES
        ));
        assert!(should_skip_lzx_file(
            &dir.join("tiny.txt"),
            16 * 1024,
            0,
            DEFAULT_LZX_MIN_BYTES
        ));
        assert!(!should_skip_lzx_file(
            &dir.join("transcript.jsonl"),
            64 * 1024,
            0,
            DEFAULT_LZX_MIN_BYTES
        ));

        let high_ent = dir.join("random_high_entropy.dat");
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut noise = vec![0u8; 70 * 1024];
        for b in &mut noise {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *b = (state & 0xFF) as u8;
        }
        assert!(std::fs::write(&high_ent, noise).is_ok());
        let ent_low = sample_shannon_entropy_windows(&target, 64 * 1024);
        assert!(ent_low.is_some_and(|(h, _)| h < 0.1));
        assert!(should_skip_wof_file_with_entropy(
            &high_ent,
            70 * 1024,
            0,
            DEFAULT_LZX_MIN_BYTES,
            Some(DEFAULT_WOF_ENTROPY_SKIP_THRESHOLD)
        ));
        let _ = query_compact_os_status();

        // Active WAL guard test (zero-byte unlocked WAL does not falsely block; non-empty WAL blocks)
        let db_file = dir.join("active.db");
        let wal_file = dir.join("active.db-wal");
        let shm_file = dir.join("active.db-shm");
        let _ = std::fs::write(&db_file, vec![b'B'; 64 * 1024]);
        let _ = std::fs::write(&wal_file, []);
        let _ = std::fs::write(&shm_file, vec![b'S'; 32]);
        assert!(!sqlite_has_active_sidecar(&db_file));
        let _ = std::fs::write(&wal_file, vec![b'W'; 128]);
        assert!(sqlite_has_active_sidecar(&db_file));
        assert_eq!(
            compress_file_wof(&db_file, WofAlgorithm::Xpress4k, None)
                .ok()
                .map(|o| o.compressed),
            Some(false)
        );
        let _ = std::fs::remove_file(&wal_file);
        let _ = std::fs::remove_file(&shm_file);
        assert!(!sqlite_has_active_sidecar(&db_file));

        // Unachievable `99.9%` threshold triggers measured low-gain auto-reversion on NTFS.
        let revert_f = dir.join("low_gain_revert.txt");
        let _ = std::fs::write(&revert_f, vec![b'R'; 64 * 1024]);
        if let Ok(outcome) = compress_file_wof(&revert_f, WofAlgorithm::Xpress4k, Some(99.9))
            && let Some((fs, _)) = query_volume_fs_flags_by_handle(&revert_f)
            && fs.eq_ignore_ascii_case("NTFS")
        {
            assert!(!outcome.compressed);
            assert!(outcome.reverted_low_gain);
        }

        // Verify 20-byte `FSCTL_GET_EXTERNAL_BACKING` query parity on an LZX-compressed NTFS file.
        if let Some((fs, _)) = query_volume_fs_flags_by_handle(&target)
            && fs.eq_ignore_ascii_case("NTFS")
            && let Ok(out) = compress_file_wof(&target, WofAlgorithm::Lzx, None)
            && out.compressed
        {
            assert_eq!(
                query_wof_backing_state(&target),
                WofBackingState::WofBacked(WofAlgorithm::Lzx)
            );
            assert!(is_ntfs_or_wof_compressed(&target));
        }

        let summary = compress_tree_wof(
            &dir,
            &WofCompressOpts {
                algo: WofAlgorithm::Xpress8k,
                min_bytes: 16 * 1024,
                ..Default::default()
            },
        );
        let _ = summary.files_scanned;

        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod win32_pal_v5_profile {
    use maint_core::AccessTier;
    use maint_win32::{Win32IntegrityLevel, init_win32_pal_ports};

    #[test]
    fn win32_profile_port_binds_windows_ipc_and_integrity_levels() {
        init_win32_pal_ports();
        let profile = maint_core::platform_ports().profile;
        assert!(profile.ipc_mutex_prefix().starts_with(r"Local\Maint"));
        assert!(
            profile
                .ipc_companion_sync_prefix()
                .starts_with(r"Local\Maint")
        );
        assert!(
            profile
                .ipc_user_power_wake_prefix()
                .starts_with(r"Local\Maint")
        );
        assert!(
            profile
                .ipc_user_net_change_prefix()
                .starts_with(r"Local\Maint")
        );
        assert!(
            profile
                .ipc_sys_power_wake_prefix()
                .starts_with(r"Local\Maint")
        );
        assert!(
            profile
                .default_supervisor_mutex()
                .starts_with(r"Global\Maint")
        );
        assert!(
            profile
                .default_user_daemon_mutex()
                .starts_with(r"Local\Maint")
        );
        assert!(profile.default_tz_mutex().starts_with(r"Local\Maint"));
        assert!(
            profile
                .default_user_wake_event()
                .starts_with(r"Local\Maint")
        );
        assert!(
            profile
                .default_user_stop_event()
                .starts_with(r"Local\Maint")
        );
        assert!(
            profile
                .default_user_reload_event()
                .starts_with(r"Local\Maint")
        );
        assert!(
            profile
                .default_sys_wake_event()
                .starts_with(r"Global\Maint")
        );
        assert!(
            profile
                .default_sys_stop_event()
                .starts_with(r"Global\Maint")
        );
        assert!(
            profile
                .default_sys_reload_event()
                .starts_with(r"Global\Maint")
        );
        assert!(
            profile
                .default_sys_mem_rescue_event()
                .starts_with(r"Global\Maint")
        );
        assert!(
            profile
                .default_sys_tz_sync_event()
                .starts_with(r"Global\Maint")
        );
        assert!(!profile.elevated_gpu_cache_paths().is_empty());

        assert_eq!(
            Win32IntegrityLevel::from_access_tier(AccessTier::ReadOnly),
            Win32IntegrityLevel::Medium
        );
        assert_eq!(
            Win32IntegrityLevel::from_access_tier(AccessTier::ReversibleLocal),
            Win32IntegrityLevel::Medium
        );
        assert_eq!(
            Win32IntegrityLevel::from_access_tier(AccessTier::ElevatedSystem),
            Win32IntegrityLevel::High
        );
        assert_eq!(
            Win32IntegrityLevel::from_access_tier(AccessTier::ElevatedBatch),
            Win32IntegrityLevel::High
        );
        assert_eq!(Win32IntegrityLevel::for_daemon(true).as_str(), "High");
        assert_eq!(Win32IntegrityLevel::for_daemon(false).as_str(), "Medium");
        assert_eq!(Win32IntegrityLevel::Medium.sddl_ml_sid(), "ME");
        assert_eq!(Win32IntegrityLevel::High.mandatory_rid(), 0x3000);
    }
}
