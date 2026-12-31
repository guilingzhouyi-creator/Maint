//! Contract tests for Wave H4 2-tier `.bss` LZ77 cold history archive (`1,500+` lines),
//! `CommandFoldIndex<64>` (`Ctrl+O` summaries), `|> compact` Token-compact output, and
//! 6-quadrant `prod`/`dev` × `Windowed`/`Standalone` command visibility.

#![forbid(unsafe_code)]

use os_abi::catalog_view::CatalogProjectionView;
use os_abi::color_abi::{ConsoleThemePreset, PAL_FG};
use os_abi::constants::{KERN_CAP_RIGHT_ALL, SVC_TIER_MAX};
use os_abi::display_abi::PackedCell;
use os_abi::fast_status::{
    KernelFastStatusSnapshot, SESSION_FLAG_DESKTOP_ALIVE, SESSION_FLAG_DEV_PROFILE_ACTIVE,
};
use os_abi::idl::{IdlColumnDesc, IdlResultTable};
use os_abi::operation_abi::{DataFreshness, ProcessRealm};
use os_abi::pipe_stage_abi::PipeStageSpec;
use os_abi::pipeline_abi::UserSessionScope;
use os_abi::stream_abi::StreamOriginBadge;
use os_abi::units::ByteFormatStyle;
use os_abi::utf8::str_from_fixed;
use os_console::{
    ColdHistoryArchive, CommandFoldIndex, ConsoleAccessContext, InteractiveConsole,
    compress_lz77_block, compute_predictions, decompress_lz77_block, parse_plan9_pipeline,
};
use os_svc_bus::{IdlSchemaRegistry, project_registry_to_view, register_core_domain_services};

#[test]
fn lz77_codec_compresses_repetitive_and_falls_back_cleanly_on_random_bytes() {
    let rep = b"GATEOS_LOG_ENTRY_0001 status=ok metric=mem_committed value=672KiB\n".repeat(16);
    let mut comp = [0u8; 2048];
    let res = compress_lz77_block(&rep, &mut comp);
    assert!(res.is_some());
    if let Some((clen, is_raw)) = res {
        assert!(!is_raw);
        assert!(clen < rep.len() / 2);
        let mut out = [0u8; 2048];
        let dlen = decompress_lz77_block(&comp[..clen], is_raw, &mut out);
        assert_eq!(dlen, Some(rep.len()));
        assert_eq!(&out[..rep.len()], rep.as_slice());
    }

    let mut noisy = [0u8; 128];
    let mut x = 0x9E37_79B9u32;
    for b in &mut noisy {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        *b = (x & 0xFF) as u8;
    }
    let mut c2 = [0u8; 128];
    let res2 = compress_lz77_block(&noisy, &mut c2);
    assert!(res2.is_some());
    if let Some((clen, is_raw)) = res2 {
        assert!(is_raw);
        let mut out2 = [0u8; 128];
        assert_eq!(
            decompress_lz77_block(&c2[..clen], is_raw, &mut out2),
            Some(noisy.len())
        );
        assert_eq!(&out2[..noisy.len()], &noisy);
    }
}

#[test]
fn cold_history_archive_retains_over_1500_lines_with_lru_decode() {
    let mut archive = ColdHistoryArchive::ZERO;
    for i in 0..1_600u32 {
        let mut rle = [0u8; 32];
        let tag = b"LINE_HIST_";
        rle[0] = PAL_FG;
        rle[1] = 0;
        rle[2] = 10;
        rle[3..13].copy_from_slice(tag);
        rle[12] = b'0' + ((i % 10) as u8);
        archive.push_encoded_rle_line(&rle[..13], 10, 0);
    }
    assert!(archive.sealed_block_count() >= 4);
    assert!(archive.total_lines() >= 1_500);

    let mut row = [PackedCell::SPACE_DEFAULT; 32];
    let first_idx = 0usize;
    let last_idx = archive.total_lines() - 1;
    archive.warm_line(first_idx);
    archive.warm_line(last_idx);
    assert!(archive.decode_line(first_idx, &mut row));
    assert_eq!(row[0].glyph(), u16::from(b'L'));
    assert!(archive.decode_line(last_idx, &mut row));
    assert_eq!(row[0].glyph(), u16::from(b'L'));
}

#[test]
fn command_fold_index_formats_compact_summary_headers() {
    let mut folds = CommandFoldIndex::<64>::ZERO;
    let id1 = folds.begin_command(10, "sys.status");
    folds.finish_latest(42, 0);
    assert_eq!(id1, 1);

    let toggled = folds.toggle_latest_fold(8);
    assert_eq!(toggled, Some((1, true)));
    assert_eq!(folds.folded_count(), 1);

    if let Some(entry) = folds.get_by_id(1) {
        let mut buf = [0u8; 96];
        let n = CommandFoldIndex::<64>::format_summary(entry, &mut buf);
        let s = str_from_fixed(&buf, n);
        assert!(s.contains("[#1 ok 32L] sys.status"));
    }

    let id2 = folds.begin_command(50, "storage.mount --volume-id 9");
    folds.finish_latest(52, 4);
    assert_eq!(id2, 2);
    if let Some(entry) = folds.get_by_id(2) {
        let mut buf = [0u8; 96];
        let n = CommandFoldIndex::<64>::format_summary(entry, &mut buf);
        let s = str_from_fixed(&buf, n);
        assert!(s.contains("[#2 err:4 2L] storage.mount"));
    }
}

#[test]
fn compact_pipe_rendering_and_prod_dev_visibility() {
    let mut reg = IdlSchemaRegistry::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::new();
    assert!(register_core_domain_services(&mut reg).is_ok());
    let mut view = CatalogProjectionView::<{ os_abi::constants::CONSOLE_CATALOG_CAP }>::new();
    assert!(
        project_registry_to_view(&reg, SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, u32::MAX, &mut view) > 0
    );

    let hist = os_console::session::history::ConsoleHistory::<16>::new();
    // Prod mode hides `compositor.stats`; dev mode exposes it.
    let p_prod = compute_predictions(
        "compositor.",
        &view,
        &hist,
        ConsoleAccessContext::session(SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, false, false, false),
    );
    assert_eq!(p_prod.list_count, 0);
    let p_dev = compute_predictions(
        "compositor.",
        &view,
        &hist,
        ConsoleAccessContext::session(SVC_TIER_MAX, KERN_CAP_RIGHT_ALL, false, false, true),
    );
    assert!(p_dev.list_count >= 1);

    // `|> compact` parses cleanly into FormatUnits(Compact).
    let parsed = parse_plan9_pipeline("sys.status |> compact");
    assert!(parsed.is_ok());
    if let Ok(pl) = parsed {
        assert_eq!(
            pl.stages.stages[0],
            PipeStageSpec::FormatUnits {
                style: ByteFormatStyle::Compact
            }
        );
    }

    let scope = UserSessionScope {
        principal_kind: 1,
        max_tier: SVC_TIER_MAX,
        session_id: 1,
        max_rights_mask: KERN_CAP_RIGHT_ALL,
        session_badge: 1,
        ns_epoch: 1,
        max_mem_pages: 512,
        max_concurrent_jobs: 8,
        focus_window_id: 1,
        ..UserSessionScope::empty()
    }
    .seal();
    let mut console = InteractiveConsole::<80, 24, 1920>::new_const();
    assert!(
        console
            .init_in_place_ref(800, 600, ConsoleThemePreset::SlateDark, scope, &view)
            .is_ok()
    );
    console.set_windowed(true);
    let st = KernelFastStatusSnapshot {
        session_flags: SESSION_FLAG_DESKTOP_ALIVE | SESSION_FLAG_DEV_PROFILE_ACTIVE,
        ..KernelFastStatusSnapshot::EMPTY
    };
    console.update_fast_status(1, st);
    assert!(console.dev_profile_active());
    assert!(console.is_windowed());

    for (i, &b) in b"sys.status |> compact\r".iter().enumerate() {
        let _ = console.feed_serial_byte(b, 10 + i as u64);
    }
    let mut tbl = IdlResultTable::new("TEST");
    let _ = tbl.add_column(IdlColumnDesc::new("K", 12));
    let _ = tbl.add_column(IdlColumnDesc::new("V", 12));
    if let Some(mut w) = tbl.begin_row() {
        w.str("mem").u64(42);
    }
    console.render_table_with_provenance(
        &tbl,
        DataFreshness::Live,
        StreamOriginBadge::new(1, ProcessRealm::GovernanceControl, DataFreshness::Live, 0),
    );
    let mut out_text = String::new();
    for r in 0..console.grid.visible_rows() {
        for c in 0..console.grid.visible_cols() {
            if let Some((g, _, _)) = console.grid.cell_at(r, c)
                && g < 128
            {
                out_text.push(g as u8 as char);
            }
        }
        out_text.push('\n');
    }
    assert!(out_text.contains("K V"));
    assert!(out_text.contains("mem 42"));
}
