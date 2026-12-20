use maint_primitives::{
    BinaryFuse8, BitSet64, BoundRangeF64, BoundRangeU64, BoundedUsize, ChangePointDirection,
    CidrPrefix, CompactName, CusumDetector, DdSketch, DomainSuffixTrie, EwmaTracker,
    EytzingerIndex, GuardedTarget, NonEmptyTrimmed, OptF32, PathStyle, PathTrieArena, PortRangeSet,
    SpscCursorModel, SpscRingCursor, ceil_f64, detect_series_change_points, floor_f64, ln_f64,
    partition_duplicates_by, sqrt_f64,
};
#[cfg(feature = "std")]
use std::path::{Path, PathBuf};

#[test]
fn inline_text_keeps_short_strings_off_heap_and_spills_cleanly() {
    let short = CompactName::from_str_slice("svchost");
    assert!(short.is_inline());
    assert_eq!(short.as_str(), "svchost");
    assert_eq!(std::mem::size_of::<CompactName>(), 24);

    let exact_22 = CompactName::from_str_slice("abcdefghijklmnopqrstuv");
    assert!(exact_22.is_inline());
    assert_eq!(exact_22.len(), 22);

    let long = CompactName::from_str_slice("rust-analyzer-proc-macro-srv.exe");
    assert!(!long.is_inline());
    assert_eq!(long.as_str(), "rust-analyzer-proc-macro-srv.exe");
    assert!(short != long);
}

#[cfg(feature = "std")]
#[test]
fn path_trie_arena_compresses_shared_prefixes_and_reconstructs_exact_paths() {
    let mut arena = PathTrieArena::with_capacity(8);
    let p1 = arena.push_path(None, Path::new(r"D:\src\Maint\Cargo.toml"));
    let p2 = arena.push_path(None, Path::new(r"D:\src\Maint\Cargo.lock"));
    let p3 = arena.push_path(None, Path::new(r"\\?\C:\Windows\System32\cmd.exe"));
    let sym_before = arena.symbol_count();
    let p4 = arena.push_path(None, Path::new(r"D:\src\Maint\Cargo.toml"));
    assert_eq!(p1, p4);
    assert_eq!(arena.symbol_count(), sym_before);
    assert_ne!(p1, p2);
    assert_eq!(
        arena.materialize_pathbuf(p1),
        PathBuf::from(r"D:\src\Maint\Cargo.toml")
    );
    assert_eq!(
        arena.materialize_pathbuf(p2),
        PathBuf::from(r"D:\src\Maint\Cargo.lock")
    );
    assert_eq!(
        arena.materialize_pathbuf(p3),
        PathBuf::from(r"C:\Windows\System32\cmd.exe")
    );
}

#[test]
fn partition_duplicates_drops_singletons_and_typestate_blocks_unchecked() {
    let groups = partition_duplicates_by(vec![10u64, 20, 10, 30, 20, 10], |x| Some(*x));
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0], (10, vec![10, 10, 10]));
    assert_eq!(groups[1], (20, vec![20, 20]));

    let bad = GuardedTarget::new("C:\\Windows").validate_with(|_| Err("protected"));
    assert!(bad.is_err());

    let good = GuardedTarget::new("R:\\tmp\\cache").validate_with(|p| {
        if p.starts_with("R:\\tmp") {
            Ok(())
        } else {
            Err("blocked")
        }
    });
    assert_eq!(good.map(|g| g.into_inner()), Ok("R:\\tmp\\cache"));
}

#[test]
fn path_trie_arena_preserves_posix_and_custom_rustos_scheme_paths() {
    let mut arena = PathTrieArena::with_capacity(8);
    let mut out = String::new();
    let mut scratch = Vec::new();

    let p_posix = arena.push_path_str(None, "/var/lib/maint/state.json");
    arena.materialize_into_with_style(p_posix, PathStyle::POSIX, &mut out, &mut scratch);
    assert_eq!(out, "/var/lib/maint/state.json");
    assert!(maint_primitives::is_ascii_hex_with_len(
        "0123456789abcdefABCDEF0123456789abcdef01",
        40
    ));
    assert!(!maint_primitives::is_ascii_hex_with_len("0123456789", 40));
    assert!(!maint_primitives::is_ascii_hex_with_len(
        "zzzzzzzzzzzzzzzz",
        16
    ));
    assert!(maint_primitives::is_nonzero_ascii_hex_id(
        "0000000000000001",
        16
    ));
    assert!(!maint_primitives::is_nonzero_ascii_hex_id(
        "0000000000000000",
        16
    ));
    assert!(!maint_primitives::is_nonzero_ascii_hex_id(
        "0000000000000001",
        32
    ));

    let p_scheme = arena.push_path_str(None, "sys://maint/ledger/governance.jsonl");
    arena.materialize_into_with_style(
        p_scheme,
        PathStyle::custom_scheme('/', true),
        &mut out,
        &mut scratch,
    );
    assert_eq!(out, "sys://maint/ledger/governance.jsonl");

    let p_win = arena.push_path_str(None, r"C:\Maintenance\config\policy.json");
    arena.materialize_into_with_style(p_win, PathStyle::POSIX, &mut out, &mut scratch);
    assert_eq!(out, r"C:\Maintenance\config\policy.json");

    let p_rel = arena.push_path_str(None, "nested/sub/item.json");
    arena.materialize_into_with_style(p_rel, PathStyle::POSIX, &mut out, &mut scratch);
    assert_eq!(out, "nested/sub/item.json");
    arena.materialize_into_with_style(p_rel, PathStyle::WINDOWS, &mut out, &mut scratch);
    assert_eq!(out, r"nested\sub\item.json");
}

#[test]
fn path_style_for_path_hint_upgrades_windows_syntax_on_posix() {
    assert_eq!(
        PathStyle::for_path_hint("/etc/maint", '/'),
        PathStyle::POSIX
    );
    assert_eq!(
        PathStyle::for_path_hint(r"C:\Windows\System32", '/'),
        PathStyle::WINDOWS
    );
    assert_eq!(
        PathStyle::for_path_hint("c:/windows/system32", '/'),
        PathStyle::WINDOWS
    );
    assert_eq!(
        PathStyle::for_path_hint(r"\\?\c:\program files\app", '/'),
        PathStyle::WINDOWS
    );
    assert_eq!(
        PathStyle::for_path_hint("/etc/maint", '\\'),
        PathStyle::WINDOWS
    );
}

#[test]
fn bounded_primitives_clamp_and_validate_deterministically() {
    type Workers = BoundedUsize<1, 8>;
    assert_eq!(Workers::new_clamped(0).get(), 1);
    assert_eq!(Workers::new_clamped(64).get(), 8);
    assert_eq!(Workers::try_new(4).map(Workers::get), Some(4));
    assert!(Workers::try_new(9).is_none());

    let parsed: Workers = serde_json::from_str("999").unwrap_or(Workers::new_clamped(1));
    assert_eq!(parsed.get(), 8);

    let r_u64 = BoundRangeU64::new(15, 3600, 120);
    assert_eq!(r_u64.resolve(0), 120);
    assert_eq!(r_u64.resolve(3), 15);
    assert_eq!(r_u64.resolve(9999), 3600);

    let r_f64 = BoundRangeF64::new(0.05, 3650.0, 7.0);
    assert_eq!(r_f64.resolve(f64::NAN), 7.0);
    assert_eq!(r_f64.resolve(0.0), 7.0);
    assert_eq!(r_f64.resolve(0.01), 0.05);
    assert_eq!(r_f64.resolve(99_999.0), 3650.0);

    assert!(NonEmptyTrimmed::try_new("   ").is_none());
    assert_eq!(
        NonEmptyTrimmed::try_new("  abc ")
            .as_ref()
            .map(NonEmptyTrimmed::as_str),
        Some("abc")
    );

    assert_eq!(std::mem::size_of::<OptF32>(), 4);
    assert!(OptF32::NONE.is_none());
    assert_eq!(OptF32::from_opt(Some(f64::NAN)), OptF32::NONE);
    assert_eq!(OptF32::from_opt(Some(12.5)).get(), Some(12.5));
    let ser_none = serde_json::to_string(&OptF32::NONE).unwrap_or_default();
    assert_eq!(ser_none, "null");
    let ser_val = serde_json::to_string(&OptF32::from_opt(Some(3.5))).unwrap_or_default();
    let back: OptF32 = serde_json::from_str(&ser_val).unwrap_or_default();
    assert_eq!(back.get(), Some(3.5));
}

#[test]
fn cidr_domain_and_port_matchers_cover_subranges() {
    let cidr_broad = CidrPrefix::parse_host_spec("10.0.0.0/8");
    let cidr_narrow = CidrPrefix::parse_host_spec("10.10.1.5");
    assert!(
        cidr_broad
            .zip(cidr_narrow)
            .is_some_and(|(b, n)| b.contains(&n) && !n.contains(&b))
    );

    let dom_broad = DomainSuffixTrie::from_pb_list("*.example.com");
    let dom_narrow = DomainSuffixTrie::from_pb_list("api.example.com");
    assert!(dom_broad.covers(&dom_narrow));
    assert!(!dom_narrow.covers(&dom_broad));

    let port_broad = PortRangeSet::from_pb_list("8000-8500");
    let port_narrow = PortRangeSet::from_pb_list("8329");
    assert!(port_broad.covers(&port_narrow));
}

#[test]
fn ddsketch_relative_error_stays_within_alpha_across_wide_dynamic_range() {
    let alpha = 0.01;
    let mut sketch = DdSketch::new(alpha);
    let mut raw = Vec::with_capacity(10_000);
    let mut state: u64 = 0x5EED_CAFE_1234_5678;
    for _ in 0..10_000 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let u = ((state >> 11) as f64) / ((1u64 << 53) as f64);
        let val = 10f64.powf(u * 6.0 - 1.0);
        sketch.add(val);
        raw.push(val);
    }
    raw.sort_by(f64::total_cmp);

    for q in [0.50, 0.90, 0.95, 0.99, 0.999] {
        let idx = ((q * (raw.len() - 1) as f64).floor() as usize).min(raw.len() - 1);
        let exact = raw[idx];
        let est = sketch.quantile(q).unwrap_or(0.0);
        let rel_err = (est - exact).abs() / exact.max(1e-12);
        assert!(
            rel_err <= alpha + 1e-6,
            "q={q}: est={est}, exact={exact}, rel_err={rel_err} > alpha={alpha}"
        );
    }
    assert_eq!(sketch.count(), 10_000);
    assert_eq!(sketch.min(), raw.first().copied());
    assert_eq!(sketch.max(), raw.last().copied());
}

#[test]
fn ddsketch_merge_is_exact_and_handles_negatives_zeros_and_non_finite() {
    let mut combined = DdSketch::new(0.01);
    let mut left = DdSketch::new(0.01);
    let mut right = DdSketch::new(0.01);

    for i in -200..=200 {
        let v = f64::from(i) * 0.5;
        combined.add(v);
        if i % 2 == 0 {
            left.add(v);
        } else {
            right.add(v);
        }
    }
    left.add(f64::NAN);
    right.add(f64::INFINITY);
    right.add(f64::NEG_INFINITY);

    assert!(left.merge(&right).is_ok());
    assert_eq!(left.count(), combined.count());
    assert_eq!(left.min(), combined.min());
    assert_eq!(left.max(), combined.max());
    for q in [0.0, 0.1, 0.25, 0.5, 0.75, 0.9, 1.0] {
        let lhs = left.quantile(q).unwrap_or(f64::NAN);
        let rhs = combined.quantile(q).unwrap_or(f64::NAN);
        assert!(
            (lhs - rhs).abs() <= 1e-12,
            "q={q}: left={lhs} vs combined={rhs}"
        );
    }

    let mismatched = DdSketch::new(0.05);
    assert!(left.merge(&mismatched).is_err());
}

#[test]
fn ddsketch_collapsing_respects_max_bins_and_preserves_upper_tail() {
    let mut sketch = DdSketch::with_max_bins(0.01, 64);
    let mut raw = Vec::new();
    for i in 1..=2_000 {
        let v = f64::from(i) * f64::from(i);
        sketch.add(v);
        raw.push(v);
    }
    assert!(sketch.bin_count() <= 64);
    let exact_p99 = raw[1_979];
    let est_p99 = sketch.quantile(0.99).unwrap_or(0.0);
    let rel_err = (est_p99 - exact_p99).abs() / exact_p99;
    assert!(rel_err <= 0.02, "collapsed p99 rel_err={rel_err}");
}

#[test]
fn ewma_tracks_mean_and_ignores_non_finite() {
    let mut ewma = EwmaTracker::new(0.25);
    assert!(ewma.observe(f64::NAN).is_none());
    let first = ewma.observe(10.0);
    assert_eq!(first.map(|s| s.mean), Some(10.0));
    for _ in 0..30 {
        let _ = ewma.observe(20.0);
    }
    assert!((ewma.mean().unwrap_or(0.0) - 20.0).abs() < 0.05);
    assert_eq!(ewma.count(), 31);
}

#[test]
fn cusum_has_zero_false_positives_on_stationary_series_and_detects_step_shifts() {
    let stationary = [
        50.0, 50.4, 49.7, 50.2, 49.9, 50.3, 49.8, 50.1, 50.0, 49.9, 50.2, 49.8,
    ];
    let no_alerts = detect_series_change_points(&stationary, 6, 0.5, 4.0);
    assert!(no_alerts.is_empty());

    let mut upward = vec![50.0, 50.5, 49.5, 50.2, 49.8, 50.1];
    upward.extend([56.0, 57.0, 58.0, 59.0]);
    let up_alerts = detect_series_change_points(&upward, 6, 0.5, 4.0);
    assert!(
        up_alerts
            .iter()
            .any(|a| a.direction == ChangePointDirection::Upward && a.index >= 6)
    );

    let mut downward = vec![80.0, 80.6, 79.4, 80.2, 79.8, 80.1];
    downward.extend([70.0, 69.0, 68.5, 68.0]);
    let down_alerts = detect_series_change_points(&downward, 6, 0.5, 4.0);
    assert!(
        down_alerts
            .iter()
            .any(|a| a.direction == ChangePointDirection::Downward && a.index >= 6)
    );
}

#[test]
fn cusum_ignores_nan_and_inf_without_poisoning_state() {
    let mut d = CusumDetector::with_baseline(10.0, 1.0, 0.5, 4.0);
    assert!(d.observe(f64::NAN).is_none());
    assert!(d.observe(f64::INFINITY).is_none());
    assert_eq!(d.scores(), (0.0, 0.0));
    assert!(d.observe(10.2).is_none());
    let alert = d.observe(18.0);
    assert_eq!(
        alert.map(|a| a.direction),
        Some(ChangePointDirection::Upward)
    );
}

#[test]
fn no_std_math_matches_std_within_1e_13_across_dynamic_range() {
    for x in [
        1e-12,
        1e-6,
        0.1,
        0.5,
        core::f64::consts::FRAC_1_SQRT_2,
        1.0,
        core::f64::consts::SQRT_2,
        core::f64::consts::E,
        10.0,
        1234.5678,
        1e12,
        1e100,
    ] {
        let s_err = (sqrt_f64(x) - x.sqrt()).abs() / x.sqrt().max(1e-30);
        assert!(s_err < 1e-13, "sqrt({x}) rel_err={s_err}");
        let l_err = (ln_f64(x) - x.ln()).abs() / x.ln().abs().max(1.0);
        assert!(l_err < 1e-13, "ln({x}) rel_err={l_err}");
    }
    for x in [-100.7, -1.0, -0.1, 0.0, 0.1, 1.0, 42.999] {
        assert_eq!(floor_f64(x), x.floor());
        assert_eq!(ceil_f64(x), x.ceil());
    }
}

#[test]
fn spsc_ring_cursor_handles_wraparound_and_bounds() {
    let mut model = SpscCursorModel::<4>::from_raw(usize::MAX - 1, usize::MAX - 1);
    assert!(model.is_empty());
    let s0 = model.try_push_slot();
    let s1 = model.try_push_slot();
    let s2 = model.try_push_slot();
    let s3 = model.try_push_slot();
    assert_eq!(
        (s0, s1, s2, s3),
        Some((2, 3, 0, 1))
            .map(|(a, b, c, d)| (Some(a), Some(b), Some(c), Some(d)))
            .unwrap_or((None, None, None, None))
    );
    assert!(model.try_push_slot().is_none());
    assert_eq!(model.len(), 4);
    assert_eq!(model.try_pop_slot(), Some(2));
    assert_eq!(model.len(), 3);

    let cursor = SpscRingCursor::<8>::new();
    assert_eq!(cursor.capacity(), 8);
    assert!(cursor.is_empty());
    let (h, idx) = cursor.try_reserve_push().unwrap_or((0, 99));
    assert_eq!((h, idx), (0, 0));
    cursor.commit_push(h);
    assert_eq!(cursor.len(), 1);
    let (t, ridx) = cursor.try_reserve_pop().unwrap_or((0, 99));
    assert_eq!((t, ridx), (0, 0));
    cursor.commit_pop(t);
    assert!(cursor.is_empty());

    // Rigtorp shadow head/tail caching + wraparound across usize::MAX -> 0 + batch commits.
    let start = usize::MAX.wrapping_sub(2);
    let wrap = SpscRingCursor::<4>::from_raw(start, start);
    let mut cached_tail = start;
    let mut cached_head = start;
    assert_eq!(wrap.try_reserve_pop_cached(&mut cached_head), None);
    let (h0, n0) = wrap
        .try_reserve_push_batch_cached(&mut cached_tail, 6)
        .unwrap_or((0, 0));
    assert_eq!((h0, n0), (start, 4));
    wrap.commit_push_n(h0, n0);
    assert_eq!(wrap.try_reserve_push_cached(&mut cached_tail), None);
    // Consumer reloads head once, then drains all 4 wrapped slots without further Acquire loads.
    for step in 0..4usize {
        let (seq, slot) = wrap
            .try_reserve_pop_cached(&mut cached_head)
            .unwrap_or((0, 99));
        assert_eq!(seq, start.wrapping_add(step));
        assert_eq!(slot, seq & 3);
        wrap.commit_pop(seq);
    }
    assert_eq!(wrap.try_reserve_pop_cached(&mut cached_head), None);
    // Producer reloads fresh tail once and gets another full batch after wraparound.
    let (h1, s1) = wrap
        .try_reserve_push_cached(&mut cached_tail)
        .unwrap_or((0, 99));
    assert_eq!(h1, start.wrapping_add(4));
    assert_eq!(s1, h1 & 3);
    assert_eq!(cached_tail, start.wrapping_add(4));
    wrap.commit_push(h1);
    let (t1, popped) = wrap
        .try_reserve_pop_batch_cached(&mut cached_head, 4)
        .unwrap_or((0, 0));
    assert_eq!((t1, popped), (start.wrapping_add(4), 1));
    wrap.commit_pop_n(t1, popped);
    assert!(wrap.is_empty());
}

#[test]
fn binary_fuse8_zero_false_negatives_low_fpp_and_binary_roundtrip() {
    let empty = BinaryFuse8::build(&[]);
    assert!(
        empty
            .as_ref()
            .is_some_and(|f| !f.contains(42) && f.is_empty())
    );

    let keys: Vec<u64> = (0..10_000u64)
        .map(|i| i.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xA5A5_5A5A)
        .collect();
    let mut with_dups = keys.clone();
    with_dups.extend_from_slice(&keys[..64]);
    let built = BinaryFuse8::build(&with_dups);
    assert!(built.is_some());
    let Some(filter) = built else {
        return;
    };
    for &k in &keys {
        assert!(filter.contains(k), "false negative for key {k}");
    }
    let mut fps = 0usize;
    for probe in 0..20_000u64 {
        let missing = probe.wrapping_mul(0xbf58_476d_1ce4_e5b9).wrapping_add(13);
        if filter.contains(missing) {
            fps += 1;
        }
    }
    assert!(fps < 160, "FPP too high: {fps}/20000");
    assert!(
        filter.heap_bytes() <= keys.len() * 2,
        "unexpectedly large filter: {} bytes",
        filter.heap_bytes()
    );

    let encoded = filter.to_bytes();
    let decoded = BinaryFuse8::from_bytes(&encoded);
    assert_eq!(decoded.as_ref(), Some(&filter));
    assert!(BinaryFuse8::from_bytes(&encoded[..encoded.len() - 1]).is_none());
}

#[test]
fn eytzinger_index_matches_binary_search_and_bitset64_iterates_sparse_ones() {
    let sorted: Vec<u64> = (0..4097u64).map(|i| i * 3 + 7).collect();
    let idx = EytzingerIndex::from_sorted(&sorted);
    assert_eq!(idx.len(), sorted.len());
    for (pos, &val) in sorted.iter().enumerate() {
        assert_eq!(idx.find_orig_index(val), Some(pos));
        assert_eq!(idx.lower_bound_orig_index(val), Some(pos));
        assert_eq!(idx.lower_bound_orig_index(val - 1), Some(pos));
        if pos + 1 < sorted.len() {
            assert_eq!(idx.lower_bound_orig_index(val + 1), Some(pos + 1));
        }
    }
    assert_eq!(idx.find_orig_index(0), None);
    assert_eq!(idx.lower_bound_orig_index(0), Some(0));
    assert_eq!(idx.lower_bound_orig_index(u64::MAX), None);

    let mut bs = BitSet64::with_bits(200);
    for bit in [0, 1, 63, 64, 65, 127, 128, 199] {
        bs.set(bit);
    }
    bs.clear_bit(64);
    let collected: Vec<usize> = bs.iter_ones().collect();
    assert_eq!(collected, vec![0, 1, 63, 65, 127, 128, 199]);
    assert_eq!(bs.count_ones(), 7);
}

#[test]
fn strings_registry_hex_and_bounded_line_behave_safely() {
    use maint_primitives::strings::*;
    let table: &[StaticStrPair] = &[("allow", OUTCOME_ALLOW), ("deny", OUTCOME_DENY)];
    assert_eq!(lookup_static_str(table, "allow"), Some("ALLOW"));
    assert_eq!(lookup_static_str(table, "missing"), None);

    let hex = format_hex_lower_32(&[0xAB; 32]);
    assert_eq!(hex.len(), 64);
    assert!(hex.bytes().all(|b| b == b'a' || b == b'b'));

    let mut line = String::new();
    push_bounded_single_line("line1\r\nline2\0你好世界", &mut line, 16);
    assert!(!line.contains(['\r', '\n', '\0']));
    assert!(line.len() <= 16);

    assert_eq!(HEX_PAIRS[0x00], "00");
    assert_eq!(HEX_PAIRS[0xab], "ab");
    assert_eq!(HEX_PAIRS[0xff], "ff");
    assert_eq!(encode_hex_lower(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");

    assert_eq!(
        serde_json::to_string(&AccessTier::ReversibleLocal)
            .ok()
            .as_deref(),
        Some("\"reversible_local\"")
    );
    assert!("read_only".parse::<AccessTier>().is_ok());
    assert!("T0".parse::<AccessTier>().is_err());
    assert!("S2_MEDIUM".parse::<Severity>().is_err());
    assert_eq!("critical".parse::<Severity>(), Ok(Severity::Critical));
    assert_eq!(
        "explicit_approve".parse::<ApprovalMode>(),
        Ok(ApprovalMode::ExplicitApprove)
    );
    assert!("ByR1".parse::<ApprovalMode>().is_err());
}

#[test]
fn inline_text_hash_matches_borrow_str_for_hashmap_lookup() {
    use maint_primitives::InlineText;
    use std::collections::HashMap;
    use std::hash::{Hash, Hasher};

    let mut map: HashMap<InlineText<16>, u32> = HashMap::new();
    let short = InlineText::<16>::from_str_slice("alpha");
    let long = InlineText::<16>::from_str_slice("a_very_long_segment_name_spilled");
    map.insert(short.clone(), 1);
    map.insert(long, 2);

    assert_eq!(map.get("alpha"), Some(&1));
    assert_eq!(map.get("a_very_long_segment_name_spilled"), Some(&2));
    assert_eq!(map.get("missing"), None);

    let mut h1 = std::collections::hash_map::DefaultHasher::new();
    let mut h2 = std::collections::hash_map::DefaultHasher::new();
    short.hash(&mut h1);
    "alpha".hash(&mut h2);
    assert_eq!(h1.finish(), h2.finish());
}
