use super::{fixture, part, policy, run};

#[test]
fn ordered_and_mixed_windows_match_independent_full_sort() {
    let tmp = tempfile::tempdir();
    assert!(tmp.is_ok());
    let Ok(tmp) = tmp else { return };
    let root = tmp.path();
    fixture(root);
    let p = policy(root);
    let mut expected = Vec::new();
    // A late smaller score can still beat the weakest retained item.
    // Test the transition both before filling and after wrapping the queue.
    for (start, end) in [(0, 43), (43, 44), (44, 101)] {
        for i in start..end {
            let bytes = match i {
                0..=42 => 30 + i / 3,
                43 => 43,
                _ => 10 + (i * 17) % 50,
            };
            let name = format!("u{i:03}{}", "界".repeat(i % 7));
            part(root, &name, bytes);
            expected.push((bytes as u64, format!("output/profile/parts/{name}")));
        }
        expected.sort_unstable_by(|a, b| b.cmp(a));
        for limit in [1, 2, 5, 8, 17, 43, 100, 500] {
            let Some(page) = run(&p, limit) else { return };
            assert!(page.complete);
            assert_eq!(page.eligible_count, end);
            assert_eq!(page.truncated, end > limit);
            let actual = page
                .items
                .iter()
                .map(|r| (r.logical_bytes, r.path.as_str()));
            let reference = expected
                .iter()
                .take(limit)
                .map(|(n, path)| (*n, path.as_str()));
            assert!(actual.eq(reference), "count={end} limit={limit}");
        }
    }
}
