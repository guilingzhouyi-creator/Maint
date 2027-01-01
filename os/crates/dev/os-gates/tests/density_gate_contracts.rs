//! Contract tests for the `OS_MODULE_SIZE_V2` bidirectional SLOC + line/column density + ratchet gate.

use os_gates::density::{
    LEGACY_MICRO_FILE_BUDGET, MAX_COMPOSITE_EFF_LOC, MAX_PHYSICAL_LINES, ModuleSizeRatchetReport,
    check_file_density, check_file_density_v2, check_micro_file_ratchet,
    compute_file_density_metrics, has_module_size_reason,
};

#[test]
fn sloc_strips_comments_and_blank_lines_accurately() {
    let src = r#"
//! Module header doc
/// Doc comment
// Regular comment
/* Block comment
   /* Nested block comment */
   still in block comment */

pub fn demo() -> usize {
    let s = "// not a comment; a; b; c;";
    let _c = ';';
    let _arr = [[0u32; 4]; 2];
    s.len() + _arr[0][0] as usize
}
"#;
    let m = compute_file_density_metrics(src);
    assert_eq!(m.effective_sloc, 6);
    assert_eq!(m.multi_stmt_lines, 0);
    let mut v = Vec::new();
    check_file_density("demo.rs", src, &mut v);
    assert!(v.is_empty(), "unexpected violations: {v:?}");
}

#[test]
fn rejects_sloc_physical_line_density_and_column_cramming() {
    // 1. > 800 composite effective LOC rejected without waiver
    let mut over_sloc = String::new();
    for i in 0..=(MAX_COMPOSITE_EFF_LOC) {
        if i % 5 == 0 {
            over_sloc.push('\n');
        }
        over_sloc.push_str("let x = 1;\n");
    }
    let mut v1 = Vec::new();
    check_file_density("over_sloc.rs", &over_sloc, &mut v1);
    assert!(
        v1.iter()
            .any(|g| g.message.contains("composite effective LOC"))
    );

    // 2. > 1200 physical lines rejected without waiver, but allowed up to 1320 with valid reason
    let mut over_phys = String::new();
    for _ in 0..=(MAX_PHYSICAL_LINES) {
        over_phys.push_str("// comment\n");
    }
    let mut v2 = Vec::new();
    check_file_density("over_phys.rs", &over_phys, &mut v2);
    assert!(v2.iter().any(|g| g.message.contains("physical lines")));

    let mut waived_ok = String::from(
        "// MODULE_SIZE_REASON: cohesive domain module spans 10% grace window cleanly\n",
    );
    assert!(has_module_size_reason(&waived_ok));
    for i in 0..640 {
        waived_ok.push_str("// section note\n");
        if i < 610 {
            waived_ok.push_str("let x = 1;\n");
        }
    }
    let mut v2w = Vec::new();
    let mut r_w = ModuleSizeRatchetReport::default();
    check_file_density_v2("waived_ok.rs", &waived_ok, 1000, &mut r_w, &mut v2w);
    assert!(
        v2w.is_empty(),
        "waived 1251P/610E module must pass: {v2w:?}"
    );
    assert_eq!(r_w.in_band_files, 1);

    // 3. > 96% line density on >= 120 physical lines rejected; < 45% padded 700P/300E rejected
    let mut dense = String::new();
    for _ in 0..130 {
        dense.push_str("let x = 1;\n");
    }
    let mut v3 = Vec::new();
    check_file_density("dense.rs", &dense, &mut v3);
    assert!(v3.iter().any(|g| g.message.contains("line density")));

    let mut padded = String::new();
    for _ in 0..420 {
        padded.push_str("// filler comment\n");
    }
    for _ in 0..310 {
        padded.push_str("let x = 1;\n");
    }
    let mut v3_lo = Vec::new();
    let mut r_lo = ModuleSizeRatchetReport::default();
    check_file_density_v2("padded.rs", &padded, 1000, &mut r_lo, &mut v3_lo);
    assert!(
        v3_lo
            .iter()
            .any(|g| g.message.contains("avoid comment/blank padding"))
    );

    // 4. Multi-statement crammed line rejected
    let crammed = "fn f() {\n    let a = 1; let b = 2; let c = 3;\n}\n";
    let mut v4 = Vec::new();
    check_file_density("crammed.rs", crammed, &mut v4);
    assert!(v4.iter().any(|g| g.message.contains("packs >")));

    // 5. Micro-file ratchet is permanently locked at 0 and rejects any regression >= 1
    assert_eq!(LEGACY_MICRO_FILE_BUDGET, 0);
    let mut v5 = Vec::new();
    let over_ratchet = ModuleSizeRatchetReport {
        governed_files: LEGACY_MICRO_FILE_BUDGET + 2,
        exempt_files: 10,
        in_band_files: 1,
        legacy_micro_files: LEGACY_MICRO_FILE_BUDGET + 1,
    };
    check_micro_file_ratchet(&over_ratchet, &mut v5);
    assert!(
        v5.iter()
            .any(|g| g.message.contains("Micro-file ratchet exceeded"))
    );
}
