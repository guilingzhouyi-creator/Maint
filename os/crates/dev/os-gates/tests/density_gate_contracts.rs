//! Contract tests for the 4-dimensional `OS_MODULE_SIZE` SLOC + line/column density gate.

use os_gates::density::{
    MAX_EFFECTIVE_SLOC, MAX_PHYSICAL_LINES, check_file_density, compute_file_density_metrics,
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
    // 1. > 600 effective SLOC rejected even if physical <= 900
    let mut over_sloc = String::new();
    for i in 0..=(MAX_EFFECTIVE_SLOC) {
        if i % 10 == 0 {
            over_sloc.push('\n');
        }
        over_sloc.push_str("let x = 1;\n");
    }
    let mut v1 = Vec::new();
    check_file_density("over_sloc.rs", &over_sloc, &mut v1);
    assert!(v1.iter().any(|g| g.message.contains("effective SLOC")));

    // 2. > 900 physical lines rejected even if SLOC is small
    let mut over_phys = String::new();
    for _ in 0..=(MAX_PHYSICAL_LINES) {
        over_phys.push_str("// comment\n");
    }
    let mut v2 = Vec::new();
    check_file_density("over_phys.rs", &over_phys, &mut v2);
    assert!(v2.iter().any(|g| g.message.contains("physical lines")));

    // 3. > 95% line density on >= 120 physical lines rejected
    let mut dense = String::new();
    for _ in 0..130 {
        dense.push_str("let x = 1;\n");
    }
    let mut v3 = Vec::new();
    check_file_density("dense.rs", &dense, &mut v3);
    assert!(v3.iter().any(|g| g.message.contains("line density")));

    // 4. Multi-statement crammed line rejected
    let crammed = "fn f() {\n    let a = 1; let b = 2; let c = 3;\n}\n";
    let mut v4 = Vec::new();
    check_file_density("crammed.rs", crammed, &mut v4);
    assert!(v4.iter().any(|g| g.message.contains("packs >")));
}
