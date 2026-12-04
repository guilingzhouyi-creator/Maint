# AI Code Review Guidelines for `pc-maintenance-rs`

When reviewing Pull Requests in this repository, prioritize these non-negotiable engineering invariants:

1. **Zero-Panic & Error Handling**: Workspace lints deny `unwrap_used`, `expect_used`, `panic`, `panic_in_result_fn`, `todo`, `unimplemented`, and `unsafe_op_in_unsafe_fn`. Reject new bypass `#[allow(...)]` attributes unless narrowly justified.
2. **Unsafe & Win32 Isolation**: Every `unsafe` block must carry an accurate `// SAFETY:` comment, maintain strict bounds/alignment checks, and live inside `crates/maint-win32/` (keeping `maint-core` OS-agnostic).
3. **Fail-Closed Path & Privilege Boundaries**: Ensure disk/extent mutations still pass `Policy::require_mutation_safelist()` (`PathPrefixTrie`) and elevated operations stay strictly on the static allowlisted `UacPlan` surface.
4. **Neutral Core Defaults**: Reject hardcoded personal drive letters (`R:\`), machine-specific usernames/paths, non-neutral default network flags (`network_profile.enabled = false` in `Policy::default()`), or un-redacted secrets.
5. **SSOT & Bilingual Parity**: Changes to `CON-*` rules must stay 1:1 synced between `crates/maint-analytics/src/audit/rules.rs` and `governance-matrix.json`, and documentation changes should preserve UTF-8 without BOM, zero `file:///` links, and EN/zh-CN parity.
