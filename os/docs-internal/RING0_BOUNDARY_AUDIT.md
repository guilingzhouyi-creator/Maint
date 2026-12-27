# Ring0 Kernel Boundary Audit & Traceability (v4.0)

> **Historical audit only.** This path is retained for release traceability. Package names such as `os-ring1-services`, counts and test results below belong to the v4 snapshot. For current boundaries use the [workspace guide](../AGENTS.md), [workspace manifest](../Cargo.toml), [gate checks](../crates/dev/os-gates/src/checks.rs) and [subsystem contracts](SUBSYSTEM_CONTRACTS.md). See the [index](README.md) for current owners.

This internal record covers the v4.0 Ring0 boundary transformation. Keep experimental
kernel symbols in the OS workspace. For the later `4030cc32` sample, check the
[subsystem contracts](SUBSYSTEM_CONTRACTS.md) for teardown ordering, DMA revocation
and recovery evidence before carrying older conclusions forward.

## 1. Trust Root & Crate Boundary

The Ring0 TCB consists of `os-abi` and `os-tcb`: both are
`#![no_std]`, `#![forbid(unsafe_code)]`, zero-allocation, zero-panic, and zero-`RefCell`.
`os-wire-proto` is a `#![no_std]` + `alloc` strict protocol layer without
`serde`/`serde_json`/`std`/unsafe. `os-mcp-bridge` is a hosted `std` protocol
adapter with no dependency on the TCB and `#![forbid(unsafe_code)]`. Hardware isolation is
provided only by the audited `crates/arch/os-arch-x86_64` crate, which depends
solely on `os-abi` and documents every unsafe block with a `// SAFETY:` comment.

| Layer | Crate | Allowed Dependencies | Isolation Enforcement |
| :--- | :--- | :--- | :--- |
| ABI / TCB contracts | `crates/kernel/os-abi` | none (core-only) | `no_std`, `forbid(unsafe_code)`, bare-metal target check, AST rules |
| Bare-metal kernel TCB | `crates/kernel/os-tcb` | `os-abi` only | `no_std`, zero alloc (`TrapAlloc`), `forbid(unsafe_code)`, AST rules |
| Ring 1 Native Services & Storage | `crates/ring1/os-ring1-services` | `os-abi` only | `no_std`, zero alloc, `forbid(unsafe_code)`, zero MCP/JSON/TCB normal deps |
| Strict wire protocol | `crates/ring2/os-wire-proto` | `os-abi` only | `no_std + alloc`, no std/serde/serde_json, strict bounded JSON parser |
| Hosted MCP bridge | `crates/ring2/os-mcp-bridge` | `os-abi`, `os-wire-proto` | optional external projection only, no TCB normal dep, `forbid(unsafe_code)` |
| Audited architecture port | `crates/arch/os-arch-x86_64` | `os-abi` only | `publish = false`, `deny(unsafe_op_in_unsafe_fn)`, `deny(clippy::undocumented_unsafe_blocks)` |
| Retired legacy wire crate | removed | none | `no-ring0-wire-in-prod` AST rule and workspace absence |

## 2. Locked Architecture Decisions (D1-D7)

| Decision | Locked Choice | Implementation Evidence |
| :---: | :--- | :--- |
| D1 | Four experimental crates: `abi` / `tcb` / `wire-proto` / `mcp-bridge`; legacy `maint-ring0-wire` removed | `Cargo.toml` workspace members/dependencies; `crates/experimental/` layout; `maint-dev compat gate` |
| D2 | Phase 1/3 freeze `ArchPort` trait, mock tests and `x86_64-unknown-none` checks; audited unsafe arch crate added under D6 | `os-abi/src/arch_port.rs`, `os-tcb/tests/tcb_dst_faults.rs`, `os-arch-x86_64` |
| D3 | Static policy anti-downgrade partial order (`PolicyDelta::{Equal, Tightened}` or denial) | `maint-governance-core/src/profile.rs`, `os-tcb/src/governance/static_policy.rs`, `tcb_dst_faults.rs` |
| D4=B | Agent policy changes are tighten-only; T2 + independent approval required; relaxation rejected before approval | `check_anti_downgrade`, `PolicyState::from_desc`, `governance_mcp_contracts.rs`, `governance/unit_suite.rs` |
| D5 | Neutral `RING0_*` naming only; `RUSTOS_*` aliases removed | `os-abi/src/constants.rs`; AST rule `no-rustos-legacy-identifiers.yml`; repository-wide search |
| D6 | Arch crate at `crates/platform/maint-ring0-arch-*`, audited whitelist in `repo_hygiene`, dedicated unsafe rules | `crates/dev/maint-dev/src/compat/repo_hygiene.rs`, `.ast-grep/rules/no-unsafe-outside-win32.yml`, `no-unaudited-unsafe-in-ring0-arch.yml` |
| D7 | Approval channel physically/logically isolated from Agent MCP transport; proof only from `ApprovalEndpoint`; no auto-approval | `os-tcb/src/governance/approval.rs`, `os-mcp-bridge/src/supervisor_channel.rs`, `zero_pty_boundary_e2e.rs` |

## 3. Defect Closure Matrix (F-01 to F-15)

| Finding | Severity | Closure Evidence | Status |
| :---: | :---: | :--- | :---: |
| F-01 | Critical | `profile.rs` compile rejects `enforce_zero_pty=false`/empty ceilings/missing `AiAgentMcp`; `static_policy.rs` `check_anti_downgrade` + `PolicyState::from_desc`; tests in `maint-governance-core/tests/unit_suite.rs` (`hardening_regressions`) and `tcb_dst_faults.rs` | Closed |
| F-02 | Critical | `approval.rs` CSPRNG nonce health + full binding tuple + per-session quota + `ApprovalEndpointProof`; `wire-proto/src/approval.rs` strict codecs; `bridge_contracts.rs` approval isolation tests | Closed |
| F-03 | Critical | `KernelPermit`/`NumericCapPermit` linear consumption with `Drop` counter and `checked` consumers; `KernelPermitV2::consume_for_execution_checked`; AST `no-unconsumed-governance-permit.yml`; `unit_suite.rs` stale/replay/dry-run regressions | Closed |
| F-04 | Critical | Unified `cspace/{types,cnode,cdt,ops}.rs` with `EpochBitmap` zero-ABA generations and cascade revoke; no bridge-side capability table; `tcb_contracts.rs`, `tcb_dst_faults.rs`, Kani `kani_cspace_*` | Closed |
| F-05 | Critical | TCB identity/flags derived only from kernel input and manifest; `gate.rs` fail-closed minting; `governance_mcp_contracts.rs` spoof/mint-failure negative tests; Kani `kani_permit_linear_consume_epoch_v2` | Closed |
| F-06 | High | Single canonical URI source `abi::uri::CanonicalUriV2`; kernel-computed args hashes/TLV; `wire-proto/src/payload.rs` + `policy_convert.rs`; `wire_proto_contracts.rs` and `fuzz_strict_json_corpus.rs` | Closed |
| F-07 | High | `tcb/namespace.rs` strict `rfork` intersection, mount rewrite target and cap-revocation linkage; `tcb_contracts.rs` namespace tests; Kani `kani_namespace_rfork_attenuation_v2` and plumber/router proof `kani_plumber_dispatch_hop_bounds_v2` | Closed |
| F-08 | High | Four-crate split with TCB zero-alloc (`TrapAlloc` test), external `CapTransferDescV2` slots, strict self-owned JSON codec in `wire-proto`; `repo_hygiene::check_ring0_boundaries` and AST rules | Closed |
| F-09 | High | `wire-proto` JSON-RPC/MCP framing, strict version negotiation, error taxonomy; `bridge` session state machine (`-32002` before init, real `elicitation` advertisement), `bridge_contracts.rs` | Closed |
| F-10 | High | ABI V2 validation (`boot_hw`, `cap_obj`, `shm_ring`, `dma_nvme`), TCB SHM ring/objects, `arch-x86_64` W^X paging/IOMMU fail-closed; `abi_layout_contracts.rs`, `arch_contracts.rs`, `tcb_contracts.rs`, `tcb_dst_faults.rs` | Closed |
| F-11 | Medium | Zero-`RefCell` `AuditRing` with checked sequence and SHA-256 MAC/Merkle chain; bounded `PlumberRouter`; bounded `NamespaceTable`; `tcb_contracts.rs`, Kani `kani_audit_ring_hash_chain_v2` and `kani_plumber_dispatch_hop_bounds_v2` | Closed |
| F-12 | Medium | New Kani TCB shard, governance/wire proofs, DST fault suite, strict JSON fuzz corpus and crate fuzz target; new AST rules; `repo_hygiene` boundary checks; CI/justfile updates | Closed |
| F-13 | Critical | `StaticPolicyDescV2` validation and `PolicyState::from_desc` require explicit `AiAgentMcp` ceiling; missing ceiling fails closed; `governance_mcp_contracts.rs`, `unit_suite.rs` | Closed |
| F-14 | High | Checked epoch/receipt arithmetic (`EpochBitmap`, `AuditRing`, `PolicyState`), `Result`-based boot/init paths, strict decode zero-fill rejection; `abi_layout_contracts.rs`, `wire_proto_contracts.rs`, `tcb_dst_faults.rs` | Closed |
| F-15 | Medium | Strict parse-zero defaults, numeric/string cancellation scan, atomic `FrameBatch` prevalidation, provider conflict and reserved-domain protection, T0 kernel round-trip audit; `bridge_contracts.rs`, `zero_pty_boundary_e2e.rs` | Closed |

## 4. Traceability Matrix (SG / INV / Tests / Kani / DST / Gates)

Kani harnesses live in `crates/dev/maint-formal-proofs/src/{kani_ring0_tcb.rs,kani_gov_wire.rs,kani_dedup_plan9.rs}`.
The local development host does not provide the `kani` binary; CI runs the three shards
via `.github/workflows/formal-and-dst.yml`. All non-Kani evidence below is executed in the
local verification run recorded in Section 6.

| SG | INV | Unit / E2E / DST Evidence | Kani / Static Evidence |
| :--- | :--- | :--- | :--- |
| SG-01 | INV-01 | `maint-governance-core/tests/unit_suite.rs` compile rejection tests; `tcb_dst_faults.rs` `policy_downgrade` cases | `kani_policy_anti_downgrade_partial_order_v2`; `static_policy.rs` validation |
| SG-01 | INV-02 | `unit_suite.rs` tightening/no-op/relaxation tests; `tcb_dst_faults.rs` policy matrix; `zero_pty_boundary_e2e.rs` | `kani_policy_anti_downgrade_partial_order_v2`; `check_anti_downgrade` |
| SG-01 | INV-03 | `tcb_dst_faults.rs` `epoch_overflow_budget_exhaustion_and_policy_downgrade_fail_closed`; `tcb_contracts.rs` permit epoch tests | `kani_permit_linear_consume_epoch_v2`; `kani_audit_ring_hash_chain_v2`; AST `no-unconsumed-governance-permit.yml` |
| SG-05 | INV-04 | `tcb_contracts.rs` governance ceiling tests; `governance_mcp_contracts.rs` missing-ceiling rejection | `static_policy.rs` `PolicyState::from_desc`; `repo_hygiene` candidate checks |
| SG-02 | INV-05 | `tcb_dst_faults.rs` approval expiry/zero-entropy; `governance_mcp_contracts.rs` approval proof/queue tests; `bridge_contracts.rs` channel isolation | `kani_approval_state_machine_binding_v2`; `kani_approval_nonce_health_v2` |
| SG-03 | INV-06 | `maint-governance-core/tests/unit_suite.rs` hardened permit regressions; `tcb_contracts.rs` linear consume checks | `kani_permit_linear_consume_epoch_v2`; `kani_cspace_rights_monotonic_owner_isolation_v2`; AST rules |
| SG-03 | INV-07 | `tcb_contracts.rs` rights attenuation and derivation tests | `kani_cspace_rights_monotonic_owner_isolation_v2`; `cspace/ops.rs` `mint` |
| SG-04 | INV-08 | `tcb_contracts.rs` clunk/revoke/generation tests; `tcb_dst_faults.rs` revoke-in-flight | `kani_cspace_clunk_generation_aba_retirement_u32_max`; `kani_cap_table_revoke_cascade_and_u32_max_zero_aba` |
| SG-04 | INV-09 | `tcb_contracts.rs` CDT cycle/orphan and bounded lookup tests; `zero_alloc_trap.rs` zero-alloc BFS/ops | `tcb_contracts.rs`; `repo_hygiene` `check_ring0_boundaries` |
| SG-07 | INV-10 | `tcb_contracts.rs` untyped conservation tests; `tcb_dst_faults.rs` map/unmap fault paths | `kani_untyped_retype_conservation_v2`; `arch_contracts.rs` |
| SG-05 | INV-11 | `zero_pty_boundary_e2e.rs`; `tcb_contracts.rs` endpoint/reply/external cap slot tests | `kani_endpoint_badge_unforgeable_v2`; `kani_cspace_rights_monotonic_owner_isolation_v2` (owner-domain checks) |
| SG-06 | INV-12 | `os-abi/tests/abi_layout_contracts.rs` URI validation; `wire_proto_contracts.rs`; `fuzz_strict_json_corpus.rs` | `kani_uri_prefix_containment_boundary`; `no_host_arch_import_in_abi` isolation |
| SG-06 | INV-13 | `tcb_contracts.rs` namespace mount/rfork/stat tests; `tcb_dst_faults.rs` | `kani_namespace_rfork_attenuation_v2` |
| SG-03 | INV-14 | `tcb_dst_faults.rs` budget exhaustion; `tcb_contracts.rs` child budget derivation | `kani_budget_charge_checked_add_v2` |
| SG-08 | INV-15 | `zero_alloc_trap.rs` TrapAlloc 0-alloc proof; `abi` / `wire-proto` / `arch` tests; bare-metal checks in CI | `repo_hygiene::check_ring0_boundaries`; AST rules `no-alloc-in-ring0-core`, `no-alloc-in-tcb`, `no-heap-alloc-in-tcb`, `no-std-in-tcb`, `no-std-serdes-in-ring0-wire-proto`, `no-unsafe-in-tcb`, `no-unsafe-outside-win32` |
| SG-08 | INV-16 | `abi_layout_contracts.rs` V2 layout/CRC/digest tests; `wire_proto_contracts.rs` policy conversion | `no-rustos-legacy-identifiers.yml`; `maint-dev compat gate` |
| SG-08 | INV-17 | `tcb_contracts.rs` SHM ring/poison/zeroize tests; `zero_alloc_trap.rs`; `formal_properties_dst.rs` DST smoke | `kani_shm_ring_quarantine_recover_v2` |
| SG-07 | INV-18 | `abi_layout_contracts.rs` boot ABI entropy/PCR/memory graph validation; `tcb_dst_faults.rs` zero-entropy failure | `os-abi` validation helpers; `tcb_dst_faults.rs` |
| SG-09 | INV-19 | `tcb_contracts.rs` audit chain/tamper tests; `tcb_dst_faults.rs`; `governance_mcp_contracts.rs` | `kani_audit_ring_hash_chain_v2`; `no-ring0-wire-in-prod.yml` |
| SG-10 | INV-20 | `wire_proto_contracts.rs`; `fuzz_strict_json_corpus.rs`; `bridge_contracts.rs`; `zero_pty_boundary_e2e.rs`; `fuzz/fuzz_targets/ring0_wire_json.rs` | `kani_mcp_reply_crc_detects_single_bit_flip_v2`; `kani_approval_request_codec_roundtrip_concrete_v2`; `kani_approval_decision_codec_v2`; `kani_jsonrpc_cancel_id_type_isolation`; `kani_bridge_tool_name_and_reserved_domains` |
| SG-07/08 | INV-21 | `os-arch-x86_64/tests/arch_contracts.rs` paging/IOMMU/TLB/entropy tests; `repo_hygiene` arch SAFETY scan | `no-unaudited-unsafe-in-ring0-arch.yml`; `no-unsafe-outside-win32.yml` arch exception; `no-experimental-ring0-in-prod.yml` arch ignore |
| SG-08 | INV-22 | Repository search for legacy identifiers; rename of `custom_platform_e2e.rs`; `maint-dev compat gate` | `no-rustos-legacy-identifiers.yml`; `no-ring0-wire-in-prod.yml`; `changelog lint` |

## 5. Failure Modes & Rollback

- **Weak or failed entropy**: `ArchPort::fill_random` health check rejects zero/all-equal
  output; approval requests and boot paths fail closed with `EntropyUnavailable`.
- **TLB / map fault**: `VSpace::unmap_page` aborts on `tlb_invalidate_range` failure
  (`InternalCorruption`), leaving mapping state untouched for retry.
- **Capability revocation race**: `CapSpace::revoke` retires descendants and bumps slot
  generations; stale `(cap_id, generation)` pairs never resolve (zero ABA).
- **Epoch / sequence overflow**: `EpochBitmap::mark` and `AuditRing::append` use checked
  arithmetic and return `EpochBitmapFull` / `ReceiptSeqOverflow`.
- **Policy downgrade attempt**: `check_anti_downgrade` rejects before any approval flow;
  candidate descriptors must pass structural validation and partial-order checks.
- **Rollback**: each phase is isolated to additive crates or opt-in features. Removing the
  new experimental crates and reverting the workspace member/dependency entries plus the
  `experimental-ring0` feature restores the previous tree without touching production
  runtime behavior; old `maint-ring0-wire` is intentionally not restored because its
  removal was part of the approved boundary change.

## 6. Native Bus V2 Hardening & 4-Column Evidence Matrix (v4.1)

All P0-1 through P0-10 and P1-1 / P1-2 architectural findings from the Ring 0 / Ring 1 / Ring 2
native capability bus and bare-metal audit were closed across `os-abi`,
`os-tcb`, `os-ring1-services`, `os-mcp-bridge`, `os-arch-x86_64`,
and `maint-formal-proofs`:

- **P0-1 / P0-2 / P0-3**: `os-tcb/src/mcp_bus.rs` unified `MF_*` onto `RING0_MANIFEST_*`,
  rejects `RING0_MANIFEST_ALLOW_SUBPROCESSES`, contradictory flags, and duplicate `(domain_id, tool_id)`.
  Distinct `RING0_DOMAIN_*` and `u32` `RING0_OP_*` IDs eliminate silent `u32 -> u16` truncation.
  Preview travels via typed `NativeOpKind::Preview` / `RING0_TLV_TAG_OP_MODE`, never colliding with
  `RING0_MCP_BUS_FLAG_CANCEL`.
- **P0-4 / P0-5 / P0-6**: Opcode-first dispatch routes `RING0_MCP_OP_ELICITATION_RESPOND` through
  184-byte `ElicitationRespondPayloadV2` constant-time full binding verification solely from registered
  `Approver` endpoints; all `0..cap_slots_count` capability slots are validated before gate evaluation;
  reply buffer, audit sequence, and receipt capacity are pre-checked prior to permit/budget consumption;
  `ReceiptTable` supports dropped-reply `QueryReceipt` without re-execution.
- **P0-7 / P0-8 / P0-9 / P0-10**: `VSpace` and `IommuDomain` enforce 3-state release (`Empty`,
  `Mapped`, `UnmappedPendingFlush`); `ShmRingBinding` makes `CLOSED` irreversible; `NamespaceTable::rfork`
  and `on_cap_revoked` preserve `perms == 0` deny-shadows; `ReplyTable` enforces global one-shot reply
  consumption; `EndpointRegistry` and `IsolatedEventQueue` separate callers from approval channels;
  `boot_handoff.rs` adds page-0 clipping memory map normalization, ACPI RSDP/SDT checksums, UEFI
  `ExitBootServices` MapKey retry machine, and ELF W^X checks; `os-arch-x86_64/src/paging.rs`
  fixes 47-bit canonical sign extension (`is_canonical_vaddr` / `is_canonical_range`) and multi-VSpace
  registration while keeping unconfigured VSpaces and IOMMU fail-closed.
- **P1-1 / P1-2**: `MerkleFrontier::root` folds low-to-high matching RFC 6962 for `n = 0..=17`,
  `append_leaf` is atomic on overflow, `AuditRing` tracks `window_anchor_prev_mac` for post-wrap chain
  verification with redacted `Debug`; `ApprovalQueue` reclaims expired/terminal slots after retention
  with monotonic checked IDs and redacted nonces.
- **Ring 1 Native Services & Storage (`os-ring1-services`)**: Independent `#![no_std]`, zero-alloc,
  `#![forbid(unsafe_code)]` crate with zero MCP/JSON normal deps implementing capability-filtered
  `ServiceCatalog`, `ApprovalProxyQueue`, `Ring2Session` local handles, Ring 2 `Typed Command Console`,
  `TypedOpGraph`, asymmetric `R1Single`/`R2Dual` `NativeStoragePool` (power-loss cut-points, writer-epoch
  fencing, disconnect/reconnect delta resync, ZNS vs FDP separation), File/Disk Manager control bus views,
  and read-only legacy FAT projection.

| Verification Dimension | Component Tests | Cross-Layer Tests | Model Proofs | Hardware Verification |
| :--- | :--- | :--- | :--- | :--- |
| ABI v2, Manifest Bits, 184B Approval & Boot Handoff (`os-abi`) | PASS (`abi_validation_contracts`, `abi_layout_contracts`) | PASS (`zero_pty_boundary_e2e`, `native_bus_e2e`) | NOT RUN locally (CI Kani shards; compile checked) | NOT RUN (M1 QEMU/OVMF & M4 bare-metal pending) |
| TCB Native Dispatch, Endpoints, Approval, Ledger, Receipts, VSpace/IOMMU/SHM (`os-tcb`) | PASS (`governance_mcp_contracts`, `tcb_contracts`, `tcb_dst_faults`, `zero_alloc_trap`) | PASS (`native_bus_e2e`, `zero_pty_boundary_e2e`) | NOT RUN locally (4 new Kani harnesses compile-verified in `maint-formal-proofs`; Miri Linux CI not run locally) | NOT RUN (M2 CPL3 hardware paging & M4 pending) |
| Ring 1 Services, Ring 2 Console, DAG & Asymmetric Storage (`os-ring1-services`) | PASS (`storage_and_console_contracts`) | PASS (`native_bus_e2e` Traces 1-4, 8-9 with zero MCP/JSON deps) | N/A (`#![no_std]` bare-metal check PASS) | NOT RUN (M3/M4 physical NVMe/ZNS/FDP pending) |
| Optional MCP Bridge Projection (`os-wire-proto`, `os-mcp-bridge`) | PASS (`wire_proto_contracts`, `fuzz_strict_json_corpus`, `bridge_contracts`) | PASS (`zero_pty_boundary_e2e` Trace 5 differential equivalence) | NOT RUN locally (CI Kani & Linux libFuzzer) | N/A (hosted projection adapter) |
| Arch x86_64 Canonical Paging & Multi-VSpace (`os-arch-x86_64`) | PASS (`arch_contracts`, `x86_64-unknown-none` compile) | N/A (host cannot execute CPL0 `invlpg`/`mov cr3`) | NOT RUN locally | NOT RUN (M1 QEMU/OVMF & M4 bare-metal pending) |
| Repo Hygiene, Isolation & SSOT Gates (`maint-dev`, `maint-observe`, `maint-remediate`) | PASS (`compat gate`, `docs-verify`, `ring0_ast_rules`, `ast-grep scan --error`, `ssot_drift`, `ssot_remediate_drift`, `just contracts`) | PASS (`cargo tree` confirms zero Ring 0/Ring 1 leakage into `maint-cli`, `maintd-user`, `maintd-sys`) | N/A | N/A |

### 6.1 Audit Round 2: Plan Conformance Hardening & Hot-Path Optimization (v4.2)

- **Contract & Security Gaps Closed**:
  - `os-wire-proto/src/transport.rs`: fixed `encode_mcp_bus_request` CRC32C to hash `payload || caps` matching `McpBusHeaderV2::validate_frame`; enforced reply-to-request correlation (`request_id`, `domain_id`) in `invoke_mcp_bus`; added `512 B` upper-bound and `513 B` overflow contract tests.
  - `os-tcb/src/governance/{approval.rs,gate.rs}`: symmetric approval binding now verifies `(budget_ctx_id, budget_ctx_gen)` against the active `BudgetContext`.
  - `os-abi/src/native_bus.rs` & `os-tcb/src/endpoint_ctx.rs`: `NativePrincipalRole::policy_principal_kind()` returns `Option<u8>` (`UserApp` and `Automation` fail closed with `PrincipalDenied` rather than aliasing `DAEMON_USER` or borrowing `KERNEL_SERVICE`).
  - `os-tcb/src/dispatch_native.rs`: mutating `NativeOpKind::Execute` rejects missing `idempotency_key == 0` (`InvalidField`); indeterminate `Suspended` commits record `OperationPhase::Unknown` (`mutated_state() == None`) to block automatic write retries.
  - `os-ring1-services/src/console.rs`: rejects duplicate flags (`DuplicateFlag`) and oversized lines/values (`LineTooLong`, `<= 256 B` / `<= 32 B`); `ConsoleHistory::sync_context` clears history on principal switch or catalog epoch change.
  - `os-mcp-bridge/src/{adapters/mod.rs,router/mod.rs}`: fixed `structuredContent` phase projection so execute hash bytes are never misinterpreted as `OperationPhase`; bound pagination cursors to `(session_badge, view_epoch, list_kind, offset)`.
- **Measured `--release` Performance & Stack/Footprint Improvements** (`perf_footprint_bench`, zero `unsafe`, zero SIMD/FPU, `#![no_std]`):
  - `crc32c_abi` (Slice-by-8): `64 B` `83.6 -> 19.7 ns` (`4.25x`), `512 B` `761.5 -> 191.4 ns` (`3.98x`), `4096 B` `6190.4 -> 1537.4 ns` (`4.03x`).
  - `sha256` (compile-time rolling `[u32; 16]`, `-192 B` stack): `64 B` `416.1 -> 309.9 ns` (`1.34x`), `512 B` `1756.6 -> 1207.7 ns` (`1.45x`); single-block `domain_hash`: `218.6 -> 171.0 ns` (`1.28x`).
  - `CanonicalUriV2`: single-pass `from_raw` (`-512 B` stack) `137.8 -> 86.1 ns` (`1.60x`); `from_canonical_bytes` `174.2 -> 40.8 ns` (`4.27x`).
  - Frame codec & TCB syscall: `parse_frame` `352.6 -> 77.4 ns` (`4.56x`, eliminated 3x redundant header CRC & 2x re-serialization); `encode_reply` `171.3 -> 33.3 ns` (`5.14x`); `KernelPermitV2` `344 -> 120 B` (`-65.1%`); `MerkleFrontier` `1064 -> 1040 B` (`u32` bitmask); `AuditRing::append` `1328.5 -> 997.5 ns` (`1.33x`); `KernelState::invoke` `2951.3 -> 1688.8 ns` (`1.75x`, `-42.8%`); `KernelState::invoke_native` `2290.5 -> 1440.2 ns` (`1.59x`, `-37.1%`); `console::complete_command_prefix` (`-1600 B` stack) `33.4 -> 25.6 ns` (`1.30x`).

### 6.2 Workstreams W1-W6: Data-Structure Optimization, Hardware Safety, Storage Contract First & Formal Gates (v4.3)

- **W1 (Ring 0 TCB Algorithmic Hot Paths)**:
  - `os-tcb/src/cspace/{cdt.rs,cnode.rs,ops.rs}`: replaced O(K * E) flat CDT edge scans and duplicate `[u32; 64]` stack buffers with an seL4-style O(1) intrusive `u16` index-linked tree (`first_child`/`prev_sibling`/`next_sibling`/`parent`) using the caller's output slice as the BFS frontier (-512 B Ring 0 stack); added O(1) `live_count` and `free_hint` to `CNode`. Measured `CapSpace::revoke (32 descendants)`: **`4,576.08 -> 1,085.19 ns/op` (`4.22x`, `-76.3%`)**.
  - `os-tcb/src/governance/static_policy.rs`: added precomputed `ceiling_lut: [u8; 8]` for O(1) `PolicyState::ceiling_for` (`2.64 -> 2.39 ns/op`) and early length pre-filter in `prefix_contains`.
  - `os-tcb/src/namespace.rs`: maintained compacted descending-prefix-length ordering in `NamespaceTable<N>` for first-match early-exit `lookup_raw` and half-range `on_cap_revoked`. Measured `NamespaceTable::lookup (25 mounts)`: **`126.98 -> 9.97 ns/op` (`12.74x`, `-92.1%`)**.
- **W2 (Rigtorp Shadow Head/Tail SPSC & SHM Ring)**:
  - `maint-primitives/src/ring_cursor.rs`: added `from_raw`, `try_reserve_push_cached`, `try_reserve_pop_cached`, `try_reserve_push_batch_cached`, `try_reserve_pop_batch_cached`, `commit_push_n`, and `commit_pop_n` with full `usize::MAX -> 0` wraparound tests.
  - `os-abi/src/{shm_ring.rs,shm_slot.rs}`: activated existing `producer.cached_consumer_seq` and `consumer.cached_producer_seq` (0 B ABI change, `size_of::<ShmRingHeaderV2>() == 192` preserved) via `try_acquire_produce_slot`, `try_acquire_consume_slot`, `try_acquire_produce_batch`, and `try_acquire_consume_batch` (`ShmRingHeaderV2 shadow-batch 64-msg cycle`: `2.10 ns/op`, `30.5x` vs uncached per-msg loop `63.95 ns/op`); split 32 B slot codec into `shm_slot.rs` to stay well under the 450-line module ceiling.
- **W3 (x86_64 Hardware Bug Fixes, SMP TLB Shootdown & Thunderclap IOMMU)**:
  - `os-arch-x86_64/src/paging.rs`: `leaf_pte` now sets `PTE_PCD | PTE_PWT` for `DEVICE`/`UNCACHED` pages and rejects `DEVICE + EXEC`; added `is_user_canonical_vaddr` and `leaf_pte_for_vaddr` so `PTE_USER` is never set on upper-half kernel or MMIO pages; added `invalidate_range_for_active` blocking foreign inactive VSpaces from hijacking the active CPU's `CR3` on `> 2 MiB` shootdowns.
  - `os-arch-x86_64/src/arch.rs`: fixed `ipi_send` bug that emitted INIT IPI (`0x4500`, resetting target CPUs) to pure testable `encode_fixed_ipi_icr` emitting Fixed IPI (`0x40FE`, delivery mode `0b000`, vector `0xFE`); enforced 4 KiB IOVA/frame alignment in `iommu_map`; unsafe count kept at 13 (`<= 16` budget).
  - `os-tcb/src/objects/{vspace.rs,iommu.rs}`: added `active_cpu_mask`/`pending_tlb_cpus`/`ack_tlb_flush` SMP TLB quorum blocking slot reuse until every remote CPU acks; added strict 4 KiB Thunderclap sub-page DMA rejection and immutable PCIe ACS isolation group binding (`bind_acs_group`/`map_with_acs_group`) to `IommuDomain`.
- **W4 (Storage Contract First, Chained Commit Log & CrashMonkey/VOPR DST)**:
  - `os-ring1-services/src/storage_contract.rs`: added `StoragePurpose` (9 purposes) and `StoragePurposeCap` enforcing anti-misclassification (forbids Cache/Scratch/Artifact/Model on `R2Dual` and State/UserData/Ledger/Device on `R1Single`), quota bounds, TTL, and NVMe FDP RUH segregation; wired into `StorageControlBus::file_write_with_purpose_cap`.
  - `os-ring1-services/src/{storage_types.rs,storage_pool.rs,storage_recovery.rs}`: chained `pool_uuid` + `log_slot` + `prev_entry_crc32c` into every CRC32C-sealed `CommitLogEntry` to reject lost writes, misdirected slots, and cross-pool sector swaps during `recover_after_power_loss`; added ZNS open-zone accounting + live-ref-guarded `reset_zns_zone` and trusted-clock `reclaim_expired_r1(Option<u64>)` (reclaims 0 when clock is `None`, never reclaims `R2Dual` or snapshotted objects).
  - `os-ring1-services/tests/storage_crash_vopr_dst.rs`: 200-seed CrashMonkey/VOPR simulation verifying crash recovery idempotency, sector fault rejection, stale-writer fencing, disk offline/reconnect resync, and `R2Dual` preservation.
- **W5 (Formal Verification Expansion, VOPR DST, CI & Fuzz Targets)**:
  - `maint-formal-proofs`: expanded Kani proof suite from 49 to **61** harnesses (+7 in `kani_ring0_tcb.rs`, +5 in new 5th shard `kani_ring1_services.rs`), with explicit `#[kani::unwind(...)]` bounds on all 61/61 harnesses; added `os-tcb/tests/ring0_vopr_dst.rs` (200-seed interleaved TCB state-machine fuzzing).
  - `.github/workflows/formal-and-dst.yml`: added `kani_ring1_services::` 5th Kani shard, expanded Miri coverage to `abi_validation_contracts`, `os-ring1-services`, `arch_contracts`, and `ring0_vopr_dst`, and added `bare-metal-ring0-check` job.
  - `fuzz/`: added `fuzz_ring0_abi_frame` and `fuzz_ring1_console_and_fat` libFuzzer targets (executed on Linux CI; Windows GNU host lacks `libfuzzer-sys` MSVC/clang C++ runtime).
- **W6 (Mechanical Repo Hygiene & Soft-Float Gates)**:
  - Split `os-abi/src/mcp_payload.rs` (449 lines) into `mcp_payload.rs` + `tlv.rs` and `shm_ring.rs` into `shm_ring.rs` + `shm_slot.rs` (every governed Ring 0/1 source file `<= 446` lines).
  - Added `.ast-grep/rules/no-simd-or-float-in-ring0.yml` + pass/fail fixtures in `ring0_ast_rules.rs` and 4 mechanical gates in `maint-dev/src/compat/repo_hygiene.rs` (`RING1_DEV_DEP_LEAK`, `KANI_HARNESS_UNWIND_MISSING` & `KANI_SHARD_UNREGISTERED`, `RING0_ARCH_UNSAFE_BUDGET <= 16`, `RING0_NO_FLOAT_OR_ARCH_INTRINSICS`).

## 7. Prior Baseline Verification Record (v4.0)

Final local verification (repository root, Rust 1.100 toolchain):

- `cargo fmt --all -- --check`: PASS
- `cargo metadata --locked --format-version 1`: PASS
- `cargo test --locked -p os-abi -p os-tcb -p os-wire-proto -p os-mcp-bridge -p maint-governance-core -p maint-governance -p maint-protocol -p maint-dev -p maint-formal-proofs`: PASS
- `cargo test --locked -p os-arch-x86_64` and `cargo test --locked -p maint-protocol --features experimental-ring0`: PASS
- `cargo test --locked -p os-tcb --test zero_alloc_trap`: PASS
- `cargo check --locked --target x86_64-unknown-none --no-default-features -p os-abi -p os-tcb -p os-wire-proto -p os-arch-x86_64`: PASS
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: PASS (zero warnings)
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps`: PASS
- `ast-grep scan --error`: PASS (zero violations), and `maint-dev` test `ring0_ast_rules` proves pass/fail fixtures for all 15 boundary rules
- `maint-dev` gates: `compat gate` ok with 0 violations; `docs-verify` PASS (540 passed, 0 failed); `changelog lint --strict-version` PASS; `bench --check-baseline` PASS
- Kani: local host has no `kani` binary (BLOCKED locally); `.github/workflows/formal-and-dst.yml` runs `kani_primitives_data::`, `kani_gov_wire::`, `kani_dedup_plan9::`, and `kani_ring0_tcb::` shards in CI
- Fuzz target `ring0_wire_json`: source and lockfile updated; local Windows build of `libfuzzer-sys` C++ sanitizer runtime is unavailable, so CI Linux fuzz job covers the compile/build gate
