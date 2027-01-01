# Maint unified task & quality gate runner
set windows-shell := ["pwsh.exe", "-NoLogo", "-NoProfile", "-Command"]

default:
    @just --list

# Check Rust formatting across workspace
fmt:
    cargo fmt --all -- --check

# Run fast workspace + os/ daily Clippy loop
clippy-fast:
    cargo clippy --workspace --locked --all-targets -- -D warnings
    cargo clippy --manifest-path os/Cargo.toml --workspace --locked --all-targets -- -D warnings

# Run full multi-profile zero-panic & documented-unsafe Clippy gate
clippy:
    cargo clippy --workspace --locked --all-targets -- -D warnings
    cargo clippy --locked -p maint-primitives --no-default-features --all-targets -- -D warnings
    cargo clippy --locked -p maint-data-core --no-default-features --all-targets -- -D warnings
    cargo clippy --locked -p maint-core --no-default-features --all-targets -- -D warnings
    cargo clippy --locked -p maint-win32 --no-default-features --all-targets -- -D warnings
    cargo clippy --locked -p maint-sessions --no-default-features --all-targets -- -D warnings
    cargo clippy --locked -p maint-sessions --no-default-features --features sqlite-sessions --all-targets -- -D warnings
    cargo clippy --locked -p maint-observe --no-default-features --features telemetry-digest --all-targets -- -D warnings
    cargo clippy --locked -p maint-bus --no-default-features --all-targets -- -D warnings
    cargo clippy --locked -p maint-remediate --no-default-features --features telemetry-digest --all-targets -- -D warnings
    cargo clippy --locked -p maint-cli --features mimalloc-alloc --all-targets -- -D warnings
    cargo clippy --locked -p maint-prof --all-targets -- -D warnings
    cargo clippy --locked -p maint-dev --features mimalloc-alloc --all-targets -- -D warnings
    cargo clippy --locked -p maintd-user --features mimalloc-alloc --all-targets -- -D warnings
    cargo clippy --locked -p maintd-sys --features mimalloc-alloc --all-targets -- -D warnings

# Enforce strict intra-doc link cleanliness across all crates
doc:
    $env:RUSTDOCFLAGS = '-D warnings'; cargo doc --workspace --no-deps --quiet

# Run full workspace + isolated feature tests (auto-prefers cargo-nextest when installed)
test:
    if (Get-Command cargo-nextest -ErrorAction SilentlyContinue) { cargo nextest run --workspace --no-fail-fast && cargo test --doc --workspace && cargo check -p maint-observe --no-default-features && cargo check -p maint-remediate --no-default-features && cargo nextest run -p maint-sessions --features sqlite-sessions } else { cargo test --workspace --no-fail-fast && cargo test --doc --workspace && cargo check -p maint-observe --no-default-features && cargo check -p maint-remediate --no-default-features && cargo test -p maint-sessions --features sqlite-sessions --quiet }

# Run fast workspace unit/integration loop via cargo-nextest
test-fast:
    if (Get-Command cargo-nextest -ErrorAction SilentlyContinue) { cargo nextest run --workspace } else { cargo test --workspace }

# Enforce compatibility sunset gate, changelog, baseline-lock, SSOT drift, and docs contracts
contracts:
    cargo run -p maint-dev --bin maint-dev -- compat gate --format json
    cargo run -p maint-dev --bin maint-dev -- changelog lint --strict-version --format json
    cargo run -p maint-dev --bin maint-dev -- bench --check-baseline --format json
    cargo run -p maint-dev --bin maint-dev -- docs-verify --setup-dir . --format json
    cargo test -p maint-core --test unit_suite config_plane:: --quiet
    cargo test -p maint-observe --test ssot_drift --quiet
    cargo test -p maint-remediate --test ssot_remediate_drift --quiet
    cargo test -p maint-ops --test unit_suite config:: --quiet

# Validate benchmark gradient invariants and guard against SLA relaxation
bench-check base="origin/main":
    cargo run -p maint-dev --bin maint-dev -- bench --check-baseline --base {{base}} --format json

# Run typos & supply-chain checks when host tools are installed
hygiene:
    if (Get-Command typos -ErrorAction SilentlyContinue) { typos --config typos.toml }
    if (Get-Command cargo-deny -ErrorAction SilentlyContinue) { cargo deny check }

# Compare compatibility layer governance against git base ref
compat-diff base="origin/main":
    cargo run -p maint-dev --bin maint-dev -- compat diff --base {{base}} --format md

# Verify Cargo.toml / workspace dependency isolation, duplicate versions, and unused deps
isolation-audit:
    cargo metadata --format-version 1 --locked --no-deps | Out-Null
    cargo test -p maint-dev compat --quiet
    cargo tree --locked -p maint-primitives --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-core|maint-protocol|maint-data|maint-governance|maint-bus|maint-win32|rusqlite|rayon|regex|flate2|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-primitives leaked dep: $_" }
    cargo tree --locked -p maint-core --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-protocol|maint-data|maint-governance|maint-bus|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-core leaked OS/protocol dep: $_" }
    cargo tree --locked -p maint-data --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-win32|maint-observe|maint-bus|maint-remediate|maint-ops|rusqlite|rayon|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-data leaked dep: $_" }
    cargo tree --locked -p maint-governance --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-win32|maint-observe|maint-bus|maint-remediate|maint-ops|rusqlite|rayon|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-governance leaked dep: $_" }
    cargo tree --locked -p maint-protocol --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-win32|maint-sessions|maint-observe|maint-bus|maint-remediate|maint-ops|rusqlite|rayon|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-protocol default leaked dep: $_" }
    cargo tree --locked -p maint-sessions --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-win32|maint-observe|maint-bus|maint-remediate|maint-ops|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-sessions leaked OS/upward dep: $_" }
    cargo tree --locked -p maint-posix --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(windows|windows-sys|winreg|maint-win32|maint-observe|maint-bus|maint-remediate|maint-ops|rusqlite|rayon|parking_lot|tempfile|chrono) ' | ForEach-Object { throw "maint-posix leaked dep: $_" }
    cargo tree --locked -p maint-observe --no-default-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-bus|maint-remediate|maint-sessions|rusqlite|libsqlite3-sys|zstd|ruzstd|blake3|fastcdc|rayon|flate2|zlib-rs|windows|parking_lot|regex|tempfile|chrono) ' | ForEach-Object { throw "maint-observe(minimal) leaked dep: $_" }
    cargo tree --locked -p maint-bus --no-default-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-remediate|maint-ops|maint-sessions|rusqlite|libsqlite3-sys|zstd|ruzstd|blake3|fastcdc|rayon|flate2|zlib-rs|windows|parking_lot|regex|tempfile|chrono) ' | ForEach-Object { throw "maint-bus(minimal) leaked dep: $_" }
    cargo tree --locked -p maint-remediate --no-default-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-sessions|rusqlite|libsqlite3-sys|zstd|ruzstd|blake3|fastcdc|rayon|flate2|zlib-rs|windows|parking_lot|regex|tempfile|chrono) ' | ForEach-Object { throw "maint-remediate(minimal) leaked dep: $_" }
    cargo tree --locked -p maintd-user --no-default-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-sessions|rusqlite|libsqlite3-sys|zstd|ruzstd|blake3|fastcdc|rayon|flate2|zlib-rs|windows|parking_lot|regex|tempfile|chrono|crossbeam-deque) ' | ForEach-Object { throw "maintd-user(minimal) leaked dep: $_" }
    cargo tree --locked -p maintd-user --features mimalloc-alloc --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-sessions|rusqlite|libsqlite3-sys|zstd|ruzstd|blake3|fastcdc|rayon|flate2|zlib-rs|windows|parking_lot|regex|tempfile|chrono|crossbeam-deque) ' | ForEach-Object { throw "maintd-user leaked dep: $_" }
    cargo tree --locked -p maintd-sys --all-features --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-protocol|maint-observe|maint-remediate|maint-sessions|rusqlite|rayon|zstd|ruzstd|blake3|flate2|zlib-rs|parking_lot|tempfile|chrono|crossbeam-deque) ' | ForEach-Object { throw "maintd-sys leaked dep: $_" }
    cargo tree --locked -p maintd-sys --features mimalloc-alloc --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-protocol|maint-observe|maint-remediate|maint-sessions|rusqlite|rayon|zstd|ruzstd|blake3|regex|flate2|zlib-rs|parking_lot|tempfile|chrono|crossbeam-deque) ' | ForEach-Object { throw "maintd-sys(prod) leaked dep: $_" }
    cargo tree --locked -p maint-ops --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-cli|maint-dev|parking_lot|ruzstd|tempfile|chrono) ' | ForEach-Object { throw "maint-ops leaked dep: $_" }
    cargo tree --locked -p maint-cli --features mimalloc-alloc --edges normal --prefix none --format "{p}" | Select-String -Pattern '^(maint-dev|parking_lot|ruzstd|tempfile|chrono) ' | ForEach-Object { throw "maint-cli leaked dep: $_" }
    if (Get-Command cargo-machete -ErrorAction SilentlyContinue) { cargo machete --skip-target-dir }
    if ((Test-Path sgconfig.yml) -and (Get-Command ast-grep -ErrorAction SilentlyContinue)) { ast-grep scan --error }

# Prebuild maint-dev (release-dev) for instant pre-commit/pre-push hook execution
build-dev:
    cargo build --profile release-dev --locked -p maint-dev --bin maint-dev --features mimalloc-alloc

# Run full preflight gate via maint-dev
preflight:
    cargo run -p maint-dev --bin maint-dev -- git preflight --full --format json

# Build production Release binaries per-package (Windows native allocator for lean size & fast cold start; opt-in mimalloc-alloc preserved)
build-prod:
    cargo build --release --locked -p maint-cli --bin maint
    cargo build --release --locked -p maintd-user --bin maintd-user
    cargo build --release --locked -p maintd-sys --bin maintd-sys

# Build production Release binaries and enforce PE32+ + benches/baseline.json size SLAs
size-gate: build-prod
    $tdir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }; cargo run -p maint-dev --bin maint-dev -- bench --binaries-only --exe-path (Join-Path $tdir 'release\maint.exe')

# Inspect duplicate crate versions in Cargo.lock (root duplicate crates only)
dup-deps:
    cargo tree -d --locked --edges normal --depth 0 --prefix none --format "{p}"

# Inspect .text binary bloat breakdown across all 3 release binaries (via unstripped size-audit profile)
bloat-audit:
    if (Get-Command cargo-bloat -ErrorAction SilentlyContinue) { cargo bloat --profile size-audit --locked -p maint-cli --bin maint --crates -n 20 --message-format json; cargo bloat --profile size-audit --locked -p maintd-user --bin maintd-user --crates -n 15 --message-format json; cargo bloat --profile size-audit --locked -p maintd-sys --bin maintd-sys --crates -n 15 --message-format json } else { Write-Error "cargo-bloat not installed" }

# Run Agent-native normalized JSON hotspot analyzers via maint-dev
hotspot-size:
    cargo run -p maint-dev --bin maint-dev -- hotspot size --full --format json

hotspot-deps:
    cargo run -p maint-dev --bin maint-dev -- hotspot deps --format json

hotspot-alloc args="audit --scope Quick --format json":
    cargo run -p maint-dev --bin maint-dev -- hotspot alloc --format json --run-cli {{args}}

hotspot-cpu trace="trace-chrome.json":
    cargo run -p maint-dev --bin maint-dev -- hotspot cpu --trace {{trace}} --format json

hotspot-timings:
    cargo run -p maint-dev --bin maint-dev -- hotspot timings --run-check --format json

# Run ast-grep structural Rust architecture rules
ast-audit:
    ast-grep scan --error

# Validate GitHub Actions workflows locally (syntax + security + pwsh AST)
workflow-audit:
    actionlint
    zizmor --no-progress .github/workflows/
    $gha = [regex]'(?s)\$\x7b\x7b.*?\x7d\x7d'; $bad = @(); foreach ($wf in Get-ChildItem '.github/workflows/*.yml') { $ls = Get-Content -LiteralPath $wf.FullName; $si = -1; $pw = $false; for ($i = 0; $i -lt $ls.Count; $i++) { $ln = $ls[$i]; $s = $ln.TrimStart(); $ind = $ln.Length - $s.Length; if ($s.StartsWith('- ')) { $si = $ind; $pw = $false } elseif ($si -ge 0 -and $s -ne '' -and $ind -le $si) { $pw = $false }; if ($s -match '^shell:\s*pwsh\b') { $pw = $true } elseif ($pw -and $s -match '^run:\s*[|>]-?\s*$') { $ri = $ind; $blk = New-Object System.Collections.Generic.List[string]; $i++; while ($i -lt $ls.Count -and ($ls[$i].Trim() -eq '' -or ($ls[$i].Length - $ls[$i].TrimStart().Length) -gt $ri)) { $blk.Add($ls[$i]); $i++ }; $min = ($blk | Where-Object { $_.Trim() -ne '' } | ForEach-Object { $_.Length - $_.TrimStart().Length } | Measure-Object -Minimum).Minimum; $code = ($blk | ForEach-Object { if ($_.Length -ge $min) { $_.Substring($min) } else { '' } }) -join "`n"; $e = $null; $t = $null; [void][System.Management.Automation.Language.Parser]::ParseInput($gha.Replace($code, '__GHA__'), [ref]$t, [ref]$e); if ($e) { $bad += "$($wf.Name):$i $($e[0].Message)" }; $i-- } } }; if ($bad.Count -gt 0) { throw ($bad -join "`n") }; Write-Output 'pwsh AST check passed across all workflows'

# Run targeted mutation tests on security/compat core (git diff vs origin/main or full scoped config)
mutants-check base="origin/main":
    cargo mutants --config .config/mutants.toml --in-diff (git diff {{base}} -- . ':!*.md') --baseline skip

# Run Miri UB verification on OS-agnostic pure-Rust property suites (requires nightly + miri; unsets RUSTC_WRAPPER for custom rustc driver)
miri-check:
    #!/usr/bin/env bash
    set -euo pipefail
    export RUSTC_WRAPPER=""
    cargo +nightly miri test -p maint-primitives --test primitives_unit -- --nocapture
    cargo +nightly miri test -p maint-data-core --test data_core_unit -- --nocapture
    cargo +nightly miri test -p maint-testkit --test dst_harness_tests -- --nocapture
    cargo +nightly miri test -p maint-formal-proofs --test formal_properties_dst prop_utc_time_civil_calendar_bijection -- --nocapture
    cargo +nightly miri test -p maint-formal-proofs --test formal_properties_dst prop_prefix_trie_monotonic_and_zero_bypass -- --nocapture
    cargo +nightly miri test -p maint-formal-proofs --test formal_properties_dst dst_lkg_ring_and_atomic_json_200_seeds -- --nocapture
    cargo +nightly miri test -p maint-formal-proofs --test formal_properties_dst prop_governance_never_mints_permit_when_dry_run_or_unapproved -- --nocapture

# Run Kani bounded model checking formal proofs on OS-agnostic kernels (requires kani-verifier on Linux/WSL; unsets RUSTC_WRAPPER for custom rustc driver)
kani-check:
    #!/usr/bin/env bash
    set -euo pipefail
    export RUSTC_WRAPPER=""
    cargo kani -p maint-formal-proofs

# Run Kani bounded model checking formal proofs for Native OS (`os-formal-proofs`, bounded `-j 2` to avoid CBMC OOM)
os-kani harness="" jobs="2":
    #!/usr/bin/env bash
    set -euo pipefail
    export RUSTC_WRAPPER=""
    export PATH="$HOME/.cargo/bin:$PATH"
    if [ -n "{{harness}}" ]; then
        cargo kani --manifest-path os/Cargo.toml -Z stubbing -p os-formal-proofs -j "{{jobs}}" --harness "{{harness}}" --output-format terse
    else
        cargo kani --manifest-path os/Cargo.toml -Z stubbing -p os-formal-proofs -j "{{jobs}}" --output-format terse
    fi

# Run independent Dual-Subject Native OS workspace checks & gates (`os/`)
os-gates:
    cargo run --manifest-path os/Cargo.toml -p os-gates -- check-all
    ast-grep scan --config os/sgconfig.yml --error os

os-check:
    cargo check --manifest-path os/Cargo.toml --target x86_64-unknown-none --no-default-features -p os-abi -p os-tcb -p os-arch-x86_64 -p os-svc-bus -p os-svc-governance -p os-svc-storage -p os-svc-rescue -p os-kernel --lib
    cargo build --manifest-path os/Cargo.toml --target x86_64-unknown-uefi -p os-boot-uefi --bin os-boot-uefi
    cargo test --manifest-path os/Cargo.toml --workspace --exclude os-kernel --exclude os-boot-uefi

os-bench base="HEAD":
    cargo rustc --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-kernel --bin os-kernel -- -C code-model=kernel -C relocation-model=static
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-sysd-bin --bin os-sysd-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-storaged-bin --bin os-storaged-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-logd-bin --bin os-logd-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-compd-bin --bin os-compd-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-devmgrd-bin --bin os-devmgrd-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-fontd-bin --bin os-fontd-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-console-bin --bin os-console-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-desktop-bin --bin os-desktop-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-explorer-bin --bin os-explorer-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-blkdrv-bin --bin os-blkdrv-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-inputdrv-bin --bin os-inputdrv-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-gpudrv-bin --bin os-gpudrv-bin
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal -p os-boot-uefi --bin os-boot-uefi --target x86_64-unknown-uefi
    cargo run --manifest-path os/Cargo.toml --release -p os-bench -- check --baseline benches/baseline.json --base {{base}} --require-binaries

# Build pure Production bare-metal artifacts (strictly strips all `dev-mode` selfcheck/probe code)
os-build-prod:
    cargo rustc --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-kernel --bin os-kernel -- -C code-model=kernel -C relocation-model=static
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-sysd-bin --bin os-sysd-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-storaged-bin --bin os-storaged-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-logd-bin --bin os-logd-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-compd-bin --bin os-compd-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-devmgrd-bin --bin os-devmgrd-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-fontd-bin --bin os-fontd-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-console-bin --bin os-console-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-desktop-bin --bin os-desktop-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-explorer-bin --bin os-explorer-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-blkdrv-bin --bin os-blkdrv-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-inputdrv-bin --bin os-inputdrv-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal --target x86_64-unknown-none -p os-gpudrv-bin --bin os-gpudrv-bin --no-default-features
    cargo build --manifest-path os/Cargo.toml --profile release-baremetal -p os-boot-uefi --bin os-boot-uefi --target x86_64-unknown-uefi

# Run pure-Rust `os-obs` million-scale perf, fault-injection, frame-diff, and flight-recorder tests
os-obs-test:
    cargo test --manifest-path os/Cargo.toml --release -p os-obs -- --nocapture

# Launch live GateOS Desktop GUI (`virtio-vga` 1920x1080 + dual COM1/COM2 GOS1 + QMP; Linux/WSL2)
os-gui res="1920x1080" bootmode="DESKTOP":
    cargo run --manifest-path os/Cargo.toml --release -p os-obs -- gui --res {{res}} --bootmode {{bootmode}}

# Launch live GateOS GUI paired with real-time dual-plane GOS1 TUI monitor & anomaly flight recorder
os-gui-mon res="1920x1080" bootmode="DESKTOP":
    cargo run --manifest-path os/Cargo.toml --release -p os-obs -- gui-mon --res {{res}} --bootmode {{bootmode}}

# Launch live GateOS GUI with TUI monitor + SHA-256 deduplicated frame-stream recorder
os-gui-record res="1920x1080" bootmode="DESKTOP":
    cargo run --manifest-path os/Cargo.toml --release -p os-obs -- gui-record --res {{res}} --bootmode {{bootmode}}

# Run full 21-Mode QEMU/OVMF bare-metal + GOS1 regression suite (sequential)
os-ci ovmf="/usr/share/OVMF/OVMF_CODE_4M.fd":
    OVMF_CODE="{{ovmf}}" cargo run --manifest-path os/Cargo.toml --release -p os-obs -- ci

# Run a single QEMU/OVMF CI mode (`1, 2, 4|5, 6..=21`)
os-ci-mode mode="21" ovmf="/usr/share/OVMF/OVMF_CODE_4M.fd":
    OVMF_CODE="{{ovmf}}" cargo run --manifest-path os/Cargo.toml --release -p os-obs -- ci --mode {{mode}}

# Run full 21-Mode QEMU/OVMF CI in parallel (default 2 workers)
os-ci-parallel workers="2" ovmf="/usr/share/OVMF/OVMF_CODE_4M.fd":
    OVMF_CODE="{{ovmf}}" cargo run --manifest-path os/Cargo.toml --release -p os-obs -- ci --parallel {{workers}}

# AI-Agent one-shot O(1) GOS1 + COM1 bundle audit (semantic exit 0/10/20/30)
os-triage gos1:
    cargo run --manifest-path os/Cargo.toml --release -p os-obs -- audit "{{gos1}}"

# Zone-map indexed GOS1 slice query (`--exec-flow`, `--data-flow`, `--around-seq S:R`, `--by-pid P`)
os-query gos1 *args:
    cargo run --manifest-path os/Cargo.toml --release -p os-obs -- query "{{gos1}}" {{args}}

# Text-first RGB24 PPM frame diff (`bbox`, `changed_px`, `changed_rows`, zero PNG tokens)
os-frame-diff a b *args:
    cargo run --manifest-path os/Cargo.toml --release -p os-obs -- frame-diff "{{a}}" "{{b}}" {{args}}

# Deterministic headless QMP timed replay from `recording.jsonl`
os-replay recording bootmode="DESKTOP":
    cargo run --manifest-path os/Cargo.toml --release -p os-obs -- replay "{{recording}}" --bootmode {{bootmode}}

# Fast iterative os-bench run using ThinLTO release-dev profile (skips bare-metal binary size check)
os-bench-fast base="HEAD":
    cargo run --manifest-path os/Cargo.toml --profile release-dev -p os-bench -- check --baseline benches/baseline.json --base {{base}}

# Build and headless-boot the x86_64 UEFI stage-0 QEMU smoke binary (requires qemu-system-x86_64 + OVMF on Linux/WSL)
qemu-smoke ovmf="/usr/share/OVMF/OVMF_CODE_4M.fd":
    #!/usr/bin/env bash
    set -euo pipefail
    cargo build --manifest-path os/Cargo.toml -p os-arch-x86_64 --example stage0_qemu_smoke --target x86_64-unknown-uefi
    target_dir="$(cargo metadata --manifest-path os/Cargo.toml --no-deps --format-version 1 | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
    efi="${target_dir}/x86_64-unknown-uefi/debug/examples/stage0_qemu_smoke.efi"
    cache_dir="${XDG_CACHE_HOME:-$HOME/.cache}"
    mkdir -p "$cache_dir"
    stage="$(mktemp -d "${cache_dir}/qemu-stage0.XXXXXX")"
    trap 'rm -rf "$stage"' EXIT
    mkdir -p "$stage/EFI/BOOT"
    cp -f "$efi" "$stage/EFI/BOOT/BOOTX64.EFI"
    set +e
    timeout 20 qemu-system-x86_64 -machine q35 -cpu qemu64 -m 256M -nographic -no-reboot \
      -drive "if=pflash,format=raw,readonly=on,file={{ovmf}}" \
      -drive "format=raw,file=fat:rw:${stage}" \
      -device isa-debug-exit,iobase=0xf4,iosize=0x04 -net none
    rc=$?
    test "$rc" -eq 33

# Generate workspace library LLVM source coverage summary
cov-gate:
    cargo llvm-cov --workspace --lib --summary-only

# Run automated diff code review (AST, compat diff, baseline check, optional mutants/coverage)
review base="origin/main":
    cargo run -p maint-dev --bin maint-dev -- review --base {{base}} --format md

# Generate cumulative release & local gate quantitative audit report
stats:
    cargo run -p maint-dev --bin maint-dev -- stats --format md

# Capture Cargo compile timing waterfall report (HTML)
timings:
    cargo check --workspace --locked --timings

# Install repo-local .githooks into core.hooksPath
install-hooks:
    git config --local core.hooksPath .githooks

# Classify diff into local_main (small/low-risk) vs pull_request (large/high-risk)
route base="main" head="HEAD":
    cargo run -p maint-dev --bin maint-dev -- git route --base {{base}} --head {{head}} --format json

# Dry-run or execute atomic local-main squash integration for small low-risk branches
integrate branch msg_file:
    cargo run -p maint-dev --bin maint-dev -- git integrate --from {{branch}} --message-file {{msg_file}} --dry-run --format json

# Check release readiness for workspace Cargo.toml version against origin/main and bilingual CHANGELOG
release-ready:
    cargo run -p maint-dev --bin maint-dev -- release readiness --format json

# Preview standardized annotated release tag creation (add --approve --push via maint-dev directly to publish)
cut-tag:
    cargo run -p maint-dev --bin maint-dev -- release cut-tag --dry-run --format json
