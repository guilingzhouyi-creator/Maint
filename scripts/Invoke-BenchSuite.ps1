#requires -Version 7.0
<#
Invoke-BenchSuite.ps1 - 3-Layer Zero-Regression Benchmark & SLA Gate for pc-maintenance-rs.
Layer 1: Zero-dependency Rust microbenchmarks (`cargo bench --workspace -- --json`)
Layer 2: Stripped Release PE header + binary size budget + Sandboxed CLI SLA latency checks
Layer 3: Optional read-only host benchmark suite (`-IncludeLiveHostReadOnly`, isolated --out-dir)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [ValidateSet('Verify', 'Record')]
    [string] $Mode = 'Verify',
    [string] $ExePath = '',
    [string] $LiveHomeDir = 'C:\Maintenance',
    [string] $BaselinePath = '',
    [switch] $SandboxOnly,
    [switch] $IncludeLiveHostReadOnly,
    [switch] $SkipMicro,
    [switch] $StrictBaseline,
    [int] $Iterations = 3,
    [string] $OutJson = '',
    [string] $OutMarkdown = ''
)

$ErrorActionPreference = 'Stop'
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[Console]::InputEncoding  = $utf8NoBom
[Console]::OutputEncoding = $utf8NoBom
$OutputEncoding           = $utf8NoBom

$repoRoot = Split-Path -Parent $PSScriptRoot
if (-not $BaselinePath) { $BaselinePath = Join-Path $repoRoot 'benches\baseline.json' }
if (-not $ExePath) { $ExePath = Join-Path $repoRoot 'target\release\maint.exe' }
if ($Iterations -lt 1) { $Iterations = 1 }

if (-not (Test-Path -LiteralPath $BaselinePath -PathType Leaf)) {
    throw "Missing baseline file: $BaselinePath"
}
if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    throw "Missing release maint.exe binary: $ExePath (run 'cargo build --workspace --release --bins' first)"
}

$baseline = Get-Content -LiteralPath $BaselinePath -Raw -Encoding UTF8 | ConvertFrom-Json
$binDir = Split-Path -Parent $ExePath
$rows = [System.Collections.Generic.List[object]]::new()
$failCount = 0
$warnCount = 0

function Get-Median([double[]]$Values) {
    if (-not $Values -or $Values.Count -eq 0) { return 0.0 }
    $sorted = @($Values | Sort-Object)
    $mid = [int][Math]::Floor($sorted.Count / 2)
    if (($sorted.Count % 2) -eq 1) {
        return [double]$sorted[$mid]
    }
    return ([double]$sorted[$mid - 1] + [double]$sorted[$mid]) / 2.0
}

function Add-MetricResult(
    [string]$Layer,
    [string]$Metric,
    [string]$Unit,
    [double]$Current,
    [double]$BaseVal,
    [double]$MaxSla,
    [double]$RegPct,
    [double]$MinDelta
) {
    $deltaPct = if ($BaseVal -gt 0.0) { (($Current - $BaseVal) / $BaseVal) * 100.0 } else { 0.0 }
    $softLimit = if ($BaseVal -gt 0.0) {
        [Math]::Max($BaseVal * (1.0 + ($RegPct / 100.0)), $BaseVal + $MinDelta)
    } else {
        $MaxSla
    }

    $status = 'PASS'
    if ($Current -gt $MaxSla) {
        $status = 'FAIL'
        $script:failCount++
    } elseif ($BaseVal -gt 0.0 -and $Current -gt $softLimit) {
        if ($StrictBaseline) {
            $status = 'FAIL'
            $script:failCount++
        } else {
            $status = 'WARN'
            $script:warnCount++
        }
    }

    $script:rows.Add([ordered]@{
        layer    = $Layer
        metric   = $Metric
        unit     = $Unit
        baseline = [Math]::Round($BaseVal, 2)
        current  = [Math]::Round($Current, 2)
        maxSla   = [Math]::Round($MaxSla, 2)
        deltaPct = [Math]::Round($deltaPct, 1)
        status   = $status
    })
}

function Measure-CommandMedianMs(
    [scriptblock]$Action,
    [int[]]$AllowedExitCodes = @(0),
    [int]$Warmups = 1,
    [int]$Runs = 3
) {
    for ($w = 0; $w -lt $Warmups; $w++) {
        & $Action *> $null
        if ($AllowedExitCodes -notcontains $LASTEXITCODE) {
            throw "Warmup command exited with unexpected code $LASTEXITCODE"
        }
    }
    $samples = [System.Collections.Generic.List[double]]::new()
    for ($i = 0; $i -lt $Runs; $i++) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        & $Action *> $null
        $sw.Stop()
        if ($AllowedExitCodes -notcontains $LASTEXITCODE) {
            throw "Benchmark command exited with unexpected code $LASTEXITCODE"
        }
        $samples.Add($sw.Elapsed.TotalMilliseconds)
    }
    return (Get-Median $samples.ToArray())
}

# --- Layer 1: Binary Size & Zero-Debug PE Gate ---
foreach ($binProp in $baseline.binaries.PSObject.Properties) {
    $binName = $binProp.Name
    $spec = $binProp.Value
    $bp = Join-Path $binDir $binName
    if (-not (Test-Path -LiteralPath $bp -PathType Leaf)) {
        throw "Missing release binary for size check: $bp"
    }
    $rawBytes = [System.IO.File]::ReadAllBytes($bp)
    $pe = [BitConverter]::ToInt32($rawBytes, 0x3C)
    $dbgSz = [BitConverter]::ToUInt32($rawBytes, $pe + 24 + 164)
    if ($dbgSz -ne 0) {
        throw "Refusing binary with non-zero PE DebugDirectory: $bp"
    }
    $sz = [double]$rawBytes.Length
    Add-MetricResult -Layer 'Binary' -Metric $binName -Unit 'B' -Current $sz -BaseVal ([double]$spec.baselineBytes) -MaxSla ([double]$spec.maxBytes) -RegPct 20.0 -MinDelta 524288.0
    if ($Mode -eq 'Record') { $spec.baselineBytes = [long]$sz }
}

# --- Layer 2: Zero-Dependency Rust Microbenchmarks ---
if (-not $SkipMicro) {
    $prevBenchJson = $env:MAINT_BENCH_JSON
    $env:MAINT_BENCH_JSON = '1'
    try {
        $benchLines = & cargo bench --manifest-path (Join-Path $repoRoot 'Cargo.toml') --workspace
        if ($LASTEXITCODE -ne 0) {
            throw "cargo bench --workspace failed (exit=$LASTEXITCODE)"
        }
    } finally {
        if ($null -eq $prevBenchJson) { Remove-Item Env:MAINT_BENCH_JSON -ErrorAction SilentlyContinue }
        else { $env:MAINT_BENCH_JSON = $prevBenchJson }
    }

    $microMap = @{}
    foreach ($ln in $benchLines) {
        $s = [string]$ln
        if ($s.StartsWith('{') -and $s.Contains('"v":1')) {
            try {
                $obj = $s | ConvertFrom-Json
                $microMap[[string]$obj.name] = $obj
            } catch {}
        }
    }

    $microRegPct = [double]$baseline.tolerance.microRegressionPct
    $microMinDelta = [double]$baseline.tolerance.microMinDeltaUs
    foreach ($mp in $baseline.microbenchmarks.PSObject.Properties) {
        $mName = $mp.Name
        $spec = $mp.Value
        if (-not $microMap.ContainsKey($mName)) {
            throw "Microbenchmark missing from cargo bench output: $mName"
        }
        $p50Us = [double]$microMap[$mName].p50Us
        Add-MetricResult -Layer 'Micro' -Metric $mName -Unit 'us' -Current $p50Us -BaseVal ([double]$spec.baselineUs) -MaxSla ([double]$spec.maxUs) -RegPct $microRegPct -MinDelta $microMinDelta
        if ($Mode -eq 'Record') { $spec.baselineUs = [Math]::Round($p50Us, 2) }
    }
}

# --- Layer 3A: Isolated Sandboxed CLI SLA Suite ---
$cliRegPct = [double]$baseline.tolerance.cliRegressionPct
$cliMinDelta = [double]$baseline.tolerance.cliMinDeltaMs
$sandboxRoot = Join-Path $env:TEMP ('maint_bench_sbx_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
try {
    $sbxHome = Join-Path $sandboxRoot 'home'
    $sbxOut = Join-Path $sandboxRoot 'out'
    $sbxInitHome = Join-Path $sandboxRoot 'init_home'
    $sbxMcOut = Join-Path $sandboxRoot 'mc_out'
    New-Item -ItemType Directory -Path $sbxHome, $sbxOut, (Join-Path $sbxMcOut 'reports'), (Join-Path $sbxMcOut 'logs') -Force | Out-Null

    & $ExePath --home $sbxHome --out-dir $sbxOut init --discover --quiet *> $null
    if ($LASTEXITCODE -ne 0) { throw "Sandbox bootstrap init failed (exit=$LASTEXITCODE)" }

    # Seed 3,072 synthetic trend rows for memcache scale benchmark
    $sb = [System.Text.StringBuilder]::new(3072 * 260)
    $t0 = [datetime]::UtcNow.AddHours(-256)
    for ($i = 0; $i -lt 3072; $i++) {
        $ts = $t0.AddMinutes($i * 5).ToString('yyyy-MM-ddTHH:mm:ssZ')
        [void]$sb.Append('{"ts":"').Append($ts).Append('","reason":"scheduled","usedGb":15.4,"freeGb":16.0,"commitPct":38.2,"standbyGb":15.2,"freeZeroGb":1.1,"compMb":180,"pagesInSec":12.5,"copyActive":true,"copyOpsSec":48.0,"copyHitPct":98.4,"copyHitDeltaPct":98.4,"copyBootPct":97.5,"softHitPct":99.1,"regime":"HEALTHY_WARM","top3":["Code#1:820M"]}')
        [void]$sb.Append("`n")
    }
    [System.IO.File]::WriteAllText((Join-Path $sbxMcOut 'reports\runtime-trend.jsonl'), $sb.ToString(), $utf8NoBom)

    $mcpPayload = @(
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
        '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
    )
    $planOutFile = Join-Path $sandboxRoot 'clean-plan.json'

    $sandboxCases = [ordered]@{
        'cli_help' = @{
            allowed = @(0)
            action  = { & $ExePath --help }
        }
        'cli_capabilities_jsonl' = @{
            allowed = @(0)
            action  = { & $ExePath --home $sbxHome --out-dir $sbxOut --format jsonl capabilities }
        }
        'cli_schema_audit' = @{
            allowed = @(0)
            action  = { & $ExePath --format json schema audit }
        }
        'mcp_serve_init_list' = @{
            allowed = @(0)
            action  = { $mcpPayload | & $ExePath --home $sbxHome --out-dir $sbxOut mcp-serve }
        }
        'sandbox_init_discover' = @{
            allowed = @(0)
            action  = {
                if (Test-Path -LiteralPath $sbxInitHome) { Remove-Item -LiteralPath $sbxInitHome -Recurse -Force }
                & $ExePath --home $sbxInitHome --out-dir $sbxOut init --discover --force --quiet
            }
        }
        'sandbox_audit_quick' = @{
            allowed = @(0, 10)
            action  = { & $ExePath --home $sbxHome --out-dir $sbxOut audit --scope Quick --no-wsl --json-only }
        }
        'sandbox_plan_clean' = @{
            allowed = @(0)
            action  = { & $ExePath --home $sbxHome --out-dir $sbxOut plan --target clean --out $planOutFile }
        }
        'sandbox_memcache_3072_report' = @{
            allowed = @(0)
            action  = { & $ExePath --home $sbxHome --out-dir $sbxMcOut report memcache --hours 48 --agent-summary }
        }
    }

    foreach ($cp in $baseline.sandboxCli.PSObject.Properties) {
        $cName = $cp.Name
        $spec = $cp.Value
        $case = $sandboxCases[$cName]
        if ($null -eq $case) { throw "Unknown sandboxCli metric in baseline.json: $cName" }
        $ms = Measure-CommandMedianMs -Action $case.action -AllowedExitCodes $case.allowed -Warmups 1 -Runs $Iterations
        Add-MetricResult -Layer 'SandboxCLI' -Metric $cName -Unit 'ms' -Current $ms -BaseVal ([double]$spec.baselineMs) -MaxSla ([double]$spec.maxMs) -RegPct $cliRegPct -MinDelta $cliMinDelta
        if ($Mode -eq 'Record') { $spec.baselineMs = [Math]::Round($ms, 2) }
    }

    # --- Layer 3B: Optional Read-Only Live Host Suite ---
    if (-not $SandboxOnly -and $IncludeLiveHostReadOnly) {
        if (-not (Test-Path -LiteralPath (Join-Path $LiveHomeDir 'config\policy.json') -PathType Leaf)) {
            throw "LiveHostReadOnly requested but missing $LiveHomeDir\config\policy.json"
        }
        $liveOut = Join-Path $sandboxRoot 'live_out'
        New-Item -ItemType Directory -Path (Join-Path $liveOut 'logs'), (Join-Path $liveOut 'reports'), (Join-Path $liveOut 'state') -Force | Out-Null

        $liveCases = [ordered]@{
            'live_audit_network' = @{
                allowed = @(0, 10)
                action  = { & $ExePath --home $LiveHomeDir --out-dir $liveOut audit --scope Network --no-wsl --agent-summary }
            }
            'live_audit_context' = @{
                allowed = @(0, 10)
                action  = { & $ExePath --home $LiveHomeDir --out-dir $liveOut audit --scope Context --no-wsl --agent-summary }
            }
            'live_audit_security' = @{
                allowed = @(0, 10)
                action  = { & $ExePath --home $LiveHomeDir --out-dir $liveOut audit --scope Security --no-wsl --agent-summary }
            }
            'live_audit_quick_interleaved' = @{
                allowed = @(0, 10)
                action  = { & $ExePath --home $LiveHomeDir --out-dir $liveOut audit --scope Quick --no-wsl --agent-summary }
            }
            'live_autogc_interleaved_dry' = @{
                allowed = @(0)
                action  = { & $ExePath --home $LiveHomeDir --out-dir $liveOut autogc --dry-run --interleaved --skip-context-audit }
            }
            'live_governor_dry' = @{
                allowed = @(0)
                action  = { & $ExePath --home $LiveHomeDir --out-dir $liveOut governor --once --dry-run --skip-wsl }
            }
            'live_context_summary' = @{
                allowed = @(0)
                action  = { & $ExePath --home $LiveHomeDir --out-dir $liveOut context --agent-summary }
            }
        }

        foreach ($lp in $baseline.liveHostReadOnly.PSObject.Properties) {
            $lName = $lp.Name
            $spec = $lp.Value
            $case = $liveCases[$lName]
            if ($null -eq $case) { throw "Unknown liveHostReadOnly metric in baseline.json: $lName" }
            $ms = Measure-CommandMedianMs -Action $case.action -AllowedExitCodes $case.allowed -Warmups 1 -Runs ([Math]::Min($Iterations, 3))
            Add-MetricResult -Layer 'LiveHost' -Metric $lName -Unit 'ms' -Current $ms -BaseVal ([double]$spec.baselineMs) -MaxSla ([double]$spec.maxMs) -RegPct $cliRegPct -MinDelta $cliMinDelta
            if ($Mode -eq 'Record') { $spec.baselineMs = [Math]::Round($ms, 2) }
        }
    }
} finally {
    Remove-Item -LiteralPath $sandboxRoot -Recurse -Force -ErrorAction SilentlyContinue
}

if ($Mode -eq 'Record') {
    $baseline.updatedAtUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    $baseOut = (($baseline | ConvertTo-Json -Depth 6) + "`n") -replace "`r`n", "`n"
    [System.IO.File]::WriteAllText($BaselinePath, $baseOut, $utf8NoBom)
    Write-Host "Recorded updated baselines to $BaselinePath"
}

# Print concise console table
Write-Host ""
Write-Host ("{0,-11} {1,-36} {2,11} {3,11} {4,11} {5,8} {6,-6}" -f 'Layer', 'Metric', 'Baseline', 'Current', 'MaxSLA', 'Delta%', 'Status')
Write-Host ('-' * 100)
foreach ($r in $rows) {
    $bStr = "$($r.baseline)$($r.unit)"
    $cStr = "$($r.current)$($r.unit)"
    $mStr = "$($r.maxSla)$($r.unit)"
    $dStr = if ($r.deltaPct -ge 0) { "+$($r.deltaPct)%" } else { "$($r.deltaPct)%" }
    Write-Host ("{0,-11} {1,-36} {2,11} {3,11} {4,11} {5,8} {6,-6}" -f $r.layer, $r.metric, $bStr, $cStr, $mStr, $dStr, $r.status)
}

if ($OutJson) {
    $reportObj = [ordered]@{
        schema       = 1
        generatedUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        mode         = $Mode
        failCount    = $failCount
        warnCount    = $warnCount
        results      = $rows
    }
    [System.IO.File]::WriteAllText($OutJson, (($reportObj | ConvertTo-Json -Depth 5) + "`n"), $utf8NoBom)
}

if ($OutMarkdown) {
    $md = [System.Collections.Generic.List[string]]::new()
    $md.Add("## `pc-maintenance-rs` Benchmark Report ($Mode)")
    $md.Add("")
    $md.Add("- Generated UTC: $([datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')) | Metrics: $($rows.Count) | Failures: $failCount | Warnings: $warnCount")
    $md.Add("")
    $md.Add("| Layer | Metric | Baseline | Current | Hard SLA | Delta | Status |")
    $md.Add("| :--- | :--- | ---: | ---: | ---: | ---: | :--- |")
    foreach ($r in $rows) {
        $dStr = if ($r.deltaPct -ge 0) { "+$($r.deltaPct)%" } else { "$($r.deltaPct)%" }
        $md.Add("| $($r.layer) | ``$($r.metric)`` | $($r.baseline) $($r.unit) | $($r.current) $($r.unit) | $($r.maxSla) $($r.unit) | $dStr | **$($r.status)** |")
    }
    [System.IO.File]::WriteAllText($OutMarkdown, (($md -join "`n") + "`n"), $utf8NoBom)
}

if ($failCount -gt 0 -and $Mode -eq 'Verify') {
    Write-Error "BENCH_SUITE_FAIL metrics=$($rows.Count) failures=$failCount warnings=$warnCount"
    exit 1
}

Write-Output "BENCH_SUITE_PASS mode=$Mode metrics=$($rows.Count) failures=$failCount warnings=$warnCount"
