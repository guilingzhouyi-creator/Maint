#requires -Version 7.0
<#
deploy-prod.ps1 - Standardized zero-test, zero-debug production release pipeline
Builds from R:\CODE\pc-maintenance-rs (with zero `testing` features) and deploys via
single-UAC `maint.exe uac-batch` (or direct bootstrap for brand-new target drives
C:\ / D:\ / E:\) using a strict whitelist.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string] $TargetHome = 'C:\Maintenance',
    [string] $SiteOverlayDir = '',
    [string] $GitCommitMsg = '',
    [switch] $IncludeDevMemoryBridge,
    [switch] $OptimizeDevDriveDefender,
    [switch] $RunBench,
    [switch] $SkipTests,
    [switch] $SkipBuild,
    [switch] $DryRun
)

$ErrorActionPreference = 'Stop'
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[Console]::InputEncoding  = $utf8NoBom
[Console]::OutputEncoding = $utf8NoBom
$OutputEncoding           = $utf8NoBom

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    if (-not $SkipTests) {
        Write-Host "[1/5] Running clippy & workspace test gate (testing feature enabled)..."
        & cargo clippy --workspace --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw "cargo clippy failed (exit=$LASTEXITCODE)" }
        & cargo test --workspace --features maint-core/testing
        if ($LASTEXITCODE -ne 0) { throw "cargo test failed (exit=$LASTEXITCODE)" }
    }

    if (-not $SkipBuild) {
        Write-Host "[2/5] Building zero-test release binaries..."
        & cargo build --workspace --release --bins
        if ($LASTEXITCODE -ne 0) { throw "cargo release build failed (exit=$LASTEXITCODE)" }
    }

    $relDir = Join-Path $repoRoot 'target\release'
    $bins = @('maint.exe', 'maintd-user.exe', 'maintd-sys.exe')
    $pdbs = @(Get-ChildItem -LiteralPath $relDir -Filter '*.pdb' -Recurse -ErrorAction SilentlyContinue)
    if ($pdbs.Count -gt 0) {
        throw "Refusing release containing .pdb files: $($pdbs.FullName -join ', ')"
    }
    foreach ($b in $bins) {
        $bp = Join-Path $relDir $b
        if (-not (Test-Path -LiteralPath $bp -PathType Leaf)) {
            throw "Missing release binary: $bp"
        }
        $rawBytes = [System.IO.File]::ReadAllBytes($bp)
        $pe = [BitConverter]::ToInt32($rawBytes, 0x3C)
        $dbgSz = [BitConverter]::ToUInt32($rawBytes, $pe + 24 + 164)
        if ($dbgSz -ne 0) {
            throw "Refusing binary with non-zero PE DebugDirectory: $bp"
        }
    }

    $helpOut = (& (Join-Path $relDir 'maint.exe') --help) | Out-String
    if ($helpOut -match '(?i)self-?test') {
        throw "Refusing release maint.exe exposing self-test route!"
    }

    if ($RunBench) {
        Write-Host "[2.5/5] Running sandboxed benchmark & regression gate..."
        $benchScript = Join-Path $PSScriptRoot 'Invoke-BenchSuite.ps1'
        & $benchScript -Mode Verify -ExePath (Join-Path $relDir 'maint.exe') -SandboxOnly
        if ($LASTEXITCODE -ne 0) { throw "Benchmark regression gate failed (exit=$LASTEXITCODE)" }
    }

    Write-Host "[3/5] Staging whitelist deployment bundle -> $TargetHome ..."
    $stageDir = Join-Path $env:TEMP ('maint_prod_stage_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $stageBin = Join-Path $stageDir 'bin'
    $stageCfg = Join-Path $stageDir 'config'
    $stageDoc = Join-Path $stageDir 'docs'
    $stageLib = Join-Path $stageDir 'lib'
    try {
    New-Item -ItemType Directory -Path $stageBin, $stageCfg, $stageDoc -Force | Out-Null

    $manifestFiles = [ordered]@{}
    foreach ($b in $bins) {
        $srcB = Join-Path $relDir $b
        $dstB = Join-Path $stageBin $b
        Copy-Item -LiteralPath $srcB -Destination $dstB -Force
        $h = (Get-FileHash -LiteralPath $dstB -Algorithm SHA256).Hash.ToLowerInvariant()
        $sz = (Get-Item -LiteralPath $dstB).Length
        $manifestFiles[$b] = [ordered]@{ sha256 = $h; bytes = $sz }
    }

    $gitRev = (& git -C $repoRoot rev-parse --short HEAD 2>$null | Out-String).Trim()
    $manifest = [ordered]@{
        schema    = 2
        builtAt   = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        gitCommit = $(if ($gitRev) { $gitRev } else { 'unknown' })
        toolchain = 'stable-x86_64-pc-windows-gnu'
        zeroTest  = $true
        files     = $manifestFiles
    }
    $manifestPath = Join-Path $stageBin 'maint-build-manifest.json'
    [System.IO.File]::WriteAllText($manifestPath, (($manifest | ConvertTo-Json -Depth 5) + "`n"), $utf8NoBom)

    # Whitelist sync pairs (never include tests/ or *.pdb)
    $syncPairs = [System.Collections.Generic.List[object]]::new()
    foreach ($b in $bins) {
        $syncPairs.Add([ordered]@{ src = (Join-Path $stageBin $b); dst = (Join-Path $TargetHome "bin\$b") })
    }
    $syncPairs.Add([ordered]@{ src = $manifestPath; dst = (Join-Path $TargetHome 'bin\maint-build-manifest.json') })

    # Sync updated contract doc if present in dev repo
    $docSrc = Join-Path $repoRoot 'docs\agent-telemetry-contract.md'
    $targetDocDst = Join-Path $TargetHome 'docs\agent-telemetry-contract.md'
    if (Test-Path -LiteralPath $docSrc -PathType Leaf) {
        Copy-Item -LiteralPath $docSrc -Destination (Join-Path $stageDoc 'agent-telemetry-contract.md') -Force
        $syncPairs.Add([ordered]@{
            src = (Join-Path $stageDoc 'agent-telemetry-contract.md')
            dst = $targetDocDst
        })
    }

    # Optional dev-memory bridge
    $targetHasBridge = Test-Path -LiteralPath (Join-Path $TargetHome 'lib\devmem_bridge.py') -PathType Leaf
    if ($IncludeDevMemoryBridge -or $targetHasBridge) {
        $bridgeSrc = Join-Path $repoRoot 'scripts\optional\devmem_bridge.py'
        if (Test-Path -LiteralPath $bridgeSrc -PathType Leaf) {
            New-Item -ItemType Directory -Path $stageLib -Force | Out-Null
            Copy-Item -LiteralPath $bridgeSrc -Destination (Join-Path $stageLib 'devmem_bridge.py') -Force
            $syncPairs.Add([ordered]@{
                src = (Join-Path $stageLib 'devmem_bridge.py')
                dst = (Join-Path $TargetHome 'lib\devmem_bridge.py')
            })
        }
    }

    # Bootstrap clean SSOT configs if TargetHome is brand new (e.g. D:\Maintenance or E:\Ops)
    $targetPolPath = Join-Path $TargetHome 'config\policy.json'
    if (-not (Test-Path -LiteralPath $targetPolPath -PathType Leaf)) {
        & (Join-Path $stageBin 'maint.exe') --home $stageDir init --discover --quiet
        if ($LASTEXITCODE -ne 0) { throw "Standalone init discovery failed for fresh target $TargetHome" }
        foreach ($cfgName in @('policy.json', 'logging-policy.json', 'governance-matrix.json', 'elevation-registry.json')) {
            $syncPairs.Add([ordered]@{
                src = (Join-Path $stageCfg $cfgName)
                dst = (Join-Path $TargetHome "config\$cfgName")
            })
        }
    }

    # Optional site-local overlays (never invented if absent)
    if ($SiteOverlayDir -and (Test-Path -LiteralPath $SiteOverlayDir -PathType Container)) {
        foreach ($ovName in @('policy.local.json', 'logging-policy.local.json', 'README.md', 'AGENTS.md', 'policy.json', 'logging-policy.json')) {
            $ovSrc = Join-Path $SiteOverlayDir $ovName
            if (Test-Path -LiteralPath $ovSrc -PathType Leaf) {
                $dstRel = if ($ovName -match '\.json$') { "config\$ovName" } else { $ovName }
                $syncPairs.Add([ordered]@{ src = $ovSrc; dst = (Join-Path $TargetHome $dstRel) })
            }
        }
    }

    $targetBinDir = Join-Path $TargetHome 'bin\'
    $staleMaint = @(Get-Process -Name 'maint' -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and $_.Path.StartsWith($targetBinDir, [System.StringComparison]::OrdinalIgnoreCase)
    })
    if ($staleMaint.Count -gt 0) {
        $staleMaint | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    }

    $removeDirs = @()
    if (Test-Path -LiteralPath (Join-Path $TargetHome 'tests') -PathType Container) {
        $removeDirs += 'tests'
    }
    $removeFiles = @()
    foreach ($staleSync in @('bin\maint.old-sync', 'bin\maint.tmp-sync')) {
        if (Test-Path -LiteralPath (Join-Path $TargetHome $staleSync) -PathType Leaf) {
            $removeFiles += $staleSync
        }
    }

    $hasTargetGit = Test-Path -LiteralPath (Join-Path $TargetHome '.git')
    $hasResidentDaemons = [bool](Get-Process -Name 'maintd-sys', 'maintd-user' -ErrorAction SilentlyContinue)
    $stamp = [datetime]::UtcNow.ToString('yyyyMMdd-HHmmss') + 'Z'
    $planPath = Join-Path $env:TEMP "maint_uac_deploy_$stamp.json"
    $gitCommits = @()
    if ($hasTargetGit -and $GitCommitMsg) {
        $gitCommits = @([ordered]@{ repoDir = $TargetHome; message = $GitCommitMsg; addAll = $true })
    }

    $planObj = [ordered]@{
        schema                   = 2
        opId                     = "deploy-$stamp"
        mainDir                  = $TargetHome
        restartDaemons           = $hasResidentDaemons
        optimizeDevDriveDefender = $OptimizeDevDriveDefender.IsPresent
        syncPairs                = @($syncPairs)
        removeFiles              = $removeFiles
        removeDirs               = $removeDirs
        gitCommits               = $gitCommits
    }
    $planJson = ($planObj | ConvertTo-Json -Depth 6) + "`n"

    if ($DryRun) {
        Write-Host "[DRYRUN] Deploy plan ($planPath):"
        Write-Output $planJson
        return
    }

    [System.IO.File]::WriteAllText($planPath, $planJson, $utf8NoBom)
    try {
        Write-Host "[4/5] Executing elevated single-UAC deployment to $TargetHome..."
        $runnerExe = Join-Path $stageBin 'maint.exe'
        & $runnerExe --home $TargetHome uac-batch --plan $planPath --timeout-sec 240
        if ($LASTEXITCODE -ne 0) { throw "uac-batch deployment failed (exit=$LASTEXITCODE)" }
    } finally {
        Remove-Item -LiteralPath $planPath, ($planPath -replace '\.json$', '.done') -Force -ErrorAction SilentlyContinue
    }
    } finally {
        Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    # Trigger one startup sweep on newly replaced maint.exe in case its parent process kept old-sync locked briefly
    & (Join-Path $TargetHome 'bin\maint.exe') --home $TargetHome schema audit | Out-Null

    Write-Host "[5/5] Verifying production deployment..."
    $verifyScript = Join-Path $PSScriptRoot 'Test-ProdDeployment.ps1'
    $verifyArgs = @{ HomeDir = $TargetHome }
    if ($hasResidentDaemons) {
        $verifyArgs.ExpectDaemons = $true
        $verifyArgs.ExpectNetworkProxy = $true
    }
    & $verifyScript @verifyArgs
    if ($LASTEXITCODE -ne 0) { throw "Production deployment verification failed!" }
    Write-Host "DEPLOY_PROD_PASS target=$TargetHome"
} finally {
    Pop-Location
}
