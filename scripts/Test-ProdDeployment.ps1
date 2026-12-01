#requires -Version 7.0
<#
Test-ProdDeployment.ps1 - Dev-side E2E regression & zero-test/zero-debug audit for a deployed production home (C:\ / D:\ / E:\).
Lives exclusively in R:\CODE\pc-maintenance-rs\scripts\ (never deployed to production).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string] $HomeDir = 'C:\Maintenance',
    [switch] $ExpectDaemons,
    [switch] $ExpectNetworkProxy
)

$ErrorActionPreference = 'Stop'
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[Console]::InputEncoding  = $utf8NoBom
[Console]::OutputEncoding = $utf8NoBom
$OutputEncoding           = $utf8NoBom
$asserts = 0

function Assert-True([bool]$Cond, [string]$Msg) {
    $script:asserts++
    if (-not $Cond) { throw "ASSERT_FAIL (#$script:asserts): $Msg" }
}

function Test-PeZeroDebug([string]$ExePath) {
    $bytes = [System.IO.File]::ReadAllBytes($ExePath)
    $pe = [BitConverter]::ToInt32($bytes, 0x3C)
    Assert-True ($bytes[$pe] -eq 0x50 -and $bytes[$pe + 1] -eq 0x45) "Invalid PE header: $ExePath"
    $magic = [BitConverter]::ToUInt16($bytes, $pe + 24)
    Assert-True ($magic -eq 0x20B) "Expected PE32+ (0x20B) in $ExePath, got 0x$($magic.ToString('X'))"
    $ptrSym = [BitConverter]::ToUInt32($bytes, $pe + 12)
    $numSym = [BitConverter]::ToUInt32($bytes, $pe + 16)
    $dbgRva = [BitConverter]::ToUInt32($bytes, $pe + 24 + 160)
    $dbgSz  = [BitConverter]::ToUInt32($bytes, $pe + 24 + 164)
    Assert-True ($ptrSym -eq 0 -and $numSym -eq 0) "Unexpected COFF symbols in $($ExePath): ptr=$ptrSym num=$numSym"
    Assert-True ($dbgRva -eq 0 -and $dbgSz -eq 0) "Unexpected PE DebugDirectory in $($ExePath): rva=$dbgRva sz=$dbgSz"
}

$maintExe = Join-Path $HomeDir 'bin\maint.exe'
$userExe  = Join-Path $HomeDir 'bin\maintd-user.exe'
$sysExe   = Join-Path $HomeDir 'bin\maintd-sys.exe'
Assert-True (Test-Path -LiteralPath $maintExe -PathType Leaf) "Missing Rust CLI: $maintExe"
Assert-True (Test-Path -LiteralPath $userExe -PathType Leaf)  "Missing Rust User Daemon: $userExe"
Assert-True (Test-Path -LiteralPath $sysExe -PathType Leaf)   "Missing Rust Sys Daemon: $sysExe"

# 1. Production tree hygiene: zero tests/, zero *.pdb, zero *.old-sync / *.tmp-sync
Assert-True (-not (Test-Path -LiteralPath (Join-Path $HomeDir 'tests'))) "Production home must NOT contain tests\\ directory: $HomeDir\tests"
$pdbs = @(Get-ChildItem -LiteralPath $HomeDir -Recurse -Filter '*.pdb' -File -ErrorAction SilentlyContinue)
Assert-True ($pdbs.Count -eq 0) "Production home must contain zero .pdb files, found: $($pdbs.FullName -join ', ')"
$leftoverSync = @(Get-ChildItem -LiteralPath (Join-Path $HomeDir 'bin') -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\.(old|tmp)-sync$' })
Assert-True ($leftoverSync.Count -eq 0) "Residual sync artifacts in $($HomeDir)\bin: $($leftoverSync.Name -join ', ')"

# 2. PE DebugDirectory & CLI zero-test surface verification
foreach ($bin in @($maintExe, $userExe, $sysExe)) { Test-PeZeroDebug $bin }

$helpText = (& $maintExe --help) | Out-String
Assert-True ($LASTEXITCODE -eq 0 -and ($helpText -notmatch '(?i)self-?test')) "Production maint --help leaked self-test command"
$dohHelpText = (& $maintExe doh --help) | Out-String
Assert-True ($LASTEXITCODE -eq 0 -and ($dohHelpText -notmatch '(?i)self-?test')) "Production maint doh --help leaked selftest command"
$usrHelpText = (& $userExe --help) | Out-String
Assert-True ($LASTEXITCODE -eq 0 -and ($usrHelpText -notmatch '(?i)self-?test')) "Production maintd-user --help leaked --self-test flag"

& $maintExe self-test *> $null
Assert-True ($LASTEXITCODE -eq 2) "Production maint self-test should exit 2, got $LASTEXITCODE"
& $maintExe doh selftest *> $null
Assert-True ($LASTEXITCODE -eq 2) "Production maint doh selftest should exit 2, got $LASTEXITCODE"

# 3. Core SSOT purity & manifest hygiene
$psFiles = @(Get-ChildItem -LiteralPath $HomeDir -Recurse -Filter '*.ps1' -File -ErrorAction SilentlyContinue)
foreach ($pf in $psFiles) {
    $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($pf.FullName, [ref]$null, [ref]$errs)
    Assert-True ($null -eq $errs -or $errs.Count -eq 0) "PS parse errors in $($pf.FullName): $($errs | Out-String)"
}

foreach ($jf in @('config\policy.json', 'config\governance-matrix.json', 'config\logging-policy.json', 'config\elevation-registry.json', 'bin\maint-build-manifest.json')) {
    $fp = Join-Path $HomeDir $jf
    Assert-True (Test-Path -LiteralPath $fp -PathType Leaf) "Missing JSON: $fp"
    $null = Get-Content -LiteralPath $fp -Raw -Encoding UTF8 | ConvertFrom-Json
}

$corePolRaw = Get-Content -LiteralPath (Join-Path $HomeDir 'config\policy.json') -Raw -Encoding UTF8
Assert-True ($corePolRaw -notmatch '(?i)(R:\\|R:/|C:\\CODE|C:/CODE|dev-memory)') "Core policy.json must stay machine-agnostic (no R:\, C:\CODE, or dev-memory)"
$coreLogRaw = Get-Content -LiteralPath (Join-Path $HomeDir 'config\logging-policy.json') -Raw -Encoding UTF8
Assert-True ($coreLogRaw -notmatch '(?i)(R:\\|R:/|C:\\CODE|C:/CODE|dev-memory)') "Core logging-policy.json must stay machine-agnostic (no R:\, C:\CODE, or dev-memory)"

$manifestObj = Get-Content -LiteralPath (Join-Path $HomeDir 'bin\maint-build-manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
Assert-True ($null -eq $manifestObj.sourceWorkspace) "maint-build-manifest.json must omit dev sourceWorkspace"

$devmemPy = Join-Path $HomeDir 'lib\devmem_bridge.py'
if ((Test-Path -LiteralPath $devmemPy -PathType Leaf) -and (Get-Command python -ErrorAction SilentlyContinue)) {
    & python -B -c "import ast, sys; ast.parse(open(sys.argv[1], 'r', encoding='utf-8').read(), filename=sys.argv[1])" $devmemPy 2>$null
    Assert-True ($LASTEXITCODE -eq 0) "Python syntax error in $devmemPy"
}

# 4. Read-only protocol, schema, network, and doc contracts
$capRaw = (& $maintExe --home $HomeDir --format jsonl capabilities) | Out-String
$capObj = $capRaw.Trim() | ConvertFrom-Json
Assert-True ($LASTEXITCODE -eq 0 -and $capObj.ok -eq $true -and $capObj.catalogs.constraintCount -ge 22) "maint capabilities failed: $capRaw"

$schRaw = (& $maintExe --format json schema audit) | Out-String
$schObj = $schRaw.Trim() | ConvertFrom-Json
Assert-True ($LASTEXITCODE -eq 0 -and $schObj.commands.Count -ge 1) "maint schema failed: $schRaw"

if ($ExpectNetworkProxy) {
    $nvRaw = (& $maintExe --home $HomeDir net-verify) | Out-String
    $nvObj = $nvRaw.Trim() | ConvertFrom-Json
    Assert-True ($LASTEXITCODE -eq 0 -and $nvObj.ok -eq $true -and $nvObj.failedCount -eq 0) "maint net-verify failed: $nvRaw"
}

$dvRaw = (& $maintExe --home $HomeDir docs-verify) | Out-String
$dvObj = $dvRaw.Trim() | ConvertFrom-Json
Assert-True ($LASTEXITCODE -eq 0 -and $dvObj.failedCount -eq 0) "maint docs-verify failed: $dvRaw"

# 5. Isolated sandbox runtime checks
$tmpRoot = Join-Path $env:TEMP ('pc_maint_prod_chk_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
try {
    New-Item -ItemType Directory -Path (Join-Path $tmpRoot 'logs'), (Join-Path $tmpRoot 'reports') -Force | Out-Null

    $govOut = (& $maintExe --home $HomeDir --out-dir $tmpRoot governor --once --dry-run --skip-wsl) | Out-String
    $govObj = $govOut.Trim() | ConvertFrom-Json
    Assert-True ($LASTEXITCODE -eq 0 -and $govObj.dryRun -eq $true -and $govObj.cacheRegime -ne '') "maint governor dry-run failed: $govOut"

    $agOut = (& $maintExe --home $HomeDir --out-dir $tmpRoot autogc --dry-run --skip-context-audit) | Out-String
    $agObj = $agOut.Trim() | ConvertFrom-Json
    Assert-True ($LASTEXITCODE -eq 0 -and $agObj.mode -eq 'DRY_RUN' -and $null -ne $agObj.watermark) "maint autogc dry-run failed: $agOut"

    $planFile = Join-Path $tmpRoot 'test-plan.json'
    $planOut = (& $maintExe --home $HomeDir --out-dir $tmpRoot plan --target clean --out $planFile) | Out-String
    Assert-True ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $planFile -PathType Leaf)) "maint plan failed: $planOut"
    $applyDry = (& $maintExe --home $HomeDir --out-dir $tmpRoot --dry-run apply --plan $planFile) | Out-String
    $applyObj = $applyDry.Trim() | ConvertFrom-Json
    Assert-True ($LASTEXITCODE -eq 0 -and $applyObj.dryRun -eq $true) "maint apply --dry-run failed: $applyDry"

    $nowUtc = [datetime]::UtcNow
    $mockTrend = @(
        ([pscustomobject]@{ ts = $nowUtc.AddMinutes(-60).ToString('yyyy-MM-ddTHH:mm:ssZ'); reason = 'scheduled'; usedGb = 18.0; freeGb = 13.8; commitPct = 55.0; standbyGb = 12.0; freeZeroGb = 1.0; compMb = 200; pagesInSec = 10.0; copyActive = $true; copyOpsSec = 60.0; copyHitPct = 99.0; copyHitDeltaPct = 99.0; copyBootPct = 96.0; softHitPct = 99.0; regime = 'HEALTHY_WARM'; top3 = @('Code#1:800M') } | ConvertTo-Json -Compress)
        ([pscustomobject]@{ ts = $nowUtc.AddMinutes(-10).ToString('yyyy-MM-ddTHH:mm:ssZ'); reason = 'scheduled'; usedGb = 19.0; freeGb = 12.8; commitPct = 58.0; standbyGb = 11.2; freeZeroGb = 0.8; compMb = 250; pagesInSec = 25.0; copyActive = $true; copyOpsSec = 90.0; copyHitPct = 95.0; copyHitDeltaPct = 95.0; copyBootPct = 96.0; softHitPct = 98.5; regime = 'HEALTHY_WARM'; top3 = @('Code#1:850M') } | ConvertTo-Json -Compress)
    )
    [System.IO.File]::WriteAllText((Join-Path $tmpRoot 'reports\runtime-trend.jsonl'), (($mockTrend -join "`n") + "`n"), $utf8NoBom)
    $mcOut = (& $maintExe --home $HomeDir --out-dir $tmpRoot report memcache --hours 24 --agent-summary) | Out-String
    $mcObj = $mcOut.Trim() | ConvertFrom-Json
    Assert-True ($LASTEXITCODE -eq 0 -and $mcObj.v -eq '1.0' -and $mcObj.summary.windowSamples -eq 2) "maint report memcache sandbox failed: $mcOut"
} finally {
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}

# 6. Resident daemons & MCP serve checks
if ($ExpectDaemons) {
    $sysRunning = [bool](Get-Process -Name 'maintd-sys' -ErrorAction SilentlyContinue)
    $usrRunning = [bool](Get-Process -Name 'maintd-user' -ErrorAction SilentlyContinue)
    Assert-True ($sysRunning -and $usrRunning) "Expected both maintd-sys ($sysRunning) and maintd-user ($usrRunning) resident"

    $dmnRaw = (& $maintExe --home $HomeDir daemon status) | Out-String
    $dmnObj = $dmnRaw.Trim() | ConvertFrom-Json
    Assert-True ($LASTEXITCODE -eq 0 -and $dmnObj.sysDaemon.mutexAlive -eq $true -and $dmnObj.userDaemon.mutexAlive -eq $true) "maint daemon status failed: $dmnRaw"
}

$mcpLines = @('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}', '{"jsonrpc":"2.0","id":2,"method":"tools/list"}') | & $maintExe --home $HomeDir mcp-serve
Assert-True ($LASTEXITCODE -eq 0 -and @($mcpLines).Count -eq 2) "maint mcp-serve failed"

$logsOut = (& $maintExe --home $HomeDir report logs --hours 24 --no-external --agent-summary) | Out-String
$logsObj = $logsOut.Trim() | ConvertFrom-Json
Assert-True ($LASTEXITCODE -eq 0 -and $logsObj.v -eq '4.0' -and $logsOut.Trim().Length -lt 4500) "maint report logs failed or bloated"

Write-Output "PROD_VERIFY_PASS home=$HomeDir asserts=$asserts logsBytes=$($logsOut.Trim().Length)"
