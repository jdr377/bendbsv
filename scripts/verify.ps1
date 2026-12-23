# ==============================================================================
# bend-bsv Verification Script
# Runs proof checking and module type-checking across all packages, then the
# compiled conformance fixtures. Every child process must exit 0 AND emit its
# success marker; stale or partial output is never accepted as success.
# ==============================================================================

param(
    [string]$FixturesPath = "conformance\fixtures\fixtures.jsonl",
    [string]$ConformanceScript = "scripts\conformance.py",
    [switch]$ProofsFirst,
    [switch]$ResumeProofs,
    [switch]$FreshProofs,
    [switch]$FreshModules,
    [switch]$FreshFixtures,
    [switch]$FreshAll,
    # Run later independent stages after failures. The overall gate still fails.
    [Alias("ContinueOnFailure")][switch]$KeepGoing
)

$ErrorActionPreference = "Stop"

if ($FreshAll) {
    $FreshProofs = $true
    $FreshModules = $true
    $FreshFixtures = $true
}
$prevFreshFixtures = $env:BSV_FRESH_FIXTURES
$prevFreshModules = $env:BSV_FRESH_MODULES
if ($FreshFixtures) { $env:BSV_FRESH_FIXTURES = "1" }
if ($FreshModules) { $env:BSV_FRESH_MODULES = "1" }

$gateScratch = Join-Path (Get-Location) ".scratch"
$null = New-Item -ItemType Directory -Force -Path $gateScratch
$gateProgress = Join-Path $gateScratch "gate-progress.jsonl"
$proofProgress = Join-Path $gateScratch "proof-progress.jsonl"
[IO.File]::WriteAllText($gateProgress, "")
[IO.File]::WriteAllText($proofProgress, "")
$gateClock = [Diagnostics.Stopwatch]::StartNew()
. (Join-Path $PSScriptRoot "gate_stages.ps1")
$gatePassed = $false
$wslDistro = if ($env:BSV_WSL_DISTRO) { $env:BSV_WSL_DISTRO } else { '' }
$wslPrefix = if ($wslDistro) { @('-d', $wslDistro) } else { @() }
$wslLabel  = if ($wslDistro) { $wslDistro } else { 'default' }

function Write-GateProgress {
    param([string]$Event, [hashtable]$Details = @{})
    $elapsed = [Math]::Round($gateClock.Elapsed.TotalSeconds, 1)
    $record = @{
        utc = [DateTime]::UtcNow.ToString("o")
        event = $Event
        stage = $script:gateStage
        elapsed_seconds = $elapsed
        pid = $PID
    } + $Details
    [IO.File]::AppendAllText($gateProgress, ($record | ConvertTo-Json -Compress) + [Environment]::NewLine)
    if ($Event -eq "child_start" -and $Details.ContainsKey("label")) {
        Write-Host ("  [{0:N1}s] -> {1}" -f $elapsed, $Details["label"]) -ForegroundColor DarkGray
    }
}

Write-GateProgress "gate_start"

function Test-GateChild {
    param(
        [string]$Label,
        [int]$ExitCode,
        [string]$Output,
        [string]$Marker
    )
    $markerOk = $Output -match $Marker
    Write-GateProgress "child_exit" @{ label = $Label; exit_code = $ExitCode; marker_ok = $markerOk }
    if ($ExitCode -ne 0 -or -not $markerOk) {
        Write-Host "`nFAILED: $Label" -ForegroundColor Red
        if ($ExitCode -ne 0) {
            Write-Host "  child process exited with code $ExitCode" -ForegroundColor Red
        }
        if (-not $markerOk) {
            Write-Host "  expected success marker not found: $Marker" -ForegroundColor Red
        }
        Write-Host $Output
        throw "$Label failed (exit $ExitCode, marker matched: $markerOk)."
    }
    Write-Host $Output
}

function Test-NonNegativeNumber {
    param($Value)
    $parsed = 0.0
    if ($null -eq $Value) { return $false }
    if (-not [double]::TryParse([string]$Value, [ref]$parsed)) { return $false }
    return $parsed -ge 0
}

function Cli-WslPath([string]$p) {
    if (-not [IO.Path]::IsPathRooted($p)) { $p = Join-Path (Get-Location).Path $p }
    $m = [regex]::Match($p, '^([A-Za-z]):[\\/]+(.*)$')
    if (-not $m.Success) { return ($p -replace '\\', '/') }
    return "/mnt/$($m.Groups[1].Value.ToLower())/$(($m.Groups[2].Value -replace '\\', '/'))"
}

function Invoke-BatchXiiSuite {
    param([string]$Name, [string]$Backend = "interpreter")

    Write-GateProgress "child_start" @{ label = "$Name suite"; backend = $Backend }
    $fixtures = "conformance\fixtures\$Name\contract_fixtures.jsonl"
    $runnerName = ($Name -replace '-', '_') + "_contract_runner.bend"
    $runner = Join-Path "conformance" $runnerName
    $report = ".scratch\conformancebxii-$Name.json"
    $options = @()
    if ($Backend -eq "esm") {
        $options = @("--esm-line-driver")
    }
    $output = (python $ConformanceScript --fixtures $fixtures --runner $runner --backend $Backend --report $report @options 2>&1 | Out-String).Trim()
    $childExit = $LASTEXITCODE
    Test-GateChild "$Name suite" $childExit $output '"fail_count"\s*:\s*0\b'
}

function Invoke-ContractFixtureCheck {
    param([string]$Path, [string]$Label, [string]$Marker)

    Write-GateProgress "child_start" @{ label = $Label }
    $cacheArgs = @("scripts/contract_check_cache.py", $Path, "--marker", $Marker)
    if ($FreshFixtures -or $env:BSV_FRESH_FIXTURES -eq "1") {
        $cacheArgs += "--fresh"
    }
    $suiteOutput = (& wsl.exe @wslPrefix --cd (Cli-WslPath ".") -e python3 -B @cacheArgs 2>&1 | Out-String).Trim()
    $suiteExit = $LASTEXITCODE
    Test-GateChild $Label $suiteExit $suiteOutput $Marker
}

function Invoke-GlobalProofStage {


    # The machine-wide proof-worker structure lives INSIDE the common checker
    # entrypoint (scripts/proof_groups.py): an admission-controlled VM SLOT POOL
    # (flock on /tmp inside the BSV WSL distro; hard cap 4 concurrent bounded
    # checkers VM-wide regardless of checkout). Direct invocations of
    # proof_groups.py take slots too; contenders fail fast with exit 3 and this
    # step fails closed. Set BSV_PROOF_SLOTS=1 to restore strictly-sequential
    # behaviour. Four slots use a tighter per-group resident memory limit.
    $requestedSlots = 4
    if ($env:BSV_PROOF_SLOTS) { $requestedSlots = [int]$env:BSV_PROOF_SLOTS }
    if ($requestedSlots -lt 1 -or $requestedSlots -gt 4) {
        throw "BSV_PROOF_SLOTS must be between 1 and 4."
    }

    # Admission check runs INSIDE WSL and dynamically scales slot concurrency to
    # current MemAvailable instead of early-failing when<10 GiB is free.
    $availRaw = (& wsl.exe @wslPrefix -e bash -c "awk '/^MemAvailable:/{print int(`$2/1024)}' /proc/meminfo" 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        throw "FAILED: admission check refused - could not query MemAvailable inside WSL distro $wslLabel (output: $availRaw)."
    }
    $availMiB = 0
    $parsed = [int64]::TryParse($availRaw, [ref]$availMiB)
    if (-not $parsed -or $availMiB -lt 2048) {
        throw ("FAILED: admission check refused - {0} MiB MemAvailable inside WSL, need at least 2048 MiB for single-slot proof execution." -f $(if ($parsed) { $availMiB } else { 0 }))
    }
    $maxSafeSlots = if ($availMiB -ge 9600) { 4 } elseif ($availMiB -ge 7168) { 3 } elseif ($availMiB -ge 4608) { 2 } else { 1 }
    $proofSlots = [Math]::Min($requestedSlots, $maxSafeSlots)
    $proofRssMiB = if ($proofSlots -ge 4) { 3584 } elseif ($proofSlots -eq 3) { 4608 } elseif ($proofSlots -eq 2) { 6144 } else { 10240 }
    Write-Host ("admission (WSL {0}): {1} MiB MemAvailable -> running {2} slot(s) (requested {3}, per-group RSS+swap cap {4} MiB, swap fuse 512 MiB)" -f $wslLabel, $availMiB, $proofSlots, $requestedSlots, $proofRssMiB)

    # Bounded, dependency-aware proof groups run concurrently in $proofSlots VM
    # slots; each group is an independent bounded subprocess (per-group RSS watchdog,
    # finite wall clock). A longest-first cost order is sourced from the previous
    # report (content-hashed by the validator; stale hints are ignored). Fresh-run
    # provenance is recorded as a JSONL report with a source/toolchain fingerprint
    # header (fail-closed if the header is missing or its hashes do not match the
    # working tree). Pass -ResumeProofs (or BSV_RESUME_PROOFS=1) to reuse only
    # groups whose exact SHA-256 closure in the prior report still matches.
    $groupReport = Join-Path (Get-Location) ".scratch\proof-group-report.jsonl"
    $proofArgs = @(
        "-u", "scripts\proof_groups.py",
        "--progress", $proofProgress,
        "--validate",
        "--slots", $proofSlots,
        "--mem-sample-seconds", "5",
        "--cost-order-path", $groupReport,
        "--max-rss-mb", $proofRssMiB,
        "--max-swap-mb", "512",
        "--timeout", "0",
        "--report", $groupReport
    )
    if (-not $FreshProofs -and $env:BSV_FRESH_PROOFS -ne "1") {
        $proofArgs += "--resume"
    }
    $groupsLines = [System.Collections.Generic.List[string]]::new()
    & python @proofArgs 2>&1 | ForEach-Object {
        $lineText = $_.ToString()
        Write-Host $lineText
        $groupsLines.Add($lineText)
    }
    $groupsExit = $LASTEXITCODE
    $groupsOutput = ($groupsLines -join [Environment]::NewLine).Trim()
    if ($groupsExit -ne 0) {
        throw "FAILED: one or more bounded proof groups failed verification (exit $groupsExit; exit 3 means no VM proof slots were free - another proof worker holds them)."
    }
    if (-not $groupsOutput.Contains("ALL GROUPS CHECK")) {
        throw "FAILED: proof groups runner did not emit the success marker ALL GROUPS CHECK."
    }

    # Fresh-tree fingerprint check: the report must exist and its header hashes
    # must match THIS working tree's LAWS.bend / PROOF.bend. A report that does
    # not fingerprint the tree being gated is not provenance.
    if (-not (Test-Path -LiteralPath $groupReport)) {
        throw "FAILED: proof-group report was not produced at $groupReport."
    }
    $headerLine = Get-Content -LiteralPath $groupReport -TotalCount 1
    $header = $null
    try { $header = $headerLine | ConvertFrom-Json } catch { }
    if ($null -eq $header -or $header.record -ne 'header' -or -not $header.laws_sha256 -or -not $header.proof_sha256 -or -not $header.bend_version) {
        throw "FAILED: proof-group report header is missing or unparseable; fresh-run provenance not established."
    }
    $lawsHash = (Get-FileHash -LiteralPath LAWS.bend -Algorithm SHA256).Hash.ToLower()
    $proofHash = (Get-FileHash -LiteralPath PROOF.bend -Algorithm SHA256).Hash.ToLower()
    if ($header.laws_sha256 -ne $lawsHash) {
        throw "FAILED: report header laws_sha256 does not match this tree's LAWS.bend; stale or spliced evidence."
    }
    if ($header.proof_sha256 -ne $proofHash) {
        throw "FAILED: report header proof_sha256 does not match this tree's PROOF.bend; stale or spliced evidence."
    }
    $groupCount = @(Get-Content -LiteralPath $groupReport | ForEach-Object { try { $_ | ConvertFrom-Json } catch { $null } } | Where-Object { $_ -and $_.record -eq 'group' }).Count
    Write-Host ("fresh-run provenance: LAWS.bend sha256={0}... PROOF.bend sha256={1}... bend={2} groups={3}" -f $lawsHash.Substring(0,12), $proofHash.Substring(0,12), $header.bend_version, $groupCount)

    # Headroom audit: the validator's own report says how the admissions behaved
    # and how low MemAvailable actually got during the parallel run. Informational
    # only - the gate decision comes from exit codes and the ALL GROUPS CHECK marker.
    try {
        $summaryLine = Get-Content -LiteralPath $groupReport -Tail 1
        $summary = $summaryLine | ConvertFrom-Json
        if ($summary.record -eq 'run_summary') {
            $headline = "slots granted: {0} (cap 4) | total wall: {1:N1}s | min MemAvailable during run: {2} MiB | mem samples: {3} | max group RSS HWM: {4} MiB" -f `
                $summary.slots_granted, `
                [double]$summary.wall_seconds, `
                $(if ($null -ne $summary.min_mem_available_kb) { [int]([int64]$summary.min_mem_available_kb / 1024) } else { 'n/a' }), `
                $summary.mem_samples, `
                $(if ($null -ne $summary.max_group_rss_hwm_kb) { [int]([int64]$summary.max_group_rss_hwm_kb / 1024) } else { 'n/a' })
            Write-Host $headline -ForegroundColor Cyan
        }
    } catch {
        Write-Host "WARNING: could not parse the run_summary headroom record; gate result unaffected." -ForegroundColor Yellow
    }
}

try {
if ($ProofsFirst) {
    Invoke-GateStage "[1/7] Verifying Global Proofs (PROOF.bend via bounded proof groups)" { Invoke-GlobalProofStage }
}

Invoke-GateStage "[2/7] Type-checking Modules in pkgs/" {
    $modArgs = @("scripts/check_modules.py", "--quiet-hits")
    if ($FreshModules -or $env:BSV_FRESH_MODULES -eq "1") {
        $modArgs += "--fresh"
    }
    $modLines = [System.Collections.Generic.List[string]]::new()
    & wsl.exe @wslPrefix --cd (Cli-WslPath ".") -e python3 -B @modArgs 2>&1 | ForEach-Object {
        $lineText = $_.ToString()
        Write-Host $lineText
        $modLines.Add($lineText)
    }
    $modExit = $LASTEXITCODE
    $modOutput = ($modLines -join [Environment]::NewLine).Trim()
    if ($modExit -ne 0 -or -not ($modOutput -match '(?m)^ALL_MODULES_CHECK\r?$')) {
        throw "FAILED: module type-checking failed (exit $modExit)."
    }
}

Invoke-GateStage "[3/7] Compiled conformance fixtures" {

# Fixture set must exist and be non-empty; every line must be valid JSON.
if (-not (Test-Path -LiteralPath $FixturesPath)) {
    throw "FAILED: fixture set not found: $FixturesPath"
}
$fixtureLines = @(Get-Content -LiteralPath $FixturesPath | Where-Object { $_.Trim().Length -gt 0 })
if ($fixtureLines.Count -eq 0) {
    throw "FAILED: fixture set is empty: $FixturesPath"
}
$lineNo = 0
$fixtureIds = @()
foreach ($line in $fixtureLines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $fixtureIds += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $FixturesPath is not valid JSON or lacks an id"
    }
}
if (($fixtureIds | Sort-Object -Unique).Count -ne $fixtureIds.Count) {
    throw "FAILED: duplicate fixture ids in $FixturesPath"
}
Write-Host "fixture set: $FixturesPath ($($fixtureLines.Count) fixture(s))"

if (-not (Test-Path -LiteralPath $ConformanceScript)) {
    throw "FAILED: conformance runner not found: $ConformanceScript"
}

# Remove the previous report first: a stale report is never accepted.
$reportFile = Join-Path (Get-Location) ".scratch\conformance_report.json"
if (Test-Path -LiteralPath $reportFile) {
    Remove-Item -LiteralPath $reportFile -Force
}

# The runner MUST execute the fixture set selected above -- the same-count
# default is not an acceptable substitute.
$fixtureOutput = (python $ConformanceScript --fixtures $FixturesPath 2>&1 | Out-String).Trim()
$fixtureExit = $LASTEXITCODE
if ($fixtureExit -ne 0) {
    Write-Host "FAILED: conformance runner exited with code $fixtureExit" -ForegroundColor Red
    Write-Host $fixtureOutput
    throw "Stage check failed (see diagnostics above)."
}

if (-not (Test-Path -LiteralPath $reportFile)) {
    Write-Host "FAILED: conformance runner produced no report (expected $reportFile); refusing to infer success from partial output." -ForegroundColor Red
    Write-Host $fixtureOutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $report = Get-Content -LiteralPath $reportFile -Raw | ConvertFrom-Json
} catch {
    throw "FAILED: conformance report is not valid JSON: $reportFile"
}


# Fresh-run provenance: identity, backend, fixture ids and exit codes must be recorded.
$provenanceProblems = @()
if ([string]::IsNullOrWhiteSpace([string]$report.backend)) { $provenanceProblems += "missing backend" }
if ([string]$report.source_sha256 -notmatch '^[0-9a-f]{64}$') { $provenanceProblems += "source_sha256 is not a 64-char lowercase hex fingerprint" }
if ([string]::IsNullOrWhiteSpace([string]$report.toolchain)) { $provenanceProblems += "missing toolchain identity" }
if ($null -eq $report.run_exit_code) { $provenanceProblems += "missing run_exit_code" }
if ($null -eq $report.compile_exit_code -and "$($report.backend)" -ne "interpreter") { $provenanceProblems += "missing compile_exit_code" }
if (-not (Test-NonNegativeNumber $report.compiler_seconds)) { $provenanceProblems += "compiler_seconds missing or negative" }
if (-not (Test-NonNegativeNumber $report.run_seconds)) { $provenanceProblems += "run_seconds missing or negative" }
if ($null -eq $report.peak_rss_kb) { $provenanceProblems += "missing peak_rss_kb" }
$fixtureIdsOk = ($report.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $report.fixture_ids)
if (-not $fixtureIdsOk) {
    $provenanceProblems += "missing fixture_ids"
}
if ($provenanceProblems.Count -gt 0) {
    Write-Host "FAILED: fresh-run provenance is incomplete:" -ForegroundColor Red
    foreach ($p in $provenanceProblems) { Write-Host "  - $p" -ForegroundColor Red }
    Write-Host "A stale or partial report is never accepted as success." -ForegroundColor Red
    throw "Stage check failed (see diagnostics above)."
}

# The report must cover exactly the SELECTED fixture set -- same ids, not just same count.
$reportIds = @($report.fixture_ids | ForEach-Object { [string]$_ })
$expectedSorted = ($fixtureIds | Sort-Object) -join ","
$actualSorted = ($reportIds | Sort-Object) -join ","
if ($actualSorted -ne $expectedSorted) {
    Write-Host "FAILED: report covers fixture ids [$actualSorted] but the selected set is [$expectedSorted]; a same-count substitute is not success." -ForegroundColor Red
    Write-Host $fixtureOutput
    throw "Stage check failed (see diagnostics above)."
}
if ($report.fixtures -ne $fixtureLines.Count) {
    Write-Host "FAILED: report covers $($report.fixtures) fixture(s) but the set has $($fixtureLines.Count); partial output is not success." -ForegroundColor Red
    Write-Host $fixtureOutput
    throw "Stage check failed (see diagnostics above)."
}
Write-Host ("backend={0} compiler_seconds={1} run_seconds={2} peak_rss_kb={3}" -f $report.backend, $report.compiler_seconds, $report.run_seconds, $report.peak_rss_kb)
if ($null -ne $report.clang_note -and "$($report.clang_note)".Length -gt 0) {
    Write-Host "clang_note: $($report.clang_note)" -ForegroundColor Yellow
}
$unsupported = @($report.failures)
if ($report.fail_count -ne 0 -or $unsupported.Count -ne 0) {
    Write-Host "FAILED: $($report.fail_count) fixture(s) failed or unsupported (unsupported capabilities never pass):" -ForegroundColor Red
    foreach ($f in $unsupported) {
        Write-Host "  - $f" -ForegroundColor Red
    }
    throw "Stage check failed (see diagnostics above)."
}
if ($report.pass -ne $report.fixtures) {
    throw "FAILED: $($report.pass)/$($report.fixtures) fixtures passed; unsupported capabilities are reported as failures, never as passes."
}
Write-Host "fixtures: $($report.fixtures), pass: $($report.pass), unsupported/failed: 0" -ForegroundColor Green
}

Invoke-GateStage "[4/7] Crypto regression fixtures (Bend runner)" {

$cryptoFixtures = Join-Path (Get-Location) "conformance\fixtures\crypto\fixtures.jsonl"
$cryptoRunner = Join-Path (Get-Location) "conformance\crypto_runner.bend"
foreach ($p in @($cryptoFixtures, $cryptoRunner)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$cryptoLines = @(Get-Content -LiteralPath $cryptoFixtures | Where-Object { $_.Trim().Length -gt 0 })
$cryptoIds = @()
$lineNo = 0
foreach ($line in $cryptoLines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $cryptoIds += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $cryptoFixtures is not valid JSON or lacks an id"
    }
}
if ($cryptoIds.Count -eq 0 -or ($cryptoIds | Sort-Object -Unique).Count -ne $cryptoIds.Count) {
    throw "FAILED: crypto fixture set is empty or contains duplicate ids: $cryptoFixtures"
}
Write-Host "fixture set: $cryptoFixtures ($($cryptoLines.Count) fixture(s))"

# Remove the previous report first: a stale report is never accepted.
$cryptoReportFile = Join-Path (Get-Location) ".scratch\conformance_crypto_report.json"
if (Test-Path -LiteralPath $cryptoReportFile) {
    Remove-Item -LiteralPath $cryptoReportFile -Force
}

$cryptoOutput = (python $ConformanceScript --fixtures $cryptoFixtures --runner $cryptoRunner --report $cryptoReportFile 2>&1 | Out-String).Trim()
$cryptoExit = $LASTEXITCODE
if ($cryptoExit -ne 0) {
    Write-Host "FAILED: crypto conformance runner exited with code $cryptoExit" -ForegroundColor Red
    Write-Host $cryptoOutput
    throw "Stage check failed (see diagnostics above)."
}
if (-not (Test-Path -LiteralPath $cryptoReportFile)) {
    Write-Host "FAILED: crypto runner produced no report (expected $cryptoReportFile); refusing to infer success from partial output." -ForegroundColor Red
    Write-Host $cryptoOutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $cryptoReport = Get-Content -LiteralPath $cryptoReportFile -Raw | ConvertFrom-Json
} catch {
    throw "FAILED: crypto report is not valid JSON: $cryptoReportFile"
}
$cryptoProvenance = @()
if ([string]::IsNullOrWhiteSpace([string]$cryptoReport.backend)) { $cryptoProvenance += "missing backend" }
if ([string]$cryptoReport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $cryptoProvenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
if ([string]::IsNullOrWhiteSpace([string]$cryptoReport.toolchain)) { $cryptoProvenance += "missing toolchain identity" }
if ($null -eq $cryptoReport.run_exit_code) { $cryptoProvenance += "missing run_exit_code" }
if ($null -eq $cryptoReport.compile_exit_code -and "$($cryptoReport.backend)" -ne "interpreter") { $cryptoProvenance += "missing compile_exit_code" }
if (-not (Test-NonNegativeNumber $cryptoReport.compiler_seconds)) { $cryptoProvenance += "compiler_seconds missing or negative" }
if (-not (Test-NonNegativeNumber $cryptoReport.run_seconds)) { $cryptoProvenance += "run_seconds missing or negative" }
if ($null -eq $cryptoReport.peak_rss_kb) { $cryptoProvenance += "missing peak_rss_kb" }
$cryptoIdsOk = ($cryptoReport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $cryptoReport.fixture_ids)
if (-not $cryptoIdsOk) { $cryptoProvenance += "missing fixture_ids" }
if ($cryptoProvenance.Count -gt 0) {
    Write-Host "FAILED: crypto report provenance is incomplete:" -ForegroundColor Red
    foreach ($p in $cryptoProvenance) { Write-Host "  - $p" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
$cryptoReportIds = @($cryptoReport.fixture_ids | ForEach-Object { [string]$_ })
$cryptoExpected = ($cryptoIds | Sort-Object) -join ","
$cryptoActual = ($cryptoReportIds | Sort-Object) -join ","
if ($cryptoActual -ne $cryptoExpected) {
    Write-Host "FAILED: crypto report covers [$cryptoActual] but the selected set is [$cryptoExpected]; a same-count substitute is not success." -ForegroundColor Red
    Write-Host $cryptoOutput
    throw "Stage check failed (see diagnostics above)."
}
$cryptoFailures = @($cryptoReport.failures)
if ($cryptoReport.fail_count -ne 0 -or $cryptoFailures.Count -ne 0) {
    Write-Host "FAILED: $($cryptoReport.fail_count) crypto fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $cryptoFailures) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($cryptoReport.pass -ne $cryptoReport.fixtures) {
    throw "FAILED: $($cryptoReport.pass)/$($cryptoReport.fixtures) crypto fixtures passed."
}
Write-Host ("crypto fixtures: {0}, pass: {1}, backend={2} compiler_seconds={3} run_seconds={4}" -f $cryptoReport.fixtures, $cryptoReport.pass, $cryptoReport.backend, $cryptoReport.compiler_seconds, $cryptoReport.run_seconds) -ForegroundColor Green
}

Invoke-GateStage "[5/7] CHECKSIG SigContext fixtures (ESM driver)" {

$checksigFixtures = Join-Path (Get-Location) "conformance\fixtures\crypto\checksig.jsonl"
$checksigDriver = Join-Path (Get-Location) "conformance\crypto_driver.mjs"
$signatureOpsEntry = Join-Path (Get-Location) "pkgs\script\signature_ops.bend"
foreach ($p in @($checksigFixtures, $checksigDriver, $signatureOpsEntry)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$checksigLines = @(Get-Content -LiteralPath $checksigFixtures | Where-Object { $_.Trim().Length -gt 0 })
$checksigIds = @()
$lineNo = 0
foreach ($line in $checksigLines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $checksigIds += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $checksigFixtures is not valid JSON or lacks an id"
    }
}
if ($checksigIds.Count -eq 0 -or ($checksigIds | Sort-Object -Unique).Count -ne $checksigIds.Count) {
    throw "FAILED: checksig fixture set is empty or contains duplicate ids: $checksigFixtures"
}
Write-Host "fixture set: $checksigFixtures ($($checksigLines.Count) fixture(s))"

# Compile the ESM library FRESH from current sources (dependency-aware cache key).
$artifactOutput = (python $ConformanceScript --prepare-artifact $signatureOpsEntry 2>&1 | Out-String).Trim()
$artifactExit = $LASTEXITCODE
if ($artifactExit -ne 0) {
    Write-Host "FAILED: ESM compilation of the signature_ops library exited with code $artifactExit" -ForegroundColor Red
    Write-Host $artifactOutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $prep = $artifactOutput | ConvertFrom-Json
} catch {
    Write-Host "FAILED: --prepare-artifact did not emit JSON:" -ForegroundColor Red
    Write-Host $artifactOutput
    throw "Stage check failed (see diagnostics above)."
}
Write-Host ("compiled artifact: {0} (cache_hit={1}, compiler_seconds={2})" -f $prep.artifact, $prep.cache_hit, $prep.compiler_seconds)

$driverOutput = (node $checksigDriver $prep.artifact $checksigFixtures 2>&1 | Out-String).Trim()
$driverExit = $LASTEXITCODE
if ($driverExit -ne 0) {
    Write-Host "FAILED: CHECKSIG fixture driver exited with code $driverExit (a signature or context lane mismatched)" -ForegroundColor Red
    Write-Host $driverOutput
    throw "Stage check failed (see diagnostics above)."
}
$reportedIds = @()
$failLines = @()
foreach ($l in ($driverOutput -split "`n")) {
    $t = $l.Trim()
    if ($t -match '^PASS (\S+)$') { $reportedIds += $Matches[1] }
    elseif ($t -match '^FAIL ') { $failLines += $t }
}
$checksigExpected = ($checksigIds | Sort-Object) -join ","
$checksigActual = ($reportedIds | Sort-Object) -join ","
if ($failLines.Count -gt 0) {
    Write-Host "FAILED: $($failLines.Count) CHECKSIG fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $failLines) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($checksigActual -ne $checksigExpected) {
    throw "FAILED: driver covered [$checksigActual] but the selected set is [$checksigExpected]; a same-count substitute is not success."
}
Write-Host "checksig fixtures: $($checksigIds.Count), pass: $($reportedIds.Count)" -ForegroundColor Green
}

Invoke-GateStage "[6/7] Wire regression fixtures (Bend runner)" {

$wireFixtures = Join-Path (Get-Location) "conformance\fixtures\wire\fixtures.jsonl"
$wireRunner = Join-Path (Get-Location) "conformance\wire_runner.bend"
foreach ($p in @($wireFixtures, $wireRunner)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$wireLines = @(Get-Content -LiteralPath $wireFixtures | Where-Object { $_.Trim().Length -gt 0 })
$wireIds = @()
$lineNo = 0
foreach ($line in $wireLines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $wireIds += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $wireFixtures is not valid JSON or lacks an id"
    }
}
if ($wireIds.Count -eq 0 -or ($wireIds | Sort-Object -Unique).Count -ne $wireIds.Count) {
    throw "FAILED: wire fixture set is empty or contains duplicate ids: $wireFixtures"
}
Write-Host "fixture set: $wireFixtures ($($wireLines.Count) fixture(s))"

$wireReportFile = Join-Path (Get-Location) ".scratch\conformance_wire_report.json"
if (Test-Path -LiteralPath $wireReportFile) {
    Remove-Item -LiteralPath $wireReportFile -Force
}

$wireOutput = (python $ConformanceScript --fixtures $wireFixtures --runner $wireRunner --report $wireReportFile 2>&1 | Out-String).Trim()
$wireExit = $LASTEXITCODE
if ($wireExit -ne 0) {
    Write-Host "FAILED: wire conformance runner exited with code $wireExit" -ForegroundColor Red
    Write-Host $wireOutput
    throw "Stage check failed (see diagnostics above)."
}
if (-not (Test-Path -LiteralPath $wireReportFile)) {
    Write-Host "FAILED: wire runner produced no report (expected $wireReportFile); refusing to infer success from partial output." -ForegroundColor Red
    Write-Host $wireOutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $wireReport = Get-Content -LiteralPath $wireReportFile -Raw | ConvertFrom-Json
} catch {
    throw "FAILED: wire report is not valid JSON: $wireReportFile"
}
$wireProvenance = @()
if ([string]::IsNullOrWhiteSpace([string]$wireReport.backend)) { $wireProvenance += "missing backend" }
if ([string]$wireReport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $wireProvenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
if ([string]::IsNullOrWhiteSpace([string]$wireReport.toolchain)) { $wireProvenance += "missing toolchain identity" }
if ($null -eq $wireReport.run_exit_code) { $wireProvenance += "missing run_exit_code" }
if ($null -eq $wireReport.compile_exit_code -and "$($wireReport.backend)" -ne "interpreter") { $wireProvenance += "missing compile_exit_code" }
if (-not (Test-NonNegativeNumber $wireReport.compiler_seconds)) { $wireProvenance += "compiler_seconds missing or negative" }
if (-not (Test-NonNegativeNumber $wireReport.run_seconds)) { $wireProvenance += "run_seconds missing or negative" }
if ($null -eq $wireReport.peak_rss_kb) { $wireProvenance += "missing peak_rss_kb" }
$wireIdsOk = ($wireReport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $wireReport.fixture_ids)
if (-not $wireIdsOk) { $wireProvenance += "missing fixture_ids" }
if ($wireProvenance.Count -gt 0) {
    Write-Host "FAILED: wire report provenance is incomplete:" -ForegroundColor Red
    foreach ($p in $wireProvenance) { Write-Host "  - $p" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
$wireReportIds = @($wireReport.fixture_ids | ForEach-Object { [string]$_ })
$wireExpected = ($wireIds | Sort-Object) -join ","
$wireActual = ($wireReportIds | Sort-Object) -join ","
if ($wireActual -ne $wireExpected) {
    Write-Host "FAILED: wire report covers [$wireActual] but the selected set is [$wireExpected]; a same-count substitute is not success." -ForegroundColor Red
    Write-Host $wireOutput
    throw "Stage check failed (see diagnostics above)."
}
$wireFailures = @($wireReport.failures)
if ($wireReport.fail_count -ne 0 -or $wireFailures.Count -ne 0) {
    Write-Host "FAILED: $($wireReport.fail_count) wire fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $wireFailures) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($wireReport.pass -ne $wireReport.fixtures) {
    throw "FAILED: $($wireReport.pass)/$($wireReport.fixtures) wire fixtures passed."
}
Write-Host ("wire fixtures: {0}, pass: {1}, backend={2} compiler_seconds={3} run_seconds={4}" -f $wireReport.fixtures, $wireReport.pass, $wireReport.backend, $wireReport.compiler_seconds, $wireReport.run_seconds) -ForegroundColor Green
}

Invoke-GateStage "[7/7] Atomic BEEF fixtures (ESM driver)" {

$atomicFixtures = Join-Path (Get-Location) "conformance\fixtures\wire\atomic.jsonl"
$wireDriver = Join-Path (Get-Location) "conformance\wire_driver.mjs"
$atomicEntry = Join-Path (Get-Location) "pkgs\transactions\atomic_beef.bend"
$opsEntry = Join-Path (Get-Location) "pkgs\transactions\beef_ops.bend"
foreach ($p in @($atomicFixtures, $wireDriver, $atomicEntry, $opsEntry)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$atomicLines = @(Get-Content -LiteralPath $atomicFixtures | Where-Object { $_.Trim().Length -gt 0 })
$atomicIds = @()
$lineNo = 0
foreach ($line in $atomicLines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $atomicIds += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $atomicFixtures is not valid JSON or lacks an id"
    }
}
if ($atomicIds.Count -eq 0 -or ($atomicIds | Sort-Object -Unique).Count -ne $atomicIds.Count) {
    throw "FAILED: atomic fixture set is empty or contains duplicate ids: $atomicFixtures"
}
Write-Host "fixture set: $atomicFixtures ($($atomicLines.Count) fixture(s))"

# Compile both ESM libraries FRESH from current sources (dependency-aware cache keys).
$atomicPrepOutput = (python $ConformanceScript --prepare-artifact $atomicEntry 2>&1 | Out-String).Trim()
$atomicPrepExit = $LASTEXITCODE
if ($atomicPrepExit -ne 0) {
    Write-Host "FAILED: ESM compilation of the atomic_beef library exited with code $atomicPrepExit" -ForegroundColor Red
    Write-Host $atomicPrepOutput
    throw "Stage check failed (see diagnostics above)."
}
$opsPrepOutput = (python $ConformanceScript --prepare-artifact $opsEntry 2>&1 | Out-String).Trim()
$opsPrepExit = $LASTEXITCODE
if ($opsPrepExit -ne 0) {
    Write-Host "FAILED: ESM compilation of the beef_ops library exited with code $opsPrepExit" -ForegroundColor Red
    Write-Host $opsPrepOutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $atomicPrep = $atomicPrepOutput | ConvertFrom-Json
    $opsPrep = $opsPrepOutput | ConvertFrom-Json
} catch {
    Write-Host "FAILED: --prepare-artifact did not emit JSON:" -ForegroundColor Red
    Write-Host $atomicPrepOutput
    Write-Host $opsPrepOutput
    throw "Stage check failed (see diagnostics above)."
}
Write-Host ("compiled artifacts: {0} (cache_hit={1}) + {2} (cache_hit={3})" -f $atomicPrep.artifact, $atomicPrep.cache_hit, $opsPrep.artifact, $opsPrep.cache_hit)

$atomicDriverOutput = (node $wireDriver $atomicPrep.artifact $opsPrep.artifact $atomicFixtures 2>&1 | Out-String).Trim()
$atomicDriverExit = $LASTEXITCODE
if ($atomicDriverExit -ne 0) {
    Write-Host "FAILED: atomic fixture driver exited with code $atomicDriverExit (a lane mismatched)" -ForegroundColor Red
    Write-Host $atomicDriverOutput
    throw "Stage check failed (see diagnostics above)."
}
$atomicReported = @()
$atomicFailLines = @()
foreach ($l in ($atomicDriverOutput -split "`n")) {
    $t = $l.Trim()
    if ($t -match '^PASS (\S+)$') { $atomicReported += $Matches[1] }
    elseif ($t -match '^FAIL ') { $atomicFailLines += $t }
}
$atomicExpected = ($atomicIds | Sort-Object) -join ","
$atomicActual = ($atomicReported | Sort-Object) -join ","
if ($atomicFailLines.Count -gt 0) {
    Write-Host "FAILED: $($atomicFailLines.Count) atomic fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $atomicFailLines) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($atomicActual -ne $atomicExpected) {
    throw "FAILED: atomic driver covered [$atomicActual] but the selected set is [$atomicExpected]; a same-count substitute is not success."
}
Write-Host "atomic fixtures: $($atomicIds.Count), pass: $($atomicReported.Count)" -ForegroundColor Green
}

Invoke-GateStage "[8/8] Script engine fixtures (ESM driver)" {

$engineFixtures = Join-Path (Get-Location) "conformance\fixtures\script-engine\fixtures.jsonl"
$engineDriver = Join-Path (Get-Location) "conformance\script_engine_driver.mjs"
$engineEntry = Join-Path (Get-Location) "pkgs\script\interpreter.bend"
foreach ($p in @($engineFixtures, $engineDriver, $engineEntry)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$engineLines = @(Get-Content -LiteralPath $engineFixtures | Where-Object { $_.Trim().Length -gt 0 })
$engineIds = @()
$lineNo = 0
foreach ($line in $engineLines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $engineIds += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $engineFixtures is not valid JSON or lacks an id"
    }
}
if ($engineIds.Count -eq 0 -or ($engineIds | Sort-Object -Unique).Count -ne $engineIds.Count) {
    throw "FAILED: script-engine fixture set is empty or contains duplicate ids: $engineFixtures"
}
Write-Host "fixture set: $engineFixtures ($($engineLines.Count) fixture(s))"

# Compile the interpreter FRESH from current sources (dependency-aware cache key).
$enginePrepOutput = (python $ConformanceScript --prepare-artifact $engineEntry 2>&1 | Out-String).Trim()
$enginePrepExit = $LASTEXITCODE
if ($enginePrepExit -ne 0) {
    Write-Host "FAILED: ESM compilation of the interpreter library exited with code $enginePrepExit" -ForegroundColor Red
    Write-Host $enginePrepOutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $enginePrep = $enginePrepOutput | ConvertFrom-Json
} catch {
    Write-Host "FAILED: --prepare-artifact did not emit JSON:" -ForegroundColor Red
    Write-Host $enginePrepOutput
    throw "Stage check failed (see diagnostics above)."
}
Write-Host ("compiled artifact: {0} (cache_hit={1}, compiler_seconds={2})" -f $enginePrep.artifact, $enginePrep.cache_hit, $enginePrep.compiler_seconds)

$engineDriverOutput = (node $engineDriver $enginePrep.artifact $engineFixtures 2>&1 | Out-String).Trim()
$engineDriverExit = $LASTEXITCODE
if ($engineDriverExit -ne 0) {
    Write-Host "FAILED: script-engine fixture driver exited with code $engineDriverExit (a lane mismatched)" -ForegroundColor Red
    Write-Host $engineDriverOutput
    throw "Stage check failed (see diagnostics above)."
}
$engineReported = @()
$engineFailLines = @()
foreach ($l in ($engineDriverOutput -split "`n")) {
    $t = $l.Trim()
    if ($t -match '^PASS (\S+)$') { $engineReported += $Matches[1] }
    elseif ($t -match '^FAIL ') { $engineFailLines += $t }
}
$engineExpected = ($engineIds | Sort-Object) -join ","
$engineActual = ($engineReported | Sort-Object) -join ","
if ($engineFailLines.Count -gt 0) {
    Write-Host "FAILED: $($engineFailLines.Count) script-engine fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $engineFailLines) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($engineActual -ne $engineExpected) {
    throw "FAILED: script-engine driver covered [$engineActual] but the selected set is [$engineExpected]; a same-count substitute is not success."
}
Write-Host "script-engine fixtures: $($engineIds.Count), pass: $($engineReported.Count)" -ForegroundColor Green
}

Invoke-GateStage "[9/9] Interface100 fixtures (ESM driver)" {

$ifaceFixtures = Join-Path (Get-Location) "conformance\fixtures\interface100\fixtures.jsonl"
$ifaceDriver = Join-Path (Get-Location) "conformance\interface100_driver.mjs"
$ifaceEntry = Join-Path (Get-Location) "pkgs\wallet\interface100.bend"
foreach ($p in @($ifaceFixtures, $ifaceDriver, $ifaceEntry)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$ifaceLines = @(Get-Content -LiteralPath $ifaceFixtures | Where-Object { $_.Trim().Length -gt 0 })
$ifaceIds = @()
$lineNo = 0
foreach ($line in $ifaceLines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $ifaceIds += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $ifaceFixtures is not valid JSON or lacks an id"
    }
}
if ($ifaceIds.Count -eq 0 -or ($ifaceIds | Sort-Object -Unique).Count -ne $ifaceIds.Count) {
    throw "FAILED: interface100 fixture set is empty or contains duplicate ids: $ifaceFixtures"
}
Write-Host "fixture set: $ifaceFixtures ($($ifaceLines.Count) fixture(s))"

# Compile the module FRESH from current sources (dependency-aware cache key).
$ifacePrepOutput = (python $ConformanceScript --prepare-artifact $ifaceEntry 2>&1 | Out-String).Trim()
$ifacePrepExit = $LASTEXITCODE
if ($ifacePrepExit -ne 0) {
    Write-Host "FAILED: ESM compilation of the interface100 module exited with code $ifacePrepExit" -ForegroundColor Red
    Write-Host $ifacePrepOutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $ifacePrep = $ifacePrepOutput | ConvertFrom-Json
} catch {
    Write-Host "FAILED: --prepare-artifact did not emit JSON:" -ForegroundColor Red
    Write-Host $ifacePrepOutput
    throw "Stage check failed (see diagnostics above)."
}
Write-Host ("compiled artifact: {0} (cache_hit={1}, compiler_seconds={2})" -f $ifacePrep.artifact, $ifacePrep.cache_hit, $ifacePrep.compiler_seconds)

$ifaceDriverOutput = (node $ifaceDriver $ifacePrep.artifact $ifaceFixtures 2>&1 | Out-String).Trim()
$ifaceDriverExit = $LASTEXITCODE
if ($ifaceDriverExit -ne 0) {
    Write-Host "FAILED: interface100 fixture driver exited with code $ifaceDriverExit (a lane mismatched)" -ForegroundColor Red
    Write-Host $ifaceDriverOutput
    throw "Stage check failed (see diagnostics above)."
}
$ifaceReported = @()
$ifaceFailLines = @()
foreach ($l in ($ifaceDriverOutput -split "`n")) {
    $t = $l.Trim()
    if ($t -match '^PASS (\S+)$') { $ifaceReported += $Matches[1] }
    elseif ($t -match '^FAIL ') { $ifaceFailLines += $t }
}
$ifaceExpected = ($ifaceIds | Sort-Object) -join ","
$ifaceActual = ($ifaceReported | Sort-Object) -join ","
if ($ifaceFailLines.Count -gt 0) {
    Write-Host "FAILED: $($ifaceFailLines.Count) interface100 fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $ifaceFailLines) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($ifaceActual -ne $ifaceExpected) {
    throw "FAILED: interface100 driver covered [$ifaceActual] but the selected set is [$ifaceExpected]; a same-count substitute is not success."
}
Write-Host "interface100 fixtures: $($ifaceIds.Count), pass: $($ifaceReported.Count)" -ForegroundColor Green
}

Invoke-GateStage "[10/10] BRC-43-derive fixtures (ESM driver)" {

$deriveFixtures = Join-Path (Get-Location) "conformance\fixtures\brc43-derive\fixtures.jsonl"
$deriveDriver = Join-Path (Get-Location) "conformance\brc43_derive_driver.mjs"
$deriveEntry = Join-Path (Get-Location) "pkgs\crypto\brc43_contract.bend"
foreach ($p in @($deriveFixtures, $deriveDriver, $deriveEntry)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$deriveLines = @(Get-Content -LiteralPath $deriveFixtures | Where-Object { $_.Trim().Length -gt 0 })
$deriveIds = @()
$lineNo = 0
foreach ($line in $deriveLines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $deriveIds += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $deriveFixtures is not valid JSON or lacks an id"
    }
}
if ($deriveIds.Count -eq 0 -or ($deriveIds | Sort-Object -Unique).Count -ne $deriveIds.Count) {
    throw "FAILED: brc43-derive fixture set is empty or contains duplicate ids: $deriveFixtures"
}
Write-Host "fixture set: $deriveFixtures ($($deriveLines.Count) fixture(s))"

# Compile the boundary module FRESH from current sources (dependency-aware cache key).
$derivePrepOutput = (python $ConformanceScript --prepare-artifact $deriveEntry 2>&1 | Out-String).Trim()
$derivePrepExit = $LASTEXITCODE
if ($derivePrepExit -ne 0) {
    Write-Host "FAILED: ESM compilation of the brc43_contract module exited with code $derivePrepExit" -ForegroundColor Red
    Write-Host $derivePrepOutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $derivePrep = $derivePrepOutput | ConvertFrom-Json
} catch {
    Write-Host "FAILED: --prepare-artifact did not emit JSON:" -ForegroundColor Red
    Write-Host $derivePrepOutput
    throw "Stage check failed (see diagnostics above)."
}
Write-Host ("compiled artifact: {0} (cache_hit={1}, compiler_seconds={2})" -f $derivePrep.artifact, $derivePrep.cache_hit, $derivePrep.compiler_seconds)

$deriveDriverOutput = (node $deriveDriver $derivePrep.artifact $deriveFixtures 2>&1 | Out-String).Trim()
$deriveDriverExit = $LASTEXITCODE
if ($deriveDriverExit -ne 0) {
    Write-Host "FAILED: brc43-derive fixture driver exited with code $deriveDriverExit (a lane mismatched)" -ForegroundColor Red
    Write-Host $deriveDriverOutput
    throw "Stage check failed (see diagnostics above)."
}
$deriveReported = @()
$deriveFailLines = @()
foreach ($l in ($deriveDriverOutput -split "`n")) {
    $t = $l.Trim()
    if ($t -match '^PASS (\S+)$') { $deriveReported += $Matches[1] }
    elseif ($t -match '^FAIL ') { $deriveFailLines += $t }
}
$deriveExpected = ($deriveIds | Sort-Object) -join ","
$deriveActual = ($deriveReported | Sort-Object) -join ","
if ($deriveFailLines.Count -gt 0) {
    Write-Host "FAILED: $($deriveFailLines.Count) brc43-derive fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $deriveFailLines) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($deriveActual -ne $deriveExpected) {
    throw "FAILED: brc43-derive driver covered [$deriveActual] but the selected set is [$deriveExpected]; a same-count substitute is not success."
}
Write-Host "brc43-derive fixtures: $($deriveIds.Count), pass: $($deriveReported.Count)" -ForegroundColor Green
}

Invoke-GateStage "[11/11] Wallet-amounts fixtures (ESM driver)" {

$amountsFixtures = Join-Path (Get-Location) "conformance\fixtures\wallet-amounts\fixtures.jsonl"
$amountsDriver = Join-Path (Get-Location) "conformance\wallet_amounts_driver.mjs"
$amountsEntry = Join-Path (Get-Location) "pkgs\wallet\amounts.bend"
foreach ($p in @($amountsFixtures, $amountsDriver, $amountsEntry)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$amountsLines = @(Get-Content -LiteralPath $amountsFixtures | Where-Object { $_.Trim().Length -gt 0 })
$amountsIds = @()
$lineNo = 0
foreach ($line in $amountsLines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $amountsIds += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $amountsFixtures is not valid JSON or lacks an id"
    }
}
if ($amountsIds.Count -eq 0 -or ($amountsIds | Sort-Object -Unique).Count -ne $amountsIds.Count) {
    throw "FAILED: wallet-amounts fixture set is empty or contains duplicate ids: $amountsFixtures"
}
Write-Host "fixture set: $amountsFixtures ($($amountsLines.Count) fixture(s))"

# Compile the module FRESH from current sources (dependency-aware cache key).
$amountsPrepOutput = (python $ConformanceScript --prepare-artifact $amountsEntry 2>&1 | Out-String).Trim()
$amountsPrepExit = $LASTEXITCODE
if ($amountsPrepExit -ne 0) {
    Write-Host "FAILED: ESM compilation of the amounts module exited with code $amountsPrepExit" -ForegroundColor Red
    Write-Host $amountsPrepOutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $amountsPrep = $amountsPrepOutput | ConvertFrom-Json
} catch {
    Write-Host "FAILED: --prepare-artifact did not emit JSON:" -ForegroundColor Red
    Write-Host $amountsPrepOutput
    throw "Stage check failed (see diagnostics above)."
}
Write-Host ("compiled artifact: {0} (cache_hit={1}, compiler_seconds={2})" -f $amountsPrep.artifact, $amountsPrep.cache_hit, $amountsPrep.compiler_seconds)

$amountsDriverOutput = (node $amountsDriver $amountsPrep.artifact $amountsFixtures 2>&1 | Out-String).Trim()
$amountsDriverExit = $LASTEXITCODE
if ($amountsDriverExit -ne 0) {
    Write-Host "FAILED: wallet-amounts fixture driver exited with code $amountsDriverExit (a lane mismatched)" -ForegroundColor Red
    Write-Host $amountsDriverOutput
    throw "Stage check failed (see diagnostics above)."
}
$amountsReported = @()
$amountsFailLines = @()
foreach ($l in ($amountsDriverOutput -split "`n")) {
    $t = $l.Trim()
    if ($t -match '^PASS (\S+)$') { $amountsReported += $Matches[1] }
    elseif ($t -match '^FAIL ') { $amountsFailLines += $t }
}
$amountsExpected = ($amountsIds | Sort-Object) -join ","
$amountsActual = ($amountsReported | Sort-Object) -join ","
if ($amountsFailLines.Count -gt 0) {
    Write-Host "FAILED: $($amountsFailLines.Count) wallet-amounts fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $amountsFailLines) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($amountsActual -ne $amountsExpected) {
    throw "FAILED: wallet-amounts driver covered [$amountsActual] but the selected set is [$amountsExpected]; a same-count substitute is not success."
}
Write-Host "wallet-amounts fixtures: $($amountsIds.Count), pass: $($amountsReported.Count)" -ForegroundColor Green
}

Invoke-GateStage "[12/16] KDF fixtures (Bend runner)" {

$kdffixtures = Join-Path (Get-Location) "conformance\fixtures\kdf\fixtures.jsonl"
$kdfrunner = Join-Path (Get-Location) "conformance\kdf_runner.bend"
foreach ($p in @($kdffixtures, $kdfrunner)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$kdflines = @(Get-Content -LiteralPath $kdffixtures | Where-Object { $_.Trim().Length -gt 0 })
$kdfids = @()
$lineNo = 0
foreach ($line in $kdflines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $kdfids += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $kdffixtures is not valid JSON or lacks an id"
    }
}
if ($kdfids.Count -eq 0 -or ($kdfids | Sort-Object -Unique).Count -ne $kdfids.Count) {
    throw "FAILED: kdf fixture set is empty or contains duplicate ids: $kdffixtures"
}
Write-Host "fixture set: $kdffixtures ($($kdflines.Count) fixture(s))"

# Remove the previous report first: a stale report is never accepted.
$kdfreportFile = Join-Path (Get-Location) ".scratch\conformancekdf.json"
if (Test-Path -LiteralPath $kdfreportFile) {
    Remove-Item -LiteralPath $kdfreportFile -Force
}

$kdfoutput = (python $ConformanceScript --fixtures $kdffixtures --runner $kdfrunner --report $kdfreportFile 2>&1 | Out-String).Trim()
$kdfexit = $LASTEXITCODE
if ($kdfexit -ne 0) {
    Write-Host "FAILED: kdf conformance runner exited with code $kdfexit" -ForegroundColor Red
    Write-Host $kdfoutput
    throw "Stage check failed (see diagnostics above)."
}
if (-not (Test-Path -LiteralPath $kdfreportFile)) {
    Write-Host "FAILED: kdf runner produced no report (expected $kdfreportFile); refusing to infer success from partial output." -ForegroundColor Red
    Write-Host $kdfoutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $kdfreport = Get-Content -LiteralPath $kdfreportFile -Raw | ConvertFrom-Json
} catch {
    throw "FAILED: kdf report is not valid JSON: $kdfreportFile"
}
$kdfprovenance = @()
if ([string]::IsNullOrWhiteSpace([string]$kdfreport.backend)) { $kdfprovenance += "missing backend" }
if ([string]$kdfreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $kdfprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
if ([string]::IsNullOrWhiteSpace([string]$kdfreport.toolchain)) { $kdfprovenance += "missing toolchain identity" }
if ($null -eq $kdfreport.run_exit_code) { $kdfprovenance += "missing run_exit_code" }
if ($null -eq $kdfreport.compile_exit_code -and "$($kdfreport.backend)" -ne "interpreter") { $kdfprovenance += "missing compile_exit_code" }
if (-not (Test-NonNegativeNumber $kdfreport.compiler_seconds)) { $kdfprovenance += "compiler_seconds missing or negative" }
if (-not (Test-NonNegativeNumber $kdfreport.run_seconds)) { $kdfprovenance += "run_seconds missing or negative" }
if ($null -eq $kdfreport.peak_rss_kb) { $kdfprovenance += "missing peak_rss_kb" }
$kdfidsOk = ($kdfreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $kdfreport.fixture_ids)
if (-not $kdfidsOk) { $kdfprovenance += "missing fixture_ids" }
if ($kdfprovenance.Count -gt 0) {
    Write-Host "FAILED: kdf report provenance is incomplete:" -ForegroundColor Red
    foreach ($p in $kdfprovenance) { Write-Host "  - $p" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
$kdfreportIds = @($kdfreport.fixture_ids | ForEach-Object { [string]$_ })
$kdfexpected = ($kdfids | Sort-Object) -join ","
$kdfactual = ($kdfreportIds | Sort-Object) -join ","
if ($kdfactual -ne $kdfexpected) {
    Write-Host "FAILED: kdf report covers [$kdfactual] but the selected set is [$kdfexpected]; a same-count substitute is not success." -ForegroundColor Red
    Write-Host $kdfoutput
    throw "Stage check failed (see diagnostics above)."
}
$kdffailures = @($kdfreport.failures)
if ($kdfreport.fail_count -ne 0 -or $kdffailures.Count -ne 0) {
    Write-Host "FAILED: $($kdfreport.fail_count) kdf fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $kdffailures) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($kdfreport.pass -ne $kdfreport.fixtures) {
    throw "FAILED: $($kdfreport.pass)/$($kdfreport.fixtures) kdf fixtures passed."
}
Write-Host ("kdf fixtures: {0}, pass: {1}, backend={2} compiler_seconds={3} run_seconds={4}" -f $kdfreport.fixtures, $kdfreport.pass, $kdfreport.backend, $kdfreport.compiler_seconds, $kdfreport.run_seconds) -ForegroundColor Green
}

Invoke-GateStage "[13/16] AES-GCM fixtures (Bend runner)" {

$aesgcmfixtures = Join-Path (Get-Location) "conformance\fixtures\aesgcm\fixtures.jsonl"
$aesgcmrunner = Join-Path (Get-Location) "conformance\aesgcm_runner.bend"
foreach ($p in @($aesgcmfixtures, $aesgcmrunner)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$aesgcmlines = @(Get-Content -LiteralPath $aesgcmfixtures | Where-Object { $_.Trim().Length -gt 0 })
$aesgcmids = @()
$lineNo = 0
foreach ($line in $aesgcmlines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $aesgcmids += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $aesgcmfixtures is not valid JSON or lacks an id"
    }
}
if ($aesgcmids.Count -eq 0 -or ($aesgcmids | Sort-Object -Unique).Count -ne $aesgcmids.Count) {
    throw "FAILED: aesgcm fixture set is empty or contains duplicate ids: $aesgcmfixtures"
}
Write-Host "fixture set: $aesgcmfixtures ($($aesgcmlines.Count) fixture(s))"

# Remove the previous report first: a stale report is never accepted.
$aesgcmreportFile = Join-Path (Get-Location) ".scratch\conformanceaesgcm.json"
if (Test-Path -LiteralPath $aesgcmreportFile) {
    Remove-Item -LiteralPath $aesgcmreportFile -Force
}

$aesgcmoutput = (python $ConformanceScript --fixtures $aesgcmfixtures --runner $aesgcmrunner --report $aesgcmreportFile 2>&1 | Out-String).Trim()
$aesgcmexit = $LASTEXITCODE
if ($aesgcmexit -ne 0) {
    Write-Host "FAILED: aesgcm conformance runner exited with code $aesgcmexit" -ForegroundColor Red
    Write-Host $aesgcmoutput
    throw "Stage check failed (see diagnostics above)."
}
if (-not (Test-Path -LiteralPath $aesgcmreportFile)) {
    Write-Host "FAILED: aesgcm runner produced no report (expected $aesgcmreportFile); refusing to infer success from partial output." -ForegroundColor Red
    Write-Host $aesgcmoutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $aesgcmreport = Get-Content -LiteralPath $aesgcmreportFile -Raw | ConvertFrom-Json
} catch {
    throw "FAILED: aesgcm report is not valid JSON: $aesgcmreportFile"
}
$aesgcmprovenance = @()
if ([string]::IsNullOrWhiteSpace([string]$aesgcmreport.backend)) { $aesgcmprovenance += "missing backend" }
if ([string]$aesgcmreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $aesgcmprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
if ([string]::IsNullOrWhiteSpace([string]$aesgcmreport.toolchain)) { $aesgcmprovenance += "missing toolchain identity" }
if ($null -eq $aesgcmreport.run_exit_code) { $aesgcmprovenance += "missing run_exit_code" }
if ($null -eq $aesgcmreport.compile_exit_code -and "$($aesgcmreport.backend)" -ne "interpreter") { $aesgcmprovenance += "missing compile_exit_code" }
if (-not (Test-NonNegativeNumber $aesgcmreport.compiler_seconds)) { $aesgcmprovenance += "compiler_seconds missing or negative" }
if (-not (Test-NonNegativeNumber $aesgcmreport.run_seconds)) { $aesgcmprovenance += "run_seconds missing or negative" }
if ($null -eq $aesgcmreport.peak_rss_kb) { $aesgcmprovenance += "missing peak_rss_kb" }
$aesgcmidsOk = ($aesgcmreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $aesgcmreport.fixture_ids)
if (-not $aesgcmidsOk) { $aesgcmprovenance += "missing fixture_ids" }
if ($aesgcmprovenance.Count -gt 0) {
    Write-Host "FAILED: aesgcm report provenance is incomplete:" -ForegroundColor Red
    foreach ($p in $aesgcmprovenance) { Write-Host "  - $p" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
$aesgcmreportIds = @($aesgcmreport.fixture_ids | ForEach-Object { [string]$_ })
$aesgcmexpected = ($aesgcmids | Sort-Object) -join ","
$aesgcmactual = ($aesgcmreportIds | Sort-Object) -join ","
if ($aesgcmactual -ne $aesgcmexpected) {
    Write-Host "FAILED: aesgcm report covers [$aesgcmactual] but the selected set is [$aesgcmexpected]; a same-count substitute is not success." -ForegroundColor Red
    Write-Host $aesgcmoutput
    throw "Stage check failed (see diagnostics above)."
}
$aesgcmfailures = @($aesgcmreport.failures)
if ($aesgcmreport.fail_count -ne 0 -or $aesgcmfailures.Count -ne 0) {
    Write-Host "FAILED: $($aesgcmreport.fail_count) aesgcm fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $aesgcmfailures) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($aesgcmreport.pass -ne $aesgcmreport.fixtures) {
    throw "FAILED: $($aesgcmreport.pass)/$($aesgcmreport.fixtures) aesgcm fixtures passed."
}
Write-Host ("aesgcm fixtures: {0}, pass: {1}, backend={2} compiler_seconds={3} run_seconds={4}" -f $aesgcmreport.fixtures, $aesgcmreport.pass, $aesgcmreport.backend, $aesgcmreport.compiler_seconds, $aesgcmreport.run_seconds) -ForegroundColor Green
}

Invoke-GateStage "[14/16] BRC-77/78 messages fixtures (Bend runner)" {

$messagesfixtures = Join-Path (Get-Location) "conformance\fixtures\messages\fixtures.jsonl"
$messagesrunner = Join-Path (Get-Location) "conformance\messages_runner.bend"
foreach ($p in @($messagesfixtures, $messagesrunner)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$messageslines = @(Get-Content -LiteralPath $messagesfixtures | Where-Object { $_.Trim().Length -gt 0 })
$messagesids = @()
$lineNo = 0
foreach ($line in $messageslines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $messagesids += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $messagesfixtures is not valid JSON or lacks an id"
    }
}
if ($messagesids.Count -eq 0 -or ($messagesids | Sort-Object -Unique).Count -ne $messagesids.Count) {
    throw "FAILED: messages fixture set is empty or contains duplicate ids: $messagesfixtures"
}
Write-Host "fixture set: $messagesfixtures ($($messageslines.Count) fixture(s))"

# Remove the previous report first: a stale report is never accepted.
$messagesreportFile = Join-Path (Get-Location) ".scratch\conformancemessages.json"
if (Test-Path -LiteralPath $messagesreportFile) {
    Remove-Item -LiteralPath $messagesreportFile -Force
}

$messagesoutput = (python $ConformanceScript --fixtures $messagesfixtures --runner $messagesrunner --report $messagesreportFile 2>&1 | Out-String).Trim()
$messagesexit = $LASTEXITCODE
if ($messagesexit -ne 0) {
    Write-Host "FAILED: messages conformance runner exited with code $messagesexit" -ForegroundColor Red
    Write-Host $messagesoutput
    throw "Stage check failed (see diagnostics above)."
}
if (-not (Test-Path -LiteralPath $messagesreportFile)) {
    Write-Host "FAILED: messages runner produced no report (expected $messagesreportFile); refusing to infer success from partial output." -ForegroundColor Red
    Write-Host $messagesoutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $messagesreport = Get-Content -LiteralPath $messagesreportFile -Raw | ConvertFrom-Json
} catch {
    throw "FAILED: messages report is not valid JSON: $messagesreportFile"
}
$messagesprovenance = @()
if ([string]::IsNullOrWhiteSpace([string]$messagesreport.backend)) { $messagesprovenance += "missing backend" }
if ([string]$messagesreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $messagesprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
if ([string]::IsNullOrWhiteSpace([string]$messagesreport.toolchain)) { $messagesprovenance += "missing toolchain identity" }
if ($null -eq $messagesreport.run_exit_code) { $messagesprovenance += "missing run_exit_code" }
if ($null -eq $messagesreport.compile_exit_code -and "$($messagesreport.backend)" -ne "interpreter") { $messagesprovenance += "missing compile_exit_code" }
if (-not (Test-NonNegativeNumber $messagesreport.compiler_seconds)) { $messagesprovenance += "compiler_seconds missing or negative" }
if (-not (Test-NonNegativeNumber $messagesreport.run_seconds)) { $messagesprovenance += "run_seconds missing or negative" }
if ($null -eq $messagesreport.peak_rss_kb) { $messagesprovenance += "missing peak_rss_kb" }
$messagesidsOk = ($messagesreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $messagesreport.fixture_ids)
if (-not $messagesidsOk) { $messagesprovenance += "missing fixture_ids" }
if ($messagesprovenance.Count -gt 0) {
    Write-Host "FAILED: messages report provenance is incomplete:" -ForegroundColor Red
    foreach ($p in $messagesprovenance) { Write-Host "  - $p" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
$messagesreportIds = @($messagesreport.fixture_ids | ForEach-Object { [string]$_ })
$messagesexpected = ($messagesids | Sort-Object) -join ","
$messagesactual = ($messagesreportIds | Sort-Object) -join ","
if ($messagesactual -ne $messagesexpected) {
    Write-Host "FAILED: messages report covers [$messagesactual] but the selected set is [$messagesexpected]; a same-count substitute is not success." -ForegroundColor Red
    Write-Host $messagesoutput
    throw "Stage check failed (see diagnostics above)."
}
$messagesfailures = @($messagesreport.failures)
if ($messagesreport.fail_count -ne 0 -or $messagesfailures.Count -ne 0) {
    Write-Host "FAILED: $($messagesreport.fail_count) messages fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $messagesfailures) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($messagesreport.pass -ne $messagesreport.fixtures) {
    throw "FAILED: $($messagesreport.pass)/$($messagesreport.fixtures) messages fixtures passed."
}
Write-Host ("messages fixtures: {0}, pass: {1}, backend={2} compiler_seconds={3} run_seconds={4}" -f $messagesreport.fixtures, $messagesreport.pass, $messagesreport.backend, $messagesreport.compiler_seconds, $messagesreport.run_seconds) -ForegroundColor Green
}

Invoke-GateStage "[15/16] BRC-52/53 certificates fixtures (Bend runner)" {

$certificatesfixtures = Join-Path (Get-Location) "conformance\fixtures\certificates\fixtures.jsonl"
$certificatesrunner = Join-Path (Get-Location) "conformance\certificates_runner.bend"
foreach ($p in @($certificatesfixtures, $certificatesrunner)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$certificateslines = @(Get-Content -LiteralPath $certificatesfixtures | Where-Object { $_.Trim().Length -gt 0 })
$certificatesids = @()
$lineNo = 0
foreach ($line in $certificateslines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $certificatesids += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $certificatesfixtures is not valid JSON or lacks an id"
    }
}
if ($certificatesids.Count -eq 0 -or ($certificatesids | Sort-Object -Unique).Count -ne $certificatesids.Count) {
    throw "FAILED: certificates fixture set is empty or contains duplicate ids: $certificatesfixtures"
}
Write-Host "fixture set: $certificatesfixtures ($($certificateslines.Count) fixture(s))"

# Remove the previous report first: a stale report is never accepted.
$certificatesreportFile = Join-Path (Get-Location) ".scratch\conformancecertificates.json"
if (Test-Path -LiteralPath $certificatesreportFile) {
    Remove-Item -LiteralPath $certificatesreportFile -Force
}

$certificatesoutput = (python $ConformanceScript --fixtures $certificatesfixtures --runner $certificatesrunner --report $certificatesreportFile 2>&1 | Out-String).Trim()
$certificatesexit = $LASTEXITCODE
if ($certificatesexit -ne 0) {
    Write-Host "FAILED: certificates conformance runner exited with code $certificatesexit" -ForegroundColor Red
    Write-Host $certificatesoutput
    throw "Stage check failed (see diagnostics above)."
}
if (-not (Test-Path -LiteralPath $certificatesreportFile)) {
    Write-Host "FAILED: certificates runner produced no report (expected $certificatesreportFile); refusing to infer success from partial output." -ForegroundColor Red
    Write-Host $certificatesoutput
    throw "Stage check failed (see diagnostics above)."
}
try {
    $certificatesreport = Get-Content -LiteralPath $certificatesreportFile -Raw | ConvertFrom-Json
} catch {
    throw "FAILED: certificates report is not valid JSON: $certificatesreportFile"
}
$certificatesprovenance = @()
if ([string]::IsNullOrWhiteSpace([string]$certificatesreport.backend)) { $certificatesprovenance += "missing backend" }
if ([string]$certificatesreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $certificatesprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
if ([string]::IsNullOrWhiteSpace([string]$certificatesreport.toolchain)) { $certificatesprovenance += "missing toolchain identity" }
if ($null -eq $certificatesreport.run_exit_code) { $certificatesprovenance += "missing run_exit_code" }
if ($null -eq $certificatesreport.compile_exit_code -and "$($certificatesreport.backend)" -ne "interpreter") { $certificatesprovenance += "missing compile_exit_code" }
if (-not (Test-NonNegativeNumber $certificatesreport.compiler_seconds)) { $certificatesprovenance += "compiler_seconds missing or negative" }
if (-not (Test-NonNegativeNumber $certificatesreport.run_seconds)) { $certificatesprovenance += "run_seconds missing or negative" }
if ($null -eq $certificatesreport.peak_rss_kb) { $certificatesprovenance += "missing peak_rss_kb" }
$certificatesidsOk = ($certificatesreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $certificatesreport.fixture_ids)
if (-not $certificatesidsOk) { $certificatesprovenance += "missing fixture_ids" }
if ($certificatesprovenance.Count -gt 0) {
    Write-Host "FAILED: certificates report provenance is incomplete:" -ForegroundColor Red
    foreach ($p in $certificatesprovenance) { Write-Host "  - $p" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
$certificatesreportIds = @($certificatesreport.fixture_ids | ForEach-Object { [string]$_ })
$certificatesexpected = ($certificatesids | Sort-Object) -join ","
$certificatesactual = ($certificatesreportIds | Sort-Object) -join ","
if ($certificatesactual -ne $certificatesexpected) {
    Write-Host "FAILED: certificates report covers [$certificatesactual] but the selected set is [$certificatesexpected]; a same-count substitute is not success." -ForegroundColor Red
    Write-Host $certificatesoutput
    throw "Stage check failed (see diagnostics above)."
}
$certificatesfailures = @($certificatesreport.failures)
if ($certificatesreport.fail_count -ne 0 -or $certificatesfailures.Count -ne 0) {
    Write-Host "FAILED: $($certificatesreport.fail_count) certificates fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $certificatesfailures) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($certificatesreport.pass -ne $certificatesreport.fixtures) {
    throw "FAILED: $($certificatesreport.pass)/$($certificatesreport.fixtures) certificates fixtures passed."
}
Write-Host ("certificates fixtures: {0}, pass: {1}, backend={2} compiler_seconds={3} run_seconds={4}" -f $certificatesreport.fixtures, $certificatesreport.pass, $certificatesreport.backend, $certificatesreport.compiler_seconds, $certificatesreport.run_seconds) -ForegroundColor Green
}

Invoke-GateStage "[16/16] BRC-100 wallet-action lifecycle fixtures (Bend runner)" {

$actions100fixtures = Join-Path (Get-Location) "conformance\fixtures\actions100\fixtures.jsonl"
$actions100runner = Join-Path (Get-Location) "conformance\actions100_runner.bend"
foreach ($p in @($actions100fixtures, $actions100runner)) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}
$actions100lines = @(Get-Content -LiteralPath $actions100fixtures | Where-Object { $_.Trim().Length -gt 0 })
$actions100ids = @()
$lineNo = 0
foreach ($line in $actions100lines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $actions100ids += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $actions100fixtures is not valid JSON or lacks an id"
    }
}
if ($actions100ids.Count -eq 0 -or ($actions100ids | Sort-Object -Unique).Count -ne $actions100ids.Count) {
    throw "FAILED: actions100 fixture set is empty or contains duplicate ids: $actions100fixtures"
}
Write-Host "fixture set: $actions100fixtures ($($actions100lines.Count) fixture(s))"

# Remove the previous report first: a stale report is never accepted.
$actions100reportFile = Join-Path (Get-Location) ".scratch\conformanceactions100.json"
if (Test-Path -LiteralPath $actions100reportFile) {
    Remove-Item -LiteralPath $actions100reportFile -Force
}

$actions100output = (python $ConformanceScript --fixtures $actions100fixtures --runner $actions100runner --report $actions100reportFile 2>&1 | Out-String).Trim()
$actions100exit = $LASTEXITCODE
if ($actions100exit -ne 0) {
    Write-Host "FAILED: actions100 conformance runner exited with code $actions100exit" -ForegroundColor Red
    Write-Host $actions100output
    throw "Stage check failed (see diagnostics above)."
}
if (-not (Test-Path -LiteralPath $actions100reportFile)) {
    Write-Host "FAILED: actions100 runner produced no report (expected $actions100reportFile); refusing to infer success from partial output." -ForegroundColor Red
    Write-Host $actions100output
    throw "Stage check failed (see diagnostics above)."
}
try {
    $actions100report = Get-Content -LiteralPath $actions100reportFile -Raw | ConvertFrom-Json
} catch {
    throw "FAILED: actions100 report is not valid JSON: $actions100reportFile"
}
$actions100provenance = @()
if ([string]::IsNullOrWhiteSpace([string]$actions100report.backend)) { $actions100provenance += "missing backend" }
if ([string]$actions100report.source_sha256 -notmatch '^[0-9a-f]{64}$') { $actions100provenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
if ([string]::IsNullOrWhiteSpace([string]$actions100report.toolchain)) { $actions100provenance += "missing toolchain identity" }
if ($null -eq $actions100report.run_exit_code) { $actions100provenance += "missing run_exit_code" }
if ($null -eq $actions100report.compile_exit_code -and "$($actions100report.backend)" -ne "interpreter") { $actions100provenance += "missing compile_exit_code" }
if (-not (Test-NonNegativeNumber $actions100report.compiler_seconds)) { $actions100provenance += "compiler_seconds missing or negative" }
if (-not (Test-NonNegativeNumber $actions100report.run_seconds)) { $actions100provenance += "run_seconds missing or negative" }
if ($null -eq $actions100report.peak_rss_kb) { $actions100provenance += "missing peak_rss_kb" }
$actions100idsOk = ($actions100report.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $actions100report.fixture_ids)
if (-not $actions100idsOk) { $actions100provenance += "missing fixture_ids" }
if ($actions100provenance.Count -gt 0) {
    Write-Host "FAILED: actions100 report provenance is incomplete:" -ForegroundColor Red
    foreach ($p in $actions100provenance) { Write-Host "  - $p" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
$actions100reportIds = @($actions100report.fixture_ids | ForEach-Object { [string]$_ })
$actions100expected = ($actions100ids | Sort-Object) -join ","
$actions100actual = ($actions100reportIds | Sort-Object) -join ","
if ($actions100actual -ne $actions100expected) {
    Write-Host "FAILED: actions100 report covers [$actions100actual] but the selected set is [$actions100expected]; a same-count substitute is not success." -ForegroundColor Red
    Write-Host $actions100output
    throw "Stage check failed (see diagnostics above)."
}
$actions100failures = @($actions100report.failures)
if ($actions100report.fail_count -ne 0 -or $actions100failures.Count -ne 0) {
    Write-Host "FAILED: $($actions100report.fail_count) actions100 fixture(s) failed:" -ForegroundColor Red
    foreach ($f in $actions100failures) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
if ($actions100report.pass -ne $actions100report.fixtures) {
    throw "FAILED: $($actions100report.pass)/$($actions100report.fixtures) actions100 fixtures passed."
}
Write-Host ("actions100 fixtures: {0}, pass: {1}, backend={2} compiler_seconds={3} run_seconds={4}" -f $actions100report.fixtures, $actions100report.pass, $actions100report.backend, $actions100report.compiler_seconds, $actions100report.run_seconds) -ForegroundColor Green
# ==============================================================================
# === [17/17] Offline verify CLI fixtures + A3 retained checks ===
#   - A3 fresh-caller probe: conformance/library_fresh_caller.bend type-checks
#     the public surface as an external caller (bend --check-only)
#   - A3 widened import-graph audit (scripts/audit_library_graph.py)
#   - the CLI core is emitted FRESH via run_bounded.py into a fresh build root
#   - conformance/fixtures/batch-v-main/verify/test-cli.mjs launches the
#     public command (cli/verify.mjs) as a subprocess per fixture case.
#     exact fixture-id-set accounting; any failure fails the stage
# ==============================================================================
}

Invoke-GateStage "[17/17] Offline verify CLI fixtures + A3 retained checks" {

$cliDistro = if ($env:BSV_WSL_DISTRO) { $env:BSV_WSL_DISTRO } else { '' }
$cliPrefix = if ($cliDistro) { @('-d', $cliDistro) } else { @() }
foreach ($p in @("cli\verify.mjs", "cli\verify_core.bend", "cli\README.md", "library.bend", "scripts\audit_library_graph.py", "scripts\run_bounded.py", "conformance\library_fresh_caller.bend", "conformance\fixtures\batch-v-main\verify\test-cli.mjs", "conformance\fixtures\batch-v-main\verify\fixtures.jsonl", "conformance\fixtures\batch-v-main\verify\generate_fixtures.py", "conformance\fixtures\batch-v-main\verify\pins.json")) {
    if (-not (Test-Path -LiteralPath $p)) {
        throw "FAILED: required file not found: $p"
    }
}

# --- A3 retained: fresh-caller type probe
$a3ProbeRaw = (& wsl.exe @cliPrefix -- python3 (Cli-WslPath "scripts\run_bounded.py") --label verifycli:a3-fresh-caller --cwd (Cli-WslPath ".") -- bend conformance/library_fresh_caller.bend --check-only 2>&1 | Out-String).Trim()
try { $a3Probe = $a3ProbeRaw | ConvertFrom-Json } catch { $a3Probe = $null }
if ($null -eq $a3Probe) {
    Write-Host "FAILED: A3 fresh-caller probe produced no parseable bounded report:" -ForegroundColor Red
    Write-Host ($a3ProbeRaw.Substring(0, [Math]::Min(2000, $a3ProbeRaw.Length)))
    throw "Stage check failed (see diagnostics above)."
}
$a3ProbeText = "$($a3Probe.stdout.head)`n$($a3Probe.stdout.tail)"
if ($a3Probe.exit_code -ne 0 -or ($a3ProbeText -notmatch 'ALL PROOFS CHECK')) {
    Write-Host "FAILED: A3 fresh-caller probe did not type-check cleanly (exit $($a3Probe.exit_code)):" -ForegroundColor Red
    Write-Host $a3ProbeText
    throw "Stage check failed (see diagnostics above)."
}
Write-Host "A3 fresh-caller probe: library.bend type-checks as an external caller" -ForegroundColor Green

# --- A3 retained: widened capability / import-graph audit
$auditOut = (python scripts\audit_library_graph.py 2>&1 | Out-String).Trim()
$auditExit = $LASTEXITCODE
if ($auditExit -ne 0) {
    Write-Host "FAILED: A3 import-graph audit exited with code $auditExit" -ForegroundColor Red
    Write-Host $auditOut
    throw "Stage check failed (see diagnostics above)."
}
Write-Host ("A3 import-graph audit: " + (($auditOut -split "`n") | Select-Object -Last 3 | Out-String).Trim()) -ForegroundColor Green

# --- fresh emission of cli/verify_core.bend into a fresh build root
$verifyCliBuild = Join-Path (Get-Location).Path ".scratch\verify-cli-build"
if (Test-Path -LiteralPath $verifyCliBuild) {
    Remove-Item -LiteralPath $verifyCliBuild -Recurse -Force
}
New-Item -ItemType Directory -Force -Path (Join-Path $verifyCliBuild "esm") | Out-Null
$verifyCoreOut = Join-Path $verifyCliBuild "esm\verify_core.mjs"
$emitRaw = (& wsl.exe @cliPrefix -- python3 (Cli-WslPath "scripts\run_bounded.py") --label verifycli:emit --cwd (Cli-WslPath ".") -- bend cli/verify_core.bend -o (Cli-WslPath $verifyCoreOut) 2>&1 | Out-String).Trim()
try { $emitParsed = $emitRaw | ConvertFrom-Json } catch { $emitParsed = $null }
$verifyCoreSize = if (Test-Path -LiteralPath $verifyCoreOut) { (Get-Item -LiteralPath $verifyCoreOut).Length } else { -1 }
if ($null -eq $emitParsed -or $emitParsed.exit_code -ne 0 -or $verifyCoreSize -le 0) {
    $emitExit = $null; if ($null -ne $emitParsed) { $emitExit = $emitParsed.exit_code }
    Write-Host "FAILED: fresh emission of cli/verify_core.bend did not produce an artifact (exit $emitExit; size $verifyCoreSize):" -ForegroundColor Red
    Write-Host ($emitRaw.Substring(0, [Math]::Min(2000, $emitRaw.Length)))
    throw "Stage check failed (see diagnostics above)."
}
Write-Host ("emitted fresh verify core: {0} ({1} bytes)" -f $verifyCoreOut, $verifyCoreSize) -ForegroundColor Green

# --- the 16-case subprocess acceptance suite
$verifyFixtures = Join-Path (Get-Location).Path "conformance\fixtures\batch-v-main\verify\fixtures.jsonl"
$verifyLines = @(Get-Content -LiteralPath $verifyFixtures | Where-Object { $_.Trim().Length -gt 0 })
$verifyIds = @()
$lineNo = 0
foreach ($line in $verifyLines) {
    $lineNo++
    try {
        $parsed = $line | ConvertFrom-Json
        if ($null -eq $parsed) { throw "null fixture" }
        if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
        $verifyIds += [string]$parsed.id
    } catch {
        throw "FAILED: fixture line $lineNo in $verifyFixtures is not valid JSON or lacks an id"
    }
}
if ($verifyIds.Count -eq 0 -or ($verifyIds | Sort-Object -Unique).Count -ne $verifyIds.Count) {
    throw "FAILED: verify CLI fixture set is empty or contains duplicate ids: $verifyFixtures"
}
Write-Host "fixture set: $verifyFixtures ($($verifyIds.Count) pinned cases)"

$testOut = (node (Join-Path (Get-Location).Path "conformance\fixtures\batch-v-main\verify\test-cli.mjs") --core $verifyCoreOut 2>&1 | Out-String).Trim()
$testExit = $LASTEXITCODE
if ($testExit -ne 0 -or ($testOut -match 'RESULT fail')) {
    Write-Host "FAILED: verify CLI acceptance suite exited with code $testExit" -ForegroundColor Red
    Write-Host $testOut
    $badCases = @([regex]::Matches($testOut, '(?m)^FAIL (\S+)') | ForEach-Object { $_.Groups[1].Value })
    throw "CLI acceptance failed (exit $testExit). Failing cases: $($badCases -join ', ')"
}
$verifyReported = @()
$verifyFailLines = @()
foreach ($l in ($testOut -split "`n")) {
    $t = $l.Trim()
    if ($t -match '^PASS (\S+)$') { $verifyReported += $Matches[1] }
    elseif ($t -match '^FAIL ') { $verifyFailLines += $t }
}
if ($verifyFailLines.Count -gt 0) {
    Write-Host "FAILED: verify CLI acceptance failed for $($verifyFailLines.Count) case(s):" -ForegroundColor Red
    foreach ($f in $verifyFailLines) { Write-Host "  - $f" -ForegroundColor Red }
    throw "Stage check failed (see diagnostics above)."
}
$verifyExpectedSet = ($verifyIds | Sort-Object) -join ","
$verifyActualSet = ($verifyReported | Sort-Object) -join ","
if ($verifyActualSet -ne $verifyExpectedSet) {
    throw "FAILED: verify CLI acceptance covered [$verifyActualSet] but the fixture set is [$verifyExpectedSet]; a same-count substitute is not success."
}
Write-Host "verify CLI fixtures: $($verifyIds.Count), pass: $($verifyReported.Count)" -ForegroundColor Green
}

Invoke-GateStage "[18/18] Batch V retained suites (message codecs and contracts, certificates interop and contract, auth contract)" {
New-Item -ItemType Directory -Force -Path (Join-Path (Get-Location) ".scratch") | Out-Null

# Retained Batch V suites execute with the same fixture contract as
# the main lane: exact id set, duplicate rejection, provenance accounting and
# exact pass accounting; no stage check is skipped or loosened. The auth
# contract suite runs under the interpreter backend on purpose: Bend 2.0.40
# deterministically stack-overflows when this module is compiled to native
# ("the machine stack overflowed"); ESM emits fine. This is disclosed as a
# limitation, not relabeled native evidence.
$workerSuites = @(
    @{
        name      = "worker messages SDK interop"
        fixtures  = "conformance\fixtures\batch-v-worker\messages-interop\fixtures.jsonl"
        runner    = "conformance\messages_runner.bend"
        backend   = "native"
        report    = ".scratch\conformanceworkermessages.json"
    },
    @{
        name      = "worker original SDK message codecs"
        fixtures  = "conformance\fixtures\batch-v-worker\messages-interop\codec_fixtures.jsonl"
        runner    = "conformance\messages_codec_runner.bend"
        backend   = "native"
        report    = ".scratch\conformancemessagescodecs.json"
    }
    @{
        name      = "message transcript contract"
        fixtures  = "conformance\fixtures\messages\contract_fixtures.jsonl"
        runner    = "conformance\messages_contract_runner.bend"
        backend   = "native"
        report    = ".scratch\conformancemessagescontract.json"
    }
    @{
        name      = "certificate structural contract"
        fixtures  = "conformance\fixtures\certificates\contract_fixtures.jsonl"
        runner    = "conformance\certificates_contract_runner.bend"
        backend   = "native"
        report    = ".scratch\conformancecertificatescontract.json"
    }
    @{
        name      = "worker certificates SDK interop"
        fixtures  = "conformance\fixtures\batch-v-worker\certificates-interop\fixtures.jsonl"
        runner    = "conformance\certificates_real_runner.bend"
        backend   = "native"
        report    = ".scratch\conformanceworkercertificates.json"
    },
    @{
        name      = "auth transcript contract"
        fixtures  = "conformance\fixtures\auth\contract_fixtures.jsonl"
        runner    = "conformance\auth_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformanceauthcontract.json"
    }
)
foreach ($suite in $workerSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($sreport.fail_count) $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($sreport.pass)/$($sreport.fixtures) $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[19/19] Batch VI main-lane retained suites (tx-envelopes, graph-sync, overlay-core, overlay-sync)" {

# Four retained Batch VI main-lane suites executed with the same fixture
# contract as the other suites: exact id set, duplicate rejection, provenance
# accounting and exact pass accounting; no stage check is skipped or loosened.
# The overlay-core contract suite runs under the interpreter backend on
# purpose: Bend 2.0.40 deterministically stack-overflows when this module is
# compiled to native ("the machine stack overflowed (a deep recursion, or a
# literal too large to expand)"); disclosed as a limitation, not relabeled
# native evidence.
$batchVISuites = @(
    @{
        name      = "tx-envelopes contract"
        fixtures  = "conformance\fixtures\tx-envelopes\contract_fixtures.jsonl"
        runner    = "conformance\tx_envelopes_contract_runner.bend"
        backend   = "native"
        report    = ".scratch\conformancetxenvelopes.json"
    },
    @{
        name      = "graph-sync contract"
        fixtures  = "conformance\fixtures\graph-sync\contract_fixtures.jsonl"
        runner    = "conformance\graph_sync_contract_runner.bend"
        backend   = "native"
        report    = ".scratch\conformancegraphsync.json"
    },
    @{
        name      = "overlay-core contract"
        fixtures  = "conformance\fixtures\overlay-core\contract_fixtures.jsonl"
        runner    = "conformance\overlay_core_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformanceoverlaycore.json"
    },
    @{
        name      = "overlay-sync contract"
        fixtures  = "conformance\fixtures\overlay-sync\contract_fixtures.jsonl"
        runner    = "conformance\overlay_sync_contract_runner.bend"
        backend   = "native"
        report    = ".scratch\conformanceoverlaysync.json"
    }
)
foreach ($suite in $batchVISuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($sreport.fail_count) $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($sreport.pass)/$($sreport.fixtures) $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[20/20] Batch VI worker-lane retained suites (wallet-crypto, baskets, prompt-errors, identity-app, hd)" {

# Five retained Batch VI worker-lane suites executed with the same fixture
# contract as the other suites: exact id set, duplicate rejection, provenance
# accounting and exact pass accounting; no stage check is skipped or loosened.
# wallet-crypto, prompt-errors, identity-app and hd run under the interpreter
# backend on purpose: Bend 2.0.40 native emission deterministically dies for
# these runner modules ("the machine stack overflowed (a deep recursion, or a
# literal too large to expand)"). baskets supports the native backend and runs
# native. All native evidence uses clang present on the host; the others are
# disclosed interpreter limitations, not relabeled native evidence.
$batchVIWorkerSuites = @(
    @{
        name      = "wallet-crypto contract"
        fixtures  = "conformance\fixtures\wallet-crypto\contract_fixtures.jsonl"
        runner    = "conformance\wallet_crypto_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancewalletcrypto.json"
    },
    @{
        name      = "baskets contract"
        fixtures  = "conformance\fixtures\baskets\contract_fixtures.jsonl"
        runner    = "conformance\baskets_contract_runner.bend"
        backend   = "native"
        report    = ".scratch\conformancebaskets.json"
    },
    @{
        name      = "prompt-errors contract"
        fixtures  = "conformance\fixtures\prompt-errors\contract_fixtures.jsonl"
        runner    = "conformance\prompt_errors_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformanceprompterrors.json"
    },
    @{
        name      = "identity-app contract"
        fixtures  = "conformance\fixtures\identity-app\contract_fixtures.jsonl"
        runner    = "conformance\identity_app_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformanceidentityapp.json"
    },
    @{
        name      = "hd contract"
        fixtures  = "conformance\fixtures\hd\contract_fixtures.jsonl"
        runner    = "conformance\hd_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancehd.json"
    },
    @{
        name      = "HD runtime derivation"
        fixtures  = "conformance\fixtures\hd\runtime_fixtures.jsonl"
        runner    = "conformance\hd_runtime_runner.bend"
        backend   = "native"
        report    = ".scratch\conformancehd_runtime.json"
    }
)
foreach ($suite in $batchVIWorkerSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($sreport.fail_count) $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($sreport.pass)/$($sreport.fixtures) $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[21/21] Batch VII main-lane retained suites (modules, permissions, labels, spend-policy, receive-discovery)" {

# Five retained Batch VII main-lane suites executed with the same fixture
# contract as the other suites: exact id set, duplicate rejection, provenance
# accounting and exact pass accounting; no stage check is skipped or loosened.
# All five run under the interpreter backend on purpose: Bend 2.0.40 native
# emission deterministically overflows the stack for these runner modules
# ("the machine stack overflowed (a deep recursion, or a literal too large
# to expand)"); disclosed as a limitation, not relabeled native evidence.
$batchVIIMainSuites = @(
    @{
        name      = "modules contract"
        fixtures  = "conformance\fixtures\modules\contract_fixtures.jsonl"
        runner    = "conformance\modules_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchvii-modules.json"
    },
    @{
        name      = "permissions contract"
        fixtures  = "conformance\fixtures\permissions\contract_fixtures.jsonl"
        runner    = "conformance\permissions_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchvii-permissions.json"
    },
    @{
        name      = "labels contract"
        fixtures  = "conformance\fixtures\labels\contract_fixtures.jsonl"
        runner    = "conformance\labels_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchvii-labels.json"
    },
    @{
        name      = "spend-policy contract"
        fixtures  = "conformance\fixtures\spend-policy\contract_fixtures.jsonl"
        runner    = "conformance\spend_policy_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchvii-spendpolicy.json"
    },
    @{
        name      = "receive-discovery contract"
        fixtures  = "conformance\fixtures\receive-discovery\contract_fixtures.jsonl"
        runner    = "conformance\receive_discovery_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchvii-receivediscovery.json"
    }
)
foreach ($suite in $batchVIIMainSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($sreport.fail_count) $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($sreport.pass)/$($sreport.fixtures) $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[22/22] Retained protocol suites (ordinal runtime, ordinal-provenance, inscriptions, bsv21, onecolor, native-assets)" {

# Retained Batch VII suites run under the interpreter backend; the ordinal
# runtime suite uses native execution for full-width signature recovery and
# verification.
$batchVIIWorkerSuites = @(
    @{
        name      = "ordinal runtime"
        fixtures  = "conformance\fixtures\ordinal-provenance\runtime_fixtures.jsonl"
        runner    = "conformance\ordinal_runtime_runner.bend"
        backend   = "native"
        report    = ".scratch\ordinal-runtime.json"
    },
    @{
        name      = "ordinal-provenance contract"
        fixtures  = "conformance\fixtures\ordinal-provenance\contract_fixtures.jsonl"
        runner    = "conformance\ordinal_provenance_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchvii-ordinalprovenance.json"
    },
    @{
        name      = "inscriptions contract"
        fixtures  = "conformance\fixtures\inscriptions\contract_fixtures.jsonl"
        runner    = "conformance\inscriptions_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchvii-inscriptions.json"
    },
    @{
        name      = "bsv21 contract"
        fixtures  = "conformance\fixtures\bsv21\contract_fixtures.jsonl"
        runner    = "conformance\bsv21_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchvii-bsv21.json"
    },
    @{
        name      = "onecolor contract"
        fixtures  = "conformance\fixtures\onecolor\contract_fixtures.jsonl"
        runner    = "conformance\onecolor_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchvii-onecolor.json"
    },
    @{
        name      = "native-assets contract"
        fixtures  = "conformance\fixtures\native-assets\contract_fixtures.jsonl"
        runner    = "conformance\native_assets_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchvii-nativeassets.json"
    }
)
foreach ($suite in $batchVIIWorkerSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($sreport.fail_count) $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($sreport.pass)/$($sreport.fixtures) $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[23/23] Batch VIII main-lane retained suites (asset-permissions, wallet-assets, actions)" {

# Three retained Batch VIII main-lane suites executed with the same fixture
# contract as the other suites: exact id set, duplicate rejection, provenance
# accounting and exact pass accounting; no stage check is skipped or loosened.
# The certificate field-scope repair (bsv-plan-cert-grant-field-scope) and the
# BRC-181 window bounds repair (bsv-plan-spend-policy-window-bounds) extend the
# existing permissions and spend-policy retained suites in place; those remain
# wired at [21/21] with their enlarged id sets.
# All run under the interpreter backend on purpose: Bend 2.0.40 native
# emission deterministically overflows the stack for these runner modules.
$batchVIIIMainSuites = @(
    @{
        name      = "asset-permissions contract"
        fixtures  = "conformance\fixtures\asset-permissions\contract_fixtures.jsonl"
        runner    = "conformance\asset_permissions_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchviii-assetpermissions.json"
    },
    @{
        name      = "wallet-assets contract"
        fixtures  = "conformance\fixtures\wallet-assets\contract_fixtures.jsonl"
        runner    = "conformance\wallet_assets_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchviii-walletassets.json"
    },
    @{
        name      = "actions contract"
        fixtures  = "conformance\fixtures\actions\contract_fixtures.jsonl"
        runner    = "conformance\actions_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchviii-actions.json"
    }
)
foreach ($suite in $batchVIIIMainSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[24/24] Batch VIII worker-lane retained suites (outpoint-metadata, legacy-merkle, subject-evidence, output-knowledge, asm)" {

# Five retained Batch VIII worker-lane suites executed with the same fixture
# contract as the other suites: exact id set, duplicate rejection, provenance
# accounting and exact pass accounting; no stage check is skipped or loosened.
# Where Bend 2.0.40 native emission fails on this host (outpoint-metadata,
# subject-evidence) the interpreter backend is used and disclosed; legacy-merkle,
# output-knowledge and asm native runs passed during the bead but the retained
# suite pins the interpreter for uniform disclosure, never relabeled.
$batchVIIIWorkerSuites = @(
    @{
        name      = "outpoint-metadata contract"
        fixtures  = "conformance\fixtures\outpoint-metadata\contract_fixtures.jsonl"
        runner    = "conformance\outpoint_metadata_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchviii-outpointmetadata.json"
    },
    @{
        name      = "legacy-merkle contract"
        fixtures  = "conformance\fixtures\legacy-merkle\contract_fixtures.jsonl"
        runner    = "conformance\legacy_merkle_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchviii-legacymerkle.json"
    },
    @{
        name      = "subject-evidence contract"
        fixtures  = "conformance\fixtures\subject-evidence\contract_fixtures.jsonl"
        runner    = "conformance\subject_evidence_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchviii-subjectevidence.json"
    },
    @{
        name      = "output-knowledge contract"
        fixtures  = "conformance\fixtures\output-knowledge\contract_fixtures.jsonl"
        runner    = "conformance\output_knowledge_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchviii-outputknowledge.json"
    },
    @{
        name      = "asm contract"
        fixtures  = "conformance\fixtures\asm\contract_fixtures.jsonl"
        runner    = "conformance\asm_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchviii-asm.json"
    }
)
foreach ($suite in $batchVIIIWorkerSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[25/25] Batch IX main-lane retained suites (wallet-permissions, wallet-queries, wallet-discovery, features, pcw)" {

# Five retained Batch IX main-lane suites executed with the same fixture contract
# as the other suites: exact id set, duplicate rejection, provenance accounting
# and exact pass accounting; no stage check is skipped or loosened.
# All run under the interpreter backend on purpose: Bend 2.0.40 native emission
# deterministically overflows the stack for these runner modules.
$batchIXMainSuites = @(
    @{
        name      = "wallet-permissions contract"
        fixtures  = "conformance\fixtures\wallet-permissions\contract_fixtures.jsonl"
        runner    = "conformance\wallet_permissions_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchix-walletpermissions.json"
    },
    @{
        name      = "wallet-queries contract"
        fixtures  = "conformance\fixtures\wallet-queries\contract_fixtures.jsonl"
        runner    = "conformance\wallet_queries_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchix-walletqueries.json"
    },
    @{
        name      = "wallet-discovery contract"
        fixtures  = "conformance\fixtures\wallet-discovery\contract_fixtures.jsonl"
        runner    = "conformance\wallet_discovery_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchix-walletdiscovery.json"
    },
    @{
        name      = "features contract"
        fixtures  = "conformance\fixtures\features\contract_fixtures.jsonl"
        runner    = "conformance\features_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchix-features.json"
    },
    @{
        name      = "pcw contract"
        fixtures  = "conformance\fixtures\pcw\contract_fixtures.jsonl"
        runner    = "conformance\pcw_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchix-pcw.json"
    }
)
foreach ($suite in $batchIXMainSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[26/26] Batch IX worker-lane retained suites (overlay adverts, resolution, private overlays, overlay sessions, live services)" {

# Five retained Batch IX worker-lane suites executed with the same fixture contract
# as the other suites: exact id set, duplicate rejection, provenance accounting
# and exact pass accounting; no stage check is skipped or loosened.
# Interpreter is pinned for all five on this host (Bend 2.0.40 native emission
# deterministically stack-overflows for these runner modules); the interpreter
# evidence is disclosed as such, never relabeled.
$batchIXWorkerSuites = @(
    @{
        name      = "overlay-adverts contract"
        fixtures  = "conformance\fixtures\overlay-adverts\contract_fixtures.jsonl"
        runner    = "conformance\overlay_adverts_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchix-overlayadverts.json"
    },
    @{
        name      = "resolution contract"
        fixtures  = "conformance\fixtures\resolution\contract_fixtures.jsonl"
        runner    = "conformance\resolution_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchix-resolution.json"
    },
    @{
        name      = "private-overlays contract"
        fixtures  = "conformance\fixtures\private-overlays\contract_fixtures.jsonl"
        runner    = "conformance\private_overlays_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchix-privateoverlays.json"
    },
    @{
        name      = "overlay-sessions contract"
        fixtures  = "conformance\fixtures\overlay-sessions\contract_fixtures.jsonl"
        runner    = "conformance\overlay_sessions_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchix-overlaysessions.json"
    },
    @{
        name      = "live-services contract"
        fixtures  = "conformance\fixtures\live-services\contract_fixtures.jsonl"
        runner    = "conformance\live_services_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchix-liveservices.json"
    }
)
foreach ($suite in $batchIXWorkerSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[27/27] Batch X main-lane retained suites (coin-canonical, wallet-math, linkage, key-protocols)" {

# Four retained Batch X main-lane suites executed with the same fixture contract
# as the other suites: exact id set, duplicate rejection, provenance accounting
# and exact pass accounting; no stage check is skipped or loosened.
# Wallet-math runs its curve vectors as ESM through the retained line driver.
# The other three contract runners use the interpreter.
$batchXMainSuites = @(
    @{
        name      = "coin-canonical contract"
        fixtures  = "conformance\fixtures\coin-canonical\contract_fixtures.jsonl"
        runner    = "conformance\coin_canonical_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchx-coincanonical.json"
    },
    @{
        name      = "wallet-math contract"
        fixtures  = "conformance\fixtures\wallet-math\contract_fixtures.jsonl"
        runner    = "conformance\wallet_math_contract_runner.bend"
        backend   = "esm"
        report    = ".scratch\conformancebatchx-walletmath.json"
    },
    @{
        name      = "linkage contract"
        fixtures  = "conformance\fixtures\linkage\contract_fixtures.jsonl"
        runner    = "conformance\linkage_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchx-linkage.json"
    },
    @{
        name      = "key-protocols contract"
        fixtures  = "conformance\fixtures\key-protocols\contract_fixtures.jsonl"
        runner    = "conformance\key_protocols_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchx-keyprotocols.json"
    }
)
foreach ($suite in $batchXMainSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $suiteOptions = @('--runner', $srunner, '--backend', $suite.backend)
    if ($suite.backend -eq 'esm') { $suiteOptions += '--esm-line-driver' }
    $soutput = (python $ConformanceScript @suiteOptions --fixtures $sfixtures --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($suite.name) fixtures passed."
    }
    if ($suite.name -eq 'wallet-math contract') {
        $control = @($slines | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object id -eq 'ecpm-vector-apply')
        if ($control.Count -ne 1) { throw 'Missing wallet-math apply control' }
        $control[0].expected.value = 'Invalid'
        $controlFile = Join-Path (Get-Location) '.scratch/wallet-math-altered.jsonl'
        $controlReport = Join-Path (Get-Location) '.scratch/wallet-math-altered-report.json'
        $control[0] | ConvertTo-Json -Depth 10 -Compress | Set-Content -LiteralPath $controlFile -Encoding utf8NoBOM
        $controlOutput = (python $ConformanceScript @suiteOptions --fixtures $controlFile --report $controlReport 2>&1 | Out-String).Trim()
        $controlExit = $LASTEXITCODE
        $result = $controlOutput | ConvertFrom-Json
        if ($controlExit -ne 1 -or $result.run_exit_code -ne 1 -or $result.fixtures -ne 1 -or $result.pass -ne 0 -or
            $result.failures.Count -ne 2 -or $result.failures -notcontains 'ecpm-vector-apply: reported FAIL' -or
            $result.failures -notcontains 'runner exited with code 1') {
            throw "Wallet-math negative control failed outside its expected case: $controlOutput"
        }
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[28/28] Batch X worker-lane retained suites (pay-identifiers, dpp, http-payments, http402, private-remittance)" {

# Five retained Batch X worker-lane suites executed with the same fixture contract
# as the other suites: exact id set, duplicate rejection, provenance accounting
# and exact pass accounting; no stage check is skipped or loosened.
# Interpreter is pinned for all five on this host (Bend 2.0.40 native emission
# deterministically stack-overflows for these runner modules at this size); the
# interpreter evidence is disclosed as such, never relabeled. Every suite also
# reports a native PASS in its ledger; the gate itself only vouches for the
# backend it runs.
$batchXWorkerSuites = @(
    @{
        name      = "pay-identifiers contract"
        fixtures  = "conformance\fixtures\pay-identifiers\contract_fixtures.jsonl"
        runner    = "conformance\pay_identifiers_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchx-payidentifiers.json"
    },
    @{
        name      = "dpp contract"
        fixtures  = "conformance\fixtures\dpp\contract_fixtures.jsonl"
        runner    = "conformance\dpp_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchx-dpp.json"
    },
    @{
        name      = "http-payments contract"
        fixtures  = "conformance\fixtures\http-payments\contract_fixtures.jsonl"
        runner    = "conformance\http_payments_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchx-httppayments.json"
    },
    @{
        name      = "http402 contract"
        fixtures  = "conformance\fixtures\http402\contract_fixtures.jsonl"
        runner    = "conformance\http402_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchx-http402.json"
    },
    @{
        name      = "private-remittance contract"
        fixtures  = "conformance\fixtures\private-remittance\contract_fixtures.jsonl"
        runner    = "conformance\private_remittance_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebatchx-privateremittance.json"
    }
)
foreach ($suite in $batchXWorkerSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[29/29] Batch XI main-lane retained suites (coin-canonical, coin-stream, substrates, vaults, recovery)" {

# Five retained Batch XI main-lane suites executed with the same fixture contract
# as the other suites: exact id set, duplicate rejection, provenance accounting
# and exact pass accounting; no stage check is skipped or loosened.
# Interpreter is pinned for all five on this host (native is not claimed at
# this candidate; the interpreter evidence is disclosed as such, never
# relabeled).
$batchXIMainSuites = @(
    @{
        name      = "coin-canonical contract"
        fixtures  = "conformance\fixtures\coin-canonical\contract_fixtures.jsonl"
        runner    = "conformance\coin_canonical_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebxi-coincanonical.json"
    },
    @{
        name      = "coin-stream contract"
        fixtures  = "conformance\fixtures\coin-stream\contract_fixtures.jsonl"
        runner    = "conformance\coin_stream_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebxi-coinstrean.json"
    },
    @{
        name      = "substrates contract"
        fixtures  = "conformance\fixtures\substrates\contract_fixtures.jsonl"
        runner    = "conformance\substrates_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebxi-substrates.json"
    },
    @{
        name      = "vaults contract"
        fixtures  = "conformance\fixtures\vaults\contract_fixtures.jsonl"
        runner    = "conformance\vaults_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebxi-vaults.json"
    },
    @{
        name      = "recovery contract"
        fixtures  = "conformance\fixtures\recovery\contract_fixtures.jsonl"
        runner    = "conformance\recovery_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebxi-recovery.json"
    }
)
foreach ($suite in $batchXIMainSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[30/30] Batch XI worker-lane retained suites (multicast-data, multicast-control, multicast-fragments, multicast-anchors, block-frames)" {

# Five retained Batch XI worker-lane suites executed with the same fixture contract
# as the other suites: exact id set, duplicate rejection, provenance accounting
# and exact pass accounting; no stage check is skipped or loosened.
# Interpreter is pinned for all five on this host (native is not claimed at
# this candidate; the interpreter evidence is disclosed as such, never
# relabeled). Native honestly passes offline for all five worker-lane suites
# (see the worker-lane ledgers); the gate vouches only for the backend it runs.
$batchXIWorkerSuites = @(
    @{
        name      = "multicast-data contract"
        fixtures  = "conformance\fixtures\multicast-data\contract_fixtures.jsonl"
        runner    = "conformance\multicast_data_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebxi-multicastdata.json"
    },
    @{
        name      = "multicast-control contract"
        fixtures  = "conformance\fixtures\multicast-control\contract_fixtures.jsonl"
        runner    = "conformance\multicast_control_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebxi-multicastcontrol.json"
    },
    @{
        name      = "multicast-fragments contract"
        fixtures  = "conformance\fixtures\multicast-fragments\contract_fixtures.jsonl"
        runner    = "conformance\multicast_fragments_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebxi-multicastfragments.json"
    },
    @{
        name      = "multicast-anchors contract"
        fixtures  = "conformance\fixtures\multicast-anchors\contract_fixtures.jsonl"
        runner    = "conformance\multicast_anchors_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebxi-multicastanchors.json"
    },
    @{
        name      = "block-frames contract"
        fixtures  = "conformance\fixtures\block-frames\contract_fixtures.jsonl"
        runner    = "conformance\block_frames_contract_runner.bend"
        backend   = "interpreter"
        report    = ".scratch\conformancebxi-blockframes.json"
    }
)
foreach ($suite in $batchXIWorkerSuites) {
    $sfixtures = Join-Path (Get-Location) $suite.fixtures
    $srunner   = Join-Path (Get-Location) $suite.runner
    foreach ($p in @($sfixtures, $srunner)) {
        if (-not (Test-Path -LiteralPath $p)) {
            throw "FAILED: required file not found: $p"
        }
    }
    $slines = @(Get-Content -LiteralPath $sfixtures | Where-Object { $_.Trim().Length -gt 0 })
    $sids = @()
    $lineNo = 0
    foreach ($line in $slines) {
        $lineNo++
        try {
            $parsed = $line | ConvertFrom-Json
            if ($null -eq $parsed) { throw "null fixture" }
            if ([string]::IsNullOrWhiteSpace([string]$parsed.id)) { throw "fixture missing id" }
            $sids += [string]$parsed.id
        } catch {
            throw "FAILED: fixture line $lineNo in $sfixtures is not valid JSON or lacks an id"
        }
    }
    if ($sids.Count -eq 0 -or ($sids | Sort-Object -Unique).Count -ne $sids.Count) {
        throw "FAILED: $($suite.name) fixture set is empty or contains duplicate ids: $sfixtures"
    }
    Write-Host "fixture set: $sfixtures ($($slines.Count) fixture(s))"

    $sreportFile = Join-Path (Get-Location) $suite.report
    if (Test-Path -LiteralPath $sreportFile) {
        Remove-Item -LiteralPath $sreportFile -Force
    }

    $soutput = (python $ConformanceScript --fixtures $sfixtures --runner $srunner --backend $suite.backend --report $sreportFile 2>&1 | Out-String).Trim()
    $sexit = $LASTEXITCODE
    if ($sexit -ne 0) {
        Write-Host "FAILED: $($suite.name) conformance runner exited with code $sexit" -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    if (-not (Test-Path -LiteralPath $sreportFile)) {
        Write-Host "FAILED: $($suite.name) runner produced no report (expected $sreportFile); refusing to infer success from partial output." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    try {
        $sreport = Get-Content -LiteralPath $sreportFile -Raw | ConvertFrom-Json
    } catch {
        throw "FAILED: $($suite.name) report is not valid JSON: $sreportFile"
    }
    $sprovenance = @()
    if ([string]::IsNullOrWhiteSpace([string]$sreport.backend)) { $sprovenance += "missing backend" }
    if ($sreport.backend -ne $suite.backend) { $sprovenance += "backend '$($sreport.backend)' does not match the pinned backend '$($suite.backend)'" }
    if ([string]$sreport.source_sha256 -notmatch '^[0-9a-f]{64}$') { $sprovenance += "source_sha256 is not a 64-char lowercase hex fingerprint" }
    if ([string]::IsNullOrWhiteSpace([string]$sreport.toolchain)) { $sprovenance += "missing toolchain identity" }
    if ($null -eq $sreport.run_exit_code) { $sprovenance += "missing run_exit_code" }
    if ($null -eq $sreport.compile_exit_code -and "$($sreport.backend)" -ne "interpreter") { $sprovenance += "missing compile_exit_code" }
    if (-not (Test-NonNegativeNumber $sreport.compiler_seconds)) { $sprovenance += "compiler_seconds missing or negative" }
    if (-not (Test-NonNegativeNumber $sreport.run_seconds)) { $sprovenance += "run_seconds missing or negative" }
    if ($null -eq $sreport.peak_rss_kb) { $sprovenance += "missing peak_rss_kb" }
    $sidsOk = ($sreport.PSObject.Properties.Name -contains 'fixture_ids') -and ($null -ne $sreport.fixture_ids)
    if (-not $sidsOk) { $sprovenance += "missing fixture_ids" }
    if ($sprovenance.Count -gt 0) {
        Write-Host "FAILED: $($suite.name) report provenance is incomplete:" -ForegroundColor Red
        foreach ($p in $sprovenance) { Write-Host "  - $p" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    $sreportIds = @($sreport.fixture_ids | ForEach-Object { [string]$_ })
    $sexpected = ($sids | Sort-Object) -join ","
    $sactual = ($sreportIds | Sort-Object) -join ","
    if ($sactual -ne $sexpected) {
        Write-Host "FAILED: $($suite.name) report covers [$sactual] but the selected set is [$sexpected]; a same-count substitute is not success." -ForegroundColor Red
        Write-Host $soutput
        throw "Stage check failed (see diagnostics above)."
    }
    $sfailures = @($sreport.failures)
    if ($sreport.fail_count -ne 0 -or $sfailures.Count -ne 0) {
        Write-Host "FAILED: $($suite.name) fixture(s) failed:" -ForegroundColor Red
        foreach ($f in $sfailures) { Write-Host "  - $f" -ForegroundColor Red }
        throw "Stage check failed (see diagnostics above)."
    }
    if ($sreport.pass -ne $sreport.fixtures) {
        throw "FAILED: $($suite.name) fixtures passed."
    }
    Write-Host ("{0}: {1}, pass: {2}, backend={3} compiler_seconds={4} run_seconds={5}" -f $suite.name, $sreport.fixtures, $sreport.pass, $sreport.backend, $sreport.compiler_seconds, $sreport.run_seconds) -ForegroundColor Green
}
}

Invoke-GateStage "[31/31] Batch XII main-lane retained suites" {
foreach ($name in @("coin-search", "airgap")) {
    Invoke-BatchXiiSuite $name
}
}

Invoke-GateStage "[32/32] Batch XII worker-lane retained suites" {
Invoke-BatchXiiSuite "legacy-auth"
Invoke-BatchXiiSuite "relay" "esm"
foreach ($name in @("identity-discovery", "names", "offline-swaps")) {
    Invoke-BatchXiiSuite $name
}
}

Invoke-GateStage "[33/33] BRC-12 raw decoder ESM" {
$rawEntry = "conformance\raw_decoder_runner.bend"
$rawDriver = Join-Path (Get-Location) "conformance\raw_decoder_driver.mjs"
$rawManifest = (Get-Content -LiteralPath "scripts\build-manifest.json" -Raw | ConvertFrom-Json).raw_decoder
$rawPrepText = (python $ConformanceScript --prepare-artifact $rawEntry 2>&1 | Out-String).Trim()
$rawPrepExit = $LASTEXITCODE
$rawPrepText | Set-Content -LiteralPath ".scratch\raw-decoder-esm-artifact.json" -Encoding UTF8
if ($rawPrepExit -ne 0) {
    Write-Host "FAILED: raw decoder ESM compilation (exit $rawPrepExit)" -ForegroundColor Red
    Write-Host $rawPrepText
    throw "Stage check failed (see diagnostics above)."
}
$rawPrep = $rawPrepText | ConvertFrom-Json
if (-not (Test-Path -LiteralPath $rawPrep.artifact -PathType Leaf) -or
    $rawPrep.source_sha256 -notmatch '^[0-9a-f]{64}$') {
    throw "Missing raw decoder ESM artifact or source fingerprint"
}
Write-Host $rawPrepText

function Invoke-RawDecoderNode {
    param([string]$Name, [switch]$Mutate)
    $stdout = Join-Path (Get-Location) ".scratch\raw-decoder-esm-$Name.log"
    $stderr = Join-Path (Get-Location) ".scratch\raw-decoder-esm-$Name.stderr"
    $nodeArgs = @("--max-old-space-size=1024", ('"{0}"' -f $rawDriver), ('"{0}"' -f $rawPrep.artifact))
    if ($Mutate) {
        $nodeArgs += "--mutate-expectation"
    }
    $child = Start-Process -FilePath (Get-Command node).Source -ArgumentList $nodeArgs -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr
    try {
        if (-not $child.WaitForExit(120000)) {
            try { $child.Kill() } catch { if (-not $child.HasExited) { throw } }
            $child.WaitForExit()
            throw "Raw decoder Node suite exceeded its 120-second budget"
        }
        return @{
            ExitCode = $child.ExitCode
            Output = ((Get-Content -LiteralPath $stdout -Raw) + (Get-Content -LiteralPath $stderr -Raw)).Trim()
        }
    } finally {
        $child.Dispose()
    }
}

$rawPositive = Invoke-RawDecoderNode "positive"
Test-GateChild "Raw decoder ESM" $rawPositive.ExitCode $rawPositive.Output '(?m)^RESULT ok\r?$'
$rawPassIds = @([regex]::Matches($rawPositive.Output, '(?m)^PASS (\S+)\r?$') | ForEach-Object { $_.Groups[1].Value })
if (($rawPassIds -join ",") -cne ($rawManifest.fixture_ids -join ",")) {
    throw "Raw decoder ESM passed fixture IDs differ from the retained manifest"
}
$rawNegative = Invoke-RawDecoderNode "negative" -Mutate
$rawFailIds = @([regex]::Matches($rawNegative.Output, '(?m)^FAIL (\S+) expected ') | ForEach-Object { $_.Groups[1].Value })
if ($rawNegative.ExitCode -ne 1 -or $rawNegative.Output -notmatch '(?m)^RESULT fail\r?$' -or
    $rawFailIds.Count -ne 1 -or $rawFailIds[0] -cne $rawManifest.negative_control) {
    Write-Host $rawNegative.Output
    throw "Raw decoder ESM mutated expectation did not fail at its pinned fixture"
}
Write-Host ("raw decoder fixtures: {0} pass; altered expectation rejected ({1})" -f $rawPassIds.Count, $rawFailIds[0])
}

Invoke-GateStage "[34/34] Batch XIII contract fixtures" {


Invoke-ContractFixtureCheck "conformance/fixtures/timed-reveal/check.py" "timed reveal" "Timed reveal fixture pass 29; altered expectation rejected"
Invoke-ContractFixtureCheck "conformance/fixtures/app-provenance/check.py" "app provenance" "App provenance fixture pass 19; altered expectation rejected"
Invoke-ContractFixtureCheck "conformance/fixtures/commands/check.py" "commands" "Commands fixture pass 33; altered expectation rejected"
Invoke-ContractFixtureCheck "conformance/fixtures/media/check_laws.py" "media laws" "ALL PROOFS CHECK"

$mediaRoot = "conformance\fixtures\media"
$mediaOptions = @("--runner", "$mediaRoot\runner.bend", "--backend", "native")
$mediaOutput = (python $ConformanceScript @mediaOptions --fixtures "$mediaRoot\contract_fixtures.jsonl" --report ".scratch\batch-xiii-media.json" 2>&1 | Out-String).Trim()
$mediaExit = $LASTEXITCODE
Test-GateChild "media fixtures" $mediaExit $mediaOutput '"fail_count"\s*:\s*0\b'
$mediaNegativePath = ".scratch\batch-xiii-media-negative.json"
$mediaNegativeOutput = (python $ConformanceScript @mediaOptions --fixtures "$mediaRoot\negative_control.jsonl" --report $mediaNegativePath 2>&1 | Out-String).Trim()
$mediaNegativeExit = $LASTEXITCODE
if ($mediaNegativeExit -ne 1 -or $mediaNegativeOutput -notmatch '"fail_count"\s*:\s*2\b') {
    throw "Media altered expectation returned an unexpected result: $mediaNegativeOutput"
}
$mediaReport = Get-Content -LiteralPath $mediaNegativePath -Raw | ConvertFrom-Json
if ($mediaReport.fixtures -ne 1 -or $mediaReport.run_exit_code -ne 1 -or
    ($mediaReport.failures -join "|") -cne "media-range-exact: reported FAIL|runner exited with code 1") {
    throw "Media altered expectation failed outside its pinned case: $mediaNegativeOutput"
}
Write-Host "Media altered expectation rejected (media-range-exact)"
Invoke-ContractFixtureCheck "conformance/fixtures/basic/check.py" "BASIC" "BASIC fixture pass 28; altered expectation rejected \(published-compile\)"
}

Invoke-GateStage "[35/35] Identity, proof, onboarding and market contract fixtures" {
Invoke-ContractFixtureCheck "conformance/check_identity_batch.py" "identity batch" "IDENTITY BATCH FIXTURES PASS \(54 cases, 5 negative controls\)$"
}

Invoke-GateStage "[36/36] Cat batch and conformance fixtures" {
Invoke-ContractFixtureCheck "conformance/check_cat_batch.py" "cat batch" "CAT BATCH FIXTURES PASS \(37 cases, 3 negative controls\)"
$receiptArgs = @("conformance/check_receipts_and_positions.mjs")
if ($FreshFixtures -or $env:BSV_FRESH_FIXTURES -eq "1") {
    $receiptArgs += "--fresh"
}
$receiptPositionOutput = (node @receiptArgs 2>&1 | Out-String).Trim()
Test-GateChild "Compute receipts, overlay positions, consent, state transitions and GASP proofs" $LASTEXITCODE $receiptPositionOutput 'PROTOCOL EVIDENCE FIXTURES PASS$'
Invoke-ContractFixtureCheck "conformance/fixtures/overlay-transitions/check.py" "overlay transitions" "Overlay transitions fixture pass 5; altered expectation rejected"
Invoke-ContractFixtureCheck "conformance/fixtures/ordinal-provenance/check.py" "ordinal provenance" "Ordinal provenance compiled fixture pass 13; altered expectations rejected \(3\)"
}

Invoke-GateStage "[37/37] Rabin public verification fixtures (native)" {
$rabinFixtures = "conformance\fixtures\rabin\public_vectors.jsonl"
$rabinRunner = "conformance\rabin_runner.bend"
$rabinOptions = @("--runner", $rabinRunner, "--backend", "native")
$rabinLines = @(Get-Content -LiteralPath $rabinFixtures | Where-Object { $_.Trim() })
$rabinIds = @($rabinLines | ForEach-Object { ($_ | ConvertFrom-Json).id })
$rabinReportPath = Join-Path $gateScratch "rabin-public-report.json"
Write-GateProgress "child_start" @{ label = "Rabin public verifier" }
$rabinOutput = (python $ConformanceScript @rabinOptions --fixtures $rabinFixtures --report $rabinReportPath 2>&1 | Out-String).Trim()
$rabinExit = $LASTEXITCODE
Test-GateChild "Rabin public verifier" $rabinExit $rabinOutput '"fail_count"\s*:\s*0\b'
$rabinReport = Get-Content -LiteralPath $rabinReportPath -Raw | ConvertFrom-Json
if ($rabinReport.backend -ne "native" -or $rabinReport.compile_exit_code -ne 0 -or
    $rabinReport.run_exit_code -ne 0 -or $rabinReport.pass -ne $rabinIds.Count -or
    $rabinReport.fixtures -ne $rabinIds.Count -or $rabinReport.source_sha256 -notmatch '^[0-9a-f]{64}$' -or
    ($rabinReport.fixture_ids -join "|") -cne ($rabinIds -join "|")) {
    throw "Rabin compiled report does not match the retained fixture batch"
}
Write-Host ("Rabin public fixtures: {0} pass; compiler_seconds={1} run_seconds={2}" -f $rabinReport.pass, $rabinReport.compiler_seconds, $rabinReport.run_seconds) -ForegroundColor Green

$rabinControlId = "rabin-brc206-s1"
$rabinControl = @($rabinLines | ForEach-Object { $_ | ConvertFrom-Json } | Where-Object id -eq $rabinControlId)
if ($rabinControl.Count -ne 1 -or $rabinControl[0].expected.kind -cne "bool" -or $rabinControl[0].expected.value -cne "true") {
    throw "Rabin negative control source must be one accepted S1 transcript"
}
$rabinControl[0].expected.value = "false"
$rabinControlPath = Join-Path $gateScratch "rabin-public-negative.jsonl"
$rabinControlReportPath = Join-Path $gateScratch "rabin-public-negative-report.json"
$rabinControlJson = $rabinControl[0] | ConvertTo-Json -Depth 8 -Compress
[IO.File]::WriteAllText($rabinControlPath, $rabinControlJson + [Environment]::NewLine)
Write-GateProgress "child_start" @{ label = "Rabin altered S1 expectation" }
$rabinControlOutput = (python $ConformanceScript @rabinOptions --fixtures $rabinControlPath --report $rabinControlReportPath 2>&1 | Out-String).Trim()
$rabinControlExit = $LASTEXITCODE
if ($rabinControlExit -ne 1) {
    throw ("Rabin altered expectation returned unexpected exit {0}: {1}" -f $rabinControlExit, $rabinControlOutput)
}
$rabinControlReport = Get-Content -LiteralPath $rabinControlReportPath -Raw | ConvertFrom-Json
$rabinExpectedFailures = "{0}: reported FAIL|runner exited with code 1" -f $rabinControlId
$rabinControlValid = $rabinControlReport.backend -eq "native" -and $rabinControlReport.fixtures -eq 1 -and
    $rabinControlReport.pass -eq 0 -and $rabinControlReport.run_exit_code -eq 1 -and
    $rabinControlReport.source_sha256 -ceq $rabinReport.source_sha256 -and
    ($rabinControlReport.failures -join "|") -ceq $rabinExpectedFailures
Write-GateProgress "child_exit" @{ label = "Rabin altered S1 expectation"; exit_code = $rabinControlExit; marker_ok = $rabinControlValid }
if (-not $rabinControlValid) {
    throw "Rabin negative control failed outside its pinned case: $rabinControlOutput"
}
Write-Host "Rabin altered expectation rejected ($rabinControlId)" -ForegroundColor Green
}

Invoke-GateStage "BRC-9/67 signed SPV package fixtures (ESM)" {
$spvPackageEntry = "conformance/spv_package_runner.bend"
$spvPackageDriver = "conformance/spv_package_driver.mjs"
$spvPackageFixtures = "conformance/fixtures/spv-package/fixtures.jsonl"
$spvPackagePrepText = (python $ConformanceScript --prepare-artifact $spvPackageEntry 2>&1 | Out-String).Trim()
$spvPackagePrepExit = $LASTEXITCODE
if ($spvPackagePrepExit -ne 0) {
    throw "SPV package ESM compiler exited with code $spvPackagePrepExit`n$spvPackagePrepText"
}
$spvPackagePrep = $spvPackagePrepText | ConvertFrom-Json
if (-not (Test-Path -LiteralPath $spvPackagePrep.artifact -PathType Leaf) -or
    $spvPackagePrep.source_sha256 -notmatch '^[0-9a-f]{64}$') {
    throw "Missing SPV package ESM artifact or source fingerprint"
}
$spvPackageRows = @(Get-Content -LiteralPath $spvPackageFixtures | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
$spvPackageIds = @($spvPackageRows | ForEach-Object { $_.id })
Write-GateProgress "child_start" @{ label = "SPV package ESM" }
$spvPackageOutput = (node $spvPackageDriver $spvPackagePrep.artifact $spvPackageFixtures 2>&1 | Out-String).Trim()
$spvPackageExit = $LASTEXITCODE
Test-GateChild "SPV package ESM" $spvPackageExit $spvPackageOutput '(?m)^RESULT ok\r?$'
$spvPackagePassIds = @([regex]::Matches($spvPackageOutput, '(?m)^PASS (\S+)\r?$') | ForEach-Object { $_.Groups[1].Value })
if (($spvPackagePassIds -join "|") -cne ($spvPackageIds -join "|")) {
    throw "SPV package ESM passed fixture IDs differ from the retained set"
}
$spvPackageControlId = "spv-single-signed-beef"
$spvPackageControl = @($spvPackageRows | Where-Object id -eq $spvPackageControlId)
if ($spvPackageControl.Count -ne 1 -or $spvPackageControl[0].expected.total_fee -cne "1") {
    throw "SPV package control requires the verified single spent output and its one-satoshi fee"
}
$spvPackageControl[0].expected.total_fee = "2"
$spvPackageControlPath = Join-Path $gateScratch "spv-package-altered-expectation.jsonl"
[IO.File]::WriteAllText($spvPackageControlPath, ($spvPackageControl[0] | ConvertTo-Json -Depth 10 -Compress) + [Environment]::NewLine)
Write-GateProgress "child_start" @{ label = "SPV package altered expectation" }
$spvPackageControlOutput = (node $spvPackageDriver $spvPackagePrep.artifact $spvPackageControlPath 2>&1 | Out-String).Trim()
$spvPackageControlExit = $LASTEXITCODE
$spvPackageFailIds = @([regex]::Matches($spvPackageControlOutput, '(?m)^FAIL (\S+) ') | ForEach-Object { $_.Groups[1].Value })
$spvPackageControlValid = $spvPackageControlExit -eq 1 -and $spvPackageControlOutput -match '(?m)^RESULT fail\r?$' -and
    $spvPackageFailIds.Count -eq 1 -and $spvPackageFailIds[0] -ceq $spvPackageControlId
Write-GateProgress "child_exit" @{ label = "SPV package altered expectation"; exit_code = $spvPackageControlExit; marker_ok = $spvPackageControlValid }
if (-not $spvPackageControlValid) {
    throw "SPV package altered expectation failed outside its pinned case: $spvPackageControlOutput"
}
Write-Host ("SPV package fixtures: {0} pass; altered expectation rejected ({1})" -f $spvPackagePassIds.Count, $spvPackageControlId) -ForegroundColor Green
}

Invoke-GateStage "BRC-9/67 PoW header-chain & reorg fixtures (ESM)" {
$headerChainEntry = "conformance/header_chain_runner.bend"
$headerChainDriver = "conformance/header_chain_driver.mjs"
$headerChainFixtures = "conformance/fixtures/header-chain/fixtures.jsonl"
$headerChainPrepText = (python $ConformanceScript --prepare-artifact $headerChainEntry 2>&1 | Out-String).Trim()
$headerChainPrepExit = $LASTEXITCODE
if ($headerChainPrepExit -ne 0) {
    throw "Header-chain ESM compiler exited with code $headerChainPrepExit`n$headerChainPrepText"
}
$headerChainPrep = $headerChainPrepText | ConvertFrom-Json
if (-not (Test-Path -LiteralPath $headerChainPrep.artifact -PathType Leaf) -or
    $headerChainPrep.source_sha256 -notmatch '^[0-9a-f]{64}$') {
    throw "Missing header-chain ESM artifact or source fingerprint"
}
$headerChainRows = @(Get-Content -LiteralPath $headerChainFixtures | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
$headerChainIds = @($headerChainRows | ForEach-Object { $_.id })
Write-GateProgress "child_start" @{ label = "Header-chain ESM" }
$headerChainOutput = (node $headerChainDriver $headerChainPrep.artifact $headerChainFixtures 2>&1 | Out-String).Trim()
$headerChainExit = $LASTEXITCODE
Test-GateChild "Header-chain ESM" $headerChainExit $headerChainOutput '(?m)^RESULT ok\r?$'
$headerChainPassIds = @([regex]::Matches($headerChainOutput, '(?m)^PASS (\S+)\r?$') | ForEach-Object { $_.Groups[1].Value })
if (($headerChainPassIds -join "|") -cne ($headerChainIds -join "|")) {
    throw "Header-chain ESM passed fixture IDs differ from the retained set"
}
$headerChainControlId = "hc-reorg-higher-difficulty-1-vs-2"
$headerChainControl = @($headerChainRows | Where-Object id -eq $headerChainControlId)
if ($headerChainControl.Count -ne 1 -or $headerChainControl[0].expected.decision -cne "ReorgTo") {
    throw "Header-chain negative control requires the shorter-higher-work ReorgTo fixture"
}
$headerChainControl[0].expected.decision = "KeepCurrent"
$headerChainControlPath = Join-Path $gateScratch "header-chain-altered-expectation.jsonl"
[IO.File]::WriteAllText($headerChainControlPath, ($headerChainControl[0] | ConvertTo-Json -Depth 10 -Compress) + [Environment]::NewLine)
Write-GateProgress "child_start" @{ label = "Header-chain altered expectation" }
$headerChainControlOutput = (node $headerChainDriver $headerChainPrep.artifact $headerChainControlPath 2>&1 | Out-String).Trim()
$headerChainControlExit = $LASTEXITCODE
$headerChainFailIds = @([regex]::Matches($headerChainControlOutput, '(?m)^FAIL (\S+) ') | ForEach-Object { $_.Groups[1].Value })
$headerChainControlValid = $headerChainControlExit -eq 1 -and $headerChainControlOutput -match '(?m)^RESULT fail\r?$' -and
    $headerChainFailIds.Count -eq 1 -and $headerChainFailIds[0] -ceq $headerChainControlId
Write-GateProgress "child_exit" @{ label = "Header-chain altered expectation"; exit_code = $headerChainControlExit; marker_ok = $headerChainControlValid }
if (-not $headerChainControlValid) {
    throw "Header-chain altered expectation failed outside its pinned case: $headerChainControlOutput"
}
Write-Host ("Header-chain fixtures: {0} pass; altered expectation rejected ({1})" -f $headerChainPassIds.Count, $headerChainControlId) -ForegroundColor Green
}

Invoke-GateStage "BRC-21/215 covenants fixtures (ESM)" {
$covenantsEntry = "conformance/covenants_runner.bend"
$covenantsDriver = "conformance/covenants_driver.mjs"
$covenantsFixtures = "conformance/fixtures/covenants/fixtures.jsonl"
$covenantsPrepText = (python $ConformanceScript --prepare-artifact $covenantsEntry 2>&1 | Out-String).Trim()
$covenantsPrepExit = $LASTEXITCODE
if ($covenantsPrepExit -ne 0) {
    throw "Covenants ESM compiler exited with code $covenantsPrepExit`n$covenantsPrepText"
}
$covenantsPrep = $covenantsPrepText | ConvertFrom-Json
if (-not (Test-Path -LiteralPath $covenantsPrep.artifact -PathType Leaf) -or
    $covenantsPrep.source_sha256 -notmatch '^[0-9a-f]{64}$') {
    throw "Missing covenants ESM artifact or source fingerprint"
}
$covenantsRows = @(Get-Content -LiteralPath $covenantsFixtures | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
$covenantsIds = @($covenantsRows | ForEach-Object { $_.id })
Write-GateProgress "child_start" @{ label = "Covenants ESM" }
$covenantsOutput = (node $covenantsDriver $covenantsPrep.artifact $covenantsFixtures 2>&1 | Out-String).Trim()
$covenantsExit = $LASTEXITCODE
Test-GateChild "Covenants ESM" $covenantsExit $covenantsOutput '(?m)^PASS brc215-template-split-0\r?$'
$covenantsPassIds = @([regex]::Matches($covenantsOutput, '(?m)^PASS (\S+)\r?$') | ForEach-Object { $_.Groups[1].Value })
$covenantsFailLines = @([regex]::Matches($covenantsOutput, '(?m)^FAIL .*$') | ForEach-Object { $_.Value })
if ($covenantsFailLines.Count -gt 0 -or ($covenantsPassIds -join "|") -cne ($covenantsIds -join "|")) {
    throw "Covenants ESM passed fixture IDs differ from the retained set"
}
$covenantsControlId = "brc215-template-split-0"
$covenantsControl = @($covenantsRows | Where-Object id -eq $covenantsControlId)
if ($covenantsControl.Count -ne 1 -or $covenantsControl[0].expected.value -cne "ok") {
    throw "Covenants negative control source must be an accepted template fixture"
}
$covenantsControl[0].expected.value = "tampered"
$covenantsControlPath = Join-Path $gateScratch "covenants-altered-expectation.jsonl"
[IO.File]::WriteAllText($covenantsControlPath, ($covenantsControl[0] | ConvertTo-Json -Depth 10 -Compress) + [Environment]::NewLine)
Write-GateProgress "child_start" @{ label = "Covenants altered expectation" }
$covenantsControlOutput = (node $covenantsDriver $covenantsPrep.artifact $covenantsControlPath 2>&1 | Out-String).Trim()
$covenantsControlExit = $LASTEXITCODE
$covenantsControlFails = @([regex]::Matches($covenantsControlOutput, '(?m)^FAIL (\S+) ') | ForEach-Object { $_.Groups[1].Value })
$covenantsControlValid = $covenantsControlExit -eq 1 -and $covenantsControlFails.Count -eq 1 -and $covenantsControlFails[0] -ceq $covenantsControlId
Write-GateProgress "child_exit" @{ label = "Covenants altered expectation"; exit_code = $covenantsControlExit; marker_ok = $covenantsControlValid }
if (-not $covenantsControlValid) {
    throw "Covenants altered expectation failed outside its pinned case: $covenantsControlOutput"
}
Write-Host ("Covenants fixtures: {0} pass; altered expectation rejected ({1})" -f $covenantsPassIds.Count, $covenantsControlId) -ForegroundColor Green
}

Invoke-GateStage "BRC-69/72/94/97 key-linkage Schnorr fixtures (ESM)" {
$keylinkEntry = "conformance/key_linkage_runner.bend"
$keylinkDriver = "conformance/key_linkage_driver.mjs"
$keylinkFixtures = "conformance/fixtures/key-linkage/fixtures.jsonl"
$keylinkPrepText = (python $ConformanceScript --prepare-artifact $keylinkEntry 2>&1 | Out-String).Trim()
$keylinkPrepExit = $LASTEXITCODE
if ($keylinkPrepExit -ne 0) {
    throw "Key-linkage ESM compiler exited with code $keylinkPrepExit`n$keylinkPrepText"
}
$keylinkPrep = $keylinkPrepText | ConvertFrom-Json
if (-not (Test-Path -LiteralPath $keylinkPrep.artifact -PathType Leaf) -or
    $keylinkPrep.source_sha256 -notmatch '^[0-9a-f]{64}$') {
    throw "Missing key-linkage ESM artifact or source fingerprint"
}
$keylinkRows = @(Get-Content -LiteralPath $keylinkFixtures | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
$keylinkIds = @($keylinkRows | ForEach-Object { $_.id })
Write-GateProgress "child_start" @{ label = "Key-linkage ESM" }
$keylinkOutput = (node $keylinkDriver $keylinkPrep.artifact $keylinkFixtures 2>&1 | Out-String).Trim()
$keylinkExit = $LASTEXITCODE
Test-GateChild "Key-linkage ESM" $keylinkExit $keylinkOutput '(?m)^PASS brc94-schnorr-verify-valid-98b\r?$'
$keylinkPassIds = @([regex]::Matches($keylinkOutput, '(?m)^PASS (\S+)\r?$') | ForEach-Object { $_.Groups[1].Value })
$keylinkFailLines = @([regex]::Matches($keylinkOutput, '(?m)^FAIL .*$') | ForEach-Object { $_.Value })
if ($keylinkFailLines.Count -gt 0 -or ($keylinkPassIds -join "|") -cne ($keylinkIds -join "|")) {
    throw "Key-linkage ESM passed fixture IDs differ from the retained set"
}
$keylinkControlId = "brc94-schnorr-verify-valid-98b"
$keylinkControl = @($keylinkRows | Where-Object id -eq $keylinkControlId)
if ($keylinkControl.Count -ne 1 -or -not $keylinkControl[0].expected.value.StartsWith("ok:")) {
    throw "Key-linkage negative control source must be an accepted Schnorr verification fixture"
}
$keylinkControl[0].expected.value = "tampered"
$keylinkControlPath = Join-Path $gateScratch "keylink-altered-expectation.jsonl"
[IO.File]::WriteAllText($keylinkControlPath, ($keylinkControl[0] | ConvertTo-Json -Depth 10 -Compress) + [Environment]::NewLine)
Write-GateProgress "child_start" @{ label = "Key-linkage altered expectation" }
$keylinkControlOutput = (node $keylinkDriver $keylinkPrep.artifact $keylinkControlPath 2>&1 | Out-String).Trim()
$keylinkControlExit = $LASTEXITCODE
$keylinkControlFails = @([regex]::Matches($keylinkControlOutput, '(?m)^FAIL (\S+) ') | ForEach-Object { $_.Groups[1].Value })
$keylinkControlValid = $keylinkControlExit -eq 1 -and $keylinkControlFails.Count -eq 1 -and $keylinkControlFails[0] -ceq $keylinkControlId
Write-GateProgress "child_exit" @{ label = "Key-linkage altered expectation"; exit_code = $keylinkControlExit; marker_ok = $keylinkControlValid }
if (-not $keylinkControlValid) {
    throw "Key-linkage altered expectation failed outside its pinned case: $keylinkControlOutput"
}
Write-Host ("Key-linkage fixtures: {0} pass; altered expectation rejected ({1})" -f $keylinkPassIds.Count, $keylinkControlId) -ForegroundColor Green
}

Invoke-GateStage "BRC-251/252/253/255 native-assets validation fixtures (ESM)" {
$nativeValidEntry = "conformance/native_assets_validate_runner.bend"
$nativeValidDriver = "conformance/native_assets_validate_driver.mjs"
$nativeValidFixtures = "conformance/fixtures/native-assets-validate/fixtures.jsonl"
$nativeValidPrepText = (python $ConformanceScript --prepare-artifact $nativeValidEntry 2>&1 | Out-String).Trim()
$nativeValidPrepExit = $LASTEXITCODE
if ($nativeValidPrepExit -ne 0) {
    throw "Native-assets ESM compiler exited with code $nativeValidPrepExit`n$nativeValidPrepText"
}
$nativeValidPrep = $nativeValidPrepText | ConvertFrom-Json
if (-not (Test-Path -LiteralPath $nativeValidPrep.artifact -PathType Leaf) -or
    $nativeValidPrep.source_sha256 -notmatch '^[0-9a-f]{64}$') {
    throw "Missing native-assets ESM artifact or source fingerprint"
}
$nativeValidRows = @(Get-Content -LiteralPath $nativeValidFixtures | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
$nativeValidIds = @($nativeValidRows | ForEach-Object { $_.id })
Write-GateProgress "child_start" @{ label = "Native-assets ESM" }
$nativeValidOutput = (node $nativeValidDriver $nativeValidPrep.artifact $nativeValidFixtures 2>&1 | Out-String).Trim()
$nativeValidExit = $LASTEXITCODE
Test-GateChild "Native-assets ESM" $nativeValidExit $nativeValidOutput '(?m)^PASS bnt-walk-valid-2hop\r?$'
$nativeValidPassIds = @([regex]::Matches($nativeValidOutput, '(?m)^PASS (\S+)\r?$') | ForEach-Object { $_.Groups[1].Value })
$nativeValidFailLines = @([regex]::Matches($nativeValidOutput, '(?m)^FAIL .*$') | ForEach-Object { $_.Value })
if ($nativeValidFailLines.Count -gt 0 -or ($nativeValidPassIds -join "|") -cne ($nativeValidIds -join "|")) {
    throw "Native-assets ESM passed fixture IDs differ from the retained set"
}
$nativeValidControlId = "bnt-walk-valid-2hop"
$nativeValidControl = @($nativeValidRows | Where-Object id -eq $nativeValidControlId)
if ($nativeValidControl.Count -ne 1 -or -not $nativeValidControl[0].expected.value.StartsWith("ok:")) {
    throw "Native-assets negative control source must be an accepted BNT walk fixture"
}
$nativeValidControl[0].expected.value = "tampered"
$nativeValidControlPath = Join-Path $gateScratch "native-assets-altered-expectation.jsonl"
[IO.File]::WriteAllText($nativeValidControlPath, ($nativeValidControl[0] | ConvertTo-Json -Depth 10 -Compress) + [Environment]::NewLine)
Write-GateProgress "child_start" @{ label = "Native-assets altered expectation" }
$nativeValidControlOutput = (node $nativeValidDriver $nativeValidPrep.artifact $nativeValidControlPath 2>&1 | Out-String).Trim()
$nativeValidControlExit = $LASTEXITCODE
$nativeValidControlFails = @([regex]::Matches($nativeValidControlOutput, '(?m)^FAIL (\S+) ') | ForEach-Object { $_.Groups[1].Value })
$nativeValidControlValid = $nativeValidControlExit -eq 1 -and $nativeValidControlFails.Count -eq 1 -and $nativeValidControlFails[0] -ceq $nativeValidControlId
Write-GateProgress "child_exit" @{ label = "Native-assets altered expectation"; exit_code = $nativeValidControlExit; marker_ok = $nativeValidControlValid }
if (-not $nativeValidControlValid) {
    throw "Native-assets altered expectation failed outside its pinned case: $nativeValidControlOutput"
}
Write-Host ("Native-assets validation fixtures: {0} pass; altered expectation rejected ({1})" -f $nativeValidPassIds.Count, $nativeValidControlId) -ForegroundColor Green
}

Invoke-GateStage "Partitioned batch verification fixtures (ESM)" {
$batchEntry = "conformance/batch_verify_runner.bend"
$batchDriver = "conformance/batch_verify_driver.mjs"
$batchFixtures = "conformance/fixtures/batch-verify/fixtures.jsonl"
$batchPrepText = (python $ConformanceScript --prepare-artifact $batchEntry 2>&1 | Out-String).Trim()
$batchPrepExit = $LASTEXITCODE
if ($batchPrepExit -ne 0) {
    throw "Batch-verify ESM compiler exited with code $batchPrepExit`n$batchPrepText"
}
$batchPrep = $batchPrepText | ConvertFrom-Json
if (-not (Test-Path -LiteralPath $batchPrep.artifact -PathType Leaf) -or
    $batchPrep.source_sha256 -notmatch '^[0-9a-f]{64}$') {
    throw "Missing batch-verify ESM artifact or source fingerprint"
}
$batchRows = @(Get-Content -LiteralPath $batchFixtures | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
$batchIds = @($batchRows | ForEach-Object { $_.id })
Write-GateProgress "child_start" @{ label = "Batch-verify ESM" }
$batchOutput = (node $batchDriver $batchPrep.artifact $batchFixtures 2>&1 | Out-String).Trim()
$batchExit = $LASTEXITCODE
Test-GateChild "Batch-verify ESM" $batchExit $batchOutput '(?m)^PASS bumps-large-n16-mixed-par\r?$'
$batchPassIds = @([regex]::Matches($batchOutput, '(?m)^PASS (\S+)\r?$') | ForEach-Object { $_.Groups[1].Value })
$batchFailLines = @([regex]::Matches($batchOutput, '(?m)^FAIL .*$') | ForEach-Object { $_.Value })
if ($batchFailLines.Count -gt 0 -or ($batchPassIds -join "|") -cne ($batchIds -join "|")) {
    throw "Batch-verify ESM passed fixture IDs differ from the retained set"
}
$batchControlId = "bumps-large-n16-mixed-par"
$batchControl = @($batchRows | Where-Object id -eq $batchControlId)
if ($batchControl.Count -ne 1 -or -not $batchControl[0].expected.value.StartsWith("ok:")) {
    throw "Batch-verify negative control source must be an accepted partitioned batch fixture"
}
$batchControl[0].expected.value = "tampered"
$batchControlPath = Join-Path $gateScratch "batch-verify-altered-expectation.jsonl"
[IO.File]::WriteAllText($batchControlPath, ($batchControl[0] | ConvertTo-Json -Depth 10 -Compress) + [Environment]::NewLine)
Write-GateProgress "child_start" @{ label = "Batch-verify altered expectation" }
$batchControlOutput = (node $batchDriver $batchPrep.artifact $batchControlPath 2>&1 | Out-String).Trim()
$batchControlExit = $LASTEXITCODE
$batchControlFails = @([regex]::Matches($batchControlOutput, '(?m)^FAIL (\S+) ') | ForEach-Object { $_.Groups[1].Value })
$batchControlValid = $batchControlExit -eq 1 -and $batchControlFails.Count -eq 1 -and $batchControlFails[0] -ceq $batchControlId
Write-GateProgress "child_exit" @{ label = "Batch-verify altered expectation"; exit_code = $batchControlExit; marker_ok = $batchControlValid }
if (-not $batchControlValid) {
    throw "Batch-verify altered expectation failed outside its pinned case: $batchControlOutput"
}
Write-Host ("Batch-verify fixtures: {0} pass; altered expectation rejected ({1})" -f $batchPassIds.Count, $batchControlId) -ForegroundColor Green
}

Invoke-GateStage "Identity & token-markets real-crypto fixtures (ESM)" {
$idMktEntry = "conformance/identity_markets_real_runner.bend"
$idMktDriver = "conformance/identity_markets_real_driver.mjs"
$idMktFixtures = "conformance/fixtures/identity-markets-real/fixtures.jsonl"
$idMktPrepText = (python $ConformanceScript --prepare-artifact $idMktEntry 2>&1 | Out-String).Trim()
$idMktPrepExit = $LASTEXITCODE
if ($idMktPrepExit -ne 0) {
    throw "Identity-markets-real ESM compiler exited with code $idMktPrepExit`n$idMktPrepText"
}
$idMktPrep = $idMktPrepText | ConvertFrom-Json
if (-not (Test-Path -LiteralPath $idMktPrep.artifact -PathType Leaf) -or
    $idMktPrep.source_sha256 -notmatch '^[0-9a-f]{64}$') {
    throw "Missing identity-markets-real ESM artifact or source fingerprint"
}
$idMktRows = @(Get-Content -LiteralPath $idMktFixtures | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
$idMktIds = @($idMktRows | ForEach-Object { $_.id })
Write-GateProgress "child_start" @{ label = "Identity-markets-real ESM" }
$idMktOutput = (node $idMktDriver $idMktPrep.artifact $idMktFixtures 2>&1 | Out-String).Trim()
$idMktExit = $LASTEXITCODE
Test-GateChild "Identity-markets-real ESM" $idMktExit $idMktOutput '(?m)^PASS names-opns-binding-valid\r?$'
$idMktPassIds = @([regex]::Matches($idMktOutput, '(?m)^PASS (\S+)\r?$') | ForEach-Object { $_.Groups[1].Value })
$idMktFailLines = @([regex]::Matches($idMktOutput, '(?m)^FAIL .*$') | ForEach-Object { $_.Value })
if ($idMktFailLines.Count -gt 0 -or ($idMktPassIds -join "|") -cne ($idMktIds -join "|")) {
    throw "Identity-markets-real ESM passed fixture IDs differ from the retained set"
}
$idMktControlId = "names-opns-binding-valid"
$idMktControl = @($idMktRows | Where-Object id -eq $idMktControlId)
if ($idMktControl.Count -ne 1 -or -not $idMktControl[0].expected.value.StartsWith("ok:")) {
    throw "Identity-markets-real negative control source must be an accepted OpNS binding fixture"
}
$idMktControl[0].expected.value = "tampered"
$idMktControlPath = Join-Path $gateScratch "identity-markets-real-altered-expectation.jsonl"
[IO.File]::WriteAllText($idMktControlPath, ($idMktControl[0] | ConvertTo-Json -Depth 10 -Compress) + [Environment]::NewLine)
Write-GateProgress "child_start" @{ label = "Identity-markets-real altered expectation" }
$idMktControlOutput = (node $idMktDriver $idMktPrep.artifact $idMktControlPath 2>&1 | Out-String).Trim()
$idMktControlExit = $LASTEXITCODE
$idMktControlFails = @([regex]::Matches($idMktControlOutput, '(?m)^FAIL (\S+) ') | ForEach-Object { $_.Groups[1].Value })
$idMktControlValid = $idMktControlExit -eq 1 -and $idMktControlFails.Count -eq 1 -and $idMktControlFails[0] -ceq $idMktControlId
Write-GateProgress "child_exit" @{ label = "Identity-markets-real altered expectation"; exit_code = $idMktControlExit; marker_ok = $idMktControlValid }
if (-not $idMktControlValid) {
    throw "Identity-markets-real altered expectation failed outside its pinned case: $idMktControlOutput"
}
Write-Host ("Identity-markets real-crypto fixtures: {0} pass; altered expectation rejected ({1})" -f $idMktPassIds.Count, $idMktControlId) -ForegroundColor Green
}

Invoke-GateStage "Payments, channels, swaps & airgap real-crypto fixtures (ESM)" {
$paySwapsEntry = "conformance/payments_swaps_real_runner.bend"
$paySwapsDriver = "conformance/payments_swaps_real_driver.mjs"
$paySwapsFixtures = "conformance/fixtures/payments-swaps-real/fixtures.jsonl"
$paySwapsPrepText = (python $ConformanceScript --prepare-artifact $paySwapsEntry 2>&1 | Out-String).Trim()
$paySwapsPrepExit = $LASTEXITCODE
if ($paySwapsPrepExit -ne 0) {
    throw "Payments-swaps-real ESM compiler exited with code $paySwapsPrepExit`n$paySwapsPrepText"
}
$paySwapsPrep = $paySwapsPrepText | ConvertFrom-Json
if (-not (Test-Path -LiteralPath $paySwapsPrep.artifact -PathType Leaf) -or
    $paySwapsPrep.source_sha256 -notmatch '^[0-9a-f]{64}$') {
    throw "Missing payments-swaps-real ESM artifact or source fingerprint"
}
$paySwapsRows = @(Get-Content -LiteralPath $paySwapsFixtures | Where-Object { $_.Trim() } | ForEach-Object { $_ | ConvertFrom-Json })
$paySwapsIds = @($paySwapsRows | ForEach-Object { $_.id })
Write-GateProgress "child_start" @{ label = "Payments-swaps-real ESM" }
$paySwapsOutput = (node $paySwapsDriver $paySwapsPrep.artifact $paySwapsFixtures 2>&1 | Out-String).Trim()
$paySwapsExit = $LASTEXITCODE
Test-GateChild "Payments-swaps-real ESM" $paySwapsExit $paySwapsOutput '(?m)^PASS remit-brc29-valid\r?$'
$paySwapsPassIds = @([regex]::Matches($paySwapsOutput, '(?m)^PASS (\S+)\r?$') | ForEach-Object { $_.Groups[1].Value })
$paySwapsFailLines = @([regex]::Matches($paySwapsOutput, '(?m)^FAIL .*$') | ForEach-Object { $_.Value })
if ($paySwapsFailLines.Count -gt 0 -or ($paySwapsPassIds -join "|") -cne ($paySwapsIds -join "|")) {
    throw "Payments-swaps-real ESM passed fixture IDs differ from the retained set"
}
$paySwapsControlId = "remit-brc29-valid"
$paySwapsControl = @($paySwapsRows | Where-Object id -eq $paySwapsControlId)
if ($paySwapsControl.Count -ne 1 -or -not $paySwapsControl[0].expected.value.StartsWith("ok:")) {
    throw "Payments-swaps-real negative control source must be an accepted BRC-29 remittance fixture"
}
$paySwapsControl[0].expected.value = "tampered"
$paySwapsControlPath = Join-Path $gateScratch "payments-swaps-real-altered-expectation.jsonl"
[IO.File]::WriteAllText($paySwapsControlPath, ($paySwapsControl[0] | ConvertTo-Json -Depth 10 -Compress) + [Environment]::NewLine)
Write-GateProgress "child_start" @{ label = "Payments-swaps-real altered expectation" }
$paySwapsControlOutput = (node $paySwapsDriver $paySwapsPrep.artifact $paySwapsControlPath 2>&1 | Out-String).Trim()
$paySwapsControlExit = $LASTEXITCODE
$paySwapsControlFails = @([regex]::Matches($paySwapsControlOutput, '(?m)^FAIL (\S+) ') | ForEach-Object { $_.Groups[1].Value })
$paySwapsControlValid = $paySwapsControlExit -eq 1 -and $paySwapsControlFails.Count -eq 1 -and $paySwapsControlFails[0] -ceq $paySwapsControlId
Write-GateProgress "child_exit" @{ label = "Payments-swaps-real altered expectation"; exit_code = $paySwapsControlExit; marker_ok = $paySwapsControlValid }
if (-not $paySwapsControlValid) {
    throw "Payments-swaps-real altered expectation failed outside its pinned case: $paySwapsControlOutput"
}
Write-Host ("Payments-swaps real-crypto fixtures: {0} pass; altered expectation rejected ({1})" -f $paySwapsPassIds.Count, $paySwapsControlId) -ForegroundColor Green
}

if (-not $ProofsFirst) {
    Invoke-GateStage "[1/7] Verifying Global Proofs (PROOF.bend via bounded proof groups)" { Invoke-GlobalProofStage }
}

Assert-GateStagesPassed
Write-Host "`n=== SUCCESS: All proofs, modules and fixtures pass verification! ===" -ForegroundColor Green
$gatePassed = $true
} finally {
    if ($null -eq $prevFreshFixtures) { Remove-Item Env:BSV_FRESH_FIXTURES -ErrorAction SilentlyContinue } else { $env:BSV_FRESH_FIXTURES = $prevFreshFixtures }
    if ($null -eq $prevFreshModules) { Remove-Item Env:BSV_FRESH_MODULES -ErrorAction SilentlyContinue } else { $env:BSV_FRESH_MODULES = $prevFreshModules }
    $code = if ($gatePassed) { 0 } else { 1 }
    Write-GateProgress "gate_exit" @{ exit_code = $code; failed_stages = $script:gateFailures.Count }
}
