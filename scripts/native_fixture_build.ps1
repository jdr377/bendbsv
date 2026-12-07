#Requires -Version 5.1
<#
.SYNOPSIS
    Reproducible build and verify for the Bend native fixture backend
    (bsv-plan-native-fixtures).

.DESCRIPTION
    Rebuilds the retained fixture runner artifacts FROM CHECKED-IN SOURCES
    into a fresh, timestamped .scratch directory (no cache reuse), then
    verifies:

    1. Toolchain identity (bend version via bounded WSL probe).
    2. Fresh native builds of conformance\run.bend, crypto_runner.bend,
       wire_runner.bend and conformance\native_runner.bend.
    3. Fresh ESM builds of the same sources.
    4. Native execution of the retained base/crypto/wire fixture sets under
       scripts\run_bounded.py with the pinned invocation
       (+RTS --threads 1 -RTS; 12288 MiB address-space cap, 8192 MiB
        group RSS watchdog, 120 s wall).
    5. Native vs ESM outcome parity on the SAME batch lines: every
       fixture id must get the same verdict on both backends (the Bend
       side decides; the host here only compares). ESM execution calls
       the artifact's own run_fixture_line entry via an inline node
       driver - no Bend logic is replicated.
    6. native_runner.bend golden lane: sha256("abc") matches the
       published digest with byte-exact output.

    No runtime patch is applied. Bend 2.0.40 native binaries reserve a
    fixed multi-GiB VIRTUAL address span at startup (measured: a 45 KB
    hello binary fails under RLIMIT_AS=8192 MiB and runs under 12288 MiB;
    RSS stays ~10 MiB; --gpu/--threads do not shrink it, --threads 1
    keeps lane-heavy binaries inside the cap). The native fixture setting
    therefore stays --mem-mb 12288; resident use is bounded by the
    8192 MiB group RSS watchdog inside run_bounded.py. See
    toolchain/patches/README.md.

    Exit code 0 iff every probe passes; any failure prints FAILED and
    exits 1. No network access, no pushes, no git operations.
#>

[CmdletBinding()]
param(
    [int]$MemMb = 12288,
    [int]$MaxRssMb = 8192
)

$ErrorActionPreference = 'Stop'
$repo = (Get-Location).Path
if (-not (Test-Path -LiteralPath (Join-Path $repo 'scripts\run_bounded.py'))) {
    Write-Host "FAILED: run from the repository root (missing scripts\run_bounded.py)." -ForegroundColor Red
    exit 1
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$buildDir = Join-Path $repo ".scratch\native_fixture_build-$stamp"
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
Write-Host "build dir: $buildDir" -ForegroundColor Cyan

$wslDistro = if ($env:BSV_WSL_DISTRO) { $env:BSV_WSL_DISTRO } else { '' }
$wslPrefix = if ($wslDistro) { @('-d', $wslDistro) } else { @() }

function Wsl-Path([string]$p) {
    if (-not [IO.Path]::IsPathRooted($p)) { $p = Join-Path $repo $p }
    $m = [regex]::Match($p, '^([A-Za-z]):[\\/]+(.*)$')
    if (-not $m.Success) { return ($p -replace '\\', '/') }
    return "/mnt/$($m.Groups[1].Value.ToLower())/$(($m.Groups[2].Value -replace '\\', '/'))"
}

function Get-Sha256([string]$p) {
    $h = & wsl.exe @wslPrefix -e bash -c "sha256sum '$(Wsl-Path $p)'" 2>&1 | Out-String
    return ($h -split '\s+')[0]
}

function Build-One([string]$srcRel, [string]$outName, [string]$label) {
    $art = Join-Path $buildDir $outName
    $t0 = Get-Date
    $raw = & wsl.exe @wslPrefix -- python3 (Wsl-Path "scripts\run_bounded.py") --label $label --timeout 240 --mem-mb $MemMb --max-rss-mb $MaxRssMb -- bend (Wsl-Path $srcRel) -o (Wsl-Path $art) 2>&1 | Out-String
    $wall = (New-TimeSpan -Start $t0 -End (Get-Date)).TotalSeconds
    try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $null }
    if ($null -eq $parsed -or $parsed.exit_code -ne 0) {
        Write-Host "FAILED: compile of $srcRel (label $label):" -ForegroundColor Red
        Write-Host ($raw.Substring(0, [Math]::Min(2000, $raw.Length)))
        return $null
    }
    $artSha = Get-Sha256 $art
    Write-Host ("built {0} in {1:N1}s  artifact_sha256={2}..." -f $srcRel, $wall, $artSha.Substring(0,12))
    return $art
}

function Run-BoundedNative([string]$artifact, [string]$batch, [string]$label) {
    $raw = & wsl.exe @wslPrefix -- python3 (Wsl-Path "scripts\run_bounded.py") --label $label --timeout 120 --mem-mb $MemMb --max-rss-mb $MaxRssMb -- (Wsl-Path $artifact) +RTS --threads 1 -RTS (Wsl-Path $batch) 2>&1 | Out-String
    try { $parsed = $raw | ConvertFrom-Json } catch { return $null }
    return $parsed
}

$failures = 0

Write-Host "`n=== [1/6] Toolchain identity ===" -ForegroundColor Cyan
$verLine = (& wsl.exe @wslPrefix -e bash -c 'export PATH="$HOME/.bend/bin:/usr/local/bin:/usr/bin:/bin"; bend version' 2>&1 | Out-String).Trim()
Write-Host "bend: $verLine"
if ([string]::IsNullOrWhiteSpace($verLine)) { Write-Host "FAILED: bend version unavailable" -ForegroundColor Red; exit 1 }

Write-Host "`n=== [2/6] Fresh native builds (cache bypassed) ===" -ForegroundColor Cyan
$runners = @(
    @{ src = 'conformance\run.bend';           out = 'run_native_out' },
    @{ src = 'conformance\crypto_runner.bend'; out = 'crypto_runner_native_out' },
    @{ src = 'conformance\wire_runner.bend';   out = 'wire_runner_native_out' },
    @{ src = 'conformance\native_runner.bend'; out = 'native_runner_native_out' }
)
$srcHashes = @{}
$nativeArtifacts = @{}
foreach ($r in $runners) {
    $srcHashes[$r.src] = Get-Sha256 $r.src
    Write-Host ("source {0}  sha256={1}..." -f $r.src, $srcHashes[$r.src].Substring(0,12))
    $nativeArtifacts[$r.src] = Build-One $r.src $r.out 'build-native'
    if ($null -eq $nativeArtifacts[$r.src]) { $failures += 1 }
}

Write-Host "`n=== [3/6] Fresh ESM builds (cache bypassed) ===" -ForegroundColor Cyan
$esmArtifacts = @{}
foreach ($r in $runners) {
    $esmArtifacts[$r.src] = Build-One $r.src ($r.out + '.mjs') 'build-esm'
    if ($null -eq $esmArtifacts[$r.src]) { $failures += 1 }
}

# fixture sets -> batch files (produced by the same host code the gate uses)
$batchDir = Join-Path $buildDir 'batches'
New-Item -ItemType Directory -Force -Path $batchDir | Out-Null
$suites = @(
    @{ name = 'base';   runner = 'conformance\run.bend';           fixtures = 'conformance\fixtures\fixtures.jsonl' },
    @{ name = 'crypto'; runner = 'conformance\crypto_runner.bend'; fixtures = 'conformance\fixtures\crypto\fixtures.jsonl' },
    @{ name = 'wire';   runner = 'conformance\wire_runner.bend';   fixtures = 'conformance\fixtures\wire\fixtures.jsonl' }
)
foreach ($s in $suites) {
    $batchPath = Join-Path $batchDir ("$($s.name).txt")
    $fixturesPosix = ($s.fixtures -replace '\\', '/')
    $batchPosix = ($batchPath -replace '\\', '/')
    $py = @"
import sys
from pathlib import Path
sys.path.insert(0, 'scripts')
import conformance as conf
fixtures = conf.load_fixtures(Path('$fixturesPosix'))
Path('$batchPosix').write_text(conf.to_batch(fixtures), encoding='utf-8', newline='\n')
print(len(fixtures))
"@
    $n = (python -c $py).Trim()
    Write-Host "batch $($s.name): $n fixture line(s)"
}

Write-Host "`n=== [4/6] Native execution under the pinned invocation ===" -ForegroundColor Cyan
$nativeOuts = @{}
foreach ($s in $suites) {
    $art = $nativeArtifacts[$s.runner]
    $batch = Join-Path $batchDir ("$($s.name).txt")
    if ($null -eq $art) { Write-Host "FAILED: no native artifact for $($s.name)" -ForegroundColor Red; $failures += 1; continue }
    $parsed = Run-BoundedNative $art $batch "fixture-$($s.name)"
    if ($null -eq $parsed) { Write-Host "FAILED: unparsable bounded report for $($s.name)" -ForegroundColor Red; $failures += 1; continue }
    $stdout = ($parsed.stdout.head + $parsed.stdout.tail)
    $stdout | Set-Content -LiteralPath (Join-Path $buildDir "$($s.name)-native.txt") -Encoding ASCII
    $pass = ([regex]::Matches($stdout, '(?m)^PASS ')).Count
    $failLine = ([regex]::Matches($stdout, '(?m)^FAIL ')).Count
    Write-Host ("{0}: rc={1} wall={2:N1}s rss_kb={3} PASS={4} FAIL={5}" -f $s.name, $parsed.exit_code, $parsed.wall_seconds, $parsed.peak_rss_kb, $pass, $failLine)
    if ($parsed.exit_code -ne 0 -or $failLine -gt 0) { Write-Host "FAILED: native $($s.name) suite rc=$($parsed.exit_code) failures=$failLine" -ForegroundColor Red; $failures += 1 }
    $nativeOuts[$s.name] = @(($stdout -split "`r?`n" | ForEach-Object { $_.TrimEnd("`r") } | Where-Object { $_ -like 'PASS *' -or $_ -like 'FAIL *' }))
}

Write-Host "`n=== [5/6] Native vs ESM outcome parity (same batch lines) ===" -ForegroundColor Cyan
foreach ($s in $suites) {
    $esmArt = $esmArtifacts[$s.runner]
    if ($null -eq $esmArt) { Write-Host "FAILED: no ESM artifact for $($s.name)" -ForegroundColor Red; $failures += 1; continue }
    $batch = Join-Path $batchDir ("$($s.name).txt")
    $driver = @"
const { readFileSync } = require('node:fs')
const { pathToFileURL, fileURLToPath } = require('node:url')
const { resolve } = require('node:path')
;(async () => {
  const lib = (await import(pathToFileURL(resolve(process.argv[2])))).default
  const lines = readFileSync(process.argv[3], 'utf8').split('\n').filter(l => l.trim())
  let fail = 0
  for (const l of lines) {
    const res = lib['run_fixture_line'](l)
    if (!(res && res.`$ === 'Tuple' && typeof res.fst === 'string')) {
      console.log('DRIVER-ERROR ' + l.slice(0, 60)); fail += 1; continue
    }
    console.log(res.fst)
    if (res.snd !== true) fail += 1
  }
  console.log('ESM-FAILCOUNT ' + fail)
})().catch(e => { console.error('DRIVER-FATAL ' + String(e).slice(0, 300)); process.exit(2) })
"@
    $driverPath = Join-Path $buildDir "esm_parity_driver-$($s.name).cjs"
    Set-Content -LiteralPath $driverPath -Value $driver -Encoding ASCII
    $esmOut = (node $driverPath $esmArt $batch 2>&1 | Out-String).Trim()
    $esmSplit = @($esmOut -split "`r?`n" | ForEach-Object { $_.TrimEnd("`r") })
    $esmLines = @($esmSplit | Where-Object { $_ -like 'PASS *' -or $_ -like 'FAIL *' })
    $driverErrors = @($esmSplit | Where-Object { $_ -like 'DRIVER-*' })
    $failCountLine = @($esmSplit | Where-Object { $_ -like 'ESM-FAILCOUNT*' })
    if ($driverErrors.Count -gt 0) {
        Write-Host "FAILED: ESM driver errors for $($s.name): $($driverErrors -join ' | ')" -ForegroundColor Red
        $failures += 1
        continue
    }
    $same = (($nativeOuts[$s.name] -join "`n") -ceq ($esmLines -join "`n"))
    $verdict = if ($same) { 'MATCH' } else { 'MISMATCH' }
    Write-Host ("{0}: parity {1} (native lanes={2}, esm lanes={3}, {4})" -f $s.name, $verdict, @($nativeOuts[$s.name]).Count, $esmLines.Count, ($failCountLine -join ' '))
    if (-not $same) {
        Write-Host "FAILED: native and ESM verdicts differ for $($s.name). Diff:" -ForegroundColor Red
        $natLookup = @{}; foreach ($l in $nativeOuts[$s.name]) { $natLookup[($l -split ' ', 2)[1]] = $l }
        foreach ($l in $esmLines) { $id = ($l -split ' ', 2)[1]; if ($natLookup[$id] -ne $l) { Write-Host "  nat=$($natLookup[$id])  esm=$l" } }
        $failures += 1
    }
}

Write-Host "`n=== [6/6] native_runner.bend golden lane (sha256 of 'abc') ===" -ForegroundColor Cyan
$art = $nativeArtifacts['conformance\native_runner.bend']
if ($null -eq $art) {
    Write-Host "FAILED: native_runner native artifact missing" -ForegroundColor Red
    $failures += 1
} else {
    $raw = & wsl.exe @wslPrefix -- python3 (Wsl-Path "scripts\run_bounded.py") --label 'native-runner-golden' --timeout 60 --mem-mb $MemMb --max-rss-mb $MaxRssMb -- (Wsl-Path $art) +RTS --threads 1 -RTS 616263 2>&1 | Out-String
    $parsed = $raw | ConvertFrom-Json
    if ($null -eq $parsed) {
        Write-Host "FAILED: native_runner bounded probe unparsable" -ForegroundColor Red
        $failures += 1
    } else {
        $out = ($parsed.stdout.head + $parsed.stdout.tail).Trim()
        $expect = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        if ($out -eq $expect) {
            Write-Host ("native_runner golden lane PASS (rc={0} wall={1:N1}s rss_kb={2})" -f $parsed.exit_code, $parsed.wall_seconds, $parsed.peak_rss_kb)
        } else {
            Write-Host "FAILED: native_runner printed '$out'" -ForegroundColor Red
            $failures += 1
        }
    }
}

Write-Host "`n=== Summary ===" -ForegroundColor Cyan
Write-Host "build dir: $buildDir"
Write-Host "caps: --mem-mb $MemMb (address space) ; --max-rss-mb $MaxRssMb (group RSS watchdog) ; native threads pinned to +RTS --threads 1"
Write-Host "toolchain: $verLine"
if ($failures -gt 0) {
    Write-Host "FAILED: $failures step(s) failed" -ForegroundColor Red
    exit 1
}
Write-Host "native fixture backend: fresh builds, native execution, and native/ESM parity all green" -ForegroundColor Green
exit 0
