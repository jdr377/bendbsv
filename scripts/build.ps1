# scripts/build.ps1 -- library V2 modular ESM + native C build harness (bsv-plan-native-esm)
#
# Pins the build environment (Bend 2.0.40, Clang 18, Node 22), emits modular
# per-module and domain-barrel ESM bundles plus dist/index.mjs alongside native
# C binaries compiled under run_bounded.py's default 65536 MiB VA / 64 MiB stack
# runner budget, executes every native binary under BOTH +RTS --threads 1 and
# +RTS --threads 4, byte-for-byte compares every corpus case across all three
# targets (ESM, native-t1, native-t4), runs strict ESM boundary tests, and
# records SHA-256 fingerprints for every source and emitted artifact.
#
#   - no network, no credentials, no publish
#   - the output root is mandatory and must live inside this repository;
#     it is created fresh or must be empty -- no silent reuse or fallback
#   - one manifest (scripts/build-manifest.json) is the source of truth
#   - all compiler, clang, and native runs go through scripts/run_bounded.py
#     with default resource guards (65536 MiB VA, 64 MiB stack, 512 MiB swap)
#
# Usage:  pwsh -NoProfile -File scripts/build.ps1 -Out <build-root> [-ConsumerArtifacts]
# Exit codes: 0 = OK; 1 = build/verify failure; 2 = toolchain missing;
#             3 = usage error / output root refused.

[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Out, [switch]$ConsumerArtifacts)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo         = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$ManifestPath = Join-Path $PSScriptRoot 'build-manifest.json'
$Fingerprint  = Join-Path $PSScriptRoot 'fingerprint.py'
$Bounded      = Join-Path $PSScriptRoot 'run_bounded.py'
$WslDistro    = if ($env:BSV_WSL_DISTRO) { $env:BSV_WSL_DISTRO } else { '' }
$WslPrefix    = if ($WslDistro) { @('-d', $WslDistro) } else { @() }

# --- output root: mandatory, inside the repo, fresh or empty -----------------
$OutAbsRaw = $Out
if ([IO.Path]::IsPathRooted($OutAbsRaw)) { $OutAbs = $OutAbsRaw } else { $OutAbs = Join-Path $Repo $OutAbsRaw }
$OutAbs = [IO.Path]::GetFullPath($OutAbs)
$RepoNorm = [IO.Path]::GetFullPath($Repo).TrimEnd('\') + '\'
if (-not $OutAbs.StartsWith($RepoNorm, [StringComparison]::OrdinalIgnoreCase)) {
  Write-Output "error: -Out must be inside this repository ($Repo)"; exit 3
}
if (Test-Path $OutAbs) {
  $top = @(Get-ChildItem -Force $OutAbs -ErrorAction SilentlyContinue)
  if ($top.Count -gt 0) {
    Write-Output "error: output root '$OutAbs' is not empty; delete it or pick a fresh -Out (no silent reuse, no fallback to any other directory)"
    exit 3
  }
} else {
  New-Item -ItemType Directory -Force -Path $OutAbs | Out-Null
}
$distEsm    = Join-Path $OutAbs 'esm'
$distNative = Join-Path $OutAbs 'native'
New-Item -ItemType Directory -Force -Path $distEsm, $distNative | Out-Null

# --- helpers -----------------------------------------------------------------
$script:checks = @()
$script:failed = 0
function Add-Check([string]$Label, [bool]$Ok, [string]$Detail) {
  $script:checks += [pscustomobject]@{ label=$Label; ok=$Ok; detail=$Detail }
  Write-Output ("{0,-56} {1}" -f $Label, $(if ($Ok) { 'ok' } else { 'FAIL: ' + $Detail }))
  if (-not $Ok) { $script:failed++ }
}
function To-WslPath([string]$p) {
  $m = [regex]::Match($p, '^([A-Za-z]):[\\/]+(.*)$')
  if (-not $m.Success) { return ($p -replace '\\', '/') }
  return "/mnt/$($m.Groups[1].Value.ToLower())/$(($m.Groups[2].Value -replace '\\', '/'))"
}
function Invoke-Bounded([string]$Label, [string[]]$Argv, [int]$MaxOutputBytes) {
  # Uses run_bounded.py defaults (65536 MiB VA, 64 MiB stack, 512 MiB swap, 12288 MiB RSS) per AGENTS.md §8.
  if (-not $MaxOutputBytes) { $MaxOutputBytes = 1048576 }
  $all = @($Bounded, '--label', $Label, '--max-output', "$MaxOutputBytes", '--cwd', (To-WslPath $Repo), '--') + $Argv
  $out = (& python @all 2>&1 | Out-String)
  return @{ raw = $out }
}
function Invoke-BoundedRetry([string]$Label, [string[]]$Argv, [int]$MaxOutputBytes, [int]$MaxAttempts) {
  $attempts = @()
  for ($i = 1; $i -le $MaxAttempts; $i++) {
    $res = Invoke-Bounded "$Label#$i" $Argv $MaxOutputBytes
    $attempts += $res
    $parsed = Parse-BoundedJson $res
    if ($null -ne $parsed -and $parsed.exit_code -eq 0) { return @{ raw = $res.raw; attempts = $attempts } }
  }
  return @{ raw = ($attempts[-1].raw); attempts = $attempts }
}
function Parse-BoundedJson($res) {
  if ($null -eq $res) { return $null }
  try { return $res.raw | ConvertFrom-Json } catch { return $null }
}
function Bounded-Stdout($res) {
  if ($null -eq $res) { return '' }
  return ($res.stdout.head + $res.stdout.tail)
}
function Invoke-ConsumerTool([string]$Script, [string[]]$ToolArgs) {
  $scriptPath = To-WslPath (Join-Path $Repo $Script)
  $wslArgs = $WslPrefix + @('--exec', 'python3', $scriptPath) + $ToolArgs
  $lines = @(& wsl @wslArgs)
  return @{ code = $LASTEXITCODE; lines = $lines }
}

foreach ($n in @('node', 'wsl', 'python')) {
  if (-not (Get-Command $n -ErrorAction SilentlyContinue)) {
    Write-Output "error: required tool missing: $n"; exit 2
  }
}
$nodeVersion = (node --version).Trim()

# --- toolchain version pinning + manifest fingerprint ------------------------
$manifest = Get-Content $ManifestPath -Raw | ConvertFrom-Json
$pins = $manifest.toolchain_pins
$toolchain = [ordered]@{ node = $nodeVersion }

$nodePinOk = ($nodeVersion -match ("^v" + [regex]::Escape($pins.node_major) + "\."))
Add-Check "toolchain: node major $($pins.node_major)" $nodePinOk $nodeVersion

$bendProbe = Invoke-Bounded 'bend-version' @('bend', 'version') 65536
$bendJson = Parse-BoundedJson $bendProbe
if ($null -eq $bendJson -or $bendJson.exit_code -ne 0) {
  Add-Check 'toolchain: bend version' $false 'bend version did not exit 0'
} else {
  $toolchain['bend'] = (Bounded-Stdout $bendJson).Trim()
  $bendOk = $toolchain['bend'] -match [regex]::Escape($pins.bend)
  Add-Check "toolchain: bend $($pins.bend)" $bendOk $toolchain['bend']
}

$clangProbe = Invoke-Bounded 'clang-version' @('clang', '--version') 65536
$clangJson = Parse-BoundedJson $clangProbe
if ($null -eq $clangJson -or $clangJson.exit_code -ne 0) {
  Add-Check 'toolchain: clang --version' $false 'clang --version did not exit 0'
} else {
  $toolchain['clang'] = ((Bounded-Stdout $clangJson).Trim().Split("`n"))[0]
  $clangOk = $toolchain['clang'] -match ("version\s+" + [regex]::Escape($pins.clang_major) + "\.")
  Add-Check "toolchain: clang major $($pins.clang_major)" $clangOk $toolchain['clang']
}
Write-Output ("node: $nodeVersion; bend: $($toolchain['bend']); clang: $($toolchain['clang'])")

# source fingerprints for the exact files executed (transitive closures)
$srcEntries = @()
foreach ($m in $manifest.entrypoints) { $srcEntries += $m.src }
foreach ($d in $manifest.native_drivers) { $srcEntries += $d }
foreach ($d in $manifest.excluded_native) { $srcEntries += $d.src }
if ($ConsumerArtifacts) {
  $srcEntries += $manifest.consumer_artifacts.bridge
  if ($manifest.consumer_artifacts.wallet_bridge) {
    $srcEntries += $manifest.consumer_artifacts.wallet_bridge
  }
}
$srcEntries = $srcEntries | Sort-Object -Unique
$fingerprintJson = (& python $Fingerprint @srcEntries 2>&1 | Out-String)
try { $fpMap = $fingerprintJson | ConvertFrom-Json } catch {
  Write-Output "error: fingerprint.py failed: $fingerprintJson"; exit 2
}

$expectedIds    = @($manifest.corpus_ids)
$esmOnlyIds     = @($manifest.expected_esm_only | ForEach-Object { $_ -replace '^case=', '' })
$nativeExcluded = @($manifest.native_excluded | ForEach-Object { $_ -replace '^case=', '' })
if ($expectedIds.Count -eq 0) { Write-Output 'error: manifest lists no corpus_ids'; exit 2 }
$idSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
foreach ($id in $expectedIds) { if (-not $idSet.Add($id)) { Write-Output "error: duplicate corpus id in manifest: $id"; exit 2 } }

$report = [ordered]@{
  library      = $manifest.library
  version      = $manifest.version
  out          = $OutAbs
  toolchain    = $toolchain
  fingerprints = $fpMap
  emit         = [ordered]@{}
  barrels      = [ordered]@{}
  native       = [ordered]@{}
  consumer     = $null
  boundary     = $null
  corpus       = $null
}

# --- per-module ESM artifact emission ---------------------------------------
foreach ($mod in $manifest.entrypoints) {
  $artifact = Join-Path $distEsm $mod.out
  $rel      = './' + ($mod.src -replace '\\', '/')
  $artWsl   = To-WslPath $artifact
  if (Test-Path $artifact) { Remove-Item $artifact -Force }
  $emitOut  = Invoke-BoundedRetry ("emit:" + $mod.out) @('bend', $rel, '-o', $artWsl) 524288 3
  $emitRes  = Parse-BoundedJson @{ raw = $emitOut.raw }
  $ok       = $false
  $detail   = 'runner produced no parseable report'
  $attemptCount = $emitOut.attempts.Count
  if ($null -ne $emitRes) {
    $exists = Test-Path $artifact
    $size = -1; if ($exists) { $size = (Get-Item $artifact).Length }
    $ok = ($emitRes.exit_code -eq 0) -and $exists -and ($size -gt 0)
    $detail = "exit=$($emitRes.exit_code) size=$size attempts=$attemptCount RSS-hwm=$($emitRes.group_rss_hwm_kb)KB"
    $sha = $null; if ($exists) { $sha = (Get-FileHash $artifact -Algorithm SHA256).Hash }
    $report.emit[$mod.out] = [ordered]@{ ok=$ok; exit=$emitRes.exit_code; size=$size; sha256=$sha; attempts=$attemptCount; rss_hwm_kb=$emitRes.group_rss_hwm_kb; killed_for_rss=$emitRes.killed_for_rss }
  } else {
    $report.emit[$mod.out] = [ordered]@{ ok=$false; attempts=$attemptCount }
  }
  Add-Check ("emit: {0}" -f $mod.out) $ok $detail
}

# --- optional installed foreign consumer surfaces -----------------------------
if ($ConsumerArtifacts) {
  $build = Invoke-ConsumerTool 'adapters/consumer/build.py' @(
    '--native-to', (To-WslPath $distNative), '--esm-to', (To-WslPath $distEsm)
  )
  if ($build.code -eq 0) {
    $report.consumer = [ordered]@{ build = ($build.lines[-1] | ConvertFrom-Json); gate = $null }
  } else {
    $build.lines | Write-Output
  }
  Add-Check 'consumer: C archive + worker and ESM adapter' ($build.code -eq 0) "exit=$($build.code)"
}

# --- modular domain ESM barrels + dist/index.mjs -----------------------------
$utf8NoBom = New-Object Text.UTF8Encoding $false
$domainNames = @()
foreach ($prop in $manifest.domains.PSObject.Properties) {
  $dom = $prop.Name
  $domainNames += $dom
  $lines = [System.Collections.Generic.List[string]]::new()
  $lines.Add("// Generated domain barrel for $dom (bsv-plan-native-esm)")
  $exports = [System.Collections.Generic.List[string]]::new()
  foreach ($file in $prop.Value) {
    $ident = ([IO.Path]::GetFileNameWithoutExtension($file) -replace '\.bend$', '') -replace '[^A-Za-z0-9_]', '_'
    $lines.Add("import $ident from './$file';")
    $exports.Add($ident)
  }
  $lines.Add("export { " + ($exports -join ', ') + " };")
  $lines.Add("export default { " + ($exports -join ', ') + " };")
  $barrelPath = Join-Path $distEsm "$dom.mjs"
  [IO.File]::WriteAllText($barrelPath, ($lines -join "`n") + "`n", $utf8NoBom)
  $sha = (Get-FileHash $barrelPath -Algorithm SHA256).Hash
  $report.barrels["esm/$dom.mjs"] = [ordered]@{ ok=$true; size=(Get-Item $barrelPath).Length; sha256=$sha; modules=@($prop.Value) }
  Add-Check ("barrel: esm/{0}.mjs" -f $dom) $true ("modules=$($prop.Value.Count)")
}

$indexLines = [System.Collections.Generic.List[string]]::new()
$indexLines.Add("// Generated library v2 ESM index re-export wrapper (bsv-plan-native-esm)")
foreach ($dom in $domainNames) {
  $indexLines.Add("import * as $dom from './esm/$dom.mjs';")
}
$indexLines.Add("import verify_core from './esm/verify_core.mjs';")
$allIndexNames = @($domainNames + @('verify_core'))
if ($null -ne $report.consumer) {
  $consumerName = $manifest.consumer_artifacts.esm_export
  $indexLines.Add("import * as $consumerName from './esm/consumer.mjs';")
  $allIndexNames += $consumerName
  if ($manifest.consumer_artifacts.wallet_esm_export) {
    $walletName = $manifest.consumer_artifacts.wallet_esm_export
    $indexLines.Add("import * as $walletName from './esm/wallet.mjs';")
    $allIndexNames += $walletName
  }
}
$indexLines.Add("export { " + ($allIndexNames -join ', ') + " };")
$indexLines.Add("export default { " + ($allIndexNames -join ', ') + " };")
$indexPath = Join-Path $OutAbs 'index.mjs'
[IO.File]::WriteAllText($indexPath, ($indexLines -join "`n") + "`n", $utf8NoBom)
$indexSha = (Get-FileHash $indexPath -Algorithm SHA256).Hash
$report.barrels['index.mjs'] = [ordered]@{ ok=$true; size=(Get-Item $indexPath).Length; sha256=$indexSha }
Add-Check 'barrel: index.mjs' $true ("size=$((Get-Item $indexPath).Length)")

# Exercise the actual modular index from the copied install with an external C
# host, and record the same independent expectations used by the preview gate.
if ($null -ne $report.consumer) {
  $nodeExe = Get-Command node -CommandType Application | Select-Object -First 1
  $gate = Invoke-ConsumerTool 'conformance/consumer-artifacts/verify.py' @(
    '--c-prefix', (To-WslPath $distNative), '--js-prefix', (To-WslPath $OutAbs),
    '--wsl-node', (To-WslPath $nodeExe.Source)
  )
  $gateLog = Join-Path $OutAbs 'consumer-gate.log'
  $gate.lines | Set-Content $gateLog
  $gateTail = $gate.lines | Select-Object -Last 1
  $gateOk = $gate.code -eq 0 -and $gateTail -match '^RESULT ok C/JS '
  $gateEvidence = if ($gateOk) { $gate.lines[-2] | ConvertFrom-Json }
  $report.consumer.gate = [ordered]@{
    ok = $gateOk; exit = $gate.code; result = $gateTail; evidence = $gateEvidence
    log = $gateLog; index_sha256 = $indexSha
  }
  Add-Check 'consumer: installed C and modular ESM gate' $gateOk "exit=$($gate.code) log=$gateLog"
}

# --- narrowly scoped native C drivers ----------------------------------------
$nativeBins = @()
foreach ($drv in $manifest.native_drivers) {
  $bin = Join-Path $distNative ([IO.Path]::GetFileNameWithoutExtension($drv))
  $c   = "$bin.c"
  $rel = './' + ($drv -replace '\\', '/')
  $cWsl = To-WslPath $c
  $emit = Invoke-BoundedRetry ("native:emit:" + $drv) @('bend', $rel, '-o', $cWsl) 524288 3
  $emitRes = Parse-BoundedJson @{ raw = $emit.raw }
  if ($null -eq $emitRes -or $emitRes.exit_code -ne 0 -or -not (Test-Path $c)) {
    $cSize = -1; if (Test-Path $c) { $cSize = (Get-Item $c).Length }
    $detail = 'no parseable runner report'; if ($null -ne $emitRes) { $detail = "exit=$($emitRes.exit_code) size=$cSize attempts=$($emit.attempts.Count)" }
    Add-Check ("native:emit: {0}" -f [IO.Path]::GetFileName($drv)) $false $detail
    $ex = $null; if ($null -ne $emitRes) { $ex = $emitRes.exit_code }
    $report.native[$drv] = [ordered]@{ ok=$false; stage='emit'; exit=$ex; attempts=$emit.attempts.Count }
    continue
  }
  $cSize = (Get-Item $c).Length
  $binWsl = To-WslPath $bin
  $clang = Invoke-Bounded ("native:clang:" + $drv) @('clang', '-std=c99', '-O2', '-w', '-o', $binWsl, $cWsl) 524288
  $clangRes = Parse-BoundedJson $clang
  if ($null -eq $clangRes -or $clangRes.exit_code -ne 0 -or -not (Test-Path $bin)) {
    $detail = 'no parseable runner report'; if ($null -ne $clangRes) { $detail = "exit=$($clangRes.exit_code)" }
    Add-Check ("native:clang: {0}" -f [IO.Path]::GetFileName($drv)) $false $detail
    $ex = $null; if ($null -ne $clangRes) { $ex = $clangRes.exit_code }
    $report.native[$drv] = [ordered]@{ ok=$false; stage='clang'; exit=$ex }
    continue
  }
  $nativeBins += [pscustomobject]@{ bin = $bin; rel = $drv }
  $report.native[$drv] = [ordered]@{ ok=$true; stage='ok'; emitExit=$emitRes.exit_code; clangExit=$clangRes.exit_code; cSize=$cSize; cSha256=(Get-FileHash $c -Algorithm SHA256).Hash; sha256=(Get-FileHash $bin -Algorithm SHA256).Hash }
  Add-Check ("native:clang: {0}" -f [IO.Path]::GetFileName($drv)) $true ("c-size=$cSize bin-size=$((Get-Item $bin).Length)")
}

# --- ESM corpus run ----------------------------------------------------------
$esmOut = Join-Path $OutAbs 'esm-corpus.txt'
$esmRaw = (& node (Join-Path $Repo 'examples/esm.mjs') --build-root $OutAbs corpus 2>&1 | Out-String)
$esmExit = $LASTEXITCODE
[IO.File]::WriteAllText($esmOut, $esmRaw, $utf8NoBom)
Add-Check 'corpus:esm exit code' ($esmExit -eq 0) ("node exited $esmExit")
if ($esmExit -ne 0) { Write-Output $esmRaw }

# --- ESM boundary tests (retained, incl. dist/index.mjs barrels) -------------
$boundaryOut = (& node (Join-Path $Repo 'examples/esm-boundary.mjs') --build-root $OutAbs 2>&1 | Out-String)
$boundaryExit = $LASTEXITCODE
$failedCases = @($boundaryOut -split "`n" | Where-Object { $_ -match '^not ok' })
Add-Check 'boundary: facade + domain barrels' ($boundaryExit -eq 0) ("node exited $boundaryExit; $($failedCases.Count) failing checks")
$report.boundary = [ordered]@{ exit = $boundaryExit; output = $boundaryOut }
if ($boundaryExit -ne 0) { $boundaryOut -split "`n" | ForEach-Object { Write-Output $_ } }

# --- native corpus runs under BOTH +RTS --threads 1 and +RTS --threads 4 -----
$nativeLinesT1 = [System.Collections.Generic.List[string]]::new()
$nativeLinesT4 = [System.Collections.Generic.List[string]]::new()
foreach ($nb in $nativeBins) {
  $baseName = [IO.Path]::GetFileNameWithoutExtension($nb.bin)
  $binWsl = To-WslPath $nb.bin

  $run1 = Invoke-Bounded ("native:run:t1:" + $nb.rel) @($binWsl, '+RTS', '--threads', '1') 33554432
  $run1Res = Parse-BoundedJson $run1
  $ok1 = ($null -ne $run1Res -and $run1Res.exit_code -eq 0)
  $out1 = ''; if ($null -ne $run1Res) { $out1 = Bounded-Stdout $run1Res }
  [IO.File]::WriteAllText((Join-Path $OutAbs "native-t1-$baseName.txt"), $out1, $utf8NoBom)
  foreach ($l0 in ($out1 -split "`r?`n")) { if ($l0.Trim()) { [void]$nativeLinesT1.Add($l0.Trim()) } }

  $run4 = Invoke-Bounded ("native:run:t4:" + $nb.rel) @($binWsl, '+RTS', '--threads', '4') 33554432
  $run4Res = Parse-BoundedJson $run4
  $ok4 = ($null -ne $run4Res -and $run4Res.exit_code -eq 0)
  $out4 = ''; if ($null -ne $run4Res) { $out4 = Bounded-Stdout $run4Res }
  [IO.File]::WriteAllText((Join-Path $OutAbs "native-t4-$baseName.txt"), $out4, $utf8NoBom)
  foreach ($l0 in ($out4 -split "`r?`n")) { if ($l0.Trim()) { [void]$nativeLinesT4.Add($l0.Trim()) } }

  $tParity = $ok1 -and $ok4 -and ($out1 -ceq $out4)
  Add-Check ("native:run(t1==t4): {0}" -f [IO.Path]::GetFileName($nb.rel)) $tParity ("t1=$($ok1) t4=$($ok4) eq=$($out1 -ceq $out4)")
}
$nativeOutT1 = Join-Path $OutAbs 'native-corpus-t1.txt'
$nativeOutT4 = Join-Path $OutAbs 'native-corpus-t4.txt'
[IO.File]::WriteAllLines($nativeOutT1, $nativeLinesT1, $utf8NoBom)
[IO.File]::WriteAllLines($nativeOutT4, $nativeLinesT4, $utf8NoBom)

# --- compare: case-sensitive ordinal exact IDs & values (ESM==t1==t4) --------
function New-OrdinalSet([string[]]$items) {
  $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
  foreach ($item in $items) { if ($null -ne $item) { [void]$set.Add($item) } }
  return ,$set
}
function Parse-CorpusCases([string]$text) {
  $map = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
  foreach ($m in [regex]::Matches($text, 'case=([A-Za-z0-9_.-]+)\s+out=([^\s]*)')) {
    $id = $m.Groups[1].Value; $val = $m.Groups[2].Value
    if ($map.Contains($id)) { $map[$id] = @{ value=$map[$id].value; duplicate=$true } } else { $map[$id] = @{ value=$val; duplicate=$false } }
  }
  return $map
}
function Compare-CorpusParity(
  [string]$esmTextIn,
  [string]$nativeT1TextIn,
  [string]$nativeT4TextIn,
  [string[]]$expectedIdsIn,
  [string[]]$nativeExcludedIn,
  [string[]]$esmOnlyIdsIn
) {
  $esmCases     = Parse-CorpusCases $esmTextIn
  $nativeCases  = Parse-CorpusCases $nativeT1TextIn
  $native4Cases = Parse-CorpusCases $nativeT4TextIn

  $expectedSet  = New-OrdinalSet $expectedIdsIn
  $excludedSet  = New-OrdinalSet $nativeExcludedIn
  $esmIdSet     = New-OrdinalSet @($esmCases.Keys)
  $nativeIdSet  = New-OrdinalSet @($nativeCases.Keys)
  $native4IdSet = New-OrdinalSet @($native4Cases.Keys)

  $duplicateEsm    = @($esmCases.GetEnumerator()     | Where-Object { $_.Value.duplicate } | ForEach-Object Key)
  $duplicateNat    = @($nativeCases.GetEnumerator()  | Where-Object { $_.Value.duplicate } | ForEach-Object Key)
  $duplicateNat4   = @($native4Cases.GetEnumerator() | Where-Object { $_.Value.duplicate } | ForEach-Object Key)
  $esmIds          = @($esmCases.Keys)
  $nativeIds       = @($nativeCases.Keys)
  $native4Ids      = @($native4Cases.Keys)
  $unexpectedEsm   = @($esmIds     | Where-Object { -not $expectedSet.Contains($_) })
  $unexpectedNat   = @($nativeIds  | Where-Object { -not $expectedSet.Contains($_) })
  $unexpectedNat4  = @($native4Ids | Where-Object { -not $expectedSet.Contains($_) })
  $missingEsm      = @($expectedIdsIn | Where-Object { -not $esmIdSet.Contains($_) })
  $requiredNative  = @($expectedIdsIn | Where-Object { -not $excludedSet.Contains($_) })
  $missingNative   = @($requiredNative | Where-Object { -not $nativeIdSet.Contains($_) })
  $missingNative4  = @($requiredNative | Where-Object { -not $native4IdSet.Contains($_) })
  $excludedPresent = @($nativeExcludedIn | Where-Object { $nativeIdSet.Contains($_) -or $native4IdSet.Contains($_) })
  $esmOnlyMissing  = @($esmOnlyIdsIn | Where-Object { -not $esmIdSet.Contains($_) })

  $mismatches = @()
  $threadMismatches = @()
  foreach ($id in $expectedIdsIn) {
    if ($esmCases.Contains($id) -and $nativeCases.Contains($id) -and -not $esmCases[$id].duplicate -and -not $nativeCases[$id].duplicate) {
      if ($esmCases[$id].value -cne $nativeCases[$id].value) { $mismatches += $id }
    }
    if ($nativeCases.Contains($id) -and $native4Cases.Contains($id) -and -not $nativeCases[$id].duplicate -and -not $native4Cases[$id].duplicate) {
      if ($nativeCases[$id].value -cne $native4Cases[$id].value) { $threadMismatches += $id }
    } elseif ($nativeCases.Contains($id) -or $native4Cases.Contains($id)) {
      $threadMismatches += $id
    }
  }

  $ok = (
    $duplicateEsm.Count -eq 0 -and $duplicateNat.Count -eq 0 -and $duplicateNat4.Count -eq 0 -and
    $unexpectedEsm.Count -eq 0 -and $unexpectedNat.Count -eq 0 -and $unexpectedNat4.Count -eq 0 -and
    $missingEsm.Count -eq 0 -and $missingNative.Count -eq 0 -and $missingNative4.Count -eq 0 -and
    $excludedPresent.Count -eq 0 -and $esmOnlyMissing.Count -eq 0 -and
    $mismatches.Count -eq 0 -and $threadMismatches.Count -eq 0
  )
  return [ordered]@{
    ok = $ok
    esmCases = $esmCases; nativeCases = $nativeCases; native4Cases = $native4Cases
    esmIds = $esmIds; nativeIds = $nativeIds; native4Ids = $native4Ids
    duplicateEsm = $duplicateEsm; duplicateNat = $duplicateNat; duplicateNat4 = $duplicateNat4
    unexpectedEsm = $unexpectedEsm; unexpectedNat = $unexpectedNat; unexpectedNat4 = $unexpectedNat4
    missingEsm = $missingEsm; missingNative = $missingNative; missingNative4 = $missingNative4
    excludedPresent = $excludedPresent; esmOnlyMissing = $esmOnlyMissing
    mismatches = $mismatches; threadMismatches = $threadMismatches
  }
}
function Flip-FirstAsciiLetter([string]$s) {
  for ($i = 0; $i -lt $s.Length; $i++) {
    $code = [int]$s[$i]
    if ($code -ge 97 -and $code -le 122) {
      return $s.Substring(0, $i) + [char]($code - 32) + $s.Substring($i + 1)
    }
    if ($code -ge 65 -and $code -le 90) {
      return $s.Substring(0, $i) + [char]($code + 32) + $s.Substring($i + 1)
    }
  }
  return $null
}

$esmText      = [IO.File]::ReadAllText($esmOut)
$nativeT1Text = $nativeLinesT1 -join "`n"
$nativeT4Text = $nativeLinesT4 -join "`n"
$cmp          = Compare-CorpusParity $esmText $nativeT1Text $nativeT4Text $expectedIds $nativeExcluded $esmOnlyIds

$esmCases        = $cmp.esmCases
$nativeCases     = $cmp.nativeCases
$native4Cases    = $cmp.native4Cases
$esmIds          = $cmp.esmIds
$nativeIds       = $cmp.nativeIds
$native4Ids      = $cmp.native4Ids
$duplicateEsm    = $cmp.duplicateEsm
$duplicateNat    = $cmp.duplicateNat
$duplicateNat4   = $cmp.duplicateNat4
$unexpectedEsm   = $cmp.unexpectedEsm
$unexpectedNat   = $cmp.unexpectedNat
$unexpectedNat4  = $cmp.unexpectedNat4
$missingEsm      = $cmp.missingEsm
$missingNative   = $cmp.missingNative
$missingNative4  = $cmp.missingNative4
$excludedPresent = $cmp.excludedPresent
$esmOnlyMissing  = $cmp.esmOnlyMissing
$mismatches      = $cmp.mismatches
$threadMismatches = $cmp.threadMismatches

Write-Output ("esm-corpus: {0} ids; native-t1: {1} ids; native-t4: {2} ids; excluded-from-native: {3}" -f $esmIds.Count, $nativeIds.Count, $native4Cases.Count, ($nativeExcluded -join ','))
foreach ($d in $duplicateEsm)     { Write-Output "DUPLICATE ESM CASE ID: $d" }
foreach ($d in $duplicateNat)     { Write-Output "DUPLICATE NATIVE CASE ID: $d" }
foreach ($d in $duplicateNat4)    { Write-Output "DUPLICATE NATIVE-T4 CASE ID: $d" }
foreach ($u in $unexpectedEsm)    { Write-Output "UNEXPECTED ESM CASE ID: $u" }
foreach ($u in $unexpectedNat)    { Write-Output "UNEXPECTED NATIVE CASE ID: $u" }
foreach ($u in $unexpectedNat4)   { Write-Output "UNEXPECTED NATIVE-T4 CASE ID: $u" }
foreach ($m in $missingEsm)       { Write-Output "MISSING ESM CASE ID: $m" }
foreach ($m in $missingNative)    { Write-Output "MISSING NATIVE CASE ID: $m" }
foreach ($m in $missingNative4)   { Write-Output "MISSING NATIVE-T4 CASE ID: $m" }
foreach ($e in $excludedPresent)  { Write-Output "EXCLUDED NATIVE CASE ID PRESENT: $e (lift the exclusion)" }
foreach ($e in $esmOnlyMissing)   { Write-Output "MISSING EXPECTED ESM-ONLY CASE ID: $e" }
foreach ($mm in $mismatches)      { Write-Output ("VALUE MISMATCH (ESM vs NATIVE): {0} esm={1} native={2}" -f $mm, $esmCases[$mm].value, $nativeCases[$mm].value) }
foreach ($tm in $threadMismatches){ Write-Output ("THREAD MISMATCH (t1 vs t4): {0}" -f $tm) }

$compareOk = $cmp.ok
Add-Check 'corpus: exact-id exact-value parity (ESM==t1==t4)' $compareOk 'see UNEXPECTED/MISSING/DUPLICATE/MISMATCH lines above'

# --- altered-case negative controls (IDs and values MUST fail parity) --------
$caseControls = [ordered]@{
  idCaseEsmRejected     = $false
  idCaseNativeRejected  = $false
  valCaseEsmNatRejected = $false
  valCaseThreadRejected = $false
  idTarget              = $null
  valueTarget           = $null
}
$idTarget = $null
foreach ($cand in $expectedIds) {
  if ($esmCases.Contains($cand) -and $nativeCases.Contains($cand) -and $null -ne (Flip-FirstAsciiLetter $cand)) {
    $idTarget = $cand; break
  }
}
$valTarget = $null
foreach ($cand in $expectedIds) {
  if ($esmCases.Contains($cand) -and $nativeCases.Contains($cand) -and $native4Cases.Contains($cand) -and $null -ne (Flip-FirstAsciiLetter $nativeCases[$cand].value)) {
    $valTarget = $cand; break
  }
}
$caseControls.idTarget = $idTarget
$caseControls.valueTarget = $valTarget
if ($null -ne $idTarget) {
  $flippedId = Flip-FirstAsciiLetter $idTarget
  $idPattern = '(?<=case=)' + [regex]::Escape($idTarget) + '(?=\s+out=)'
  $mutEsmId  = [regex]::Replace($esmText, $idPattern, $flippedId, 1)
  $c1 = Compare-CorpusParity $mutEsmId $nativeT1Text $nativeT4Text $expectedIds $nativeExcluded $esmOnlyIds
  $caseControls.idCaseEsmRejected = (-not $c1.ok) -and ($c1.unexpectedEsm -ccontains $flippedId) -and ($c1.missingEsm -ccontains $idTarget)

  $mutNatId  = [regex]::Replace($nativeT1Text, $idPattern, $flippedId, 1)
  $c2 = Compare-CorpusParity $esmText $mutNatId $nativeT4Text $expectedIds $nativeExcluded $esmOnlyIds
  $caseControls.idCaseNativeRejected = (-not $c2.ok) -and ($c2.unexpectedNat -ccontains $flippedId) -and ($c2.missingNative -ccontains $idTarget)
}
if ($null -ne $valTarget) {
  $origVal    = $nativeCases[$valTarget].value
  $flippedVal = Flip-FirstAsciiLetter $origVal
  $valPattern = '(?<=case=' + [regex]::Escape($valTarget) + '\s+out=)' + [regex]::Escape($origVal) + '(?=\s|$)'
  $mutNatVal  = [regex]::Replace($nativeT1Text, $valPattern, $flippedVal, 1)
  $c3 = Compare-CorpusParity $esmText $mutNatVal $nativeT4Text $expectedIds $nativeExcluded $esmOnlyIds
  $caseControls.valCaseEsmNatRejected = (-not $c3.ok) -and ($c3.mismatches -ccontains $valTarget)

  $mutNat4Val = [regex]::Replace($nativeT4Text, $valPattern, $flippedVal, 1)
  $c4 = Compare-CorpusParity $esmText $nativeT1Text $mutNat4Val $expectedIds $nativeExcluded $esmOnlyIds
  $caseControls.valCaseThreadRejected = (-not $c4.ok) -and ($c4.threadMismatches -ccontains $valTarget)
}
$controlsOk = ($caseControls.idCaseEsmRejected -and $caseControls.idCaseNativeRejected -and $caseControls.valCaseEsmNatRejected -and $caseControls.valCaseThreadRejected)
Add-Check 'corpus: altered-case ID and value negative controls' $controlsOk ("idEsm=$($caseControls.idCaseEsmRejected) idNat=$($caseControls.idCaseNativeRejected) valEsmNat=$($caseControls.valCaseEsmNatRejected) valT1T4=$($caseControls.valCaseThreadRejected)")

$report.corpus = [ordered]@{
  esmIds = $esmIds; nativeIds = $nativeIds; native4Ids = $native4Ids
  duplicateEsm = $duplicateEsm; duplicateNative = $duplicateNat; duplicateNative4 = $duplicateNat4
  unexpectedEsm = $unexpectedEsm; unexpectedNative = $unexpectedNat; unexpectedNative4 = $unexpectedNat4
  missingEsm = $missingEsm; missingNative = $missingNative; missingNative4 = $missingNative4
  excludedPresent = $excludedPresent; esmOnlyMissing = $esmOnlyMissing
  mismatches = $mismatches; threadMismatches = $threadMismatches
  caseControls = $caseControls
  esmOut = $esmOut; nativeOutT1 = $nativeOutT1; nativeOutT4 = $nativeOutT4
  esmSha256 = (Get-FileHash $esmOut -Algorithm SHA256).Hash
  nativeT1Sha256 = (Get-FileHash $nativeOutT1 -Algorithm SHA256).Hash
  nativeT4Sha256 = (Get-FileHash $nativeOutT4 -Algorithm SHA256).Hash
  boundaryPass = ($boundaryExit -eq 0)
}

$reportPath = Join-Path $OutAbs 'build-report.json'
$report | ConvertTo-Json -Depth 12 | Set-Content $reportPath
Write-Output "report: $reportPath"

if ($script:failed -gt 0) { Write-Output ("build: FAIL ({0} issue(s))" -f $script:failed); exit 1 }
Write-Output 'build: PASS'
exit 0
