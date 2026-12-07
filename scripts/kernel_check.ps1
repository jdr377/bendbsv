# Qualify the canonical proof groups with BendTT.
# PlanOnly emits and fingerprints the exact groups without running Bend.
[CmdletBinding()]
param(
  [switch]$PlanOnly,
  [ValidateSet('400000000', '1600000000')][int]$Fuel = 400000000,
  [ValidateRange(0, 99999)][int[]]$Group = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Repo = [IO.Path]::GetFullPath((Resolve-Path (Join-Path $PSScriptRoot '..')).Path)
$Scripts = Join-Path $Repo 'scripts'
$Distro = if ($env:BSV_WSL_DISTRO) { $env:BSV_WSL_DISTRO } else { '' }
$WslPrefix = if ($Distro) { @('-d', $Distro) } else { @() }
$RunId = (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
$Output = Join-Path $Repo ".scratch/kernel-verdict/$RunId"
$Utf8 = [Text.UTF8Encoding]::new($false)
$KernelLauncher = Join-Path $Output 'kernel-launch.sh'
$KernelOverride = ''

function To-WslPath([string]$Path) {
  if ($Path -notmatch '^([A-Za-z]):[\\/](.*)$') { throw "Expected a Windows drive path: $Path" }
  return "/mnt/$($Matches[1].ToLower())/$($Matches[2] -replace '\\', '/')"
}

function Get-ProofFingerprint {
  $raw = & python (Join-Path $Scripts 'fingerprint.py') LAWS.bend PROOF.bend
  if ($LASTEXITCODE -ne 0) { throw 'Could not fingerprint the canonical proof and its imports' }
  return ($raw | ConvertFrom-Json)
}

function Assert-ProofFingerprint($Before) {
  $after = Get-ProofFingerprint
  if ($Before.'LAWS.bend'.set_sha256 -ne $after.'LAWS.bend'.set_sha256 -or
      $Before.'PROOF.bend'.set_sha256 -ne $after.'PROOF.bend'.set_sha256) {
    throw 'Canonical proof inputs changed during this run. Rerun on a stable source revision.'
  }
}

function Invoke-KernelTool([string]$Label, [string[]]$Command) {
  $boundedArgs = $WslPrefix + @(
    '--exec', 'python3', (To-WslPath (Join-Path $Scripts 'run_bounded.py')),
    '--cwd', (To-WslPath $Repo), '--label', $Label,
    '--env', 'ELAN_NO_OVERRIDE_NOTICE=1', '--env', 'JSC_maxPerThreadStackUsage=50331648',
    '--env', "BENDTT=$KernelOverride",
    '--', 'bash', '-l', (To-WslPath $KernelLauncher)
  ) + $Command
  $lines = @(& wsl.exe @boundedArgs)
  $code = $LASTEXITCODE
  $result = ($lines -join "`n") | ConvertFrom-Json
  if ($result.exit_code -ne $code) { throw "Runner exit code disagreed with its report for $Label" }
  [IO.File]::AppendAllText((Join-Path $Output 'checks.jsonl'), ($result | ConvertTo-Json -Depth 10 -Compress) + "`n", $Utf8)
  return $result
}

function Get-CapturedText($Result) {
  return ([string]$Result.stdout.head + [string]$Result.stdout.tail + "`n" +
    [string]$Result.stderr.head + [string]$Result.stderr.tail)
}

function Test-GroupVerdict($Result, [bool]$ExpectedFailure = $false) {
  if ($Result.killed_for_swap -or $Result.killed_for_rss -or $Result.timed_out -or $Result.process_group_alive -or
      $Result.signal -or $Result.exec_error) { return $false }
  $text = Get-CapturedText $Result
  if ($ExpectedFailure) {
    return $Result.exit_code -eq 1 -and $text -match '(?m)^SOME PROOFS FAIL\r?$' -and
      $text -notmatch '(?m)^ALL PROOFS CHECK\r?$'
  }
  return $Result.exit_code -eq 0 -and $text -match '(?m)^ALL PROOFS CHECK\r?$'
}

function Build-FuelKernel {
  $buildScript = @'
set -eu
work=$1
fuel=$2
source=$HOME/.bend/bend2/bendtt.lean
printf '%s  %s\n' 776bfba6f08e9cbebb26fb3d43fa892b80d1d74b0a57698db4bc5d6b5db5b567 "$source" | sha256sum -c -
test "$(grep -Fxc 'def FUEL : Nat := 400000000' "$source")" = 1
cd "$work"
sed "s/^def FUEL : Nat := 400000000$/def FUEL : Nat := $fuel/" "$source" > bendtt.lean
sed "s/^def FUEL : Nat := $fuel$/def FUEL : Nat := 400000000/" bendtt.lean | cmp - "$source"
lean -c bendtt.c bendtt.lean
leanc -O3 -DNDEBUG bendtt.c -o bendtt
test -s bendtt.lean && test -s bendtt && test -x bendtt
'@ -replace '\r', ''
  $buildPath = Join-Path $Output 'build-fuel-kernel.sh'
  [IO.File]::WriteAllText($buildPath, $buildScript + "`n", $Utf8)
  $result = Invoke-KernelTool 'build-fuel-kernel' @('bash', (To-WslPath $buildPath), (To-WslPath $Output), [string]$Fuel)
  if ($result.exit_code -ne 0) {
    throw ("BendTT fuel build failed: " + (Get-CapturedText $result))
  }
  foreach ($name in @('bendtt.lean', 'bendtt')) {
    if (!(Test-Path -LiteralPath (Join-Path $Output $name) -PathType Leaf)) {
      throw "BendTT fuel build reported success without producing $name. See checks.jsonl."
    }
  }
}

New-Item -ItemType Directory -Path $Output -Force | Out-Null
Write-Output "Kernel evidence directory $Output"
$source = Get-ProofFingerprint
$revision = & git -C $Repo rev-parse HEAD
if ($LASTEXITCODE -ne 0) { throw 'Could not identify source revision' }
$sourceStatus = @(& git -C $Repo status --porcelain)
if ($LASTEXITCODE -ne 0) { throw 'Could not record source status' }
$plan = @(& python (Join-Path $Scripts 'proof_groups.py') --emit-only --out-dir $Output)
$planCode = $LASTEXITCODE
$plan | Set-Content -LiteralPath (Join-Path $Output 'plan.txt')
if ($planCode -ne 0) {
  $plan | Write-Output
  throw "Proof group planning failed with exit $planCode"
}
$coverage = [regex]::Match(($plan -join "`n"), '(?m)^canonical: laws=(\d+) proofs=(\d+) union_covered=(\d+) group_files=(\d+)\r?$')
$groups = @(Get-ChildItem -LiteralPath $Output -Filter 'group_*_proof.bend' -File | Sort-Object {
  [int]([regex]::Match($_.Name, '^group_(\d+)_proof\.bend$').Groups[1].Value)
})
if (!$coverage.Success -or $groups.Count -eq 0 -or
    $coverage.Groups[1].Value -ne $coverage.Groups[2].Value -or
    $coverage.Groups[1].Value -ne $coverage.Groups[3].Value -or
    $groups.Count -ne [int]$coverage.Groups[4].Value) {
  throw 'Emitted proof groups did not account for the canonical proof corpus'
}
$selected = if ($Group.Count -gt 0) {
  @($groups | Where-Object { [int]([regex]::Match($_.Name, '^group_(\d+)_proof\.bend$').Groups[1].Value) -in $Group })
} else { $groups }
$selected = @($selected)
if ($Group.Count -gt 0 -and $selected.Count -ne @($Group | Sort-Object -Unique).Count) {
  throw 'The requested group number is absent from the current plan'
}
Assert-ProofFingerprint $source

$manifest = [ordered]@{
  revision = $revision
  source_status = $sourceStatus
  laws = [int]$coverage.Groups[1].Value
  groups = $groups.Count
  source = $source
  stock_fuel = 400000000
  fuel = $Fuel
  plan_only = [bool]$PlanOnly
  selected = @($selected | ForEach-Object {
    $lawName = $_.Name.Replace('_proof.bend', '.bend')
    [ordered]@{
      proof = $_.Name; proof_sha256 = (Get-FileHash -LiteralPath $_.FullName).Hash
      laws = $lawName; law_sha256 = (Get-FileHash -LiteralPath (Join-Path $Output $lawName)).Hash
    }
  })
}
$manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $Output 'manifest.json')
Write-Output ("Plan verified for {0} canonical laws in {1} groups ({2} selected)" -f $manifest.laws, $manifest.groups, $selected.Count)
if ($PlanOnly) { exit 0 }

$launcher = @'
set -eu
export PATH="$HOME/.elan/bin:$HOME/.bend/bin:$PATH"
exec "$@"
'@ -replace '\r', ''
[IO.File]::WriteAllText($KernelLauncher, $launcher + "`n", $Utf8)
$bend = Invoke-KernelTool 'bend-version' @('bend', 'version')
$lean = Invoke-KernelTool 'lean-version' @('lean', '--version')
if ($bend.exit_code -ne 0 -or (Get-CapturedText $bend) -notmatch '\bbend 2\.0\.40\b' -or
    $lean.exit_code -ne 0 -or (Get-CapturedText $lean) -notmatch '\bversion 4\.34\.0\b') {
  throw 'Kernel verdict requires Bend 2.0.40 and Lean 4.34.0'
}
if ($Fuel -ne $manifest.stock_fuel) {
  Write-Output "Building an isolated BendTT kernel at fuel $Fuel"
  Build-FuelKernel
  $kernelFile = Join-Path $Output 'bendtt'
  $KernelOverride = To-WslPath $kernelFile
  $manifest['kernel'] = [ordered]@{
    path = $KernelOverride
    source_sha256 = (Get-FileHash -LiteralPath (Join-Path $Output 'bendtt.lean')).Hash
    binary_sha256 = (Get-FileHash -LiteralPath $kernelFile).Hash
  }
  $manifest | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath (Join-Path $Output 'manifest.json')
}
Write-Output "BendTT fuel $Fuel"

foreach ($control in @(@{ name = 'positive'; value = 1 }, @{ name = 'false-equality'; value = 2 })) {
  $controlPath = Join-Path $Output "$($control.name).bend"
  Set-Content -LiteralPath $controlPath -Value @(
    'import Base', "def witness() -> {1 == $($control.value) : U32}:", '  {==}'
  )
  $result = Invoke-KernelTool $control.name @('bend', (To-WslPath $controlPath), '--verdict')
  if (!(Test-GroupVerdict $result ($control.value -eq 2))) {
    throw "Kernel control $($control.name) failed its expected outcome. See checks.jsonl."
  }
}

if ($KernelOverride) {
  # Bend may reject a false source proof before reaching BendTT. This control
  # changes the translated proposition and invokes the selected kernel directly.
  $inputPath = Join-Path $Output 'kernel-control.bend'
  $translated = Join-Path $Output 'kernel-control.bendtt'
  Set-Content -LiteralPath $inputPath -Value @(
    'import Base', 'def second() -> U32:', '  2',
    'def witness() -> {1 == 1 : U32}:', '  {==}'
  )
  $translation = Invoke-KernelTool 'translate-kernel-control' @('bend', (To-WslPath $inputPath), '-o', (To-WslPath $translated))
  if ($translation.exit_code -ne 0) { throw 'Cannot translate the direct kernel control. See checks.jsonl.' }
  $controlBook = [IO.File]::ReadAllText($translated, $Utf8)
  $trueEquality = 'witness : {U32.lit1 == U32.lit1 : U32} ='
  if (!$controlBook.Contains($trueEquality) -or $controlBook -notmatch '(?m)^U32\.lit2 :') {
    throw 'The translated control did not contain the expected proposition and both literals.'
  }
  $direct = Invoke-KernelTool 'direct-kernel-positive' @('env', 'LEAN_STACK_SIZE_KB=4194304', $KernelOverride, (To-WslPath $translated))
  if (!(Test-GroupVerdict $direct)) { throw 'The selected kernel rejected the true equality. See checks.jsonl.' }
  [IO.File]::WriteAllText(
    (Join-Path $Output 'false-kernel-control.bendtt'),
    $controlBook.Replace($trueEquality, 'witness : {U32.lit1 == U32.lit2 : U32} ='),
    $Utf8
  )
  $direct = Invoke-KernelTool 'direct-kernel-false-equality' @(
    'env', 'LEAN_STACK_SIZE_KB=4194304', $KernelOverride,
    (To-WslPath (Join-Path $Output 'false-kernel-control.bendtt'))
  )
  $diagnostic = Get-CapturedText $direct
  if (!(Test-GroupVerdict $direct $true) -or $diagnostic -notmatch '(?m)^In witness:' -or
      $diagnostic -notmatch '(?m)^expected:' -or $diagnostic -notmatch '(?m)^observed:') {
    throw 'The selected kernel did not reject the translated false equality at witness. See checks.jsonl.'
  }
}

$failed = @()
foreach ($file in $selected) {
  $result = Invoke-KernelTool $file.Name @('bend', (To-WslPath $file.FullName), '--verdict')
  if (!(Test-GroupVerdict $result)) { $failed += $file.Name }
  Write-Output ("{0}: exit {1}, {2:F2}s, peak group RSS {3} KiB" -f $file.Name,
    $result.exit_code, $result.wall_seconds, $result.group_rss_hwm_kb)
}
Assert-ProofFingerprint $source
if ($failed.Count) {
  Write-Output ("KERNEL FAIL: " + ($failed -join ', '))
  exit 1
}
if ($Group.Count -gt 0) {
  Write-Output ("KERNEL SELECTED GROUPS PASS ({0}/{1} verified)" -f $selected.Count, $groups.Count)
} else {
  Write-Output ("KERNEL ALL GROUPS PASS ({0} groups, {1} canonical laws)" -f $groups.Count, $manifest.laws)
}
