# ==============================================================================
# bend-bsv Gate Profile Bench (B4, read-only)
#
# Times the two components of the unchanged global gate via bounded
# subprocesses (scripts/run_bounded.py in WSL), sequentially, with per-child
# wall clock, user/sys time, peak RSS and exit code:
#   [1] proof phase  : bend PROOF.bend            (the gate's [1/2] step)
#   [2] module loop  : bend <module> --check-only for every pkgs/**/*.bend
#                      (the gate's [2/2] step; serial, same order as verify.ps1)
#   [3] import census: how many modules import each shared module
#                      (evidence for the import-cache proposal)
#
# It does NOT edit LAWS.bend, PROOF.bend, pkgs/ or verify.ps1, and it does
# NOT re-run scripts\verify.cmd (that would repeat [1]+[2] back to back;
# recent totals are recorded in planning/GATE-PROFILE.md).
#
# Each child runs in a dedicated WSL process group with RLIMIT_AS and a
# wall-clock cap; timeouts kill the group and are reported as rc=124.
# Peak RSS here is the WSL child's peak resident set (wait4), not Windows
# working set; the bend toolchain runs inside WSL2 (see bend.cmd shim).
#
# Exit code: 0 when the proof passes and every module reports ALL PROOFS
# CHECK; 1 otherwise. Requires Windows PowerShell 5.1+ or pwsh and the WSL
# toolchain (bend 2.0.40; override distro with BSV_WSL_DISTRO).
# ==============================================================================

param(
  [string]$OutFile
)

$ErrorActionPreference = "Stop"
$repo = Split-Path $PSScriptRoot -Parent
Set-Location $repo

# WSL paths
function To-WslPath($winPath) {
  $full = (Resolve-Path $winPath).Path
  $m = [regex]::Match($full, '^([A-Za-z]):\\(.*)$')
  if (-not $m.Success) { throw "cannot map $full into /mnt/<drive>" }
  '/mnt/' + $m.Groups[1].Value.ToLower() + '/' + ($m.Groups[2].Value -replace '\\','/')
}
$repoWsl = To-WslPath $repo
$runner = "$repoWsl/scripts/run_bounded.py"
$bend = "bend"
$wslDistro = if ($env:BSV_WSL_DISTRO) { $env:BSV_WSL_DISTRO } else { '' }
$wslPrefix = if ($wslDistro) { @('-d', $wslDistro) } else { @() }

$lines = New-Object System.Collections.Generic.List[string]
function Emit($text) { $lines.Add($text); Write-Host $text }

function Invoke-Bounded {
  param([string]$Label, [int]$TimeoutSeconds, [int]$MemMb, [string[]]$Argv)
  $psArgs = $wslPrefix + @('--', 'python3', $runner, '--label', $Label,
              '--timeout', $TimeoutSeconds, '--mem-mb', $MemMb, '--') + $Argv
  $json = (& wsl.exe @psArgs) -join "`n"
  $rc = $LASTEXITCODE
  try { $d = $json | ConvertFrom-Json } catch { $d = $null }
  [pscustomobject]@{ Label = $Label; Rc = $rc; Report = $d; Raw = $json }
}

Emit "=== [1/2] Proof phase: bend PROOF.bend (bounded) ==="
$proof = Invoke-Bounded -Label 'gate-proof' -TimeoutSeconds 1500 -MemMb 4096 -Argv @($bend, "$repoWsl/PROOF.bend")
if ($proof.Report) {
  $d = $proof.Report
  Emit ("ALL PROOFS CHECK observed: {0}" -f ($d.stdout.head -match 'ALL PROOFS CHECK'))
  Emit ("proof phase: wall={0:N2}s user={1:N2}s sys={2:N2}s peak_rss={3:N1} MB exit={4}" -f $d.wall_seconds, $d.user_seconds, $d.sys_seconds, ($d.peak_rss_kb / 1024), $d.exit_code)
  $proofOk = ($d.stdout.head -match 'ALL PROOFS CHECK') -and ($d.exit_code -eq 0)
} else {
  Emit "proof phase: NO JSON REPORT (rc=$($proof.Rc)) raw=$($proof.Raw)"
  $proofOk = $false
}

Emit ""
Emit "=== [2/2] Module loop, serial (bounded, --check-only) ==="
$modules = Get-ChildItem -Path (Join-Path $repo 'pkgs') -Filter '*.bend' -Recurse | Sort-Object FullName
$sumWall = 0.0
$failed = 0
foreach ($mod in $modules) {
  $wslModule = To-WslPath $mod.FullName
  $r = Invoke-Bounded -Label ("gate-module-" + $mod.BaseName) -TimeoutSeconds 60 -MemMb 2048 -Argv @($bend, $wslModule, '--check-only')
  if ($r.Report) {
    $d = $r.Report
    $ok = ($d.stdout.head -match 'ALL PROOFS CHECK') -and ($d.exit_code -eq 0)
    if (-not $ok) { $failed++ }
    $sumWall += $d.wall_seconds
    Emit ("{0,-28} wall={1,7:N2}s peak={2,7:N1} MB exit={3} {4}" -f $mod.Name, $d.wall_seconds, ($d.peak_rss_kb / 1024), $d.exit_code, $(if ($ok) { '[PASS]' } else { '[FAIL]' }))
  } else {
    $failed++
    Emit ("{0,-28} NO JSON REPORT (rc={1})" -f $mod.Name, $r.Rc)
  }
}
Emit ("module loop: {0} modules, summed_wall={1:N2}s failed={2}" -f $modules.Count, $sumWall, $failed)

Emit ""
Emit "=== [3/3] Import census (pkgs modules importing each shared module) ==="
$importCount = @{}
foreach ($mod in $modules) {
  $text = Get-Content $mod.FullName -Raw
  foreach ($m in [regex]::Matches($text, '(?m)^import\s+(?:\./|\.\./)?(\S+)')) {
    $target = Split-Path $m.Groups[1].Value -Leaf
    $importCount[$target] = ($importCount[$target] + 1)
  }
}
foreach ($entry in ($importCount.GetEnumerator() | Sort-Object -Property Value -Descending)) {
  Emit ("{0,-28} imported_by={1}" -f $entry.Key, $entry.Value)
}

Emit ""
Emit ("SUMMARY proof_wall={0:N2}s module_loop_sum={1:N2}s modules_failed={2}" -f $(if ($proof.Report) { $proof.Report.wall_seconds } else { -1 }), $sumWall, $failed)

if ($OutFile) {
  $lines | Out-File -FilePath $OutFile -Encoding utf8
  Write-Host "report written to $OutFile"
}

if (-not $proofOk -or $failed -ne 0) { exit 1 } else { exit 0 }
