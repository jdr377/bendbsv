# scripts/test_proof_gate_integration.ps1
#
# Tiny end-to-end integration check of the REAL gate chain:
#   PowerShell (this script) -> python scripts/proof_groups.py
#     -> python scripts/run_bounded.py -> WSL (bend <group>_proof.bend --check-only)
#
# It deliberately does NOT run the ~40-minute full gate; it proves that the
# chain works and that failures propagate:
#   step 1  WSL reachable (fail-closed if not)
#   step 2  emit-only on the canonical corpus (plan sanity, no spawn)
#   step 3  happy path: a tiny synthetic corpus verifies, exit 0, and the
#           report carries a source/toolchain fingerprint header matching
#           the files just checked + a passing group record
#   step 4  failure propagation: a corrupted proof makes the chain exit
#           non-zero, the success marker must be absent, and the report
#           records the failing group honestly
#   step 5  VM proof slots: two harness holders take the slot flocks,
#           and a direct invocation fail-fasts (exit 3) with the slots message
#
# Exit 0 only when every step passes; otherwise 1. Not wired into verify.ps1;
# run it during harness work, before trusting any gate changes.

[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$global:IntegrationFailures = @()
function Fail([string]$m) { $global:IntegrationFailures += $m; Write-Host "INTEGRATION FAIL: $m" -ForegroundColor Red }
function Pass([string]$m) { Write-Host "integration PASS: $m" -ForegroundColor Green }

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $repo
$stamp = (Get-Date -Format 'yyyyMMddHHmmss')
$work = Join-Path $repo ".scratch\integration-gate-$stamp"
New-Item -ItemType Directory -Force $work | Out-Null
$wslDistro = if ($env:BSV_WSL_DISTRO) { $env:BSV_WSL_DISTRO } else { '' }
$wslPrefix = if ($wslDistro) { @('-d', $wslDistro) } else { @() }
$wslLabel  = if ($wslDistro) { $wslDistro } else { 'default' }
$lockDir   = if ($env:BSV_PROOF_SLOT_DIR) { $env:BSV_PROOF_SLOT_DIR } else { '/tmp' }

try {
    # ---- step 1: WSL reachable -------------------------------------------
    $wslEcho = (& wsl.exe @wslPrefix -e bash -c 'echo integration-wsl-ok' 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $wslEcho -notlike '*integration-wsl-ok*') {
        Fail "WSL distro '$wslLabel' is not reachable (output: $wslEcho)"
        exit 1
    }
    Pass "WSL distro '$wslLabel' reachable"

    # ---- step 2: emit-only on the canonical corpus ------------------------
    $emitOutput = (python scripts\proof_groups.py --emit-only 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) {
        Fail "canonical emit-only failed (exit $LASTEXITCODE): $emitOutput"
        exit 1
    }
    if ($emitOutput -notmatch 'union_covered=(\d+)') {
        Fail "canonical emit-only marker union_covered missing"
    } elseif ([int]$Matches[1] -le 0) {
        Fail "canonical emit-only reports union_covered=0"
    } else {
        Pass "canonical emit-only: $emitOutput"
    }

    # ---- step 3: happy path on a tiny synthetic corpus --------------------
    $goodLaws  = Join-Path $work 'good_laws.bend'
    $goodProof = Join-Path $work 'good_proof.bend'
    $goodOut   = Join-Path $work 'good_out'
    $goodReport = Join-Path $work 'good_report.jsonl'
    @"
import Base

law integ_gate_worker_ok:
  {True{} == True{} : Bool}
"@ | Set-Content -LiteralPath $goodLaws -Encoding ASCII -NoNewline
    @"
def Laws.integ_gate_worker_ok():
  {==}
"@ | Set-Content -LiteralPath $goodProof -Encoding ASCII -NoNewline

    $goodOutput = (python scripts\proof_groups.py --validate --laws-file $goodLaws --proof-file $goodProof --out-dir $goodOut --report $goodReport --max-rss-mb 1024 --timeout 120 2>&1 | Out-String).Trim()
    $goodExit = $LASTEXITCODE
    $failBefore = $global:IntegrationFailures.Count
    if ($goodExit -ne 0) {
        Fail "happy-path corpus failed (exit $goodExit): $goodOutput"
    } elseif ($goodOutput -notlike '*ALL GROUPS CHECK*') {
        Fail "happy-path output missing ALL GROUPS CHECK: $goodOutput"
    } else {
        $reportLines = [System.IO.File]::ReadAllLines($goodReport)
        $groupLines = @($reportLines | ForEach-Object { try { $_ | ConvertFrom-Json } catch { $null } } | Where-Object { $_ -and $_.record -eq 'group' })
        $summaryLines = @($reportLines | ForEach-Object { try { $_ | ConvertFrom-Json } catch { $null } } | Where-Object { $_ -and $_.record -eq 'run_summary' })
        if ($reportLines.Count -lt 3 -or $groupLines.Count -lt 1 -or $summaryLines.Count -ne 1) {
            Fail "happy-path report shape wrong ($($reportLines.Count) lines; groups=$($groupLines.Count); run_summary=$($summaryLines.Count))"
        } else {
            $header = $reportLines[0] | ConvertFrom-Json
            $group  = $groupLines[$groupLines.Count - 1]
            $summary = $summaryLines[0]
            $lawsHash  = (Get-FileHash -LiteralPath $goodLaws  -Algorithm SHA256).Hash.ToLower()
            $proofHash = (Get-FileHash -LiteralPath $goodProof -Algorithm SHA256).Hash.ToLower()
            if ($header.record -ne 'header')            { Fail "report header record is '$($header.record)', expected 'header'" }
            if ($header.laws_sha256  -ne $lawsHash)     { Fail "report header laws_sha256 does not match the checked file" }
            if ($header.proof_sha256 -ne $proofHash)    { Fail "report header proof_sha256 does not match the checked file" }
            if (-not $header.bend_version)              { Fail "report header carries no bend_version toolchain fingerprint" }
            if (-not $header.vm_proof_worker)           { Fail "report header carries no VM slot pool fingerprint" }
            if ($group.record -ne 'group')              { Fail "last report line record is '$($group.record)', expected 'group'" }
            if ($group.all_proofs_check -ne $true)      { Fail "group record does not report all_proofs_check=true" }
            if ($group.rc -ne 0)                        { Fail "group record rc=$($group.rc), expected 0" }
            if (-not $group.group_file_sha256 -or -not $group.proof_file_sha256) { Fail "group record missing emitted-file sha256 fingerprints" }
            if ($null -ne $summary.slots_granted -and $summary.slots_granted -lt 1) { Fail "run_summary slots_granted=$($summary.slots_granted)" }
            if ($null -eq $summary.wall_seconds)        { Fail "run_summary missing wall_seconds" }
            if ($global:IntegrationFailures.Count -eq $failBefore) {
                Pass "happy path: exit 0, ALL GROUPS CHECK, header fingerprint matches checked bytes, bend=$($header.bend_version)"
            }
        }
    }

    # ---- step 4: failure propagation (corrupted proof) --------------------
    $badLaws   = Join-Path $work 'bad_laws.bend'
    $badProof  = Join-Path $work 'bad_proof.bend'
    $badOut    = Join-Path $work 'bad_out'
    $badReport = Join-Path $work 'bad_report.jsonl'
    Copy-Item -LiteralPath $goodLaws -Destination $badLaws
    @"
def Laws.integ_gate_worker_ok():
  {! this is not a valid theorem !}
"@ | Set-Content -LiteralPath $badProof -Encoding ASCII -NoNewline

    $badOutput = (python scripts\proof_groups.py --validate --laws-file $badLaws --proof-file $badProof --out-dir $badOut --report $badReport --max-rss-mb 1024 --timeout 120 2>&1 | Out-String).Trim()
    $badExit = $LASTEXITCODE
    if ($badExit -eq 0) {
        Fail "corrupted-proof corpus was ACCEPTED (exit 0): $badOutput"
    } elseif ($badOutput -like '*ALL GROUPS CHECK*') {
        Fail "corrupted-proof output contains the success marker: $badOutput"
    } elseif (-not (Test-Path -LiteralPath $badReport)) {
        Fail "failure-propagation run wrote no report at $badReport (output: $badOutput)"
    } else {
        $badLines = [System.IO.File]::ReadAllLines($badReport)
        $badGroup = $null
        foreach ($l in $badLines) { $r = try { $l | ConvertFrom-Json } catch { $null }; if ($r -and $r.record -eq 'group') { $badGroup = $r } }
        if ($null -eq $badGroup) { $badGroup = $badLines[-1] | ConvertFrom-Json }
        if ($badGroup.record -ne 'group') { Fail "corrupt-proof report carries no group record (last line record='$($badGroup.record)')" }
        if ($badGroup.all_proofs_check -ne $false) { Fail "corrupt-proof group record claims all_proofs_check=true" }
        if ($badGroup.rc -eq 0)                     { Fail "corrupt-proof group record rc=0" }
        Pass "failure propagation: exit $badExit, success marker absent, report records rc=$($badGroup.rc) all_proofs_check=$($badGroup.all_proofs_check)"
    }

    # ---- step 5: VM proof slots fail-fast a fully-blocked competitor -------
    # Hold BOTH default slots from the harness; the validator asks for 2 slots
    # (what verify.ps1 runs) and must get zero -> exit 3.
    $holders = @()
    foreach ($slot in 0, 1) {
        $slotLock = $lockDir + '/bendbsv-proof-slot-' + $slot + '.lock'
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = 'wsl.exe'
        $dArg = if ($wslDistro) { '-d ' + $wslDistro + ' ' } else { '' }
        $psi.Arguments = $dArg + '-e bash -c "' + "exec 9>$slotLock; flock -n -x 9 && cat >/dev/null; exit 42" + '"'
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $holders += ,@([System.Diagnostics.Process]::Start($psi), $slotLock)
    }
    Start-Sleep -Milliseconds 800  # let both holders take their flocks
    try {
        $lockOut = (python scripts\proof_groups.py --validate --slots 2 --laws-file $goodLaws --proof-file $goodProof --out-dir (Join-Path $work 'locked_out') --max-rss-mb 1024 --timeout 60 2>&1 | Out-String).Trim()
        $lockExit = $LASTEXITCODE
        if ($lockExit -ne 3) {
            Fail "locked competitor exited $lockExit instead of fail-fast 3: $lockOut"
        } elseif ($lockOut -notmatch 'slot') {
            Fail "locked competitor output does not name the VM proof slots: $lockOut"
        } else {
            Pass "VM slots: fully-blocked competitor fail-fast exit 3 with slots message"
        }
    } finally {
        foreach ($pair in $holders) {
            $holderProc, $slotFile = $pair
            try { $holderProc.StandardInput.Close() } catch { }   # `cat` sees EOF, holder exits, flock released
            $holderProc.WaitForExit(10000) | Out-Null
            if (-not $holderProc.HasExited) { Fail "slot holder for $slotFile did not exit after stdin EOF" }
        }
    }

    # ---- step 6: --resume reuse & fail-closed invalidation -----------------
    $resumeOut = (python scripts\proof_groups.py --validate --resume --laws-file $goodLaws --proof-file $goodProof --out-dir $goodOut --report $goodReport --max-rss-mb 1024 --timeout 120 2>&1 | Out-String).Trim()
    $resumeExit = $LASTEXITCODE
    if ($resumeExit -ne 0 -or $resumeOut -notlike '*ALL GROUPS CHECK*' -or $resumeOut -notlike '*REUSE group_00*') {
        Fail "resume hit failed (exit $resumeExit): $resumeOut"
    } else {
        $resumeSummary = ([System.IO.File]::ReadAllLines($goodReport)[-1]) | ConvertFrom-Json
        if ($resumeSummary.groups_reused -ne 1 -or $resumeSummary.groups_fresh -ne 0) {
            Fail "resume summary wrong (reused=$($resumeSummary.groups_reused), fresh=$($resumeSummary.groups_fresh))"
        } else {
            Pass "resume hit: reused=1 fresh=0 on unchanged synthetic corpus"
        }
    }
    $corruptResumeOut = (python scripts\proof_groups.py --validate --resume --laws-file $badLaws --proof-file $badProof --out-dir $goodOut --report $goodReport --max-rss-mb 1024 --timeout 120 2>&1 | Out-String).Trim()
    $corruptResumeExit = $LASTEXITCODE
    if ($corruptResumeExit -eq 0 -or $corruptResumeOut -like '*ALL GROUPS CHECK*' -or $corruptResumeOut -like '*REUSE group_00*') {
        Fail "resume did not invalidate on corrupted proof (exit $corruptResumeExit): $corruptResumeOut"
    } else {
        Pass "resume fail-closed: corrupted proof invalidated cached group (exit $corruptResumeExit)"
    }

    # ---- summary -----------------------------------------------------------
    if ($global:IntegrationFailures.Count -gt 0) {
        Write-Host "`nINTEGRATION TEST FAILED ($($global:IntegrationFailures.Count) failure(s))" -ForegroundColor Red
        exit 1
    }
    Write-Host "`nINTEGRATION TEST OK (chain exercised; failure propagation verified; VM slot admission enforced)" -ForegroundColor Green
    exit 0
} finally {
    Pop-Location
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
}
