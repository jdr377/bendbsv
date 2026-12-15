# Exercise the stage boundary with synthetic children only. Never invoke the gate.
$ErrorActionPreference = 'Stop'
$gateClock = [Diagnostics.Stopwatch]::StartNew()
$gateProgress = 'synthetic'
$events = [Collections.Generic.List[string]]::new()
function Write-GateProgress {
    param($Event, $Details)
    $events.Add("$Event/$script:gateStage/$($Details.exit_code)")
}
. (Join-Path $PSScriptRoot 'gate_stages.ps1')

# Parse the real file as data. An exit inside any check would bypass aggregation.
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Join-Path $PSScriptRoot 'verify.ps1'), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw ($errors -join "`n") }
if ($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.ExitStatementAst]}, $true).Count) {
    throw 'Unexpected exit bypasses the stage collector'
}
$stages = $ast.FindAll({param($n)
    $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-GateStage'
}, $true)
if ($stages.Count -lt 46) { throw 'Missing stage or proof-order branch' }
foreach ($stage in $stages) {
    if ($stage.CommandElements[-1] -isnot [System.Management.Automation.Language.ScriptBlockExpressionAst]) {
        throw "Missing stage body at $($stage.Extent.StartLineNumber)"
    }
}

$KeepGoing = $false
Invoke-GateStage 'green' { }
Assert-GateStagesPassed
$stopped = $false
try { Invoke-GateStage 'stop' { throw 'stop immediately' } }
catch { $stopped = $_.Exception.Message -eq 'stop immediately' }
if (!$stopped -or $gateFailures.Count -ne 1) { throw 'Default fail-fast broken' }

$events.Clear()
$gateFailures.Clear()
$KeepGoing = $true
$script:ran = 0
Invoke-GateStage 'first' {
    throw 'first error'
    $script:ran += 100
}
Invoke-GateStage 'middle' { $script:ran++ }
Invoke-GateStage 'last' { throw 'last error' }
$rejected = $false
try { Assert-GateStagesPassed }
catch { $rejected = $_.Exception.Message -like 'Verification failed.*' }
if (!$rejected -or $ran -ne 1 -or ($gateFailures.message -join ',') -ne 'first error,last error') {
    throw 'Missing accumulated failures or unsafe continuation'
}
$exits = @($events | Where-Object { $_ -like 'stage_exit/*' })
if (($exits -join ',') -ne 'stage_exit/first/1,stage_exit/middle/0,stage_exit/last/1') {
    throw "Incorrect stage outcomes $exits"
}
Write-Host 'PASS synthetic stage tests and static verifier parse'
