# Shared stage boundary. The caller supplies Write-GateProgress and a stopwatch.
# A failed prerequisite aborts its own stage. Never resume at the next statement.
$script:gateFailures = [System.Collections.Generic.List[object]]::new()
$script:gateStage = $null

function Invoke-GateStage {
    param([string]$Label, [scriptblock]$Checks)

    $script:gateStage = $Label
    Write-GateProgress "stage_start"
    Write-Host ("`n=== [{0:N1}s] {1} ===" -f $gateClock.Elapsed.TotalSeconds, $Label) -ForegroundColor Cyan
    $stageCode = 1
    try {
        & $Checks
        $stageCode = 0
    } catch {
        $failure = @{
            label = $Label
            line = $_.InvocationInfo.ScriptLineNumber
            message = $_.Exception.Message
        }
        $script:gateFailures.Add($failure)
        Write-GateProgress "stage_failure" $failure
        Write-Host ("FAILED: {0} (line {1}): {2}" -f $Label, $failure.line, $failure.message) -ForegroundColor Red
        if (-not $KeepGoing) { throw }
    } finally {
        Write-GateProgress "stage_exit" @{ exit_code = $stageCode }
        $script:gateStage = $null
    }
}

function Assert-GateStagesPassed {
    if ($script:gateFailures.Count -eq 0) { return }
    Write-Host ("`nFAILED: {0} verification stage(s)" -f $script:gateFailures.Count) -ForegroundColor Red
    foreach ($failure in $script:gateFailures) {
        Write-Host ("  {0} (line {1}): {2}" -f $failure.label, $failure.line, $failure.message) -ForegroundColor Red
    }
    throw "Verification failed. See stage_failure events in $gateProgress"
}
