#requires -Version 7.3
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script = Join-Path $projectRoot 'scripts/Install-UbuntuActionTest.ps1'
$plan = & $script
if ($plan.ExecutionPerformed -or $plan.NetworkDownloads -or $plan.Distro -cne 'SSHBay-SSH-Test' -or
    $plan.Files.Count -ne 9 -or $plan.ManifestSha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
    $plan.Package -cne 'sshbay-qualification-data' -or $plan.InitialVersion -cne '1.0' -or
    $plan.CandidateVersion -cne '2.0' -or $plan.Service -cne 'sshbay-qualification.service') { throw 'Unexpected preparation scope.' }
foreach ($file in $plan.Files) {
    if ($file.Bytes -gt 65536 -or $file.Sha256 -cnotmatch '\A[a-f0-9]{64}\z') { throw 'Unbounded or unbound preparation artifact.' }
}
try {
    & $script -Apply -ApprovedManifestSha256 ('0' * 64)
    throw 'An unapproved manifest reached preparation.'
} catch {
    if ($_.Exception.Message -notlike 'Review the current preparation plan*') { throw }
}
$tokens=$null; $errors=$null
[void][Management.Automation.Language.Parser]::ParseFile($script,[ref]$tokens,[ref]$errors)
if ($errors.Count) { throw ($errors | Out-String) }
Write-Output 'PASS isolated action preparation dry-run scope, immutable source manifest and refusal before native execution'

& {
    . $script | Out-Null
    $script:cleanupCalls = [Collections.Generic.List[string]]::new()
    function Invoke-UbuntuSshTestNative($Executable, $NativeArguments) {
        if ($Executable -cne 'wsl-mock' -or ($NativeArguments -join ' ') -cne '--terminate SSHBay-SSH-Test') {
            throw 'Cleanup escaped the exact named guest.'
        }
        $script:cleanupCalls.Add('terminate')
    }
    foreach ($case in @(
        @{ Proof=$true; Running=$false; Started=$true; Completed=$false; Terminate=$false; Kill=$false },
        @{ Proof=$true; Running=$true; Started=$true; Completed=$false; Terminate=$false; Kill=$false },
        @{ Proof=$true; Running=$false; Started=$true; Completed=$true; Terminate=$true; Kill=$true },
        @{ Proof=$true; Running=$true; Started=$true; Completed=$true; Terminate=$false; Kill=$true },
        @{ Proof=$false; Running=$false; Started=$false; Completed=$false; Terminate=$false; Kill=$true }
    )) {
        $script:cleanupCalls.Clear()
        $process = [pscustomobject]@{ Id=123; HasExited=$false; Killed=$false; Disposed=$false }
        $process | Add-Member ScriptMethod WaitForExit { param($Timeout) if ($null -ne $Timeout) { return $false } }
        $process | Add-Member ScriptMethod Kill { $this.Killed=$true }
        $process | Add-Member ScriptMethod Dispose { $this.Disposed=$true }
        Complete-UbuntuActionTestPreparation 'wsl-mock' 'SSHBay-SSH-Test' $process $case.Proof $case.Running $case.Started $case.Completed -WarningAction SilentlyContinue
        if (($script:cleanupCalls.Count -gt 0) -ne $case.Terminate -or $process.Killed -ne $case.Kill -or -not $process.Disposed) {
            throw 'Cleanup interrupted uncertain preparation or changed the pre-existing guest lifecycle.'
        }
    }
}
Write-Output 'PASS uncertain preparation retains guest and keepalive; completed cleanup preserves pre-existing guest state'
