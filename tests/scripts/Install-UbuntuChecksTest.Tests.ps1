#requires -Version 7.3
$ErrorActionPreference='Stop'
$root=Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$source=Join-Path $root 'scripts/Install-UbuntuChecksTest.ps1'
$plan=& $source
if($plan.ExecutionPerformed -or $plan.NetworkDownloads -or $plan.Distro -cne 'SSHBay-SSH-Test' -or
    $plan.Port -ne 40223 -or $plan.Files.Count -ne 3 -or $plan.ManifestSha256 -cnotmatch '\A[a-f0-9]{64}\z' -or
    $plan.Service -cne 'sshbay-checks-http.service' -or $plan.Account -cne 'vpsreader') {throw 'Unexpected check preparation scope.'}
if(@($plan.GuestChanges | Where-Object { $_ -match 'sshbay-actions|sshbay-qualification.service|sudoers|sources.list' }).Count){throw 'Check preparation includes existing action or qualification resources.'}
foreach($file in $plan.Files){if($file.Bytes -gt 32768 -or $file.Sha256 -cnotmatch '\A[a-f0-9]{64}\z'){throw 'Unbounded preparation artifact.'}}
try{& $source -Apply -ApprovedManifestSha256 ('0'*64);throw 'Unapproved checks installation was accepted.'}
catch{if($_.Exception.Message -notlike 'Review the current checks preparation plan*'){throw}}
$tokens=$null;$errors=$null
[void][Management.Automation.Language.Parser]::ParseFile($source,[ref]$tokens,[ref]$errors)
if($errors.Count){throw($errors|Out-String)}
Write-Output 'PASS checks preparation: default plan, exact manifest approval, no downloads and additive fixed guest scope'

& {
    . $source | Out-Null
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
        Complete-UbuntuChecksTestPreparation 'wsl-mock' 'SSHBay-SSH-Test' $process $case.Proof $case.Running $case.Started $case.Completed 3>$null
        if (($script:cleanupCalls.Count -gt 0) -ne $case.Terminate -or $process.Killed -ne $case.Kill -or -not $process.Disposed) {
            throw 'Cleanup interrupted uncertain preparation or changed the pre-existing guest lifecycle.'
        }
    }
}
Write-Output 'PASS uncertain checks preparation retains guest and keepalive; completed cleanup preserves pre-existing guest state'
