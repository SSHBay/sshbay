#requires -Version 7.3
$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$signScript = Join-Path $projectRoot 'scripts/Sign-WindowsArtifact.ps1'
$signConf = Join-Path $projectRoot 'src/desktop/tauri.signing.conf.json'

if (-not (Test-Path -LiteralPath $signScript -PathType Leaf)) {
    throw "Missing signing script: $signScript"
}
if (-not (Test-Path -LiteralPath $signConf -PathType Leaf)) {
    throw "Missing Tauri signing config overlay: $signConf"
}

# 1. PowerShell syntax and JSON config checks
$tokens = $null
$errors = $null
[void][Management.Automation.Language.Parser]::ParseFile($signScript, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) {
    throw ("PowerShell parse errors in scripts/Sign-WindowsArtifact.ps1:`n" + ($errors | Out-String))
}

$confObj = Get-Content -LiteralPath $signConf -Raw | ConvertFrom-Json
if ($confObj.bundle.windows.signCommand.cmd -ne 'pwsh.exe' -or -not ($confObj.bundle.windows.signCommand.args -contains '%1')) {
    throw 'tauri.signing.conf.json must define bundle.windows.signCommand with pwsh.exe and %1 argument.'
}
Write-Output 'PASS syntax and config checks for Sign-WindowsArtifact.ps1 and tauri.signing.conf.json'

function Invoke-SignHook {
    param(
        [string[]]$HookArgs,
        [hashtable]$Vars
    )
    $psi = [System.Diagnostics.ProcessStartInfo]::new('pwsh')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.ArgumentList.Add('-NoProfile')
    $psi.ArgumentList.Add('-ExecutionPolicy')
    $psi.ArgumentList.Add('Bypass')
    $psi.ArgumentList.Add('-File')
    $psi.ArgumentList.Add($signScript)
    foreach ($a in $HookArgs) { $psi.ArgumentList.Add($a) }

    $resetKeys = @(
        'SSHBAY_SIGN_MODE',
        'SSHBAY_SIGN_REQUIRED',
        'SSHBAY_TIMESTAMP_URL',
        'SSHBAY_ALLOW_INSECURE_TEST_CERT',
        'SSHBAY_TEST_SKIP_TIMESTAMP',
        'ESIGNER_USERNAME',
        'ESIGNER_PASSWORD',
        'ESIGNER_CREDENTIAL_ID',
        'ESIGNER_TOTP_SECRET',
        'CODESIGNTOOL_PATH',
        'AZURE_TENANT_ID',
        'AZURE_CLIENT_ID',
        'AZURE_CLIENT_SECRET',
        'AZURE_SIGNING_ENDPOINT',
        'AZURE_SIGNING_ACCOUNT',
        'AZURE_CERT_PROFILE',
        'AZURE_DLIB_PATH',
        'SIGNTOOL_CERT_SHA1'
    )
    foreach ($k in $resetKeys) {
        [void]$psi.Environment.Remove($k)
    }
    foreach ($entry in $Vars.GetEnumerator()) {
        $psi.Environment[$entry.Key] = [string]$entry.Value
    }

    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        Output = ($stdout + "`n" + $stderr).Trim()
    }
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sshbay-sign-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$ephemeralCert = $null

try {
    $cscExe = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $cscExe -PathType Leaf)) {
        throw "Could not locate .NET Framework csc.exe at $cscExe"
    }
    $stubSrc = Join-Path $tempRoot 'stub.cs'
    $stubExe = Join-Path $tempRoot 'SSHBay_Test_Stub.exe'
    [System.IO.File]::WriteAllText($stubSrc, 'class Program { static int Main() { return 0; } }', [System.Text.UTF8Encoding]::new($false))
    & $cscExe /nologo /t:exe /out:$stubExe $stubSrc | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $stubExe -PathType Leaf)) {
        throw 'Failed to compile dummy PE executable for signing tests.'
    }

    # Test 1: Disabled mode when not required -> skips cleanly
    $r1 = Invoke-SignHook -HookArgs @($stubExe) -Vars @{ SSHBAY_SIGN_MODE = 'disabled'; SSHBAY_SIGN_REQUIRED = 'false' }
    if ($r1.ExitCode -ne 0 -or $r1.Output -notmatch 'SIGN-SKIP') {
        throw "Expected disabled mode to succeed with SIGN-SKIP, got exit=$($r1.ExitCode): $($r1.Output)"
    }
    Write-Output 'PASS disabled signing mode skips cleanly when not required'

    # Test 2: Fail-closed when SSHBAY_SIGN_REQUIRED=true and mode disabled
    $r2 = Invoke-SignHook -HookArgs @($stubExe) -Vars @{ SSHBAY_SIGN_MODE = 'disabled'; SSHBAY_SIGN_REQUIRED = 'true' }
    if ($r2.ExitCode -eq 0 -or $r2.Output -notmatch 'SSHBAY_SIGN_REQUIRED') {
        throw "Expected fail-closed error when SSHBAY_SIGN_REQUIRED=true, got exit=$($r2.ExitCode): $($r2.Output)"
    }
    Write-Output 'PASS fail-closed block when SSHBAY_SIGN_REQUIRED=true and signing disabled'

    # Test 3: -VerifyOnly fails closed on unsigned PE
    $r3 = Invoke-SignHook -HookArgs @('-VerifyOnly', $stubExe) -Vars @{}
    if ($r3.ExitCode -eq 0) {
        throw "Expected -VerifyOnly to reject unsigned PE, got exit=0: $($r3.Output)"
    }
    Write-Output 'PASS -VerifyOnly rejects unsigned PE executable'

    # Test 4: Missing secrets fail closed for esigner and azure
    $r4a = Invoke-SignHook -HookArgs @($stubExe) -Vars @{ SSHBAY_SIGN_MODE = 'esigner' }
    $r4b = Invoke-SignHook -HookArgs @($stubExe) -Vars @{ SSHBAY_SIGN_MODE = 'azure' }
    if ($r4a.ExitCode -eq 0 -or $r4b.ExitCode -eq 0) {
        throw "Expected missing-secret failure for esigner/azure modes (esigner=$($r4a.ExitCode), azure=$($r4b.ExitCode))."
    }
    Write-Output 'PASS esigner and azure modes fail closed when credentials are missing'

    # Test 5: Real Authenticode sign + verify + tamper detection using ephemeral self-signed code-signing cert
    $ephemeralCert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=SSHBay Ephemeral Test Signer' -CertStoreLocation 'Cert:\CurrentUser\My'
    $r5 = Invoke-SignHook -HookArgs @($stubExe) -Vars @{
        SSHBAY_SIGN_MODE = 'signtool'
        SIGNTOOL_CERT_SHA1 = $ephemeralCert.Thumbprint
        SSHBAY_ALLOW_INSECURE_TEST_CERT = '1'
        SSHBAY_TEST_SKIP_TIMESTAMP = '1'
    }
    if ($r5.ExitCode -ne 0) {
        throw "Expected test Authenticode signing to succeed, got exit=$($r5.ExitCode): $($r5.Output)"
    }

    $r5VerifyTest = Invoke-SignHook -HookArgs @('-VerifyOnly', $stubExe) -Vars @{ SSHBAY_ALLOW_INSECURE_TEST_CERT = '1' }
    if ($r5VerifyTest.ExitCode -ne 0) {
        throw "Expected test-mode -VerifyOnly to accept signed PE, got exit=$($r5VerifyTest.ExitCode): $($r5VerifyTest.Output)"
    }

    $r5VerifyProd = Invoke-SignHook -HookArgs @('-VerifyOnly', $stubExe) -Vars @{}
    if ($r5VerifyProd.ExitCode -eq 0) {
        throw 'Expected production -VerifyOnly to reject untrusted/unstamped self-signed PE.'
    }

    # Tamper with the signed PE and verify HashMismatch is rejected even in test mode
    $bytes = [System.IO.File]::ReadAllBytes($stubExe)
    $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 0xFF
    [System.IO.File]::WriteAllBytes($stubExe, $bytes)
    $r5Tamper = Invoke-SignHook -HookArgs @('-VerifyOnly', $stubExe) -Vars @{ SSHBAY_ALLOW_INSECURE_TEST_CERT = '1' }
    if ($r5Tamper.ExitCode -eq 0) {
        throw 'Expected -VerifyOnly to reject tampered PE binary.'
    }
    Write-Output 'PASS Authenticode sign, strict prod rejection, test verify, and tamper detection'
} finally {
    if ($ephemeralCert) {
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($ephemeralCert.Thumbprint)" -Force -ErrorAction SilentlyContinue
    }
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output 'All Sign-WindowsArtifact.ps1 tests passed.'
exit 0
