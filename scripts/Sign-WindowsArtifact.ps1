#requires -Version 7.3
<#
.SYNOPSIS
Vendor-agnostic Windows Authenticode signing and verification hook for SSHBay Open Source and SSHBay Pro.
.DESCRIPTION
Invoked by Tauri 2 bundle.windows.signCommand (tauri.signing.conf.json) for every PE/MSI artifact,
or directly with -VerifyOnly to enforce post-build Authenticode and RFC-3161 timestamp integrity.
Controlled exclusively via environment variables / GitHub Environment Secrets. Never logs secret values.
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string]$FilePath,

    [switch]$VerifyOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
    throw "Target artifact not found for Authenticode operation: $FilePath"
}

$fullPath = (Resolve-Path -LiteralPath $FilePath).Path
$leafName = Split-Path -Leaf $fullPath
$mode = ([string]$env:SSHBAY_SIGN_MODE).Trim().ToLowerInvariant()
$required = ([string]$env:SSHBAY_SIGN_REQUIRED).Trim().ToLowerInvariant() -in @('1', 'true', 'yes')
$allowTestCert = ([string]$env:SSHBAY_ALLOW_INSECURE_TEST_CERT).Trim() -eq '1'

function Resolve-SignTool {
    if ($env:SIGNTOOL_PATH -and (Test-Path -LiteralPath $env:SIGNTOOL_PATH -PathType Leaf)) {
        return $env:SIGNTOOL_PATH
    }
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    if (Test-Path -LiteralPath $kitsRoot -PathType Container) {
        $found = Get-ChildItem -LiteralPath $kitsRoot -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
            Select-Object -First 1
        if ($found) {
            return $found
        }
    }
    return $null
}

function Require-EnvVar([string]$Name) {
    $val = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($val)) {
        throw "Required signing configuration variable '$Name' is missing or empty for mode '$mode'."
    }
    return $val
}

function Assert-AuthenticodeValid([string]$TargetPath) {
    $sig = Get-AuthenticodeSignature -LiteralPath $TargetPath
    if ($allowTestCert) {
        if ($null -eq $sig.SignerCertificate -or $sig.Status -notin @('Valid', 'UnknownError')) {
            throw "Authenticode test-mode verification failed for $(Split-Path -Leaf $TargetPath) (Status=$($sig.Status))."
        }
        Write-Host "[SIGN-VERIFY-TEST] Signature present and digest intact for $(Split-Path -Leaf $TargetPath) (Status=$($sig.Status))."
        return
    }

    if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate) {
        throw "Authenticode signature verification failed for $(Split-Path -Leaf $TargetPath) (Status=$($sig.Status), Message=$($sig.StatusMessage))."
    }
    if ($null -eq $sig.TimeStamperCertificate) {
        throw "RFC-3161 timestamp counter-signature missing on $(Split-Path -Leaf $TargetPath)."
    }

    $signtool = Resolve-SignTool
    if ($signtool) {
        & $signtool verify /pa /tw $TargetPath | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "signtool verify /pa /tw failed with exit code $LASTEXITCODE for $(Split-Path -Leaf $TargetPath)."
        }
    }
    Write-Host "[SIGN-VERIFY] Valid Authenticode signature and RFC-3161 timestamp verified for $(Split-Path -Leaf $TargetPath)."
}

if ($VerifyOnly) {
    Assert-AuthenticodeValid $fullPath
    exit 0
}

if ($mode -in @('', 'disabled', 'none')) {
    if ($required) {
        throw "SSHBAY_SIGN_REQUIRED is enabled, but SSHBAY_SIGN_MODE is disabled or unset. Blocking unsigned release artifact: $leafName"
    }
    Write-Host "[SIGN-SKIP] Productive signing disabled for $leafName"
    exit 0
}

switch ($mode) {
    'esigner' {
        $username = Require-EnvVar 'ESIGNER_USERNAME'
        $password = Require-EnvVar 'ESIGNER_PASSWORD'
        $credId = Require-EnvVar 'ESIGNER_CREDENTIAL_ID'
        $totp = Require-EnvVar 'ESIGNER_TOTP_SECRET'
        $tool = if ($env:CODESIGNTOOL_PATH -and (Test-Path -LiteralPath $env:CODESIGNTOOL_PATH -PathType Leaf)) {
            $env:CODESIGNTOOL_PATH
        } else {
            $found = Get-Command CodeSignTool.bat -ErrorAction SilentlyContinue
            if ($found) { $found.Source } else { $null }
        }
        if (-not $tool) {
            throw "SSL.com CodeSignTool.bat not found. Set CODESIGNTOOL_PATH or add CodeSignTool to PATH."
        }
        Write-Host "[SIGN-ESIGNER] Signing $leafName via SSL.com eSigner Cloud HSM..."
        & $tool sign "-username=$username" "-password=$password" "-credential_id=$credId" "-totp_secret=$totp" "-input_file_path=$fullPath" "-override=true"
        if ($LASTEXITCODE -ne 0) {
            throw "SSL.com CodeSignTool failed with exit code $LASTEXITCODE for $leafName."
        }
    }
    'azure' {
        [void](Require-EnvVar 'AZURE_TENANT_ID')
        [void](Require-EnvVar 'AZURE_CLIENT_ID')
        [void](Require-EnvVar 'AZURE_CLIENT_SECRET')
        $endpoint = Require-EnvVar 'AZURE_SIGNING_ENDPOINT'
        $account = Require-EnvVar 'AZURE_SIGNING_ACCOUNT'
        $profile = Require-EnvVar 'AZURE_CERT_PROFILE'
        $dlibPath = Require-EnvVar 'AZURE_DLIB_PATH'
        if (-not (Test-Path -LiteralPath $dlibPath -PathType Leaf)) {
            throw "Azure.CodeSigning.Dlib.dll not found at '$dlibPath'."
        }
        $signtool = Resolve-SignTool
        if (-not $signtool) {
            throw "signtool.exe is required for Azure Artifact Signing but was not found."
        }
        $tsUrl = if ([string]::IsNullOrWhiteSpace($env:SSHBAY_TIMESTAMP_URL)) {
            'http://timestamp.acs.microsoft.com'
        } else {
            $env:SSHBAY_TIMESTAMP_URL.Trim()
        }
        $metaPath = Join-Path ([System.IO.Path]::GetTempPath()) ("sshbay-azure-sign-" + [guid]::NewGuid().ToString('N') + '.json')
        try {
            $metaJson = @{
                Endpoint = $endpoint
                CodeSigningAccountName = $account
                CertificateProfileName = $profile
            } | ConvertTo-Json -Depth 2
            [System.IO.File]::WriteAllText($metaPath, $metaJson, [System.Text.UTF8Encoding]::new($false))
            Write-Host "[SIGN-AZURE] Signing $leafName via Azure Artifact Signing with RFC-3161 timestamp..."
            & $signtool sign /fd SHA256 /tr $tsUrl /td SHA256 /dlib $dlibPath /dmdf $metaPath $fullPath
            if ($LASTEXITCODE -ne 0) {
                throw "Azure Artifact Signing failed with exit code $LASTEXITCODE for $leafName."
            }
        } finally {
            Remove-Item -LiteralPath $metaPath -Force -ErrorAction SilentlyContinue
        }
    }
    'signtool' {
        $thumb = (Require-EnvVar 'SIGNTOOL_CERT_SHA1').Trim()
        if ($allowTestCert -and ([string]$env:SSHBAY_TEST_SKIP_TIMESTAMP).Trim() -eq '1') {
            $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$thumb" -ErrorAction Stop
            $res = Set-AuthenticodeSignature -LiteralPath $fullPath -Certificate $cert -HashAlgorithm SHA256
            if ($res.Status -in @('NotSigned', 'HashMismatch')) {
                throw "Set-AuthenticodeSignature test signing failed for $leafName (Status=$($res.Status))."
            }
        } else {
            $signtool = Resolve-SignTool
            if (-not $signtool) {
                throw "signtool.exe is required for mode 'signtool' but was not found."
            }
            $tsUrl = if ([string]::IsNullOrWhiteSpace($env:SSHBAY_TIMESTAMP_URL)) {
                'http://timestamp.digicert.com'
            } else {
                $env:SSHBAY_TIMESTAMP_URL.Trim()
            }
            Write-Host "[SIGN-SIGNTOOL] Signing $leafName with RFC-3161 timestamp..."
            & $signtool sign /sha1 $thumb /fd SHA256 /tr $tsUrl /td SHA256 $fullPath
            if ($LASTEXITCODE -ne 0) {
                throw "signtool sign failed with exit code $LASTEXITCODE for $leafName."
            }
        }
    }
    default {
        throw "Unsupported SSHBAY_SIGN_MODE '$mode'. Expected disabled, esigner, azure, or signtool."
    }
}

Assert-AuthenticodeValid $fullPath
exit 0
