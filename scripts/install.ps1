<#
.SYNOPSIS
Downloads, SHA-256-verifies, and runs the official SSHBay Windows installer (.exe or .msi) from GitHub Releases.

.DESCRIPTION
Supports both one-line piped execution (irm https://sshbay.com/install.ps1 | iex)
and direct parameterized invocation (./install.ps1 -Format msi -Version v0.1.0).
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [string]$Format = '',
    [switch]$Silent,
    [switch]$DownloadOnly,
    [string]$OutDir = ''
)

& {
    param(
        [string]$RequestedVersion,
        [string]$RequestedFormat,
        [bool]$SilentFlag,
        [bool]$DownloadOnlyFlag,
        [string]$OutputDirectory
    )

    Set-StrictMode -Version Latest
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    function Test-AllowedEndpointUrl {
        param(
            [Parameter(Mandatory = $true)][string]$Url,
            [bool]$RejectQueryOrFragment = $false
        )
        if ($Url -match '[\r\n]') {
            return $false
        }
        $parsed = $null
        if (-not [System.Uri]::TryCreate($Url, [System.UriKind]::Absolute, [ref]$parsed)) {
            return $false
        }
        if (-not [string]::IsNullOrEmpty($parsed.UserInfo)) {
            return $false
        }
        if ($RejectQueryOrFragment -and (-not [string]::IsNullOrEmpty($parsed.Query) -or -not [string]::IsNullOrEmpty($parsed.Fragment))) {
            return $false
        }
        if ($parsed.Scheme -eq 'https' -and -not [string]::IsNullOrWhiteSpace($parsed.Host)) {
            return $true
        }
        if ($parsed.Scheme -eq 'http' -and $parsed.Host -eq '127.0.0.1' -and $parsed.Port -gt 0) {
            return $true
        }
        return $false
    }

    function Resolve-BoolSetting {
        param(
            [bool]$Flag,
            [string]$EnvValue
        )
        if ($Flag) {
            return $true
        }
        if (-not [string]::IsNullOrWhiteSpace($EnvValue)) {
            $norm = $EnvValue.Trim().ToLowerInvariant()
            if ($norm -eq '1' -or $norm -eq 'true' -or $norm -eq 'yes') {
                return $true
            }
        }
        return $false
    }

    function Invoke-CheckedWebRequest {
        param(
            [Parameter(Mandatory = $true)][string]$Uri,
            [string]$OutFile = ''
        )
        $isHttpsRequest = $Uri.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)
        $params = @{
            Uri             = $Uri
            UseBasicParsing = $true
            Headers         = @{ 'User-Agent' = 'sshbay-installer' }
        }
        if (-not [string]::IsNullOrEmpty($OutFile)) {
            $params['OutFile'] = $OutFile
            $params['PassThru'] = $true
        }
        $resp = Invoke-WebRequest @params
        $finalUri = $null
        if ($null -ne $resp) {
            if ($resp.PSObject.Properties['BaseResponse'] -and $null -ne $resp.BaseResponse) {
                $br = $resp.BaseResponse
                if ($br.PSObject.Properties['ResponseUri'] -and $null -ne $br.ResponseUri) {
                    $finalUri = $br.ResponseUri
                } elseif ($br.PSObject.Properties['RequestMessage'] -and $null -ne $br.RequestMessage -and $null -ne $br.RequestMessage.RequestUri) {
                    $finalUri = $br.RequestMessage.RequestUri
                }
            }
        }
        if ($isHttpsRequest -and $null -ne $finalUri -and $finalUri.Scheme -cne 'https') {
            if (-not [string]::IsNullOrEmpty($OutFile) -and (Test-Path -LiteralPath $OutFile)) {
                Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
            }
            throw "Blocked insecure redirect from HTTPS to '$($finalUri.AbsoluteUri)'."
        }
        return $resp
    }

    function Get-Sha256Hex {
        param([Parameter(Mandatory = $true)][string]$FilePath)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $stream = [System.IO.File]::OpenRead($FilePath)
            try {
                $hashBytes = $sha.ComputeHash($stream)
                return ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
            } finally {
                $stream.Dispose()
            }
        } finally {
            $sha.Dispose()
        }
    }

    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {
        # Modern .NET runtimes manage TLS defaults automatically.
    }

    $arch = $env:PROCESSOR_ARCHITECTURE
    if ([string]::IsNullOrWhiteSpace($arch)) {
        $arch = 'AMD64'
    }
    if ($arch -eq 'x86' -and [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITEW6432)) {
        throw 'SSHBay requires 64-bit Windows (x64, or Windows 11 ARM64 with x64 emulation). 32-bit x86 Windows is not supported.'
    }

    $releasesUrl = 'https://github.com/SSHBay/sshbay/releases'
    if (-not [string]::IsNullOrWhiteSpace($env:SSHBAY_RELEASES_URL)) {
        $releasesUrl = $env:SSHBAY_RELEASES_URL.Trim().TrimEnd('/')
    }
    $apiUrl = 'https://api.github.com/repos/SSHBay/sshbay/releases/latest'
    if (-not [string]::IsNullOrWhiteSpace($env:SSHBAY_API_URL)) {
        $apiUrl = $env:SSHBAY_API_URL.Trim()
    }

    if (-not (Test-AllowedEndpointUrl -Url $releasesUrl -RejectQueryOrFragment $true)) {
        throw "Blocked unsupported releases URL: $releasesUrl (must use https://)."
    }
    if (-not (Test-AllowedEndpointUrl -Url $apiUrl -RejectQueryOrFragment $false)) {
        throw "Blocked unsupported release API URL: $apiUrl (must use https://)."
    }

    $verInput = $RequestedVersion
    if ([string]::IsNullOrWhiteSpace($verInput) -and -not [string]::IsNullOrWhiteSpace($env:SSHBAY_VERSION)) {
        $verInput = $env:SSHBAY_VERSION
    }
    $verInput = $verInput.Trim()

    if ([string]::IsNullOrWhiteSpace($verInput)) {
        Write-Host 'Resolving latest SSHBay release tag from GitHub...'
        $apiResp = Invoke-CheckedWebRequest -Uri $apiUrl
        $release = $apiResp.Content | ConvertFrom-Json
        $tagProp = if ($null -ne $release) { $release.PSObject.Properties['tag_name'] } else { $null }
        if ($null -eq $tagProp -or [string]::IsNullOrWhiteSpace([string]$tagProp.Value)) {
            throw "Could not determine latest SSHBay release tag from $apiUrl."
        }
        $verInput = ([string]$tagProp.Value).Trim()
    }

    if ($verInput -cnotmatch '\Av?[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9._-]+)?\z') {
        throw "Invalid SSHBay version tag: '$verInput'."
    }

    if ($verInput.StartsWith('v')) {
        $tag = $verInput
        $ver = $verInput.Substring(1)
    } else {
        $tag = "v$verInput"
        $ver = $verInput
    }

    $fmtInput = $RequestedFormat
    if ([string]::IsNullOrWhiteSpace($fmtInput) -and -not [string]::IsNullOrWhiteSpace($env:SSHBAY_FORMAT)) {
        $fmtInput = $env:SSHBAY_FORMAT
    }
    if ([string]::IsNullOrWhiteSpace($fmtInput)) {
        $fmtInput = 'exe'
    }
    $fmt = $fmtInput.Trim().ToLowerInvariant()

    if ($fmt -eq 'exe' -or $fmt -eq 'nsis') {
        $fmt = 'exe'
        $assetName = "SSHBay_${ver}_x64-setup.exe"
    } elseif ($fmt -eq 'msi') {
        $assetName = "SSHBay_${ver}_x64_en-US.msi"
    } else {
        throw "Unsupported installer format '$fmt'. Use 'exe' (NSIS) or 'msi' (WiX)."
    }

    $useSilent = Resolve-BoolSetting -Flag $SilentFlag -EnvValue $env:SSHBAY_SILENT
    $onlyDownload = Resolve-BoolSetting -Flag $DownloadOnlyFlag -EnvValue $env:SSHBAY_DOWNLOAD_ONLY

    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ('sshbay-install-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmpDir | Out-Null

    try {
        $sumsUrl = "$releasesUrl/download/$tag/SHA256SUMS.txt"
        $assetUrl = "$releasesUrl/download/$tag/$assetName"
        $sumsPath = Join-Path $tmpDir 'SHA256SUMS.txt'
        $assetPath = Join-Path $tmpDir $assetName

        Write-Host "Downloading SHA256SUMS.txt ($tag)..."
        [void](Invoke-CheckedWebRequest -Uri $sumsUrl -OutFile $sumsPath)

        $expectedHash = ''
        foreach ($line in @(Get-Content -LiteralPath $sumsPath)) {
            if ($null -eq $line) { continue }
            $trimmed = $line.Trim()
            if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
            if ($trimmed -match '\A([a-fA-F0-9]{64})\s+\*?([^\r\n]+)\z') {
                $candidateHash = $Matches[1].ToLowerInvariant()
                $candidateName = $Matches[2].Trim()
                if ($candidateName -ceq $assetName) {
                    if (-not [string]::IsNullOrWhiteSpace($expectedHash) -and $expectedHash -cne $candidateHash) {
                        throw "SHA256SUMS.txt for $tag contains conflicting checksum entries for $assetName."
                    }
                    $expectedHash = $candidateHash
                }
            }
        }
        if ([string]::IsNullOrWhiteSpace($expectedHash)) {
            throw "SHA256SUMS.txt for $tag does not contain a checksum entry for $assetName."
        }

        Write-Host "Downloading $assetName..."
        [void](Invoke-CheckedWebRequest -Uri $assetUrl -OutFile $assetPath)

        $actualHash = Get-Sha256Hex -FilePath $assetPath
        if ($actualHash -cne $expectedHash) {
            throw "SHA-256 verification failed for $assetName. Expected $expectedHash, got $actualHash."
        }
        Write-Host "Verified SHA-256 ($actualHash)."

        if ($onlyDownload) {
            $targetDir = $OutputDirectory
            if ([string]::IsNullOrWhiteSpace($targetDir) -and -not [string]::IsNullOrWhiteSpace($env:SSHBAY_OUT_DIR)) {
                $targetDir = $env:SSHBAY_OUT_DIR
            }
            if ([string]::IsNullOrWhiteSpace($targetDir)) {
                $targetDir = (Get-Location).Path
            }
            if (-not (Test-Path -LiteralPath $targetDir)) {
                New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
            }
            $destPath = Join-Path $targetDir $assetName
            if (Test-Path -LiteralPath $destPath) {
                $existingItem = Get-Item -LiteralPath $destPath -Force
                if ($existingItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
                    Remove-Item -LiteralPath $destPath -Force
                }
            }
            Copy-Item -LiteralPath $assetPath -Destination $destPath -Force
            Write-Host "Saved verified installer to $destPath"
            return
        }

        Write-Host "Launching $assetName..."
        if ($fmt -eq 'exe') {
            if ($useSilent) {
                $proc = Start-Process -FilePath $assetPath -ArgumentList @('/S') -PassThru
            } else {
                $proc = Start-Process -FilePath $assetPath -PassThru
            }
        } else {
            $msiArgs = @('/i', "`"$assetPath`"")
            if ($useSilent) {
                $msiArgs += @('/passive', '/norestart')
            }
            $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -PassThru
        }

        if ($null -eq $proc) {
            throw "Failed to launch installer process for $assetName."
        }
        $exitCode = 0
        try {
            $proc.WaitForExit()
            $exitCode = $proc.ExitCode
        } finally {
            $proc.Dispose()
        }

        if ($exitCode -ne 0 -and -not ($fmt -eq 'msi' -and $exitCode -eq 3010)) {
            throw "Installer exited with code $exitCode."
        }
        Write-Host "SSHBay $tag installation complete."
    } finally {
        if (Test-Path -LiteralPath $tmpDir) {
            Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
} $Version $Format $Silent.IsPresent $DownloadOnly.IsPresent $OutDir
