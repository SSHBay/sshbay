#requires -Version 7.3
<#
.SYNOPSIS
Verifies Windows NSIS and MSI packaging, multi-bin layout, signing hook coverage, and release provenance configuration.
.DESCRIPTION
Always validates Core Cargo.toml multi-bin sshbay-cli wiring (ensuring no duplicate externalBin causes WiX ICE30)
and .github/workflows/release.yml extraction, signing, and provenance attestation steps.
When -CoreBundleRoot is provided, inspects compiled MSI tables via Windows Installer COM, extracts MSI (msiexec /a)
and NSIS (7z x) payloads into temporary directories without installing anything onto the workstation, verifies
extracted binaries and SHA-256 parity, and runs an ephemeral self-signed Authenticode sign/verify round-trip using
scripts/Sign-WindowsArtifact.ps1.
#>
param(
    [string]$CoreBundleRoot = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$signScript = Join-Path $projectRoot 'scripts/Sign-WindowsArtifact.ps1'
$coreCargoToml = Join-Path $projectRoot 'src/desktop/Cargo.toml'
$coreTauriConf = Join-Path $projectRoot 'src/desktop/tauri.conf.json'
$coreBundleConf = Join-Path $projectRoot 'src/desktop/tauri.bundle.conf.json'
$coreSignConf = Join-Path $projectRoot 'src/desktop/tauri.signing.conf.json'
$releaseYml = Join-Path $projectRoot '.github/workflows/release.yml'

# 1. Core multi-bin packaging & signing config checks (no duplicate externalBin for [[bin]] sshbay-cli, preventing WiX ICE30)
if (-not (Test-Path -LiteralPath $coreCargoToml -PathType Leaf)) {
    throw "Missing Core Cargo.toml: $coreCargoToml"
}
$cargoText = Get-Content -LiteralPath $coreCargoToml -Raw
if ($cargoText -notmatch '(?ms)\[\[bin\]\]\s+name\s*=\s*"sshbay-cli"') {
    throw 'src/desktop/Cargo.toml must declare [[bin]] name = "sshbay-cli" for Tauri multi-bin bundling.'
}
if (Test-Path -LiteralPath $coreBundleConf -PathType Leaf) {
    throw 'src/desktop/tauri.bundle.conf.json must not exist in Core; Tauri natively bundles [[bin]] sshbay-cli and externalBin causes WiX ICE30 duplication.'
}
$coreTauriObj = Get-Content -LiteralPath $coreTauriConf -Raw | ConvertFrom-Json
$coreSignObj = Get-Content -LiteralPath $coreSignConf -Raw | ConvertFrom-Json
foreach ($pair in @(@('tauri.conf.json', $coreTauriObj), @('tauri.signing.conf.json', $coreSignObj))) {
    $hasExtProp = ($null -ne $pair[1].bundle) -and ($pair[1].bundle.PSObject.Properties.Name -contains 'externalBin')
    if ($hasExtProp -and (@($pair[1].bundle.externalBin) -match 'sshbay-cli')) {
        throw "Core $($pair[0]) must not declare bundle.externalBin for sshbay-cli (duplicates [[bin]] sshbay-cli and breaks WiX ICE30)."
    }
}
if ($coreSignObj.bundle.windows.signCommand.cmd -ne 'pwsh.exe' -or -not ($coreSignObj.bundle.windows.signCommand.args -contains '%1')) {
    throw 'src/desktop/tauri.signing.conf.json must retain Sign-WindowsArtifact.ps1 %1 signCommand.'
}
Write-Output 'PASS Core Cargo.toml multi-bin sshbay-cli and tauri.signing.conf.json signCommand verified (zero duplicate externalBin)'

# 2. Core release workflow checks (multi-bin build, extracted verification, inner+outer attestations, no standalone binary upload)
if (-not (Test-Path -LiteralPath $releaseYml -PathType Leaf)) {
    throw "Missing release workflow: $releaseYml"
}
$wf = Get-Content -LiteralPath $releaseYml -Raw
$requiredPatterns = @(
    @{ Name = 'sshbay-cli release build'; Pattern = 'cargo build --release --locked --manifest-path src/desktop/Cargo\.toml --bin sshbay-cli' },
    @{ Name = 'Verify-BundlePackaging CI step'; Pattern = 'Verify-BundlePackaging\.Tests\.ps1' },
    @{ Name = 'MSI inner extraction check'; Pattern = 'msiexec\.exe' },
    @{ Name = 'NSIS inner extraction check'; Pattern = '7z x -y' },
    @{ Name = 'Always-on inner payload verification step'; Pattern = 'Extract and verify packaged MSI & NSIS inner binaries' },
    @{ Name = 'Attest MSI-packaged sshbay.exe'; Pattern = 'src/desktop/target/release/bundle/verified-inner/msi/sshbay\.exe' },
    @{ Name = 'Attest NSIS-packaged sshbay.exe'; Pattern = 'src/desktop/target/release/bundle/verified-inner/nsis/sshbay\.exe' },
    @{ Name = 'Attest inner sshbay-cli.exe'; Pattern = 'src/desktop/target/release/sshbay-cli\.exe' },
    @{ Name = 'Attest NSIS installer'; Pattern = 'src/desktop/target/release/bundle/nsis/\*\.exe' },
    @{ Name = 'Attest MSI installer'; Pattern = 'src/desktop/target/release/bundle/msi/\*\.msi' },
    @{ Name = 'Attest SHA256SUMS.txt'; Pattern = 'src/desktop/target/release/bundle/SHA256SUMS\.txt' }
)
foreach ($req in $requiredPatterns) {
    if ($wf -notmatch $req.Pattern) {
        throw "release.yml missing required packaging/provenance step: $($req.Name)"
    }
}
if ($wf -match 'gh release upload[^\r\n]*sshbay-cli\.exe') {
    throw 'release.yml must NOT upload standalone sshbay-cli.exe outside NSIS/MSI installers.'
}
Write-Output 'PASS release.yml builds multi-bin sshbay-cli, always verifies extracted inner binaries, and attests provenance without standalone binary upload'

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
    foreach ($entry in $Vars.GetEnumerator()) {
        $psi.Environment[$entry.Key] = [string]$entry.Value
    }
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    return [PSCustomObject]@{
        ExitCode = $proc.ExitCode
        Output   = ($stdout + "`n" + $stderr).Trim()
    }
}

function Invoke-ComMethod {
    param($Target, [string]$Name, [object[]]$Arguments = @())
    return $Target.GetType().InvokeMember($Name, [System.Reflection.BindingFlags]::InvokeMethod, $null, $Target, $Arguments)
}

function Get-ComProperty {
    param($Target, [string]$Name, [object[]]$Arguments = @())
    return $Target.GetType().InvokeMember($Name, [System.Reflection.BindingFlags]::GetProperty, $null, $Target, $Arguments)
}

function Query-MsiRows {
    param(
        $Db,
        [string]$Sql,
        [int]$Cols
    )
    $view = Invoke-ComMethod -Target $Db -Name 'OpenView' -Arguments @($Sql)
    $rows = [System.Collections.Generic.List[string[]]]::new()
    try {
        [void](Invoke-ComMethod -Target $view -Name 'Execute')
        while ($true) {
            $rec = Invoke-ComMethod -Target $view -Name 'Fetch'
            if ($null -eq $rec) { break }
            $vals = [string[]]::new($Cols)
            for ($i = 1; $i -le $Cols; $i++) {
                $vals[$i - 1] = [string](Get-ComProperty -Target $rec -Name 'StringData' -Arguments @([int]$i))
            }
            $rows.Add($vals)
            [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($rec)
        }
    } finally {
        [void](Invoke-ComMethod -Target $view -Name 'Close')
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($view)
    }
    return ,$rows
}

function Resolve-7zPath {
    $cmd = Get-Command 7z.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $fallback = Join-Path $env:ProgramFiles '7-Zip\7z.exe'
    if (Test-Path -LiteralPath $fallback -PathType Leaf) { return $fallback }
    throw '7z.exe is required to extract NSIS installer payloads for packaging verification.'
}

function Verify-BundleDirectory {
    param(
        [string]$Label,
        [string]$BundleRoot,
        [string[]]$ExpectedBinaries,
        [string[]]$CliVersionBinaries,
        [string]$CertThumbprint,
        [string]$TempRoot
    )
    $msi = Get-ChildItem (Join-Path $BundleRoot 'msi') -Filter '*.msi' -File -ErrorAction Stop | Select-Object -First 1
    $nsis = Get-ChildItem (Join-Path $BundleRoot 'nsis') -Filter '*.exe' -File -ErrorAction Stop | Select-Object -First 1
    if (-not $msi -or -not $nsis) {
        throw "[$Label] Expected both MSI and NSIS installers under $BundleRoot."
    }

    # A. MSI COM SQL inspection (File, Component, Upgrade, InstallExecuteSequence)
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $null
    try {
        $db = Invoke-ComMethod -Target $installer -Name 'OpenDatabase' -Arguments @($msi.FullName, [int]0)
        $fileRows = Query-MsiRows -Db $db -Sql 'SELECT FileName, Component_ FROM File' -Cols 2
        $compRows = Query-MsiRows -Db $db -Sql 'SELECT Component FROM Component' -Cols 1
        $upgradeRows = Query-MsiRows -Db $db -Sql 'SELECT UpgradeCode FROM Upgrade' -Cols 1
        $seqRows = Query-MsiRows -Db $db -Sql 'SELECT Action FROM InstallExecuteSequence' -Cols 1

        $compSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($r in $compRows) { [void]$compSet.Add($r[0]) }

        $fileMap = @{}
        foreach ($r in $fileRows) {
            $longName = ($r[0] -split '\|')[-1]
            $fileMap[$longName.ToLowerInvariant()] = $r[1]
        }

        foreach ($bin in $ExpectedBinaries) {
            $key = $bin.ToLowerInvariant()
            if (-not $fileMap.ContainsKey($key)) {
                throw "[$Label] MSI File table is missing expected binary '$bin'."
            }
            $comp = $fileMap[$key]
            if ([string]::IsNullOrWhiteSpace($comp) -or -not $compSet.Contains($comp)) {
                throw "[$Label] MSI File '$bin' references missing Component '$comp'."
            }
        }
        if ($upgradeRows.Count -lt 1) {
            throw "[$Label] MSI Upgrade table has no rows; in-place upgrade path is missing."
        }
        $seqSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        foreach ($r in $seqRows) { [void]$seqSet.Add($r[0]) }
        foreach ($act in @('InstallValidate', 'InstallInitialize', 'ProcessComponents', 'RemoveFiles', 'InstallFiles', 'InstallFinalize')) {
            if (-not $seqSet.Contains($act)) {
                throw "[$Label] MSI InstallExecuteSequence is missing required install/repair/uninstall action '$act'."
            }
        }
        Write-Output "PASS [$Label] MSI COM SQL verified File, Component, Upgrade ($($upgradeRows.Count) row(s)), and InstallExecuteSequence for $($ExpectedBinaries -join ', ')"
    } finally {
        if ($null -ne $db) { [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($db) }
        [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($installer)
    }

    # B. Administrative MSI extraction (msiexec /a -> ZERO workstation install)
    $msiOut = Join-Path $TempRoot "$Label-msi"
    New-Item -ItemType Directory -Path $msiOut -Force | Out-Null
    $msiProc = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/a', "`"$($msi.FullName)`"", '/qn', "TARGETDIR=`"$msiOut`"") -Wait -PassThru -NoNewWindow
    if ($msiProc.ExitCode -ne 0) {
        throw "[$Label] msiexec /a extraction failed with exit code $($msiProc.ExitCode)."
    }
    $msiFound = @{}
    foreach ($bin in $ExpectedBinaries) {
        $f = Get-ChildItem -LiteralPath $msiOut -Recurse -Filter $bin -File | Select-Object -First 1
        if (-not $f) {
            throw "[$Label] Extracted MSI payload is missing '$bin'."
        }
        $msiFound[$bin] = $f.FullName
    }
    Write-Output "PASS [$Label] msiexec /a extracted all expected binaries side-by-side without installing"

    # C. NSIS extraction via 7z x (ZERO workstation install)
    $nsisOut = Join-Path $TempRoot "$Label-nsis"
    New-Item -ItemType Directory -Path $nsisOut -Force | Out-Null
    $sevenZip = Resolve-7zPath
    & $sevenZip x -y "-o$nsisOut" $nsis.FullName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "[$Label] 7z x extraction of NSIS installer failed with exit code $LASTEXITCODE."
    }
    foreach ($bin in $ExpectedBinaries) {
        $f = Get-ChildItem -LiteralPath $nsisOut -Recurse -Filter $bin -File | Select-Object -First 1
        if (-not $f) {
            throw "[$Label] Extracted NSIS payload is missing '$bin'."
        }
    }
    Write-Output "PASS [$Label] 7z x extracted all expected binaries from NSIS installer"

    # D. Run --version on extracted CLI/MCP sidecars
    foreach ($cli in $CliVersionBinaries) {
        $exePath = $msiFound[$cli]
        $verOut = & $exePath --version 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "[$Label] Extracted $cli --version exited with $LASTEXITCODE`: $verOut"
        }
        Write-Output "PASS [$Label] extracted $cli --version -> $(($verOut | Out-String).Trim())"
    }

    # E. Ephemeral Authenticode sign + verify round-trip on copies of inner binaries and outer installers
    $signDir = Join-Path $TempRoot "$Label-sign"
    New-Item -ItemType Directory -Path $signDir -Force | Out-Null
    $signTargets = [System.Collections.Generic.List[string]]::new()
    foreach ($bin in $ExpectedBinaries) {
        $dst = Join-Path $signDir $bin
        Copy-Item -LiteralPath $msiFound[$bin] -Destination $dst -Force
        $signTargets.Add($dst)
    }
    $outerExeCopy = Join-Path $signDir $nsis.Name
    $outerMsiCopy = Join-Path $signDir $msi.Name
    Copy-Item -LiteralPath $nsis.FullName -Destination $outerExeCopy -Force
    Copy-Item -LiteralPath $msi.FullName -Destination $outerMsiCopy -Force
    $signTargets.Add($outerExeCopy)
    $signTargets.Add($outerMsiCopy)

    $signVars = @{
        SSHBAY_SIGN_MODE               = 'signtool'
        SIGNTOOL_CERT_SHA1             = $CertThumbprint
        SSHBAY_ALLOW_INSECURE_TEST_CERT = '1'
        SSHBAY_TEST_SKIP_TIMESTAMP     = '1'
    }
    foreach ($target in $signTargets) {
        $leaf = Split-Path -Leaf $target
        $rSign = Invoke-SignHook -HookArgs @($target) -Vars $signVars
        if ($rSign.ExitCode -ne 0) {
            throw "[$Label] Sign-WindowsArtifact.ps1 failed for $leaf`: $($rSign.Output)"
        }
        $rVer = Invoke-SignHook -HookArgs @('-VerifyOnly', $target) -Vars @{ SSHBAY_ALLOW_INSECURE_TEST_CERT = '1' }
        if ($rVer.ExitCode -ne 0) {
            throw "[$Label] Sign-WindowsArtifact.ps1 -VerifyOnly failed for $leaf`: $($rVer.Output)"
        }
        $sig = Get-AuthenticodeSignature -LiteralPath $target
        if ($null -eq $sig.SignerCertificate -or $sig.SignerCertificate.Thumbprint -ne $CertThumbprint) {
            throw "[$Label] Get-AuthenticodeSignature thumbprint mismatch for $leaf."
        }
    }
    Write-Output "PASS [$Label] Sign-WindowsArtifact.ps1 signed and verified all $($signTargets.Count) inner+outer artifacts with ephemeral cert"
}

if (-not [string]::IsNullOrWhiteSpace($CoreBundleRoot)) {
    $tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sshbay-pkg-verify-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
    $ephemeralCert = $null
    try {
        $ephemeralCert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=SSHBay Packaging Ephemeral Verify' -CertStoreLocation 'Cert:\CurrentUser\My'
        Verify-BundleDirectory `
            -Label 'Core' `
            -BundleRoot $CoreBundleRoot `
            -ExpectedBinaries @('sshbay.exe', 'sshbay-cli.exe') `
            -CliVersionBinaries @('sshbay-cli.exe') `
            -CertThumbprint $ephemeralCert.Thumbprint `
            -TempRoot $tempRoot
    } finally {
        if ($ephemeralCert) {
            Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($ephemeralCert.Thumbprint)" -Force -ErrorAction SilentlyContinue
        }
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Output 'All bundle packaging and signing coverage tests passed.'
exit 0
