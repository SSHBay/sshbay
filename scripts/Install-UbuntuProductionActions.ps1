[CmdletBinding(DefaultParameterSetName = 'ByAlias')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ByAlias')]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$')]
    [string]$Alias,

    [Parameter(Mandatory, ParameterSetName = 'ByDirect')]
    [ValidatePattern('^[A-Za-z0-9.\[\]:-]{1,253}$')]
    [string]$HostName,

    [Parameter(Mandatory, ParameterSetName = 'ByDirect')]
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')]
    [string]$User,

    [Parameter(ParameterSetName = 'ByDirect')]
    [ValidateRange(1, 65535)]
    [int]$Port = 22,

    [string]$IdentityFile,

    [switch]$IdentitiesOnly,

    [Parameter(ParameterSetName = 'ByDirect')]
    [string]$ProxyJump,

    [AllowEmptyCollection()]
    [string[]]$AllowedServices = @(),

    [string[]]$LocalProbes,

    [switch]$AllowSshdPqKex,

    [switch]$DisableSshdPqKex,

    [switch]$PreferProgramFilesOpenSsh,

    [switch]$Uninstall,

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$remoteDir = Join-Path $project 'src/remote/actions'
$installerSh = Join-Path $PSScriptRoot 'Install-UbuntuProductionActions.sh'
$sys32Ssh = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
$tarExe = Join-Path $env:SystemRoot 'System32\tar.exe'
$pfSsh = if ($env:ProgramFiles) { Join-Path $env:ProgramFiles 'OpenSSH\ssh.exe' } else { '' }

function Test-TrustedProgramFilesSsh {
    param([string]$CandidatePath)
    if (-not $CandidatePath -or -not (Test-Path -LiteralPath $CandidatePath -PathType Leaf)) { return $false }
    try {
        $fileAttrs = [IO.File]::GetAttributes($CandidatePath)
        if (($fileAttrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        $parentDir = Split-Path -Parent $CandidatePath
        $dirAttrs = [IO.File]::GetAttributes($parentDir)
        if (($dirAttrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
        $owner = (Get-Acl -LiteralPath $CandidatePath).Owner
        $trustedOwner = ($owner -match '(^|\\)(Administrators|SYSTEM|TrustedInstaller)$')
        if (-not $trustedOwner) { return $false }
        $sig = Get-AuthenticodeSignature -LiteralPath $CandidatePath
        if ($null -eq $sig -or $sig.Status -ne 'Valid') { return $false }
        if ($null -eq $sig.SignerCertificate -or $sig.SignerCertificate.Subject -notmatch 'CN=Microsoft') { return $false }
        return $true
    } catch {
        return $false
    }
}

$sshExe = $sys32Ssh
if ($PreferProgramFilesOpenSsh -and $pfSsh) {
    if (Test-TrustedProgramFilesSsh -CandidatePath $pfSsh) {
        $sshExe = $pfSsh
    } else {
        Write-Warning "Program Files OpenSSH at $pfSsh failed trust verification; falling back to System32 OpenSSH."
    }
}

function Get-LfNormalizedSha256 {
    param([string]$FilePath)
    $text = [IO.File]::ReadAllText($FilePath).Replace("`r`n", "`n")
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hashBytes = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hashBytes) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Assert-SafeIdentityFile {
    param([string]$PathValue)
    if (
        $PathValue.StartsWith('-') -or
        $PathValue.StartsWith('\\') -or
        $PathValue.StartsWith('//') -or
        $PathValue -match '(^|[\\/])\.\.([\\/]|$)' -or
        $PathValue -match '[\x00-\x1F\x7F\u2018-\u201B\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]'
    ) {
        throw 'Invalid IdentityFile.'
    }
}

$forbidden = @(
    'ssh.service', 'sshd.service', 'tailscaled.service',
    'NetworkManager.service', 'systemd-networkd.service', 'systemd-resolved.service',
    'systemd-journald.service', 'systemd-logind.service', 'systemd-udevd.service',
    'dbus.service', 'polkit.service', 'containerd.service'
)
$uniqueServices = @($AllowedServices | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
if ($uniqueServices.Count -gt 64) {
    throw 'At most 64 allowlisted systemd services are supported.'
}
foreach ($svc in $uniqueServices) {
    if ($svc -notmatch '^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}\.service$' -or $svc.Contains('..')) {
        throw "Invalid systemd service unit name: $svc"
    }
    if ($forbidden -contains $svc) {
        throw "Refusing lockout-critical or core OS unit in allowlist: $svc"
    }
}

$modules = @(
    'main', 'contract', 'journal', 'linux_host', 'apt_backend',
    'ubuntu_policy', 'ubuntu_backend', 'service',
    'production_policy', 'production_host', 'production_apt', 'sshd_kex'
)

$manifestEntries = [ordered]@{}
foreach ($name in $modules) {
    $file = Join-Path $remoteDir "$name.py"
    if (-not (Test-Path -LiteralPath $file)) { throw "Missing helper module: $file" }
    $manifestEntries["$name.py"] = Get-LfNormalizedSha256 -FilePath $file
}
$manifestEntries['Install-UbuntuProductionActions.sh'] = Get-LfNormalizedSha256 -FilePath $installerSh

if ($PSCmdlet.ParameterSetName -eq 'ByDirect') {
    if ($HostName.StartsWith('-')) { throw 'Invalid HostName.' }
    $resolvedUser = $User
    $resolvedHost = if ($HostName -match '^\[([0-9A-Fa-f:%.\-]+)\]$') { $Matches[1] } else { $HostName }
    $resolvedPort = [string]$Port
    $sshTargetArgs = @('-F', 'none', '-p', $resolvedPort)
    if ($IdentityFile) {
        Assert-SafeIdentityFile -PathValue $IdentityFile
        $sshTargetArgs += @('-i', $IdentityFile, '-o', 'IdentitiesOnly=yes')
    } elseif ($IdentitiesOnly) {
        $sshTargetArgs += @('-o', 'IdentitiesOnly=yes')
    }
    if ($ProxyJump) {
        if ($ProxyJump -notmatch '^[A-Za-z0-9._:@,\[\]-]{1,253}$') { throw 'Invalid ProxyJump.' }
        foreach ($hop in ($ProxyJump -split ',')) {
            if (-not $hop -or $hop.StartsWith('-')) { throw 'Invalid ProxyJump.' }
        }
        $sshTargetArgs += @('-J', $ProxyJump)
    }
    $sshTarget = "${resolvedUser}@${resolvedHost}"
} else {
    $sshG = & $sshExe -G -- $Alias
    if ($LASTEXITCODE -ne 0) { throw "ssh -G failed for alias $Alias." }
    $resolvedUser = ($sshG | Where-Object { $_ -match '^user\s+' } | Select-Object -First 1) -replace '^user\s+', ''
    $resolvedHost = ($sshG | Where-Object { $_ -match '^hostname\s+' } | Select-Object -First 1) -replace '^hostname\s+', ''
    $resolvedPort = ($sshG | Where-Object { $_ -match '^port\s+' } | Select-Object -First 1) -replace '^port\s+', ''
    if ($resolvedUser -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' -or -not $resolvedHost) {
        throw "Could not resolve valid user/hostname for alias $Alias."
    }
    $sshTargetArgs = @()
    if ($IdentityFile) {
        Assert-SafeIdentityFile -PathValue $IdentityFile
        $sshTargetArgs += @('-i', $IdentityFile)
    }
    if ($IdentitiesOnly) {
        $sshTargetArgs += @('-o', 'IdentitiesOnly=yes')
    }
    $sshTarget = $Alias
}

$endpointHost = if ($resolvedHost.Contains(':')) { "[$resolvedHost]" } else { $resolvedHost }

$uniqueProbes = @()
if ($LocalProbes) {
    $uniqueProbes = @($LocalProbes | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($u in $uniqueProbes) {
        if ($u -notmatch '^https?://(127\.0\.0\.1|localhost):[1-9][0-9]{0,4}(/[A-Za-z0-9._~:/?@+,=%-]*)?$') {
            throw "Invalid loopback local probe URL: $u"
        }
    }
}

if ($AllowSshdPqKex.IsPresent -and $DisableSshdPqKex.IsPresent) {
    throw 'Specify at most one of -AllowSshdPqKex or -DisableSshdPqKex.'
}
$sshdPqArg = ''
$sshdPqPlan = 'unchanged'
if ($DisableSshdPqKex.IsPresent) {
    $sshdPqArg = 'false'
    $sshdPqPlan = $false
} elseif ($PSBoundParameters.ContainsKey('AllowSshdPqKex')) {
    if ($AllowSshdPqKex.IsPresent) {
        $sshdPqArg = 'true'
        $sshdPqPlan = $true
    } else {
        $sshdPqArg = 'false'
        $sshdPqPlan = $false
    }
}

if ($Uninstall) {
    $plan = [ordered]@{
        mode                      = if ($Apply) { 'UNINSTALL_APPLY' } else { 'UNINSTALL_DRY_RUN' }
        target                    = $sshTarget
        endpoint                  = "${resolvedUser}@${endpointHost}:${resolvedPort}"
        sshExecutable             = $sshExe
        preferProgramFilesOpenSsh = [bool]$PreferProgramFilesOpenSsh
        removedPaths              = @(
            '/etc/sudoers.d/sshbay-actions',
            '/usr/local/libexec/sshbay-action',
            '/usr/local/lib/sshbay-actions',
            '/etc/sshbay-actions'
        )
        preservedAuditJournal     = '/var/lib/sshbay-actions/state/journal.sqlite3'
    }
    $plan | ConvertTo-Json -Depth 5
    if (-not $Apply) {
        Write-Output 'UNINSTALL_DRY_RUN complete. Re-run with -Uninstall -Apply after reviewing the paths to remove.'
        exit 0
    }
    $stageId = [Guid]::NewGuid().ToString('N')
    $remoteStage = "/tmp/sshbay-prod-stage-$stageId"
    $shBytes = [IO.File]::ReadAllText($installerSh).Replace("`r`n", "`n")
    $shB64 = [Convert]::ToBase64String([Text.UTF8Encoding]::new($false).GetBytes($shBytes))
    $uploadShCmd = "umask 077 && mkdir '$remoteStage' && { base64 -d > '$remoteStage/Install-UbuntuProductionActions.sh'; } || { rc=`$?; rm -rf '$remoteStage'; exit `$rc; }"
    $shB64 | & $sshExe @sshTargetArgs -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -- $sshTarget $uploadShCmd
    if ($LASTEXITCODE -ne 0) { throw 'Failed to stage uninstall script on target host.' }
    $uninstallCmd = "sudo /bin/sh '$remoteStage/Install-UbuntuProductionActions.sh' '--uninstall' '$resolvedUser' '$remoteStage'; rc=`$?; rm -rf '$remoteStage'; exit `$rc"
    & $sshExe @sshTargetArgs -tt -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -- $sshTarget $uninstallCmd
    if ($LASTEXITCODE -ne 0) { throw "Remote production helper uninstall failed (exit $LASTEXITCODE)." }
    exit 0
}

$plan = [ordered]@{
    mode                      = if ($Apply) { 'APPLY' } else { 'DRY_RUN' }
    target                    = $sshTarget
    endpoint                  = "${resolvedUser}@${endpointHost}:${resolvedPort}"
    sshExecutable             = $sshExe
    preferProgramFilesOpenSsh = [bool]$PreferProgramFilesOpenSsh
    identityFile              = if ($IdentityFile) { $IdentityFile } else { $null }
    allowedServices           = $uniqueServices
    localProbes               = $uniqueProbes
    allowSshdPqKex            = $sshdPqPlan
    aptPolicy                 = [ordered]@{
        allowRefresh            = $true
        allowPackageUpdate      = $true
        maxPackagesPerOperation = 20
        allowRemovals           = $false
        allowDowngrades         = $false
        allowHeld               = $false
    }
    sudoersRule               = "$resolvedUser ALL=(root) NOPASSWD: /usr/local/libexec/sshbay-action `"`""
    installedPaths            = @(
        '/usr/local/lib/sshbay-actions/*.py',
        '/usr/local/libexec/sshbay-action',
        '/etc/sshbay-actions/policy.json',
        '/var/lib/sshbay-actions/state/journal.sqlite3',
        '/etc/sudoers.d/sshbay-actions'
    )
    filesSha256               = $manifestEntries
}

$plan | ConvertTo-Json -Depth 5
if (-not $Apply) {
    Write-Output 'DRY_RUN complete. Re-run with -Apply after reviewing this manifest.'
    exit 0
}

$stageId = [Guid]::NewGuid().ToString('N')
$remoteStage = "/tmp/sshbay-prod-stage-$stageId"
$servicesCsv = ($uniqueServices -join ',')
$tarTemp = Join-Path ([IO.Path]::GetTempPath()) "sshbay-prod-$stageId.tar"

try {
    $stageLocal = Join-Path ([IO.Path]::GetTempPath()) "sshbay-prod-files-$stageId"
    New-Item -ItemType Directory -Path $stageLocal | Out-Null
    try {
        foreach ($name in $modules) {
            $bytes = [IO.File]::ReadAllText((Join-Path $remoteDir "$name.py")).Replace("`r`n", "`n")
            [IO.File]::WriteAllText((Join-Path $stageLocal "$name.py"), $bytes, [Text.UTF8Encoding]::new($false))
        }
        $shBytes = [IO.File]::ReadAllText($installerSh).Replace("`r`n", "`n")
        [IO.File]::WriteAllText((Join-Path $stageLocal 'Install-UbuntuProductionActions.sh'), $shBytes, [Text.UTF8Encoding]::new($false))
        & $tarExe -cf $tarTemp -C $stageLocal .
        if ($LASTEXITCODE -ne 0) { throw 'Failed to create installation archive.' }
    } finally {
        Remove-Item -LiteralPath $stageLocal -Recurse -Force -ErrorAction SilentlyContinue
    }

    $tarB64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($tarTemp))
    $uploadCmd = "umask 077 && mkdir '$remoteStage' && { base64 -d | tar -xf - -C '$remoteStage'; } || { rc=`$?; rm -rf '$remoteStage'; exit `$rc; }"
    $tarB64 | & $sshExe @sshTargetArgs -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -- $sshTarget $uploadCmd
    if ($LASTEXITCODE -ne 0) { throw 'Failed to stage installation files on target host.' }

    $probesCsv = ($uniqueProbes -join ',')
    $probesCsvSafe = $probesCsv -replace "'", "'\''"
    $installCmd = "sudo /bin/sh '$remoteStage/Install-UbuntuProductionActions.sh' '$resolvedUser' '$remoteStage' '$servicesCsv' '$probesCsvSafe' '$sshdPqArg'; rc=`$?; rm -rf '$remoteStage'; exit `$rc"
    & $sshExe @sshTargetArgs -tt -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -- $sshTarget $installCmd
    if ($LASTEXITCODE -ne 0) { throw "Remote production helper installation failed (exit $LASTEXITCODE)." }
} finally {
    Remove-Item -LiteralPath $tarTemp -Force -ErrorAction SilentlyContinue
}
