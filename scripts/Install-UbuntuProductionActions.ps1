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

    [Parameter(ParameterSetName = 'ByDirect')]
    [string]$IdentityFile,

    [Parameter(ParameterSetName = 'ByDirect')]
    [string]$ProxyJump,

    [AllowEmptyCollection()]
    [string[]]$AllowedServices = @(),

    [string[]]$LocalProbes,

    [switch]$AllowSshdPqKex,

    [switch]$Apply
)

$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$remoteDir = Join-Path $project 'src/remote/actions'
$installerSh = Join-Path $PSScriptRoot 'Install-UbuntuProductionActions.sh'
$sshExe = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'

$forbidden = @(
    'ssh.service', 'sshd.service', 'tailscaled.service',
    'NetworkManager.service', 'systemd-networkd.service', 'systemd-resolved.service',
    'systemd-journald.service', 'systemd-logind.service', 'systemd-udevd.service',
    'dbus.service', 'polkit.service', 'containerd.service'
)
$uniqueServices = @($AllowedServices | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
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
    $manifestEntries["$name.py"] = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
}
$manifestEntries['Install-UbuntuProductionActions.sh'] = (Get-FileHash -LiteralPath $installerSh -Algorithm SHA256).Hash.ToLowerInvariant()

if ($PSCmdlet.ParameterSetName -eq 'ByDirect') {
    if ($HostName.StartsWith('-')) { throw 'Invalid HostName.' }
    $resolvedUser = $User
    $resolvedHost = $HostName
    $resolvedPort = [string]$Port
    $sshTargetArgs = @('-F', 'none', '-p', $resolvedPort)
    if ($IdentityFile) {
        if ($IdentityFile.StartsWith('-')) { throw 'Invalid IdentityFile.' }
        $sshTargetArgs += @('-i', $IdentityFile)
    }
    if ($ProxyJump) {
        if ($ProxyJump.StartsWith('-') -or $ProxyJump -notmatch '^[A-Za-z0-9._:@,\[\]-]{1,253}$') { throw 'Invalid ProxyJump.' }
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
    $sshTarget = $Alias
}

$uniqueProbes = @()
if ($LocalProbes) {
    $uniqueProbes = @($LocalProbes | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($u in $uniqueProbes) {
        if ($u -notmatch '^https?://(127\.0\.0\.1|localhost):[1-9][0-9]{0,4}(/[^\s#]*)?$') {
            throw "Invalid loopback local probe URL: $u"
        }
    }
}

$plan = [ordered]@{
    mode             = if ($Apply) { 'APPLY' } else { 'DRY_RUN' }
    target           = $sshTarget
    endpoint         = "${resolvedUser}@${resolvedHost}:${resolvedPort}"
    allowedServices  = $uniqueServices
    localProbes      = $uniqueProbes
    aptPolicy        = [ordered]@{
        allowRefresh            = $true
        allowPackageUpdate      = $true
        maxPackagesPerOperation = 20
        allowRemovals           = $false
        allowDowngrades         = $false
        allowHeld               = $false
    }
    sudoersRule      = "$resolvedUser ALL=(root) NOPASSWD: /usr/local/libexec/sshbay-action `"`""
    installedPaths   = @(
        '/usr/local/lib/sshbay-actions/*.py',
        '/usr/local/libexec/sshbay-action',
        '/etc/sshbay-actions/policy.json',
        '/var/lib/sshbay-actions/state/journal.sqlite3',
        '/etc/sudoers.d/sshbay-actions'
    )
    filesSha256      = $manifestEntries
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
        & tar.exe -cf $tarTemp -C $stageLocal .
        if ($LASTEXITCODE -ne 0) { throw 'Failed to create installation archive.' }
    } finally {
        Remove-Item -LiteralPath $stageLocal -Recurse -Force -ErrorAction SilentlyContinue
    }

    $tarB64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($tarTemp))
    $uploadCmd = "umask 077 && mkdir '$remoteStage' && { base64 -d | tar -xf - -C '$remoteStage'; } || { rc=`$?; rm -rf '$remoteStage'; exit `$rc; }"
    $tarB64 | & $sshExe @sshTargetArgs -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -- $sshTarget $uploadCmd
    if ($LASTEXITCODE -ne 0) { throw 'Failed to stage installation files on target host.' }

    $probesCsv = ($uniqueProbes -join ',')
    $sshdPqArg = if ($AllowSshdPqKex) { 'true' } else { '' }
    $installCmd = "sudo /bin/sh '$remoteStage/Install-UbuntuProductionActions.sh' '$resolvedUser' '$remoteStage' '$servicesCsv' '$probesCsv' '$sshdPqArg'; rc=`$?; rm -rf '$remoteStage'; exit `$rc"
    & $sshExe @sshTargetArgs -tt -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -- $sshTarget $installCmd
    if ($LASTEXITCODE -ne 0) { throw "Remote production helper installation failed (exit $LASTEXITCODE)." }
} finally {
    Remove-Item -LiteralPath $tarTemp -Force -ErrorAction SilentlyContinue
}
