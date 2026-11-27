#requires -Version 7.3
$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$source = Join-Path $project 'scripts/Initialize-UbuntuSshTest.ps1'
$imageHelper = Join-Path $project 'scripts/Prepare-UbuntuSshTestImage.ps1'

function Assert-Test([bool]$Value, [string]$Message) {
    if (-not $Value) { throw $Message }
}
function Assert-Rejected([scriptblock]$Action, [string]$Pattern) {
    try { & $Action; throw 'Expected rejection did not occur.' }
    catch { if ($_.Exception.Message -notmatch $Pattern) { throw } }
}
function New-TestTarHeader([string]$Name, [char]$Type, [long]$Size, [switch]$Base256) {
    $header = [byte[]]::new(512)
    [Text.Encoding]::ASCII.GetBytes($Name).CopyTo($header, 0)
    foreach ($field in @(@(100,8,"0000755`0"),@(108,8,"0000000`0"),@(116,8,"0000000`0"),@(136,12,"00000000000`0"))) {
        [Text.Encoding]::ASCII.GetBytes($field[2]).CopyTo($header, [int]$field[0])
    }
    if ($Base256) {
        $remaining=$Size
        for ($index=135; $index -gt 124; $index--) { $header[$index]=[byte]($remaining -band 255); $remaining=$remaining -shr 8 }
        $header[124]=128
    } else { [Text.Encoding]::ASCII.GetBytes([Convert]::ToString($Size,8).PadLeft(11,'0')+"`0").CopyTo($header,124) }
    $header[156]=[byte]$Type
    [Text.Encoding]::ASCII.GetBytes("ustar`000").CopyTo($header,257)
    for ($index=148; $index -lt 156; $index++) { $header[$index]=32 }
    $checksum=0; foreach ($value in $header) { $checksum += $value }
    [Text.Encoding]::ASCII.GetBytes([Convert]::ToString($checksum,8).PadLeft(6,'0')+"`0 ").CopyTo($header,148)
    return ,$header
}

$plan = & $source
Assert-Test ($plan.Kind -eq 'SshbayIsolatedUbuntuSshTestPlan' -and $plan.Distro -eq 'SSHBay-SSH-Test') 'The default action is not the isolated-target plan.'
Assert-Test ($plan.RequiresDownloadApproval -eq $true -and $plan.ExecutionPerformed -eq $false) 'The default action claims execution or skips download approval.'
Assert-Test ($plan.ImageSha256 -eq 'bb415d824822c4b878125729af451a5d18fb13d1cf5cbed9a7393ad64ac6039e') 'The pinned image digest changed.'
Assert-Test ($plan.Port -eq 40222 -and $plan.PackageDownloadLimitBytes -eq 209715200) 'The fixed target scope or download budget changed.'
Assert-Test ($plan.VmRoot -eq (Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'SSHBayTests/UbuntuSsh')) 'VM storage is not under the canonical LocalAppData root.'
Assert-Rejected { & $source -Provision } 'explicit.*download.*approval'
Assert-Rejected { & $source -Provision -CompletePreparedTarget } 'Choose fresh provisioning'
Assert-Rejected { & $source -SourceImage 'fixture.wsl' } 'SourceImage requires fresh'
Assert-Rejected { & $source -CompletePreparedTarget -SourceImage 'fixture.wsl' } 'SourceImage requires fresh'
Assert-Rejected { & $source -Provision -SourceImage ' ' } 'SourceImage requires fresh'
Assert-Rejected { & $source -Provision -SourceImage 'fixture.wsl' } 'explicit.*download.*approval'
. $source | Out-Null
$prepared=[ordered]@{ Kind='SshbayIsolatedUbuntuSshTest'; Version=1; Distro='SSHBay-SSH-Test'; ProvisionId=('e'*32); Phase='Failed'; ImageSha256=$plan.ImageSha256; CreatedAt=[DateTimeOffset]::UtcNow.ToString('o') }
Assert-UbuntuSshTestPreparedState $plan $prepared
Assert-UbuntuSshTestGuestProof $prepared (('e'*32)+"`nPRISTINE`n")
$prepared.Distro='Ubuntu-24.04'
Assert-Rejected { Assert-UbuntuSshTestPreparedState $plan $prepared } 'provenance does not match'
$prepared.Distro='SSHBay-SSH-Test'; $prepared.Phase='Ready'
Assert-Rejected { Assert-UbuntuSshTestPreparedState $plan $prepared } 'already-ready'
$prepared.Phase='Failed'
Assert-Rejected { Assert-UbuntuSshTestGuestProof $prepared (('f'*32)+"`nPRISTINE`n") } 'marker does not match'
Assert-Rejected { Assert-UbuntuSshTestGuestProof $prepared (('e'*32)+"`nREADY`n") } 'already ready or partially'
Assert-Rejected { Assert-UbuntuSshTestGuestProof $prepared (('e'*32)+"`nPARTIAL`n") } 'already ready or partially'
$readyFields = @('Kind','Version','Distro','ProvisionId','Phase','Alias','PeerAlias','Port','Account','HostFingerprint','ConfigFile','EmptyConfigFile','MismatchConfigFile','ImageSha256','CreatedAt','KeepAliveProcessId')
$readyFixture = [ordered]@{ Kind=$prepared.Kind; Version=1; Distro=$prepared.Distro; ProvisionId=$prepared.ProvisionId; Phase='Ready'
    Alias=$plan.Alias; PeerAlias=$plan.PeerAlias; Port=$plan.Port; Account=$plan.Account; HostFingerprint=('SHA256:' + ('a' * 43))
    ConfigFile='fixture/config'; EmptyConfigFile='fixture/empty/config'; MismatchConfigFile='fixture/mismatch/config'
    ImageSha256=$plan.ImageSha256; CreatedAt=$prepared.CreatedAt; KeepAliveProcessId=42
    VmStoragePath='fixture/vm/distro'; FailureStage='ImportDistribution'; DiagnosticCodes=@('fixture-diagnostic') }
foreach ($stateFixture in @($readyFixture, [hashtable]$readyFixture)) {
    $readyJson = Get-UbuntuSshTestReadyState $stateFixture | ConvertTo-Json | ConvertFrom-Json -AsHashtable
    Assert-Test ((@($readyJson.Keys | Sort-Object) -join ',') -ceq (@($readyFields | Sort-Object) -join ',')) 'Ready JSON contains diagnostic metadata or differs from the strict consumer field contract.'
    foreach ($field in $readyFields) { Assert-Test ($readyJson[$field] -eq $stateFixture[$field]) "Ready JSON changed the $field field." }
    Assert-Test ($stateFixture.VmStoragePath -eq 'fixture/vm/distro' -and $stateFixture.FailureStage -eq 'ImportDistribution') 'Ready projection mutated the retained preparation diagnostics.'
}
$nativeRunner = ${function:Invoke-UbuntuSshTestNative}
$node = (Get-Command node.exe).Source
$arguments = & $nativeRunner $node @('-e','console.log(JSON.stringify(process.argv.slice(1)))','first','','last')
Assert-Test ($arguments.Output.Trim() -eq '["first","","last"]') 'Native process arguments lost an empty value.'
Assert-Rejected { & $nativeRunner $node @('-e','process.stdout.write("x".repeat(1048577));setInterval(()=>{},1000)') -TimeoutSeconds 10 } 'output limit exceeded'
Assert-Rejected { & $nativeRunner $node @('-e','setInterval(()=>{},1000)') -TimeoutSeconds 1 } 'timed out'
try {
    & $nativeRunner $node @('-e','console.error("fixture-private-text");console.error("Fehlercode: Wsl/Service/RegisterDistro/E_ACCESSDENIED");process.exit(23)') | Out-Null
    throw 'Expected native failure was not captured.'
} catch {
    Assert-Test ($_.Exception.Message -match 'Wsl/Service/RegisterDistro/E_ACCESSDENIED' -and $_.Exception.Message -notmatch 'fixture-private-text') 'Structured native diagnostics exposed raw output or lost the WSL code.'
}
$script:nativeCalls = @()
$script:testDistributions = "Ubuntu-24.04`nSSHBay-SSH-Test`ngha-ci`n"
function Invoke-UbuntuSshTestNative {
    param([string]$Executable, [string[]]$Arguments, [string]$InputText = '', [int]$TimeoutSeconds = 60)
    $script:nativeCalls += ,$Arguments
    [pscustomobject]@{ Output = $script:testDistributions; ExitCode = 0 }
}
function New-UbuntuSshTestPrivateDirectory { throw 'Unexpected filesystem mutation.' }
Assert-Rejected { Assert-UbuntuSshTestNewTarget (Get-UbuntuSshTestPlan) } 'already registered'
Assert-Test ($script:nativeCalls.Count -eq 1 -and ($script:nativeCalls[0] -join ' ') -eq '--list --quiet') 'Collision detection ran a mutating or target-specific native command.'
$storageCollision = [IO.Directory]::CreateTempSubdirectory('vps-ubuntu-storage-collision-')
try {
    $script:testDistributions = "Ubuntu-24.04`ngha-ci`n"
    $collisionPlan = Get-UbuntuSshTestPlan
    $collisionPlan.PrivateRoot = $storageCollision.FullName
    Assert-Rejected { Assert-UbuntuSshTestNewTarget $collisionPlan } 'private test storage already exists'
    Assert-Test ($script:nativeCalls.Count -eq 2 -and ($script:nativeCalls[1] -join ' ') -eq '--list --quiet') 'Existing storage was touched before rejection.'
} finally { $storageCollision.Delete() }

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$listener.Start()
try { Assert-Rejected { Assert-UbuntuSshTestFreePort $listener.LocalEndpoint.Port } 'already in use' }
finally { $listener.Stop() }

. $imageHelper
$testDirectory = [IO.Directory]::CreateTempSubdirectory('vps-ubuntu-image-tests-')
try {
    $vmPlan = Get-UbuntuSshTestPlan
    $vmPlan.VmRoot = Join-Path $testDirectory.FullName 'vm/UbuntuSsh'
    $oldDisk = Join-Path ([IO.Directory]::CreateDirectory((Join-Path $vmPlan.VmRoot 'distro-retained')).FullName) 'ext4.vhdx'
    [IO.File]::WriteAllText($oldDisk, 'retained-fixture')
    $vmAcl = (Get-Acl -LiteralPath $vmPlan.VmRoot).Sddl
    $vmStorage = New-UbuntuSshTestVmStorage $vmPlan ('a' * 32)
    Assert-Test ($vmStorage -eq (Join-Path $vmPlan.VmRoot ('distro-' + ('a' * 32))) -and [IO.Directory]::Exists($vmStorage)) 'Fresh VM storage was not created under the separate VM root.'
    Assert-Rejected { New-UbuntuSshTestVmStorage $vmPlan ('a' * 32) } 'VM storage already exists'
    $fileCollision = Join-Path $vmPlan.VmRoot ('distro-' + ('b' * 32))
    [IO.File]::WriteAllText($fileCollision, 'existing-file')
    Assert-Rejected { New-UbuntuSshTestVmStorage $vmPlan ('b' * 32) } 'VM storage already exists'
    Assert-Rejected { New-UbuntuSshTestVmStorage $vmPlan '../escape' } 'fresh provisioning identifier'
    Assert-Test ([IO.File]::ReadAllText($fileCollision) -eq 'existing-file' -and [IO.File]::ReadAllText($oldDisk) -eq 'retained-fixture') 'VM storage creation modified retained artifacts.'
    Assert-Test ((Get-Acl -LiteralPath $vmPlan.VmRoot).Sddl -eq $vmAcl) 'VM storage creation modified the existing parent ACL.'
    $localImage = Join-Path $testDirectory.FullName 'local.wsl'
    $localCopy = Join-Path $testDirectory.FullName 'local-copy.wsl'
    [IO.File]::WriteAllBytes($localImage, [byte[]](1,2,3,4))
    $localPlan = Get-UbuntuSshTestPlan
    $localPlan.ImageExpectedBytes = 4
    $localPlan.ImageSha256 = (Get-FileHash -LiteralPath $localImage -Algorithm SHA256).Hash.ToLowerInvariant()
    $sourceWriteTime = [IO.File]::GetLastWriteTimeUtc($localImage)
    $localPlan.ImageExpectedBytes = 5
    Assert-Rejected { Copy-UbuntuSshTestPinnedImage $localPlan $localImage $localCopy } 'local image size'
    Assert-Test (-not (Test-Path -LiteralPath $localCopy)) 'Wrong-size source created destination output.'
    $localPlan.ImageExpectedBytes = 4; $pinnedHash = $localPlan.ImageSha256; $localPlan.ImageSha256 = '0' * 64
    Assert-Rejected { Copy-UbuntuSshTestPinnedImage $localPlan $localImage $localCopy } 'local image SHA-256'
    Assert-Test (-not (Test-Path -LiteralPath $localCopy)) 'Wrong-hash source created destination output.'
    $localPlan.ImageSha256 = $pinnedHash
    Copy-UbuntuSshTestPinnedImage $localPlan $localImage $localCopy
    Assert-Test ((Get-FileHash -LiteralPath $localCopy -Algorithm SHA256).Hash.ToLowerInvariant() -eq $pinnedHash) 'Local image copy differs from the pinned bytes.'
    Assert-Rejected { Copy-UbuntuSshTestPinnedImage $localPlan $localImage $localCopy } 'already exists'
    Assert-Rejected { Copy-UbuntuSshTestPinnedImage $localPlan $localImage $localImage } 'already exists'
    Assert-Test ((Get-FileHash -LiteralPath $localCopy -Algorithm SHA256).Hash.ToLowerInvariant() -eq $pinnedHash) 'Collision changed existing destination bytes.'
    Assert-Rejected { Copy-UbuntuSshTestPinnedImage $localPlan $testDirectory.FullName $localCopy } 'ordinary.*missing or unsafe'
    $junction = Join-Path $testDirectory.FullName 'image-junction'
    New-Item -ItemType Junction -Path $junction -Target $testDirectory.FullName | Out-Null
    try {
        Assert-Rejected { Copy-UbuntuSshTestPinnedImage $localPlan (Join-Path $junction 'local.wsl') (Join-Path $testDirectory.FullName 'reparse.wsl') } 'reparse points'
        Assert-Rejected { Copy-UbuntuSshTestPinnedImage $localPlan $localImage (Join-Path $junction 'reparse.wsl') } 'reparse points'
        $linkedVmPlan = Get-UbuntuSshTestPlan; $linkedVmPlan.VmRoot = Join-Path $junction 'vm/UbuntuSsh'
        Assert-Rejected { New-UbuntuSshTestVmStorage $linkedVmPlan ('c' * 32) } 'VM storage cannot traverse a reparse point'
        Assert-Test (-not (Test-Path -LiteralPath (Join-Path $vmPlan.VmRoot ('distro-' + ('c' * 32))))) 'VM storage was created through a reparse point.'
        Assert-Test (-not (Test-Path -LiteralPath (Join-Path $testDirectory.FullName 'reparse.wsl'))) 'Reparse rejection created destination output.'
    } finally { [IO.Directory]::Delete($junction) }
    & {
        function Get-FileHash {
            param([IO.Stream]$InputStream, [string]$Algorithm)
            $result = Microsoft.PowerShell.Utility\Get-FileHash -InputStream $InputStream -Algorithm $Algorithm
            if ($InputStream.CanWrite) { $result.Hash = '0' * 64 }
            else { Assert-Rejected { [IO.File]::Open($localImage, 'Open', 'Write', 'ReadWrite').Dispose() } 'being used by another process' }
            $result
        }
        Assert-Rejected { Copy-UbuntuSshTestPinnedImage $localPlan $localImage (Join-Path $testDirectory.FullName 'corrupt-copy.wsl') } 'copied image size or SHA-256'
    }
    & {
        $WarningPreference = 'SilentlyContinue'
        $copyImage = ${function:Copy-UbuntuSshTestPinnedImage}
        function New-UbuntuSshTestPrivateDirectory([string]$Path) { [IO.Directory]::CreateDirectory($Path) | Out-Null }
        function Assert-UbuntuSshTestFreePort { }
        function Copy-UbuntuSshTestPinnedImage($Plan, [string]$Source, [string]$Destination) {
            & $copyImage $Plan $Source $Destination
            throw 'Mock local image copied; no guest action allowed.'
        }
        function Get-UbuntuSshTestImage { throw 'Mock default download selected; no network allowed.' }
        $localPlan.PrivateRoot = Join-Path $testDirectory.FullName 'fresh-local'
        Assert-Rejected { Invoke-UbuntuSshTestProvision $localPlan $localImage } 'Mock local image copied'
        $localState = Get-Content -LiteralPath (Join-Path $localPlan.PrivateRoot 'state.json') -Raw | ConvertFrom-Json
        Assert-Test ($localState.FailureStage -eq 'CopySourceImage') 'Local reuse did not follow the dedicated copy stage.'
        $localPlan.PrivateRoot = Join-Path $testDirectory.FullName 'fresh-download'
        Assert-Rejected { Invoke-UbuntuSshTestProvision $localPlan } 'Mock default download selected'
        $downloadState = Get-Content -LiteralPath (Join-Path $localPlan.PrivateRoot 'state.json') -Raw | ConvertFrom-Json
        Assert-Test ($downloadState.FailureStage -eq 'DownloadImage') 'Default provisioning stopped using the network image path.'
        Assert-Test ($localState.ProvisionId -cmatch '^[a-f0-9]{32}$' -and $downloadState.ProvisionId -cmatch '^[a-f0-9]{32}$' -and $localState.ProvisionId -cne $downloadState.ProvisionId) 'Fresh provisioning reused a provenance marker.'
        Assert-Test (@($script:nativeCalls | Where-Object { ($_ -join ' ') -ne '--list --quiet' }).Count -eq 0) 'Local image tests reached a guest or mutation command.'
    }
    Assert-Test ((Get-FileHash -LiteralPath $localImage -Algorithm SHA256).Hash.ToLowerInvariant() -eq $pinnedHash -and [IO.File]::GetLastWriteTimeUtc($localImage) -eq $sourceWriteTime) 'Local image reuse modified the source.'
    $archive = Join-Path $testDirectory.FullName 'fixture.tar'
    $derived = Join-Path $testDirectory.FullName 'derived.tar'
    $stream = [IO.File]::Open($archive, [IO.FileMode]::CreateNew)
    $writer = [System.Formats.Tar.TarWriter]::new($stream, [System.Formats.Tar.TarEntryFormat]::Pax, $false)
    try {
        foreach ($name in @('etc/wsl.conf', 'usr/bin/kept')) {
            $entry = [System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::RegularFile, $name)
            $entry.Mode = [IO.UnixFileMode]493
            $entry.DataStream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes('fixture-content'))
            $writer.WriteEntry($entry)
            $entry.DataStream.Dispose()
        }
        $link = [System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::SymbolicLink, 'usr/bin/kept-link')
        $link.LinkName = 'kept'
        $writer.WriteEntry($link)
    } finally { $writer.Dispose() }
    $before = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    & {
        $WarningPreference = 'SilentlyContinue'
        $importPlan = Get-UbuntuSshTestPlan
        $importPlan.PrivateRoot = Join-Path $testDirectory.FullName 'private-import'
        $importPlan.VmRoot = $vmPlan.VmRoot
        $importPlan.ImageExpectedBytes = [IO.FileInfo]::new($archive).Length
        $importPlan.ImageSha256 = $before.ToLowerInvariant()
        $importCalls = [Collections.Generic.List[object]]::new()
        function New-UbuntuSshTestPrivateDirectory([string]$Path) { [IO.Directory]::CreateDirectory($Path) | Out-Null }
        function Assert-UbuntuSshTestFreePort { }
        function Read-UbuntuSshTestPublicKey { 'ssh-ed25519 fixture sshbay-ssh-test' }
        function Invoke-UbuntuSshTestNative {
            param([string]$Executable, [string[]]$Arguments, [string]$InputText = '', [int]$TimeoutSeconds = 60)
            if ($Arguments[0] -eq '--list') { return [pscustomobject]@{ Output = 'another-distribution'; ExitCode = 0 } }
            if ($Arguments[0] -eq '-q') { return }
            if ($Arguments[0] -ne '--import') { throw 'Unexpected native call in mocked import test.' }
            $importCalls.Add($Arguments.Clone())
            throw 'Mock import reached; no WSL action allowed.'
        }
        Assert-Rejected { Invoke-UbuntuSshTestProvision $importPlan $archive } 'Mock import reached'
        $importState = Get-Content -LiteralPath (Join-Path $importPlan.PrivateRoot 'state.json') -Raw | ConvertFrom-Json
        $expectedVmPath = Join-Path $importPlan.VmRoot ('distro-' + $importState.ProvisionId)
        Assert-Test ($importCalls.Count -eq 1 -and $importCalls[0][2] -eq $expectedVmPath -and $importState.VmStoragePath -eq $expectedVmPath) 'Import arguments and persisted VM storage path do not match the separate VM root.'
        Assert-Test ([IO.Directory]::Exists($expectedVmPath) -and -not (Test-Path -LiteralPath (Join-Path $importPlan.PrivateRoot 'distro'))) 'Import created its VM directory inside private SSH storage.'
        Assert-Test ($importCalls[0][3] -eq (Join-Path $importPlan.PrivateRoot 'preseeded-test.tar') -and $importState.FailureStage -eq 'ImportDistribution') 'Mocked import did not use the newly prepared archive.'
        Assert-Test ((Get-Acl -LiteralPath $vmPlan.VmRoot).Sddl -eq $vmAcl -and [IO.File]::ReadAllText($oldDisk) -eq 'retained-fixture') 'Fresh import changed parent permissions or retained VM artifacts.'
    }
    Write-UbuntuSshTestImage -Source $archive -Destination $derived -ProvisionId ('a' * 32)
    Assert-Test ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -eq $before) 'Preseeding modified the pinned source image.'
    $reader = [System.Formats.Tar.TarReader]::new([IO.File]::OpenRead($derived), $false)
    $found = @{}
    try {
        while ($entry = $reader.GetNextEntry()) {
            $content = $null
            if ($entry.DataStream) {
                $text = [IO.StreamReader]::new($entry.DataStream, [Text.Encoding]::UTF8, $false, 1024, $true)
                $content = $text.ReadToEnd(); $text.Dispose()
            }
            $found[$entry.Name] = [pscustomobject]@{ Content = $content; Mode = $entry.Mode; Link = $entry.LinkName }
        }
    } finally { $reader.Dispose() }
    Assert-Test ($found['usr/bin/kept'].Content -eq 'fixture-content' -and [int]$found['usr/bin/kept'].Mode -eq 493) 'Unrelated file bytes or mode were lost.'
    Assert-Test ($found['usr/bin/kept-link'].Link -eq 'kept') 'An unrelated symlink was lost.'
    Assert-Test ($found['etc/wsl.conf'].Content -match 'systemd=false' -and $found['etc/wsl.conf'].Content -match 'enabled=false') 'First boot was not isolated before import.'
    Assert-Test ($found['etc/systemd/system/apt-daily.timer'].Link -eq '/dev/null') 'Guest update timers were not masked offline.'
    foreach ($unit in @('systemd-networkd.service','systemd-networkd.socket','NetworkManager.service','systemd-resolved.service','systemd-timesyncd.service','ssh.service','ssh.socket')) {
        Assert-Test ($found[('etc/systemd/system/' + $unit)].Link -eq '/dev/null') 'A guest service can alter shared networking/time or bind the vendor SSH port.'
    }
    $guestSource = Get-Content -LiteralPath (Join-Path $project 'scripts/Initialize-UbuntuSshTest.sh') -Raw
    $maskMatch = [regex]::Match($guestSource, "(?m)^mask_units='([^']+)'$")
    Assert-Test $maskMatch.Success 'The guest administrative mask check is missing.'
    $checkedMasks = $maskMatch.Groups[1].Value.Split(' ')
    $expectedMasks = @($found.Keys | Where-Object { $_.StartsWith('etc/systemd/system/') -and $found[$_].Link -eq '/dev/null' } | ForEach-Object { $_.Substring(19) })
    $actualMaskList = ($checkedMasks | Sort-Object) -join ','
    $expectedMaskList = ($expectedMasks | Sort-Object) -join ','
    Assert-Test ($actualMaskList -eq $expectedMaskList) 'Offline masks and post-package checks disagree.'
    Assert-Test ($guestSource.IndexOf('for unit in $mask_units; do') -lt $guestSource.IndexOf("sed -i 's/^systemd=false")) 'Administrative masks are checked only after enabling systemd.'
    Assert-Test ($found['etc/sshbay-ssh-test'].Content.Trim() -eq ('a' * 32)) 'Guest provenance marker is missing.'
    Assert-Rejected { Write-UbuntuSshTestImage -Source $archive -Destination $derived -ProvisionId ('a' * 32) } 'already exists'
    $bad = Join-Path $testDirectory.FullName 'unsupported.wsl'
    [IO.File]::WriteAllBytes($bad, [byte[]](1,2,3,4))
    Assert-Rejected { Write-UbuntuSshTestImage -Source $bad -Destination (Join-Path $testDirectory.FullName 'bad.tar') -ProvisionId ('a' * 32) } 'Unsupported'
    $gzip = Join-Path $testDirectory.FullName 'fixture.wsl'
    $gzipStream = [IO.Compression.GZipStream]::new([IO.File]::Open($gzip, [IO.FileMode]::CreateNew), [IO.Compression.CompressionMode]::Compress)
    $inputStream = [IO.File]::OpenRead($archive)
    try { $inputStream.CopyTo($gzipStream) } finally { $inputStream.Dispose(); $gzipStream.Dispose() }
    Write-UbuntuSshTestImage -Source $gzip -Destination (Join-Path $testDirectory.FullName 'gzip-derived.tar') -ProvisionId ('b' * 32)

    # A raw 20-byte capability value contains invalid UTF-8. Re-encoding PAX strings corrupts it.
    $capability=[byte[]]@(1,0,0,2,0,32,0,0,0,0,0,0,0,128,0,0,0,0,0,0)
    $payload=[byte[]]([Text.Encoding]::ASCII.GetBytes('SCHILY.xattr.security.capability=')+$capability+[byte]10)
    $recordLength=$payload.Length+3
    while ($true) { $adjusted=$payload.Length+([string]$recordLength).Length+1; if ($adjusted -eq $recordLength) { break }; $recordLength=$adjusted }
    $pax=[byte[]]([Text.Encoding]::ASCII.GetBytes("$recordLength ")+$payload+[Text.Encoding]::ASCII.GetBytes("9 size=7`n"))
    $raw=[IO.MemoryStream]::new()
    foreach ($part in @((New-TestTarHeader 'PaxHeaders/capability' 'x' $pax.Length),$pax,[byte[]]::new((512-$pax.Length%512)%512),
        (New-TestTarHeader 'usr/bin/capability-fixture' '0' 0),[Text.Encoding]::ASCII.GetBytes('payload'),[byte[]]::new(505),
        (New-TestTarHeader 'usr/bin/zero-fixture' '0' 512 -Base256),[byte[]]::new(512))) { $raw.Write($part) }
    $original=[IO.File]::ReadAllBytes($archive)
    $raw.Write($original,0,$original.Length-1024)
    $opaquePrefix=$raw.ToArray(); $raw.Write([byte[]]::new(1024))
    $opaque=Join-Path $testDirectory.FullName 'binary-pax.tar'; $opaqueDerived=Join-Path $testDirectory.FullName 'binary-pax-derived.tar'
    [IO.File]::WriteAllBytes($opaque,$raw.ToArray()); $raw.Dispose()
    Write-UbuntuSshTestImage -Source $opaque -Destination $opaqueDerived -ProvisionId ('c' * 32)
    $opaqueResult=[IO.File]::ReadAllBytes($opaqueDerived)
    Assert-Test ([Convert]::ToBase64String($opaqueResult,0,$opaquePrefix.Length) -eq [Convert]::ToBase64String($opaquePrefix)) 'Original tar bytes or binary PAX capability metadata were rewritten.'
    $extract=Join-Path $testDirectory.FullName 'extract'; [IO.Directory]::CreateDirectory($extract) | Out-Null
    & (Join-Path ([Environment]::SystemDirectory) 'tar.exe') -xf $opaqueDerived -C $extract 'etc/wsl.conf'
    Assert-Test ($LASTEXITCODE -eq 0 -and (Get-Content -LiteralPath (Join-Path $extract 'etc/wsl.conf') -Raw) -match 'systemd=false') 'The native tar extractor did not apply the final overlay entry.'
    $global=Join-Path $testDirectory.FullName 'global-pax.tar'
    [IO.File]::WriteAllBytes($global,[byte[]]((New-TestTarHeader 'global' 'g' 0)+[byte[]]::new(1024)))
    Assert-Rejected { Write-UbuntuSshTestImage -Source $global -Destination (Join-Path $testDirectory.FullName 'global-derived.tar') -ProvisionId ('d' * 32) } 'Global PAX'
} finally {
    $resolved = [IO.Path]::GetFullPath($testDirectory.FullName)
    $prefix = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\') + '\vps-ubuntu-image-tests-'
    if (-not $resolved.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'Refusing unexpected fixture cleanup.' }
    Remove-Item -LiteralPath $resolved -Recurse -Force
}
Write-Output 'PASS isolated Ubuntu preparation: default plan, approval gate, collision guard, separate VM storage, occupied port, pinned local image reuse, immutable image, guest preseed and archive preservation'
