#requires -Version 7.3
[CmdletBinding()]
param([switch]$Apply, [string]$ApprovedManifestSha256)
$ErrorActionPreference = 'Stop'

function Get-UbuntuActionTestPlan {
    $projectRoot = Split-Path -Parent $PSScriptRoot
    $files = foreach ($name in @('main','contract','journal','linux_host','apt_backend','ubuntu_policy','ubuntu_backend','service')) {
        $path = Join-Path $projectRoot "src/remote/actions/$name.py"
        $bytes = [Text.Encoding]::UTF8.GetBytes([IO.File]::ReadAllText($path).Replace("`r`n", "`n"))
        [pscustomobject]@{ Name="$name.py"; Path=$path; Sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant(); Bytes=$bytes.Length }
    }
    $installer = Join-Path $PSScriptRoot 'Install-UbuntuActionTest.sh'
    $bytes = [Text.Encoding]::UTF8.GetBytes([IO.File]::ReadAllText($installer).Replace("`r`n", "`n"))
    $files = @($files) + [pscustomobject]@{ Name='installer.sh'; Path=$installer; Sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant(); Bytes=$bytes.Length }
    $manifest = ($files | ForEach-Object { $_.Name + ':' + $_.Sha256 }) -join "`n"
    [pscustomobject]@{
        Kind='SshbayIsolatedActionPreparation'; Version=1; ExecutionPerformed=$false
        Distro='SSHBay-SSH-Test'; Account='vpsreader'; NetworkDownloads=$false
        ManifestSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($manifest))).ToLowerInvariant()
        Files=$files
        GuestChanges=@('/usr/local/lib/sshbay-actions','/usr/local/libexec/sshbay-action',
            '/var/lib/sshbay-actions','/etc/sshbay-actions.json',
            '/etc/apt/sources.list.d/sshbay-qualification.list','/etc/sudoers.d/sshbay-actions')
        Package='sshbay-qualification-data'; InitialVersion='1.0'; CandidateVersion='2.0'
        Service='sshbay-qualification.service'
        Scope='Root-owned helper and exact no-argument sudo rule; offline data-only test package/repository. No existing Ubuntu package upgrades, downloads, host policy or production changes.'
    }
}

function Complete-UbuntuActionTestPreparation($Wsl, $Distro, $Keepalive, [bool]$ProofVerified,
    [bool]$WasRunning, [bool]$InstallerStarted, [bool]$InstallerCompleted) {
    $uncertainPreparation = $InstallerStarted -and -not $InstallerCompleted
    if ($uncertainPreparation) {
        Write-Warning "Preparation did not report completion. The named guest and keepalive process $($Keepalive.Id) are retained for read-only inspection; do not rerun provisioning."
    }
    if ($ProofVerified -and -not $WasRunning -and -not $uncertainPreparation) {
        Invoke-UbuntuSshTestNative $Wsl @('--terminate',$Distro) | Out-Null
    }
    if ($Keepalive) {
        if (-not $uncertainPreparation -and -not $Keepalive.HasExited -and -not $Keepalive.WaitForExit(3000)) {
            $Keepalive.Kill(); $Keepalive.WaitForExit()
        }
        $Keepalive.Dispose()
    }
}

function Invoke-UbuntuActionTestPreparation($ActionPlan, [string]$ApprovedDigest) {
    if (-not $IsWindows) { throw 'This preparation requires the Windows WSL host.' }
    if ($ApprovedDigest -cnotmatch '\A[a-f0-9]{64}\z' -or $ApprovedDigest -cne $ActionPlan.ManifestSha256) {
        throw 'Review the current preparation plan and provide its exact -ApprovedManifestSha256.'
    }
    . (Join-Path $PSScriptRoot 'Initialize-UbuntuSshTest.ps1') | Out-Null
    $privateRoot = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.ssh/sshbay-qualification'
    $stateFile = Join-Path $privateRoot 'state.json'
    Assert-UbuntuSshTestOrdinaryFile $stateFile 16384
    $state = [IO.File]::ReadAllText($stateFile) | ConvertFrom-Json
    if ($state.Kind -cne 'SshbayIsolatedUbuntuSshTest' -or $state.Version -ne 1 -or $state.Phase -cne 'Ready' -or
        $state.Distro -cne 'SSHBay-SSH-Test' -or $state.Account -cne 'vpsreader' -or $state.Port -ne 40222 -or
        $state.ProvisionId -cnotmatch '\A[a-f0-9]{32}\z') { throw 'The retained test guest provenance does not match.' }
    $wsl = Join-Path ([Environment]::SystemDirectory) 'wsl.exe'
    $registered = (Invoke-UbuntuSshTestNative $wsl @('--list','--quiet')).Output.Replace([string][char]0,'').Split("`n").Trim()
    if ($registered -cnotcontains $ActionPlan.Distro) { throw 'The retained test guest is not registered; no guest will be created.' }
    $running = (Invoke-UbuntuSshTestNative $wsl @('--list','--running','--quiet')).Output.Replace([string][char]0,'').Split("`n").Trim()
    $wasRunning = $running -ccontains $ActionPlan.Distro
    $proofVerified = $false
    $installerStarted = $false
    $installerCompleted = $false
    $keepalive = $null
    try {
        $probe = 'import json,os,pathlib; p=pathlib.Path; print(json.dumps({"distro":os.environ.get("WSL_DISTRO_NAME"),"marker":p("/etc/sshbay-ssh-test").read_text().strip(),"ready":p("/etc/sshbay-ssh-test-ready").read_text().strip(),"machineId":p("/etc/machine-id").read_text().strip()}))'
        $proof = (Invoke-UbuntuSshTestNative $wsl @('--distribution',$ActionPlan.Distro,'--user','root','--cd','/','--exec','/usr/bin/python3','-I','-c',$probe)).Output | ConvertFrom-Json
        if ($proof.distro -cne $ActionPlan.Distro -or $proof.marker -cne $state.ProvisionId -or $proof.ready -cne $state.ProvisionId -or
            $proof.machineId -cnotmatch '\A[a-f0-9]{32}\z') { throw 'The guest identity proof did not match; no preparation performed.' }
        $proofVerified = $true
        $start = [Diagnostics.ProcessStartInfo]::new($wsl)
        $start.UseShellExecute=$false; $start.CreateNoWindow=$true
        foreach ($arg in @('--distribution',$ActionPlan.Distro,'--user','vpsreader','--cd','/','--exec','/usr/bin/sleep','infinity')) { $start.ArgumentList.Add($arg) }
        $keepalive = [Diagnostics.Process]::Start($start)
        $payloadFiles = foreach ($file in $ActionPlan.Files) {
            $content = [Text.Encoding]::UTF8.GetBytes([IO.File]::ReadAllText($file.Path).Replace("`r`n", "`n"))
            if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($content)).ToLowerInvariant() -cne $file.Sha256) {
                throw 'A reviewed source file changed before transfer.'
            }
            @{ name=$file.Name; sha256=$file.Sha256; data=[Convert]::ToBase64String($content) }
        }
        $payload = @{ provisionId=$state.ProvisionId; files=@($payloadFiles) } | ConvertTo-Json -Depth 5 -Compress
        $stage = '/root/sshbay-action-install-' + $state.ProvisionId
        $transfer = @'
import base64,hashlib,json,os,pathlib,re,stat,sys
assert os.geteuid()==0 and os.environ.get('WSL_DISTRO_NAME')=='SSHBay-SSH-Test'
raw=sys.stdin.buffer.read(524289); assert len(raw)<=524288
data=json.loads(raw); identifier=data['provisionId']; assert re.fullmatch('[a-f0-9]{32}',identifier)
assert pathlib.Path('/etc/sshbay-ssh-test').read_text().strip()==identifier
assert pathlib.Path('/etc/sshbay-ssh-test-ready').read_text().strip()==identifier
names={'main.py','contract.py','journal.py','linux_host.py','apt_backend.py','ubuntu_policy.py','ubuntu_backend.py','service.py','installer.sh'}
assert len(data['files'])==9 and {f['name'] for f in data['files']}==names
prepared=[]
for item in data['files']:
    content=base64.b64decode(item['data'],validate=True)
    assert len(content)<=65536 and hashlib.sha256(content).hexdigest()==item['sha256']
    prepared.append((item['name'],content))
parent=pathlib.Path('/root'); info=parent.lstat()
assert stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode & 0o022
stage=parent/('sshbay-action-install-'+identifier); stage.mkdir(mode=0o700)
for name,content in prepared:
    with (stage/name).open('xb') as output: output.write(content)
    (stage/name).chmod(0o600)
print('Reviewed helper files staged in the named guest.')
'@
        Invoke-UbuntuSshTestNative $wsl @('--distribution',$ActionPlan.Distro,'--user','root','--cd','/','--exec','/usr/bin/python3','-I','-c',$transfer.Replace("`r",'')) -InputText $payload | Out-Null
        $installerStarted = $true
        Invoke-UbuntuSshTestNative $wsl @('--distribution',$ActionPlan.Distro,'--user','root','--cd','/','--exec','/bin/sh',"$stage/installer.sh",$state.ProvisionId,$stage) -TimeoutSeconds 90 | Out-Null
        $installerCompleted = $true
        [pscustomobject]@{ Kind=$ActionPlan.Kind; ExecutionPerformed=$true; Distro=$ActionPlan.Distro; MachineId=$proof.machineId;
            ManifestSha256=$ActionPlan.ManifestSha256; Result='Helper and offline test package prepared; real action qualification remains pending.' }
    } finally {
        Complete-UbuntuActionTestPreparation $wsl $ActionPlan.Distro $keepalive $proofVerified $wasRunning $installerStarted $installerCompleted
    }
}

$actionPlan = Get-UbuntuActionTestPlan
if (-not $Apply) { $actionPlan; return }
Invoke-UbuntuActionTestPreparation $actionPlan $ApprovedManifestSha256
