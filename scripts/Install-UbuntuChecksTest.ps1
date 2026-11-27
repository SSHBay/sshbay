#requires -Version 7.3
[CmdletBinding()]
param([switch]$Apply, [string]$ApprovedManifestSha256)
$ErrorActionPreference = 'Stop'

function Get-UbuntuChecksTestPlan {
    $projectRoot = Split-Path -Parent $PSScriptRoot
    $files = foreach ($name in @('probe.py','fixture_http.py','install.py')) {
        $path = Join-Path $projectRoot "src/remote/checks/$name"
        $bytes = [Text.Encoding]::UTF8.GetBytes([IO.File]::ReadAllText($path).Replace("`r`n", "`n"))
        if ($bytes.Length -gt 32768) { throw 'A checks preparation artifact exceeds its bound.' }
        [pscustomobject]@{ Name=$name; Path=$path; Sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant(); Bytes=$bytes.Length }
    }
    $manifest = ($files | ForEach-Object { $_.Name + ':' + $_.Sha256 }) -join "`n"
    [pscustomobject]@{
        Kind='SshbayIsolatedChecksPreparation'; Version=1; ExecutionPerformed=$false
        Distro='SSHBay-SSH-Test'; Account='vpsreader'; Port=40223; NetworkDownloads=$false
        ManifestSha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($manifest))).ToLowerInvariant()
        Files=@($files)
        GuestChanges=@('/usr/local/lib/sshbay-checks','/var/lib/sshbay-checks',
            '/etc/sshbay-checks.json','/etc/systemd/system/sshbay-checks-http.service')
        Service='sshbay-checks-http.service'
        Scope='Add a fixed unprivileged loopback HTTP fixture and read-only probe policy to the retained marked test guest. No downloads or existing action resources are changed.'
    }
}

function Complete-UbuntuChecksTestPreparation($Wsl, $Distro, $Keepalive, [bool]$ProofVerified,
    [bool]$WasRunning, [bool]$InstallerStarted, [bool]$InstallerCompleted) {
    $uncertainPreparation = $InstallerStarted -and -not $InstallerCompleted
    if ($uncertainPreparation) {
        Write-Warning "Checks preparation did not report completion. The named guest and keepalive process $($Keepalive.Id) are retained for read-only inspection; do not rerun provisioning."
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

function Invoke-UbuntuChecksTestPreparation($ChecksPlan, [string]$ApprovedDigest) {
    if ($ApprovedDigest -cnotmatch '\A[a-f0-9]{64}\z' -or $ApprovedDigest -cne $ChecksPlan.ManifestSha256) {
        throw 'Review the current checks preparation plan and provide its exact -ApprovedManifestSha256.'
    }
    if (-not $IsWindows) { throw 'This preparation requires the Windows WSL host.' }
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
    if ($registered -cnotcontains $ChecksPlan.Distro) { throw 'The retained test guest is not registered; no guest will be created.' }
    $running = (Invoke-UbuntuSshTestNative $wsl @('--list','--running','--quiet')).Output.Replace([string][char]0,'').Split("`n").Trim()
    $wasRunning = $running -ccontains $ChecksPlan.Distro
    $proofVerified = $false; $installerStarted = $false; $installerCompleted = $false; $keepalive = $null
    try {
        $probe = 'import json,os,pathlib; p=pathlib.Path; print(json.dumps({"distro":os.environ.get("WSL_DISTRO_NAME"),"marker":p("/etc/sshbay-ssh-test").read_text().strip(),"ready":p("/etc/sshbay-ssh-test-ready").read_text().strip(),"machineId":p("/etc/machine-id").read_text().strip()}))'
        $proof = (Invoke-UbuntuSshTestNative $wsl @('--distribution',$ChecksPlan.Distro,'--user','root','--cd','/','--exec','/usr/bin/python3','-I','-c',$probe)).Output | ConvertFrom-Json
        if ($proof.distro -cne $ChecksPlan.Distro -or $proof.marker -cne $state.ProvisionId -or $proof.ready -cne $state.ProvisionId -or
            $proof.machineId -cnotmatch '\A[a-f0-9]{32}\z') { throw 'The guest identity proof did not match; no preparation performed.' }
        $proofVerified = $true
        $start = [Diagnostics.ProcessStartInfo]::new($wsl)
        $start.UseShellExecute=$false; $start.CreateNoWindow=$true
        foreach ($arg in @('--distribution',$ChecksPlan.Distro,'--user','vpsreader','--cd','/','--exec','/usr/bin/sleep','infinity')) { $start.ArgumentList.Add($arg) }
        $keepalive = [Diagnostics.Process]::Start($start)
        $payloadFiles = foreach ($file in $ChecksPlan.Files) {
            $content = [Text.Encoding]::UTF8.GetBytes([IO.File]::ReadAllText($file.Path).Replace("`r`n", "`n"))
            if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($content)).ToLowerInvariant() -cne $file.Sha256) {
                throw 'A reviewed checks source file changed before transfer.'
            }
            @{ name=$file.Name; sha256=$file.Sha256; data=[Convert]::ToBase64String($content) }
        }
        $payload = @{ provisionId=$state.ProvisionId; files=@($payloadFiles) } | ConvertTo-Json -Depth 5 -Compress
        $stage = '/root/sshbay-checks-install-' + $state.ProvisionId
        $transfer = @'
import base64,hashlib,json,os,pathlib,re,stat,sys
assert os.geteuid()==0 and os.environ.get('WSL_DISTRO_NAME')=='SSHBay-SSH-Test'
raw=sys.stdin.buffer.read(147457); assert len(raw)<=147456
data=json.loads(raw); identifier=data['provisionId']; assert re.fullmatch('[a-f0-9]{32}',identifier)
assert pathlib.Path('/etc/sshbay-ssh-test').read_text().strip()==identifier
assert pathlib.Path('/etc/sshbay-ssh-test-ready').read_text().strip()==identifier
names={'probe.py','fixture_http.py','install.py'}
assert len(data['files'])==3 and {f['name'] for f in data['files']}==names
prepared=[]
for item in data['files']:
    content=base64.b64decode(item['data'],validate=True)
    assert len(content)<=32768 and hashlib.sha256(content).hexdigest()==item['sha256']
    prepared.append((item['name'],content))
parent=pathlib.Path('/root'); info=parent.lstat()
assert stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode & 0o022
stage=parent/('sshbay-checks-install-'+identifier); stage.mkdir(mode=0o700)
for name,content in prepared:
    fd=os.open(stage/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as output: output.write(content)
print('Reviewed checks files staged in the named guest.')
'@
        Invoke-UbuntuSshTestNative $wsl @('--distribution',$ChecksPlan.Distro,'--user','root','--cd','/','--exec','/usr/bin/python3','-I','-c',$transfer.Replace("`r",'')) -InputText $payload | Out-Null
        $installerStarted = $true
        $result = (Invoke-UbuntuSshTestNative $wsl @('--distribution',$ChecksPlan.Distro,'--user','root','--cd','/','--exec','/usr/bin/python3','-I',"$stage/install.py",$state.ProvisionId) -TimeoutSeconds 60).Output | ConvertFrom-Json
        if ($result.ok -cne $true -or $result.profile -cne 'sshbay-checks-test-v1' -or $result.machineId -cne $proof.machineId -or
            $result.provisionId -cne $state.ProvisionId -or $result.port -ne 40223 -or $result.existingActionPolicyAndServicePreserved -cne $true) {
            throw 'Checks preparation did not return the expected identity and preservation proof.'
        }
        $installerCompleted = $true
        [pscustomobject]@{ Kind=$ChecksPlan.Kind; ExecutionPerformed=$true; Distro=$ChecksPlan.Distro; MachineId=$proof.machineId;
            ManifestSha256=$ChecksPlan.ManifestSha256; Result='Fixed loopback fixture and read-only check policy prepared; interface qualification remains pending.' }
    } finally {
        Complete-UbuntuChecksTestPreparation $wsl $ChecksPlan.Distro $keepalive $proofVerified $wasRunning $installerStarted $installerCompleted
    }
}

$checksPlan = Get-UbuntuChecksTestPlan
if (-not $Apply) { $checksPlan; return }
Invoke-UbuntuChecksTestPreparation $checksPlan $ApprovedManifestSha256
