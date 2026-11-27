#requires -Version 7.3
[CmdletBinding()]
param(
    [switch]$Provision,
    [switch]$CompletePreparedTarget,
    [string]$ApprovedDownloadScope,
    [ValidateNotNullOrEmpty()][string]$SourceImage
)
$ErrorActionPreference = 'Stop'

function Get-UbuntuSshTestPlan {
    $privateRoot = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.ssh/sshbay-qualification'
    [pscustomobject]@{
        Kind = 'SshbayIsolatedUbuntuSshTestPlan'; Version = 1; ExecutionPerformed = $false
        RequiresDownloadApproval = $true; ApprovalScope = 'Ubuntu24.04.5-SSH-Test-v1'
        Distro = 'SSHBay-SSH-Test'; Port = 40222; Account = 'vpsreader'
        Alias = 'sshbay-ssh-test'; PeerAlias = 'sshbay-ssh-test-peer'
        PrivateRoot = $privateRoot
        VmRoot = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'SSHBayTests/UbuntuSsh'
        ImageUrl = 'https://releases.ubuntu.com/noble/ubuntu-24.04.5-wsl-amd64.wsl'
        ImageSha256 = 'bb415d824822c4b878125729af451a5d18fb13d1cf5cbed9a7393ad64ac6039e'
        ImageDownloadLimitBytes = 536870912; ImageListedSizeMiB = 371
        ImageExpectedBytes = 388975696
        PackageDownloadLimitBytes = 209715200; StorageEstimateGiB = 4
        GuestPackages = @('openssh-server','python3','python3-apt','systemd-sysv')
        PackageScope = 'Missing guest packages and required dependency upgrades only; no removals, downgrades or hold changes. Combined metadata storage and package archive budget is 200 MiB, checked before installation.'
        Isolation = 'Separate guest filesystem, account and services; WSL VM CPU/RAM/kernel counters are shared.'
        FirstBoot = 'Offline-preseeded systemd off, guest update/network/DNS/time units masked, Windows automount and interop off.'
        ExistingResources = 'No existing distribution, SSH config, trust file, service, firewall, default or global WSL setting is changed.'
    }
}

function Invoke-UbuntuSshTestNative {
    param([string]$Executable, [string[]]$Arguments, [string]$InputText = '', [int]$TimeoutSeconds = 60)
    if (-not ('Sshbay.TestPreparation.NativeRunner' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
namespace Sshbay.TestPreparation {
public sealed class NativeFailureException : Exception {
    public int ExitCode { get; }
    public string[] DiagnosticCodes { get; }
    public NativeFailureException(int exitCode, string[] codes) : base("Test preparation process failed with exit code " + exitCode +
        (codes.Length == 0 ? "; no structured diagnostic code was emitted." : "; diagnostic codes: " + string.Join(", ", codes)) + " Raw output was not retained.") {
        ExitCode = exitCode; DiagnosticCodes = codes;
    }
}
public sealed class NativeResult {
    public string Output { get; }
    public int ExitCode { get; }
    public NativeResult(string output, int exitCode) { Output = output; ExitCode = exitCode; }
}
public static class NativeRunner {
    public static async Task<NativeResult> RunAsync(string executable, string[] arguments, string input, int seconds) {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        using var process = new Process { StartInfo = new ProcessStartInfo(executable) {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
            RedirectStandardOutput = true, RedirectStandardError = true } };
        foreach (string argument in arguments) process.StartInfo.ArgumentList.Add(argument);
        bool started = false;
        var activity = new List<Task>();
        try {
            started = process.Start();
            if (!started) throw new InvalidOperationException("Could not start test preparation process.");
            var stdout = ReadAsync(process.StandardOutput.BaseStream, true, deadline.Token);
            var stderr = ReadAsync(process.StandardError.BaseStream, true, deadline.Token);
            activity.Add(stdout); activity.Add(stderr);
            activity.Add(process.WaitForExitAsync(deadline.Token));
            activity.Add(WriteAsync(process, input, deadline.Token));
            var pending = new List<Task>(activity);
            while (pending.Count != 0) { var done = await Task.WhenAny(pending); await done; pending.Remove(done); }
            if (process.ExitCode != 0) {
                var codes = new List<string>();
                foreach (Match match in Regex.Matches((await stdout) + "\n" + (await stderr), @"\bWsl/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+){0,8}", RegexOptions.CultureInvariant))
                    if (match.Value.Length <= 192 && !codes.Contains(match.Value) && codes.Count < 8) codes.Add(match.Value);
                throw new NativeFailureException(process.ExitCode, codes.ToArray());
            }
            return new NativeResult(await stdout, process.ExitCode);
        } catch (OperationCanceledException) {
            throw new TimeoutException("Test preparation process timed out; inspect the retained target before any retry.");
        } finally {
            deadline.Cancel();
            try {
                if (started && !process.HasExited) {
                    process.Kill(true);
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(3));
                    await process.WaitForExitAsync(cleanup.Token);
                }
            } finally { try { await Task.WhenAll(activity); } catch { } }
        }
    }
    private static async Task WriteAsync(Process process, string input, CancellationToken token) {
        try { if (input.Length != 0) await process.StandardInput.WriteAsync(input.AsMemory(), token); }
        finally { process.StandardInput.Close(); }
    }
    private static async Task<string> ReadAsync(Stream stream, bool retain, CancellationToken token) {
        using var output = new MemoryStream();
        var buffer = new byte[4096]; int total = 0; int read;
        while ((read = await stream.ReadAsync(buffer.AsMemory(), token)) != 0) {
            total += read;
            if (total > 1048576) throw new InvalidDataException("Test preparation output limit exceeded.");
            if (retain) output.Write(buffer, 0, read);
        }
        if (!retain) return "";
        var bytes = output.GetBuffer();
        bool utf16 = output.Length >= 2 && ((bytes[0] == 255 && bytes[1] == 254) || (bytes[0] < 128 && bytes[1] == 0));
        return (utf16 ? Encoding.Unicode : Encoding.UTF8).GetString(bytes, 0, (int)output.Length).TrimStart('\ufeff');
    }
}}
'@
    }
    [Sshbay.TestPreparation.NativeRunner]::RunAsync($Executable, $Arguments, $InputText, $TimeoutSeconds).GetAwaiter().GetResult()
}

function Assert-UbuntuSshTestNewTarget($Plan) {
    $wsl = Join-Path ([Environment]::SystemDirectory) 'wsl.exe'
    $existing = (Invoke-UbuntuSshTestNative $wsl @('--list','--quiet')).Output.Replace([string][char]0, '').Split("`n").Trim()
    if ($existing -contains $Plan.Distro) { throw 'The test distribution is already registered; no automatic resume or overwrite is allowed.' }
    if (Test-Path -LiteralPath $Plan.PrivateRoot) { throw 'The private test storage already exists; review its provenance before a new run.' }
}

function Assert-UbuntuSshTestFreePort([int]$Port) {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $Port)
    try { $listener.Start() }
    catch { throw 'The isolated SSH test port is already in use.' }
    finally { $listener.Stop() }
}

function New-UbuntuSshTestPrivateDirectory([string]$Path) {
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $directory = [IO.DirectoryInfo]::new($Path)
    for ($parent = $directory; $parent; $parent = $parent.Parent) {
        if ($parent.Exists -and ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Test storage cannot traverse a reparse point.' }
    }
    if (-not $directory.Exists) { [IO.Directory]::CreateDirectory($Path) | Out-Null }
    $security = [Security.AccessControl.DirectorySecurity]::new()
    $security.SetAccessRuleProtection($true, $false); $security.SetOwner($user)
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($user, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
    $security.AddAccessRule($rule); Set-Acl -LiteralPath $Path -AclObject $security
    $actual = Get-Acl -LiteralPath $Path
    if (-not $actual.AreAccessRulesProtected -or -not $user.Equals($actual.GetOwner([Security.Principal.SecurityIdentifier]))) { throw 'The test directory ACL is not private.' }
    foreach ($access in $actual.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($access.AccessControlType -eq 'Allow' -and -not $user.Equals($access.IdentityReference)) { throw 'The test directory ACL allows another identity.' }
    }
}

function Save-UbuntuSshTestNewText([string]$Path, [string]$Text) {
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $bytes = [Text.Encoding]::UTF8.GetBytes($Text); $stream.Write($bytes) }
    finally { $stream.Dispose() }
}

function New-UbuntuSshTestVmStorage($Plan, [string]$ProvisionId) {
    if ($ProvisionId -cnotmatch '\A[a-f0-9]{32}\z') { throw 'VM storage requires a fresh provisioning identifier.' }
    $root = [IO.Path]::GetFullPath($Plan.VmRoot)
    $storage = Join-Path $root ('distro-' + $ProvisionId)
    for ($parent = [IO.DirectoryInfo]::new($storage); $parent; $parent = $parent.Parent) {
        if ($parent.Exists -and ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'VM storage cannot traverse a reparse point.' }
    }
    if (Test-Path -LiteralPath $storage) { throw 'The VM storage already exists; no automatic reuse or overwrite is allowed.' }
    # Keep inherited VM access and leave existing parent ACLs untouched; SSH material uses PrivateRoot.
    [IO.Directory]::CreateDirectory($root) | Out-Null
    New-Item -Path $storage -ItemType Directory -ErrorAction Stop | Out-Null
    return $storage
}

function Get-UbuntuSshTestImage($Plan, [string]$Path) {
    $handler = [Net.Http.HttpClientHandler]::new(); $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler); $client.Timeout = [TimeSpan]::FromMinutes(15)
    $deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromMinutes(15))
    $response = $null; $inputStream = $null; $outputStream = $null
    try {
        $response = $client.GetAsync($Plan.ImageUrl, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $deadline.Token).GetAwaiter().GetResult()
        if ($response.StatusCode -ne [Net.HttpStatusCode]::OK) { throw 'The pinned image source did not return HTTP 200.' }
        if ($response.Content.Headers.ContentLength -ne $Plan.ImageExpectedBytes) { throw 'The pinned image size differs from the reviewed download scope.' }
        $inputStream = $response.Content.ReadAsStream(); $outputStream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew)
        $buffer = [byte[]]::new(65536); $total = 0L
        while (($read = $inputStream.ReadAsync($buffer, 0, $buffer.Length, $deadline.Token).GetAwaiter().GetResult()) -gt 0) {
            $total += $read
            if ($total -gt $Plan.ImageExpectedBytes) { throw 'The image exceeds the reviewed exact download size.' }
            $outputStream.Write($buffer, 0, $read)
        }
        if ($total -ne $Plan.ImageExpectedBytes) { throw 'The downloaded image is incomplete or changed.' }
    } finally {
        if ($outputStream) { $outputStream.Dispose() }; if ($inputStream) { $inputStream.Dispose() }
        if ($response) { $response.Dispose() }; $client.Dispose(); $deadline.Dispose()
    }
    if ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Plan.ImageSha256) { throw 'The downloaded image SHA-256 does not match the pinned official image.' }
}

function Copy-UbuntuSshTestPinnedImage($Plan, [string]$Source, [string]$Destination) {
    Assert-UbuntuSshTestOrdinaryFile $Source ([long]::MaxValue)
    $inputStream = [IO.File]::Open($Source, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $outputStream = $null
    try {
        if ($inputStream.Length -ne $Plan.ImageExpectedBytes) { throw 'The local image size differs from the pinned official image.' }
        if ((Get-FileHash -InputStream $inputStream -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Plan.ImageSha256) {
            throw 'The local image SHA-256 does not match the pinned official image.'
        }
        for ($parent = [IO.FileInfo]::new($Destination).Directory; $parent; $parent = $parent.Parent) {
            if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Image destination paths cannot traverse reparse points.' }
        }
        $outputStream = [IO.File]::Open($Destination, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
        $inputStream.Position = 0; $inputStream.CopyTo($outputStream); $outputStream.Flush(); $outputStream.Position = 0
        if ($outputStream.Length -ne $Plan.ImageExpectedBytes -or
            (Get-FileHash -InputStream $outputStream -Algorithm SHA256).Hash.ToLowerInvariant() -ne $Plan.ImageSha256) {
            throw 'The copied image size or SHA-256 does not match the pinned official image.'
        }
    } finally {
        if ($outputStream) { $outputStream.Dispose() }; $inputStream.Dispose()
    }
}

function Write-UbuntuSshTestFailure($Plan, $State, [string]$Stage, [Exception]$Failure) {
    $State.Phase='Failed'; $State.FailedAt=[DateTimeOffset]::UtcNow.ToString('o'); $State.FailureKind=$Failure.GetType().Name; $State.FailureStage=$Stage
    foreach ($property in @('NativeExitCode','DiagnosticCodes')) { $State.Remove($property) }
    $nativeFailure=$Failure
    while ($nativeFailure -and $nativeFailure.GetType().FullName -ne 'Sshbay.TestPreparation.NativeFailureException') { $nativeFailure=$nativeFailure.InnerException }
    if ($nativeFailure) { $State.NativeExitCode=$nativeFailure.ExitCode; $State.DiagnosticCodes=@($nativeFailure.DiagnosticCodes) }
    try { [IO.File]::WriteAllText((Join-Path $Plan.PrivateRoot 'state.json'), ($State | ConvertTo-Json), [Text.UTF8Encoding]::new($false)) } catch { }
    Write-Warning "Preparation stopped at $Stage. Existing artifacts and any registered test guest are retained; inspect before retry. No automatic repair or cleanup runs."
}

function Assert-UbuntuSshTestPreparedState($Plan, [Collections.IDictionary]$State) {
    $scope=Get-UbuntuSshTestPlan
    if ($State.Kind -cne 'SshbayIsolatedUbuntuSshTest' -or $State.Version -ne 1 -or
        $State.Distro -cne 'SSHBay-SSH-Test' -or $Plan.Distro -cne 'SSHBay-SSH-Test' -or
        $State.ImageSha256 -cne $scope.ImageSha256 -or $Plan.ImageSha256 -cne $scope.ImageSha256 -or
        $Plan.Port -ne 40222 -or $Plan.Account -cne 'vpsreader' -or
        $State.ProvisionId -cnotmatch '\A[a-f0-9]{32}\z') {
        throw 'The prepared target provenance does not match this isolated test scope.'
    }
    if ($State.Phase -cnotin @('Failed','Preparing')) { throw 'An already-ready or unrecognized target cannot be completed again.' }
    $created=[DateTimeOffset]::MinValue
    if (-not [DateTimeOffset]::TryParse($State.CreatedAt,[ref]$created)) { throw 'The prepared target creation time is invalid.' }
}

function Assert-UbuntuSshTestGuestProof([Collections.IDictionary]$State, [string]$Proof) {
    $lines=$Proof.Trim().Split("`n").Trim()
    if ($lines.Count -ne 2 -or $lines[0] -cne $State.ProvisionId) { throw 'The imported guest marker does not match the prepared target.' }
    if ($lines[1] -cne 'PRISTINE') { throw 'The guest is already ready or partially provisioned; automatic completion is refused.' }
}

function Assert-UbuntuSshTestOrdinaryFile([string]$Path, [long]$MaximumBytes) {
    $file=[IO.FileInfo]::new($Path)
    if (-not $file.Exists -or $file.Length -gt $MaximumBytes -or ($file.Attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Device))) {
        throw 'An expected ordinary prepared-target file is missing or unsafe.'
    }
    for ($parent=$file.Directory; $parent; $parent=$parent.Parent) {
        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Prepared-target paths cannot traverse reparse points.' }
    }
}

function Read-UbuntuSshTestPublicKey($Plan) {
    $key=Join-Path $Plan.PrivateRoot 'client_ed25519'
    Assert-UbuntuSshTestOrdinaryFile $key 4096
    Assert-UbuntuSshTestOrdinaryFile ($key+'.pub') 512
    $publicKey=[IO.File]::ReadAllText($key+'.pub').Trim()
    if ($publicKey -notmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,3} sshbay-ssh-test$') { throw 'The public test key has an unexpected format.' }
    return $publicKey
}

function Get-UbuntuSshTestReadyState([Collections.IDictionary]$State) {
    # Ready consumers reject unknown fields; preparation diagnostics stay outside this contract.
    $ready=[ordered]@{}
    foreach ($property in @('Kind','Version','Distro','ProvisionId','Phase','Alias','PeerAlias','Port','Account','HostFingerprint','ConfigFile','EmptyConfigFile','MismatchConfigFile','ImageSha256','CreatedAt','KeepAliveProcessId')) { $ready[$property]=$State[$property] }
    return $ready
}

function Invoke-UbuntuSshTestCompletion($Plan, [Collections.IDictionary]$state, [string]$publicKey) {
    $root=$Plan.PrivateRoot; $provisionId=$state.ProvisionId; $statePath=Join-Path $root 'state.json'
    $wsl = Join-Path ([Environment]::SystemDirectory) 'wsl.exe'
    $keygen = Join-Path ([Environment]::SystemDirectory) 'OpenSSH/ssh-keygen.exe'
    $keyPath = Join-Path $root 'client_ed25519'
    $stage = 'ProvisionGuest'
    try {
    $guest = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Initialize-UbuntuSshTest.sh')).Replace("`r`n", "`n")
    Invoke-UbuntuSshTestNative $wsl @('--distribution',$Plan.Distro,'--user','root','--cd','/','--exec','/usr/bin/timeout','--signal=TERM','--kill-after=10s','1100s','/bin/sh','-s','--',$provisionId,[string]$Plan.Port,$publicKey) -InputText $guest -TimeoutSeconds 1200 | Out-Null
    $packagePlan = (Invoke-UbuntuSshTestNative $wsl @('--distribution',$Plan.Distro,'--user','root','--cd','/','--exec','/usr/bin/cat','/var/log/sshbay-ssh-test-package-plan')).Output
    Save-UbuntuSshTestNewText (Join-Path $root 'package-plan.txt') $packagePlan
    $stage = 'RestartTestGuest'
    Invoke-UbuntuSshTestNative $wsl @('--terminate',$Plan.Distro) | Out-Null
    $readiness = 'i=0; until systemctl --quiet is-active sshbay-test-sshd.service sshbay-qualification.service; do i=$((i+1)); test "$i" -lt 30 || exit 1; sleep 1; done'
    Invoke-UbuntuSshTestNative $wsl @('--distribution',$Plan.Distro,'--user','root','--cd','/','--exec','/bin/sh','-c',$readiness) | Out-Null
    $stage = 'RetainGuestSession'
    $keepAlive = [Diagnostics.ProcessStartInfo]::new($wsl)
    $keepAlive.UseShellExecute=$false; $keepAlive.CreateNoWindow=$true
    foreach ($arg in @('--distribution',$Plan.Distro,'--user','vpsreader','--cd','/','--exec','/usr/bin/sleep','infinity')) { $keepAlive.ArgumentList.Add($arg) }
    $keepAliveProcess = [Diagnostics.Process]::Start($keepAlive)
    if (-not $keepAliveProcess) { throw 'Could not retain the isolated test guest session.' }
    $state.KeepAliveProcessId = $keepAliveProcess.Id; $keepAliveProcess.Dispose()
    $stage = 'VerifyPublicHostIdentity'
    $hostKey = (Invoke-UbuntuSshTestNative $wsl @('--distribution',$Plan.Distro,'--user','root','--cd','/','--exec','/usr/bin/cat','/etc/ssh/ssh_host_ed25519_key.pub')).Output.Trim()
    if ($hostKey -notmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,3}(?: [^\r\n]+)?$') { throw 'The guest public host key has an unexpected format.' }
    $hostPublicPath = Join-Path $root 'host-public-key.pub'
    Save-UbuntuSshTestNewText $hostPublicPath ($hostKey + "`n")
    $fingerprint = (Invoke-UbuntuSshTestNative $keygen @('-lf',$hostPublicPath,'-E','sha256')).Output
    if ($fingerprint -notmatch '\b(SHA256:[A-Za-z0-9+/]{43})\b') { throw 'The public host fingerprint is unavailable.' }
    $state.HostFingerprint = $Matches[1]
    $nativeUser = (Join-Path ([Environment]::GetFolderPath('UserProfile')) '.ssh/config').Replace('\','/')
    $nativeSystem = (Join-Path $env:ProgramData 'ssh/ssh_config').Replace('\','/')
    $stage = 'WriteSeparateTestTrust'
    foreach ($mode in @('ssh','ssh-empty','ssh-mismatch')) {
        $directory = Join-Path $root $mode; New-UbuntuSshTestPrivateDirectory $directory
        $known = Join-Path $directory 'known_hosts'
        $knownLine = if ($mode -eq 'ssh') { "[127.0.0.1]:40222 $hostKey`n" } elseif ($mode -eq 'ssh-mismatch') { "[127.0.0.1]:40222 $publicKey`n" } else { '' }
        Save-UbuntuSshTestNewText $known $knownLine
        $config = @"
Host sshbay-ssh-test sshbay-ssh-test-peer
  HostName 127.0.0.1
  User vpsreader
  Port 40222
  IdentityFile "$($keyPath.Replace('\','/'))"
  IdentitiesOnly yes
  UserKnownHostsFile "$($known.Replace('\','/'))"
  GlobalKnownHostsFile none
  StrictHostKeyChecking yes
  UpdateHostKeys no
Host *
Include "$nativeUser"
Host *
Include "$nativeSystem"
"@
        $configPath = Join-Path $directory 'config'; Save-UbuntuSshTestNewText $configPath ($config.Replace("`r`n", "`n") + "`n")
        $property = if ($mode -eq 'ssh') { 'ConfigFile' } elseif ($mode -eq 'ssh-empty') { 'EmptyConfigFile' } else { 'MismatchConfigFile' }
        $state[$property] = $configPath
    }
    $state.Alias=$Plan.Alias; $state.PeerAlias=$Plan.PeerAlias; $state.Port=$Plan.Port; $state.Account=$Plan.Account; $state.Phase='Ready'
    $ready=Get-UbuntuSshTestReadyState $state
    [IO.File]::WriteAllText($statePath, ($ready | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
    Write-Output ('Isolated Ubuntu SSH test target is ready. State: ' + $statePath)
    Write-Output ('Verified through the direct guest console: ' + $state.HostFingerprint)
    Write-Output 'CPU/RAM/kernel readings describe the shared WSL VM; filesystem and services belong to the separate test guest.'
    } catch {
        Write-UbuntuSshTestFailure $Plan $state $stage $_.Exception
        throw
    }
}

function Invoke-UbuntuSshTestCompletePreparedTarget($Plan) {
    if (-not $IsWindows) { throw 'The isolated test preparation requires Windows.' }
    if ([IO.Path]::GetFullPath($Plan.PrivateRoot) -cne [IO.Path]::GetFullPath((Get-UbuntuSshTestPlan).PrivateRoot)) {
        throw 'Prepared completion is limited to the fixed private test root.'
    }
    Assert-UbuntuSshTestFreePort $Plan.Port
    $statePath=Join-Path $Plan.PrivateRoot 'state.json'
    Assert-UbuntuSshTestOrdinaryFile $statePath 16384
    $state=[IO.File]::ReadAllText($statePath) | ConvertFrom-Json -AsHashtable
    Assert-UbuntuSshTestPreparedState $Plan $state
    foreach ($name in @('package-plan.txt','host-public-key.pub','ssh','ssh-empty','ssh-mismatch')) {
        if (Test-Path -LiteralPath (Join-Path $Plan.PrivateRoot $name)) { throw 'Prepared target completion would overwrite existing output.' }
    }
    $wsl=Join-Path ([Environment]::SystemDirectory) 'wsl.exe'
    $registered=(Invoke-UbuntuSshTestNative $wsl @('--list','--quiet')).Output.Replace([string][char]0,'').Split("`n").Trim()
    if ($registered -cnotcontains 'SSHBay-SSH-Test') { throw 'The prepared test distribution is not registered; this mode never imports it.' }
    $probe='printf "%s\n" "$(cat /etc/sshbay-ssh-test)"; if test -e /etc/sshbay-ssh-test-ready; then echo READY; elif test -e /home/vpsreader || test -e /etc/ssh/ssh_host_ed25519_key; then echo PARTIAL; else echo PRISTINE; fi'
    $proof=(Invoke-UbuntuSshTestNative $wsl @('--distribution','SSHBay-SSH-Test','--user','root','--cd','/','--exec','/bin/sh','-c',$probe)).Output
    Assert-UbuntuSshTestGuestProof $state $proof
    $publicKey=Read-UbuntuSshTestPublicKey $Plan
    Invoke-UbuntuSshTestCompletion $Plan $state $publicKey
}

function Invoke-UbuntuSshTestProvision($Plan, [string]$SourceImage) {
    if (-not $IsWindows) { throw 'The isolated test preparation requires Windows.' }
    Assert-UbuntuSshTestNewTarget $Plan
    Assert-UbuntuSshTestFreePort $Plan.Port
    foreach ($storageRoot in @($Plan.PrivateRoot, $Plan.VmRoot)) {
        $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($storageRoot))
        if ($drive.AvailableFreeSpace -lt 6GB) { throw 'At least 6 GiB free space is required for the separate image, import archive and guest disk.' }
    }
    New-UbuntuSshTestPrivateDirectory $Plan.PrivateRoot
    $root=$Plan.PrivateRoot; $provisionId=[Guid]::NewGuid().ToString('N')
    $state=[ordered]@{ Kind='SshbayIsolatedUbuntuSshTest'; Version=1; Distro=$Plan.Distro; ProvisionId=$provisionId
        Phase='Preparing'; ImageSha256=$Plan.ImageSha256; CreatedAt=[DateTimeOffset]::UtcNow.ToString('o') }
    Save-UbuntuSshTestNewText (Join-Path $root 'state.json') ($state | ConvertTo-Json)
    $stage='DownloadImage'
    try {
        $image=Join-Path $root 'ubuntu-24.04.5.wsl'; $derived=Join-Path $root 'preseeded-test.tar'
        if ($SourceImage) {
            $stage='CopySourceImage'
            Write-Output 'Verifying and copying the pinned local Ubuntu image into private test storage.'
            Copy-UbuntuSshTestPinnedImage $Plan $SourceImage $image
        } else {
            Write-Output 'Downloading the approved pinned Ubuntu image into private test storage.'
            Get-UbuntuSshTestImage $Plan $image
        }
        $stage='PrepareImportArchive'
        . (Join-Path $PSScriptRoot 'Prepare-UbuntuSshTestImage.ps1')
        Write-UbuntuSshTestImage -Source $image -Destination $derived -ProvisionId $provisionId
        $keygen=Join-Path ([Environment]::SystemDirectory) 'OpenSSH/ssh-keygen.exe'
        $stage='CreateClientTestKey'
        Invoke-UbuntuSshTestNative $keygen @('-q','-t','ed25519','-N','','-C','sshbay-ssh-test','-f',(Join-Path $root 'client_ed25519')) | Out-Null
        $publicKey=Read-UbuntuSshTestPublicKey $Plan
        $stage='CreateVmStorage'
        $state.VmStoragePath=New-UbuntuSshTestVmStorage $Plan $provisionId
        [IO.File]::WriteAllText((Join-Path $root 'state.json'), ($state | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
        $stage='ImportDistribution'
        $wsl=Join-Path ([Environment]::SystemDirectory) 'wsl.exe'
        Invoke-UbuntuSshTestNative $wsl @('--import',$Plan.Distro,$state.VmStoragePath,$derived,'--version','2') -TimeoutSeconds 300 | Out-Null
    } catch { Write-UbuntuSshTestFailure $Plan $state $stage $_.Exception; throw }
    Invoke-UbuntuSshTestCompletion $Plan $state $publicKey
}

$plan = Get-UbuntuSshTestPlan
if ($PSBoundParameters.ContainsKey('SourceImage') -and
    (-not $Provision -or $CompletePreparedTarget -or [string]::IsNullOrWhiteSpace($SourceImage))) {
    throw 'SourceImage requires fresh -Provision and cannot be used with prepared-target completion.'
}
if ($Provision -and $CompletePreparedTarget) { throw 'Choose fresh provisioning or completion of an already imported target.' }
if ($CompletePreparedTarget) { Invoke-UbuntuSshTestCompletePreparedTarget $plan; return }
if (-not $Provision) { $plan; return }
if ($ApprovedDownloadScope -cne $plan.ApprovalScope) { throw 'Provisioning requires explicit additional download scope approval: -ApprovedDownloadScope Ubuntu24.04.5-SSH-Test-v1.' }
Invoke-UbuntuSshTestProvision $plan $SourceImage
