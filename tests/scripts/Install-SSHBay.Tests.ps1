#requires -Version 7.3
$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$psInstaller = Join-Path $projectRoot 'scripts/install.ps1'
$shInstaller = Join-Path $projectRoot 'scripts/install.sh'

if (-not (Test-Path -LiteralPath $psInstaller)) {
    throw "Missing PowerShell installer script: $psInstaller"
}
if (-not (Test-Path -LiteralPath $shInstaller)) {
    throw "Missing shell installer script: $shInstaller"
}

# 1. Syntax & LF/BOM hygiene checks
$tokens = $null
$errors = $null
[void][Management.Automation.Language.Parser]::ParseFile($psInstaller, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) {
    throw ("PowerShell parse errors in scripts/install.ps1:`n" + ($errors | Out-String))
}

$shBytes = [System.IO.File]::ReadAllBytes($shInstaller)
if ($shBytes.Length -ge 3 -and $shBytes[0] -eq 0xEF -and $shBytes[1] -eq 0xBB -and $shBytes[2] -eq 0xBF) {
    throw 'scripts/install.sh must not contain a UTF-8 BOM.'
}
if ($shBytes -contains 0x0D) {
    throw 'scripts/install.sh must use LF-only line endings (found CR byte 0x0D).'
}

$gitBash = 'C:\Program Files\Git\bin\bash.exe'
if (-not (Test-Path -LiteralPath $gitBash)) {
    $bashCmd = Get-Command bash -ErrorAction SilentlyContinue
    if ($bashCmd) { $gitBash = $bashCmd.Source } else { throw 'bash executable not found for install.sh tests.' }
}

& $gitBash -n ($shInstaller -replace '\\', '/')
if ($LASTEXITCODE -ne 0) {
    throw 'bash -n syntax check failed for scripts/install.sh.'
}
Write-Output 'PASS syntax and LF-only hygiene for scripts/install.ps1 and scripts/install.sh'

# 2. Spin up isolated loopback HTTP fixture server on 127.0.0.1:<freePort>
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sshbay-installer-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$serverProc = $null

try {
    $exeBytes = [System.Text.Encoding]::ASCII.GetBytes('SSHBay-Mock-NSIS-Installer-v0.1.0')
    $msiBytes = [System.Text.Encoding]::ASCII.GetBytes('SSHBay-Mock-WiX-MSI-Installer-v0.1.0')
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        $exeHash = ([BitConverter]::ToString($sha256.ComputeHash($exeBytes)) -replace '-', '').ToLowerInvariant()
        $msiHash = ([BitConverter]::ToString($sha256.ComputeHash($msiBytes)) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha256.Dispose()
    }

    $portFile = Join-Path $tempRoot 'port.txt'
    $logFile = Join-Path $tempRoot 'requests.log'
    $serverScript = Join-Path $tempRoot 'fixture_server.py'

    $pySource = @"
import http.server
import json
import sys

PORT_FILE = sys.argv[1]
LOG_FILE = sys.argv[2]
EXE_BYTES = b'SSHBay-Mock-NSIS-Installer-v0.1.0'
MSI_BYTES = b'SSHBay-Mock-WiX-MSI-Installer-v0.1.0'
GOOD_SUMS = (
    '$exeHash  SSHBay_0.1.0_x64-setup.exe\n'
    '$msiHash  SSHBay_0.1.0_x64_en-US.msi\n'
).encode('ascii')
BAD_SUMS = (
    '0' * 64 + '  SSHBay_0.1.0-tampered_x64-setup.exe\n'
    + '0' * 64 + '  SSHBay_0.1.0-tampered_x64_en-US.msi\n'
).encode('ascii')
EMPTY_SUMS = b''
TRAVERSAL_SUMS = (
    'a' * 64 + '  ../../evil.AppImage\n'
    + 'a' * 64 + '  ../../evil_x64.dmg\n'
).encode('ascii')

ROUTES = {
    '/api/releases/latest': (200, 'application/json', json.dumps({'tag_name': 'v0.1.0'}).encode('utf-8')),
    '/releases/download/v0.1.0/SSHBay_0.1.0_x64-setup.exe': (200, 'application/octet-stream', EXE_BYTES),
    '/releases/download/v0.1.0/SSHBay_0.1.0_x64_en-US.msi': (200, 'application/octet-stream', MSI_BYTES),
    '/releases/download/v0.1.0/SHA256SUMS.txt': (200, 'text/plain', GOOD_SUMS),
    '/releases/download/v0.1.0-tampered/SSHBay_0.1.0-tampered_x64-setup.exe': (200, 'application/octet-stream', EXE_BYTES),
    '/releases/download/v0.1.0-tampered/SSHBay_0.1.0-tampered_x64_en-US.msi': (200, 'application/octet-stream', MSI_BYTES),
    '/releases/download/v0.1.0-tampered/SHA256SUMS.txt': (200, 'text/plain', BAD_SUMS),
    '/releases/download/v0.1.0-empty/SHA256SUMS.txt': (200, 'text/plain', EMPTY_SUMS),
    '/releases/download/v0.1.0-traversal/SHA256SUMS.txt': (200, 'text/plain', TRAVERSAL_SUMS),
}

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(self.path + '\n')
        item = ROUTES.get(self.path)
        if not item:
            self.send_response(404)
            self.end_headers()
            return
        code, ctype, body = item
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return

srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
with open(PORT_FILE, 'w', encoding='utf-8') as f:
    f.write(str(srv.server_address[1]))
srv.serve_forever()
"@
    [System.IO.File]::WriteAllText($serverScript, $pySource, [System.Text.UTF8Encoding]::new($false))

    $pythonExe = (Get-Command python -ErrorAction Stop).Source
    $serverProc = Start-Process -FilePath $pythonExe -ArgumentList @($serverScript, $portFile, $logFile) -PassThru -WindowStyle Hidden

    $deadline = [DateTime]::UtcNow.AddSeconds(10)
    while (-not (Test-Path -LiteralPath $portFile) -or [string]::IsNullOrWhiteSpace((Get-Content -LiteralPath $portFile -Raw))) {
        if ([DateTime]::UtcNow -gt $deadline) { throw 'Timed out waiting for loopback fixture server.' }
        Start-Sleep -Milliseconds 50
    }
    $port = [int](Get-Content -LiteralPath $portFile -Raw).Trim()
    $baseReleases = "http://127.0.0.1:$port/releases"
    $baseApi = "http://127.0.0.1:$port/api/releases/latest"

    function Reset-Log {
        Set-Content -LiteralPath $logFile -Value '' -NoNewline -Encoding ascii
    }

    function Get-LogLines {
        if (-not (Test-Path -LiteralPath $logFile)) { return @() }
        return @(Get-Content -LiteralPath $logFile | Where-Object { $_ -ne '' })
    }

    function Invoke-ShellCommand {
        param(
            [string]$Exe,
            [string[]]$Arguments,
            [hashtable]$EnvMap
        )
        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $Exe
        foreach ($arg in $Arguments) {
            [void]$psi.ArgumentList.Add($arg)
        }
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        foreach ($k in $EnvMap.Keys) {
            if ($null -eq $EnvMap[$k]) {
                $psi.Environment.Remove($k) | Out-Null
            } else {
                $psi.Environment[$k] = [string]$EnvMap[$k]
            }
        }
        $proc = [System.Diagnostics.Process]::Start($psi)
        try {
            $stderrTask = $proc.StandardError.ReadToEndAsync()
            $stdout = $proc.StandardOutput.ReadToEnd()
            $stderr = $stderrTask.GetAwaiter().GetResult()
            $proc.WaitForExit()
            return [pscustomobject]@{
                ExitCode = $proc.ExitCode
                StdOut   = $stdout
                StdErr   = $stderr
            }
        } finally {
            $proc.Dispose()
        }
    }

    # 3. Test install.ps1 via piped Invoke-Expression on BOTH pwsh and Windows PowerShell 5.1
    foreach ($shellName in @('pwsh', 'powershell.exe')) {
        $shellCmd = Get-Command $shellName -ErrorAction Stop
        $outDir = Join-Path $tempRoot ("ps-iex-" + ($shellName -replace '\.exe$', ''))
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
        Reset-Log
        $res = Invoke-ShellCommand -Exe $shellCmd.Source -Arguments @(
            '-NoProfile', '-Command',
            "`$script = Get-Content -LiteralPath '$psInstaller' -Raw; Invoke-Expression `$script"
        ) -EnvMap @{
            SSHBAY_API_URL       = $baseApi
            SSHBAY_RELEASES_URL  = $baseReleases
            SSHBAY_DOWNLOAD_ONLY = '1'
            SSHBAY_OUT_DIR       = $outDir
            SSHBAY_VERSION       = $null
            SSHBAY_FORMAT        = $null
        }
        if ($res.ExitCode -ne 0) {
            throw "$shellName piped iex failed (exit $($res.ExitCode)):`n$($res.StdOut)`n$($res.StdErr)"
        }
        $expectedFile = Join-Path $outDir 'SSHBay_0.1.0_x64-setup.exe'
        if (-not (Test-Path -LiteralPath $expectedFile)) {
            throw "$shellName piped iex did not produce $expectedFile"
        }
        $actualHash = (Get-FileHash -LiteralPath $expectedFile -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -cne $exeHash) {
            throw "$shellName downloaded file hash mismatch."
        }
    }
    Write-Output 'PASS install.ps1 piped iex download and SHA-256 verification on pwsh and Windows PowerShell 5.1'

    # 4. Test install.ps1 MSI + pinned version (skips /api/releases/latest)
    $msiOutDir = Join-Path $tempRoot 'ps-msi-param'
    New-Item -ItemType Directory -Path $msiOutDir -Force | Out-Null
    Reset-Log
    $msiRes = Invoke-ShellCommand -Exe (Get-Command pwsh).Source -Arguments @(
        '-NoProfile', '-File', $psInstaller,
        '-Version', 'v0.1.0', '-Format', 'msi', '-DownloadOnly', '-OutDir', $msiOutDir
    ) -EnvMap @{
        SSHBAY_API_URL      = $baseApi
        SSHBAY_RELEASES_URL = $baseReleases
        SSHBAY_VERSION      = $null
        SSHBAY_FORMAT       = $null
    }
    if ($msiRes.ExitCode -ne 0) {
        throw "install.ps1 -Format msi failed:`n$($msiRes.StdOut)`n$($msiRes.StdErr)"
    }
    $msiFile = Join-Path $msiOutDir 'SSHBay_0.1.0_x64_en-US.msi'
    if (-not (Test-Path -LiteralPath $msiFile)) {
        throw "Expected MSI output not found: $msiFile"
    }
    if ((Get-LogLines) -contains '/api/releases/latest') {
        throw 'Pinned -Version must skip /api/releases/latest lookup.'
    }
    Write-Output 'PASS install.ps1 -Format msi and -Version pinning skip GitHub API lookup'

    # 5. Test install.ps1 fail-closed security checks
    $tamperOut = Join-Path $tempRoot 'ps-tamper'
    New-Item -ItemType Directory -Path $tamperOut -Force | Out-Null
    $tamperRes = Invoke-ShellCommand -Exe (Get-Command pwsh).Source -Arguments @(
        '-NoProfile', '-File', $psInstaller,
        '-Version', 'v0.1.0-tampered', '-DownloadOnly', '-OutDir', $tamperOut
    ) -EnvMap @{
        SSHBAY_API_URL      = $baseApi
        SSHBAY_RELEASES_URL = $baseReleases
    }
    if ($tamperRes.ExitCode -eq 0 -or @(Get-ChildItem -LiteralPath $tamperOut).Count -gt 0) {
        throw 'install.ps1 failed to reject tampered SHA-256 checksum.'
    }

    foreach ($badVer in @('../1.0.0', 'v0.1.0;calc')) {
        $badVerRes = Invoke-ShellCommand -Exe (Get-Command pwsh).Source -Arguments @(
            '-NoProfile', '-File', $psInstaller,
            '-Version', $badVer, '-DownloadOnly', '-OutDir', $tamperOut
        ) -EnvMap @{
            SSHBAY_API_URL      = $baseApi
            SSHBAY_RELEASES_URL = $baseReleases
        }
        if ($badVerRes.ExitCode -eq 0) {
            throw "install.ps1 accepted unsafe version string: $badVer"
        }
    }

    $badUrlRes = Invoke-ShellCommand -Exe (Get-Command pwsh).Source -Arguments @(
        '-NoProfile', '-File', $psInstaller,
        '-Version', 'v0.1.0', '-DownloadOnly', '-OutDir', $tamperOut
    ) -EnvMap @{
        SSHBAY_RELEASES_URL = 'http://example.com/releases'
    }
    if ($badUrlRes.ExitCode -eq 0) {
        throw 'install.ps1 accepted non-HTTPS non-loopback releases URL.'
    }
    Write-Output 'PASS install.ps1 fail-closed checks (SHA-256 mismatch, bad version, non-HTTPS URL)'

    # 6. Test install.sh via Git Bash (WSL/Windows .exe + .msi, tamper refusal, Planned macOS/Linux)
    $shUnixPath = $shInstaller -replace '\\', '/'
    $shExeOut = Join-Path $tempRoot 'sh-exe'
    New-Item -ItemType Directory -Path $shExeOut -Force | Out-Null
    Reset-Log
    $shExeRes = Invoke-ShellCommand -Exe $gitBash -Arguments @(
        $shUnixPath, '--download-only', '--out-dir', ($shExeOut -replace '\\', '/')
    ) -EnvMap @{
        SSHBAY_API_URL      = $baseApi
        SSHBAY_RELEASES_URL = $baseReleases
        SSHBAY_OS_OVERRIDE  = 'wsl'
        SSHBAY_VERSION      = $null
        SSHBAY_FORMAT       = $null
    }
    if ($shExeRes.ExitCode -ne 0) {
        throw "install.sh WSL .exe download failed:`n$($shExeRes.StdOut)`n$($shExeRes.StdErr)"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $shExeOut 'SSHBay_0.1.0_x64-setup.exe'))) {
        throw 'install.sh did not write verified .exe artifact.'
    }

    $shMsiOut = Join-Path $tempRoot 'sh-msi'
    New-Item -ItemType Directory -Path $shMsiOut -Force | Out-Null
    Reset-Log
    $shMsiRes = Invoke-ShellCommand -Exe $gitBash -Arguments @(
        $shUnixPath, '--version', 'v0.1.0', '--format', 'msi', '--download-only', '--out-dir', ($shMsiOut -replace '\\', '/')
    ) -EnvMap @{
        SSHBAY_API_URL      = $baseApi
        SSHBAY_RELEASES_URL = $baseReleases
        SSHBAY_OS_OVERRIDE  = 'windows'
    }
    if ($shMsiRes.ExitCode -ne 0) {
        throw "install.sh MSI download failed:`n$($shMsiRes.StdOut)`n$($shMsiRes.StdErr)"
    }
    if (-not (Test-Path -LiteralPath (Join-Path $shMsiOut 'SSHBay_0.1.0_x64_en-US.msi'))) {
        throw 'install.sh did not write verified .msi artifact.'
    }
    if ((Get-LogLines) -contains '/api/releases/latest') {
        throw 'install.sh --version must skip /api/releases/latest lookup.'
    }

    $shTamperOut = Join-Path $tempRoot 'sh-tamper'
    New-Item -ItemType Directory -Path $shTamperOut -Force | Out-Null
    $shTamperRes = Invoke-ShellCommand -Exe $gitBash -Arguments @(
        $shUnixPath, '--version', 'v0.1.0-tampered', '--download-only', '--out-dir', ($shTamperOut -replace '\\', '/')
    ) -EnvMap @{
        SSHBAY_API_URL      = $baseApi
        SSHBAY_RELEASES_URL = $baseReleases
        SSHBAY_OS_OVERRIDE  = 'wsl'
    }
    if ($shTamperRes.ExitCode -eq 0 -or @(Get-ChildItem -LiteralPath $shTamperOut).Count -gt 0) {
        throw 'install.sh failed to reject tampered SHA-256 checksum.'
    }

    $shBadVerRes = Invoke-ShellCommand -Exe $gitBash -Arguments @(
        $shUnixPath, '--version', '../evil', '--download-only', '--out-dir', ($shTamperOut -replace '\\', '/')
    ) -EnvMap @{
        SSHBAY_API_URL      = $baseApi
        SSHBAY_RELEASES_URL = $baseReleases
        SSHBAY_OS_OVERRIDE  = 'wsl'
    }
    if ($shBadVerRes.ExitCode -eq 0) {
        throw 'install.sh accepted unsafe --version string.'
    }

    foreach ($plannedOs in @('darwin', 'linux')) {
        $plannedRes = Invoke-ShellCommand -Exe $gitBash -Arguments @(
            $shUnixPath, '--version', 'v0.1.0', '--download-only', '--out-dir', ($shTamperOut -replace '\\', '/')
        ) -EnvMap @{
            SSHBAY_API_URL       = $baseApi
            SSHBAY_RELEASES_URL  = $baseReleases
            SSHBAY_OS_OVERRIDE   = $plannedOs
            SSHBAY_ARCH_OVERRIDE = 'x64'
        }
        $combined = $plannedRes.StdOut + "`n" + $plannedRes.StdErr
        if ($plannedRes.ExitCode -eq 0 -or $combined -notmatch 'Planned') {
            throw "install.sh did not exit cleanly with Planned notice for ${plannedOs}:`n$combined"
        }

        $travRes = Invoke-ShellCommand -Exe $gitBash -Arguments @(
            $shUnixPath, '--version', 'v0.1.0-traversal', '--download-only', '--out-dir', ($shTamperOut -replace '\\', '/')
        ) -EnvMap @{
            SSHBAY_API_URL       = $baseApi
            SSHBAY_RELEASES_URL  = $baseReleases
            SSHBAY_OS_OVERRIDE   = $plannedOs
            SSHBAY_ARCH_OVERRIDE = 'x64'
        }
        if ($travRes.ExitCode -eq 0) {
            throw "install.sh accepted path-traversal asset name on ${plannedOs}."
        }
    }

    $shBadUrlRes = Invoke-ShellCommand -Exe $gitBash -Arguments @(
        $shUnixPath, '--version', 'v0.1.0', '--download-only', '--out-dir', ($shTamperOut -replace '\\', '/')
    ) -EnvMap @{
        SSHBAY_RELEASES_URL = 'http://example.com/releases'
        SSHBAY_OS_OVERRIDE  = 'wsl'
    }
    if ($shBadUrlRes.ExitCode -eq 0) {
        throw 'install.sh accepted non-HTTPS non-loopback releases URL.'
    }

    $shEmptySumsRes = Invoke-ShellCommand -Exe $gitBash -Arguments @(
        $shUnixPath, '--version', 'v0.1.0-empty', '--download-only', '--out-dir', ($shTamperOut -replace '\\', '/')
    ) -EnvMap @{
        SSHBAY_API_URL      = $baseApi
        SSHBAY_RELEASES_URL = $baseReleases
        SSHBAY_OS_OVERRIDE  = 'wsl'
    }
    if ($shEmptySumsRes.ExitCode -eq 0) {
        throw 'install.sh accepted empty SHA256SUMS.txt.'
    }

    $shBadFmtRes = Invoke-ShellCommand -Exe $gitBash -Arguments @(
        $shUnixPath, '--version', 'v0.1.0', '--format', 'bogus', '--download-only', '--out-dir', ($shTamperOut -replace '\\', '/')
    ) -EnvMap @{
        SSHBAY_API_URL      = $baseApi
        SSHBAY_RELEASES_URL = $baseReleases
        SSHBAY_OS_OVERRIDE  = 'linux'
    }
    if ($shBadFmtRes.ExitCode -eq 0) {
        throw 'install.sh accepted invalid --format on linux.'
    }

    $psEmptySumsRes = Invoke-ShellCommand -Exe (Get-Command pwsh).Source -Arguments @(
        '-NoProfile', '-File', $psInstaller,
        '-Version', 'v0.1.0-empty', '-DownloadOnly', '-OutDir', $tamperOut
    ) -EnvMap @{
        SSHBAY_API_URL      = $baseApi
        SSHBAY_RELEASES_URL = $baseReleases
    }
    if ($psEmptySumsRes.ExitCode -eq 0) {
        throw 'install.ps1 accepted empty SHA256SUMS.txt.'
    }

    $psScopeRes = Invoke-ShellCommand -Exe (Get-Command pwsh).Source -Arguments @(
        '-NoProfile', '-Command',
        "`$ErrorActionPreference = 'Continue'; `$s = Get-Content -LiteralPath '$psInstaller' -Raw; Invoke-Expression `$s; Write-Output ('EAP=' + `$ErrorActionPreference)"
    ) -EnvMap @{
        SSHBAY_API_URL       = $baseApi
        SSHBAY_RELEASES_URL  = $baseReleases
        SSHBAY_VERSION       = 'v0.1.0'
        SSHBAY_DOWNLOAD_ONLY = '1'
        SSHBAY_OUT_DIR       = $msiOutDir
    }
    if ($psScopeRes.ExitCode -ne 0 -or $psScopeRes.StdOut -notmatch 'EAP=Continue') {
        throw "install.ps1 leaked ErrorActionPreference into caller scope:`n$($psScopeRes.StdOut)`n$($psScopeRes.StdErr)"
    }
    Write-Output 'PASS install.sh WSL/Windows .exe/.msi verification, tamper/traversal/URL/format refusal, Planned notices, and PS scope isolation'
} finally {
    if ($null -ne $serverProc -and -not $serverProc.HasExited) {
        try { $serverProc.Kill() } catch {}
    }
    if ($null -ne $serverProc) {
        try { $serverProc.Dispose() } catch {}
    }
    Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
}
