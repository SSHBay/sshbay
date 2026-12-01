#requires -Version 7.3
$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$prepareScript = Join-Path $projectRoot 'scripts/Prepare-ReleaseVersion.ps1'
$gatesScript = Join-Path $projectRoot 'scripts/Check-ReleaseGates.ps1'

foreach ($scriptPath in @($prepareScript, $gatesScript)) {
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "Missing script: $scriptPath"
    }
    $tokens = $null
    $errors = $null
    [void][Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) {
        throw ("PowerShell parse errors in ${scriptPath}:`n" + ($errors | Out-String))
    }
}
Write-Output 'PASS PowerShell AST syntax checks for Prepare-ReleaseVersion.ps1 and Check-ReleaseGates.ps1'

function Invoke-Prepare {
    param([string[]]$ScriptArgs)
    $psi = [System.Diagnostics.ProcessStartInfo]::new('pwsh')
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.ArgumentList.Add('-NoProfile')
    $psi.ArgumentList.Add('-ExecutionPolicy')
    $psi.ArgumentList.Add('Bypass')
    $psi.ArgumentList.Add('-File')
    $psi.ArgumentList.Add($prepareScript)
    foreach ($a in $ScriptArgs) { $psi.ArgumentList.Add($a) }

    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $proc.StandardError.ReadToEnd()
    $proc.WaitForExit()
    return [pscustomobject]@{
        ExitCode = $proc.ExitCode
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

# 1. Live repository parity and changelog extraction
$cargoVerMatch = [regex]::Match((Get-Content (Join-Path $projectRoot 'src/desktop/Cargo.toml') -Raw), '(?m)^version\s*=\s*"([^"]+)"')
if (-not $cargoVerMatch.Success) {
    throw 'Could not parse Cargo.toml version.'
}
$liveVersion = $cargoVerMatch.Groups[1].Value

$liveCheck = Invoke-Prepare -ScriptArgs @('-RepoRoot', $projectRoot, '-Version', $liveVersion, '-CheckOnly')
if ($liveCheck.ExitCode -ne 0) {
    throw "Live repo -CheckOnly failed for ${liveVersion}: $($liveCheck.StdOut) $($liveCheck.StdErr)"
}
Write-Output "PASS live repository version parity check ($liveVersion)"

$liveNotes = Invoke-Prepare -ScriptArgs @('-RepoRoot', $projectRoot, '-Version', '0.1.2', '-ExtractChangelog')
if ($liveNotes.ExitCode -ne 0 -or $liveNotes.StdOut -notmatch 'ConPTY' -or $liveNotes.StdOut -notmatch 'SHA256SUMS\.txt') {
    throw "Failed to extract v0.1.2 changelog notes: $($liveNotes.StdOut) $($liveNotes.StdErr)"
}
Write-Output 'PASS live CHANGELOG.md extraction for 0.1.2'

# 2. Isolated fixture sync, changelog promotion, dependency preservation, and drift failure checks
$tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("sshbay-release-sync-test-" + [Guid]::NewGuid().ToString('N'))
try {
    $dirs = @(
        'src/desktop',
        'src/ui/src',
        'scripts',
        'docs'
    )
    foreach ($d in $dirs) {
        [void](New-Item -ItemType Directory -Path (Join-Path $tmpRoot $d) -Force)
    }

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    function Write-Fixture([string]$Rel, [string]$Body) {
        [System.IO.File]::WriteAllText((Join-Path $tmpRoot $Rel), $Body, $utf8NoBom)
    }

    Write-Fixture 'src/desktop/Cargo.toml' @"
[package]
name = "sshbay"
version = "0.1.2"
edition = "2021"

[dependencies]
some-dep = { version = "0.1.2" }
"@

    Write-Fixture 'src/desktop/Cargo.lock' @"
[[package]]
name = "other-crate"
version = "0.1.2"

[[package]]
name = "sshbay"
version = "0.1.2"
dependencies = []
"@

    Write-Fixture 'src/desktop/tauri.conf.json' @"
{
  "productName": "SSHBay",
  "version": "0.1.2"
}
"@

    Write-Fixture 'src/ui/src/pro-catalog.ts' @"
export const FALLBACK_EDITION_INFO = {
  edition: "open-source",
  version: "0.1.2",
};
"@

    Write-Fixture 'scripts/Capture-DocsScreenshots.mjs' @"
    if (cmd === "get_edition_info") return { edition: "open-source", version: "0.1.2" };
"@

    Write-Fixture 'README.md' @"
<a href="https://github.com/SSHBay/sshbay/releases"><img src="https://img.shields.io/badge/Download_for_Windows_x64-v0.1.2-0078D4?style=for-the-badge" /></a>
Grab SSHBay_0.1.2_x64-setup.exe or SSHBay_0.1.2_x64_en-US.msi. The ``v0.1.2`` installers ship unsigned.
`$env:SSHBAY_FORMAT = "msi"; `$env:SSHBAY_VERSION = "v0.1.2"; irm https://sshbay.com/install.ps1 | iex
"@

    Write-Fixture 'docs/QUICKSTART.md' @"
Download **SSHBay_0.1.2_x64-setup.exe** or **SSHBay_0.1.2_x64_en-US.msi**.
"@

    Write-Fixture 'docs/ARCHITECTURE_DECISIONS.md' @"
- **Desktop shell and backend:** Tauri 2 + Rust in ``src/desktop/`` (``sshbay_lib``, v0.1.2, identifier ``com.sshbay.desktop``).
"@

    Write-Fixture 'CHANGELOG.md' @"
# Changelog

## [Unreleased]

### Added
- Automated release documentation and website sync gates.

## [0.1.2] - 2026-12-01

### Fixed
- Previous release item.
"@

    $promoteRes = Invoke-Prepare -ScriptArgs @('-RepoRoot', $tmpRoot, '-Version', '0.2.0', '-ReleaseDate', '2026-12-15', '-PromoteChangelog')
    if ($promoteRes.ExitCode -ne 0) {
        throw "Fixture bump failed: $($promoteRes.StdOut) $($promoteRes.StdErr)"
    }

    $verify020 = Invoke-Prepare -ScriptArgs @('-RepoRoot', $tmpRoot, '-Version', '0.2.0', '-CheckOnly')
    if ($verify020.ExitCode -ne 0) {
        throw "Fixture -CheckOnly failed after bump to 0.2.0: $($verify020.StdOut) $($verify020.StdErr)"
    }

    # Ensure dependency versions in Cargo.toml and Cargo.lock stayed untouched at 0.1.2
    $cargoTomlAfter = Get-Content (Join-Path $tmpRoot 'src/desktop/Cargo.toml') -Raw
    if ($cargoTomlAfter -notmatch 'some-dep = \{ version = "0\.1\.2" \}') {
        throw 'Cargo.toml dependency version was unexpectedly modified.'
    }
    $cargoLockAfter = Get-Content (Join-Path $tmpRoot 'src/desktop/Cargo.lock') -Raw
    if ($cargoLockAfter -notmatch 'name = "other-crate"\r?\nversion = "0\.1\.2"') {
        throw 'Cargo.lock third-party crate version was unexpectedly modified.'
    }

    # Extract promoted changelog section to file
    $notesFile = Join-Path $tmpRoot 'notes.md'
    $extract020 = Invoke-Prepare -ScriptArgs @('-RepoRoot', $tmpRoot, '-Version', '0.2.0', '-ExtractChangelog', '-OutFile', $notesFile)
    if ($extract020.ExitCode -ne 0) {
        throw "ExtractChangelog failed for promoted 0.2.0: $($extract020.StdOut) $($extract020.StdErr)"
    }
    $notesBytes = [System.IO.File]::ReadAllBytes($notesFile)
    if ($notesBytes.Length -ge 3 -and $notesBytes[0] -eq 0xEF -and $notesBytes[1] -eq 0xBB -and $notesBytes[2] -eq 0xBF) {
        throw 'Extracted release notes must be UTF-8 without BOM.'
    }
    if ($notesBytes -contains 0x0D) {
        throw 'Extracted release notes must use LF line endings.'
    }
    $notesText = [System.Text.Encoding]::UTF8.GetString($notesBytes)
    if ($notesText -notmatch 'Automated release documentation' -or $notesText -match 'Previous release item') {
        throw "Extracted 0.2.0 notes content mismatch: $notesText"
    }

    # Missing changelog version must fail closed
    $missingExtract = Invoke-Prepare -ScriptArgs @('-RepoRoot', $tmpRoot, '-Version', '9.9.9', '-ExtractChangelog')
    if ($missingExtract.ExitCode -eq 0) {
        throw 'Expected -ExtractChangelog for missing version 9.9.9 to fail.'
    }

    # Tampered README version must fail -CheckOnly
    $readmePath = Join-Path $tmpRoot 'README.md'
    $readmeTampered = (Get-Content $readmePath -Raw).Replace('v0.2.0', 'v0.1.2')
    [System.IO.File]::WriteAllText($readmePath, $readmeTampered, $utf8NoBom)
    $driftRes = Invoke-Prepare -ScriptArgs @('-RepoRoot', $tmpRoot, '-Version', '0.2.0', '-CheckOnly')
    if ($driftRes.ExitCode -eq 0) {
        throw 'Expected -CheckOnly to fail when README.md drifts from 0.2.0.'
    }

    Write-Output 'PASS fixture bump, changelog promotion, dependency preservation, and drift detection'
} finally {
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}
