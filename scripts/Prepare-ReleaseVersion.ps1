#requires -Version 7.3
<#
.SYNOPSIS
Synchronizes or verifies SSHBay release version strings across manifests, UI fallbacks, docs, and CHANGELOG.md.
.PARAMETER Version
Target semantic version (X.Y.Z, without leading 'v').
.PARAMETER RepoRoot
Repository root path (defaults to the parent of scripts/).
.PARAMETER ReleaseDate
ISO release date (YYYY-MM-DD, defaults to UTC today) used with -PromoteChangelog.
.PARAMETER PromoteChangelog
Moves content under '## [Unreleased]' in CHANGELOG.md into a new '## [X.Y.Z] - YYYY-MM-DD' section.
.PARAMETER CheckOnly
Verifies all versioned files match -Version without modifying any file. Exits non-zero on drift.
.PARAMETER ExtractChangelog
Extracts the '## [X.Y.Z] - YYYY-MM-DD' section from CHANGELOG.md for GitHub Release notes.
.PARAMETER ChangelogPath
Optional explicit path to CHANGELOG.md (defaults to <RepoRoot>/CHANGELOG.md).
.PARAMETER OutFile
Optional output file path for -ExtractChangelog (UTF-8 without BOM, LF-only). Writes to stdout if omitted.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Version,
    [string]$RepoRoot = "",
    [string]$ReleaseDate = "",
    [switch]$PromoteChangelog,
    [switch]$CheckOnly,
    [switch]$ExtractChangelog,
    [string]$ChangelogPath = "",
    [string]$OutFile = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Version -notmatch '^\d+\.\d+\.\d+$') {
    throw "Version must match semantic version X.Y.Z (got '$Version')."
}

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
} else {
    $RepoRoot = (Resolve-Path $RepoRoot).Path
}

if ([string]::IsNullOrWhiteSpace($ReleaseDate)) {
    $ReleaseDate = [DateTime]::UtcNow.ToString("yyyy-MM-dd")
} elseif ($ReleaseDate -notmatch '^\d{4}-\d{2}-\d{2}$') {
    throw "ReleaseDate must match YYYY-MM-DD (got '$ReleaseDate')."
}

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function Read-TextUtf8([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Required file not found: $Path"
    }
    return [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
}

function Write-TextUtf8([string]$Path, [string]$Content) {
    $dir = Split-Path -Parent $Path
    if (-not [string]::IsNullOrWhiteSpace($dir) -and -not (Test-Path -LiteralPath $dir)) {
        [void](New-Item -ItemType Directory -Path $dir -Force)
    }
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Get-ChangelogBody([string]$Path, [string]$TargetVersion) {
    $raw = (Read-TextUtf8 $Path) -replace "`r`n", "`n"
    $verEsc = [regex]::Escape($TargetVersion)
    $pattern = "(?ms)^## \[$verEsc\] - \d{4}-\d{2}-\d{2}[ \t]*\n(.*?)(?=\n## \[|\z)"
    $match = [regex]::Match($raw, $pattern)
    if (-not $match.Success) {
        throw "CHANGELOG.md does not contain a dated '## [$TargetVersion] - YYYY-MM-DD' section ($Path)."
    }
    $body = $match.Groups[1].Value.Trim()
    if ([string]::IsNullOrWhiteSpace($body)) {
        throw "CHANGELOG.md section '## [$TargetVersion]' is empty ($Path)."
    }
    $footer = @(
        ""
        "---"
        "Full changelog: https://github.com/SSHBay/sshbay/blob/v$TargetVersion/CHANGELOG.md"
        'Verify installer downloads against `SHA256SUMS.txt` before running setup.'
    ) -join "`n"
    return ($body + "`n" + $footer + "`n")
}

if ($ExtractChangelog) {
    $resolvedChangelog = if ([string]::IsNullOrWhiteSpace($ChangelogPath)) {
        Join-Path $RepoRoot "CHANGELOG.md"
    } else {
        $ChangelogPath
    }
    $notes = Get-ChangelogBody -Path $resolvedChangelog -TargetVersion $Version
    if (-not [string]::IsNullOrWhiteSpace($OutFile)) {
        Write-TextUtf8 -Path $OutFile -Content $notes
        Write-Host "[OK] Extracted CHANGELOG.md notes for v$Version to $OutFile"
    } else {
        [Console]::Out.Write($notes)
    }
    exit 0
}

function Invoke-RuleReplace {
    param(
        [string]$Content,
        [string]$FileLabel,
        [string]$RuleName,
        [string]$Pattern,
        [int]$MaxCount = 0
    )
    $regex = [regex]::new($Pattern)
    if (-not $regex.IsMatch($Content)) {
        throw "Expected version pattern '$RuleName' not found in $FileLabel."
    }
    $evaluator = [System.Text.RegularExpressions.MatchEvaluator]{
        param($m)
        return $m.Groups[1].Value + $Version + $m.Groups[2].Value
    }
    if ($MaxCount -gt 0) {
        return $regex.Replace($Content, $evaluator, $MaxCount)
    }
    return $regex.Replace($Content, $evaluator)
}

$targets = @(
    @{
        RelPath = "src/desktop/Cargo.toml"
        Rules   = @(
            @{ Name = "package.version"; Pattern = '(?ms)(\A\[package\].*?^version\s*=\s*")\d+\.\d+\.\d+(")'; MaxCount = 1 }
        )
    },
    @{
        RelPath = "src/desktop/Cargo.lock"
        Rules   = @(
            @{ Name = "sshbay lockfile version"; Pattern = '(?m)(\[\[package\]\]\r?\nname = "sshbay"\r?\nversion = ")\d+\.\d+\.\d+(")'; MaxCount = 1 }
        )
    },
    @{
        RelPath = "src/desktop/tauri.conf.json"
        Rules   = @(
            @{ Name = "tauri version"; Pattern = '("version"\s*:\s*")\d+\.\d+\.\d+(")'; MaxCount = 1 }
        )
    },
    @{
        RelPath = "src/ui/src/pro-catalog.ts"
        Rules   = @(
            @{ Name = "FALLBACK_EDITION_INFO.version"; Pattern = '(?s)(FALLBACK_EDITION_INFO\b.*?version:\s*")\d+\.\d+\.\d+(")'; MaxCount = 1 }
        )
    },
    @{
        RelPath = "scripts/Capture-DocsScreenshots.mjs"
        Rules   = @(
            @{ Name = "get_edition_info mock version"; Pattern = '(get_edition_info[^\r\n]*version:\s*")\d+\.\d+\.\d+(")'; MaxCount = 1 }
        )
    },
    @{
        RelPath = "README.md"
        Rules   = @(
            @{ Name = "Windows download badge"; Pattern = '(Download_for_Windows_x64-v)\d+\.\d+\.\d+(-0078D4)' }
            @{ Name = "NSIS installer filename"; Pattern = '(SSHBay_)\d+\.\d+\.\d+(_x64-setup\.exe)' }
            @{ Name = "MSI installer filename"; Pattern = '(SSHBay_)\d+\.\d+\.\d+(_x64_en-US\.msi)' }
            @{ Name = "signature notice version"; Pattern = '(The `v)\d+\.\d+\.\d+(` installers)' }
            @{ Name = "pinned PowerShell example"; Pattern = '(\$env:SSHBAY_VERSION = "v)\d+\.\d+\.\d+(")' }
        )
    },
    @{
        RelPath = "docs/QUICKSTART.md"
        Rules   = @(
            @{ Name = "NSIS installer filename"; Pattern = '(SSHBay_)\d+\.\d+\.\d+(_x64-setup\.exe)' }
            @{ Name = "MSI installer filename"; Pattern = '(SSHBay_)\d+\.\d+\.\d+(_x64_en-US\.msi)' }
        )
    },
    @{
        RelPath = "docs/ARCHITECTURE_DECISIONS.md"
        Rules   = @(
            @{ Name = "sshbay_lib version"; Pattern = '(\(`sshbay_lib`, v)\d+\.\d+\.\d+(,)' }
        )
    }
)

$drifted = [System.Collections.Generic.List[string]]::new()
$updated = [System.Collections.Generic.List[string]]::new()

foreach ($target in $targets) {
    $fullPath = Join-Path $RepoRoot $target.RelPath
    $original = Read-TextUtf8 $fullPath
    $current = $original
    foreach ($rule in $target.Rules) {
        $maxCount = if ($rule.ContainsKey("MaxCount")) { [int]$rule.MaxCount } else { 0 }
        $current = Invoke-RuleReplace -Content $current -FileLabel $target.RelPath -RuleName $rule.Name -Pattern $rule.Pattern -MaxCount $maxCount
    }
    if ($current -cne $original) {
        if ($CheckOnly) {
            $drifted.Add($target.RelPath)
        } else {
            Write-TextUtf8 -Path $fullPath -Content $current
            $updated.Add($target.RelPath)
        }
    }
}

if ($PromoteChangelog -and -not $CheckOnly) {
    $resolvedChangelog = if ([string]::IsNullOrWhiteSpace($ChangelogPath)) {
        Join-Path $RepoRoot "CHANGELOG.md"
    } else {
        $ChangelogPath
    }
    $rawChangelog = Read-TextUtf8 $resolvedChangelog
    $eol = if ($rawChangelog.Contains("`r`n")) { "`r`n" } else { "`n" }
    $norm = $rawChangelog -replace "`r`n", "`n"
    $verEsc = [regex]::Escape($Version)
    if ([regex]::IsMatch($norm, "(?m)^## \[$verEsc\]\b")) {
        throw "CHANGELOG.md already contains a section for [$Version]."
    }
    $unreleasedMatch = [regex]::Match($norm, '(?ms)(^## \[Unreleased\][ \t]*\n)(.*?)(?=\n## \[|\z)')
    if (-not $unreleasedMatch.Success) {
        throw "CHANGELOG.md does not contain a '## [Unreleased]' heading."
    }
    $unreleasedBody = $unreleasedMatch.Groups[2].Value.Trim()
    if ([string]::IsNullOrWhiteSpace($unreleasedBody)) {
        throw "CHANGELOG.md '## [Unreleased]' section is empty; add release notes before promoting to $Version."
    }
    $replacement = "## [Unreleased]`n`n## [$Version] - $ReleaseDate`n`n$unreleasedBody`n"
    $promoted = $norm.Substring(0, $unreleasedMatch.Index) + $replacement + $norm.Substring($unreleasedMatch.Index + $unreleasedMatch.Length)
    $finalChangelog = if ($eol -eq "`r`n") { $promoted -replace "`n", "`r`n" } else { $promoted }
    Write-TextUtf8 -Path $resolvedChangelog -Content $finalChangelog
    $updated.Add("CHANGELOG.md")
}

if ($CheckOnly) {
    if ($drifted.Count -gt 0) {
        Write-Error ("Version drift detected against $Version in: " + ($drifted -join ", "))
        exit 1
    }
    Write-Host "[PASS] All version-pinned manifests, UI fallbacks, screenshot scripts, and GitHub docs match $Version."
    exit 0
}

if ($updated.Count -eq 0) {
    Write-Host "[OK] All version-pinned files already match $Version."
} else {
    Write-Host ("[OK] Updated to version ${Version}: " + ($updated -join ", "))
}
exit 0
