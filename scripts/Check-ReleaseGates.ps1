<#
.SYNOPSIS
Runs offline SSHBay pre-release verification gates (line limits, URL placeholder, hygiene, gitignore/private-tree, docs/version parity, licenses).
.PARAMETER Release
Fails the run if a placeholder `.example` URL is still configured, private files remain in the tree, or CHANGELOG.md lacks a dated section for the current version.
.PARAMETER ExpectedTag
Optional Git tag (e.g. `v0.1.2`) that must match `v<Cargo.toml version>`. Auto-detected from `GITHUB_REF` on tag pushes.
#>
param(
    [switch]$Release,
    [string]$ExpectedTag = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$failures = 0

function Pass([string]$msg) { Write-Host "[PASS] $msg" -ForegroundColor Green }
function Warn([string]$msg) { Write-Host "[WARN] $msg" -ForegroundColor Yellow }
function Fail([string]$msg) { Write-Host "[FAIL] $msg" -ForegroundColor Red; $script:failures++ }

# 1. CI < 500 lines/file gate
$over = Get-ChildItem (Join-Path $repoRoot "src/desktop/src"), (Join-Path $repoRoot "src/ui/src") -Recurse -File |
    Where-Object { @(Get-Content $_.FullName).Count -ge 500 }
if ($over) {
    $names = ($over | ForEach-Object { $_.FullName.Replace("$repoRoot\", "") }) -join ", "
    Fail "Source files >= 500 lines: $names"
} else {
    Pass "All files in src/desktop/src and src/ui/src are strictly under 500 lines."
}

# 2. Central official Pro URL gate
$editionFile = Join-Path $repoRoot "src/desktop/src/edition.rs"
$editionText = Get-Content $editionFile -Raw
$urlMatch = [regex]::Match($editionText, 'pub const PRO_WEBSITE_URL:\s*&str\s*=\s*"([^"]+)"')
if (-not $urlMatch.Success) {
    Fail "Could not locate PRO_WEBSITE_URL constant in src/desktop/src/edition.rs."
} else {
    $proUrl = $urlMatch.Groups[1].Value
    if ($proUrl -match '(\.example\b|example\.(com|org|net))') {
        if ($Release) {
            Fail "Placeholder URL ($proUrl) is still configured in src/desktop/src/edition.rs."
        } else {
            Warn "Placeholder URL ($proUrl) is active (allowed in local dev; blocked by -Release)."
        }
    } else {
        Pass "Official Pro URL configured in src/desktop/src/edition.rs: $proUrl"
    }
}

# 3. Source & test hygiene check
$hygieneTargets = @(
    Get-ChildItem (Join-Path $repoRoot "src/desktop/src") -Recurse -Filter "*.rs" -File
    Get-ChildItem (Join-Path $repoRoot "src/ui/src") -Recurse -Filter "*.ts" -File
    Get-ChildItem (Join-Path $repoRoot "src/remote") -Recurse -Filter "*.py" -File
    Get-ChildItem (Join-Path $repoRoot "tests/web") -Filter "*.mjs" -File
)
$hygieneHits = $hygieneTargets | Select-String -Pattern "vps-control|ensure_default_profile|PRIMARY_ID|hostward\.example|BEGIN [A-Z0-9 ]*PRIVATE KEY"
$docTargets = @(
    Get-Item (Join-Path $repoRoot "README.md"), (Join-Path $repoRoot "SECURITY.md"), (Join-Path $repoRoot "CONTRIBUTING.md"), (Join-Path $repoRoot "CHANGELOG.md")
    Get-ChildItem (Join-Path $repoRoot "docs") -Filter "*.md" -File
)
$prTemplate = Join-Path $repoRoot ".github/PULL_REQUEST_TEMPLATE.md"
if (Test-Path -LiteralPath $prTemplate -PathType Leaf) {
    $docTargets += Get-Item $prTemplate
}
$issueTemplateDir = Join-Path $repoRoot ".github/ISSUE_TEMPLATE"
if (Test-Path -LiteralPath $issueTemplateDir -PathType Container) {
    $docTargets += Get-ChildItem $issueTemplateDir -File
}
$docHits = $docTargets | Select-String -Pattern "C:\\Projects\\|vps-ops-private"
if ($hygieneHits -or $docHits) {
    $allHits = @($hygieneHits) + @($docHits)
    $first = ($allHits | Select-Object -First 3 | ForEach-Object { "$($_.Path):$($_.LineNumber)" }) -join ", "
    Fail "Legacy, local-path, or sensitive patterns found in source, tests, or docs: $first"
} else {
    Pass "Source, test, and docs hygiene check passed (no legacy aliases, local paths, private keys, or default seeds)."
}

# 4. Private docs & local agent config .gitignore gate
$gitignore = Get-Content (Join-Path $repoRoot ".gitignore") -Raw
$privateLeftovers = @(
    "docs/private",
    "tasks/todo.md",
    "tasks/lessons.md",
    "docs/antigravity-import-prompt.md",
    "docs/antigravity-finalization-prompt.md",
    "docs/server-management-plan.md",
    "docs/checks-and-recovery-plan.md",
    "scripts/maintenance",
    "config/app-api.schema.json"
) | Where-Object { Test-Path (Join-Path $repoRoot $_) }

if ($gitignore -match "(?m)^docs/private/\s*$" -and $gitignore -match "(?m)^CLAUDE\.md\s*$" -and $gitignore -match "(?m)^AGENTS\.md\s*$") {
    Pass ".gitignore excludes docs/private/, CLAUDE.md, and AGENTS.md."
} else {
    Fail ".gitignore must exclude docs/private/, CLAUDE.md, and AGENTS.md."
}

if ($privateLeftovers) {
    $leftStr = $privateLeftovers -join ", "
    if ($Release) {
        Fail "Private or personal operational files still present in public tree: $leftStr"
    } else {
        Warn "Private files still present in local tree (must move out before -Release): $leftStr"
    }
} else {
    Pass "Public tree contains no docs/private or personal operational files."
}

# 4b. Installer script presence and LF-only hygiene gate
$installPs1 = Join-Path $repoRoot "scripts/install.ps1"
$installSh = Join-Path $repoRoot "scripts/install.sh"
if (-not (Test-Path -LiteralPath $installPs1) -or -not (Test-Path -LiteralPath $installSh)) {
    Fail "Missing release installer scripts (scripts/install.ps1 and/or scripts/install.sh)."
} else {
    $shBytes = [System.IO.File]::ReadAllBytes($installSh)
    $hasBom = ($shBytes.Length -ge 3 -and $shBytes[0] -eq 0xEF -and $shBytes[1] -eq 0xBB -and $shBytes[2] -eq 0xBF)
    if ($hasBom -or ($shBytes -contains 0x0D)) {
        Fail "scripts/install.sh must be UTF-8 without BOM and LF-only line endings."
    } else {
        Pass "Installer scripts present and scripts/install.sh is UTF-8 LF-only."
    }
}

# 4b2. Windows signing hook & Tauri overlay syntax gate
$signScript = Join-Path $repoRoot "scripts/Sign-WindowsArtifact.ps1"
$signConf = Join-Path $repoRoot "src/desktop/tauri.signing.conf.json"
if (-not (Test-Path -LiteralPath $signScript -PathType Leaf) -or -not (Test-Path -LiteralPath $signConf -PathType Leaf)) {
    Fail "Missing Windows signing hook (scripts/Sign-WindowsArtifact.ps1 or src/desktop/tauri.signing.conf.json)."
} else {
    $signTokens = $null
    $signErrors = $null
    [void][Management.Automation.Language.Parser]::ParseFile($signScript, [ref]$signTokens, [ref]$signErrors)
    $signConfOk = $true
    try { [void](Get-Content -LiteralPath $signConf -Raw | ConvertFrom-Json) } catch { $signConfOk = $false }
    if ($signErrors.Count -gt 0 -or -not $signConfOk) {
        Fail "Invalid syntax in scripts/Sign-WindowsArtifact.ps1 or src/desktop/tauri.signing.conf.json."
    } else {
        Pass "Windows signing hook script and Tauri signing overlay parse cleanly."
    }
}

# 4c. Version parity across Cargo.toml, Cargo.lock, tauri.conf.json, UI fallbacks, screenshot script, and GitHub docs
$cargoVerMatch = [regex]::Match((Get-Content (Join-Path $repoRoot "src/desktop/Cargo.toml") -Raw), '(?m)^version\s*=\s*"([^"]+)"')
$tauriVer = (Get-Content (Join-Path $repoRoot "src/desktop/tauri.conf.json") -Raw | ConvertFrom-Json).version
$catalogVerMatch = [regex]::Match((Get-Content (Join-Path $repoRoot "src/ui/src/pro-catalog.ts") -Raw), 'version:\s*"([^"]+)"')
$cargoVer = if ($cargoVerMatch.Success) { $cargoVerMatch.Groups[1].Value } else { "" }
$catalogVer = if ($catalogVerMatch.Success) { $catalogVerMatch.Groups[1].Value } else { "" }
if ($cargoVer -and $cargoVer -eq $tauriVer -and $cargoVer -eq $catalogVer) {
    Pass "Version parity verified across Cargo.toml, tauri.conf.json, and pro-catalog.ts ($cargoVer)."
} else {
    Fail "Version mismatch: Cargo.toml=$cargoVer, tauri.conf.json=$tauriVer, pro-catalog.ts=$catalogVer"
}

$prepareScript = Join-Path $PSScriptRoot "Prepare-ReleaseVersion.ps1"
if (-not (Test-Path -LiteralPath $prepareScript -PathType Leaf)) {
    Fail "Missing release version sync script: scripts/Prepare-ReleaseVersion.ps1."
} elseif ($cargoVer) {
    $syncCheckOut = & pwsh -NoProfile -File $prepareScript -RepoRoot $repoRoot -Version $cargoVer -CheckOnly 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail ("Version/docs parity check failed: " + (($syncCheckOut | Out-String).Trim()))
    } else {
        Pass "Cargo.lock, Capture-DocsScreenshots.mjs, README.md, QUICKSTART.md, and ARCHITECTURE_DECISIONS.md match $cargoVer."
    }

    $settingsExtraText = Get-Content (Join-Path $repoRoot "src/ui/src/views/settings-extra.ts") -Raw
    if ($settingsExtraText -match 'FALLBACK_EDITION_INFO\.version' -and $settingsExtraText -notmatch '\?\?\s*"0\.\d+\.\d+"') {
        Pass "settings-extra.ts uses FALLBACK_EDITION_INFO.version without a hardcoded version fallback."
    } else {
        Fail "settings-extra.ts must use FALLBACK_EDITION_INFO.version instead of a hardcoded version fallback."
    }

    if ([string]::IsNullOrWhiteSpace($ExpectedTag) -and -not [string]::IsNullOrWhiteSpace($env:GITHUB_REF) -and $env:GITHUB_REF -match '^refs/tags/(v.+)$') {
        $ExpectedTag = $Matches[1]
    }
    if (-not [string]::IsNullOrWhiteSpace($ExpectedTag)) {
        if ($ExpectedTag -ceq "v$cargoVer") {
            Pass "Git release tag ($ExpectedTag) matches Cargo.toml version ($cargoVer)."
        } else {
            Fail "Git release tag ($ExpectedTag) does not match Cargo.toml version (v$cargoVer)."
        }
    }

    if ($Release) {
        $changelogOut = & pwsh -NoProfile -File $prepareScript -RepoRoot $repoRoot -Version $cargoVer -ExtractChangelog 2>&1
        if ($LASTEXITCODE -ne 0) {
            Fail ("CHANGELOG.md release section check failed for ${cargoVer}: " + (($changelogOut | Out-String).Trim()))
        } else {
            Pass "CHANGELOG.md contains non-empty dated release notes for $cargoVer."
        }
    }
}

# 4d. GitHub Actions workflow script-injection guard (no untrusted ${{ github.* }} directly inside run: blocks)
$workflowDir = Join-Path $repoRoot ".github/workflows"
if (Test-Path -LiteralPath $workflowDir) {
    $wfHits = @()
    foreach ($wf in @(Get-ChildItem $workflowDir -Filter "*.yml" -File)) {
        $inRun = $false
        $runIndent = 0
        $lineNo = 0
        foreach ($line in @(Get-Content $wf.FullName)) {
            $lineNo++
            if ($line -match '^(\s*)(?:-\s+)?run:\s*(.*)$') {
                $runIndent = $Matches[1].Length
                $rest = $Matches[2].Trim()
                if ($rest -match '\$\{\{\s*github\.(ref_name|head_ref|event\.)') {
                    $wfHits += "$($wf.Name):$lineNo"
                }
                $inRun = ($rest -eq '|' -or $rest -eq '>' -or $rest -eq '|-' -or $rest -eq '>-')
                continue
            }
            if ($inRun) {
                if ($line.Trim() -eq '') { continue }
                $curIndent = ($line -replace '^(\s*).*$', '$1').Length
                if ($curIndent -le $runIndent) {
                    $inRun = $false
                } elseif ($line -match '\$\{\{\s*github\.(ref_name|head_ref|event\.)') {
                    $wfHits += "$($wf.Name):$lineNo"
                }
            }
        }
    }
    if ($wfHits.Count -gt 0) {
        Fail "Untrusted GitHub Actions expression interpolation inside run: block ($($wfHits -join ', ')). Pass via env: instead."
    } else {
        Pass "GitHub Actions workflows pass script-injection check (no direct github.* interpolation in run: blocks)."
    }
}

# 5. Offline Apache-2.0 & third-party license audit (Rust Windows target + npm lockfile)
$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
$cargoCmd = Get-Command cargo -ErrorAction SilentlyContinue
if (-not $pythonCmd -or -not $cargoCmd) {
    Fail "Both python and cargo must be on PATH to run the license audit."
} else {
    $cargoManifest = Join-Path $repoRoot "src/desktop/Cargo.toml"
    $lockFile = Join-Path $repoRoot "src/ui/package-lock.json"
    $cargoMetaJson = & $cargoCmd.Source metadata --offline --locked --filter-platform x86_64-pc-windows-msvc --manifest-path $cargoManifest --format-version 1
    if ($LASTEXITCODE -ne 0) {
        Fail "cargo metadata --offline failed."
    } else {
        $auditScript = @'
import collections, json, sys
meta = json.loads(sys.stdin.read())
rust_pkgs = [p for p in meta.get("packages", []) if p.get("source")]
bad_rust = [
    f"{p['name']}:{p.get('license')}"
    for p in rust_pkgs
    if not p.get("license") or any(x in p["license"].upper() for x in ["GPL", "AGPL", "LGPL", "SSPL", "BUSL"])
]
mpl_rust = [p["name"] for p in rust_pkgs if "MPL" in (p.get("license") or "").upper()]

lock = json.load(open(sys.argv[1], encoding="utf-8"))
npm_pkgs = [(k, v) for k, v in lock.get("packages", {}).items() if k]
bad_npm = [
    f"{k}:{v.get('license')}"
    for k, v in npm_pkgs
    if not v.get("license") or any(x in v["license"].upper() for x in ["GPL", "AGPL", "LGPL", "SSPL", "BUSL"])
]
mpl_npm_prod = [k for k, v in npm_pkgs if not v.get("dev") and "MPL" in (v.get("license") or "").upper()]
mpl_npm_dev = [k for k, v in npm_pkgs if v.get("dev") and "MPL" in (v.get("license") or "").upper()]

print(f"AUDIT: rust={len(rust_pkgs)} bad_rust={len(bad_rust)} mpl_rust={len(mpl_rust)} npm={len(npm_pkgs)} bad_npm={len(bad_npm)} mpl_npm_prod={len(mpl_npm_prod)} mpl_npm_dev={len(mpl_npm_dev)}")
if bad_rust or bad_npm or mpl_npm_prod:
    print("BLOCKED:", bad_rust, bad_npm, mpl_npm_prod)
    sys.exit(2)
'@
        $tempAuditPy = [System.IO.Path]::ChangeExtension([System.IO.Path]::GetTempFileName(), ".py")
        try {
            [System.IO.File]::WriteAllText($tempAuditPy, $auditScript)
            $auditOut = $cargoMetaJson | & $pythonCmd.Source $tempAuditPy $lockFile
            $auditExit = $LASTEXITCODE
        } finally {
            Remove-Item -Path $tempAuditPy -Force -ErrorAction SilentlyContinue
        }
        if ($auditExit -ne 0) {
            Fail "License audit flagged incompatible or unspecified dependencies: $auditOut"
        } else {
            Pass "License audit clean ($auditOut)"
        }
    }
}

if ($failures -gt 0) {
    Write-Host "`nRelease gate check failed with $failures error(s)." -ForegroundColor Red
    exit 1
}
Write-Host "`nAll release gate checks passed." -ForegroundColor Green
exit 0
