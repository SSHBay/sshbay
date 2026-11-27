[CmdletBinding()]
param(
    [switch]$Desktop,
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$project = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $project 'src/desktop/target/release/sshbay.exe'
$icon = Join-Path $project 'src/desktop/icons/sshbay.ico'
if (-not $Remove -and -not (Test-Path -LiteralPath $exe)) {
    throw "Desktop binary not found: $exe. Build with: cargo build --release --manifest-path src/desktop/Cargo.toml"
}

$programsDir = [Environment]::GetFolderPath('Programs')
$desktopDir = [Environment]::GetFolderPath('Desktop')
$startMenu = Join-Path $programsDir 'SSHBay.lnk'
$legacyShortcuts = @(
    (Join-Path $programsDir 'Hostward.lnk'),
    (Join-Path $programsDir 'VPS Control.lnk'),
    (Join-Path $desktopDir 'Hostward.lnk'),
    (Join-Path $desktopDir 'VPS Control.lnk')
)
$targets = [System.Collections.Generic.List[string]]::new()
$targets.Add($startMenu)
if ($Desktop) { $targets.Add((Join-Path $desktopDir 'SSHBay.lnk')) }

if ($Remove) {
    foreach ($path in @($targets.ToArray() + $legacyShortcuts)) {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force
            Write-Output "Removed: $path"
        }
    }
    exit 0
}

foreach ($legacy in $legacyShortcuts) {
    if (Test-Path -LiteralPath $legacy) {
        Remove-Item -LiteralPath $legacy -Force
        Write-Output "Removed legacy shortcut: $legacy"
    }
}

$shell = New-Object -ComObject WScript.Shell
try {
    foreach ($path in $targets) {
        $dir = Split-Path -Parent $path
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $shortcut = $shell.CreateShortcut($path)
        $shortcut.TargetPath = $exe
        $shortcut.Arguments = ''
        $shortcut.WorkingDirectory = $project
        $shortcut.Description = 'SSHBay — Calm Native Linux Server Workspace'
        $shortcut.IconLocation = if (Test-Path -LiteralPath $icon) { "$icon,0" } else { "$exe,0" }
        $shortcut.Save()
        Write-Output "Created: $path -> $exe"
    }
}
finally {
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
}
