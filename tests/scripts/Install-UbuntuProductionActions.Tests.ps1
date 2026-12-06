#Requires -Version 5.1
<#
  Automated verification suite for scripts/Install-UbuntuProductionActions.ps1 & .sh (`WP-B8`).
  Runs strictly in dry-run and static AST mode without contacting any remote host.
#>

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$ps1Path = Join-Path $repoRoot 'scripts\Install-UbuntuProductionActions.ps1'
$shPath = Join-Path $repoRoot 'scripts\Install-UbuntuProductionActions.sh'

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "ASSERT FAILED: $Message" }
}

# 1. PowerShell AST syntax & PS 5.1 compatibility check (no PS 7 ternary / null-coalescing operators)
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ps1Path, [ref]$tokens, [ref]$errors)
Assert-True ($errors.Count -eq 0) "AST parse errors in Install-UbuntuProductionActions.ps1: $($errors | Out-String)"
$ps7Ops = $tokens | Where-Object { $_.Kind -in @('QuestionQuestion', 'QuestionQuestionEquals', 'QuestionMark') -and $_.Text -in @('??', '??=', '?') }
Assert-True ($ps7Ops.Count -eq 0) "Found PowerShell 7-only operators that break Windows PowerShell 5.1"
Write-Output 'PASS AST parse and Windows PowerShell 5.1 syntax compatibility'

# 2. Dry-run with 0 services (APT-only / container-only host), IdentityFile, PreferProgramFilesOpenSsh, and PS 5.1-safe -DisableSshdPqKex
$rawZero = & $ps1Path -HostName '[2001:db8::10]' -User 'ops' -Port 2222 `
    -IdentityFile 'C:\Users\ops\.ssh\id_ed25519' -IdentitiesOnly `
    -PreferProgramFilesOpenSsh -DisableSshdPqKex
Assert-True ($LASTEXITCODE -eq 0) "Dry-run with 0 services failed (exit $LASTEXITCODE)"
$jsonZero = ($rawZero | Where-Object { $_ -notmatch '^DRY_RUN complete' }) -join "`n" | ConvertFrom-Json
Assert-True ($jsonZero.mode -eq 'DRY_RUN') "Expected DRY_RUN mode, got $($jsonZero.mode)"
Assert-True ($jsonZero.target -eq 'ops@2001:db8::10') "Expected unbracketed IPv6 ssh target, got $($jsonZero.target)"
Assert-True ($jsonZero.allowedServices.Count -eq 0) "Expected 0 allowedServices"
Assert-True ($jsonZero.identityFile -eq 'C:\Users\ops\.ssh\id_ed25519') "Expected identityFile preserved"
Assert-True ($jsonZero.preferProgramFilesOpenSsh -eq $true) "Expected preferProgramFilesOpenSsh=true"
Assert-True ($jsonZero.allowSshdPqKex -eq $false) "Expected explicit allowSshdPqKex=false via -DisableSshdPqKex"
Write-Output 'PASS 0-service policy, IPv6 unbracketing, IdentityFile, PreferProgramFilesOpenSsh, and -DisableSshdPqKex'

# 2b. Verify Windows PowerShell 5.1 -File invocation with -DisableSshdPqKex succeeds
$ps51Exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (Test-Path -LiteralPath $ps51Exe) {
    $ps51Out = & $ps51Exe -NoProfile -ExecutionPolicy Bypass -File $ps1Path -HostName '203.0.113.10' -User 'ops' -DisableSshdPqKex
    Assert-True ($LASTEXITCODE -eq 0) "Windows PowerShell 5.1 -File -DisableSshdPqKex failed (exit $LASTEXITCODE)"
    $ps51Json = ($ps51Out | Where-Object { $_ -notmatch '^DRY_RUN complete' }) -join "`n" | ConvertFrom-Json
    Assert-True ($ps51Json.allowSshdPqKex -eq $false) "Expected allowSshdPqKex=false from PS 5.1 -File"
    Write-Output 'PASS Windows PowerShell 5.1 -File -DisableSshdPqKex'
}

# 3. Dry-run with explicit -AllowSshdPqKex:$true and multiple services
$rawEnable = & $ps1Path -HostName '203.0.113.10' -User 'ops' -AllowedServices @('nginx.service', 'docker.service') -AllowSshdPqKex
Assert-True ($LASTEXITCODE -eq 0) "Dry-run with services + AllowSshdPqKex failed"
$jsonEnable = ($rawEnable | Where-Object { $_ -notmatch '^DRY_RUN complete' }) -join "`n" | ConvertFrom-Json
Assert-True ($jsonEnable.allowedServices.Count -eq 2) "Expected 2 allowedServices"
Assert-True ($jsonEnable.allowSshdPqKex -eq $true) "Expected allowSshdPqKex=true"
Write-Output 'PASS multi-service dry-run and explicit AllowSshdPqKex:$true'

# 4. Dry-run with -Uninstall
$rawUninst = & $ps1Path -HostName '203.0.113.10' -User 'ops' -Uninstall
Assert-True ($LASTEXITCODE -eq 0) "Uninstall dry-run failed"
$jsonUninst = ($rawUninst | Where-Object { $_ -notmatch '^UNINSTALL_DRY_RUN complete' }) -join "`n" | ConvertFrom-Json
Assert-True ($jsonUninst.mode -eq 'UNINSTALL_DRY_RUN') "Expected UNINSTALL_DRY_RUN mode"
Assert-True ($jsonUninst.removedPaths -contains '/usr/local/libexec/sshbay-action') "Missing libexec path in uninstall plan"
Assert-True ($jsonUninst.removedPaths -contains '/etc/sudoers.d/sshbay-actions') "Missing sudoers path in uninstall plan"
Write-Output 'PASS -Uninstall dry-run manifest'

# 5. Negative security checks: protected unit, UNC/traversal/unicode-quote identity, LocalProbes quote injection, ProxyJump hop dash, >64 services
$threwProtected = $false
try { & $ps1Path -HostName '203.0.113.10' -User 'ops' -AllowedServices @('sshd.service') | Out-Null } catch { $threwProtected = $true }
Assert-True $threwProtected "Protected sshd.service must be rejected"

$threwUnc = $false
try { & $ps1Path -HostName '203.0.113.10' -User 'ops' -IdentityFile '\\attacker\share\id_ed25519' | Out-Null } catch { $threwUnc = $true }
Assert-True $threwUnc "UNC IdentityFile must be rejected"

$threwTrav = $false
try { & $ps1Path -HostName '203.0.113.10' -User 'ops' -IdentityFile 'C:\Users\ops\..\id_ed25519' | Out-Null } catch { $threwTrav = $true }
Assert-True $threwTrav "Traversal IdentityFile must be rejected"

$threwProbeInject = $false
try { & $ps1Path -HostName '203.0.113.10' -User 'ops' -LocalProbes @("http://127.0.0.1:8080/health';id;'") | Out-Null } catch { $threwProbeInject = $true }
Assert-True $threwProbeInject "Single-quote injection in LocalProbes must be rejected"

$threwJumpDash = $false
try { & $ps1Path -HostName '203.0.113.10' -User 'ops' -ProxyJump 'bastion,-oProxyCommand=calc' | Out-Null } catch { $threwJumpDash = $true }
Assert-True $threwJumpDash "Second-hop leading dash in ProxyJump must be rejected"

$threwBothPq = $false
try { & $ps1Path -HostName '203.0.113.10' -User 'ops' -AllowSshdPqKex -DisableSshdPqKex | Out-Null } catch { $threwBothPq = $true }
Assert-True $threwBothPq "Mutually exclusive AllowSshdPqKex + DisableSshdPqKex must be rejected"

$tooMany = 1..65 | ForEach-Object { "svc-$_.service" }
$threwMany = $false
try { & $ps1Path -HostName '203.0.113.10' -User 'ops' -AllowedServices $tooMany | Out-Null } catch { $threwMany = $true }
Assert-True $threwMany ">64 services must be rejected"
Write-Output 'PASS negative security guards (protected unit, UNC/traversal identity, LocalProbes injection, ProxyJump hop dash, >64 services)'

# 6. Shell installer contains --uninstall handler allowing 1 arg, symlink refusal, and LF-only check
$shRaw = [IO.File]::ReadAllText($shPath)
Assert-True (-not $shRaw.Contains("`r`n")) "Install-UbuntuProductionActions.sh must stay LF-only"
Assert-True ($shRaw.Contains('if [ "${1:-}" = "--uninstall" ]; then')) "Install-UbuntuProductionActions.sh missing --uninstall handler"
Assert-True ($shRaw.Contains('test "$#" -ge 1')) "Install-UbuntuProductionActions.sh --uninstall must not require dummy second arg"
Assert-True ($shRaw.Contains('PRODUCTION_HELPER_UNINSTALLED')) "Install-UbuntuProductionActions.sh missing uninstall sentinel"
Assert-True ($shRaw.Contains('if [ -L "$p" ]; then')) "Install-UbuntuProductionActions.sh missing symlink guard in uninstall"
Write-Output 'PASS Install-UbuntuProductionActions.sh uninstall handler, LF-only, and symlink checks'
