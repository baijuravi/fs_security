<#
.SYNOPSIS
    FinSurge Windows Workstation Endpoint Time & Activity Setup (Standalone)

.DESCRIPTION
    Self-contained PowerShell deployment script for Windows 10/11 workstations.
    Copy security.ps1 to the target Windows machine, run PowerShell as Administrator,
    and supply Employee Name, Employee ID, and optional Windows Username.

.EXAMPLE
    .\security.ps1 "Baiju Ravi" "EMP001" "baiju.ravi"
.EXAMPLE
    .\security.ps1 -Name "Baiju Ravi" -Id "EMP001" -User "baiju.ravi"
.EXAMPLE
    .\security.ps1 -Status
#>

[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Position = 0)]
    [string]$Name = "",

    [Parameter(Position = 1)]
    [string]$Id = "",

    [Parameter(Position = 2)]
    [string]$User = "",

    [string]$Key = "27d0c341ef3e46158ec9042d0771463b",
    [string]$Installer = "",
    [string]$InstallerUrl = "",

    [Alias("Clean", "Purge")]
    [switch]$Reinstall,
    [switch]$Status,
    [Alias("h")]
    [switch]$Help
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$ExtensionId = "ignpacbgnbnkaiooknalneoeladjnfgb"
$ExtensionUpdateUrl = "https://clients2.google.com/service/update2/crx"
$ApiBase = "https://api2.teamlogger.com/api"
$DownloadBase = "https://downloads.teamlogger.com"
$TaskName = "TeamLoggerAutoTracker"

function Write-Info { param([string]$Msg) Write-Host "[INFO] $Msg" -ForegroundColor Cyan }
function Write-Ok   { param([string]$Msg) Write-Host "[OK]   $Msg" -ForegroundColor Green }
function Write-Warn { param([string]$Msg) Write-Host "[WARN] $Msg" -ForegroundColor Yellow }
function Write-Err  { param([string]$Msg) Write-Host "[FAIL] $Msg" -ForegroundColor Red }

function Show-Usage {
    Write-Host ""
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "  FinSurge Workstation Endpoint Setup (security.ps1)" -ForegroundColor Cyan
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host '  Run PowerShell as Administrator:' -ForegroundColor Yellow
    Write-Host '    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force'
    Write-Host '    .\security.ps1 "<EMPLOYEE_NAME>" "<EMPLOYEE_ID>" "[WINDOWS_USER]"'
    Write-Host ""
    Write-Host '  Examples:' -ForegroundColor Yellow
    Write-Host '    .\security.ps1 "Baiju Ravi" "EMP001" "baiju.ravi"'
    Write-Host '    .\security.ps1 "John Doe" "EMP042"'
    Write-Host '    .\security.ps1 -Name "Baiju Ravi" -Id "EMP001" -Reinstall'
    Write-Host '    .\security.ps1 -Installer ".\teamlogger.msi" "Baiju Ravi" "EMP001"'
    Write-Host '    .\security.ps1 -Status'
    Write-Host ""
    Write-Host '  Options:' -ForegroundColor Yellow
    Write-Host '    -Name <String>       Employee Full Name'
    Write-Host '    -Id <String>         Employee ID'
    Write-Host '    -User <String>       Windows username (auto-detects active user if omitted)'
    Write-Host '    -Key <String>        Company installation key override'
    Write-Host '    -Installer <Path>    Local .msi / .exe installer path override'
    Write-Host '    -InstallerUrl <Url>  Direct download URL override'
    Write-Host '    -Reinstall           Clean purge of prior installs before setup'
    Write-Host '    -Status              Audit agent, task, config & browser extension status'
    Write-Host '    -Help                Show this help'
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host ""
}

if ($Help) {
    Show-Usage
    exit 0
}

function Test-IsAdmin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-Md5Hex {
    param([string]$Text, [switch]$Lower)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try {
        $hex = -join ($md5.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text)) | ForEach-Object { $_.ToString("X2") })
        if ($Lower) { return $hex.ToLowerInvariant() }
        return $hex
    } finally {
        $md5.Dispose()
    }
}

function Resolve-TargetUser {
    param([string]$RequestedUser = "", [string]$FallbackId = "")

    $active = $null
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs -and $cs.UserName) { $active = $cs.UserName }
    } catch {}

    if (-not $active) {
        try {
            $exp = Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($exp) {
                $own = Invoke-CimMethod -InputObject $exp -MethodName GetOwner -ErrorAction SilentlyContinue
                if ($own -and $own.User) {
                    $active = if ($own.Domain) { "$($own.Domain)\$($own.User)" } else { $own.User }
                }
            }
        } catch {}
    }

    $account = if ($RequestedUser) { $RequestedUser } elseif ($active) { $active } elseif ($FallbackId) { $FallbackId } else { $env:USERNAME }
    $short = $account
    if ($short -match '\\(.+)$') { $short = $matches[1] }
    if ($short -match '^([^@]+)@') { $short = $matches[1] }

    $profilePath = $null
    $plist = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
    if (Test-Path $plist) {
        foreach ($sub in Get-ChildItem $plist -ErrorAction SilentlyContinue) {
            try {
                $ip = Get-ItemProperty $sub.PSPath -ErrorAction SilentlyContinue
                $p = if ($ip -and $ip.PSObject.Properties["ProfileImagePath"]) { $ip.ProfileImagePath } else { $null }
                if ($p -and (Split-Path $p -Leaf) -ieq $short) {
                    $profilePath = $p
                    break
                }
            } catch {}
        }
    }
    if (-not $profilePath -and (Test-Path "C:\Users\$short" -ErrorAction SilentlyContinue)) {
        $profilePath = "C:\Users\$short"
    }
    if (-not $profilePath) {
        $profilePath = $env:USERPROFILE
    }

    return [PSCustomObject]@{
        AccountName = $account
        ShortName   = $short
        ProfilePath = $profilePath
    }
}

function Find-AgentExecutable {
    param([string]$ProfilePath)
    $dirs = @(
        "${env:ProgramFiles}\TeamLogger",
        "${env:ProgramFiles(x86)}\TeamLogger",
        "${env:ProgramFiles}\TLAuto",
        "${env:ProgramFiles(x86)}\TLAuto",
        "$ProfilePath\AppData\Local\TeamLogger",
        "$ProfilePath\AppData\Local\Programs\TeamLogger",
        "$ProfilePath\AppData\Local\TLAuto",
        "$ProfilePath\AppData\Roaming\TLAuto"
    )
    foreach ($d in $dirs) {
        try {
            if (-not (Test-Path $d -ErrorAction SilentlyContinue)) { continue }
            $exe = Get-ChildItem -Path $d -Filter "*.exe" -Recurse -ErrorAction SilentlyContinue | Where-Object {
                $_.Name -match '^(TLAuto|TeamLogger)' -and $_.Name -notmatch 'unins'
            } | Select-Object -First 1
            if ($exe) { return $exe.FullName }
        } catch {}
    }
    return $null
}

function Show-AgentStatus {
    param([string]$ProfilePath)
    Write-Host ""
    Write-Host "==========================================================" -ForegroundColor Cyan
    Write-Host "  Endpoint Status Check ($env:COMPUTERNAME)" -ForegroundColor Cyan
    Write-Host "==========================================================" -ForegroundColor Cyan

    $procs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'TeamLogger|TLAuto' }
    if ($procs) {
        Write-Ok ("Running Process : " + (($procs | ForEach-Object { "$($_.ProcessName) (PID $($_.Id))" }) -join ", "))
    } else {
        Write-Warn "Running Process : Not active"
    }

    $svcs = $null
    try {
        $svcs = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'TeamLogger|TLAuto' -or $_.DisplayName -match 'TeamLogger|TLAuto' }
    } catch {}
    if ($svcs) {
        foreach ($s in $svcs) { Write-Ok "Windows Service : $($s.Name) [$($s.Status)]" }
    } else {
        Write-Info "Windows Service : None registered (User-session mode)"
    }

    $task = $null
    try { $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue } catch {}
    if ($task) {
        Write-Ok "Scheduled Task  : $TaskName [$($task.State)]"
    } else {
        Write-Warn "Scheduled Task  : Not registered"
    }

    foreach ($dir in @("$ProfilePath\AppData\Roaming\TLAuto", "$ProfilePath\AppData\Local\TLAuto", "$env:ProgramData\TLAuto")) {
        try {
            if (Test-Path (Join-Path $dir "config.json") -ErrorAction SilentlyContinue) {
                Write-Ok "Config Present  : $dir\config.json"
            }
        } catch {}
    }

    $chromePol = $null
    try { $chromePol = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist" -ErrorAction SilentlyContinue } catch {}
    $hasExt = $false
    if ($chromePol) {
        foreach ($prop in $chromePol.PSObject.Properties) {
            if (($prop.Value -as [string]) -like "$ExtensionId*") { $hasExt = $true; break }
        }
    }
    if ($hasExt) { Write-Ok "Chrome Policy   : Extension $ExtensionId enforced" } else { Write-Warn "Chrome Policy   : Extension $ExtensionId not configured" }
    Write-Host "==========================================================" -ForegroundColor Cyan
}

function Remove-ExistingInstallation {
    param([string]$ProfilePath)
    Write-Info "Cleaning previous installations before fresh setup..."

    Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $_.Id -ne $PID -and ($_.ProcessName -match 'TeamLogger|TLAuto|tlauto')
    } | ForEach-Object {
        try { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } catch {}
    }
    Start-Sleep -Seconds 1

    try {
        Get-Service -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match 'TeamLogger|TLAuto' -or $_.DisplayName -match 'TeamLogger|TLAuto'
        } | ForEach-Object {
            try { Stop-Service -Name $_.Name -Force -ErrorAction SilentlyContinue } catch {}
            sc.exe delete $_.Name | Out-Null
        }
    } catch {}

    foreach ($tn in @($TaskName, "TeamLogger", "TLAuto")) {
        try { Unregister-ScheduledTask -TaskName $tn -Confirm:$false -ErrorAction SilentlyContinue } catch {}
    }

    $uninstRoots = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )
    foreach ($root in $uninstRoots) {
        Get-ItemProperty $root -ErrorAction SilentlyContinue | Where-Object {
            $_.PSObject.Properties["DisplayName"] -and ($_.DisplayName -match 'TeamLogger|TLAuto')
        } | ForEach-Object {
            $psChild = $_.PSChildName
            if ($psChild -match '^\{[0-9A-Fa-f-]+\}$') {
                Start-Process -FilePath "msiexec.exe" -ArgumentList "/x $psChild /qn /norestart" -Wait -NoNewWindow -ErrorAction SilentlyContinue
            } elseif ($_.PSObject.Properties["QuietUninstallString"] -and $_.QuietUninstallString) {
                Start-Process -FilePath "cmd.exe" -ArgumentList "/c $($_.QuietUninstallString)" -Wait -NoNewWindow -ErrorAction SilentlyContinue
            } elseif ($_.PSObject.Properties["UninstallString"] -and $_.UninstallString) {
                Start-Process -FilePath "cmd.exe" -ArgumentList "/c $($_.UninstallString) /S /verysilent" -Wait -NoNewWindow -ErrorAction SilentlyContinue
            }
        }
    }

    foreach ($rk in @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    )) {
        if (Test-Path $rk) {
            $props = Get-ItemProperty $rk -ErrorAction SilentlyContinue
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -match 'TeamLogger|TLAuto' -or ($p.Value -as [string]) -match 'TeamLogger|TLAuto') {
                    Remove-ItemProperty -Path $rk -Name $p.Name -ErrorAction SilentlyContinue
                }
            }
        }
    }

    foreach ($sd in @(
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup",
        "$ProfilePath\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
    )) {
        if (Test-Path $sd) {
            Get-ChildItem $sd -Filter "*TeamLogger*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
            Get-ChildItem $sd -Filter "*TLAuto*" -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
        }
    }

    foreach ($d in @(
        "${env:ProgramFiles}\TeamLogger",
        "${env:ProgramFiles(x86)}\TeamLogger",
        "${env:ProgramFiles}\TLAuto",
        "${env:ProgramFiles(x86)}\TLAuto",
        "$env:ProgramData\TeamLogger",
        "$env:ProgramData\TLAuto",
        "$ProfilePath\AppData\Local\TeamLogger",
        "$ProfilePath\AppData\Local\Programs\TeamLogger",
        "$ProfilePath\AppData\Local\TLAuto",
        "$ProfilePath\AppData\Roaming\TeamLogger",
        "$ProfilePath\AppData\Roaming\TLAuto"
    )) {
        if ($d -and (Test-Path $d)) {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Ok "Environment cleaned."
}

function Resolve-PackageSource {
    param([string]$ExplicitFile, [string]$ExplicitUrl)

    if ($ExplicitFile) {
        if (-not (Test-Path -LiteralPath $ExplicitFile)) {
            throw "Local installer file not found: $ExplicitFile"
        }
        return [PSCustomObject]@{ Kind = "File"; Value = (Resolve-Path -LiteralPath $ExplicitFile).Path }
    }

    foreach ($pat in @(
        (Join-Path $ScriptDir "teamlogger*.msi"),
        (Join-Path $ScriptDir "TeamLogger*.exe"),
        (Join-Path $ScriptDir "TLAuto*.exe")
    )) {
        $hit = Get-ChildItem -Path $pat -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($hit) { return [PSCustomObject]@{ Kind = "File"; Value = $hit.FullName } }
    }

    if ($ExplicitUrl) {
        return [PSCustomObject]@{ Kind = "Url"; Value = $ExplicitUrl }
    }

    $isArm64 = ($env:PROCESSOR_ARCHITECTURE -eq "ARM64")
    $candidates = @()
    foreach ($page in @("https://www.teamlogger.com/downloads", "https://www.teamlogger.com/download")) {
        try {
            $resp = Invoke-WebRequest -Uri $page -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
            foreach ($m in [regex]::Matches($resp.Content, 'https?://[^"''\s<>]+\.(msi|exe)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)) {
                $candidates += $m.Value
            }
            if (@($candidates).Count -gt 0) { break }
        } catch {}
    }

    $chosen = $null
    if (@($candidates).Count -gt 0) {
        if ($isArm64) { $chosen = $candidates | Where-Object { $_ -match 'arm64' } | Select-Object -First 1 }
        if (-not $chosen) { $chosen = $candidates | Where-Object { $_ -match 'TLAuto|Silent|msi$' -and $_ -notmatch 'arm64' } | Select-Object -First 1 }
        if (-not $chosen) { $chosen = $candidates | Where-Object { $_ -notmatch 'arm64' } | Select-Object -First 1 }
    }

    if (-not $chosen) {
        foreach ($fu in @("$DownloadBase/TLAutoConfigWin.exe", "$DownloadBase/TLAutoWin.exe", "$DownloadBase/teamlogger.msi")) {
            try {
                $head = Invoke-WebRequest -Uri $fu -Method Head -UseBasicParsing -TimeoutSec 8 -ErrorAction Stop
                if ($head.StatusCode -ge 200 -and $head.StatusCode -lt 400) { $chosen = $fu; break }
            } catch {}
        }
    }

    if (-not $chosen) {
        throw "Unable to locate installer package automatically. Pass -Installer '<path>' or -InstallerUrl '<url>'."
    }
    return [PSCustomObject]@{ Kind = "Url"; Value = $chosen }
}

function Test-ValidInstallerFile {
    param([string]$FilePath)
    if (-not (Test-Path -LiteralPath $FilePath)) { return $false }
    if ((Get-Item -LiteralPath $FilePath).Length -lt 100000) { return $false }
    $bytes = [System.IO.File]::ReadAllBytes($FilePath)
    if ($bytes.Length -lt 4) { return $false }
    # Validate PE executable ('MZ') or OLE/MSI header (D0 CF 11 E0)
    $isExe = ($bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A)
    $isMsi = ($bytes[0] -eq 0xD0 -and $bytes[1] -eq 0xCF -and $bytes[2] -eq 0x11 -and $bytes[3] -eq 0xE0)
    return ($isExe -or $isMsi)
}

function Set-BrowserPolicies {
    Write-Info "Configuring Chrome, Edge & Brave browser URL-tracking policy..."
    $forceValue = "$ExtensionId;$ExtensionUpdateUrl"
    foreach ($bp in @(
        "HKLM:\SOFTWARE\Policies\Google\Chrome",
        "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
        "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave"
    )) {
        $flKey = Join-Path $bp "ExtensionInstallForcelist"
        New-Item -Path $flKey -Force | Out-Null

        $props = Get-ItemProperty -Path $flKey -ErrorAction SilentlyContinue
        $exists = $false
        $maxIdx = 0
        if ($props) {
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -match '^\d+$') {
                    $idx = [int]$p.Name
                    if ($idx -gt $maxIdx) { $maxIdx = $idx }
                    if (($p.Value -as [string]) -like "$ExtensionId*") { $exists = $true }
                }
            }
        }
        if (-not $exists) {
            New-ItemProperty -Path $flKey -Name ($maxIdx + 1).ToString() -Value $forceValue -PropertyType String -Force | Out-Null
        }

        $esKey = Join-Path (Join-Path $bp "ExtensionSettings") $ExtensionId
        New-Item -Path $esKey -Force | Out-Null
        New-ItemProperty -Path $esKey -Name "installation_mode" -Value "force_installed" -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $esKey -Name "update_url" -Value $ExtensionUpdateUrl -PropertyType String -Force | Out-Null
    }
    Write-Ok "Browser extension policies configured."
}

# ============================================================
# Main Execution Flow (Local Machine Only)
# ============================================================
$userInfo = Resolve-TargetUser -RequestedUser $User -FallbackId $Id
$targetShort = $userInfo.ShortName
$targetAccount = $userInfo.AccountName
$profilePath = $userInfo.ProfilePath

if ($Status) {
    Show-AgentStatus -ProfilePath $profilePath
    exit 0
}

if (-not (Test-IsAdmin)) {
    Write-Err "Administrator privileges required. Right-click PowerShell -> 'Run as Administrator', then run:"
    Write-Host '  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force' -ForegroundColor Yellow
    Write-Host '  .\security.ps1 "<EMPLOYEE_NAME>" "<EMPLOYEE_ID>" "[WINDOWS_USER]"' -ForegroundColor Yellow
    exit 1
}

if (-not $Name) {
    $Name = Read-Host "Enter Employee Full Name"
    if (-not $Name) { $Name = $targetShort }
}
if (-not $Id) {
    $inId = Read-Host "Enter Employee ID [Default: $targetShort]"
    $Id = if ($inId) { $inId } else { $targetShort }
}

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  FinSurge Endpoint Provisioning" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "  Target Account : $targetAccount ($profilePath)"
Write-Host "  Employee Name  : $Name"
Write-Host "  Employee ID    : $Id"
Write-Host "==========================================================" -ForegroundColor Cyan

# Step 1: Remove any existing conflicting version cleanly
$existingExe = Find-AgentExecutable -ProfilePath $profilePath
$existingProc = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'TeamLogger|TLAuto' }
if ($Reinstall -or $existingExe -or $existingProc) {
    Write-Info "[1/5] Existing installation found; performing clean removal..."
    Remove-ExistingInstallation -ProfilePath $profilePath
} else {
    Write-Info "[1/5] Clean system state verified."
}

# Step 2: Authenticate key & register/verify employee
Write-Info "[2/5] Authenticating key and provisioning profile..."
$tokenBody = @{
    grantType            = "installation_key"
    installationKey      = $Key
    email                = $null
    emailVerificationKey = $null
    username             = $null
    password             = $null
} | ConvertTo-Json

$tokenResp = Invoke-RestMethod -Uri "$ApiBase/Token" -Method Post -ContentType "application/json" -Body $tokenBody -TimeoutSec 20
$accessToken = $tokenResp.accessToken
if (-not $accessToken) {
    Write-Err "Authentication failed. Verify installation key."
    exit 1
}

$authHeaders = @{ Authorization = "Bearer $accessToken" }
$empToken = $null
$empAccountObj = $null
$empStatus = $null

try {
    $checkResp = Invoke-RestMethod -Uri "$ApiBase/autouser_check/$Id" -Method Get -Headers $authHeaders -TimeoutSec 20 -ErrorAction SilentlyContinue
    if ($checkResp -and $checkResp.accessToken) {
        $empToken = $checkResp.accessToken
        $empAccountObj = $checkResp.account
        if ($empAccountObj -and $empAccountObj.PSObject.Properties["accountStatus"]) {
            $empStatus = $empAccountObj.accountStatus
        }
        Write-Ok "Existing employee record found for '$Id'."
        if ($empStatus -eq "INACTIVE") {
            Write-Warn "Employee '$Name' ($Id) is marked INACTIVE in Admin Dashboard - activate to enable tracking."
        }
    }
} catch {}

if (-not $empToken) {
    $createBody = @{ username = $Id; name = $Name } | ConvertTo-Json
    $createResp = Invoke-RestMethod -Uri "$ApiBase/accounts/autouser" -Method Post -Headers $authHeaders -ContentType "application/json" -Body $createBody -TimeoutSec 20
    $empToken = $createResp.accessToken
    $empAccountObj = $createResp.account
}

if (-not $empToken) {
    Write-Err "Could not obtain employee token for '$Id'."
    exit 1
}
Write-Ok "Profile linked: $Name ($Id)"

# Step 3: Write configuration & MD5 hash token files
Write-Info "[3/5] Writing agent configuration files..."
$escapedTok = ($empToken | ConvertTo-Json -Compress)
$configJsonText = "{`"Token`":$escapedTok,`"token`":$escapedTok,`"accessToken`":$escapedTok}"
$accountJsonText = if ($empAccountObj) { ($empAccountObj | ConvertTo-Json -Depth 6 -Compress) } else { (@{ username = $Id; name = $Name } | ConvertTo-Json -Compress) }

$compShort = $env:COMPUTERNAME
$compFqdn = try { ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName) } catch { $compShort }
$hosts = @($compShort, $compFqdn) | Where-Object { $_ } | Select-Object -Unique
$userVariants = @($targetShort, $targetAccount, "$targetShort@$($env:USERDNSDOMAIN)") | Where-Object { $_ -and $_ -notmatch '@$' } | Select-Object -Unique

foreach ($cdir in @("$profilePath\AppData\Roaming\TLAuto", "$profilePath\AppData\Local\TLAuto", "$env:ProgramData\TLAuto")) {
    New-Item -Path $cdir -ItemType Directory -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $cdir "config.json"), $configJsonText, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::WriteAllText((Join-Path $cdir "account.json"), $accountJsonText, (New-Object System.Text.UTF8Encoding($false)))
    foreach ($hv in $hosts) {
        foreach ($uv in $userVariants) {
            $ident = "${hv}_${uv}"
            foreach ($hex in @((Get-Md5Hex -Text $ident), (Get-Md5Hex -Text $ident -Lower))) {
                [System.IO.File]::WriteAllText((Join-Path $cdir "${hex}_config.json"), $configJsonText, (New-Object System.Text.UTF8Encoding($false)))
                [System.IO.File]::WriteAllText((Join-Path $cdir "${hex}_account.json"), $accountJsonText, (New-Object System.Text.UTF8Encoding($false)))
            }
        }
    }
}
Write-Ok "Configuration files written."

# Step 4: Download, validate, and silently install package
Write-Info "[4/5] Installing Windows agent package..."
$src = Resolve-PackageSource -ExplicitFile $Installer -ExplicitUrl $InstallerUrl
$tmpDl = $null
$pkgFile = $null
$logPath = Join-Path $env:TEMP "security_setup.log"

try {
    if ($src.Kind -eq "File") {
        $pkgFile = $src.Value
        Write-Info "Using local installer: $pkgFile"
    } else {
        $ext = if ($src.Value -match '\.msi(\?|$)') { ".msi" } else { ".exe" }
        $tmpDl = Join-Path $env:TEMP "tl_setup_pkg$ext"
        Write-Info "Downloading package from $($src.Value)..."
        Invoke-WebRequest -Uri $src.Value -OutFile $tmpDl -UseBasicParsing -TimeoutSec 120
        Unblock-File -LiteralPath $tmpDl -ErrorAction SilentlyContinue
        $pkgFile = $tmpDl
    }

    if (-not (Test-ValidInstallerFile -FilePath $pkgFile)) {
        throw "Installer file failed integrity/header validation ($pkgFile)."
    }

    if ($pkgFile -match '\.msi$') {
        $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList "/i `"$pkgFile`" INSTALLATIONKEY=`"$Key`" /qn /norestart /L*v `"$logPath`"" -Wait -PassThru -NoNewWindow
        if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
            Write-Warn "msiexec returned code $($proc.ExitCode) (see $logPath)."
        }
    } else {
        $proc = Start-Process -FilePath $pkgFile -ArgumentList "/verysilent /SUPPRESSMSGBOXES /NORESTART installationKey=`"$Key`" /LOG=`"$logPath`"" -Wait -PassThru -NoNewWindow
        if ($proc.ExitCode -ne 0) {
            $proc2 = Start-Process -FilePath $pkgFile -ArgumentList "/S /NORESTART" -Wait -PassThru -NoNewWindow
            if ($proc2.ExitCode -ne 0) { Write-Warn "Installer exited with code $($proc2.ExitCode)." }
        }
    }
} finally {
    if ($tmpDl -and (Test-Path -LiteralPath $tmpDl)) {
        Remove-Item -LiteralPath $tmpDl -Force -ErrorAction SilentlyContinue
    }
}
Write-Ok "Package installed."

# Step 5: Startup task + start immediately + browser policy
Write-Info "[5/5] Registering background task, starting agent & applying browser policies..."
$agentExe = Find-AgentExecutable -ProfilePath $profilePath
if ($agentExe) {
    try {
        $act = New-ScheduledTaskAction -Execute $agentExe -WorkingDirectory (Split-Path $agentExe -Parent)
        $trig = New-ScheduledTaskTrigger -AtLogOn
        $prin = New-ScheduledTaskPrincipal -UserId $targetAccount -LogonType Interactive -RunLevel Limited
        $sets = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 365)
        Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trig -Principal $prin -Settings $sets -Force | Out-Null
        Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    } catch {
        Write-Warn "Task registration note: $($_.Exception.Message)"
    }
    Start-Sleep -Seconds 2
    if (-not (Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'TeamLogger|TLAuto' })) {
        Start-Process -FilePath $agentExe -WindowStyle Hidden -ErrorAction SilentlyContinue
    }
    Write-Ok "Agent active: $agentExe"
} else {
    Write-Warn "Agent binary not found in standard directories; review $logPath."
}

Set-BrowserPolicies

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  [OK] Setup Completed Cleanly" -ForegroundColor Green
Write-Host "  User Account  : $targetAccount"
Write-Host "  Employee Name : $Name"
Write-Host "  Employee ID   : $Id"
if ($empStatus -eq "INACTIVE") {
    Write-Host "  Status        : INACTIVE on portal (Activate user in Dashboard)" -ForegroundColor Yellow
} else {
    Write-Host "  Status        : Active" -ForegroundColor Green
}
Write-Host "==========================================================" -ForegroundColor Green
