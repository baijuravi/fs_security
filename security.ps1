<#
.SYNOPSIS
    FinSurge Windows Workstation Security Improvement Setup (Standalone)

.DESCRIPTION
    Self-contained silent PowerShell setup for Windows 10/11 workstations.
    Run PowerShell as Administrator and provide Employee Name, Employee ID,
    Email Address, and select the assigned department group. Laptop hostname
    and active Windows user profile are detected automatically.

.EXAMPLE
    .\security.ps1 "Baiju Ravi" "EMP001" "baiju.ravi@finsurge.ai" "Devops"
.EXAMPLE
    .\security.ps1 -Name "Baiju Ravi" -Id "EMP001" -Email "baiju.ravi@finsurge.ai" -Reinstall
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
    [string]$Email = "",

    [Parameter(Position = 3)]
    [string]$Group = "",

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
$ProgressPreference = "SilentlyContinue"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

# Hardcoded enterprise enrollment key (never prompted interactively)
$EnrollmentKey = "27d0c341ef3e46158ec9042d0771463b"

$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$ExtensionId = "ignpacbgnbnkaiooknalneoeladjnfgb"
$ExtensionUpdateUrl = "https://clients2.google.com/service/update2/crx"
$ApiBase = "https://api2.teamlogger.com/api"
$DefaultPackageUrl = "https://downloads.teamlogger.com/TLAuto.exe"
$InstallBaseDir = Join-Path $env:ProgramData "FinSurge\Security"
$TaskName = "FinSurgeSecurityService"

$AvailableGroups = @(
    "Business Analyst",
    "Developers",
    "Devops",
    "Farook Team",
    "HR",
    "Murex",
    "PMO",
    "Suresh Team",
    "Testing"
)

function Write-InfoLog { param([string]$Msg) Write-Information "[INFO] $Msg" -InformationAction Continue }
function Write-OkLog   { param([string]$Msg) Write-Information "[OK]   $Msg" -InformationAction Continue }
function Write-WarnLog { param([string]$Msg) Write-Warning $Msg }
function Write-ErrLog  { param([string]$Msg) Write-Error $Msg -ErrorAction Continue }

function Show-Usage {
    $helpText = @"

==================================================================
  FinSurge Security Improvement Deployment (security.ps1)
==================================================================
  Run PowerShell as Administrator:
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
    .\security.ps1 "<FULL_NAME>" "<EMP_ID>" "<EMAIL>" "[GROUP]"

  Examples:
    .\security.ps1 "Baiju Ravi" "EMP001" "baiju.ravi@finsurge.ai"
    .\security.ps1 "Baiju Ravi" "EMP001" "baiju.ravi@finsurge.ai" "Devops"
    .\security.ps1 -Name "Baiju Ravi" -Id "EMP001" -Email "baiju.ravi@finsurge.ai" -Reinstall
    .\security.ps1 -Status

  Options:
    -Name <String>       Employee Full Name
    -Id <String>         Employee ID
    -Email <String>      Employee Email Address
    -Group <Num|Name>    Group allocation (1-9 or exact group name)
    -Installer <Path>    Local .zip / .msi / .exe package path override
    -InstallerUrl <Url>  Custom package download URL override
    -Reinstall           Force purge of prior agent builds before setup
    -Status              Audit security agent, task, config & browser policy status
    -Help                Show this help
==================================================================
"@
    Write-Output $helpText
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

function Resolve-GroupSelection {
    param([string]$InputGroup)

    $trimmed = $InputGroup.Trim()
    if ($trimmed) {
        if ($trimmed -match '^\d+$') {
            $idx = [int]$trimmed
            if ($idx -ge 1 -and $idx -le $AvailableGroups.Count) {
                return $AvailableGroups[$idx - 1]
            }
        }
        foreach ($g in $AvailableGroups) {
            if ($g -ieq $trimmed) { return $g }
        }
        Write-WarnLog "Group '$trimmed' did not match predefined list; please select from menu."
    }

    Write-Information "" -InformationAction Continue
    Write-Information "----------------------------------------------------------" -InformationAction Continue
    Write-Information "  Select Department Group Allocation" -InformationAction Continue
    Write-Information "----------------------------------------------------------" -InformationAction Continue
    for ($i = 0; $i -lt $AvailableGroups.Count; $i++) {
        Write-Information ("  [{0}] {1}" -f ($i + 1), $AvailableGroups[$i]) -InformationAction Continue
    }
    Write-Information "----------------------------------------------------------" -InformationAction Continue

    while ($true) {
        $choice = (Read-Host "Enter Group Number (1-$($AvailableGroups.Count))").Trim()
        if ($choice -match '^\d+$') {
            $num = [int]$choice
            if ($num -ge 1 -and $num -le $AvailableGroups.Count) {
                return $AvailableGroups[$num - 1]
            }
        }
        foreach ($g in $AvailableGroups) {
            if ($g -ieq $choice) { return $g }
        }
        Write-WarnLog "Invalid selection. Enter a number from 1 to $($AvailableGroups.Count)."
    }
}

function Resolve-WorkstationContext {
    $compShort = $env:COMPUTERNAME
    $compFqdn = if ($env:USERDNSDOMAIN) { "$compShort.$($env:USERDNSDOMAIN)".ToLowerInvariant() } else { $compShort }

    $active = $null
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs -and $cs.UserName) { $active = $cs.UserName }
    } catch { Write-Verbose $_.Exception.Message }

    if (-not $active) {
        try {
            $exp = Get-CimInstance -ClassName Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($exp) {
                $own = Invoke-CimMethod -InputObject $exp -MethodName GetOwner -ErrorAction SilentlyContinue
                if ($own -and $own.User) {
                    $active = if ($own.Domain) { "$($own.Domain)\$($own.User)" } else { $own.User }
                }
            }
        } catch { Write-Verbose $_.Exception.Message }
    }

    $account = if ($active) { $active } elseif ($env:USERNAME) { $env:USERNAME } else { $compShort }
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
            } catch { Write-Verbose $_.Exception.Message }
        }
    }
    if (-not $profilePath -and (Test-Path "C:\Users\$short" -ErrorAction SilentlyContinue)) {
        $profilePath = "C:\Users\$short"
    }
    if (-not $profilePath) {
        $profilePath = $env:USERPROFILE
    }

    return [PSCustomObject]@{
        Hostname    = $compShort
        Fqdn        = $compFqdn
        AccountName = $account
        ShortName   = $short
        ProfilePath = $profilePath
    }
}

function Find-SecurityAgentExe {
    param([string]$ProfilePath)
    $dirs = @(
        $InstallBaseDir,
        "${env:ProgramFiles}\FinSurge\Security",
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
                $_.Name -match '^(TLAuto|TeamLogger)\.exe$'
            } | Select-Object -First 1
            if ($exe) { return $exe.FullName }
        } catch { Write-Verbose $_.Exception.Message }
    }
    return $null
}

function Show-SecurityStatus {
    param([string]$ProfilePath, [string]$ComputerHostname, [string]$AccountName)
    Write-Output ""
    Write-Output "=========================================================="
    Write-Output "  FinSurge Security Improvement Status ($ComputerHostname)"
    Write-Output "=========================================================="

    $procs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'TeamLogger|TLAuto' }
    if ($procs) {
        Write-OkLog "Security Process : Active (Running)"
    } else {
        Write-WarnLog "Security Process : Not active"
    }

    $svcs = $null
    try {
        $svcs = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match 'TeamLogger|TLAuto' -or $_.DisplayName -match 'TeamLogger|TLAuto' }
    } catch { Write-Verbose $_.Exception.Message }
    if ($svcs) {
        foreach ($s in $svcs) { Write-OkLog "System Service   : Active [$($s.Status)]" }
    } else {
        Write-InfoLog "System Service   : User-session scheduled mode"
    }

    $taskFound = $null
    try {
        $taskFound = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
            $_.TaskName -eq $TaskName -or $_.TaskName -like "TLAuto*" -or $_.TaskName -like "*TeamLogger*"
        } | Select-Object -First 1
    } catch { Write-Verbose $_.Exception.Message }
    if ($taskFound) {
        Write-OkLog "Startup Task     : $($taskFound.TaskName) [$($taskFound.State)]"
    } else {
        Write-WarnLog "Startup Task     : Not registered"
    }

    foreach ($dir in @($InstallBaseDir, "$ProfilePath\AppData\Roaming\TLAuto", "$ProfilePath\AppData\Local\TLAuto", "$env:ProgramData\TLAuto")) {
        try {
            if (Test-Path (Join-Path $dir "config.json") -ErrorAction SilentlyContinue) {
                Write-OkLog "Security Config  : Provisioned ($dir)"
            }
        } catch { Write-Verbose $_.Exception.Message }
    }

    if ($AccountName) {
        $winHash = Get-Md5Hex -Text $AccountName
        $winCfgPath = Join-Path "$env:ProgramData\TLAuto" "${winHash}_config.json"
        if (Test-Path -LiteralPath $winCfgPath -ErrorAction SilentlyContinue) {
            Write-OkLog "Session Binding  : Verified ($AccountName -> $winHash)"
        } else {
            Write-WarnLog "Session Binding  : Missing native token file ($winCfgPath)"
        }
    }

    $hasChrome = $false
    $hasEdge = $false
    try {
        $chromePol = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist" -ErrorAction SilentlyContinue
        if ($chromePol) {
            foreach ($prop in $chromePol.PSObject.Properties) {
                if (($prop.Value -as [string]) -like "$ExtensionId*") { $hasChrome = $true; break }
            }
        }
    } catch { Write-Verbose $_.Exception.Message }
    try {
        $edgePol = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist" -ErrorAction SilentlyContinue
        if ($edgePol) {
            foreach ($prop in $edgePol.PSObject.Properties) {
                if (($prop.Value -as [string]) -like "$ExtensionId*") { $hasEdge = $true; break }
            }
        }
    } catch { Write-Verbose $_.Exception.Message }
    if ($hasChrome -and $hasEdge) {
        Write-OkLog "Browser Policy   : Enforced for Chrome and Edge"
    } elseif ($hasChrome -or $hasEdge) {
        Write-WarnLog ("Browser Policy   : Partial (Chrome={0}, Edge={1})" -f $hasChrome, $hasEdge)
    } else {
        Write-WarnLog "Browser Policy   : Extension policy not configured"
    }
    Write-Output "=========================================================="
}

function Clear-PriorSecurityInstall {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$ProfilePath)

    if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Force purge prior security agent installations")) { return }
    Write-InfoLog "Forcefully removing previous installations before clean setup..."

    $stoppedAny = $false
    foreach ($proc in @(Get-Process -ErrorAction SilentlyContinue | Where-Object {
        $_.Id -ne $PID -and ($_.ProcessName -match 'TeamLogger|TLAuto|tlauto')
    })) {
        try {
            Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
            $stoppedAny = $true
        } catch {
            Write-Verbose $_.Exception.Message
        }
    }
    if ($stoppedAny) { Start-Sleep -Milliseconds 300 }

    # 2. Remove any related Windows services
    try {
        Get-Service -ErrorAction SilentlyContinue | Where-Object {
            $_.Name -match 'TeamLogger|TLAuto' -or $_.DisplayName -match 'TeamLogger|TLAuto'
        } | ForEach-Object {
            try { Stop-Service -Name $_.Name -Force -ErrorAction SilentlyContinue } catch { Write-Verbose $_.Exception.Message }
            [void](sc.exe delete $_.Name)
        }
    } catch { Write-Verbose $_.Exception.Message }

    # 3. Remove all old scheduled tasks (including TLAuto_* tasks from older installers)
    try {
        Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
            $_.TaskName -eq $TaskName -or $_.TaskName -like "TLAuto*" -or $_.TaskName -like "*TeamLogger*"
        } | ForEach-Object {
            try { Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch { Write-Verbose $_.Exception.Message }
        }
    } catch { Write-Verbose $_.Exception.Message }

    # 4. Run MSI/EXE silent uninstallers if installed via setup package
    foreach ($root in @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )) {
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

    # 5. Clean Run keys & Startup shortcuts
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

    # 6. Hardly remove old install & data directories
    foreach ($d in @(
        $InstallBaseDir,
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
        "$ProfilePath\AppData\Roaming\TLAuto",
        "$ProfilePath\Desktop\TLAuto"
    )) {
        if ($d -and (Test-Path $d)) {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Write-OkLog "Previous components removed cleanly."
}

function Resolve-PackageSource {
    param([string]$ExplicitFile, [string]$ExplicitUrl)

    if ($ExplicitFile) {
        if (-not (Test-Path -LiteralPath $ExplicitFile)) {
            throw "Local security package file not found: $ExplicitFile"
        }
        return [PSCustomObject]@{ Kind = "File"; Value = (Resolve-Path -LiteralPath $ExplicitFile).Path }
    }

    foreach ($pat in @(
        (Join-Path $ScriptDir "TLAutoWindows*.zip"),
        (Join-Path $ScriptDir "teamlogger*.msi"),
        (Join-Path $ScriptDir "TeamLogger*.exe"),
        (Join-Path $ScriptDir "TLAuto.exe")
    )) {
        $hit = Get-ChildItem -Path $pat -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($hit) { return [PSCustomObject]@{ Kind = "File"; Value = $hit.FullName } }
    }

    if ($ExplicitUrl) {
        return [PSCustomObject]@{ Kind = "Url"; Value = $ExplicitUrl }
    }

    return [PSCustomObject]@{ Kind = "Url"; Value = $DefaultPackageUrl }
}

function Test-ValidPackageHeader {
    param([string]$FilePath, [string]$ExpectedKind)
    if (-not (Test-Path -LiteralPath $FilePath)) { return $false }
    if ((Get-Item -LiteralPath $FilePath).Length -lt 100000) { return $false }
    $bytes = New-Object byte[] 4
    $fs = [System.IO.File]::OpenRead($FilePath)
    try {
        $readCount = $fs.Read($bytes, 0, 4)
    } finally {
        $fs.Dispose()
    }
    if ($readCount -lt 4) { return $false }
    if ($ExpectedKind -eq "zip") {
        return ($bytes[0] -eq 0x50 -and $bytes[1] -eq 0x4B)
    }
    $isExe = ($bytes[0] -eq 0x4D -and $bytes[1] -eq 0x5A)
    $isMsi = ($bytes[0] -eq 0xD0 -and $bytes[1] -eq 0xCF -and $bytes[2] -eq 0x11 -and $bytes[3] -eq 0xE0)
    return ($isExe -or $isMsi)
}

function Set-BrowserSecurityPolicy {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param()

    if (-not $PSCmdlet.ShouldProcess("HKLM:\SOFTWARE\Policies", "Configure browser extension policies")) { return }
    Write-InfoLog "Applying Chrome, Edge & Brave URL-in-Title extension policies..."
    $forceValue = "$ExtensionId;$ExtensionUpdateUrl"
    foreach ($bp in @(
        "HKLM:\SOFTWARE\Policies\Google\Chrome",
        "HKLM:\SOFTWARE\Policies\Microsoft\Edge",
        "HKLM:\SOFTWARE\Policies\BraveSoftware\Brave"
    )) {
        New-Item -Path $bp -Force | Out-Null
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

        # Remove legacy malformed ExtensionSettings subkey if present; Chromium/Edge expect a REG_SZ JSON string value
        $legacyEsSubkey = Join-Path $bp "ExtensionSettings"
        if (Test-Path -LiteralPath $legacyEsSubkey) {
            Remove-Item -LiteralPath $legacyEsSubkey -Recurse -Force -ErrorAction SilentlyContinue
        }

        $esObj = @{}
        try {
            $bpProps = Get-ItemProperty -Path $bp -Name "ExtensionSettings" -ErrorAction SilentlyContinue
            if ($bpProps -and $bpProps.PSObject.Properties["ExtensionSettings"] -and $bpProps.ExtensionSettings) {
                $parsed = $bpProps.ExtensionSettings | ConvertFrom-Json -ErrorAction SilentlyContinue
                if ($parsed) {
                    foreach ($ep in $parsed.PSObject.Properties) {
                        $esObj[$ep.Name] = $ep.Value
                    }
                }
            }
        } catch { Write-Verbose $_.Exception.Message }

        $esObj[$ExtensionId] = @{
            installation_mode = "force_installed"
            update_url        = $ExtensionUpdateUrl
        }
        $esJson = $esObj | ConvertTo-Json -Depth 6 -Compress
        New-ItemProperty -Path $bp -Name "ExtensionSettings" -Value $esJson -PropertyType String -Force | Out-Null
    }
    Write-OkLog "Browser extension policies configured (Chrome, Edge & Brave)."
}

# ============================================================
# Main Execution Flow (Local Machine Only - Silent Background)
# ============================================================
$wsContext = Resolve-WorkstationContext
$compShort = $wsContext.Hostname
$compFqdn = $wsContext.Fqdn
$targetShort = $wsContext.ShortName
$targetAccount = $wsContext.AccountName
$profilePath = $wsContext.ProfilePath

if ($Status) {
    Show-SecurityStatus -ProfilePath $profilePath -ComputerHostname $compShort -AccountName $targetAccount
    exit 0
}

if (-not (Test-IsAdmin)) {
    Write-ErrLog "Administrator privileges required. Right-click PowerShell -> 'Run as Administrator', then run:"
    Write-Output "  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force"
    Write-Output '  .\security.ps1 "<FULL_NAME>" "<EMP_ID>" "<EMAIL>"'
    exit 1
}

if (-not $Name) {
    $Name = (Read-Host "Enter Employee Full Name").Trim()
    if (-not $Name) { $Name = $compShort }
}
if (-not $Id) {
    $inId = (Read-Host "Enter Employee ID [Default: $compShort]").Trim()
    $Id = if ($inId) { $inId } else { $compShort }
}
if (-not $Email) {
    while ($true) {
        $Email = (Read-Host "Enter Employee Email Address (e.g. name@finsurge.ai)").Trim()
        if ($Email -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') { break }
        Write-WarnLog "Please enter a valid corporate email address."
    }
}
$SelectedGroup = Resolve-GroupSelection -InputGroup $Group

Write-Output ""
Write-Output "=========================================================="
Write-Output "  FinSurge Security Improvement Provisioning"
Write-Output "=========================================================="
Write-Output "  Hostname       : $compShort ($compFqdn)"
Write-Output "  Active Account : $targetAccount ($profilePath)"
Write-Output "  Employee Name  : $Name"
Write-Output "  Employee ID    : $Id"
Write-Output "  Email Address  : $Email"
Write-Output "  Assigned Group : $SelectedGroup"
Write-Output "=========================================================="

# Step 1: Always cleanly purge/overwrite any existing installation
$existingExe = Find-SecurityAgentExe -ProfilePath $profilePath
$existingProc = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'TeamLogger|TLAuto' }
$existingTasks = $null
try {
    $existingTasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
        $_.TaskName -eq $TaskName -or $_.TaskName -like "TLAuto*" -or $_.TaskName -like "*TeamLogger*"
    }
} catch { Write-Verbose $_.Exception.Message }

if ($Reinstall -or $existingExe -or $existingProc -or $existingTasks -or (Test-Path "$env:ProgramData\TLAuto") -or (Test-Path "$profilePath\AppData\Roaming\TLAuto")) {
    Write-InfoLog "[1/5] Existing agent components found; force-cleaning before fresh install..."
    Clear-PriorSecurityInstall -ProfilePath $profilePath -Confirm:$false
} else {
    Write-InfoLog "[1/5] Clean system state verified."
}

# Step 2: Authenticate hardcoded enrollment key & register/verify profile
Write-InfoLog "[2/5] Authenticating workstation enrollment & provisioning profile..."
$tokenBody = @{
    grantType            = "installation_key"
    installationKey      = $EnrollmentKey
    email                = $null
    emailVerificationKey = $null
    username             = $null
    password             = $null
} | ConvertTo-Json

$tokenResp = Invoke-RestMethod -Uri "$ApiBase/Token" -Method Post -ContentType "application/json" -Body $tokenBody -TimeoutSec 20
$accessToken = $tokenResp.accessToken
if (-not $accessToken) {
    Write-ErrLog "Workstation enrollment authentication failed."
    exit 1
}

$authHeaders = @{ Authorization = "Bearer $accessToken" }
$empToken = $null
$empAccountObj = $null
$empStatus = $null

foreach ($lookupKey in (@($Id, $Email) | Where-Object { $_ } | Select-Object -Unique)) {
    try {
        $encodedKey = [System.Uri]::EscapeDataString($lookupKey)
        $checkResp = Invoke-RestMethod -Uri "$ApiBase/autouser_check/$encodedKey" -Method Get -Headers $authHeaders -TimeoutSec 20 -ErrorAction SilentlyContinue
        if ($checkResp -and $checkResp.accessToken) {
            $empToken = $checkResp.accessToken
            $empAccountObj = $checkResp.account
            if ($empAccountObj -and $empAccountObj.PSObject.Properties["accountStatus"]) {
                $empStatus = $empAccountObj.accountStatus
            }
            Write-OkLog "Existing workstation profile verified ($lookupKey)."
            if ($empStatus -eq "INACTIVE") {
                Write-WarnLog "Profile '$Name' ($Id) is marked INACTIVE in admin console - activate user to complete setup."
            }
            break
        }
    } catch { Write-Verbose $_.Exception.Message }
}

$groupSynced = $false
$emailSynced = $false
if (-not $empToken) {
    $createPayload = @{
        username  = $Id
        name      = $Name
        email     = $Email
        group     = $SelectedGroup
        groupName = $SelectedGroup
    } | ConvertTo-Json

    $createResp = Invoke-RestMethod -Uri "$ApiBase/accounts/autouser" -Method Post -Headers $authHeaders -ContentType "application/json" -Body $createPayload -TimeoutSec 20
    $empToken = $createResp.accessToken
    $empAccountObj = $createResp.account
}

if (-not $empToken) {
    Write-ErrLog "Could not complete profile registration for '$Id'."
    exit 1
}

if ($empAccountObj) {
    if ($empAccountObj.PSObject.Properties["email"] -and $empAccountObj.email -ieq $Email) {
        $emailSynced = $true
    }
    if ($empAccountObj.PSObject.Properties["egNames"] -and $empAccountObj.egNames) {
        $groupSynced = $true
    }
}
Write-OkLog "Profile linked: $Name ($Id | $Email | Group: $SelectedGroup)"
if (-not $emailSynced) {
    Write-InfoLog "Note: Server enrollment-key endpoint sets auto-generated email placeholder; assign '$Email' in admin portal if required."
}
if (-not $groupSynced) {
    Write-InfoLog "Note: Server enrollment-key scope restricts group API writes (403); assign '$SelectedGroup' in admin portal if required."
}

# Step 3: Deploy silent background binaries from TLAutoWindows.zip (ZERO interactive console wizard)
Write-InfoLog "[3/5] Installing Windows security binaries silently..."
New-Item -Path $InstallBaseDir -ItemType Directory -Force | Out-Null
$src = Resolve-PackageSource -ExplicitFile $Installer -ExplicitUrl $InstallerUrl
$tmpDl = $null
$agentExe = $null
$logPath = Join-Path $env:TEMP "fs_security_setup.log"

try {
    $pkgFile = $null
    if ($src.Kind -eq "File") {
        $pkgFile = $src.Value
        Write-InfoLog "Using local security package: $pkgFile"
    } else {
        $ext = if ($src.Value -match '\.zip(\?|$)') { ".zip" } elseif ($src.Value -match '\.msi(\?|$)') { ".msi" } else { ".exe" }
        $tmpDl = Join-Path $env:TEMP "fs_sec_pkg$ext"
        Write-InfoLog "Downloading official Windows security package in background..."
        $wc = New-Object System.Net.WebClient
        try {
            $wc.DownloadFile($src.Value, $tmpDl)
        } finally {
            $wc.Dispose()
        }
        Unblock-File -LiteralPath $tmpDl -ErrorAction SilentlyContinue
        $pkgFile = $tmpDl
    }

    if ($pkgFile -match '\.zip$') {
        if (-not (Test-ValidPackageHeader -FilePath $pkgFile -ExpectedKind "zip")) {
            throw "Downloaded archive failed ZIP integrity verification ($pkgFile)."
        }
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [System.IO.Compression.ZipFile]::OpenRead($pkgFile)
        try {
            foreach ($entry in $zip.Entries) {
                $leafName = Split-Path $entry.FullName -Leaf
                if ($leafName -in @("TLAuto.exe", "TLAutoMonitor.exe")) {
                    $destFile = Join-Path $InstallBaseDir $leafName
                    $inStream = $entry.Open()
                    $outStream = [System.IO.File]::Open($destFile, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
                    try { $inStream.CopyTo($outStream) } finally { $outStream.Dispose(); $inStream.Dispose() }
                    Unblock-File -LiteralPath $destFile -ErrorAction SilentlyContinue
                }
            }
        } finally {
            $zip.Dispose()
        }
        $cand = Join-Path $InstallBaseDir "TLAuto.exe"
        if (Test-ValidPackageHeader -FilePath $cand -ExpectedKind "exe") {
            $agentExe = $cand
        }
    } elseif ($pkgFile -match '\.msi$') {
        if (-not (Test-ValidPackageHeader -FilePath $pkgFile -ExpectedKind "msi")) {
            throw "MSI installer failed integrity verification."
        }
        $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList "/i `"$pkgFile`" INSTALLATIONKEY=`"$EnrollmentKey`" /qn /norestart /L*v `"$logPath`"" -Wait -PassThru -NoNewWindow
        if ($proc.ExitCode -ne 0 -and $proc.ExitCode -ne 3010) {
            Write-WarnLog "Package setup returned code $($proc.ExitCode) (details: $logPath)."
        }
        $agentExe = Find-SecurityAgentExe -ProfilePath $profilePath
    } else {
        if (-not (Test-ValidPackageHeader -FilePath $pkgFile -ExpectedKind "exe")) {
            throw "Executable failed integrity verification."
        }
        # Direct binary placement (no interactive console wizard execution)
        $destFile = Join-Path $InstallBaseDir "TLAuto.exe"
        if ($tmpDl -and $pkgFile -eq $tmpDl) {
            Move-Item -LiteralPath $pkgFile -Destination $destFile -Force
        } else {
            Copy-Item -LiteralPath $pkgFile -Destination $destFile -Force
        }
        Unblock-File -LiteralPath $destFile -ErrorAction SilentlyContinue
        $agentExe = $destFile
    }
} finally {
    if ($tmpDl -and (Test-Path -LiteralPath $tmpDl)) {
        Remove-Item -LiteralPath $tmpDl -Force -ErrorAction SilentlyContinue
    }
}

if (-not $agentExe -or -not (Test-Path -LiteralPath $agentExe)) {
    Write-ErrLog "Failed to deploy silent Windows security binary."
    exit 1
}
Write-OkLog "Security binaries deployed cleanly to $InstallBaseDir."

# Step 4: Write agent token & identity configs into WorkingDirectory AND AppData/ProgramData
Write-InfoLog "[4/5] Writing security agent configuration files..."
$escapedTok = ($empToken | ConvertTo-Json -Compress)
$configJsonText = "{`"Token`":$escapedTok,`"token`":$escapedTok,`"accessToken`":$escapedTok}"

$accountRecord = if ($empAccountObj) { $empAccountObj } else { [PSCustomObject]@{ username = $Id; name = $Name } }
if (-not $accountRecord.PSObject.Properties["email"] -or -not $accountRecord.email) {
    $accountRecord | Add-Member -NotePropertyName "email" -NotePropertyValue $Email -Force
}
if (-not $accountRecord.PSObject.Properties["group"] -or -not $accountRecord.group) {
    $accountRecord | Add-Member -NotePropertyName "group" -NotePropertyValue $SelectedGroup -Force
}
$accountJsonText = ($accountRecord | ConvertTo-Json -Depth 6 -Compress)

$hostNames = @($compShort, $compFqdn) | Where-Object { $_ } | Select-Object -Unique
$domainPart = if ($targetAccount -match '^([^\\]+)\\') { $matches[1] } elseif ($env:USERDOMAIN) { $env:USERDOMAIN } else { $compShort }

$identStrings = New-Object System.Collections.Generic.List[string]
# Native Windows agent identity key: Environment.UserDomainName + "\" + Environment.UserName
foreach ($d in (@($domainPart, $compShort, $env:USERDOMAIN) | Where-Object { $_ } | Select-Object -Unique)) {
    $identStrings.Add("$d\$targetShort")
    $identStrings.Add("$($d.ToUpperInvariant())\$targetShort")
}
if ($targetAccount) { $identStrings.Add($targetAccount) }
if ($targetShort) { $identStrings.Add($targetShort) }
foreach ($hv in $hostNames) {
    $identStrings.Add("${hv}_${targetShort}")
    if ($targetAccount) { $identStrings.Add("${hv}_${targetAccount}") }
}
$uniqueIdents = $identStrings | Where-Object { $_ } | Select-Object -Unique

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
foreach ($cdir in @($InstallBaseDir, "$profilePath\AppData\Roaming\TLAuto", "$profilePath\AppData\Local\TLAuto", "$env:ProgramData\TLAuto")) {
    New-Item -Path $cdir -ItemType Directory -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $cdir "config.json"), $configJsonText, $utf8NoBom)
    [System.IO.File]::WriteAllText((Join-Path $cdir "account.json"), $accountJsonText, $utf8NoBom)
    foreach ($ident in $uniqueIdents) {
        $hex = Get-Md5Hex -Text $ident
        [System.IO.File]::WriteAllText((Join-Path $cdir "${hex}_config.json"), $configJsonText, $utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $cdir "${hex}_account.json"), $accountJsonText, $utf8NoBom)
    }
}
Write-OkLog "Security configuration files saved."

# Step 5: Silent startup task + background launch + browser security policies
Write-InfoLog "[5/5] Registering startup service, launching background agent & applying browser security policies..."
try {
    $act = New-ScheduledTaskAction -Execute $agentExe -WorkingDirectory $InstallBaseDir
    $trig = New-ScheduledTaskTrigger -AtLogOn
    $prin = New-ScheduledTaskPrincipal -UserId $targetAccount -LogonType Interactive -RunLevel Limited
    $sets = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 365) -Hidden
    Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trig -Principal $prin -Settings $sets -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
} catch {
    Write-WarnLog "Startup task note: $($_.Exception.Message)"
}

Start-Sleep -Milliseconds 500
if (-not (Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'TeamLogger|TLAuto' })) {
    Start-Process -FilePath $agentExe -WorkingDirectory $InstallBaseDir -WindowStyle Hidden -ErrorAction SilentlyContinue
}

Set-BrowserSecurityPolicy -Confirm:$false

Write-Output ""
Write-Output "=========================================================="
Write-Output "  [OK] FinSurge Security Improvement Setup Completed"
Write-Output "  Hostname       : $compShort"
Write-Output "  Active Account : $targetAccount"
Write-Output "  Employee Name  : $Name"
Write-Output "  Employee ID    : $Id"
Write-Output "  Email Address  : $Email"
Write-Output "  Department     : $SelectedGroup"
if ($empStatus -eq "INACTIVE") {
    Write-Output "  Portal Status  : INACTIVE (Activate user in admin console)"
} else {
    Write-Output "  Portal Status  : Active"
}
Write-Output "=========================================================="
