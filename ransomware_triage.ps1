<# 
Ransomware basic triage collector for Windows.

This script is read-only. It collects local triage data, writes JSON/Markdown
reports, and optionally creates a ZIP package. It does not upload data, kill
processes, delete files, decrypt files, or execute suspicious samples.

Run from an elevated PowerShell prompt when possible:
  powershell -ExecutionPolicy Bypass -File .\ransomware_triage.ps1

Useful options:
  -RecentDays 3
  -IncludeEventLogs
  -DeepScan
  -NoZip
#>

[CmdletBinding()]
param(
    [string]$OutputRoot = "",
    [int]$RecentDays = 7,
    [int]$MaxFilesPerRoot = 20000,
    [int]$HashLimit = 100,
    [switch]$IncludeEventLogs,
    [switch]$DeepScan,
    [switch]$NoZip
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Continue"

$ScriptVersion = "1.0.0"
$RunStart = Get-Date
$Since = $RunStart.AddDays(-1 * [Math]::Abs($RecentDays))
$Timestamp = $RunStart.ToString("yyyyMMdd-HHmmss")

if ([string]::IsNullOrWhiteSpace($OutputRoot)) {
    $OutputRoot = Join-Path -Path (Get-Location) -ChildPath ("ransomware-triage-" + $Timestamp)
}

$OutputRoot = [System.IO.Path]::GetFullPath($OutputRoot)
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null

$DataDir = Join-Path $OutputRoot "data"
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null

$Warnings = New-Object System.Collections.Generic.List[string]

function Add-Warning {
    param([string]$Message)
    if (-not [string]::IsNullOrWhiteSpace($Message)) {
        $script:Warnings.Add($Message) | Out-Null
    }
}

function Invoke-Safe {
    param(
        [scriptblock]$Block,
        [object]$Default = $null,
        [string]$Label = "operation"
    )
    try {
        & $Block
    }
    catch {
        Add-Warning ($Label + " failed: " + $_.Exception.Message)
        $Default
    }
}

function Write-JsonFile {
    param(
        [string]$Name,
        [object]$Data,
        [int]$Depth = 6
    )
    $path = Join-Path $DataDir $Name
    Invoke-Safe -Label ("write " + $Name) -Block {
        $json = ConvertTo-Json -InputObject $Data -Depth $Depth
        if ([string]::IsNullOrWhiteSpace($json)) { $json = "null" }
        $json | Out-File -FilePath $path -Encoding UTF8
    } | Out-Null
    return $path
}

function Convert-FileTime {
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    try {
        return ([Management.ManagementDateTimeConverter]::ToDateTime($Value)).ToString("o")
    }
    catch {
        return [string]$Value
    }
}

function Format-DateValue {
    param([object]$Value)
    if ($null -eq $Value) { return $null }
    try {
        return ([datetime]$Value).ToString("o")
    }
    catch {
        return [string]$Value
    }
}

function Get-PropertyValue {
    param(
        [object]$Object,
        [string]$Name,
        [object]$Default = $null
    )
    if ($null -eq $Object) { return $Default }
    if (@($Object.PSObject.Properties.Match($Name)).Count -eq 0) { return $Default }
    return $Object.$Name
}

function Test-IsAdmin {
    Invoke-Safe -Label "admin check" -Default $false -Block {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
    }
}

function Get-EnvPath {
    param([string]$Name)
    $value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($value)) { return $null }
    return $value
}

function Get-ExistingPathObjects {
    param([string[]]$Paths)
    $seen = @{}
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($rawPath in $Paths) {
        if ([string]::IsNullOrWhiteSpace($rawPath)) { continue }
        $expanded = [Environment]::ExpandEnvironmentVariables($rawPath)
        if ([string]::IsNullOrWhiteSpace($expanded)) { continue }
        $full = Invoke-Safe -Label ("resolve path " + $expanded) -Default $null -Block {
            [System.IO.Path]::GetFullPath($expanded)
        }
        if ($null -eq $full) { continue }
        $key = $full.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        if (Test-Path -LiteralPath $full) {
            $item = Invoke-Safe -Label ("inspect path " + $full) -Default $null -Block {
                Get-Item -LiteralPath $full -Force -ErrorAction Stop
            }
            if ($null -ne $item) {
                $items.Add([pscustomobject]@{
                    Path = $item.FullName
                    Exists = $true
                    Type = if ($item.PSIsContainer) { "Directory" } else { "File" }
                    LastWriteTime = $item.LastWriteTime.ToString("o")
                }) | Out-Null
            }
        }
        else {
            $items.Add([pscustomobject]@{
                Path = $full
                Exists = $false
                Type = $null
                LastWriteTime = $null
            }) | Out-Null
        }
    }
    return $items
}

function Get-LimitedFiles {
    param(
        [string[]]$Roots,
        [int]$LimitPerRoot = 20000,
        [switch]$RecentOnly
    )
    $files = New-Object System.Collections.Generic.List[object]
    foreach ($root in $Roots) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        $expanded = [Environment]::ExpandEnvironmentVariables($root)
        if (-not (Test-Path -LiteralPath $expanded -PathType Container)) { continue }
        $count = 0
        Invoke-Safe -Label ("scan files " + $expanded) -Block {
            Get-ChildItem -LiteralPath $expanded -Recurse -File -Force -ErrorAction SilentlyContinue |
                Select-Object -First $LimitPerRoot |
                ForEach-Object {
                    if ((-not $RecentOnly) -or $_.LastWriteTime -ge $script:Since -or $_.CreationTime -ge $script:Since) {
                        $scriptItem = [pscustomobject]@{
                            FullName = $_.FullName
                            DirectoryName = $_.DirectoryName
                            Name = $_.Name
                            Extension = $_.Extension
                            Length = $_.Length
                            CreationTime = $_.CreationTime.ToString("o")
                            LastWriteTime = $_.LastWriteTime.ToString("o")
                        }
                        $files.Add($scriptItem) | Out-Null
                        $count++
                    }
                }
        } | Out-Null
        if ($count -ge $LimitPerRoot) {
            Add-Warning ("Scan limit reached for " + $expanded + ": " + $LimitPerRoot + " files")
        }
    }
    return $files
}

function Get-RegistryRunItems {
    $runKeys = @(
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($key in $runKeys) {
        if (-not (Test-Path $key)) { continue }
        $props = Invoke-Safe -Label ("registry run key " + $key) -Default $null -Block {
            Get-ItemProperty -Path $key -ErrorAction Stop
        }
        if ($null -eq $props) { continue }
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -like "PS*") { continue }
            $items.Add([pscustomobject]@{
                Key = $key
                Name = $prop.Name
                Value = [string]$prop.Value
            }) | Out-Null
        }
    }
    return $items
}

function Get-StartupFolderItems {
    $paths = @(
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
    )
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($path in $paths) {
        if (-not (Test-Path -LiteralPath $path -PathType Container)) { continue }
        Invoke-Safe -Label ("startup folder " + $path) -Block {
            Get-ChildItem -LiteralPath $path -Force -ErrorAction SilentlyContinue | ForEach-Object {
                $items.Add([pscustomobject]@{
                    Folder = $path
                    Name = $_.Name
                    FullName = $_.FullName
                    Length = if ($_.PSIsContainer) { $null } else { $_.Length }
                    LastWriteTime = $_.LastWriteTime.ToString("o")
                }) | Out-Null
            }
        } | Out-Null
    }
    return $items
}

function Get-TaskItems {
    Invoke-Safe -Label "scheduled tasks" -Default @() -Block {
        Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $actions = @()
            foreach ($action in $_.Actions) {
                $execute = ""
                $arguments = ""
                if (@($action.PSObject.Properties.Match("Execute")).Count -gt 0) {
                    $execute = [string]$action.Execute
                }
                if (@($action.PSObject.Properties.Match("Arguments")).Count -gt 0) {
                    $arguments = [string]$action.Arguments
                }
                $actionText = (($execute, $arguments) -join " ").Trim()
                if ([string]::IsNullOrWhiteSpace($actionText)) {
                    $actionText = ([string]$action).Trim()
                }
                $actions += $actionText
            }
            [pscustomobject]@{
                TaskName = $_.TaskName
                TaskPath = $_.TaskPath
                State = [string]$_.State
                Actions = ($actions -join " | ")
                Triggers = (($_.Triggers | ForEach-Object { [string]$_ }) -join " | ")
            }
        }
    }
}

function Get-RansomNoteCandidates {
    param(
        [string[]]$Roots,
        [int]$LimitPerRoot = 5000
    )
    $patterns = @(
        "*readme*.txt", "*read_me*.txt", "*recover*.txt", "*recovery*.txt",
        "*decrypt*.txt", "*restore*.txt", "*how_to*.txt", "*how-to*.txt",
        "*help*.txt", "*instruction*.txt", "*files*.txt", "*readme*.html",
        "*recover*.html", "*decrypt*.html", "*restore*.html", "*.hta"
    )
    $items = New-Object System.Collections.Generic.List[object]
    $files = Get-LimitedFiles -Roots $Roots -LimitPerRoot $LimitPerRoot -RecentOnly
    foreach ($file in $files) {
        $name = $file.Name.ToLowerInvariant()
        $matched = $false
        foreach ($pattern in $patterns) {
            if ($name -like $pattern) {
                $matched = $true
                break
            }
        }
        if (-not $matched) { continue }
        $preview = $null
        if ($file.Length -le 262144 -and $file.Extension -match "^\.(txt|html|hta)$") {
            $preview = Invoke-Safe -Label ("note preview " + $file.FullName) -Default $null -Block {
                $raw = Get-Content -LiteralPath $file.FullName -Raw -ErrorAction Stop
                if ($raw.Length -gt 2000) { $raw.Substring(0, 2000) } else { $raw }
            }
        }
        $items.Add([pscustomobject]@{
            FullName = $file.FullName
            Name = $file.Name
            Extension = $file.Extension
            Length = $file.Length
            CreationTime = $file.CreationTime
            LastWriteTime = $file.LastWriteTime
            Preview = $preview
        }) | Out-Null
    }

    foreach ($disk in $script:logicalDisks) {
        if (-not $disk.DeviceID) { continue }
        $root = $disk.DeviceID + "\"
        if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
        foreach ($pattern in $patterns) {
            Invoke-Safe -Label ("top-level ransom note search " + $root + " " + $pattern) -Block {
                Get-ChildItem -LiteralPath $root -File -Force -Filter $pattern -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -ge $script:Since -or $_.CreationTime -ge $script:Since } |
                    ForEach-Object {
                        $items.Add([pscustomobject]@{
                            FullName = $_.FullName
                            Name = $_.Name
                            Extension = $_.Extension
                            Length = $_.Length
                            CreationTime = $_.CreationTime.ToString("o")
                            LastWriteTime = $_.LastWriteTime.ToString("o")
                            Preview = $null
                        }) | Out-Null
                    }
            } | Out-Null
        }
    }
    return $items | Sort-Object FullName -Unique
}

function Get-ExtensionStats {
    param([object[]]$Files)
    $common = @(
        ".txt", ".log", ".csv", ".json", ".xml", ".ini", ".cfg",
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".webp",
        ".mp3", ".wav", ".mp4", ".mov", ".avi", ".mkv",
        ".zip", ".rar", ".7z", ".gz", ".tar",
        ".exe", ".dll", ".sys", ".msi", ".lnk", ".url",
        ".ps1", ".bat", ".cmd", ".vbs", ".js", ".css", ".html", ".htm",
        ".tmp", ".bak", ".old", ".db", ".sqlite"
    )
    $grouped = $Files |
        ForEach-Object {
            $ext = if ([string]::IsNullOrWhiteSpace($_.Extension)) { "[no_extension]" } else { $_.Extension.ToLowerInvariant() }
            [pscustomobject]@{
                Extension = $ext
                Length = $_.Length
                LastWriteTime = $_.LastWriteTime
            }
        } |
        Group-Object Extension |
        ForEach-Object {
            $recentCount = @($_.Group | Where-Object { [datetime]$_.LastWriteTime -ge $script:Since }).Count
            [pscustomobject]@{
                Extension = $_.Name
                Count = $_.Count
                RecentCount = $recentCount
                TotalBytes = ($_.Group | Measure-Object -Property Length -Sum).Sum
                IsUncommon = -not ($common -contains $_.Name)
            }
        } |
        Sort-Object Count -Descending
    return $grouped
}

function Get-RecentExecutableHashes {
    param([object[]]$Files, [int]$Limit = 100)
    $execExt = @(".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta", ".msi")
    $candidates = $Files |
        Where-Object {
            $execExt -contains ($_.Extension.ToLowerInvariant()) -and
            ([datetime]$_.LastWriteTime -ge $script:Since -or [datetime]$_.CreationTime -ge $script:Since)
        } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First $Limit

    $hashes = New-Object System.Collections.Generic.List[object]
    foreach ($file in $candidates) {
        $hash = Invoke-Safe -Label ("hash " + $file.FullName) -Default $null -Block {
            Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop
        }
        $hashes.Add([pscustomobject]@{
            FullName = $file.FullName
            Name = $file.Name
            Extension = $file.Extension
            Length = $file.Length
            CreationTime = $file.CreationTime
            LastWriteTime = $file.LastWriteTime
            SHA256 = if ($null -ne $hash) { $hash.Hash } else { $null }
        }) | Out-Null
    }
    return $hashes
}

function Get-EventLogSamples {
    $events = @{}
    $events.System = Invoke-Safe -Label "system events" -Default @() -Block {
        Get-WinEvent -FilterHashtable @{
            LogName = "System"
            StartTime = $script:Since
            Id = 41, 1074, 6005, 6006, 7036, 7040, 7045
        } -MaxEvents 300 -ErrorAction Stop |
            Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message
    }
    $events.PowerShellOperational = Invoke-Safe -Label "powershell operational events" -Default @() -Block {
        Get-WinEvent -FilterHashtable @{
            LogName = "Microsoft-Windows-PowerShell/Operational"
            StartTime = $script:Since
            Id = 4103, 4104
        } -MaxEvents 300 -ErrorAction Stop |
            Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message
    }
    $events.WindowsDefenderOperational = Invoke-Safe -Label "defender operational events" -Default @() -Block {
        Get-WinEvent -FilterHashtable @{
            LogName = "Microsoft-Windows-Windows Defender/Operational"
            StartTime = $script:Since
        } -MaxEvents 300 -ErrorAction Stop |
            Select-Object TimeCreated, Id, ProviderName, LevelDisplayName, Message
    }
    return $events
}

function New-MarkdownTable {
    param(
        [object[]]$Rows,
        [string[]]$Columns,
        [int]$MaxRows = 20
    )
    if ($null -eq $Rows -or @($Rows).Count -eq 0) {
        return "_未发现。_`r`n"
    }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("| " + ($Columns -join " | ") + " |")
    [void]$sb.AppendLine("| " + (($Columns | ForEach-Object { "---" }) -join " | ") + " |")
    foreach ($row in ($Rows | Select-Object -First $MaxRows)) {
        $values = foreach ($col in $Columns) {
            $value = [string]$row.$col
            if ($null -eq $value) { $value = "" }
            $value = $value.Replace("|", "\|").Replace("`r", " ").Replace("`n", " ")
            if ($value.Length -gt 120) { $value = $value.Substring(0, 117) + "..." }
            $value
        }
        [void]$sb.AppendLine("| " + ($values -join " | ") + " |")
    }
    return $sb.ToString()
}

Write-Host "[1/9] Collecting metadata..."
$isAdmin = Test-IsAdmin
$metadata = [pscustomobject]@{
    ScriptVersion = $ScriptVersion
    RunStartLocal = $RunStart.ToString("o")
    RunStartUtc = $RunStart.ToUniversalTime().ToString("o")
    RecentDays = $RecentDays
    SinceLocal = $Since.ToString("o")
    ComputerName = $env:COMPUTERNAME
    UserName = ($env:USERDOMAIN + "\" + $env:USERNAME)
    IsAdmin = $isAdmin
    OutputRoot = $OutputRoot
    DeepScan = [bool]$DeepScan
    IncludeEventLogs = [bool]$IncludeEventLogs
    Safety = "Read-only. No upload. No deletion. No decryption attempt."
}

Write-Host "[2/9] Collecting system, disk, network, and Defender data..."
$computerInfo = Invoke-Safe -Label "computer info" -Default $null -Block {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    [pscustomobject]@{
        CsName = $cs.Name
        WindowsProductName = $os.Caption
        WindowsVersion = $os.Version
        OsVersion = $os.BuildNumber
        OsArchitecture = $os.OSArchitecture
        OsInstallDate = Format-DateValue $os.InstallDate
        OsLastBootUpTime = Format-DateValue $os.LastBootUpTime
        TimeZone = $os.CurrentTimeZone
        CsManufacturer = $cs.Manufacturer
        CsModel = $cs.Model
    }
}
$logicalDisks = Invoke-Safe -Label "logical disks" -Default @() -Block {
    Get-CimInstance Win32_LogicalDisk |
        Select-Object DeviceID, DriveType, FileSystem, VolumeName, Size, FreeSpace
}
$volumes = Invoke-Safe -Label "volumes" -Default @() -Block {
    Get-Volume -ErrorAction Stop |
        Select-Object DriveLetter, FileSystemLabel, FileSystem, DriveType, HealthStatus, Size, SizeRemaining
}
$networkConfig = Invoke-Safe -Label "network config" -Default @() -Block {
    Get-NetIPConfiguration -ErrorAction Stop |
        ForEach-Object {
            [pscustomobject]@{
                InterfaceAlias = $_.InterfaceAlias
                InterfaceDescription = $_.InterfaceDescription
                NetProfileName = if ($_.NetProfile) { $_.NetProfile.Name } else { $null }
                IPv4Address = (($_.IPv4Address | ForEach-Object { $_.IPAddress }) -join ", ")
                IPv6Address = (($_.IPv6Address | ForEach-Object { $_.IPAddress }) -join ", ")
                DnsServers = if ($_.DNSServer) { ($_.DNSServer.ServerAddresses -join ", ") } else { $null }
                IPv4DefaultGateway = (($_.IPv4DefaultGateway | ForEach-Object {
                    $hop = Get-PropertyValue -Object $_ -Name "NextHop" -Default $null
                    if ($null -ne $hop) { $hop } else { [string]$_ }
                }) -join ", ")
                IPv6DefaultGateway = (($_.IPv6DefaultGateway | ForEach-Object {
                    $hop = Get-PropertyValue -Object $_ -Name "NextHop" -Default $null
                    if ($null -ne $hop) { $hop } else { [string]$_ }
                }) -join ", ")
            }
        }
}
$tcpConnections = Invoke-Safe -Label "tcp connections" -Default @() -Block {
    Get-NetTCPConnection -State Established -ErrorAction Stop |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess
}
$defenderStatus = Invoke-Safe -Label "defender status" -Default $null -Block {
    Get-MpComputerStatus -ErrorAction Stop |
        Select-Object AMServiceEnabled, AntivirusEnabled, AntispywareEnabled, BehaviorMonitorEnabled, IoavProtectionEnabled, NISEnabled, OnAccessProtectionEnabled, RealTimeProtectionEnabled, FullScanAge, QuickScanAge, AntivirusSignatureLastUpdated
}
$defenderThreats = Invoke-Safe -Label "defender threats" -Default @() -Block {
    Get-MpThreatDetection -ErrorAction Stop |
        Select-Object InitialDetectionTime, LastThreatStatusChangeTime, ThreatID, ThreatStatusID, ThreatName, Resources
}

Write-Host "[3/9] Collecting process, service, task, and startup data..."
$processes = Invoke-Safe -Label "process list" -Default @() -Block {
    Get-CimInstance Win32_Process |
        Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate
}
$services = Invoke-Safe -Label "service list" -Default @() -Block {
    Get-CimInstance Win32_Service |
        Select-Object Name, DisplayName, State, StartMode, PathName, StartName
}
$scheduledTasks = Get-TaskItems
$registryRunItems = Get-RegistryRunItems
$startupFolderItems = Get-StartupFolderItems

Write-Host "[4/9] Checking shadow copies and recovery-related paths..."
$shadowCopies = Invoke-Safe -Label "shadow copies" -Default @() -Block {
    Get-CimInstance Win32_ShadowCopy |
        Select-Object ID, ClientAccessible, Count, DeviceObject, InstallDate, OriginatingMachine, ServiceMachine, VolumeName
}

$userProfile = Get-EnvPath "USERPROFILE"
$recoveryPathCandidates = @(
    "$env:LOCALAPPDATA\Microsoft\Office\UnsavedFiles",
    "$env:APPDATA\Microsoft\Word",
    "$env:APPDATA\Microsoft\Excel",
    "$env:APPDATA\Microsoft\PowerPoint",
    "$env:LOCALAPPDATA\Microsoft\Windows\FileHistory\Configuration",
    "$env:USERPROFILE\OneDrive",
    (Get-EnvPath "OneDrive"),
    (Get-EnvPath "OneDriveCommercial"),
    (Get-EnvPath "OneDriveConsumer")
)
foreach ($disk in $logicalDisks) {
    if ($disk.DeviceID) {
        $recoveryPathCandidates += ($disk.DeviceID + "\`$Recycle.Bin")
    }
}
$recoveryPaths = Get-ExistingPathObjects -Paths $recoveryPathCandidates

Write-Host "[5/9] Scanning common user-writable locations for recent suspicious files..."
$scanRoots = @(
    "$env:USERPROFILE\Desktop",
    "$env:USERPROFILE\Documents",
    "$env:USERPROFILE\Downloads",
    "$env:USERPROFILE\Pictures",
    "$env:USERPROFILE\Videos",
    "$env:USERPROFILE\Music",
    "$env:APPDATA",
    "$env:LOCALAPPDATA",
    "$env:ProgramData"
)
$oneDriveRoots = @((Get-EnvPath "OneDrive"), (Get-EnvPath "OneDriveCommercial"), (Get-EnvPath "OneDriveConsumer")) |
    Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
$scanRoots += $oneDriveRoots

if ($DeepScan) {
    foreach ($disk in $logicalDisks) {
        if ($disk.DriveType -eq 3 -and $disk.DeviceID) {
            $scanRoots += ($disk.DeviceID + "\")
        }
    }
}

$scanRoots = $scanRoots | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Sort-Object -Unique
$scannedFiles = Get-LimitedFiles -Roots $scanRoots -LimitPerRoot $MaxFilesPerRoot
$recentFiles = $scannedFiles | Where-Object { [datetime]$_.LastWriteTime -ge $Since -or [datetime]$_.CreationTime -ge $Since }
$extensionStats = Get-ExtensionStats -Files $scannedFiles
$uncommonExtensions = $extensionStats |
    Where-Object { $_.IsUncommon -and ($_.Count -ge 10 -or $_.RecentCount -ge 5) } |
    Sort-Object RecentCount, Count -Descending
$recentExecHashes = Get-RecentExecutableHashes -Files $scannedFiles -Limit $HashLimit

Write-Host "[6/9] Searching for ransom-note candidates..."
$ransomRoots = @(
    "$env:USERPROFILE\Desktop",
    "$env:USERPROFILE\Documents",
    "$env:USERPROFILE\Downloads",
    "$env:USERPROFILE\Pictures",
    "$env:USERPROFILE\Videos",
    "$env:USERPROFILE\Music"
)
$ransomRoots += $oneDriveRoots
foreach ($disk in $logicalDisks) {
    if ($DeepScan -and $disk.DeviceID -and $disk.DriveType -eq 3) {
        $ransomRoots += ($disk.DeviceID + "\")
    }
}
$noteLimit = if ($DeepScan) { [Math]::Min($MaxFilesPerRoot, 5000) } else { [Math]::Min($MaxFilesPerRoot, 3000) }
$ransomNotes = Get-RansomNoteCandidates -Roots ($ransomRoots | Sort-Object -Unique) -LimitPerRoot $noteLimit

Write-Host "[7/9] Collecting optional event logs..."
$eventSamples = $null
if ($IncludeEventLogs) {
    $eventSamples = Get-EventLogSamples
}
else {
    $eventSamples = [pscustomobject]@{
        Note = "Skipped. Re-run with -IncludeEventLogs to collect selected System, Defender, and PowerShell events."
    }
}

Write-Host "[8/9] Writing JSON reports..."
Write-JsonFile -Name "metadata.json" -Data $metadata | Out-Null
Write-JsonFile -Name "computer_info.json" -Data $computerInfo | Out-Null
Write-JsonFile -Name "logical_disks.json" -Data $logicalDisks | Out-Null
Write-JsonFile -Name "volumes.json" -Data $volumes | Out-Null
Write-JsonFile -Name "network_config.json" -Data $networkConfig -Depth 8 | Out-Null
Write-JsonFile -Name "tcp_connections.json" -Data $tcpConnections | Out-Null
Write-JsonFile -Name "defender_status.json" -Data $defenderStatus | Out-Null
Write-JsonFile -Name "defender_threats.json" -Data $defenderThreats -Depth 8 | Out-Null
Write-JsonFile -Name "processes.json" -Data $processes | Out-Null
Write-JsonFile -Name "services.json" -Data $services | Out-Null
Write-JsonFile -Name "scheduled_tasks.json" -Data $scheduledTasks -Depth 8 | Out-Null
Write-JsonFile -Name "startup_registry.json" -Data $registryRunItems | Out-Null
Write-JsonFile -Name "startup_folders.json" -Data $startupFolderItems | Out-Null
Write-JsonFile -Name "shadow_copies.json" -Data $shadowCopies | Out-Null
Write-JsonFile -Name "recovery_paths.json" -Data $recoveryPaths | Out-Null
Write-JsonFile -Name "scan_roots.json" -Data $scanRoots | Out-Null
Write-JsonFile -Name "recent_files.json" -Data $recentFiles | Out-Null
Write-JsonFile -Name "extension_stats.json" -Data $extensionStats | Out-Null
Write-JsonFile -Name "uncommon_extensions.json" -Data $uncommonExtensions | Out-Null
Write-JsonFile -Name "recent_executable_hashes.json" -Data $recentExecHashes | Out-Null
Write-JsonFile -Name "ransom_note_candidates.json" -Data $ransomNotes -Depth 8 | Out-Null
Write-JsonFile -Name "event_samples.json" -Data $eventSamples -Depth 8 | Out-Null

$summaryPath = Join-Path $OutputRoot "triage_summary.md"
$aiPromptPath = Join-Path $OutputRoot "ai_prompt.md"

$summary = New-Object System.Text.StringBuilder
[void]$summary.AppendLine("# 勒索病毒基础排查摘要")
[void]$summary.AppendLine("")
[void]$summary.AppendLine("生成时间: " + $RunStart.ToString("o"))
[void]$summary.AppendLine("计算机: " + $env:COMPUTERNAME)
[void]$summary.AppendLine("当前用户: " + $env:USERDOMAIN + "\" + $env:USERNAME)
[void]$summary.AppendLine("管理员权限: " + $isAdmin)
[void]$summary.AppendLine("近期待查窗口: " + $RecentDays + " 天")
[void]$summary.AppendLine("")
[void]$summary.AppendLine("## 高价值发现")
[void]$summary.AppendLine("")
[void]$summary.AppendLine("- 勒索信候选: " + ($ransomNotes | Measure-Object).Count)
[void]$summary.AppendLine("- 影子副本: " + ($shadowCopies | Measure-Object).Count)
[void]$summary.AppendLine("- Defender 检测记录: " + ($defenderThreats | Measure-Object).Count)
[void]$summary.AppendLine("- 已计算哈希的近期可执行类文件: " + ($recentExecHashes | Measure-Object).Count)
[void]$summary.AppendLine("- 不常见文件后缀: " + ($uncommonExtensions | Measure-Object).Count)
[void]$summary.AppendLine("- 已建立 TCP 连接: " + ($tcpConnections | Measure-Object).Count)
[void]$summary.AppendLine("")
[void]$summary.AppendLine("## 勒索信候选")
[void]$summary.AppendLine((New-MarkdownTable -Rows $ransomNotes -Columns @("Name", "FullName", "LastWriteTime", "Length") -MaxRows 20))
[void]$summary.AppendLine("")
[void]$summary.AppendLine("## 不常见文件后缀")
[void]$summary.AppendLine((New-MarkdownTable -Rows $uncommonExtensions -Columns @("Extension", "Count", "RecentCount", "TotalBytes") -MaxRows 30))
[void]$summary.AppendLine("")
[void]$summary.AppendLine("## 影子副本")
[void]$summary.AppendLine((New-MarkdownTable -Rows $shadowCopies -Columns @("ID", "VolumeName", "DeviceObject", "InstallDate") -MaxRows 20))
[void]$summary.AppendLine("")
[void]$summary.AppendLine("## 恢复相关路径")
[void]$summary.AppendLine((New-MarkdownTable -Rows $recoveryPaths -Columns @("Path", "Exists", "Type", "LastWriteTime") -MaxRows 30))
[void]$summary.AppendLine("")
[void]$summary.AppendLine("## Defender 检测记录")
[void]$summary.AppendLine((New-MarkdownTable -Rows $defenderThreats -Columns @("InitialDetectionTime", "ThreatName", "ThreatStatusID", "Resources") -MaxRows 20))
[void]$summary.AppendLine("")
[void]$summary.AppendLine("## 近期可执行类文件哈希")
[void]$summary.AppendLine((New-MarkdownTable -Rows $recentExecHashes -Columns @("Name", "FullName", "LastWriteTime", "SHA256") -MaxRows 30))
[void]$summary.AppendLine("")
[void]$summary.AppendLine("## 警告")
if ($Warnings.Count -eq 0) {
    [void]$summary.AppendLine("_无。_")
}
else {
    foreach ($warning in $Warnings) {
        [void]$summary.AppendLine("- " + $warning)
    }
}
[void]$summary.AppendLine("")
[void]$summary.AppendLine("## 数据文件")
[void]$summary.AppendLine("详细 JSON 文件保存在: " + $DataDir)

$summary.ToString() | Out-File -FilePath $summaryPath -Encoding UTF8

$prompt = New-Object System.Text.StringBuilder
[void]$prompt.AppendLine("# AI 事件分析提示词")
[void]$prompt.AppendLine("")
[void]$prompt.AppendLine("你正在帮助做防御性的勒索病毒排查。请根据下面收集到的证据判断可能的勒索病毒家族、是否可能存在解密机会、是否可能存在密钥残留或原文件残留，以及下一步最安全的处理方式。不要把支付赎金作为优先建议。不要建议运行来历不明的解密器。优先考虑现场保护、隔离、备份/版本恢复、可信解密器核查和取证处理。")
[void]$prompt.AppendLine("")
[void]$prompt.AppendLine("重要隐私提醒：这份报告可能包含主机名、用户名、本地路径、IP 地址和勒索信内容。把它粘贴到公开平台或第三方 AI 服务之前，请先删除敏感信息。")
[void]$prompt.AppendLine("")
[void]$prompt.AppendLine("## 案例元数据")
[void]$prompt.AppendLine("")
[void]$prompt.AppendLine("- 运行时间: " + $RunStart.ToString("o"))
[void]$prompt.AppendLine("- 计算机: " + $env:COMPUTERNAME)
[void]$prompt.AppendLine("- 当前用户: " + $env:USERDOMAIN + "\" + $env:USERNAME)
[void]$prompt.AppendLine("- 管理员权限: " + $isAdmin)
[void]$prompt.AppendLine("- 近期待查窗口: " + $RecentDays + " 天")
[void]$prompt.AppendLine("- 深度扫描: " + [bool]$DeepScan)
[void]$prompt.AppendLine("")
[void]$prompt.AppendLine("## 需要回答的问题")
[void]$prompt.AppendLine("")
[void]$prompt.AppendLine("1. 根据勒索信、文件后缀、进程路径、启动项、哈希和 Defender 检测，可能是什么勒索病毒家族或感染模式？")
[void]$prompt.AppendLine("2. 是否存在已知解密器、弱加密/部分加密、密钥残留或可恢复原文件的迹象？")
[void]$prompt.AppendLine("3. 现在应该立即做什么，应该避免什么，应该保留哪些证据？")
[void]$prompt.AppendLine("4. 下一步还应该补充收集哪些证据？")
[void]$prompt.AppendLine("")
[void]$prompt.AppendLine("## 摘要")
[void]$prompt.AppendLine("")
[void]$prompt.AppendLine($summary.ToString())
[void]$prompt.AppendLine("")
[void]$prompt.AppendLine("## 勒索信预览")
[void]$prompt.AppendLine("")
if (($ransomNotes | Measure-Object).Count -eq 0) {
    [void]$prompt.AppendLine("_未收集到勒索信预览。_")
}
else {
    foreach ($note in ($ransomNotes | Select-Object -First 10)) {
        [void]$prompt.AppendLine("### " + $note.Name)
        [void]$prompt.AppendLine("")
        [void]$prompt.AppendLine('路径: `' + $note.FullName + '`')
        [void]$prompt.AppendLine("")
        if ([string]::IsNullOrWhiteSpace($note.Preview)) {
            [void]$prompt.AppendLine("_无预览。_")
        }
        else {
            [void]$prompt.AppendLine('```text')
            [void]$prompt.AppendLine($note.Preview)
            [void]$prompt.AppendLine('```')
        }
        [void]$prompt.AppendLine("")
    }
}
[void]$prompt.AppendLine("## 完整 JSON 位置")
[void]$prompt.AppendLine("")
[void]$prompt.AppendLine('完整 JSON 数据保存在本地: `' + $DataDir + '`')

$prompt.ToString() | Out-File -FilePath $aiPromptPath -Encoding UTF8

Write-Host "[9/9] Packaging results..."
$zipPath = $null
if (-not $NoZip) {
    $zipPath = $OutputRoot.TrimEnd("\", "/") + ".zip"
    Invoke-Safe -Label "zip package" -Block {
        if (Test-Path -LiteralPath $zipPath) {
            Remove-Item -LiteralPath $zipPath -Force
        }
        Compress-Archive -Path (Join-Path $OutputRoot "*") -DestinationPath $zipPath -Force
    } | Out-Null
}

$final = [pscustomobject]@{
    OutputRoot = $OutputRoot
    Summary = $summaryPath
    AiPrompt = $aiPromptPath
    Zip = $zipPath
    Warnings = $Warnings
}
Write-JsonFile -Name "collector_result.json" -Data $final | Out-Null

Write-Host ""
Write-Host "Done."
Write-Host ("Output folder: " + $OutputRoot)
Write-Host ("Summary: " + $summaryPath)
Write-Host ("AI prompt: " + $aiPromptPath)
if ($zipPath) {
    Write-Host ("ZIP package: " + $zipPath)
}
if ($Warnings.Count -gt 0) {
    Write-Host ("Warnings: " + $Warnings.Count)
}
