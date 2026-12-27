param(
    [switch]$NoPause
)

$isAdmin = [System.Security.Principal.WindowsPrincipal]::new([System.Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host ""
    Write-Host "====================================================" -ForegroundColor Red
    Write-Host "         ADMINISTRATOR PRIVILEGES REQUIRED          " -ForegroundColor Red
    Write-Host "     Please run this script as Administrator!       " -ForegroundColor Red
    Write-Host "====================================================" -ForegroundColor Red
    if (-not $NoPause) { Read-Host "Press Enter to exit" | Out-Null }
    exit
}

$script:OrigOutputEncoding = [Console]::OutputEncoding
$script:OrigWindowTitle = $Host.UI.RawUI.WindowTitle
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}
try {
    $buffer = $Host.UI.RawUI.BufferSize
    if ($buffer.Width -lt 110) {
        $buffer.Width = 110
        if ($buffer.Height -lt 50) { $buffer.Height = 50 }
        $Host.UI.RawUI.BufferSize = $buffer
    }
    $win = $Host.UI.RawUI.WindowSize
    if ($win.Width -lt 110 -and $win.Width -lt $Host.UI.RawUI.BufferSize.Width) {
        $win.Width = [math]::Min(110, $Host.UI.RawUI.BufferSize.Width)
        $Host.UI.RawUI.WindowSize = $win
    }
} catch {}

$Host.UI.RawUI.WindowTitle = "Trace Forensics"

$script:LineWidth = 76
$script:BannerWidth = 100
$script:SectionIndex = 0
$script:SectionTotal = 11
$script:CurrentSection = "Startup"
$script:AlertCount = 0
$script:WarnCount = 0
$script:OkCount = 0
$script:Findings = [System.Collections.Generic.List[object]]::new()
$script:TotalSw = [System.Diagnostics.Stopwatch]::StartNew()
$script:SectionSw = $null

function Add-Finding {
    param(
        [Parameter(Mandatory)][ValidateSet('Alert', 'Warn')][string]$Level,
        [string]$Section = $script:CurrentSection,
        [Parameter(Mandatory)][string]$Message
    )
    if ($Level -eq 'Alert') { $script:AlertCount++ } else { $script:WarnCount++ }
    $script:Findings.Add([PSCustomObject]@{ Level = $Level; Section = $Section; Message = $Message })
}
function Add-Alert { param([string]$Message = '') if ($Message) { Add-Finding -Level Alert -Message $Message } else { $script:AlertCount++ } }
function Add-Warn  { param([string]$Message = '') if ($Message) { Add-Finding -Level Warn  -Message $Message } else { $script:WarnCount++ } }
function Add-Ok    { $script:OkCount++ }
function Add-Info  { }

function Start-Section {
    param([Parameter(Mandatory)][string]$Name)
    $script:SectionIndex++
    if ($script:SectionSw) { $script:SectionSw.Stop() }
    $script:SectionSw = [System.Diagnostics.Stopwatch]::StartNew()
    $script:CurrentSection = $Name
    $title = (" [{0}/{1}] {2} " -f $script:SectionIndex, $script:SectionTotal, $Name.ToUpper())
    $pad = [math]::Max(0, $script:LineWidth - $title.Length)
    $left = [math]::Floor($pad / 2)
    $right = [math]::Ceiling($pad / 2)
    Write-Host ""
    Write-Host ("-" * $left) -NoNewline -ForegroundColor DarkCyan
    Write-Host $title -NoNewline -ForegroundColor Cyan
    Write-Host ("-" * $right) -ForegroundColor DarkCyan
}

function End-Section {
    if ($script:SectionSw) {
        $script:SectionSw.Stop()
        Write-Host ("  done in {0:N1}s" -f $script:SectionSw.Elapsed.TotalSeconds) -ForegroundColor Gray
    }
}

function Format-Relative {
    param([datetime]$Time)
    $delta = (Get-Date) - $Time
    if ($delta.TotalMinutes -lt 1) { return 'just now' }
    if ($delta.TotalHours -lt 1) { return ('{0}m ago' -f [int]$delta.TotalMinutes) }
    if ($delta.TotalDays -lt 1) { return ('{0}h ago' -f [int]$delta.TotalHours) }
    if ($delta.TotalDays -lt 30) { return ('{0}d ago' -f [int]$delta.TotalDays) }
    return ('{0}mo ago' -f [int]($delta.TotalDays / 30))
}

function Write-Time {
    param([datetime]$Time, [string]$Color = 'Yellow', [string]$Suffix = '')
    Write-Host ("{0} ({1}){2}" -f $Time.ToString("yyyy-MM-dd HH:mm:ss"), (Format-Relative $Time), $Suffix) -ForegroundColor $Color
}

$ascii = @'
 _________  ________  ________  ________  _______                                         
|\___   ___\\   __  \|\   __  \|\   ____\|\  ___ \                                        
\|___ \  \_\ \  \|\  \ \  \|\  \ \  \___|\ \   __/|                                       
     \ \  \ \ \   _  _\ \   __  \ \  \    \ \  \_|/__                                     
      \ \  \ \ \  \\  \\ \  \ \  \ \  \____\ \  \_|\ \                                    
       \ \__\ \ \__\\ _\\ \__\ \__\ \_______\ \_______\                                   
        \|__|  \|__|\|__|\|__|\|__|\|_______|\|_______|                                   
                                                                                          
                                                                                          
                                                                                          
 ________ ________  ________  _______   ________   ________  ___  ________  ________      
|\  _____\\   __  \|\   __  \|\  ___ \ |\   ___  \|\   ____\|\  \|\   ____\|\   ____\     
\ \  \__/\ \  \|\  \ \  \|\  \ \   __/|\ \  \\ \  \ \  \___|\ \  \ \  \___|\ \  \___|_    
 \ \   __\\ \  \\\  \ \   _  _\ \  \_|/_\ \  \\ \  \ \_____  \ \  \ \  \    \ \_____  \   
  \ \  \_| \ \  \\\  \ \  \\  \\ \  \_|\ \ \  \\ \  \|____|\  \ \  \ \  \____\|____|\  \  
   \ \__\   \ \_______\ \__\\ _\\ \_______\ \__\\ \__\____\_\  \ \__\ \_______\____\_\  \ 
    \|__|    \|_______|\|__|\|__|\|_______|\|__| \|__|\_________\|__|\|_______|\_________\
                                                     \|_________|             \|_________|
                                                                                          
                                                                                           
                                                              
                                                 
'@

foreach ($line in ($ascii -split "`r?`n")) {
    $trimmed = $line.TrimEnd()
    $left = [math]::Max(0, [math]::Floor(($script:BannerWidth - $trimmed.Length) / 2))
    if ($left -gt 0) { Write-Host (' ' * $left) -NoNewline }
    Write-Host $trimmed -ForegroundColor Blue
}
Write-Host (" " * [math]::Max(0, [math]::Floor(($script:BannerWidth - 40) / 2))) -NoNewline
Write-Host "System Forensics & Diagnostics" -ForegroundColor Gray
Write-Host "  " -NoNewline
Write-Host "RED" -ForegroundColor Red -NoNewline
Write-Host " = alert   " -NoNewline -ForegroundColor Gray
Write-Host "YELLOW" -ForegroundColor Yellow -NoNewline
Write-Host " = review   " -NoNewline -ForegroundColor Gray
Write-Host "GREEN" -ForegroundColor Green -NoNewline
Write-Host " = ok" -ForegroundColor Gray

Start-Section "Evidence Context"
try {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $scanTime = Get-Date
    $build = $os.BuildNumber
    $ubr = (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name UBR -ErrorAction SilentlyContinue).UBR
    $fullBuild = if ($null -ne $ubr) { "$build.$ubr" } else { "$build" }

    foreach ($row in @(
        @{ Label = 'Hostname';  Value = $cs.Name },
        @{ Label = 'User';      Value = $currentUser },
        @{ Label = 'OS';        Value = ("{0} ({1})" -f $os.Caption.Trim(), $os.Version) },
        @{ Label = 'Build';     Value = $fullBuild },
        @{ Label = 'Scan Time'; Value = $scanTime.ToString("yyyy-MM-dd HH:mm:ss zzz") }
    )) {
        Write-Host ("  {0,-13}" -f ($row.Label + ":")) -NoNewline -ForegroundColor White
        Write-Host $row.Value -ForegroundColor Gray
    }
    Add-Ok
} catch {
    Write-Host "  Unable to retrieve system context: $($_.Exception.Message)" -ForegroundColor Red
    Add-Alert "Unable to retrieve system context"
}
End-Section

Start-Section "System Boot Time"
try {
    $bootTime = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime
    $uptime = (Get-Date) - $bootTime
    Write-Host "  Last Boot: " -NoNewline -ForegroundColor White
    Write-Time $bootTime -Color White
    Write-Host ("  Uptime:    {0} days, {1:D2}:{2:D2}:{3:D2}" -f $uptime.Days, $uptime.Hours, $uptime.Minutes, $uptime.Seconds) -ForegroundColor White
    Add-Ok
} catch {
    Write-Host "  Unable to retrieve boot time information" -ForegroundColor Red
    Add-Alert "Unable to retrieve boot time"
}
End-Section

Start-Section "Connected Drives"
$drives = Get-CimInstance -ClassName Win32_LogicalDisk | Where-Object { $_.DriveType -ne 5 }
if ($drives) {
    Write-Host ("  {0,-8} {1,-12} {2,10} {3,10}" -f 'DRIVE', 'FILESYSTEM', 'FREE (GB)', 'SIZE (GB)') -ForegroundColor Gray
    foreach ($drive in $drives) {
        $fs = if ($drive.FileSystem) { $drive.FileSystem } else { "Unknown" }
        $free = if ($null -ne $drive.FreeSpace) { [math]::Round($drive.FreeSpace / 1GB, 1) } else { 0 }
        $size = if ($null -ne $drive.Size) { [math]::Round($drive.Size / 1GB, 1) } else { 0 }
        Write-Host ("  {0,-8} {1,-12} {2,10:N1} {3,10:N1}" -f $drive.DeviceID, $fs, $free, $size) -ForegroundColor Green
    }
    Add-Ok
} else {
    Write-Host "  No local drives found." -ForegroundColor Yellow
    Add-Warn "No local drives found"
}
End-Section

Start-Section "Service Status"
$services = @(
    @{Name = "SysMain"; DisplayName = "SysMain"},
    @{Name = "PcaSvc"; DisplayName = "Program Compatibility Assistant Service"},
    @{Name = "DPS"; DisplayName = "Diagnostic Policy Service"},
    @{Name = "EventLog"; DisplayName = "Windows Event Log"},
    @{Name = "Schedule"; DisplayName = "Task Scheduler"},
    @{Name = "Bam"; DisplayName = "Background Activity Moderator"},
    @{Name = "Dusmsvc"; DisplayName = "Data Usage"},
    @{Name = "Appinfo"; DisplayName = "Application Information"},
    @{Name = "CDPSvc"; DisplayName = "Connected Devices Platform Service"},
    @{Name = "DcomLaunch"; DisplayName = "DCOM Server Process Launcher"},
    @{Name = "PlugPlay"; DisplayName = "Plug and Play"},
    @{Name = "wsearch"; DisplayName = "Windows Search"}
)

$svcNameFilter = ($services.Name | ForEach-Object { "Name='$_'" }) -join ' OR '
$svcCim = @{}
$svcCimOk = $false
try {
    foreach ($c in (Get-CimInstance Win32_Service -Filter $svcNameFilter -ErrorAction Stop)) {
        $svcCim[$c.Name] = $c.ProcessId
    }
    $svcCimOk = $true
} catch {
    Add-Warn "Service process start times unavailable (CIM query failed)"
}

$script:SvcStartDenied = 0
Write-Host ("  {0,-12} {1,-40} {2,-10} {3}" -f 'SERVICE', 'DISPLAY NAME', 'STATUS', 'START / INFO') -ForegroundColor Gray
foreach ($svc in $services) {
    $service = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
    if ($service) {
        $displayName = $service.DisplayName
        if ($displayName.Length -gt 40) { $displayName = $displayName.Substring(0, 37) + "..." }

        if ($service.Status -eq "Running") {
            Write-Host ("  {0,-12} {1,-40} {2,-10}" -f $svc.Name, $displayName, 'Running') -ForegroundColor Green -NoNewline
            if ($svc.Name -eq "Bam") {
                Write-Host "Enabled" -ForegroundColor Yellow
                Add-Ok
            } elseif (-not $svcCimOk) {
                Write-Host "N/A (CIM unavailable)" -ForegroundColor Gray
                Add-Ok
            } else {
                $pidVal = if ($svcCim.ContainsKey($svc.Name)) { $svcCim[$svc.Name] } else { 0 }
                if ($pidVal -gt 0) {
                    $startStr = $null
                    try {
                        $proc = Get-Process -Id $pidVal -ErrorAction Stop
                        $startStr = $proc.StartTime.ToString("HH:mm:ss")
                    } catch {}
                    if ($startStr) {
                        Write-Host ("{0} (process start)" -f $startStr) -ForegroundColor Gray
                        Add-Ok
                    } else {
                        Write-Host "N/A (access denied)" -ForegroundColor Gray
                        $script:SvcStartDenied++
                        Add-Ok
                    }
                } else {
                    Write-Host "N/A (no PID)" -ForegroundColor Gray
                    Add-Ok
                }
            }
        } else {
            Write-Host ("  {0,-12} {1,-40} {2,-10}" -f $svc.Name, $displayName, $service.Status) -ForegroundColor Red
            Add-Alert "$($svc.Name) is $($service.Status)"
        }
    } else {
        Write-Host ("  {0,-12} {1,-40} {2,-10}" -f $svc.Name, "Not Found", "Stopped") -ForegroundColor Yellow
        Add-Warn "$($svc.Name) not found"
    }
}
if ($script:SvcStartDenied -gt 0) {
    Add-Warn "$($script:SvcStartDenied) service start time(s) not readable"
}
End-Section

Start-Section "Registry"
$settings = @(
    @{ Name = "CMD"; Path = "HKCU:\Software\Policies\Microsoft\Windows\System"; Key = "DisableCMD"; Warning = "Disabled"; Safe = "Available" },
    @{ Name = "PowerShell Logging"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"; Key = "EnableScriptBlockLogging"; Warning = "Disabled"; Safe = "Enabled" },
    @{ Name = "Activities Cache"; Path = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"; Key = "EnableActivityFeed"; Warning = "Disabled"; Safe = "Enabled" },
    @{ Name = "Prefetch Enabled"; Path = "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters"; Key = "EnablePrefetcher"; Warning = "Disabled"; Safe = "Enabled" }
)

foreach ($s in $settings) {
    $status = Get-ItemProperty -Path $s.Path -Name $s.Key -ErrorAction SilentlyContinue
    Write-Host ("  {0,-20}: " -f $s.Name) -NoNewline -ForegroundColor White
    if ($status -and $status.$($s.Key) -eq 0) {
        Write-Host $s.Warning -ForegroundColor Red
        Add-Alert "$($s.Name) disabled by policy"
    } else {
        Write-Host $s.Safe -ForegroundColor Green
        Add-Ok
    }
}

$pcaPaths = @(
    "HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat",
    "HKCU:\SOFTWARE\Policies\Microsoft\Windows\AppCompat"
)
$detected = @()
foreach ($path in $pcaPaths) {
    try {
        $value = Get-ItemProperty -Path $path -Name "DisablePCA" -ErrorAction SilentlyContinue
        if ($null -ne $value -and $value.DisablePCA -eq 1) { $detected += $path }
    } catch {}
}
Write-Host ("  {0,-20}: " -f "DisablePCA") -NoNewline -ForegroundColor White
if ($detected.Count -gt 0) {
    Write-Host "Detected" -ForegroundColor Red
    foreach ($path in $detected) {
        Write-Host "    Path: " -NoNewline -ForegroundColor White
        Write-Host $path -ForegroundColor Yellow
    }
    Add-Alert "DisablePCA set in $($detected.Count) location(s)"
} else {
    Write-Host "Not detected" -ForegroundColor Green
    Add-Ok
}
End-Section

function Check-EventLog {
    param ($logName, $eventID, $message, [switch]$Informational)
    try {
        $event = Get-WinEvent -FilterHashtable @{LogName=$logName; Id=$eventID} -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($event) {
            Write-Host ("  {0,-44}: " -f $message) -NoNewline -ForegroundColor White
            Write-Time $event.TimeCreated
            if ($Informational) { Add-Info } else { Add-Warn "$message ($logName $eventID)" }
        } else {
            Write-Host ("  {0,-44}: " -f $message) -NoNewline -ForegroundColor White
            Write-Host "No records found" -ForegroundColor Green
            Add-Ok
        }
    } catch {
        Write-Host ("  {0,-44}: " -f $message) -NoNewline -ForegroundColor White
        Write-Host "Unable to query" -ForegroundColor Yellow -NoNewline
        Write-Host " ($($_.Exception.Message))" -ForegroundColor Gray
        Add-Warn "${message}: log query failed"
    }
}

function Check-RecentEventLog {
    param ($logName, $eventIDs, $message)
    try {
        $event = Get-WinEvent -FilterHashtable @{LogName=$logName; Id=$eventIDs} -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($event) {
            Write-Host ("  {0,-44}: " -f $message) -NoNewline -ForegroundColor White
            Write-Host ("(ID: {0}) " -f $event.Id) -NoNewline -ForegroundColor Gray
            Write-Time $event.TimeCreated
            Add-Warn "$message ($logName ID $($event.Id))"
        } else {
            Write-Host ("  {0,-44}: " -f $message) -NoNewline -ForegroundColor White
            Write-Host "No records found" -ForegroundColor Green
            Add-Ok
        }
    } catch {
        Write-Host ("  {0,-44}: " -f $message) -NoNewline -ForegroundColor White
        Write-Host "Unable to query" -ForegroundColor Yellow -NoNewline
        Write-Host " ($($_.Exception.Message))" -ForegroundColor Gray
        Add-Warn "${message}: log query failed"
    }
}

function Check-DeviceDeleted {
    try {
        $event = Get-WinEvent -LogName "Microsoft-Windows-Kernel-PnP/Configuration" -FilterXPath "*[System[EventID=400]]" -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($event) {
            Write-Host ("  {0,-44}: " -f "Device configuration changed") -NoNewline -ForegroundColor White
            Write-Time $event.TimeCreated
            Add-Warn "Device configuration changed (PnP 400)"
            return
        }
    } catch {}

    try {
        $event = Get-WinEvent -FilterHashtable @{LogName="System"; Id=225} -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($event) {
            Write-Host ("  {0,-44}: " -f "Device removed") -NoNewline -ForegroundColor White
            Write-Time $event.TimeCreated
            Add-Warn "Device removed (System 225)"
            return
        }
    } catch {}

    Write-Host ("  {0,-44}: " -f "Device changes") -NoNewline -ForegroundColor White
    Write-Host "No records found" -ForegroundColor Green
    Add-Ok
}

Start-Section "Event Logs"
Check-EventLog "Application" 3079 "USN Journal cleared"
Check-RecentEventLog "System" @(104, 1102) "Event Logs cleared (System)"
Check-EventLog "Security" 1102 "Security log cleared (Security 1102)"
Check-EventLog "System" 1074 "Last PC Shutdown" -Informational
Check-EventLog "Security" 4616 "System time changed"
Check-EventLog "System" 6005 "Event Log Service started" -Informational
Check-DeviceDeleted
End-Section

Start-Section "Prefetch Integrity"
$prefetchPath = "$env:SystemRoot\Prefetch"
if (Test-Path $prefetchPath) {
    $files = Get-ChildItem -Path $prefetchPath -Filter *.pf -Force -ErrorAction SilentlyContinue
    if (-not $files) {
        Write-Host "  No prefetch found. Check the Prefetch folder." -ForegroundColor Yellow
        Add-Warn "Prefetch folder has no .pf files"
    } else {
        $hashTable = @{}
        $suspiciousFiles = @{}
        $totalFiles = $files.Count

        $hiddenFiles = @()
        $readOnlyFiles = @()
        $hiddenAndReadOnlyFiles = @()
        $errorFiles = @()

        for ($i = 0; $i -lt $totalFiles; $i++) {
            $file = $files[$i]
            Write-Progress -Activity "Prefetch integrity" -Status ("Hashing {0}/{1}: {2}" -f ($i + 1), $totalFiles, $file.Name) -PercentComplete ([int](($i + 1) / $totalFiles * 100))
            try {
                $isHidden = $file.Attributes -band [System.IO.FileAttributes]::Hidden
                $isReadOnly = $file.Attributes -band [System.IO.FileAttributes]::ReadOnly

                if ($isHidden -and $isReadOnly) {
                    $hiddenAndReadOnlyFiles += $file
                    if (-not $suspiciousFiles.ContainsKey($file.Name)) { $suspiciousFiles[$file.Name] = "Hidden and Read-only" }
                } elseif ($isHidden) {
                    $hiddenFiles += $file
                    if (-not $suspiciousFiles.ContainsKey($file.Name)) { $suspiciousFiles[$file.Name] = "Hidden file" }
                } elseif ($isReadOnly) {
                    $readOnlyFiles += $file
                    if (-not $suspiciousFiles.ContainsKey($file.Name)) { $suspiciousFiles[$file.Name] = "Read-only file" }
                }

                $hash = Get-FileHash -Path $file.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue
                if ($hash) {
                    if ($hashTable.ContainsKey($hash.Hash)) {
                        $hashTable[$hash.Hash].Add($file.Name)
                    } else {
                        $hashTable[$hash.Hash] = [System.Collections.Generic.List[string]]::new()
                        $hashTable[$hash.Hash].Add($file.Name)
                    }
                }
            } catch {
                $errorFiles += $file
                if (-not $suspiciousFiles.ContainsKey($file.Name)) {
                    $suspiciousFiles[$file.Name] = "Error analyzing file: $($_.Exception.Message)"
                }
            }
        }
        Write-Progress -Activity "Prefetch integrity" -Completed

        Write-Host ("  {0,-24}: {1}" -f 'Files checked', $totalFiles) -ForegroundColor White
        Write-Host ("  {0,-24}: " -f 'Hidden & Read-only') -NoNewline -ForegroundColor White
        if ($hiddenAndReadOnlyFiles.Count -gt 0) {
            Write-Host $hiddenAndReadOnlyFiles.Count -ForegroundColor Yellow
            foreach ($file in $hiddenAndReadOnlyFiles) { Write-Host ("    {0}" -f $file.Name) -ForegroundColor Gray }
            Add-Warn "$($hiddenAndReadOnlyFiles.Count) prefetch file(s) hidden and read-only"
        } else { Write-Host "None" -ForegroundColor Green; Add-Ok }

        Write-Host ("  {0,-24}: " -f 'Hidden Files') -NoNewline -ForegroundColor White
        if ($hiddenFiles.Count -gt 0) {
            Write-Host $hiddenFiles.Count -ForegroundColor Yellow
            foreach ($file in $hiddenFiles) { Write-Host ("    {0}" -f $file.Name) -ForegroundColor Gray }
            Add-Warn "$($hiddenFiles.Count) hidden prefetch file(s)"
        } else { Write-Host "None" -ForegroundColor Green; Add-Ok }

        Write-Host ("  {0,-24}: " -f 'Read-Only Files') -NoNewline -ForegroundColor White
        if ($readOnlyFiles.Count -gt 0) {
            Write-Host $readOnlyFiles.Count -ForegroundColor Yellow
            foreach ($file in $readOnlyFiles) { Write-Host ("    {0}" -f $file.Name) -ForegroundColor Gray }
            Add-Warn "$($readOnlyFiles.Count) read-only prefetch file(s)"
        } else { Write-Host "None" -ForegroundColor Green; Add-Ok }

        $repeatedHashes = @($hashTable.GetEnumerator() | Where-Object { $_.Value.Count -gt 1 })
        Write-Host ("  {0,-24}: " -f 'Duplicate Sets') -NoNewline -ForegroundColor White
        if ($repeatedHashes.Count -gt 0) {
            Write-Host $repeatedHashes.Count -ForegroundColor Yellow
            foreach ($entry in $repeatedHashes) {
                foreach ($file in $entry.Value) {
                    if (-not $suspiciousFiles.ContainsKey($file)) { $suspiciousFiles[$file] = "Duplicate file" }
                }
                Write-Host ("    {0}" -f ($entry.Value -join ", ")) -ForegroundColor Gray
            }
            Add-Warn "$($repeatedHashes.Count) duplicate prefetch hash set(s)"
        } else { Write-Host "None" -ForegroundColor Green; Add-Ok }

        if ($suspiciousFiles.Count -gt 0) {
            Write-Host ("  {0,-24}: {1}/{2}" -f 'Suspicious Files', $suspiciousFiles.Count, $totalFiles) -ForegroundColor Yellow
        } else {
            Write-Host ("  {0,-24}: Clean ({1} files)" -f 'Integrity', $totalFiles) -ForegroundColor Green
        }
    }
} else {
    Write-Host "  Prefetch folder not found (check path)" -ForegroundColor Red
    Add-Alert "Prefetch folder not found"
}
End-Section

Start-Section "Recycle Bin & PS History"
try {
    $recycleBinPath = "$env:SystemDrive" + '\$Recycle.Bin'
    Write-Host "  Recycle Bin" -ForegroundColor White
    if (Test-Path $recycleBinPath) {
        $recycleBinFolder = Get-Item -LiteralPath $recycleBinPath -Force
        $userFolders = Get-ChildItem -LiteralPath $recycleBinPath -Directory -Force -ErrorAction SilentlyContinue

        if ($userFolders) {
            $allDeletedItems = @()
            $latestModTime = $recycleBinFolder.LastWriteTime

            foreach ($userFolder in $userFolders) {
                if ($userFolder.LastWriteTime -gt $latestModTime) { $latestModTime = $userFolder.LastWriteTime }
                $userItems = Get-ChildItem -LiteralPath $userFolder.FullName -File -Force -ErrorAction SilentlyContinue
                if ($userItems) {
                    $allDeletedItems += $userItems
                    $latestFile = $userItems | Sort-Object LastWriteTime -Descending | Select-Object -First 1
                    if ($latestFile -and $latestFile.LastWriteTime -gt $latestModTime) { $latestModTime = $latestFile.LastWriteTime }
                }
            }

            Write-Host "    Last Modified: " -NoNewline -ForegroundColor White
            Write-Time $latestModTime -Color Gray

            if ($allDeletedItems.Count -gt 0) {
                Write-Host ("    Total Items:   {0}" -f $allDeletedItems.Count) -ForegroundColor Yellow
                $latestItem = $allDeletedItems | Sort-Object LastWriteTime -Descending | Select-Object -First 1
                Write-Host "    Latest Item:   " -NoNewline -ForegroundColor White
                Write-Host $latestItem.Name -ForegroundColor Gray
                Add-Warn "$($allDeletedItems.Count) item(s) in Recycle Bin"
            } else {
                Write-Host "    Status:        Folders present but empty" -ForegroundColor Green
                Add-Ok
            }
        } else {
            Write-Host "    Status:        Empty" -ForegroundColor Green
            Write-Host "    Last Modified: " -NoNewline -ForegroundColor White
            Write-Time $recycleBinFolder.LastWriteTime -Color Gray
            Add-Ok
        }

        $clearEvent = Get-WinEvent -FilterHashtable @{LogName="System"; Id=10006} -MaxEvents 1 -ErrorAction SilentlyContinue
        if ($clearEvent) {
            Write-Host "    Last Cleared:  " -NoNewline -ForegroundColor White
            Write-Time $clearEvent.TimeCreated -Color Red
            Add-Alert "Recycle Bin cleared (System 10006)"
        }
    } else {
        Write-Host "    Recycle Bin not found at: $recycleBinPath" -ForegroundColor Yellow
        Write-Host "    Note: may be empty or on different drive" -ForegroundColor Gray
        Add-Warn "Recycle Bin path not found"
    }

    $consoleHistoryPath = "$env:USERPROFILE\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt"
    Write-Host "  Console Host History" -ForegroundColor White
    if (Test-Path $consoleHistoryPath) {
        $historyFile = Get-Item -Path $consoleHistoryPath -Force
        Write-Host "    Last Modified: " -NoNewline -ForegroundColor White
        Write-Time $historyFile.LastWriteTime -Color Gray
        $attributes = $historyFile.Attributes
        if ($attributes -ne "Archive") {
            Write-Host ("    Attributes:    {0}" -f $attributes) -ForegroundColor Yellow
            Add-Warn "PSReadLine history has non-standard attributes: $attributes"
        } else {
            Write-Host "    Attributes:    Normal" -ForegroundColor Green
            Add-Ok
        }
        Write-Host ("    File Size:     {0} KB" -f [math]::Round($historyFile.Length / 1024, 2)) -ForegroundColor White
    } else {
        Write-Host "    File not found: $consoleHistoryPath" -ForegroundColor Yellow
        Write-Host "    Note: PowerShell history may be disabled or never used" -ForegroundColor Gray
        Add-Warn "PSReadLine history file not found"
    }
} catch {
    Write-Host "  Error accessing system information: $($_.Exception.Message)" -ForegroundColor Red
    Add-Alert "Error accessing Recycle Bin / PS history"
}
End-Section

Start-Section "Defender Status"
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    $tamper = $null
    try { $tamper = (Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected } catch { $tamper = $mp.IsTamperProtected }

    foreach ($row in @(
        @{ Label = 'Antivirus Enabled';   Value = $mp.AntivirusEnabled;           Bad = 'No';       Good = 'Yes' },
        @{ Label = 'Real-Time Protection';Value = $mp.RealTimeProtectionEnabled; Bad = 'Disabled';Good = 'Enabled' },
        @{ Label = 'Antispyware';         Value = $mp.AntispywareEnabled;        Bad = 'No';       Good = 'Yes' },
        @{ Label = 'Tamper Protection';   Value = $tamper }
    )) {
        Write-Host ("  {0,-26}: " -f $row.Label) -NoNewline -ForegroundColor White
        if ($null -eq $row.Value) {
            Write-Host "Unknown" -ForegroundColor Yellow
            Add-Warn "$($row.Label) unknown"
        } elseif ($row.ContainsKey('Good')) {
            if ($row.Value -eq $true) { Write-Host $row.Good -ForegroundColor Green; Add-Ok }
            else { Write-Host $row.Bad -ForegroundColor Red; Add-Alert "$($row.Label) is $($row.Bad)" }
        } else {
            if ($row.Value -eq $true) { Write-Host "On" -ForegroundColor Green; Add-Ok }
            else { Write-Host "Off" -ForegroundColor Red; Add-Alert "Tamper Protection is Off" }
        }
    }

    $sigAge = $mp.AntivirusSignatureAge
    Write-Host ("  {0,-26}: " -f 'Signature Age (days)') -NoNewline -ForegroundColor White
    if ($sigAge -gt 7) { Write-Host $sigAge -ForegroundColor Yellow; Add-Warn "Definition signatures are $sigAge days old" }
    else { Write-Host $sigAge -ForegroundColor Green; Add-Ok }

    foreach ($row in @(
        @{ Label = 'Last Quick Scan'; Value = $mp.QuickScanEndTime },
        @{ Label = 'Last Full Scan';  Value = $mp.FullScanEndTime }
    )) {
        Write-Host ("  {0,-26}: " -f $row.Label) -NoNewline -ForegroundColor White
        if ($row.Value -and $row.Value.Year -gt 2000) { Write-Time $row.Value -Color Gray }
        else { Write-Host "Never / N/A" -ForegroundColor Yellow }
    }
} catch {
    Write-Host "  Defender status unavailable: $($_.Exception.Message)" -ForegroundColor Yellow
    Write-Host "  Note: Third-party AV or Defender cmdlets not available." -ForegroundColor Gray
    Add-Warn "Defender status unavailable"
}
End-Section

Start-Section "Recent Scheduled Tasks"
try {
    $tasksRoot = Join-Path $env:SystemRoot "System32\Tasks"
    if (Test-Path $tasksRoot) {
        $taskFiles = Get-ChildItem -Path $tasksRoot -File -Recurse -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 10

        if ($taskFiles) {
            Write-Host ("  {0,-21} {1}" -f 'MODIFIED', 'TASK') -ForegroundColor Gray
            foreach ($tf in $taskFiles) {
                $relative = $tf.FullName.Substring($tasksRoot.Length).TrimStart('\')
                $ageDays = [math]::Floor(((Get-Date) - $tf.LastWriteTime).TotalDays)
                Write-Host ("  {0,-21} " -f $tf.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss")) -NoNewline -ForegroundColor $(if ($ageDays -le 7) { "Yellow" } else { "Gray" })
                Write-Host $relative -ForegroundColor $(if ($ageDays -le 7) { "Yellow" } else { "Gray" })
            }
            $recentCount = ($taskFiles | Where-Object { ((Get-Date) - $_.LastWriteTime).TotalDays -le 7 }).Count
            if ($recentCount -gt 0) {
                Write-Host "  Tasks modified in last 7 days (top 10): $recentCount" -ForegroundColor Yellow
                Add-Warn "$recentCount recently modified scheduled task(s)"
            } else {
                Write-Host "  No task files modified in the last 7 days (within top 10)." -ForegroundColor Green
                Add-Ok
            }
        } else {
            Write-Host "  No readable task files (check permissions)." -ForegroundColor Yellow
            Add-Warn "No readable scheduled task files"
        }
    } else {
        Write-Host "  Tasks folder not found: $tasksRoot" -ForegroundColor Yellow
        Add-Warn "Tasks folder not found"
    }
} catch {
    Write-Host "  Unable to enumerate scheduled tasks: $($_.Exception.Message)" -ForegroundColor Red
    Add-Alert "Unable to enumerate scheduled tasks"
}
End-Section

Start-Section "USB Storage History"
try {
    $usbstorPath = "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR"
    if (Test-Path $usbstorPath) {
        $deviceClasses = Get-ChildItem -Path $usbstorPath -ErrorAction SilentlyContinue
        if ($deviceClasses) {
            $entries = @()
            foreach ($dc in $deviceClasses) {
                $instances = Get-ChildItem -Path $dc.PSPath -ErrorAction SilentlyContinue
                foreach ($inst in $instances) {
                    $props = Get-ItemProperty -Path $inst.PSPath -ErrorAction SilentlyContinue
                    $friendly = $props.FriendlyName
                    if (-not $friendly) { $friendly = $props.DeviceDesc }
                    $mfg = $props.Mfg
                    $serial = Split-Path -Leaf $inst.PSChildName
                    $className = Split-Path -Leaf $dc.PSChildName
                    $entries += [PSCustomObject]@{
                        FriendlyName = $friendly
                        Manufacturer = $mfg
                        Class        = $className
                        Serial       = $serial
                    }
                }
            }

            if ($entries.Count -gt 0) {
                Write-Host ("  {0,-50} {1,-20} {2}" -f 'DEVICE', 'MANUFACTURER', 'SERIAL') -ForegroundColor Gray
                foreach ($e in ($entries | Select-Object -First 20)) {
                    $name = if ($e.FriendlyName) { $e.FriendlyName } else { $e.Class }
                    if ($name.Length -gt 48) { $name = $name.Substring(0, 45) + "..." }
                    $mfg = if ($e.Manufacturer) { $e.Manufacturer } else { "-" }
                    if ($mfg.Length -gt 18) { $mfg = $mfg.Substring(0, 15) + "..." }
                    Write-Host ("  {0,-50} {1,-20} {2}" -f $name, $mfg, $e.Serial) -ForegroundColor White
                }
                if ($entries.Count -gt 20) {
                    Write-Host ("  ... and {0} more" -f ($entries.Count - 20)) -ForegroundColor Gray
                }
                Write-Host "  USB storage devices found: $($entries.Count)" -ForegroundColor Yellow
                Add-Warn "$($entries.Count) USB storage device(s) in USBSTOR"
            } else {
                Write-Host "  No USB storage device instances found." -ForegroundColor Green
                Add-Ok
            }
        } else {
            Write-Host "  No USB storage device classes found." -ForegroundColor Green
            Add-Ok
        }
    } else {
        Write-Host "  USBSTOR registry key not found." -ForegroundColor Green
        Add-Ok
    }
} catch {
    Write-Host "  Unable to enumerate USBSTOR: $($_.Exception.Message)" -ForegroundColor Red
    Add-Alert "Unable to enumerate USBSTOR"
}
End-Section

$title = " SUMMARY "
$pad = [math]::Max(0, $script:LineWidth - $title.Length)
Write-Host ""
Write-Host ("-" * [math]::Floor($pad / 2)) -NoNewline -ForegroundColor DarkCyan
Write-Host $title -NoNewline -ForegroundColor Cyan
Write-Host ("-" * [math]::Ceiling($pad / 2)) -ForegroundColor DarkCyan
Write-Host ("  Alerts (red):      {0}" -f $script:AlertCount) -ForegroundColor Red
Write-Host ("  Warnings (yellow): {0}" -f $script:WarnCount) -ForegroundColor Yellow
Write-Host ("  OK (green):        {0}" -f $script:OkCount) -ForegroundColor Green
Write-Host ("  Total checks:      {0}   |   Elapsed: {1:N1}s" -f ($script:AlertCount + $script:WarnCount + $script:OkCount), $script:TotalSw.Elapsed.TotalSeconds) -ForegroundColor Gray

if ($script:Findings.Count -gt 0) {
    Write-Host "`n  FINDINGS TO REVIEW:" -ForegroundColor Cyan
    foreach ($f in $script:Findings) {
        $levelColor = if ($f.Level -eq 'Alert') { 'Red' } else { 'Yellow' }
        Write-Host ("    [{0,-5}] {1,-24}: " -f $f.Level.ToUpper(), $f.Section) -NoNewline -ForegroundColor $levelColor
        Write-Host $f.Message -ForegroundColor White
    }
}

if ($script:AlertCount -gt 0) {
    Write-Host "`n  Result: ATTENTION REQUIRED - alerts detected." -ForegroundColor Red
} elseif ($script:WarnCount -gt 0) {
    Write-Host "`n  Result: Review recommended - warnings detected." -ForegroundColor Yellow
} else {
    Write-Host "`n  Result: No obvious issues detected." -ForegroundColor Green
}

try { [Console]::OutputEncoding = $script:OrigOutputEncoding } catch {}
Write-Host "`nTrace Forensics - Scan complete." -ForegroundColor Cyan
if (-not $NoPause) {
    Write-Host ""
    Read-Host "Press Enter to exit" | Out-Null
}
