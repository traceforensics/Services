
$ErrorActionPreference = 'SilentlyContinue'

$art = @(
'..............c.....................................................................................................',
'......ccc....cr.....................................cccccccc........................................cc..............',
'...cccrrrrcccr...................................cccrrrrrrr........................................crr..............',
'.ccr...rrr..r...................................crr..rr.............................................r...............',
'.rr....rrr......................................rr...rr.............................................................',
'cr.....rr.....c..c....ccc......c......c........cr...crr........c.....c..c....c.....c...c......c...........cc.....cc.',
'rrr....rr...ccrrcr..ccrrrr...ccrr...ccrr.......rr...rr.......ccrr..ccrrcrr.ccrr..ccr.ccrr...ccrr..ccc....crr....crrr',
'rrr....rr..crrrrrr.cr..rr...cr.rr..cr.rr.......rrr..rr.....ccr.rrrcrrrrrr.rr.rr.crrrrrrr...cr.rrrcrrr..ccrrrr..cr.r.',
'rr....crr....rr...rrr..rr..cr..r...rr.rr.......rrr.crrrcc..rr..rrr..rr...rr..rr..rrrr.rr...rr...r.rr...rr..r..cr....',
'......rr....crr...rr...rr..rr.....cr.rr............rrrrr..cr...rrr.crr...rr.cr...rrr..rr...rrr....rr..crr.....rrr...',
'......rr....rr....rr..crr..rr.....rrrr.............rr.....rr...rr..rr....rrrr....rr..cr....rrrr...rr..rr.......rrr..',
'......rr....rr...crr..rr..crr.....rrr..............rr....crr...rr..rr...crrr.....rr..rr.....rrr..crr..rr........rrr.',
'.....cr.....rr...rrr.crr.crrr...ccrr...cc..........rr....rrr..crr..rr...rrr...c..rr..rr.ccc..rr..rr..crr...ccc...rr.',
'....crr..c.crr...rrrrrrrrrrrr.ccr.rrr.cr..........crr....rrr..rr..crr...rrr.ccr.cr...rrrrrr..rr..rrrcrrrr.crrr..cr..',
'..ccrrrrcr.rr....rrrr.rrr.rrrrrr..rrrrr...........rr......rrrcr...rr.....rrrrr..rr...rrr.rrrcr...rrr..rrrrr.rrrcr...',
'...........r......r...r....rrr.....rr............cr.......rrr.....r.......rr....r....r....rr.....rr....rr....rrr....',
'..............................................cccr..................................................................',
'.............................................crrr...................................................................'
)

function Show-Banner {
    $e = [char]27; $up = [string][char]0x2580; $down = [string][char]0x2584
    $rgb = @{ r = '35;75;180'; c = '140;205;255' }
    $vt = $Host.UI.SupportsVirtualTerminal -and $Host.UI.RawUI.WindowSize.Width -gt $art[0].Length + 2
    if (-not $vt) { Write-Host "`n  TRACE FORENSICS" -ForegroundColor Blue; return }
    Write-Host ''
    for ($y = 0; $y -lt $art.Count; $y += 2) {
        $line = '  '
        for ($x = 0; $x -lt $art[0].Length; $x++) {
            $t = [string]$art[$y][$x]; $b = [string]$art[$y + 1][$x]
            if ($t -eq '.' -and $b -eq '.') { $line += ' ' }
            elseif ($t -eq '.') { $line += "$e[38;2;$($rgb[$b])m$down$e[0m" }
            elseif ($b -eq '.') { $line += "$e[38;2;$($rgb[$t])m$up$e[0m" }
            elseif ($t -eq $b) { $line += "$e[38;2;$($rgb[$t])m$([char]0x2588)$e[0m" }
            else { $line += "$e[38;2;$($rgb[$t]);48;2;$($rgb[$b])m$up$e[0m" }
        }
        Write-Host $line
    }
}

function Test-Microsoft($path) {
    $s = Get-AuthenticodeSignature -LiteralPath $path
    return ($s.Status -eq 'Valid' -and $s.SignerCertificate.Subject -match 'O=Microsoft')
}

$script:ok = 0; $script:warn = @(); $script:bad = @()
$line = [string][char]0x2500

function Show-Section($num, $title) {
    Write-Host ''
    Write-Host "  $([char]0x250C)$line " -NoNewline -ForegroundColor DarkBlue
    Write-Host "$num  $title " -NoNewline -ForegroundColor Cyan
    Write-Host ($line * (66 - $title.Length)) -ForegroundColor DarkBlue
}

function Add-Row($name, $value, $level, $detail = '') {
    $color = switch ($level) { 'ok' { 'Green' } 'warn' { 'Yellow' } default { 'Red' } }
    if ($level -eq 'ok') { $script:ok++ } elseif ($level -eq 'warn') { $script:warn += $name } else { $script:bad += $name }
    Write-Host "  $([char]0x2502) " -NoNewline -ForegroundColor DarkBlue
    Write-Host "$([char]0x25A0) " -NoNewline -ForegroundColor $color
    Write-Host ('{0,-18} = ' -f $name) -NoNewline -ForegroundColor White
    Write-Host ('{0,-12}' -f $value) -NoNewline -ForegroundColor $color
    Write-Host $detail -ForegroundColor DarkGray
}

function Get-Events($log, $id) {
    try { , @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $id; StartTime = (Get-Date).AddDays(-7) } -ErrorAction Stop) }
    catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { , @() } else { $null } }
}

function Add-EventRow($name, $log, $id, $level) {
    $ev = Get-Events $log $id
    if ($null -eq $ev) { Add-Row $name 'Unverified' 'warn' "$log $id" }
    elseif ($ev.Count) { Add-Row $name "$($ev.Count) found" $level ("$log $id | last {0:dd/MM HH:mm}" -f $ev[0].TimeCreated) }
    else { Add-Row $name 'None' 'ok' "$log $id" }
}

function Get-Reg($key, $name) { (Get-ItemProperty -LiteralPath $key -Name $name).$name }

Clear-Host
Show-Banner
if ($Host.UI.SupportsVirtualTerminal) { Write-Host "  $([char]27)[38;2;140;205;255mMade By @Roxii & @308$([char]27)[0m" }
else { Write-Host '  Made By @Roxii & @308' -ForegroundColor Cyan }

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host "`n  Run as Administrator" -ForegroundColor Yellow; return }

$os = Get-CimInstance Win32_OperatingSystem
$boot = $os.LastBootUpTime
$up = (Get-Date) - $boot
Write-Host ("`n  {0} | {1}\{2} | Boot {3:dd/MM HH:mm} | Uptime {4}d {5}h {6}m" -f $os.Caption, $env:COMPUTERNAME, $env:USERNAME, $boot, $up.Days, $up.Hours, $up.Minutes) -ForegroundColor DarkGray

Show-Section '01' 'SERVICES'
$list = @(
    @('PcaSvc','pcasvc.dll',$true), @('DPS','dps.dll',$true), @('DiagTrack','diagtrack.dll',$true),
    @('SysMain','sysmain.dll',$true), @('EventLog','wevtsvc.dll',$true), @('Schedule','schedsvc.dll',$true),
    @('Dnscache','dnsrslvr.dll',$true), @('PlugPlay','umpnpmgr.dll',$true), @('BFE','bfe.dll',$true),
    @('Appinfo','appinfo.dll',$false), @('CDPSvc','cdpsvc.dll',$false)
)
foreach ($item in $list) {
    $name, $dll, $required = $item
    $svc = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if (-not $svc) { Add-Row $name 'Missing' 'bad' $dll; continue }

    $expected = Join-Path $env:SystemRoot "System32\$dll"
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    $reg = Get-Reg "$key\Parameters" 'ServiceDll'
    if (-not $reg) { $reg = Get-Reg $key 'ServiceDll' }
    $reg = [Environment]::ExpandEnvironmentVariables([string]$reg)

    $state = $svc.State; $level = 'ok'; $note = 'Correct'; $since = ''
    if ($svc.StartMode -eq 'Disabled') { $state = 'Disabled'; $level = 'bad' }
    elseif ($state -ne 'Running') { $level = if ($required) { 'bad' } else { 'warn' } }

    if (-not (Test-Path -LiteralPath $expected)) { $note = 'Missing'; $level = 'bad' }
    elseif ($reg -ne $expected) { $note = 'Changed'; $level = 'bad' }
    elseif ($svc.PathName -notmatch '\\system32\\svchost\.exe') { $note = 'Host changed'; $level = 'bad' }
    elseif (-not (Test-Microsoft $expected)) { $note = 'Unsigned'; $level = 'bad' }
    elseif ($svc.State -eq 'Running') {
        $proc = Get-Process -Id $svc.ProcessId
        $mods = @($proc.Modules); $threads = @($proc.Threads)
        if ($threads.Count -and -not ($threads | Where-Object { "$($_.WaitReason)" -ne 'Suspended' })) { $state = 'Suspended'; $level = 'bad' }
        if ($mods.Count -le 1) { $note = 'Unverified'; if ($level -eq 'ok') { $level = 'warn' } }
        elseif ($mods.FileName -notcontains $expected) { $note = 'Not loaded'; $level = 'bad' }
        if ($proc.StartTime) {
            $since = ' | since {0:HH:mm}' -f $proc.StartTime
            if ($required -and ($proc.StartTime - $boot).TotalMinutes -gt 10) { $since += ' (late start)'; if ($level -eq 'ok') { $level = 'warn' } }
        }
    }
    Add-Row $name $state $level "$dll = $note$since"
}
$bam = Get-CimInstance Win32_SystemDriver -Filter "Name='bam'"
$sys = Join-Path $env:SystemRoot 'System32\drivers\bam.sys'
$bState = if ($bam) { $bam.State } else { 'Missing' }
$signed = (Test-Path $sys) -and (Test-Microsoft $sys)
$bLevel = if ($bState -eq 'Running' -and $signed) { 'ok' } else { 'bad' }
Add-Row 'BAM' $bState $bLevel ("bam.sys = " + $(if ($signed) { 'Correct' } else { 'Check' }))

Show-Section '02' 'FORENSIC ARTIFACTS'
$v = Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' 'EnablePrefetcher'
if ($v -eq 0) { Add-Row 'Prefetch' 'Off' 'bad' } else { Add-Row 'Prefetch' 'On' 'ok' }
$pf = @(Get-ChildItem "$env:SystemRoot\Prefetch" -Filter *.pf -Force)
$lvl = if ($pf.Count -lt 20) { 'warn' } else { 'ok' }
Add-Row 'Prefetch files' $pf.Count $lvl
$null = fsutil usn queryjournal $env:SystemDrive
if ($LASTEXITCODE -eq 0) { Add-Row 'USN Journal' 'Active' 'ok' } else { Add-Row 'USN Journal' 'Not found' 'bad' }
if (Test-Path "$env:SystemRoot\AppCompat\Programs\Amcache.hve") { Add-Row 'Amcache' 'Present' 'ok' } else { Add-Row 'Amcache' 'Missing' 'bad' }
$adv = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'
if ((Get-Reg $adv 'Start_TrackProgs') -eq 0) { Add-Row 'UserAssist' 'Off' 'warn' } else { Add-Row 'UserAssist' 'On' 'ok' }
if ((Get-Reg $adv 'Start_TrackDocs') -eq 0) { Add-Row 'RecentDocs' 'Off' 'warn' } else { Add-Row 'RecentDocs' 'On' 'ok' }
$hist = Get-Item "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt" -Force
if ($hist) { Add-Row 'PS History' 'Present' 'ok' ('modified {0:dd/MM HH:mm}' -f $hist.LastWriteTime) } else { Add-Row 'PS History' 'Missing' 'warn' }
if ((Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging') -eq 0) { Add-Row 'ScriptBlock Log' 'Off' 'bad' } else { Add-Row 'ScriptBlock Log' 'Allowed' 'ok' }

Show-Section '03' 'EVENT LOGS (7 days)'
Add-EventRow 'Security cleared' 'Security' 1102 'bad'
Add-EventRow 'Log cleared' 'System' 104 'bad'
Add-EventRow 'USN deleted' 'Application' 3079 'bad'
Add-EventRow 'Time changed' 'Security' 4616 'warn'
Add-EventRow 'New services' 'System' 7045 'warn'

Show-Section '04' 'SYSTEM INTEGRITY'
$mp = Get-MpComputerStatus
if (-not $mp) { Add-Row 'Defender' 'Unverified' 'warn' }
elseif ($mp.RealTimeProtectionEnabled) { Add-Row 'Defender' 'On' 'ok' } else { Add-Row 'Defender' 'Off' 'warn' }
$pref = Get-MpPreference
$ex = @(@($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension) | Where-Object { $_ })
if (-not $pref) { Add-Row 'Exclusions' 'Unverified' 'warn' }
elseif ($ex.Count) { Add-Row 'Exclusions' "$($ex.Count) found" 'warn' ($ex -join '; ') } else { Add-Row 'Exclusions' 'None' 'ok' }
try { if (Confirm-SecureBootUEFI -ErrorAction Stop) { Add-Row 'Secure Boot' 'On' 'ok' } else { Add-Row 'Secure Boot' 'Off' 'warn' } }
catch { Add-Row 'Secure Boot' 'Unverified' 'warn' }
$opts = [string](Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control' 'SystemStartOptions')
if ($opts -match 'TESTSIGNING') { Add-Row 'Test Signing' 'On' 'bad' } else { Add-Row 'Test Signing' 'Off' 'ok' }
if ($opts -match '(^|\s)DEBUG(\s|=|$)') { Add-Row 'Kernel Debug' 'On' 'bad' } else { Add-Row 'Kernel Debug' 'Off' 'ok' }

Show-Section '05' 'SUMMARY'
Write-Host ("  {0} OK   " -f $script:ok) -NoNewline -ForegroundColor Green
Write-Host ("{0} WARNINGS   " -f $script:warn.Count) -NoNewline -ForegroundColor Yellow
Write-Host ("{0} ALERTS" -f $script:bad.Count) -ForegroundColor Red
if ($script:bad) { Write-Host "  Alerts   : $($script:bad -join ', ')" -ForegroundColor Red }
if ($script:warn) { Write-Host "  Review   : $($script:warn -join ', ')" -ForegroundColor Yellow }
if (-not $script:bad -and -not $script:warn) { Write-Host '  Nothing flagged by these checks' -ForegroundColor Green }
Write-Host ''
