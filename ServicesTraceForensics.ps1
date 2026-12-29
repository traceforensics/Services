param(
    [switch]$NoPause
)

function Stop-Script {
    param([string]$Msg)
    Write-Host "`n  [X] $Msg`n" -ForegroundColor Red
    if (-not $NoPause) { Read-Host "  Pulsa Enter para salir" | Out-Null }
    exit 1
}

$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-Script "Ejecuta este script como Administrador."
}
# En PowerShell de 32 bits, System32 se redirige a SysWOW64 y falsea las firmas
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    Stop-Script "Usa PowerShell de 64 bits."
}

$oldEncoding = [Console]::OutputEncoding
$oldTitle = $Host.UI.RawUI.WindowTitle
try { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false) } catch {}
try {
    $buf = $Host.UI.RawUI.BufferSize
    if ($buf.Width -lt 120) { $buf.Width = 120; $buf.Height = 3000; $Host.UI.RawUI.BufferSize = $buf }
    $win = $Host.UI.RawUI.WindowSize
    $win.Width = [Math]::Min(120, $Host.UI.RawUI.MaxPhysicalWindowSize.Width)
    $Host.UI.RawUI.WindowSize = $win
} catch {}
$Host.UI.RawUI.WindowTitle = "Trace Forensics"

# ───────────────────────────── Motor de interfaz ─────────────────────────────
$script:W = 108
$script:Total = 11
$script:Index = 0
$script:Section = ''
$script:Ok = 0
$script:Findings = [Collections.Generic.List[object]]::new()
$script:Timer = [Diagnostics.Stopwatch]::StartNew()

function Add-Finding {
    param([ValidateSet('ALERTA','AVISO')][string]$Level, [string]$Message)
    $script:Findings.Add([pscustomobject]@{ Level = $Level; Section = $script:Section; Message = $Message })
}

function Write-Section {
    param([string]$Name)
    $script:Index++
    $script:Section = $Name
    $head = "─[ {0:D2}/{1} ]─ {2} " -f $script:Index, $script:Total, $Name.ToUpper()
    Write-Host ""
    Write-Host ("  ┌" + $head + ("─" * [Math]::Max(0, $script:W - $head.Length))) -ForegroundColor Cyan
}

function Write-Row {
    param(
        [string]$Label,
        [string]$Value,
        [ValidateSet('OK','AVISO','ALERTA','INFO')][string]$State = 'INFO',
        [string]$Finding
    )
    $color = @{ OK = 'Green'; AVISO = 'Yellow'; ALERTA = 'Red'; INFO = 'Gray' }[$State]
    $tag = @{ OK = '  OK  '; AVISO = 'AVISO '; ALERTA = 'ALERTA'; INFO = ' INFO ' }[$State]
    Write-Host "  │ " -NoNewline -ForegroundColor DarkCyan
    Write-Host "[$tag] " -NoNewline -ForegroundColor $color
    Write-Host ("{0,-34} " -f $Label) -NoNewline -ForegroundColor White
    Write-Host $Value -ForegroundColor $color
    if ($State -eq 'OK') { $script:Ok++ }
    if ($State -in 'AVISO','ALERTA') {
        if (-not $Finding) { $Finding = "${Label}: $Value" }
        Add-Finding -Level $State -Message $Finding
    }
}

function Write-Sub {
    param([string]$Text, [string]$Color = 'Gray')
    Write-Host "  │ " -NoNewline -ForegroundColor DarkCyan
    Write-Host "         $Text" -ForegroundColor $Color
}

function Format-Time {
    param([datetime]$Time)
    $d = (Get-Date) - $Time
    $ago = if ($d.TotalHours -lt 1) { "{0}m" -f [int][Math]::Floor($d.TotalMinutes) }
           elseif ($d.TotalDays -lt 1) { "{0}h" -f [int][Math]::Floor($d.TotalHours) }
           else { "{0}d" -f [int][Math]::Floor($d.TotalDays) }
    return "{0:yyyy-MM-dd HH:mm:ss} (hace {1})" -f $Time, $ago
}

# ───────────────────────────────── Banner ────────────────────────────────────
$banner = @'
██████ █████▄  ▄████▄ ▄█████ ██████   ██████ ▄████▄ █████▄  ██████ ███  ██ ▄█████ ██ ▄█████ ▄█████
  ██   ██▄▄██▄ ██▄▄██ ██     ██▄▄     ██▄▄   ██  ██ ██▄▄██▄ ██▄▄   ██ ▀▄██ ▀▀▀▄▄▄ ██ ██     ▀▀▀▄▄▄
  ██   ██   ██ ██  ██ ▀█████ ██▄▄▄▄   ██     ▀████▀ ██   ██ ██▄▄▄▄ ██   ██ █████▀ ██ ▀█████ █████▀
'@
Clear-Host
Write-Host ""
foreach ($line in ($banner -split "`r?`n")) { Write-Host "     $line" -ForegroundColor Cyan }
Write-Host ""
Write-Host "     System Forensics & Diagnostics" -ForegroundColor Gray
Write-Host "     " -NoNewline
Write-Host "■ ALERTA  " -NoNewline -ForegroundColor Red
Write-Host "■ REVISAR  " -NoNewline -ForegroundColor Yellow
Write-Host "■ CORRECTO" -ForegroundColor Green

# ───────────────────────────── 1. Contexto ───────────────────────────────────
Write-Section "Equipo"
$os = $null
try {
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    $ubr = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue).UBR
    Write-Row "Hostname" $env:COMPUTERNAME
    Write-Row "Usuario" ([Security.Principal.WindowsIdentity]::GetCurrent().Name)
    Write-Row "Sistema" $os.Caption.Trim()
    Write-Row "Build" "$($os.BuildNumber).$ubr"
    Write-Row "Fecha del análisis" (Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz")
} catch {
    Write-Row "Contexto" "No disponible" AVISO
}

# ───────────────────────────── 2. Arranque ───────────────────────────────────
Write-Section "Arranque"
if ($os) {
    $up = (Get-Date) - $os.LastBootUpTime
    Write-Row "Último arranque" (Format-Time $os.LastBootUpTime)
    Write-Row "Tiempo encendido" ("{0}d {1:D2}h {2:D2}m" -f $up.Days, $up.Hours, $up.Minutes)
} else {
    Write-Row "Último arranque" "No disponible" AVISO
}

# ───────────────────────────── 3. Unidades ───────────────────────────────────
Write-Section "Unidades"
foreach ($d in (Get-CimInstance Win32_LogicalDisk | Where-Object DriveType -ne 5)) {
    Write-Row $d.DeviceID ("{0,-8} {1,8:N1} GB libres de {2,8:N1} GB" -f $d.FileSystem, ($d.FreeSpace / 1GB), ($d.Size / 1GB))
}

# ──────────────────────── 4. Servicios + DLL ─────────────────────────────────
Write-Section "Servicios e integridad de DLL"

$sys32 = Join-Path $env:SystemRoot "System32"
# Archivo legítimo de cada servicio en Windows 10/11
$services = [ordered]@{
    SysMain    = "sysmain.dll"
    PcaSvc     = "pcasvc.dll"
    DPS        = "dps.dll"
    EventLog   = "wevtsvc.dll"
    Schedule   = "schedsvc.dll"
    Bam        = "drivers\bam.sys"
    Dusmsvc    = "dusmsvc.dll"
    Appinfo    = "appinfo.dll"
    CDPSvc     = "cdpsvc.dll"
    DcomLaunch = "rpcss.dll"
    PlugPlay   = "umpnpmgr.dll"
    WSearch    = "SearchIndexer.exe"
}

function Resolve-ServicePath {
    param([string]$Raw)
    if (-not $Raw) { return $null }
    $p = [Environment]::ExpandEnvironmentVariables($Raw.Trim())
    if ($p -match '^"([^"]+)"') { $p = $Matches[1] }
    elseif ($p -match '^(.+?\.(exe|dll|sys))(\s|$)') { $p = $Matches[1] }
    $p = $p -replace '^\\\?\?\\', '' -replace '^\\SystemRoot\\', "$env:SystemRoot\"
    if ($p -match '^system32\\') { $p = Join-Path $env:SystemRoot $p }
    return $p
}

function Test-MicrosoftFile {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return 'NO EXISTE' }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match 'O=Microsoft Corporation') { return 'OK' }
        return "$($sig.Status)"
    } catch { return 'ERROR' }
}

foreach ($name in $services.Keys) {
    $expected = Join-Path $sys32 $services[$name]
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    $reg = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
    if (-not $reg) {
        Write-Row $name "No existe en el registro" ALERTA
        continue
    }

    # Estado (Bam es un driver y Get-Service no lo muestra)
    $class = if ($name -eq 'Bam') { 'Win32_SystemDriver' } else { 'Win32_Service' }
    $obj = Get-CimInstance $class -Filter "Name='$name'" -ErrorAction SilentlyContinue
    $status = if ($obj) { $obj.State } else { 'Desconocido' }
    $since = ''
    if ($obj -and $obj.ProcessId -gt 0) {
        try { $since = " | proceso desde {0:HH:mm:ss} | PID {1}" -f (Get-Process -Id $obj.ProcessId -ErrorAction Stop).StartTime, $obj.ProcessId } catch {}
    }
    $startType = switch ($reg.Start) { 0 {'Boot'} 1 {'System'} 2 {'Automático'} 3 {'Manual'} 4 {'DESHABILITADO'} default {'?'} }
    $state = if ($reg.Start -eq 4 -or $status -ne 'Running') { 'ALERTA' } else { 'OK' }
    Write-Row $name "$status | $startType$since" $state

    # Archivo que carga realmente el servicio
    $image = Resolve-ServicePath $reg.ImagePath
    if ($services[$name] -like '*.dll') {
        $raw = (Get-ItemProperty -Path "$key\Parameters" -ErrorAction SilentlyContinue).ServiceDll
        if (-not $raw) { $raw = $reg.ServiceDll }
        $actual = Resolve-ServicePath $raw
        $kind = 'ServiceDll'
        if ($image -ne (Join-Path $sys32 'svchost.exe')) {
            Write-Sub "ImagePath   : $($reg.ImagePath)" Red
            Add-Finding ALERTA "$name no usa System32\svchost.exe: $($reg.ImagePath)"
        }
    } else {
        $actual = $image
        $kind = 'ImagePath '
    }

    if (-not $actual) {
        Write-Sub "$kind  : (vacío) esperado $expected" Red
        Add-Finding ALERTA "$name sin $($kind.Trim())"
    } elseif ($actual -ne $expected) {
        # -ne no distingue mayúsculas: compara la ruta completa
        Write-Sub "$kind  : $actual  -> MODIFICADA" Red
        Write-Sub "Esperado    : $expected" Yellow
        Add-Finding ALERTA "$name carga $actual (esperado $expected)"
    } else {
        $sigResult = Test-MicrosoftFile $actual
        if ($sigResult -eq 'OK') {
            Write-Sub "$kind  : $actual  -> normal, firma Microsoft" Green
            $script:Ok++
        } else {
            Write-Sub "$kind  : $actual  -> FIRMA: $sigResult" Red
            Add-Finding ALERTA "$name ruta correcta pero firma no válida ($sigResult)"
        }
    }
}

# ───────────────────────────── 5. Registro ───────────────────────────────────
Write-Section "Registro"
$policies = @(
    @{ Label = 'CMD';                Path = 'HKCU:\Software\Policies\Microsoft\Windows\System'; Key = 'DisableCMD'; Bad = { $args[0] -in 1,2 } },
    @{ Label = 'PowerShell Logging'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Key = 'EnableScriptBlockLogging'; Bad = { $args[0] -eq 0 } },
    @{ Label = 'Activities Cache';   Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'; Key = 'EnableActivityFeed'; Bad = { $args[0] -eq 0 } },
    @{ Label = 'Prefetch';           Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'; Key = 'EnablePrefetcher'; Bad = { $args[0] -eq 0 } },
    @{ Label = 'DisablePCA (equipo)';  Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AppCompat'; Key = 'DisablePCA'; Bad = { $args[0] -eq 1 } },
    @{ Label = 'DisablePCA (usuario)'; Path = 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\AppCompat'; Key = 'DisablePCA'; Bad = { $args[0] -eq 1 } }
)
foreach ($p in $policies) {
    $value = (Get-ItemProperty -Path $p.Path -ErrorAction SilentlyContinue).($p.Key)
    if ($null -eq $value) { Write-Row $p.Label "Sin política (por defecto)" OK }
    elseif (& $p.Bad $value) { Write-Row $p.Label "Manipulado ($($p.Key) = $value)" ALERTA }
    else { Write-Row $p.Label "$($p.Key) = $value" OK }
}

# ───────────────────────────── 6. Eventos ────────────────────────────────────
Write-Section "Registros de eventos"
function Test-Event {
    param([string]$Label, [string]$Log, [int[]]$Id, [string]$IfFound = 'AVISO')
    try {
        $ev = Get-WinEvent -FilterHashtable @{ LogName = $Log; Id = $Id } -MaxEvents 1 -ErrorAction Stop
        Write-Row $Label "ID $($ev.Id) | $(Format-Time $ev.TimeCreated)" $IfFound
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { Write-Row $Label "Sin registros" OK }
        else { Write-Row $Label "No se pudo consultar" AVISO }
    }
}
Test-Event "USN Journal borrado"         "Application" 3079 ALERTA
Test-Event "Log de System borrado"       "System" 104 ALERTA
Test-Event "Log de Security borrado"     "Security" 1102 ALERTA
Test-Event "Hora del sistema cambiada"   "Security" 4616
Test-Event "Último apagado/reinicio"     "System" 1074 INFO
Test-Event "Servicio EventLog iniciado"  "System" 6005 INFO
Test-Event "Dispositivo configurado"     "Microsoft-Windows-Kernel-PnP/Configuration" 400 INFO
Test-Event "Expulsión de disp. bloqueada" "System" 225 INFO

# ───────────────────────────── 7. Prefetch ───────────────────────────────────
Write-Section "Integridad de Prefetch"
$pf = @(Get-ChildItem "$env:SystemRoot\Prefetch" -Filter *.pf -Force -ErrorAction SilentlyContinue)
if ($pf.Count -eq 0) {
    Write-Row "Archivos .pf" "Ninguno" ALERTA
} else {
    Write-Row "Archivos .pf" "$($pf.Count)"
    foreach ($check in @(
        @{ Label = 'Ocultos';      Attr = [IO.FileAttributes]::Hidden },
        @{ Label = 'Solo lectura'; Attr = [IO.FileAttributes]::ReadOnly }
    )) {
        $hit = @($pf | Where-Object { $_.Attributes -band $check.Attr })
        if ($hit) {
            Write-Row $check.Label "$($hit.Count)" ALERTA
            $hit | ForEach-Object { Write-Sub $_.Name Yellow }
        } else { Write-Row $check.Label "Ninguno" OK }
    }
    $dupes = @($pf | Get-FileHash -Algorithm SHA256 -ErrorAction SilentlyContinue | Group-Object Hash | Where-Object Count -gt 1)
    if ($dupes) {
        Write-Row "Duplicados (mismo hash)" "$($dupes.Count) grupo(s)" ALERTA
        foreach ($g in $dupes) { Write-Sub (($g.Group.Path | Split-Path -Leaf) -join ', ') Yellow }
    } else { Write-Row "Duplicados (mismo hash)" "Ninguno" OK }
}

# ──────────────────────── 8. Papelera e historial ────────────────────────────
Write-Section "Papelera e historial de PowerShell"
$bin = "$env:SystemDrive\`$Recycle.Bin"
if (Test-Path -LiteralPath $bin) {
    $all = @(Get-ChildItem -LiteralPath $bin -Recurse -Force -ErrorAction SilentlyContinue)
    $items = @($all | Where-Object { $_.Name -like '$R*' -and (Split-Path (Split-Path $_.FullName) -Leaf) -like 'S-1-*' })
    $last = @(Get-Item -LiteralPath $bin -Force) + $all | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    Write-Row "Elementos en la papelera" "$($items.Count)"
    Write-Row "Última modificación" (Format-Time $last.LastWriteTime)
} else {
    Write-Row "Papelera" "No encontrada en $env:SystemDrive" AVISO
}

$hist = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
if (Test-Path -LiteralPath $hist) {
    $h = Get-Item -LiteralPath $hist -Force
    Write-Row "ConsoleHost_history" (Format-Time $h.LastWriteTime)
    Write-Row "Tamaño" ("{0:N2} KB" -f ($h.Length / 1KB))
    $bad = $h.Attributes -band ([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::ReadOnly -bor [IO.FileAttributes]::System)
    if ($bad) { Write-Row "Atributos" "$($h.Attributes)" ALERTA } else { Write-Row "Atributos" "Normales" OK }
} else {
    Write-Row "ConsoleHost_history" "No existe" AVISO
}

# ───────────────────────────── 9. Defender ───────────────────────────────────
Write-Section "Windows Defender"
try {
    $mp = Get-MpComputerStatus -ErrorAction Stop
    foreach ($row in @(
        @('Antivirus', $mp.AntivirusEnabled),
        @('Protección en tiempo real', $mp.RealTimeProtectionEnabled),
        @('Antispyware', $mp.AntispywareEnabled),
        @('Tamper Protection', $mp.IsTamperProtected)
    )) {
        if ($row[1]) { Write-Row $row[0] "Activado" OK } else { Write-Row $row[0] "Desactivado" ALERTA }
    }
    $age = $mp.AntivirusSignatureAge
    Write-Row "Antigüedad de firmas" "$age día(s)" $(if ($age -gt 7) { 'AVISO' } else { 'OK' })
    foreach ($scan in @(@('Último análisis rápido', $mp.QuickScanEndTime), @('Último análisis completo', $mp.FullScanEndTime))) {
        Write-Row $scan[0] $(if ($scan[1]) { Format-Time $scan[1] } else { "Nunca / N/D" })
    }
    $excl = @((Get-MpPreference -ErrorAction SilentlyContinue).ExclusionPath | Where-Object { $_ })
    if ($excl) {
        Write-Row "Exclusiones de rutas" "$($excl.Count)" AVISO
        $excl | ForEach-Object { Write-Sub $_ Yellow }
    } else { Write-Row "Exclusiones de rutas" "Ninguna" OK }
} catch {
    Write-Row "Defender" "No disponible (¿otro antivirus?)" AVISO
}

# ───────────────────────────── 10. Tareas ────────────────────────────────────
Write-Section "Tareas programadas recientes"
$root = Join-Path $sys32 "Tasks"
$tasks = @(Get-ChildItem $root -File -Recurse -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 10)
if (-not $tasks) { Write-Row "Tareas" "No se pudieron leer" AVISO }
foreach ($t in $tasks) {
    $recent = ((Get-Date) - $t.LastWriteTime).TotalDays -le 7
    $rel = $t.FullName.Substring($root.Length + 1)
    $st = if ($recent) { 'AVISO' } else { 'INFO' }
    Write-Row ("{0:yyyy-MM-dd HH:mm}" -f $t.LastWriteTime) $rel $st "Tarea modificada hace <7 días: $rel"
}

# ─────────────────────────────── 11. USB ─────────────────────────────────────
Write-Section "Historial de almacenamiento USB"
$usb = @(Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR" -ErrorAction SilentlyContinue | ForEach-Object {
    Get-ChildItem $_.PSPath -ErrorAction SilentlyContinue | ForEach-Object {
        $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
        [pscustomobject]@{ Name = "$($p.FriendlyName)"; Serial = $_.PSChildName }
    }
})
if (-not $usb) { Write-Row "USBSTOR" "Sin dispositivos registrados" OK }
foreach ($u in $usb) {
    $n = if ($u.Name.Length -gt 34) { $u.Name.Substring(0, 31) + "..." } else { $u.Name }
    Write-Row $n $u.Serial
}

# ─────────────────────────────── Resumen ─────────────────────────────────────
$alerts = @($script:Findings | Where-Object Level -eq 'ALERTA')
$warns = @($script:Findings | Where-Object Level -eq 'AVISO')
Write-Host ""
Write-Host ("  ╔" + ("═" * $script:W) + "╗") -ForegroundColor Cyan
Write-Host ("  ║" + "  RESUMEN".PadRight($script:W) + "║") -ForegroundColor Cyan
Write-Host ("  ╚" + ("═" * $script:W) + "╝") -ForegroundColor Cyan
Write-Host "    ALERTAS: $($alerts.Count)   " -NoNewline -ForegroundColor Red
Write-Host "AVISOS: $($warns.Count)   " -NoNewline -ForegroundColor Yellow
Write-Host "CORRECTOS: $script:Ok   " -NoNewline -ForegroundColor Green
Write-Host ("TIEMPO: {0:N1}s" -f $script:Timer.Elapsed.TotalSeconds) -ForegroundColor Gray
Write-Host ""
foreach ($f in ($alerts + $warns)) {
    $c = if ($f.Level -eq 'ALERTA') { 'Red' } else { 'Yellow' }
    Write-Host ("    [{0,-6}] {1,-34} " -f $f.Level, $f.Section) -NoNewline -ForegroundColor $c
    Write-Host $f.Message -ForegroundColor White
}
Write-Host ""
if ($alerts) { Write-Host "    RESULTADO: REQUIERE ATENCIÓN" -ForegroundColor Red }
elseif ($warns) { Write-Host "    RESULTADO: REVISIÓN RECOMENDADA" -ForegroundColor Yellow }
else { Write-Host "    RESULTADO: SIN INCIDENCIAS EVIDENTES" -ForegroundColor Green }
Write-Host ""

if (-not $NoPause) { Read-Host "  Pulsa Enter para salir" | Out-Null }
try { [Console]::OutputEncoding = $oldEncoding } catch {}
$Host.UI.RawUI.WindowTitle = $oldTitle
