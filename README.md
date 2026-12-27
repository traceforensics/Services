# ServicesTraceForensics — Trace Forensics

Script de triage forense y diagnóstico de Windows, **fileless** (se ejecuta directo desde GitHub en memoria, sin descargar ni crear archivos en disco). **Solo lectura**: no modifica servicios, registros ni archivos.

Fuente: `https://raw.githubusercontent.com/traceforensics/Services/refs/heads/main/ServicesTraceForensics.ps1`

## Requisitos

- Windows 10/11
- PowerShell 5.1 o superior
- **Consola elevada (Administrador)** — el script lo verifica al arrancar
- Acceso HTTPS a `raw.githubusercontent.com`

## Ejecución fileless

### PowerShell (abrí PowerShell como Administrador)

```powershell
irm https://raw.githubusercontent.com/traceforensics/Services/refs/heads/main/ServicesTraceForensics.ps1 | iex
```

Si querés omitir la pausa final (`Press Enter to exit`), el parámetro `-NoPause` hay que pasarlo al scriptblock, no a `iex`:

```powershell
& ([scriptblock]::Create((irm https://raw.githubusercontent.com/traceforensics/Services/refs/heads/main/ServicesTraceForensics.ps1))) -NoPause
```

### CMD (abrí Símbolo del sistema como Administrador)

```cmd
powershell -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/traceforensics/Services/refs/heads/main/ServicesTraceForensics.ps1 | iex"
```

Con `-NoPause`:

```cmd
powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm https://raw.githubusercontent.com/traceforensics/Services/refs/heads/main/ServicesTraceForensics.ps1))) -NoPause"
```

### Elevación automática desde una sesión no elevada

```powershell
Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -Command "iex (irm https://raw.githubusercontent.com/traceforensics/Services/refs/heads/main/ServicesTraceForensics.ps1)"'
```

Se abrirá una ventana de UAC y el escaneo correrá en la consola elevada.

### Revisar el código antes de ejecutarlo

Como `irm | iex` ejecuta código remoto directamente, podés inspeccionarlo primero:

```powershell
irm https://raw.githubusercontent.com/traceforensics/Services/refs/heads/main/ServicesTraceForensics.ps1 | Out-String
```

## Leyenda de colores

| Color | Significado |
| --- | --- |
| Rojo (`RED`) | Alerta: requiere atención |
| Amarillo (`YELLOW`) | Revisión recomendada / dato relevante |
| Verde (`GREEN`) | Chequeo sin hallazgos |

## Qué revisa

1. **Evidence Context**: hostname, usuario, versión/build de Windows, fecha y hora del escaneo.
2. **System Boot Time**: último arranque, uptime y tiempo relativo.
3. **Connected Drives**: unidades locales, sistema de archivos, espacio libre y tamaño.
4. **Service Status**: estado de 12 servicios y hora de inicio del proceso cuando es legible.
5. **Registry**: `DisableCMD`, `EnableScriptBlockLogging`, `EnableActivityFeed`, `EnablePrefetcher`, `DisablePCA`.
6. **Event Logs**: `Application 3079`, `System 104/1102`, `Security 1102`, `System 1074`, `Security 4616`, `System 6005` y cambios PnP `400`/`225`.
7. **Prefetch Integrity**: atributos ocultos/solo lectura y hashes SHA256 duplicados en `%SystemRoot%\Prefetch`.
8. **Recycle Bin & PS History**: última modificación, ítems eliminados, evento `10006` e historial de PSReadLine.
9. **Defender Status**: AV, protección en tiempo real, antispyware, Tamper Protection, edad de firmas y último scan.
10. **Recent Scheduled Tasks**: top 10 archivos de tareas más recientes en `%SystemRoot%\System32\Tasks`.
11. **USB Storage History**: dispositivos registrados bajo `HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR`.

Cada sección muestra su duración. Al cierre, **SUMMARY** presenta contadores de alertas, advertencias y OK, tiempo total y la lista de hallazgos a revisar por sección.

## Notas y limitaciones

- No se escribe ningún archivo en disco: el código se descarga a memoria y se ejecuta ahí.
- No exporta reportes ni guarda evidencia; la salida es solo por consola.
- Ajusta temporalmente el encoding de consola a UTF-8 y el ancho a ≥110 columnas para el banner ASCII, y restaura el encoding al finalizar.
- Sin privilegios de Administrador no se pueden leer los tiempos de inicio de procesos de sistema, ciertos eventos de `Security`, tareas programadas ni `Prefetch`.
- Con antivirus de terceros, `Get-MpComputerStatus` puede no estar disponible y se reporta como advertencia.
- El script hace pausa al final salvo que se invoque con `-NoPause`.

## Solución de problemas

- **"ADMINISTRATOR PRIVILEGES REQUIRED"**: abrí PowerShell/CMD con *Ejecutar como administrador* o usá la variante de elevación automática.
- **Error de ejecución de scripts / ExecutionPolicy**: agregá `-ExecutionPolicy Bypass` como en los ejemplos (no aplica a un archivo local porque no hay archivo).
- **No resuelve `raw.githubusercontent.com`**: revisá DNS, proxy o firewall saliente HTTPS.
- **Banner ASCII desalineado**: ampliá la consola a ≥110 columnas o usá Windows Terminal con fuente monotípica.
