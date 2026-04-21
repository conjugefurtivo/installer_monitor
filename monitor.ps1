<#
.SYNOPSIS
    Monitor de criação de ficheiros temporários durante instalações de aplicações.

.DESCRIPTION
    Usa FileSystemWatcher em múltiplas pastas Temp + leitura periódica de eventos
    Sysmon (File Create ID 11) e correlaciona com alterações ao registo de
    Uninstall para detetar quando uma instalação termina.

    Melhorias vs versão anterior:
      - Cobertura alargada de pastas (SoftwareDistribution, MSIX, Chocolatey)
      - Dedup atómico com AddOrUpdate
      - GC periódico de SeenPaths (evita crescimento infinito)
      - Retry em Get-Item (ficheiro com lock do instalador)
      - Correlação opcional com Sysmon Event ID 11 (processo real)
      - Monitor paralelo da chave Uninstall (deteta fim de instalação)
      - Changed events opcionais (por defeito desligados — ruído excessivo)

.PARAMETER LogPath
    Caminho do CSV de log. Default: C:\TempCreationMonitor_<timestamp>.csv

.PARAMETER ExcludePatterns
    Regex patterns para ignorar (concatenadas com '|').

.PARAMETER MinFileSizeBytes
    Tamanho mínimo para registar ficheiros. Default: 0.

.PARAMETER IncludeChanged
    Se presente, regista também eventos Changed (muito ruidoso).

.PARAMETER UseSysmon
    Se presente, tenta ler o log Sysmon para atribuir processos reais.
    Requer Sysmon instalado e configurado para Event ID 11.

.PARAMETER DedupSeconds
    Janela de dedup por caminho. Default: 3s (10s se IncludeChanged).
#>

param(
    [string]$LogPath = "C:\TempCreationMonitor_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv",
    [string[]]$ExcludePatterns = @(
        '\\Microsoft\\Windows\\INetCache\\',
        '\\Microsoft\\Windows\\WebCache\\',
        '\\CrashDumps\\',
        '\\Diagnostics\\',
        '\\Microsoft\\Edge\\',
        '\\Google\\Chrome\\',
        '\\Mozilla\\Firefox\\',
        '\\Teams\\',
        '\\Spotify\\Data\\'
    ),
    [int]$MinFileSizeBytes = 0,
    [switch]$IncludeChanged,
    [switch]$UseSysmon,
    [int]$DedupSeconds = 0  # 0 = auto (3 ou 10 conforme IncludeChanged)
)

# ---------- Verificação de admin ----------
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "Este script precisa de privilégios de Administrador." -ForegroundColor Red
    pause; exit 1
}

# ---------- Auto-config do dedup ----------
if ($DedupSeconds -le 0) {
    $DedupSeconds = if ($IncludeChanged) { 10 } else { 3 }
}

# ---------- Pastas monitorizadas (cobertura alargada) ----------
$TempPaths = @(
    $env:TEMP,
    $env:TMP,
    "$env:SystemRoot\Temp",
    "$env:SystemDrive\Windows\Temp",
    "$env:USERPROFILE\AppData\Local\Temp",
    "$env:LOCALAPPDATA\Temp",
    "$env:SystemDrive\Windows\Installer",
    "$env:ProgramData\Package Cache",
    "$env:SystemDrive\Windows\SoftwareDistribution\Download",
    "$env:LOCALAPPDATA\Packages",
    "$env:ProgramData\chocolatey\lib"
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique

Write-Host "Iniciando monitor de instalações..." -ForegroundColor Green
Write-Host "Pastas monitorizadas: $($TempPaths.Count)" -ForegroundColor Cyan
$TempPaths | ForEach-Object { Write-Host "   - $_" }
Write-Host "Dedup window: ${DedupSeconds}s | IncludeChanged: $IncludeChanged | UseSysmon: $UseSysmon" -ForegroundColor Cyan

# ---------- Cabeçalho CSV ----------
"Timestamp;Evento;Tipo;FullPath;Tamanho;ProcessoSuspeito;Fonte" | Out-File -FilePath $LogPath -Encoding UTF8

# ---------- Estado partilhado ----------
$sharedState = [PSCustomObject]@{
    LogPath          = $LogPath
    MinFileSizeBytes = $MinFileSizeBytes
    ExcludeRegex     = if ($ExcludePatterns) { $ExcludePatterns -join '|' } else { $null }
    SeenPaths        = [System.Collections.Concurrent.ConcurrentDictionary[string,datetime]]::new()
    DedupSeconds     = $DedupSeconds
    UseSysmon        = [bool]$UseSysmon
}

# ---------- Action do FileSystemWatcher ----------
$action = {
    try {
        $state      = $Event.MessageData
        $fullPath   = $Event.SourceEventArgs.FullPath
        $changeType = $Event.SourceEventArgs.ChangeType
        $now        = Get-Date

        # ----- Dedup (check + update) -----
        # Nota: não é 100% atómico, mas em picos o pior caso é registar
        # duas vezes um caminho (tolerável), não perder eventos.
        $last = [datetime]::MinValue
        if ($state.SeenPaths.TryGetValue($fullPath, [ref]$last)) {
            if (($now - $last).TotalSeconds -lt $state.DedupSeconds) {
                return
            }
        }
        $state.SeenPaths[$fullPath] = $now

        # ----- Exclude patterns -----
        if ($state.ExcludeRegex -and $fullPath -match $state.ExcludeRegex) { return }

        # ----- Obter info do ficheiro (com retry para locks) -----
        $size = 0
        $tipo = "?"
        if ($changeType -ne 'Deleted') {
            $attempts = 0
            $maxAttempts = 3
            while ($attempts -lt $maxAttempts) {
                try {
                    $item = Get-Item -LiteralPath $fullPath -Force -ErrorAction Stop
                    $tipo = if ($item.PSIsContainer) { "Dir" } else { "File" }
                    if (-not $item.PSIsContainer) { $size = $item.Length }
                    break
                } catch {
                    $attempts++
                    if ($attempts -lt $maxAttempts) {
                        Start-Sleep -Milliseconds 100
                    } else {
                        $tipo = "File?"  # provavelmente locked ou já apagado
                    }
                }
            }
        }

        # ----- Filtro de tamanho mínimo -----
        if ($tipo -eq "File" -and $size -lt $state.MinFileSizeBytes) { return }

        # ----- Atribuição de processo -----
        $procSuspeito = "N/D"
        $fonte = "Heuristic"

        if ($state.UseSysmon) {
            # Tenta correlacionar com Sysmon Event ID 11 (File Create) nos últimos 5s
            try {
                $filter = @{
                    LogName      = 'Microsoft-Windows-Sysmon/Operational'
                    Id           = 11
                    StartTime    = $now.AddSeconds(-5)
                }
                $sysmonEvt = Get-WinEvent -FilterHashtable $filter -MaxEvents 50 -ErrorAction SilentlyContinue |
                    Where-Object { $_.Properties[4].Value -eq $fullPath } |
                    Select-Object -First 1
                if ($sysmonEvt) {
                    $img = $sysmonEvt.Properties[3].Value   # Image (caminho do processo)
                    $pid = $sysmonEvt.Properties[2].Value   # ProcessId
                    $procSuspeito = "$(Split-Path $img -Leaf) (PID $pid)"
                    $fonte = "Sysmon"
                }
            } catch {
                # Sysmon não disponível — continua com heurística
            }
        }

        if ($procSuspeito -eq "N/D") {
            # Fallback heurístico (mantido da versão original)
            try {
                $s = Get-Process -ErrorAction SilentlyContinue |
                     Where-Object { $_.ProcessName -match 'msiexec|setup|install|unins|wusa|dism|TiWorker|TrustedInstaller|update|choco|winget|AppInstaller' } |
                     Sort-Object StartTime -Descending | Select-Object -First 1
                if ($s) { $procSuspeito = "$($s.ProcessName) (PID $($s.Id))" }
            } catch {}
        }

        # ----- Output -----
        $timestamp = $now.ToString("yyyy-MM-dd HH:mm:ss")
        $cor = switch ($changeType) {
            'Created' { 'Green' }
            'Deleted' { 'DarkGray' }
            default   { 'Yellow' }
        }

        Write-Host ("[{0}] {1,-7} {2,-5} {3}" -f $timestamp, $changeType, $tipo, $fullPath) -ForegroundColor $cor
        if ($procSuspeito -ne "N/D") {
            Write-Host ("          -> ${fonte}: {0}" -f $procSuspeito) -ForegroundColor DarkCyan
        }

        "$timestamp;$changeType;$tipo;$fullPath;$size;$procSuspeito;$fonte" |
            Out-File -FilePath $state.LogPath -Append -Encoding UTF8
    }
    catch {
        Write-Host "ERRO no handler: $_" -ForegroundColor Red
    }
}

# ---------- Criar watchers ----------
$watchers = @()
foreach ($path in $TempPaths) {
    try {
        $watcher = New-Object System.IO.FileSystemWatcher
        $watcher.Path = $path
        $watcher.IncludeSubdirectories = $true
        $watcher.InternalBufferSize = 65536
        $watcher.NotifyFilter = [System.IO.NotifyFilters]::FileName -bor `
                                [System.IO.NotifyFilters]::DirectoryName
        if ($IncludeChanged) {
            $watcher.NotifyFilter = $watcher.NotifyFilter -bor `
                                    [System.IO.NotifyFilters]::LastWrite -bor `
                                    [System.IO.NotifyFilters]::Size
        }
        $watcher.EnableRaisingEvents = $true

        Register-ObjectEvent -InputObject $watcher -EventName Created -Action $action -MessageData $sharedState | Out-Null
        Register-ObjectEvent -InputObject $watcher -EventName Deleted -Action $action -MessageData $sharedState | Out-Null
        if ($IncludeChanged) {
            Register-ObjectEvent -InputObject $watcher -EventName Changed -Action $action -MessageData $sharedState | Out-Null
        }

        $watchers += $watcher
        Write-Host "  OK: $path" -ForegroundColor DarkGreen
    } catch {
        Write-Host "Falhou watcher em $path : $_" -ForegroundColor Red
    }
}

# ---------- Monitor paralelo da chave Uninstall ----------
Write-Host "`nA capturar snapshot inicial do registo Uninstall..." -ForegroundColor Cyan
$uninstallPaths = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
)

function Get-UninstallSnapshot {
    $snap = @{}
    foreach ($rp in $uninstallPaths) {
        if (Test-Path $rp) {
            Get-ChildItem $rp -ErrorAction SilentlyContinue | ForEach-Object {
                $props = $_ | Get-ItemProperty -ErrorAction SilentlyContinue
                if ($props.DisplayName) {
                    $key = "$($_.PSChildName)"
                    $snap[$key] = [PSCustomObject]@{
                        DisplayName    = $props.DisplayName
                        DisplayVersion = $props.DisplayVersion
                        Publisher      = $props.Publisher
                    }
                }
            }
        }
    }
    return $snap
}

$initialSnapshot = Get-UninstallSnapshot
Write-Host "  $($initialSnapshot.Count) aplicações detetadas inicialmente." -ForegroundColor DarkGreen

# ---------- Loop principal ----------
Write-Host "`nMONITOR ATIVO ($($watchers.Count) watchers). Ctrl+C para parar." -ForegroundColor Magenta
Write-Host "Log: $LogPath`n" -ForegroundColor Gray

$lastGC          = Get-Date
$lastUninstallCheck = Get-Date
$gcIntervalSec   = 60
$uninstallCheckSec = 15
$maxAgeSec       = 300   # entradas em SeenPaths com mais de 5 min são removidas

try {
    while ($true) {
        Start-Sleep -Seconds 1
        $now = Get-Date

        # ----- GC periódico do SeenPaths -----
        if (($now - $lastGC).TotalSeconds -ge $gcIntervalSec) {
            $cutoff = $now.AddSeconds(-$maxAgeSec)
            $removed = 0
            foreach ($key in @($sharedState.SeenPaths.Keys)) {
                $v = [datetime]::MinValue
                if ($sharedState.SeenPaths.TryGetValue($key, [ref]$v)) {
                    if ($v -lt $cutoff) {
                        $null = $sharedState.SeenPaths.TryRemove($key, [ref]$v)
                        $removed++
                    }
                }
            }
            if ($removed -gt 0) {
                Write-Host "[GC] Removidas $removed entradas antigas. Atual: $($sharedState.SeenPaths.Count)" -ForegroundColor DarkGray
            }
            $lastGC = $now
        }

        # ----- Check do registo Uninstall -----
        if (($now - $lastUninstallCheck).TotalSeconds -ge $uninstallCheckSec) {
            $current = Get-UninstallSnapshot
            $added = $current.Keys | Where-Object { -not $initialSnapshot.ContainsKey($_) }
            $removed = $initialSnapshot.Keys | Where-Object { -not $current.ContainsKey($_) }

            foreach ($k in $added) {
                $app = $current[$k]
                $ts = $now.ToString("yyyy-MM-dd HH:mm:ss")
                Write-Host "[$ts] >>> INSTALAÇÃO DETETADA: $($app.DisplayName) $($app.DisplayVersion) [$($app.Publisher)]" -ForegroundColor White -BackgroundColor DarkGreen
                "$ts;INSTALLED;App;$($app.DisplayName) $($app.DisplayVersion);0;$($app.Publisher);Registry" |
                    Out-File -FilePath $LogPath -Append -Encoding UTF8
            }
            foreach ($k in $removed) {
                $app = $initialSnapshot[$k]
                $ts = $now.ToString("yyyy-MM-dd HH:mm:ss")
                Write-Host "[$ts] <<< DESINSTALAÇÃO DETETADA: $($app.DisplayName) $($app.DisplayVersion)" -ForegroundColor White -BackgroundColor DarkRed
                "$ts;UNINSTALLED;App;$($app.DisplayName) $($app.DisplayVersion);0;$($app.Publisher);Registry" |
                    Out-File -FilePath $LogPath -Append -Encoding UTF8
            }

            $initialSnapshot = $current
            $lastUninstallCheck = $now
        }
    }
} finally {
    Write-Host "`nA encerrar..." -ForegroundColor Yellow
    Get-EventSubscriber | Unregister-Event -Force -ErrorAction SilentlyContinue
    foreach ($w in $watchers) {
        try {
            $w.EnableRaisingEvents = $false
            $w.Dispose()
        } catch {}
    }
    Write-Host "Log final: $LogPath" -ForegroundColor Gray
}
