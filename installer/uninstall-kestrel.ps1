param(
    [string]$InstallDir = "",
    [string]$ServiceName = "sigmatch",
    [string]$TaskName = "Kestrel"
)

$ErrorActionPreference = "Continue"
$logPath = Join-Path $env:TEMP "KestrelUninstall.log"
try { Start-Transcript -Path $logPath -Force | Out-Null } catch { }

function Remove-DirectoryQuiet {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    for ($i = 0; $i -lt 20; $i++) {
        if (-not (Test-Path -LiteralPath $Path)) { return }
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    try { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue } catch { }
}

function Remove-RegistryTree {
    param([string]$Path)
    for ($i = 0; $i -lt 10; $i++) {
        if (-not (Test-Path -LiteralPath $Path)) { return }
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return
        } catch {
            Start-Sleep -Milliseconds 250
        }
    }
    try { Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue } catch { }
}

function Wait-ServiceState {
    param([string]$Name, [string]$Status, [int]$TimeoutSeconds = 20)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($null -ne $svc -and $svc.Status.ToString() -eq $Status) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

try {
    # 1. Stop the GUI first so it cannot keep pipes or files open.
    Get-Process -Name "kestrel-gui" -ErrorAction SilentlyContinue | ForEach-Object {
        try { $_.Kill() } catch { }
    }
    Start-Sleep -Milliseconds 500
    Get-Process -Name "kestrel-gui" -ErrorAction SilentlyContinue | ForEach-Object {
        try { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue } catch { }
    }

    # 2. Remove the startup scheduled task.
    try { Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue } catch { }
    & schtasks.exe /Delete /TN $TaskName /F 2>$null | Out-Null
    Remove-RegistryTree "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\$TaskName"
    Remove-RegistryTree "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tasks\$TaskName"

    # 3. Stop and remove the sigmatch service, event log source and data.
    $serviceExe = ""
    if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
        $candidate = Join-Path $InstallDir "service\sigmatch-service.exe"
        if (Test-Path -LiteralPath $candidate) { $serviceExe = $candidate }
    }
    if ($serviceExe -ne "") {
        & $serviceExe uninstall --service-name $ServiceName --purge-data 2>&1 | ForEach-Object { Write-Host $_ }
    } else {
        $sysPath = Join-Path $env:ProgramFiles "Kestrel\service\sigmatch-service.exe"
        if (Test-Path -LiteralPath $sysPath) {
            & $sysPath uninstall --service-name $ServiceName --purge-data 2>&1 | ForEach-Object { Write-Host $_ }
        }
    }

    # Fallbacks for partially installed or damaged services.
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        if ($svc.Status -ne "Stopped") {
            & sc.exe stop $ServiceName 2>$null | Out-Null
            Wait-ServiceState -Name $ServiceName -Status "Stopped" -TimeoutSeconds 20 | Out-Null
        }
        & sc.exe delete $ServiceName 2>$null | Out-Null
        Start-Sleep -Milliseconds 500
    }
    Remove-RegistryTree "HKLM:\SYSTEM\CurrentControlSet\Services\$ServiceName"
    Remove-RegistryTree "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$ServiceName"

    # 4. Stop and remove Sysmon (service, driver, copied binaries and config).
    Write-Host "Removing Sysmon..."
    $sysmonCandidates = @()
    if (-not [string]::IsNullOrWhiteSpace($InstallDir)) {
        $sysmonCandidates += (Join-Path $InstallDir "sysmon\Sysmon64.exe")
    }
    $sysmonCandidates += "C:\Windows\Sysmon64.exe"
    $sysmonCandidates += "C:\Windows\Sysmon.exe"
    $sysmonRun = $sysmonCandidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    $sysmonPresent = (Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue) -or
                     (Get-Service -Name "Sysmon" -ErrorAction SilentlyContinue) -or
                     (Get-Service -Name "SysmonDrv" -ErrorAction SilentlyContinue)
    if ($null -ne $sysmonRun -and $sysmonPresent) {
        & $sysmonRun -accepteula -u force 2>&1 | ForEach-Object { Write-Host $_ }
        Start-Sleep -Seconds 1
    }
    foreach ($name in @("Sysmon64", "Sysmon", "SysmonDrv")) {
        $s = Get-Service -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $s) {
            if ($s.Status -ne "Stopped") {
                & sc.exe stop $name 2>$null | Out-Null
                Wait-ServiceState -Name $name -Status "Stopped" -TimeoutSeconds 10 | Out-Null
            }
            & sc.exe delete $name 2>$null | Out-Null
        }
        Remove-RegistryTree "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    }
    $leftoverSysmon = @(
        "C:\Windows\Sysmon64.exe",
        "C:\Windows\Sysmon.exe",
        "C:\Windows\System32\drivers\SysmonDrv.sys"
    )
    foreach ($path in $leftoverSysmon) {
        if (Test-Path -LiteralPath $path) {
            try { Remove-Item -LiteralPath $path -Force -ErrorAction Stop } catch { }
        }
    }
    # Sysmon can register an Application event log source; remove it if present.
    Remove-RegistryTree "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\Sysmon64"
    Remove-RegistryTree "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\Sysmon"

    # Stop Sysmon ETW trace sessions left behind by the Sysmon uninstaller.
    foreach ($sessionName in @("SYSMON TRACE", "SysmonDnsEtwSession")) {
        & logman.exe stop $sessionName -ets 2>$null | Out-Null
    }

    # Sysmon's dedicated event log file is not removed by "Sysmon64 -u".
    $sysmonEvtx = Join-Path $env:WINDIR "System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx"
    if (Test-Path -LiteralPath $sysmonEvtx) {
        for ($i = 0; $i -lt 10; $i++) {
            try {
                Remove-Item -LiteralPath $sysmonEvtx -Force -ErrorAction Stop
                break
            } catch {
                Start-Sleep -Milliseconds 300
            }
        }
    }

    # 5. Remove all Kestrel data and caches.
    Remove-DirectoryQuiet (Join-Path $env:ProgramData "sigmatch")
    Remove-DirectoryQuiet (Join-Path $env:LOCALAPPDATA "sigmatch")
    Remove-DirectoryQuiet (Join-Path $env:WINDIR "System32\config\systemprofile\AppData\Local\sigmatch")
    Remove-DirectoryQuiet (Join-Path $env:ProgramData "Kestrel")

    # 6. Stop any orphaned sigmatch ETW trace sessions.
    try {
        $ets = & logman.exe query -ets 2>$null
        foreach ($line in $ets) {
            if ($line -match '^\s*(sigmatch[^\s]*)') {
                & logman.exe stop $Matches[1] -ets 2>$null | Out-Null
            }
        }
    } catch { }

    # 7. Remove OS prefetch traces for the installed executables.
    $prefetchDir = Join-Path $env:WINDIR "Prefetch"
    if (Test-Path -LiteralPath $prefetchDir) {
        foreach ($pattern in @(
            "SYSMON64.EXE-*.pf",
            "SYSMON.EXE-*.pf",
            "SYSMONDRV.SYS-*.pf",
            "SIGMATCH-SERVICE.EXE-*.pf",
            "KESTREL-GUI.EXE-*.pf"
        )) {
            try {
                Get-ChildItem -LiteralPath $prefetchDir -Filter $pattern -ErrorAction SilentlyContinue |
                    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
            } catch { }
        }
    }

    Write-Host "Kestrel uninstallation cleanup completed."
} catch {
    Write-Host ("WARNING: " + $_.Exception.Message)
} finally {
    try { Stop-Transcript | Out-Null } catch { }
    try { Remove-Item -LiteralPath $logPath -Force -ErrorAction SilentlyContinue } catch { }
}
exit 0
