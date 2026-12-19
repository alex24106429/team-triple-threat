param(
    [Parameter(Mandatory = $true)]
    [string]$InstallDir,
    [string]$ServiceName = "sigmatch",
    [string]$TaskName = "Kestrel",
    [switch]$NoStartGui
)

$ErrorActionPreference = "Stop"
$logPath = Join-Path $env:TEMP "KestrelInstall.log"
try { Start-Transcript -Path $logPath -Force | Out-Null } catch { }

function Write-Step([string]$Message) {
    Write-Host $Message
}

function Invoke-Native {
    param([string]$FilePath, [string[]]$ArgumentList)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $FilePath @ArgumentList 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    $output | ForEach-Object { Write-Host $_ }
    return $code
}

function Wait-ServiceState {
    param([string]$Name, [string]$Status, [int]$TimeoutSeconds = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
        if ($null -ne $svc -and $svc.Status.ToString() -eq $Status) { return $true }
        Start-Sleep -Milliseconds 250
    }
    return $false
}

$exitCode = 0
try {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "The Kestrel installer must run as administrator."
    }

    $resolvedInstall = (Resolve-Path -LiteralPath $InstallDir).Path
    $serviceExe = Join-Path $resolvedInstall "service\sigmatch-service.exe"
    $guiExe = Join-Path $resolvedInstall "kestrel-gui\kestrel-gui.exe"
    $rulesDir = Join-Path $resolvedInstall "sigma\rules"
    $sysmonExe = Join-Path $resolvedInstall "sysmon\Sysmon64.exe"
    $sysmonConfig = Join-Path $resolvedInstall "sysmon\sysmon-sigmatch.xml"

    foreach ($required in @($serviceExe, $guiExe, $sysmonExe, $sysmonConfig)) {
        if (-not (Test-Path -LiteralPath $required)) {
            throw "Required installed file is missing: $required"
        }
    }
    if (-not (Test-Path -LiteralPath $rulesDir)) {
        throw "Required Sigma rules directory is missing: $rulesDir"
    }

    # 1. Make sure no old Kestrel GUI or service holds files open.
    Write-Step "Stopping any existing Kestrel processes..."
    Get-Process -Name "kestrel-gui" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    $existingService = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existingService -and $existingService.Status -ne "Stopped") {
        try { Stop-Service -Name $ServiceName -Force -ErrorAction Stop } catch { }
        Wait-ServiceState -Name $ServiceName -Status "Stopped" -TimeoutSeconds 20 | Out-Null
    }

    # 2. Install or update Sysmon with Kestrel's Sysmon configuration.
    Write-Step "Setting up Sysmon..."
    $sysmonService = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if ($null -ne $sysmonService) {
        $nativeCode = Invoke-Native -FilePath $sysmonExe -ArgumentList @("-accepteula", "-c", $sysmonConfig)
        if ($nativeCode -ne 0) {
            throw "Updating the Sysmon configuration failed (exit code $nativeCode)."
        }
    } else {
        $nativeCode = Invoke-Native -FilePath $sysmonExe -ArgumentList @("-accepteula", "-i", $sysmonConfig)
        if ($nativeCode -ne 0) {
            throw "Installing Sysmon failed (exit code $nativeCode)."
        }
    }
    $sysmonService = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if ($null -eq $sysmonService) {
        throw "Sysmon64 service was not created."
    }
    if ($sysmonService.Status -ne "Running") {
        Start-Service -Name "Sysmon64" -ErrorAction Stop
    }
    if (-not (Wait-ServiceState -Name "Sysmon64" -Status "Running" -TimeoutSeconds 20)) {
        throw "Sysmon64 did not reach the Running state."
    }

    # 3. Install/update the background sigmatch Windows service.
    Write-Step "Installing Kestrel background service..."
    $serviceArgs = @(
        "install",
        "--service-name", $ServiceName,
        "--display-name", "Kestrel background service",
        "--startup", "auto",
        "--rules", $rulesDir,
        "--allowed-gui-exe", $guiExe,
        "--no-gui-signature-check",
        "--dependency", "Sysmon64"
    )
    $nativeCode = Invoke-Native -FilePath $serviceExe -ArgumentList $serviceArgs
    if ($nativeCode -ne 0) {
        throw "Installing the Kestrel background service failed (exit code $nativeCode)."
    }
    if (-not (Wait-ServiceState -Name $ServiceName -Status "Running" -TimeoutSeconds 30)) {
        throw "The Kestrel background service did not reach the Running state."
    }

    # 4. Register the Kestrel GUI to start (elevated, without UAC prompts) at logon.
    Write-Step "Configuring Kestrel GUI startup..."
    $currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute $guiExe -Argument "--start-minimized" -WorkingDirectory (Split-Path -Parent $guiExe)
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $currentUser
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Highest
    $taskSettings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -MultipleInstances IgnoreNew
    Register-ScheduledTask `
        -TaskName $TaskName `
        -Action $action `
        -Trigger $trigger `
        -Principal $taskPrincipal `
        -Settings $taskSettings `
        -Description "Start Kestrel GUI when the user logs on" `
        -Force | Out-Null

    if (-not $NoStartGui) {
        Write-Step "Starting Kestrel GUI..."
        try {
            Start-ScheduledTask -TaskName $TaskName -ErrorAction Stop
        } catch {
            # On some systems the Task Scheduler cmdlet cannot start a task
            # immediately; fall back to the executable itself.
            Start-Process -FilePath $guiExe -ArgumentList "--start-minimized" -WindowStyle Hidden
        }
        $guiStarted = $false
        $deadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $deadline) {
            if (Get-Process -Name "kestrel-gui" -ErrorAction SilentlyContinue) {
                $guiStarted = $true
                break
            }
            Start-Sleep -Milliseconds 250
        }
        if (-not $guiStarted) {
            Write-Warning "Kestrel GUI did not start immediately; it will start at the next logon."
        }
    }

    Write-Step "Kestrel installation completed successfully."
} catch {
    $exitCode = 1
    Write-Host ("ERROR: " + $_.Exception.Message)
    Write-Host ("ERROR: " + ($_ | Out-String))
} finally {
    try { Stop-Transcript | Out-Null } catch { }
    # Do not leave an install log in %TEMP%.
    try { Remove-Item -LiteralPath $logPath -Force -ErrorAction SilentlyContinue } catch { }
}
exit $exitCode
