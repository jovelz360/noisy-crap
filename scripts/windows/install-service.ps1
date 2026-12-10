<#
.SYNOPSIS
Registers or removes the Zero-Silhouette (`noisy-crap-daemon`) privileged Windows scheduled task
so NDIS/WLAN, D3D11 EM shielding, Bluetooth guard, and WinDivert/Wintun drivers run at logon.

.EXAMPLE
.\scripts\windows\install-service.ps1
.\scripts\windows\install-service.ps1 -Uninstall
#>
param(
    [string]$DaemonPath = "",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$TaskName = "NoisyCrapZeroSilhouetteDaemon"

if ($Uninstall) {
    Write-Host "Stopping and removing Scheduled Task '$TaskName'..."
    schtasks /End /TN $TaskName 2>$null | Out-Null
    schtasks /Delete /TN $TaskName /F
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to delete Scheduled Task '$TaskName'."
    }
    Write-Host "Removed '$TaskName'."
    exit 0
}

if (-not $DaemonPath) {
    $repoCandidate = Join-Path (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path "target\release\noisy-crap-daemon.exe"
    $localAppCandidate = Join-Path $env:LOCALAPPDATA "Noisy Crap\noisy-crap-daemon.exe"
    if (Test-Path $repoCandidate) {
        $DaemonPath = $repoCandidate
    } elseif (Test-Path $localAppCandidate) {
        $DaemonPath = $localAppCandidate
    } else {
        throw "Could not locate noisy-crap-daemon.exe. Pass -DaemonPath explicitly."
    }
}

$ResolvedDaemon = (Resolve-Path $DaemonPath).Path
Write-Host "Registering elevated logon Scheduled Task '$TaskName' -> $ResolvedDaemon"

$Action = New-ScheduledTaskAction -Execute $ResolvedDaemon
$Trigger = New-ScheduledTaskTrigger -AtLogOn
$Principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Principal $Principal `
    -Settings $Settings `
    -Description "Zero-Silhouette (Noisy Crap) background EM, RF, and traffic morphing daemon." `
    -Force | Out-Null

Write-Host "Scheduled Task '$TaskName' registered. Run 'Start-ScheduledTask -TaskName $TaskName' in an elevated PowerShell prompt to start immediately."
