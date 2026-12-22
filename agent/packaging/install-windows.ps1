<#
  Installs the WikPoint agent for the current Windows user and starts it at every logon.

  Usage (PowerShell, from the agent folder):
    .\packaging\install-windows.ps1 -Server https://10.91.132.183:8443 -Code ABCD-EFGH-JKLM -CaFingerprint 3D:2E:...
    .\packaging\install-windows.ps1 -Uninstall
#>
param(
    [string]$Server,
    [string]$Code,
    [string]$CaFile,
    [string]$CaFingerprint,
    [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$TaskName = "WikPoint Agent"
$AgentDir = Split-Path -Parent $PSScriptRoot

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Push-Location $AgentDir; try { python -m wikpoint_agent unenroll } finally { Pop-Location }
    Write-Host "WikPoint agent removed."
    exit 0
}

if (-not $Server -or -not $Code) { throw "Pass -Server and -Code (from the console's 'Enroll a device')." }
$python = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
if (-not $python) { throw "Python 3.10+ is required: https://www.python.org/downloads/windows/" }

# Enrollment shows the disclosure and asks the user to agree.
$enrollArgs = @("-m", "wikpoint_agent", "enroll", "--server", $Server, "--code", $Code)
if ($CaFile) { $enrollArgs += @("--ca-file", (Resolve-Path $CaFile).Path) }
if ($CaFingerprint) { $enrollArgs += @("--ca-fingerprint", $CaFingerprint) }
Push-Location $AgentDir
try { & (Get-Command python.exe).Source @enrollArgs; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE } }
finally { Pop-Location }

$action   = New-ScheduledTaskAction -Execute $python -Argument "-m wikpoint_agent run" -WorkingDirectory $AgentDir
$trigger  = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
              -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Description "Reports this PC's security settings to the WikPoint console." -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName
Write-Host "Installed. The agent is running and will start at every logon."
Write-Host "Log: $env:LOCALAPPDATA\WikPoint\agent.log"
