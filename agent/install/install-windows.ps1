#Requires -RunAsAdministrator
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$Token,
    [switch]$EnforceBlocks
)
$ErrorActionPreference = "Stop"

$Dest = "$env:ProgramFiles\CassandraAgent"
$State = "$env:ProgramData\CassandraAgent"
$Src = Resolve-Path "$PSScriptRoot\..\.."
New-Item -ItemType Directory -Force -Path $Dest, $State | Out-Null

$Binary = Join-Path $Src "dist\cassandra-agent.exe"
if (Test-Path $Binary) {
    Copy-Item $Binary "$Dest\cassandra-agent.exe" -Force
    $Exe = "$Dest\cassandra-agent.exe"
    $Arguments = "--follow"
} else {
    Copy-Item "$Src\agent" "$Dest\agent" -Recurse -Force
    python -m venv "$Dest\venv"
    & "$Dest\venv\Scripts\pip.exe" install -q requests psutil
    $Exe = "$Dest\venv\Scripts\python.exe"
    $Arguments = "-m agent --follow"
}
if ($EnforceBlocks) { $Arguments += " --enforce-blocks" }
$Arguments += " --server $Server --token $Token"

[Environment]::SetEnvironmentVariable("PHANTOM_AGENT_STATE", $State, "Machine")
icacls $State /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" | Out-Null

$Action = New-ScheduledTaskAction -Execute $Exe -Argument $Arguments -WorkingDirectory $Dest
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName "CassandraAgent" -Action $Action -Trigger $Trigger -Settings $Settings -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName "CassandraAgent"
Write-Host "Cassandra agent установлен и запущен (задача CassandraAgent)."
