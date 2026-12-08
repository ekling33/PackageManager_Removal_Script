<#
.SYNOPSIS
    Backs up a RabbitMQ server on Windows.

.DESCRIPTION
    Two kinds of backup:

      Definitions (default, safe while running)
        Exports users, vhosts, permissions, exchanges, queues, bindings,
        policies and parameters to JSON. Uses `rabbitmqctl export_definitions`
        and falls back to the management HTTP API (/api/definitions).
        This does NOT include the messages sitting in queues.

      Full (-Mode Full)
        Does the definitions export, then STOPS the RabbitMQ service, copies the
        node's data directory (which holds persistent messages), and starts the
        service again. Expect a short outage while the copy runs.

    Each run writes a timestamped .zip to -BackupRoot, and backups older than
    -RetentionDays are deleted.

.EXAMPLE
    .\Backup-RabbitMQ.ps1
    Definitions-only backup to C:\Backups\RabbitMQ.

.EXAMPLE
    .\Backup-RabbitMQ.ps1 -Mode Full -BackupRoot D:\Backups\RabbitMQ -RetentionDays 30

.EXAMPLE
    $cred = Get-Credential
    .\Backup-RabbitMQ.ps1 -ManagementUrl http://rabbit01:15672 -Credential $cred
    Uses the management API with those credentials if rabbitmqctl isn't usable.

.NOTES
    Run from an elevated PowerShell prompt (needed to stop/start the service in
    Full mode). Works with Windows PowerShell 5.1 and PowerShell 7+.
#>
[CmdletBinding()]
param(
    [ValidateSet('Definitions', 'Full')]
    [string]$Mode = 'Definitions',

    [string]$BackupRoot = 'C:\Backups\RabbitMQ',

    [int]$RetentionDays = 14,

    # Folder containing rabbitmqctl.bat. Auto-detected if left empty.
    [string]$RabbitSbin = '',

    # Windows service name of the RabbitMQ node.
    [string]$ServiceName = 'RabbitMQ',

    # Node data directory (Full mode). Auto-detected if left empty.
    [string]$DataDir = '',

    # Management API fallback for the definitions export.
    [string]$ManagementUrl = 'http://localhost:15672',

    [System.Management.Automation.PSCredential]$Credential
)

$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------
$timestamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
$hostName   = $env:COMPUTERNAME
$workDir    = Join-Path $BackupRoot "rabbitmq-$hostName-$timestamp"
$zipPath    = "$workDir.zip"
$logPath    = Join-Path $BackupRoot 'backup.log'

New-Item -ItemType Directory -Path $workDir -Force | Out-Null

function Write-Log {
    param([string]$Message, [ValidateSet('INFO', 'WARN', 'ERROR')][string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Add-Content -Path $logPath -Value $line
    switch ($Level) {
        'WARN'  { Write-Warning $Message }
        'ERROR' { Write-Host $line -ForegroundColor Red }
        default { Write-Host $line }
    }
}

function Find-RabbitSbin {
    if ($RabbitSbin -and (Test-Path (Join-Path $RabbitSbin 'rabbitmqctl.bat'))) { return $RabbitSbin }

    $onPath = Get-Command rabbitmqctl.bat -ErrorAction SilentlyContinue
    if ($onPath) { return Split-Path $onPath.Source }

    $roots = @("$env:ProgramFiles\RabbitMQ Server", "${env:ProgramFiles(x86)}\RabbitMQ Server") |
        Where-Object { $_ -and (Test-Path $_) }
    foreach ($root in $roots) {
        $hit = Get-ChildItem -Path $root -Directory -Filter 'rabbitmq_server-*' |
            Sort-Object Name -Descending | Select-Object -First 1
        if ($hit -and (Test-Path (Join-Path $hit.FullName 'sbin\rabbitmqctl.bat'))) {
            return (Join-Path $hit.FullName 'sbin')
        }
    }
    return $null
}

function Invoke-RabbitCtl {
    param([string[]]$Arguments)
    $ctl = Join-Path $script:Sbin 'rabbitmqctl.bat'
    $out = & $ctl @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "rabbitmqctl $($Arguments -join ' ') failed: $out" }
    return $out
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
$serviceStopped = $false
$failed = $false

try {
    Write-Log "Starting RabbitMQ $Mode backup on $hostName -> $zipPath"
    $script:Sbin = Find-RabbitSbin
    if ($script:Sbin) { Write-Log "Using rabbitmqctl from $script:Sbin" }
    else { Write-Log 'rabbitmqctl.bat not found; will use the management API only.' 'WARN' }

    # --- 1. Definitions --------------------------------------------------
    $defsFile = Join-Path $workDir 'definitions.json'
    $exported = $false

    if ($script:Sbin) {
        try {
            Invoke-RabbitCtl @('export_definitions', $defsFile) | Out-Null
            $exported = Test-Path $defsFile
            if ($exported) { Write-Log 'Definitions exported with rabbitmqctl.' }
        } catch {
            Write-Log "rabbitmqctl export failed: $($_.Exception.Message)" 'WARN'
        }
    }

    if (-not $exported) {
        Write-Log "Exporting definitions via management API at $ManagementUrl"
        $params = @{ Uri = "$($ManagementUrl.TrimEnd('/'))/api/definitions"; OutFile = $defsFile; UseBasicParsing = $true }
        if ($Credential) {
            $pair  = '{0}:{1}' -f $Credential.UserName, $Credential.GetNetworkCredential().Password
            $basic = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))
            $params.Headers = @{ Authorization = "Basic $basic" }
        }
        Invoke-WebRequest @params | Out-Null
        Write-Log 'Definitions exported via management API.'
    }

    # Extra context that helps when restoring
    if ($script:Sbin) {
        try { Invoke-RabbitCtl @('status') | Out-File (Join-Path $workDir 'status.txt') } catch { }
        try {
            Invoke-RabbitCtl @('list_queues', '-q', '--formatter', 'json', 'name', 'messages', 'durable') |
                Out-File (Join-Path $workDir 'queues.json')
        } catch { }
    }

    # --- 2. Data directory (Full mode) -----------------------------------
    if ($Mode -eq 'Full') {
        if (-not $DataDir) {
            if (-not $script:Sbin) { throw 'Cannot auto-detect the data directory without rabbitmqctl. Pass -DataDir.' }
            $raw = Invoke-RabbitCtl @('eval', 'rabbit_mnesia:dir().') | Out-String
            $DataDir = ($raw.Trim().Trim('"')) -replace '/', '\'
        }
        if (-not (Test-Path $DataDir)) { throw "Data directory not found: $DataDir" }
        Write-Log "Data directory: $DataDir"

        $svc = Get-Service -Name $ServiceName -ErrorAction Stop
        if ($svc.Status -eq 'Running') {
            Write-Log "Stopping service '$ServiceName'..."
            Stop-Service -Name $ServiceName -Force
            $svc.WaitForStatus('Stopped', [TimeSpan]::FromMinutes(3))
            $serviceStopped = $true
            Start-Sleep -Seconds 5   # let erl.exe release file handles
        }

        $dest = Join-Path $workDir 'data'
        Write-Log "Copying data directory to $dest"
        robocopy $DataDir $dest /E /COPY:DAT /R:2 /W:5 /NP /NFL /NDL /LOG+:"$logPath" | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "robocopy failed with exit code $LASTEXITCODE" }
        Write-Log 'Data directory copied.'
    }
}
catch {
    $failed = $true
    Write-Log "Backup FAILED: $($_.Exception.Message)" 'ERROR'
}
finally {
    if ($serviceStopped) {
        try {
            Write-Log "Starting service '$ServiceName'..."
            Start-Service -Name $ServiceName
            (Get-Service -Name $ServiceName).WaitForStatus('Running', [TimeSpan]::FromMinutes(3))
            Write-Log 'Service is running again.'
        } catch {
            $failed = $true
            Write-Log "COULD NOT RESTART '$ServiceName': $($_.Exception.Message)" 'ERROR'
        }
    }
}

# ---------------------------------------------------------------------------
# Package, prune, exit
# ---------------------------------------------------------------------------
if (-not $failed) {
    try {
        Compress-Archive -Path (Join-Path $workDir '*') -DestinationPath $zipPath -CompressionLevel Optimal -Force
        Remove-Item $workDir -Recurse -Force
        $sizeMb = [math]::Round((Get-Item $zipPath).Length / 1MB, 2)
        Write-Log "Backup complete: $zipPath ($sizeMb MB)"
    } catch {
        $failed = $true
        Write-Log "Compression failed: $($_.Exception.Message). Raw files left in $workDir" 'ERROR'
    }
}

if (-not $failed -and $RetentionDays -gt 0) {
    $cutoff = (Get-Date).AddDays(-$RetentionDays)
    Get-ChildItem -Path $BackupRoot -Filter "rabbitmq-$hostName-*.zip" |
        Where-Object { $_.LastWriteTime -lt $cutoff } |
        ForEach-Object {
            Remove-Item $_.FullName -Force
            Write-Log "Removed old backup $($_.Name)"
        }
}

if ($failed) { exit 1 } else { exit 0 }
