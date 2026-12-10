#requires -Version 5.1
<#
.SYNOPSIS
Inventory Windows server health over PowerShell remoting; no automatic remediation.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$SearchBase,
    [ValidateRange(1,3650)][int]$Days=365,
    [ValidateRange(1,3650)][int]$StaleDays=60,
    [string]$OutputPath=(Join-Path $PWD ('HealthAudit-'+(Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [ValidateRange(1,3650)][int]$RetentionDays=365,
    [switch]$ScanHealth
)
$ErrorActionPreference='Stop'
if (-not $ComputerName) {
    Import-Module ActiveDirectory
    $ad=@{Filter='Enabled -eq $true -and OperatingSystem -like "*Windows Server*"'; Properties='DNSHostName'}
    if ($SearchBase) { $ad.SearchBase=$SearchBase }
    $ComputerName=@(Get-ADComputer @ad | Where-Object DNSHostName | Select-Object -ExpandProperty DNSHostName)
}
$ComputerName=@($ComputerName | Sort-Object -Unique)
if (-not $ComputerName.Count) { throw 'No target servers found.' }
$patchCode=Get-Content (Join-Path $PSScriptRoot 'Get-WindowsPatchFailures.ps1') -Raw
$eventCode=Get-Content (Join-Path $PSScriptRoot 'Get-WindowsCorruptionEvents.ps1') -Raw
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$health=New-Object 'System.Collections.Generic.List[object]'
$patches=New-Object 'System.Collections.Generic.List[object]'
$events=New-Object 'System.Collections.Generic.List[object]'
$errors=New-Object 'System.Collections.Generic.List[object]'
$remote={
    param($days,$stale,$scan,$patchCode,$eventCode,$retention)
    $ErrorActionPreference='Stop'
    $h=[ordered]@{
        ComputerName=$env:COMPUTERNAME; Target=''; CollectedAt=Get-Date
        Status='Collected'; OS=$null; Build=$null; Manufacturer=$null; Model=$null
        LastBoot=$null; FreeGB=$null; LastHotfix=$null; LastHotfixDate=$null
        PatchAgeDays=$null; PatchStale=$null; PendingReboot=$null
        CcmExecStatus=$null; SystemLogOldest=$null; UpdateHistoryOldest=$null
        ComponentsLastWrite=$null; ComponentsBytes=$null
        DismMode=$null; DismExitCode=$null; DismOutput=$null
        PatchFailureCount=$null; EventCount=$null; CollectionErrors=$null
        HealthStatus='Unknown'; HealthReasons=''; RecommendedAction=''; DeepScanRecommended=$false
        UptimeDays=$null; FirstPatchFailure=$null; LastPatchFailure=$null; ConsecutiveFailures=$null
        CorruptionErrorCount=$null; CorruptionErrorCodes=''; LatestInstallResult=$null
        SystemLogMaxMB=$null; SystemLogMode=$null; SystemLogDays=$null
        ApplicationLogMaxMB=$null; ApplicationLogMode=$null; ApplicationLogDays=$null
        ApplicationLogOldest=$null; RetentionWarning=$null
    }
    $errs=New-Object 'System.Collections.Generic.List[object]'
    function RecordError($check,$message) {
        $errs.Add([pscustomobject]@{ComputerName=$env:COMPUTERNAME; Check=$check; Error=$message})
    }
    try {
        $os=Get-CimInstance Win32_OperatingSystem
        $cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $h.OS=$os.Caption; $h.Build="$($os.BuildNumber).$($cv.UBR)"; $h.LastBoot=$os.LastBootUpTime
        $h.UptimeDays=[math]::Floor(((Get-Date)-$h.LastBoot).TotalDays)
        $cs=Get-CimInstance Win32_ComputerSystem
        $h.Manufacturer=$cs.Manufacturer; $h.Model=$cs.Model
        $disk=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($os.SystemDrive)'"
        $h.FreeGB=[math]::Round($disk.FreeSpace/1GB,2)
    } catch { RecordError 'Inventory' $_.Exception.Message }
    try {
        $q=Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($q) {
            $h.LastHotfix=$q.HotFixID; $h.LastHotfixDate=$q.InstalledOn
            $h.PatchAgeDays=[int]((Get-Date)-$q.InstalledOn).TotalDays
            $h.PatchStale=$h.PatchAgeDays -ge $stale
        }
    } catch { RecordError 'Hotfix' $_.Exception.Message }
    try {
        $h.PendingReboot=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
            (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
            [bool](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
        $svc=Get-Service CcmExec -ErrorAction SilentlyContinue
        $h.CcmExecStatus=if ($svc) { [string]$svc.Status } else { 'Not found' }
    } catch { RecordError 'Reboot/SCCM' $_.Exception.Message }
    try {
        $h.SystemLogOldest=(Get-WinEvent -LogName System -Oldest -MaxEvents 1).TimeCreated
        $f=Get-Item "$env:windir\System32\config\COMPONENTS" -Force
        $h.ComponentsLastWrite=$f.LastWriteTime; $h.ComponentsBytes=$f.Length
    } catch { RecordError 'Log/Hive metadata' $_.Exception.Message }
    foreach ($logName in 'System','Application') {
        try {
            $log=Get-WinEvent -ListLog $logName
            $h["${logName}LogMaxMB"]=[math]::Round($log.MaximumSizeInBytes/1MB,2)
            $h["${logName}LogMode"]=[string]$log.LogMode
            $old=(Get-WinEvent -LogName $logName -Oldest -MaxEvents 1).TimeCreated
            $h["${logName}LogOldest"]=$old
            $h["${logName}LogDays"]=[math]::Floor(((Get-Date)-$old).TotalDays)
        } catch { RecordError "$logName log retention" $_.Exception.Message }
    }
    if ($null -ne $h.SystemLogDays -and $null -ne $h.ApplicationLogDays) {
        $h.RetentionWarning=($h.SystemLogDays -lt $retention -or $h.ApplicationLogDays -lt $retention)
    } elseif (($null -ne $h.SystemLogDays -and $h.SystemLogDays -lt $retention) -or
              ($null -ne $h.ApplicationLogDays -and $h.ApplicationLogDays -lt $retention)) {
        $h.RetentionWarning=$true
    }
    $p=@(); $e=@()
    try {
        $s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $n=$s.GetTotalHistoryCount()
        if ($n -gt 0) { $h.UpdateHistoryOldest=$s.QueryHistory($n-1,1).Item(0).Date }
        $history=@(& ([scriptblock]::Create($patchCode)) -Days $days -IncludeSuccess | Sort-Object Date -Descending)
        $p=@($history | Where-Object ResultCode -in 3,4,5)
        $h.PatchFailureCount=$p.Count
        $h.ConsecutiveFailures=0
        if ($history.Count) {
            $h.LatestInstallResult=$history[0].ResultCode
            foreach ($entry in $history) {
                if ($entry.ResultCode -eq 2) { break }
                $h.ConsecutiveFailures++
            }
        }
        if ($p.Count) {
            $h.FirstPatchFailure=$p[-1].Date
            $h.LastPatchFailure=$p[0].Date
        }
        $bad=@($p | Where-Object HResult -in '0x800703F1','0x80073712','0x80073701','0x800F0831')
        $h.CorruptionErrorCount=$bad.Count
        $h.CorruptionErrorCodes=(@($bad | Select-Object -ExpandProperty HResult -Unique) -join ';')
    } catch { RecordError 'Update history' $_.Exception.Message }
    try {
        $e=@(& ([scriptblock]::Create($eventCode)) -Days $days)
        $h.EventCount=$e.Count
    } catch { RecordError 'System events' $_.Exception.Message }
    try {
        $h.DismMode=if ($scan) {'ScanHealth'} else {'CheckHealth'}
        # Capture native stderr without terminating before reading the exit code.
        $oldPreference=$ErrorActionPreference
        $ErrorActionPreference='Continue'
        try {
        $output=& "$env:windir\System32\dism.exe" /Online /Cleanup-Image "/$($h.DismMode)" 2>&1
        $h.DismExitCode=$LASTEXITCODE
        $h.DismOutput=($output | Out-String).Trim()
        } finally { $ErrorActionPreference=$oldPreference }
    } catch { RecordError 'DISM' $_.Exception.Message }
    $critical=@(); $warning=@(); $unknown=@()
    if ($h.DismExitCode -eq 1009 -or $h.DismExitCode -eq -2147023887 -or
        $h.DismOutput -match '(?i)0x800703f1|configuration registry database is corrupt|component store is (repairable|not repairable)|component store corruption detected(?!\w)' -and
        $h.DismOutput -notmatch '(?i)no component store corruption detected') {
        $critical+='DISM reports corruption'
    }
    if ($h.CorruptionErrorCount -gt 0) {
        if ($h.PatchStale -eq $true -or $h.LatestInstallResult -in 3,4,5) {
            $critical+='Corruption-related update failures; investigate current servicing health'
        } else { $warning+='Historical corruption-related update failures; verify resolution' }
    }
    if ($h.PatchStale -eq $true) { $warning+='Hotfix age exceeds threshold' }
    if ($h.PendingReboot -eq $true) { $warning+='Pending reboot indicator' }
    if ($h.RetentionWarning -eq $true) { $warning+='Observed event history shorter than target' }
    if ($h.PatchFailureCount -gt 0) { $warning+='Recorded update failures' }
    if ($null -ne $h.DismExitCode -and $h.DismExitCode -ne 0 -and -not $critical.Count) { $warning+='DISM returned nonzero exit code' }
    if ($null -eq $h.LastHotfixDate -or $null -eq $h.DismExitCode -or $null -eq $h.PatchFailureCount -or $errs.Count) { $unknown+='Incomplete collection or missing evidence' }
    $h.DeepScanRecommended=(-not $scan -and ($critical.Count -gt 0 -or $h.PatchStale -eq $true -or $h.PatchFailureCount -gt 0 -or ($null -ne $h.DismExitCode -and $h.DismExitCode -ne 0)))
    $h.HealthStatus=if ($critical.Count) {'Critical'} elseif ($unknown.Count) {'Unknown'} elseif ($warning.Count) {'Warning'} else {'No Issues Detected'}
    $h.HealthReasons=(($critical+$warning+$unknown) -join '; ')
    $actions=@()
    if ($critical.Count) { $actions+='Prioritize OS servicing investigation; preserve logs and verify backup' }
    if ($h.DeepScanRecommended) { $actions+='Schedule targeted ScanHealth' }
    if ($h.PatchStale -eq $true) { $actions+='Compare against SCCM compliance' }
    if ($h.PendingReboot -eq $true) { $actions+='Review reboot requirement in approved window' }
    if ($h.RetentionWarning -eq $true) { $actions+='Review logging policy and centralized retention' }
    if ($unknown.Count) { $actions+='Resolve missing collection evidence' }
    if ($h.PatchFailureCount -gt 0) { $actions+='Review update failure dates and HRESULTs' }
    if (-not $actions.Count) { $actions+='Continue routine monitoring' }
    $h.RecommendedAction=($actions -join '; ')
    $h.CollectionErrors=$errs.Count
    if ($errs.Count) { $h.Status='Partial' }
    [pscustomobject]@{Health=[pscustomobject]$h; Patches=$p; Events=$e; Errors=@($errs.ToArray())}
}
foreach ($target in $ComputerName) {
    Write-Host "Auditing $target"
    try {
        $r=Invoke-Command -ComputerName $target -ScriptBlock $remote -ArgumentList $Days,$StaleDays,([bool]$ScanHealth),$patchCode,$eventCode,$RetentionDays
        $r.Health.Target=$target
        $health.Add($r.Health)
        foreach ($p in $r.Patches) { $patches.Add($p) }
        foreach ($e in $r.Events) { $events.Add($e) }
        foreach ($err in $r.Errors) { $errors.Add($err) }
    } catch {
        $health.Add([pscustomobject]@{ComputerName=$target; Target=$target; CollectedAt=Get-Date; Status='Connection/collection failed'; HealthStatus='Unknown'; HealthReasons='Remote collection failed'; RecommendedAction='Verify WinRM and permissions'})
        $errors.Add([pscustomobject]@{ComputerName=$target; Check='Remoting'; Error=$_.Exception.Message})
    }
}
# Normalize columns even if first target fails.
$columns='ComputerName','Target','CollectedAt','Status','OS','Build','Manufacturer','Model','LastBoot','FreeGB','LastHotfix','LastHotfixDate','PatchAgeDays','PatchStale','PendingReboot','CcmExecStatus','SystemLogOldest','UpdateHistoryOldest','ComponentsLastWrite','ComponentsBytes','DismMode','DismExitCode','DismOutput','PatchFailureCount','EventCount','CollectionErrors','HealthStatus','HealthReasons','RecommendedAction','DeepScanRecommended','UptimeDays','FirstPatchFailure','LastPatchFailure','ConsecutiveFailures','CorruptionErrorCount','CorruptionErrorCodes','LatestInstallResult','SystemLogMaxMB','SystemLogMode','SystemLogDays','ApplicationLogMaxMB','ApplicationLogMode','ApplicationLogDays','ApplicationLogOldest','RetentionWarning'
function Export-Report($items,$name,$fields) {
    $path=Join-Path $OutputPath $name
    if ($items.Count) { $items | Select-Object $fields | Export-Csv $path -NoTypeInformation -Encoding UTF8 }
    else { ($fields -join ',') | Set-Content $path -Encoding UTF8 }
}
Export-Report $health 'ServerHealth.csv' $columns
Export-Report $patches 'PatchFailures.csv' @('ComputerName','Date','Title','ResultCode','HResult','ClientApplicationID')
Export-Report $events 'SystemEvents.csv' @('ComputerName','TimeCreated','ID','Provider','Message')
Export-Report $errors 'CollectionErrors.csv' @('ComputerName','Check','Error')
Export-Report @($health | Where-Object HealthStatus -eq 'Critical') 'CriticalServers.csv' $columns
Export-Report @($health | Where-Object DeepScanRecommended -eq $true) 'DeepScanCandidates.csv' $columns
$summary=@($health | Select-Object ComputerName,Target,HealthStatus,PatchAgeDays,CorruptionErrorCount,PendingReboot,SystemLogDays,ApplicationLogDays,HealthReasons,RecommendedAction)
Export-Report $summary 'ManagementSummary.csv' @('ComputerName','Target','HealthStatus','PatchAgeDays','CorruptionErrorCount','PendingReboot','SystemLogDays','ApplicationLogDays','HealthReasons','RecommendedAction')
$health | Group-Object HealthStatus | Select-Object Name,Count | Format-Table -AutoSize | Out-Host
$summary | Format-Table ComputerName,HealthStatus,PatchAgeDays,CorruptionErrorCount -AutoSize | Out-Host
Write-Host "Reports: $OutputPath"
