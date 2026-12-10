#requires -Version 5.1
<#
.SYNOPSIS
Inventory Windows server health over PowerShell remoting; no automatic remediation.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$ClusterName,
    [datetime]$StartDate=[datetime]::MinValue,
    [datetime]$StorageMigrationDate=[datetime]::MinValue,
    [ValidateRange(1,1000000)][int]$StorageCritical24h=100,
    [string]$SearchBase,
    [ValidateRange(1,3650)][int]$Days=365,
    [ValidateRange(1,3650)][int]$StaleDays=60,
    [string]$OutputPath=(Join-Path $PWD ('HealthAudit-'+(Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [ValidateRange(1,3650)][int]$RetentionDays=365,
    [switch]$ScanHealth
)
$ErrorActionPreference='Stop'
if ($StartDate -gt (Get-Date) -or $StorageMigrationDate -gt (Get-Date)) { throw 'Dates cannot be in the future.' }
Write-Host 'Windows Server Health Audit v0.4'
if ($ClusterName) {
    if ($ComputerName -or $SearchBase) { throw 'Use ClusterName alone, without ComputerName or SearchBase.' }
    Import-Module FailoverClusters
    $ComputerName=@(Get-ClusterNode -Cluster $ClusterName -ErrorAction Stop | Select-Object -ExpandProperty Name)
    if (-not $ComputerName.Count) { throw 'No cluster nodes found.' }
}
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
    param($days,$stale,$scan,$patchCode,$eventCode,$retention,$storageThreshold,$eventStart,$migrationDate)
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
        ComponentStoreStatus='Unknown'; OSHealth='Unknown'; PatchHealth='Unknown'; StorageHealth='Unknown'; RetentionHealth='Unknown'
        StorageEventsTotal=$null; StorageEvents24h=$null; StorageEvents7d=$null; StorageEvents30d=$null
        StorageFirstEvent=$null; StorageLastEvent=$null; StorageDevices=''; StorageCoverageDays=$null
        UnexpectedRestartEvents=$null
        EventWindowStart=$null; EventWindowEnd=$null; StorageCoverageStart=$null
        StorageMigrationDate=$null; StorageBeforeMigration=$null; StorageAfterMigration=$null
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
            $h.PatchAgeDays=[int]([math]::Max(0,((Get-Date).Date-([datetime]$q.InstalledOn).Date).Days))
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
        $now=Get-Date
        $h.EventWindowStart=if ($eventStart -ne [datetime]::MinValue) { $eventStart } else { $now.AddDays(-$days) }
        $h.EventWindowEnd=$now
        $e=@(& ([scriptblock]::Create($eventCode)) -Days $days -StartDate $h.EventWindowStart | Where-Object TimeCreated -le $now)
        $h.EventCount=$e.Count
        if ($null -ne $h.SystemLogOldest) {
            $h.StorageCoverageStart=if ($h.SystemLogOldest -gt $h.EventWindowStart) { $h.SystemLogOldest } else { $h.EventWindowStart }
        }
        $storage=@($e | Where-Object {
            $_.Provider -match 'disk|ntfs|stor|volmgr|partmgr|iastor|vhd|nvme' -and
            ($_.Level -in 1,2,3 -or ($_.Provider -eq 'disk' -and $_.ID -in 7,11,51,153,157))
        } | Sort-Object TimeCreated)
        $h.StorageEventsTotal=$storage.Count
        $h.StorageEvents24h=@($storage | Where-Object TimeCreated -ge $now.AddHours(-24)).Count
        $h.StorageEvents7d=@($storage | Where-Object TimeCreated -ge $now.AddDays(-7)).Count
        $h.StorageEvents30d=@($storage | Where-Object TimeCreated -ge $now.AddDays(-30)).Count
        if ($null -ne $h.StorageCoverageStart) { $h.StorageCoverageDays=[math]::Max(0,[math]::Floor(($now-$h.StorageCoverageStart).TotalDays)) }
        if ($migrationDate -ne [datetime]::MinValue) {
            $h.StorageMigrationDate=$migrationDate
            if ($null -ne $h.StorageCoverageStart -and $h.StorageCoverageStart -lt $migrationDate) {
                $h.StorageBeforeMigration=@($storage | Where-Object TimeCreated -lt $migrationDate).Count
            }
            if ($null -ne $h.StorageCoverageStart -and $now -ge $migrationDate) {
                $h.StorageAfterMigration=@($storage | Where-Object TimeCreated -ge $migrationDate).Count
            }
        }
        $h.UnexpectedRestartEvents=@($e | Where-Object { ($_.ID -eq 41 -and $_.Provider -match 'Kernel-Power') -or ($_.ID -eq 6008 -and $_.Provider -eq 'EventLog') }).Count
        if ($storage.Count) {
            $h.StorageFirstEvent=$storage[0].TimeCreated
            $h.StorageLastEvent=$storage[-1].TimeCreated
            $devices=foreach ($item in $storage) {
                foreach ($match in [regex]::Matches([string]$item.Message,'(?i)\\Device\\(?:Harddisk\d+(?:\\DR\d+)?|RaidPort\d+|HarddiskVolume\d+)|\bDisk\s+\d+\b|\\\\\?\\Volume\{[0-9a-f-]+\}')) { $match.Value }
            }
            $h.StorageDevices=(@($devices | Sort-Object -Unique) -join ';')
        }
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
    $osCritical=$false; $osWarning=$false
    $h.ComponentStoreStatus=if ($h.DismExitCode -eq 1009 -or $h.DismExitCode -eq -2147023887 -or $h.DismOutput -match '(?i)configuration registry database is corrupt|0x800703f1') {'Registry error'}
        elseif ($null -eq $h.DismExitCode -or $h.DismExitCode -ne 0) {'Unknown'}
        elseif ($h.DismOutput -match '(?i)no component store corruption detected') {'No corruption detected'}
        elseif ($h.DismOutput -match '(?i)component store (?:is not repairable|cannot be repaired)') {'Non-repairable'}
        elseif ($h.DismOutput -match '(?i)component store is repairable') {if ($scan) {'Repairable'} else {'Repairable flag - unverified'}}
        elseif ($h.DismOutput -match '(?i)component store corruption detected') {if ($scan) {'Corruption detected'} else {'Corruption flag - unverified'}}
        else {'Unknown'}
    if ($h.ComponentStoreStatus -in 'Registry error','Non-repairable','Repairable','Corruption detected') {
        $critical+='DISM reports corruption or registry failure'; $osCritical=$true
    } elseif ($h.ComponentStoreStatus -like '*unverified') {
        $warning+='Recorded component store corruption flag; confirm with ScanHealth'; $osWarning=$true
    } elseif ($h.ComponentStoreStatus -eq 'Unknown') { $unknown+='Component store state unknown' }
    if ($h.CorruptionErrorCount -gt 0) {
        if ($h.PatchStale -eq $true -or $h.LatestInstallResult -in 3,4,5) {
            $critical+='Corruption-related update failures; investigate current servicing health'; $osCritical=$true
        } else { $warning+='Historical corruption-related update failures; verify resolution'; $osWarning=$true }
    }
    if ($h.PatchStale -eq $true) { $warning+='Hotfix age exceeds threshold' }
    if ($h.PendingReboot -eq $true) { $warning+='Pending reboot indicator' }
    if ($h.RetentionWarning -eq $true) { $warning+='Observed event history shorter than target' }
    if ($h.PatchFailureCount -gt 0) { $warning+='Recorded update failures' }
    if ($null -ne $h.DismExitCode -and $h.DismExitCode -ne 0 -and -not $critical.Count) { $warning+='DISM returned nonzero exit code' }
    if ($null -eq $h.LastHotfixDate -or $null -eq $h.DismExitCode -or $null -eq $h.PatchFailureCount -or $errs.Count) { $unknown+='Incomplete collection or missing evidence' }
    $h.OSHealth=if ($osCritical) {'Critical'} elseif ($h.ComponentStoreStatus -eq 'Unknown') {'Unknown'} elseif ($osWarning) {'Warning'} elseif ($h.ComponentStoreStatus -eq 'No corruption detected') {'No Issues Detected'} else {'Unknown'}
    $h.PatchHealth=if ($null -eq $h.PatchFailureCount -or $null -eq $h.PatchStale) {'Unknown'} elseif ($h.CorruptionErrorCount -gt 0 -and ($h.PatchStale -or $h.LatestInstallResult -in 3,4,5)) {'Critical'} elseif ($h.PatchStale -or $h.PatchFailureCount -gt 0 -or $h.PendingReboot) {'Warning'} else {'No Issues Detected'}
    $h.RetentionHealth=if ($h.RetentionWarning -eq $true) {'Warning'} elseif ($h.RetentionWarning -eq $false) {'No Issues Detected'} else {'Unknown'}
    $h.StorageHealth=if ($null -eq $h.StorageEventsTotal) {'Unknown'} elseif ($h.StorageEvents24h -ge $storageThreshold) {'Critical'} elseif ($h.StorageEvents30d -gt 0) {'Warning'} elseif ($null -eq $h.StorageCoverageDays -or $h.StorageCoverageDays -lt 30) {'Unknown'} else {'No Issues Detected'}
    if ($h.StorageHealth -eq 'Critical') { $critical+='Recent storage event count exceeds triage threshold' }
    elseif ($h.StorageHealth -eq 'Warning') { $warning+='Storage warning/error events in last 30 days' }
    elseif ($h.StorageHealth -eq 'Unknown') { $unknown+='Insufficient storage event evidence' }
    if ($h.PatchHealth -eq 'Unknown' -or $h.RetentionHealth -eq 'Unknown') { $unknown+='Incomplete patch or retention evidence' }
    $h.DeepScanRecommended=(-not $scan -and ($osCritical -or $osWarning -or $h.PatchStale -eq $true -or $h.PatchFailureCount -gt 0 -or ($null -ne $h.DismExitCode -and $h.DismExitCode -ne 0)))
    $h.HealthStatus=if ($critical.Count) {'Critical'} elseif ($unknown.Count) {'Unknown'} elseif ($warning.Count) {'Warning'} else {'No Issues Detected'}
    $h.HealthReasons=(($critical+$warning+$unknown) -join '; ')
    $actions=@()
    if ($osCritical) { $actions+='Prioritize OS servicing investigation; preserve logs and verify backup' }
    if ($h.StorageHealth -in 'Critical','Warning') { $actions+='Review storage event timestamps and devices with storage team; verify incident resolution' }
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
        $r=Invoke-Command -ComputerName $target -ScriptBlock $remote -ArgumentList $Days,$StaleDays,([bool]$ScanHealth),$patchCode,$eventCode,$RetentionDays,$StorageCritical24h,$StartDate,$StorageMigrationDate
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
$columns='ComputerName','Target','CollectedAt','Status','OS','Build','Manufacturer','Model','LastBoot','FreeGB','LastHotfix','LastHotfixDate','PatchAgeDays','PatchStale','PendingReboot','CcmExecStatus','SystemLogOldest','UpdateHistoryOldest','ComponentsLastWrite','ComponentsBytes','DismMode','DismExitCode','DismOutput','PatchFailureCount','EventCount','CollectionErrors','HealthStatus','HealthReasons','RecommendedAction','DeepScanRecommended','UptimeDays','FirstPatchFailure','LastPatchFailure','ConsecutiveFailures','CorruptionErrorCount','CorruptionErrorCodes','LatestInstallResult','SystemLogMaxMB','SystemLogMode','SystemLogDays','ApplicationLogMaxMB','ApplicationLogMode','ApplicationLogDays','ApplicationLogOldest','RetentionWarning','ComponentStoreStatus','OSHealth','PatchHealth','StorageHealth','RetentionHealth','StorageEventsTotal','StorageEvents24h','StorageEvents7d','StorageEvents30d','StorageFirstEvent','StorageLastEvent','StorageDevices','StorageCoverageDays','UnexpectedRestartEvents','EventWindowStart','EventWindowEnd','StorageCoverageStart','StorageMigrationDate','StorageBeforeMigration','StorageAfterMigration'
function Export-Report($items,$name,$fields) {
    $path=Join-Path $OutputPath $name
    if ($items.Count) { $items | Select-Object $fields | Export-Csv $path -NoTypeInformation -Encoding UTF8 }
    else { ($fields -join ',') | Set-Content $path -Encoding UTF8 }
}
Export-Report $health 'ServerHealth.csv' $columns
Export-Report $patches 'PatchFailures.csv' @('ComputerName','Date','Title','ResultCode','HResult','ClientApplicationID')
Export-Report $events 'SystemEvents.csv' @('ComputerName','TimeCreated','ID','Provider','Level','RecordId','Message')
Export-Report $errors 'CollectionErrors.csv' @('ComputerName','Check','Error')
Export-Report @($health | Where-Object HealthStatus -eq 'Critical') 'CriticalServers.csv' $columns
Export-Report @($health | Where-Object DeepScanRecommended -eq $true) 'DeepScanCandidates.csv' $columns
$summary=@($health | Select-Object ComputerName,Target,HealthStatus,OSHealth,PatchHealth,StorageHealth,RetentionHealth,ComponentStoreStatus,PatchAgeDays,CorruptionErrorCount,StorageEvents24h,StorageEvents7d,StorageEvents30d,PendingReboot,SystemLogDays,ApplicationLogDays,HealthReasons,RecommendedAction)
Export-Report $summary 'ManagementSummary.csv' @('ComputerName','Target','HealthStatus','OSHealth','PatchHealth','StorageHealth','RetentionHealth','ComponentStoreStatus','PatchAgeDays','CorruptionErrorCount','StorageEvents24h','StorageEvents7d','StorageEvents30d','PendingReboot','SystemLogDays','ApplicationLogDays','HealthReasons','RecommendedAction')
$storageFields=@('ComputerName','Target','StorageHealth','StorageEventsTotal','StorageEvents24h','StorageEvents7d','StorageEvents30d','StorageFirstEvent','StorageLastEvent','StorageDevices','StorageCoverageDays','UnexpectedRestartEvents','EventWindowStart','EventWindowEnd','StorageCoverageStart','StorageMigrationDate','StorageBeforeMigration','StorageAfterMigration')
Export-Report $health 'StorageHealth.csv' $storageFields
$eventSummary=@($events | Group-Object ComputerName,Provider,ID,Level | ForEach-Object {
    $g=$_.Group | Sort-Object TimeCreated
    [pscustomobject]@{ComputerName=$g[0].ComputerName; Provider=$g[0].Provider; ID=$g[0].ID; Level=$g[0].Level; Count=$_.Count; FirstEvent=$g[0].TimeCreated; LastEvent=$g[-1].TimeCreated}
})
Export-Report $eventSummary 'EventSummary.csv' @('ComputerName','Provider','ID','Level','Count','FirstEvent','LastEvent')
$errorSummary=@($patches | Group-Object HResult | ForEach-Object {
    [pscustomobject]@{HResult=$_.Name; Count=$_.Count; ServerCount=@($_.Group | Select-Object -ExpandProperty ComputerName -Unique).Count; Servers=(@($_.Group | Select-Object -ExpandProperty ComputerName -Unique) -join ';')}
})
Export-Report $errorSummary 'PatchErrorSummary.csv' @('HResult','Count','ServerCount','Servers')
# Monthly rows include zero counts only where a successful collection has observed coverage.
# All counts are from selected storage warning/error events, not all system events.
$storageEvents=@($events | Where-Object {
    $_.Provider -match 'disk|ntfs|stor|volmgr|partmgr|iastor|vhd|nvme' -and
    ($_.Level -in 1,2,3 -or ($_.Provider -eq 'disk' -and $_.ID -in 7,11,51,153,157))
})
$monthly=@(foreach ($hostRow in $health) {
    if ($null -eq $hostRow.StorageEventsTotal -or $null -eq $hostRow.StorageCoverageStart -or $null -eq $hostRow.EventWindowEnd) { continue }
    $begin=[datetime]$hostRow.StorageCoverageStart
    $end=[datetime]$hostRow.EventWindowEnd
    $month=$begin.Date.AddDays(1-$begin.Day)
    $hostEvents=@($storageEvents | Where-Object ComputerName -eq $hostRow.ComputerName)
    while ($month -le $end) {
        $next=$month.AddMonths(1)
        $from=if ($begin -gt $month) { $begin } else { $month }
        $to=if ($end -lt $next) { $end } else { $next }
        $group=@($hostEvents | Where-Object { $_.TimeCreated -ge $from -and $_.TimeCreated -lt $next -and $_.TimeCreated -le $end })
        [pscustomobject]@{
            ComputerName=$hostRow.ComputerName; Target=$hostRow.Target; Month=$month.ToString('yyyy-MM')
            CoverageStart=$from; CoverageEnd=$to; CoverageDays=[math]::Round(($to-$from).TotalDays,2)
            PartialMonth=($from -gt $month -or $to -lt $next)
            StorageEvents=$group.Count
            Disk51=@($group | Where-Object { $_.Provider -eq 'disk' -and $_.ID -eq 51 }).Count
            Disk153=@($group | Where-Object { $_.Provider -eq 'disk' -and $_.ID -eq 153 }).Count
            OtherStorageEvents=@($group | Where-Object { -not ($_.Provider -eq 'disk' -and $_.ID -in 51,153) }).Count
            MigrationPeriod=if ($StorageMigrationDate -eq [datetime]::MinValue) {'Not specified'} elseif ($to -le $StorageMigrationDate) {'Before'} elseif ($from -ge $StorageMigrationDate) {'After'} else {'Mixed'}
        }
        $month=$next
    }
})
Export-Report $monthly 'MonthlyStorageTrend.csv' @('ComputerName','Target','Month','CoverageStart','CoverageEnd','CoverageDays','PartialMonth','StorageEvents','Disk51','Disk153','OtherStorageEvents','MigrationPeriod')
$health | Group-Object HealthStatus | Select-Object Name,Count | Format-Table -AutoSize | Out-Host
$summary | Format-Table ComputerName,HealthStatus,OSHealth,StorageHealth,StorageEvents24h,PatchAgeDays -AutoSize | Out-Host
Write-Host "Reports: $OutputPath"
