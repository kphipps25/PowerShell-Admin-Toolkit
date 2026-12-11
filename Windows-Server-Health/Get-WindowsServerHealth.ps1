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
    [switch]$ScanHealth,
    [switch]$Standard,
    [switch]$Deep,
    [switch]$Comprehensive,
    [ValidateRange(100,100000)][int]$LogTailLines=10000
)
$auditClock=[Diagnostics.Stopwatch]::StartNew()
$ErrorActionPreference='Stop'
if ($StartDate -gt (Get-Date) -or $StorageMigrationDate -gt (Get-Date)) { throw 'Dates cannot be in the future.' }
if (@(@($Standard,$Deep,$Comprehensive) | Where-Object { $_.IsPresent }).Count -gt 1) { throw 'Choose only one diagnostic level.' }
if ($Standard -and $ScanHealth) { throw 'Use Deep or ScanHealth without Standard.' }
$mode=if ($Comprehensive) {'Comprehensive'} elseif ($Deep) {'Deep'} elseif ($ScanHealth) {'LegacyScanHealth'} else {'Standard'}
$runScan=($Deep -or $Comprehensive -or $ScanHealth)
Write-Host "Windows Server Health Audit v0.6.1 - $mode"
if ($Comprehensive) { Write-Warning 'Comprehensive runs SFC verification, CHKDSK read-only, WMI verification and driver enumeration sequentially. Use an approved low-activity window.' }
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
$diagnostics=New-Object 'System.Collections.Generic.List[object]'
$evidence=New-Object 'System.Collections.Generic.List[object]'
$errors=New-Object 'System.Collections.Generic.List[object]'
$allTimings=New-Object 'System.Collections.Generic.List[object]'
$allFiles=New-Object 'System.Collections.Generic.List[object]'
$remote={
    param($days,$stale,$scan,$patchCode,$eventCode,$retention,$storageThreshold,$eventStart,$migrationDate,$mode,$tailLines)
    $ErrorActionPreference='Stop'
    $hostClock=[Diagnostics.Stopwatch]::StartNew()
    $timings=New-Object 'System.Collections.Generic.List[object]'
    $filesFound=New-Object 'System.Collections.Generic.List[object]'
    function StartStep($name) {
        Write-Host ('[{0}] {1}: {2} - starting' -f (Get-Date -Format HH:mm:ss),$env:COMPUTERNAME,$name)
        [Diagnostics.Stopwatch]::StartNew()
    }
    function EndStep($name,$clock) {
        $clock.Stop()
        $seconds=[math]::Round($clock.Elapsed.TotalSeconds,2)
        $timings.Add([pscustomobject]@{ComputerName=$env:COMPUTERNAME; Check=$name; ElapsedSeconds=$seconds})
        Write-Host ('[{0}] {1}: {2} - finished ({3}s)' -f (Get-Date -Format HH:mm:ss),$env:COMPUTERNAME,$name,$seconds)
    }
    $h=[ordered]@{
        ComputerName=$env:COMPUTERNAME; Target=''; CollectedAt=Get-Date
        DiagnosticLevel=$mode; OverallHealth='Unknown'; DiagnosticStatus='Incomplete'; ElapsedSeconds=$null; SfcEvidenceStatus='Not run'; AffectedFileCount=$null; AffectedDriverCount=$null; DriverIntegrityStatus='Not assessed'; ServicingLogMatches=0; RegistryEventCount=$null; SfcStatus='Not run'; ChkdskStatus='Not run'; WmiStatus='Not run'; DriverStatus='Not run'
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
    $step=StartStep 'Inventory and patch history'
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
    EndStep 'Inventory and patch history' $step
    $step=StartStep 'Storage and system events'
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
    EndStep 'Storage and system events' $step
    $step=StartStep 'DISM component store check'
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
    EndStep 'DISM component store check' $step
    $diag=New-Object 'System.Collections.Generic.List[object]'
    $matchesFound=New-Object 'System.Collections.Generic.List[object]'
    function AddDiagnostic($name,$status,$code,$detail) {
        $diag.Add([pscustomobject]@{ComputerName=$env:COMPUTERNAME; Check=$name; Status=$status; ExitCode=$code; Detail=$detail})
    }
    function ReadEvidence($path,$pattern,$kind) {
        $clock=StartStep $kind
        try {
            if (-not (Test-Path -LiteralPath $path -ErrorAction Stop)) {
                AddDiagnostic $kind 'Unavailable' $null $path
                return
            }
            $lines=@(Get-Content -LiteralPath $path -Tail $tailLines -ErrorAction Stop)
            $hits=@($lines | Select-String -Pattern $pattern)
            foreach ($hit in ($hits | Select-Object -Last 200)) {
                $matchesFound.Add([pscustomobject]@{ComputerName=$env:COMPUTERNAME; Source=$kind; Path=$path; Text=$hit.Line})
            }
            AddDiagnostic $kind 'Collected' $null ("Path: $path; lines read: $($lines.Count); matches: $($hits.Count); exported up to 200")
            if ($kind -in 'CBS','DISM','CBS archived text') { $h.ServicingLogMatches += $hits.Count }
        } catch {
            AddDiagnostic $kind 'Unknown' $null $_.Exception.Message
            RecordError $kind $_.Exception.Message
        } finally { EndStep $kind $clock }
    }
    function RunNative($name,$exe,$arguments) {
        $clock=StartStep $name
        $saved=$ErrorActionPreference
        try {
            if (-not (Test-Path -LiteralPath $exe)) { throw "Executable not found: $exe" }
            $ErrorActionPreference='Continue'
            $raw=& $exe @arguments 2>&1
            $code=$LASTEXITCODE
            $detail=($raw | Out-String).Trim()
            [pscustomobject]@{Code=$code; Text=$detail}
        } catch {
            RecordError $name $_.Exception.Message
            [pscustomobject]@{Code=$null; Text=$_.Exception.Message}
        } finally { $ErrorActionPreference=$saved; EndStep $name $clock }
    }
    # Explicit error signatures only; historical matches are not proof of current corruption.
    $pattern='(?i)0x800703f1|0x80073712|0x80073701|0x800f0831|ERROR_BADDB|ERROR_SXS_COMPONENT_STORE_CORRUPT|CSI Payload Corrupt\b|CSI Manifest Corrupt\b|Failed to load the COMPONENTS hive|Cannot repair member file|configuration registry database is corrupt|DEPLOY\s+\[Pnp\]\s+Corrupt file:'
    ReadEvidence "$env:windir\Logs\CBS\CBS.log" $pattern 'CBS'
    ReadEvidence "$env:windir\Logs\DISM\dism.log" $pattern 'DISM'
    $step=StartStep 'Registry events'
    try {
        $regEvents=@(Get-WinEvent -FilterHashtable @{LogName='System'; ID=5,6,7,8,9; ProviderName='Microsoft-Windows-Kernel-General'; StartTime=(Get-Date).AddDays(-$days)} -ErrorAction Stop | Where-Object { $_.Message -match '(?i)registry|hive' -and $_.Level -in 1,2,3 })
        $h.RegistryEventCount=$regEvents.Count
        foreach ($item in ($regEvents | Select-Object -First 200)) {
            $matchesFound.Add([pscustomobject]@{ComputerName=$env:COMPUTERNAME; Source='Registry event'; Path='System'; Text=("$($item.TimeCreated.ToString('o')) ID $($item.Id): $($item.Message)")})
        }
        AddDiagnostic 'Registry events' 'Collected' $null ("Matches: $($regEvents.Count)")
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $h.RegistryEventCount=0; AddDiagnostic 'Registry events' 'Collected' $null 'No matching events in retained history' }
        else { AddDiagnostic 'Registry events' 'Unknown' $null $_.Exception.Message; RecordError 'Registry events' $_.Exception.Message }
    }
    EndStep 'Registry events' $step
    if ($mode -in 'Deep','Comprehensive') {
        try {
            $archives=@(Get-ChildItem "$env:windir\Logs\CBS" -Filter 'CbsPersist*.log' -File -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object -First 3)
            foreach ($file in $archives) { ReadEvidence $file.FullName $pattern 'CBS archived text' }
            if (-not $archives.Count) { AddDiagnostic 'CBS archived text' 'Unavailable' $null 'No uncompressed archive logs; CAB archives not extracted' }
        } catch { RecordError 'CBS archived text' $_.Exception.Message }
        $sfcStart=Get-Date
        $result=RunNative 'SFC' "$env:windir\System32\sfc.exe" @('/verifyonly')
        $sfcEnd=Get-Date
        # Preserve raw output, normalize embedded NULs and whitespace for recognition.
        $normalized=([string]$result.Text -replace '\x00','' -replace '\s+',' ').Trim()
        $h.SfcStatus=if ($normalized -match '(?i)Windows Resource Protection found integrity violations') {'Violations detected'} elseif ($result.Code -eq 0 -and $normalized -match '(?i)Windows Resource Protection did not find any integrity violations') {'No violations detected'} else {'Unknown'}
        AddDiagnostic 'SFC verifyonly' $h.SfcStatus $result.Code $result.Text
        $clock=StartStep 'Post-SFC CBS evidence'
        try {
            $cbsDir=Join-Path $env:windir 'Logs\CBS'
            $logs=@(Get-Item (Join-Path $cbsDir 'CBS.log') -ErrorAction Stop)
            $logs+=@(Get-ChildItem $cbsDir -Filter 'CbsPersist*.log' -File -ErrorAction Stop | Where-Object LastWriteTime -ge $sfcStart.AddSeconds(-2) | Sort-Object LastWriteTime -Descending | Select-Object -First 3)
            $seen=@{}
            $evidenceCount=0
            foreach ($log in $logs) {
                # Stream the whole text log to avoid losing SFC entries outside a tail window.
                foreach ($line in (Select-String -LiteralPath $log.FullName -Pattern 'DEPLOY\s+\[Pnp\]\s+Corrupt file:|\[SR\].*(Cannot repair|corrupt|mismatch|failed)|hash mismatch' -ErrorAction Stop)) {
                    $stamp=[datetime]::MinValue
                    if ($line.Line.Length -lt 19 -or -not [datetime]::TryParseExact($line.Line.Substring(0,19),'yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::None,[ref]$stamp)) { continue }
                    if ($stamp -lt $sfcStart.AddSeconds(-2) -or $stamp -gt $sfcEnd.AddSeconds(2)) { continue }
                    if ($seen.ContainsKey($line.Line)) { continue }
                    $seen[$line.Line]=$true
                    $evidenceCount++
                    if ($evidenceCount -le 1000) {
                        $matchesFound.Add([pscustomobject]@{ComputerName=$env:COMPUTERNAME; Source='Post-SFC CBS'; Path=$log.FullName; Text=$line.Line})
                    }
                    $filePath=$null
                    if ($line.Line -match '(?i)DEPLOY\s+\[Pnp\]\s+Corrupt file:\s*(.+)') {
                        $filePath=$Matches[1].Trim()
                    } elseif ($line.Line -match '(?i)\[SR\].*?Cannot repair member file.*?"([^"]+)"') {
                        $filePath=$Matches[1]
                    }
                    if ($filePath) {
                        $fileName=Split-Path -Path $filePath -Leaf
                        $type=if ($fileName -match '(?i)\.sys$') {'Driver'} else {'Other'}
                        $filesFound.Add([pscustomobject]@{ComputerName=$env:COMPUTERNAME; FileName=$fileName; FilePath=$filePath; FileType=$type; TimeCreated=$stamp; Source=$log.FullName; Text=$line.Line})
                    }
                }
            }
            $h.AffectedFileCount=@($filesFound | Select-Object -ExpandProperty FilePath -Unique).Count
            $h.AffectedDriverCount=@($filesFound | Where-Object FileType -eq 'Driver' | Select-Object -ExpandProperty FilePath -Unique).Count
            $h.DriverIntegrityStatus=if ($h.AffectedDriverCount -gt 0) {'Violations reported'} else {'No named driver violations found'}
            $h.SfcEvidenceStatus=if ($evidenceCount -gt 0) {'Matches found'} elseif ($h.SfcStatus -eq 'Violations detected') {'Violations reported; evidence not located'} else {'No matching entries'}
            AddDiagnostic 'Post-SFC CBS evidence' $h.SfcEvidenceStatus $null ("Matches: $evidenceCount; exported up to 1000; named files: $($h.AffectedFileCount). Time correlation is not proof of exclusive SFC attribution; CAB archives not extracted.")
        } catch {
            $h.SfcEvidenceStatus='Unknown'
            RecordError 'Post-SFC CBS evidence' $_.Exception.Message
            AddDiagnostic 'Post-SFC CBS evidence' 'Unknown' $null $_.Exception.Message
        } finally { EndStep 'Post-SFC CBS evidence' $clock }
        foreach ($name in 'WUAHandler.log','UpdatesHandler.log') {
            ReadEvidence "$env:windir\CCM\Logs\$name" "$pattern|(?i)0x80070522|0x800f081f|0x8007000d" "SCCM $name"
        }
    }
    if ($mode -eq 'Comprehensive') {
        # No /F, /R, /scan or repair switches. Read-only CHKDSK avoids online self-healing requests.
        $result=RunNative 'CHKDSK' "$env:windir\System32\chkdsk.exe" @($env:SystemDrive)
        $h.ChkdskStatus=if ($result.Code -eq 0 -and $result.Text -match '(?i)found no problems|no problems found') {'No problems detected'} elseif ($null -ne $result.Code -and $result.Code -ne 0) {'Review required'} else {'Unknown'}
        AddDiagnostic 'CHKDSK read-only' $h.ChkdskStatus $result.Code $result.Text
        $result=RunNative 'WMI' "$env:windir\System32\wbem\winmgmt.exe" @('/verifyrepository')
        $h.WmiStatus=if ($result.Text -match '(?i)repository is inconsistent') {'Inconsistent'} elseif ($result.Code -eq 0 -and $result.Text -match '(?i)repository is consistent') {'Consistent'} else {'Unknown'}
        AddDiagnostic 'WMI verifyrepository' $h.WmiStatus $result.Code $result.Text
        $result=RunNative 'Driver enumeration' "$env:windir\System32\pnputil.exe" @('/enum-drivers')
        $h.DriverStatus=if ($result.Code -eq 0) {'Enumeration succeeded'} else {'Unknown or failed'}
        AddDiagnostic 'Driver enumeration' $h.DriverStatus $result.Code $result.Text
    }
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
    if ($h.ServicingLogMatches -gt 0) { $warning+='Historical servicing log error signatures; review timestamps and context'; $osWarning=$true }
    if ($h.RegistryEventCount -gt 0) { $warning+='Registry-related warning/error events'; $osWarning=$true }
    if ($h.SfcStatus -eq 'Violations detected') { $critical+='SFC verification reports protected system file violations'; $osCritical=$true }
    if ($h.WmiStatus -eq 'Inconsistent') { $warning+='WMI repository inconsistent'; $osWarning=$true }
    if ($h.ChkdskStatus -eq 'Review required') { $warning+='Read-only CHKDSK requires review' }
    if ($h.DriverStatus -eq 'Unknown or failed') { $unknown+='Driver enumeration incomplete' }
    if ($h.SfcStatus -eq 'Unknown' -or $h.WmiStatus -eq 'Unknown' -or $h.ChkdskStatus -eq 'Unknown' -or $null -eq $h.RegistryEventCount -or $errs.Count) { $unknown+='Diagnostic evidence incomplete' }
    $h.OSHealth=if ($osCritical) {'Critical'} elseif ($osWarning) {'Warning'} elseif ($h.ComponentStoreStatus -eq 'Unknown' -or $h.SfcStatus -eq 'Unknown') {'Unknown'} elseif ($h.ComponentStoreStatus -eq 'No corruption detected') {'No Issues Detected'} else {'Unknown'}
    $h.PatchHealth=if ($null -eq $h.PatchFailureCount -or $null -eq $h.PatchStale) {'Unknown'} elseif ($h.CorruptionErrorCount -gt 0 -and ($h.PatchStale -or $h.LatestInstallResult -in 3,4,5)) {'Critical'} elseif ($h.PatchStale -or $h.PatchFailureCount -gt 0 -or $h.PendingReboot) {'Warning'} else {'No Issues Detected'}
    $h.RetentionHealth=if ($h.RetentionWarning -eq $true) {'Warning'} elseif ($h.RetentionWarning -eq $false) {'No Issues Detected'} else {'Unknown'}
    $h.StorageHealth=if ($null -eq $h.StorageEventsTotal) {'Unknown'} elseif ($h.StorageEvents24h -ge $storageThreshold) {'Critical'} elseif ($h.StorageEvents30d -gt 0) {'Warning'} elseif ($null -eq $h.StorageCoverageDays -or $h.StorageCoverageDays -lt 30) {'Unknown'} else {'No Issues Detected'}
    if ($h.StorageHealth -eq 'Critical') { $critical+='Recent storage event count exceeds triage threshold' }
    elseif ($h.StorageHealth -eq 'Warning') { $warning+='Storage warning/error events in last 30 days' }
    elseif ($h.StorageHealth -eq 'Unknown') { $unknown+='Insufficient storage event evidence' }
    if ($h.PatchHealth -eq 'Unknown' -or $h.RetentionHealth -eq 'Unknown') { $unknown+='Incomplete patch or retention evidence' }
    $h.DeepScanRecommended=(-not $scan -and ($osCritical -or $osWarning -or $h.PatchStale -eq $true -or $h.PatchFailureCount -gt 0 -or ($null -ne $h.DismExitCode -and $h.DismExitCode -ne 0)))
    $h.HealthStatus=if ($critical.Count) {'Critical'} elseif ($warning.Count) {'Warning'} elseif ($unknown.Count) {'Unknown'} else {'No Issues Detected'}
    $h.OverallHealth=$h.HealthStatus
    $h.DiagnosticStatus=if ($unknown.Count -or $errs.Count -or @($diag | Where-Object Status -in 'Unknown','Unavailable','Unknown or failed','Violations reported; evidence not located').Count) {'Incomplete'} else {'Complete'}
    $h.HealthReasons=(($critical+$warning+$unknown) -join '; ')
    $actions=@()
    if ($osCritical) { $actions+='Prioritize OS servicing investigation; preserve logs and verify backup' }
    if ($h.StorageHealth -in 'Critical','Warning') { $actions+='Review storage event timestamps and devices with storage team; verify incident resolution' }
    if ($h.DeepScanRecommended) { $actions+='Schedule targeted ScanHealth' }
    if ($h.PatchStale -eq $true) { $actions+='Compare against SCCM compliance' }
    if ($h.PendingReboot -eq $true) { $actions+='Review reboot requirement in approved window' }
    if ($h.RetentionWarning -eq $true) { $actions+='Review logging policy and centralized retention' }
    if ($h.ServicingLogMatches -gt 0 -or $h.RegistryEventCount -gt 0) { $actions+='Review CorruptionEvidence.csv; distinguish historical errors from current scan results' }
    if ($h.SfcStatus -eq 'Violations detected') { $actions+='Review CBS SFC details before approved remediation' }
    if ($h.WmiStatus -eq 'Inconsistent' -or $h.ChkdskStatus -eq 'Review required') { $actions+='Review DiagnosticChecks.csv before remediation' }
    if ($unknown.Count) { $actions+='Resolve missing collection evidence' }
    if ($h.PatchFailureCount -gt 0) { $actions+='Review update failure dates and HRESULTs' }
    if (-not $actions.Count) { $actions+='Continue routine monitoring' }
    $h.RecommendedAction=($actions -join '; ')
    $hostClock.Stop()
    $h.ElapsedSeconds=[math]::Round($hostClock.Elapsed.TotalSeconds,2)
    $h.CollectionErrors=$errs.Count
    if ($errs.Count) { $h.Status='Partial' }
    [pscustomobject]@{Health=[pscustomobject]$h; Patches=$p; Events=$e; Errors=@($errs.ToArray()); Diagnostics=@($diag.ToArray()); Evidence=@($matchesFound.ToArray()); Timings=@($timings.ToArray()); Files=@($filesFound.ToArray())}
}
foreach ($target in $ComputerName) {
    Write-Host "Auditing $target"
    try {
        $r=Invoke-Command -ComputerName $target -ScriptBlock $remote -ArgumentList $Days,$StaleDays,([bool]$runScan),$patchCode,$eventCode,$RetentionDays,$StorageCritical24h,$StartDate,$StorageMigrationDate,$mode,$LogTailLines
        $r.Health.Target=$target
        $health.Add($r.Health)
        foreach ($p in $r.Patches) { $patches.Add($p) }
        foreach ($e in $r.Events) { $events.Add($e) }
        foreach ($err in $r.Errors) { $errors.Add($err) }
        foreach ($item in $r.Diagnostics) { $diagnostics.Add($item) }
        foreach ($item in $r.Evidence) { $evidence.Add($item) }
        foreach ($item in $r.Timings) { $allTimings.Add($item) }
        foreach ($item in $r.Files) { $allFiles.Add($item) }
    } catch {
        $health.Add([pscustomobject]@{ComputerName=$target; Target=$target; CollectedAt=Get-Date; Status='Connection/collection failed'; DiagnosticLevel=$mode; OverallHealth='Unknown'; DiagnosticStatus='Failed'; HealthStatus='Unknown'; HealthReasons='Remote collection failed'; RecommendedAction='Verify WinRM and permissions'})
        $errors.Add([pscustomobject]@{ComputerName=$target; Check='Remoting'; Error=$_.Exception.Message})
    }
}
# Normalize columns even if first target fails.
$columns='ComputerName','Target','CollectedAt','Status','DiagnosticLevel','OverallHealth','DiagnosticStatus','ElapsedSeconds','SfcEvidenceStatus','AffectedFileCount','AffectedDriverCount','DriverIntegrityStatus','ServicingLogMatches','RegistryEventCount','SfcStatus','ChkdskStatus','WmiStatus','DriverStatus','OS','Build','Manufacturer','Model','LastBoot','FreeGB','LastHotfix','LastHotfixDate','PatchAgeDays','PatchStale','PendingReboot','CcmExecStatus','SystemLogOldest','UpdateHistoryOldest','ComponentsLastWrite','ComponentsBytes','DismMode','DismExitCode','DismOutput','PatchFailureCount','EventCount','CollectionErrors','HealthStatus','HealthReasons','RecommendedAction','DeepScanRecommended','UptimeDays','FirstPatchFailure','LastPatchFailure','ConsecutiveFailures','CorruptionErrorCount','CorruptionErrorCodes','LatestInstallResult','SystemLogMaxMB','SystemLogMode','SystemLogDays','ApplicationLogMaxMB','ApplicationLogMode','ApplicationLogDays','ApplicationLogOldest','RetentionWarning','ComponentStoreStatus','OSHealth','PatchHealth','StorageHealth','RetentionHealth','StorageEventsTotal','StorageEvents24h','StorageEvents7d','StorageEvents30d','StorageFirstEvent','StorageLastEvent','StorageDevices','StorageCoverageDays','UnexpectedRestartEvents','EventWindowStart','EventWindowEnd','StorageCoverageStart','StorageMigrationDate','StorageBeforeMigration','StorageAfterMigration'
function Export-Report($items,$name,$fields) {
    $path=Join-Path $OutputPath $name
    if ($items.Count) { $items | Select-Object $fields | Export-Csv $path -NoTypeInformation -Encoding UTF8 }
    else { ($fields -join ',') | Set-Content $path -Encoding UTF8 }
}
Export-Report $health 'ServerHealth.csv' $columns
Export-Report $diagnostics 'DiagnosticChecks.csv' @('ComputerName','Check','Status','ExitCode','Detail')
Export-Report $evidence 'CorruptionEvidence.csv' @('ComputerName','Source','Path','Text')
Export-Report $allTimings 'DiagnosticTimings.csv' @('ComputerName','Check','ElapsedSeconds')
Export-Report $allFiles 'AffectedFiles.csv' @('ComputerName','FileName','FilePath','FileType','TimeCreated','Source','Text')
$fileSummary=@($allFiles | Group-Object FileName | ForEach-Object {
    [pscustomobject]@{FileName=$_.Name; EvidenceCount=$_.Count; ServerCount=@($_.Group | Select-Object -ExpandProperty ComputerName -Unique).Count; Servers=(@($_.Group | Select-Object -ExpandProperty ComputerName -Unique) -join ';')}
})
Export-Report $fileSummary 'CommonAffectedFiles.csv' @('FileName','EvidenceCount','ServerCount','Servers')
Export-Report $patches 'PatchFailures.csv' @('ComputerName','Date','Title','ResultCode','HResult','ClientApplicationID')
Export-Report $events 'SystemEvents.csv' @('ComputerName','TimeCreated','ID','Provider','Level','RecordId','Message')
Export-Report $errors 'CollectionErrors.csv' @('ComputerName','Check','Error')
Export-Report @($health | Where-Object HealthStatus -eq 'Critical') 'CriticalServers.csv' $columns
Export-Report @($health | Where-Object DeepScanRecommended -eq $true) 'DeepScanCandidates.csv' $columns
$summary=@($health | Select-Object ComputerName,Target,DiagnosticLevel,OverallHealth,DiagnosticStatus,ElapsedSeconds,SfcEvidenceStatus,AffectedFileCount,AffectedDriverCount,DriverIntegrityStatus,ServicingLogMatches,SfcStatus,HealthStatus,OSHealth,PatchHealth,StorageHealth,RetentionHealth,ComponentStoreStatus,PatchAgeDays,CorruptionErrorCount,StorageEvents24h,StorageEvents7d,StorageEvents30d,PendingReboot,SystemLogDays,ApplicationLogDays,HealthReasons,RecommendedAction)
Export-Report $summary 'ManagementSummary.csv' @('ComputerName','Target','DiagnosticLevel','OverallHealth','DiagnosticStatus','ElapsedSeconds','SfcEvidenceStatus','AffectedFileCount','AffectedDriverCount','DriverIntegrityStatus','ServicingLogMatches','SfcStatus','HealthStatus','OSHealth','PatchHealth','StorageHealth','RetentionHealth','ComponentStoreStatus','PatchAgeDays','CorruptionErrorCount','StorageEvents24h','StorageEvents7d','StorageEvents30d','PendingReboot','SystemLogDays','ApplicationLogDays','HealthReasons','RecommendedAction')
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
$summary | Format-Table ComputerName,OverallHealth,DiagnosticStatus,OSHealth,StorageHealth,StorageEvents24h,PatchAgeDays -AutoSize | Out-Host
Write-Host "Reports: $OutputPath"
$auditClock.Stop()
Write-Host ("Total audit elapsed: {0}" -f $auditClock.Elapsed.ToString())
) { $filePath=$Matches[1].Trim() }
                    elseif ($line.Line -match '(?i)\[SR\].*?Cannot repair member file.*?["'']([^"'']+)["'']') { $filePath=$Matches[1] }
                    if ($filePath) {
                        $fileName=Split-Path -Path $filePath -Leaf
                        $type=if ($fileName -match '(?i)\.sys
        foreach ($name in 'WUAHandler.log','UpdatesHandler.log') {
            ReadEvidence "$env:windir\CCM\Logs\$name" "$pattern|(?i)0x80070522|0x800f081f|0x8007000d" "SCCM $name"
        }
    }
    if ($mode -eq 'Comprehensive') {
        # No /F, /R, /scan or repair switches. Read-only CHKDSK avoids online self-healing requests.
        $result=RunNative 'CHKDSK' "$env:windir\System32\chkdsk.exe" @($env:SystemDrive)
        $h.ChkdskStatus=if ($result.Code -eq 0 -and $result.Text -match '(?i)found no problems|no problems found') {'No problems detected'} elseif ($null -ne $result.Code -and $result.Code -ne 0) {'Review required'} else {'Unknown'}
        AddDiagnostic 'CHKDSK read-only' $h.ChkdskStatus $result.Code $result.Text
        $result=RunNative 'WMI' "$env:windir\System32\wbem\winmgmt.exe" @('/verifyrepository')
        $h.WmiStatus=if ($result.Text -match '(?i)repository is inconsistent') {'Inconsistent'} elseif ($result.Code -eq 0 -and $result.Text -match '(?i)repository is consistent') {'Consistent'} else {'Unknown'}
        AddDiagnostic 'WMI verifyrepository' $h.WmiStatus $result.Code $result.Text
        $result=RunNative 'Driver enumeration' "$env:windir\System32\pnputil.exe" @('/enum-drivers')
        $h.DriverStatus=if ($result.Code -eq 0) {'Enumeration succeeded'} else {'Unknown or failed'}
        AddDiagnostic 'Driver enumeration' $h.DriverStatus $result.Code $result.Text
    }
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
    if ($h.ServicingLogMatches -gt 0) { $warning+='Historical servicing log error signatures; review timestamps and context'; $osWarning=$true }
    if ($h.RegistryEventCount -gt 0) { $warning+='Registry-related warning/error events'; $osWarning=$true }
    if ($h.SfcStatus -eq 'Violations detected') { $critical+='SFC verification reports protected system file violations'; $osCritical=$true }
    if ($h.WmiStatus -eq 'Inconsistent') { $warning+='WMI repository inconsistent'; $osWarning=$true }
    if ($h.ChkdskStatus -eq 'Review required') { $warning+='Read-only CHKDSK requires review' }
    if ($h.DriverStatus -eq 'Unknown or failed') { $unknown+='Driver enumeration incomplete' }
    if ($h.SfcStatus -eq 'Unknown' -or $h.WmiStatus -eq 'Unknown' -or $h.ChkdskStatus -eq 'Unknown' -or $null -eq $h.RegistryEventCount -or $errs.Count) { $unknown+='Diagnostic evidence incomplete' }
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
    if ($h.ServicingLogMatches -gt 0 -or $h.RegistryEventCount -gt 0) { $actions+='Review CorruptionEvidence.csv; distinguish historical errors from current scan results' }
    if ($h.SfcStatus -eq 'Violations detected') { $actions+='Review CBS SFC details before approved remediation' }
    if ($h.WmiStatus -eq 'Inconsistent' -or $h.ChkdskStatus -eq 'Review required') { $actions+='Review DiagnosticChecks.csv before remediation' }
    if ($unknown.Count) { $actions+='Resolve missing collection evidence' }
    if ($h.PatchFailureCount -gt 0) { $actions+='Review update failure dates and HRESULTs' }
    if (-not $actions.Count) { $actions+='Continue routine monitoring' }
    $h.RecommendedAction=($actions -join '; ')
    $h.CollectionErrors=$errs.Count
    if ($errs.Count) { $h.Status='Partial' }
    [pscustomobject]@{Health=[pscustomobject]$h; Patches=$p; Events=$e; Errors=@($errs.ToArray()); Diagnostics=@($diag.ToArray()); Evidence=@($matchesFound.ToArray())}
}
foreach ($target in $ComputerName) {
    Write-Host "Auditing $target"
    try {
        $r=Invoke-Command -ComputerName $target -ScriptBlock $remote -ArgumentList $Days,$StaleDays,([bool]$runScan),$patchCode,$eventCode,$RetentionDays,$StorageCritical24h,$StartDate,$StorageMigrationDate,$mode,$LogTailLines
        $r.Health.Target=$target
        $health.Add($r.Health)
        foreach ($p in $r.Patches) { $patches.Add($p) }
        foreach ($e in $r.Events) { $events.Add($e) }
        foreach ($err in $r.Errors) { $errors.Add($err) }
        foreach ($item in $r.Diagnostics) { $diagnostics.Add($item) }
        foreach ($item in $r.Evidence) { $evidence.Add($item) }
    } catch {
        $health.Add([pscustomobject]@{ComputerName=$target; Target=$target; CollectedAt=Get-Date; Status='Connection/collection failed'; DiagnosticLevel=$mode; HealthStatus='Unknown'; HealthReasons='Remote collection failed'; RecommendedAction='Verify WinRM and permissions'})
        $errors.Add([pscustomobject]@{ComputerName=$target; Check='Remoting'; Error=$_.Exception.Message})
    }
}
# Normalize columns even if first target fails.
$columns='ComputerName','Target','CollectedAt','Status','DiagnosticLevel','OverallHealth','DiagnosticStatus','ElapsedSeconds','SfcEvidenceStatus','AffectedFileCount','AffectedDriverCount','DriverIntegrityStatus','ServicingLogMatches','RegistryEventCount','SfcStatus','ChkdskStatus','WmiStatus','DriverStatus','OS','Build','Manufacturer','Model','LastBoot','FreeGB','LastHotfix','LastHotfixDate','PatchAgeDays','PatchStale','PendingReboot','CcmExecStatus','SystemLogOldest','UpdateHistoryOldest','ComponentsLastWrite','ComponentsBytes','DismMode','DismExitCode','DismOutput','PatchFailureCount','EventCount','CollectionErrors','HealthStatus','HealthReasons','RecommendedAction','DeepScanRecommended','UptimeDays','FirstPatchFailure','LastPatchFailure','ConsecutiveFailures','CorruptionErrorCount','CorruptionErrorCodes','LatestInstallResult','SystemLogMaxMB','SystemLogMode','SystemLogDays','ApplicationLogMaxMB','ApplicationLogMode','ApplicationLogDays','ApplicationLogOldest','RetentionWarning','ComponentStoreStatus','OSHealth','PatchHealth','StorageHealth','RetentionHealth','StorageEventsTotal','StorageEvents24h','StorageEvents7d','StorageEvents30d','StorageFirstEvent','StorageLastEvent','StorageDevices','StorageCoverageDays','UnexpectedRestartEvents','EventWindowStart','EventWindowEnd','StorageCoverageStart','StorageMigrationDate','StorageBeforeMigration','StorageAfterMigration'
function Export-Report($items,$name,$fields) {
    $path=Join-Path $OutputPath $name
    if ($items.Count) { $items | Select-Object $fields | Export-Csv $path -NoTypeInformation -Encoding UTF8 }
    else { ($fields -join ',') | Set-Content $path -Encoding UTF8 }
}
Export-Report $health 'ServerHealth.csv' $columns
Export-Report $diagnostics 'DiagnosticChecks.csv' @('ComputerName','Check','Status','ExitCode','Detail')
Export-Report $evidence 'CorruptionEvidence.csv' @('ComputerName','Source','Path','Text')
Export-Report $patches 'PatchFailures.csv' @('ComputerName','Date','Title','ResultCode','HResult','ClientApplicationID')
Export-Report $events 'SystemEvents.csv' @('ComputerName','TimeCreated','ID','Provider','Level','RecordId','Message')
Export-Report $errors 'CollectionErrors.csv' @('ComputerName','Check','Error')
Export-Report @($health | Where-Object HealthStatus -eq 'Critical') 'CriticalServers.csv' $columns
Export-Report @($health | Where-Object DeepScanRecommended -eq $true) 'DeepScanCandidates.csv' $columns
$summary=@($health | Select-Object ComputerName,Target,DiagnosticLevel,ServicingLogMatches,SfcStatus,HealthStatus,OSHealth,PatchHealth,StorageHealth,RetentionHealth,ComponentStoreStatus,PatchAgeDays,CorruptionErrorCount,StorageEvents24h,StorageEvents7d,StorageEvents30d,PendingReboot,SystemLogDays,ApplicationLogDays,HealthReasons,RecommendedAction)
Export-Report $summary 'ManagementSummary.csv' @('ComputerName','Target','DiagnosticLevel','OverallHealth','DiagnosticStatus','ElapsedSeconds','SfcEvidenceStatus','AffectedFileCount','AffectedDriverCount','DriverIntegrityStatus','ServicingLogMatches','SfcStatus','HealthStatus','OSHealth','PatchHealth','StorageHealth','RetentionHealth','ComponentStoreStatus','PatchAgeDays','CorruptionErrorCount','StorageEvents24h','StorageEvents7d','StorageEvents30d','PendingReboot','SystemLogDays','ApplicationLogDays','HealthReasons','RecommendedAction')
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
) {'Driver'} else {'Other'}
                        $filesFound.Add([pscustomobject]@{ComputerName=$env:COMPUTERNAME; FileName=$fileName; FilePath=$filePath; FileType=$type; TimeCreated=$stamp; Source=$log.FullName; Text=$line.Line})
                    }
                }
            }
            $h.AffectedFileCount=@($filesFound | Select-Object -ExpandProperty FilePath -Unique).Count
            $h.AffectedDriverCount=@($filesFound | Where-Object FileType -eq 'Driver' | Select-Object -ExpandProperty FilePath -Unique).Count
            $h.DriverIntegrityStatus=if ($h.AffectedDriverCount -gt 0) {'Violations reported'} else {'No named driver violations found'}
            $h.SfcEvidenceStatus=if ($evidenceCount -gt 0) {'Matches found'} elseif ($h.SfcStatus -eq 'Violations detected') {'Violations reported; evidence not located'} else {'No matching entries'}
            AddDiagnostic 'Post-SFC CBS evidence' $h.SfcEvidenceStatus $null ("Matches: $evidenceCount; exported up to 1000; named files: $($h.AffectedFileCount). Time correlation is not proof of exclusive SFC attribution; CAB archives not extracted.")
        } catch {
            $h.SfcEvidenceStatus='Unknown'
            RecordError 'Post-SFC CBS evidence' $_.Exception.Message
            AddDiagnostic 'Post-SFC CBS evidence' 'Unknown' $null $_.Exception.Message
        } finally { EndStep 'Post-SFC CBS evidence' $clock }
        foreach ($name in 'WUAHandler.log','UpdatesHandler.log') {
            ReadEvidence "$env:windir\CCM\Logs\$name" "$pattern|(?i)0x80070522|0x800f081f|0x8007000d" "SCCM $name"
        }
    }
    if ($mode -eq 'Comprehensive') {
        # No /F, /R, /scan or repair switches. Read-only CHKDSK avoids online self-healing requests.
        $result=RunNative 'CHKDSK' "$env:windir\System32\chkdsk.exe" @($env:SystemDrive)
        $h.ChkdskStatus=if ($result.Code -eq 0 -and $result.Text -match '(?i)found no problems|no problems found') {'No problems detected'} elseif ($null -ne $result.Code -and $result.Code -ne 0) {'Review required'} else {'Unknown'}
        AddDiagnostic 'CHKDSK read-only' $h.ChkdskStatus $result.Code $result.Text
        $result=RunNative 'WMI' "$env:windir\System32\wbem\winmgmt.exe" @('/verifyrepository')
        $h.WmiStatus=if ($result.Text -match '(?i)repository is inconsistent') {'Inconsistent'} elseif ($result.Code -eq 0 -and $result.Text -match '(?i)repository is consistent') {'Consistent'} else {'Unknown'}
        AddDiagnostic 'WMI verifyrepository' $h.WmiStatus $result.Code $result.Text
        $result=RunNative 'Driver enumeration' "$env:windir\System32\pnputil.exe" @('/enum-drivers')
        $h.DriverStatus=if ($result.Code -eq 0) {'Enumeration succeeded'} else {'Unknown or failed'}
        AddDiagnostic 'Driver enumeration' $h.DriverStatus $result.Code $result.Text
    }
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
    if ($h.ServicingLogMatches -gt 0) { $warning+='Historical servicing log error signatures; review timestamps and context'; $osWarning=$true }
    if ($h.RegistryEventCount -gt 0) { $warning+='Registry-related warning/error events'; $osWarning=$true }
    if ($h.SfcStatus -eq 'Violations detected') { $critical+='SFC verification reports protected system file violations'; $osCritical=$true }
    if ($h.WmiStatus -eq 'Inconsistent') { $warning+='WMI repository inconsistent'; $osWarning=$true }
    if ($h.ChkdskStatus -eq 'Review required') { $warning+='Read-only CHKDSK requires review' }
    if ($h.DriverStatus -eq 'Unknown or failed') { $unknown+='Driver enumeration incomplete' }
    if ($h.SfcStatus -eq 'Unknown' -or $h.WmiStatus -eq 'Unknown' -or $h.ChkdskStatus -eq 'Unknown' -or $null -eq $h.RegistryEventCount -or $errs.Count) { $unknown+='Diagnostic evidence incomplete' }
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
    if ($h.ServicingLogMatches -gt 0 -or $h.RegistryEventCount -gt 0) { $actions+='Review CorruptionEvidence.csv; distinguish historical errors from current scan results' }
    if ($h.SfcStatus -eq 'Violations detected') { $actions+='Review CBS SFC details before approved remediation' }
    if ($h.WmiStatus -eq 'Inconsistent' -or $h.ChkdskStatus -eq 'Review required') { $actions+='Review DiagnosticChecks.csv before remediation' }
    if ($unknown.Count) { $actions+='Resolve missing collection evidence' }
    if ($h.PatchFailureCount -gt 0) { $actions+='Review update failure dates and HRESULTs' }
    if (-not $actions.Count) { $actions+='Continue routine monitoring' }
    $h.RecommendedAction=($actions -join '; ')
    $h.CollectionErrors=$errs.Count
    if ($errs.Count) { $h.Status='Partial' }
    [pscustomobject]@{Health=[pscustomobject]$h; Patches=$p; Events=$e; Errors=@($errs.ToArray()); Diagnostics=@($diag.ToArray()); Evidence=@($matchesFound.ToArray())}
}
foreach ($target in $ComputerName) {
    Write-Host "Auditing $target"
    try {
        $r=Invoke-Command -ComputerName $target -ScriptBlock $remote -ArgumentList $Days,$StaleDays,([bool]$runScan),$patchCode,$eventCode,$RetentionDays,$StorageCritical24h,$StartDate,$StorageMigrationDate,$mode,$LogTailLines
        $r.Health.Target=$target
        $health.Add($r.Health)
        foreach ($p in $r.Patches) { $patches.Add($p) }
        foreach ($e in $r.Events) { $events.Add($e) }
        foreach ($err in $r.Errors) { $errors.Add($err) }
        foreach ($item in $r.Diagnostics) { $diagnostics.Add($item) }
        foreach ($item in $r.Evidence) { $evidence.Add($item) }
    } catch {
        $health.Add([pscustomobject]@{ComputerName=$target; Target=$target; CollectedAt=Get-Date; Status='Connection/collection failed'; DiagnosticLevel=$mode; HealthStatus='Unknown'; HealthReasons='Remote collection failed'; RecommendedAction='Verify WinRM and permissions'})
        $errors.Add([pscustomobject]@{ComputerName=$target; Check='Remoting'; Error=$_.Exception.Message})
    }
}
# Normalize columns even if first target fails.
$columns='ComputerName','Target','CollectedAt','Status','DiagnosticLevel','OverallHealth','DiagnosticStatus','ElapsedSeconds','SfcEvidenceStatus','AffectedFileCount','AffectedDriverCount','DriverIntegrityStatus','ServicingLogMatches','RegistryEventCount','SfcStatus','ChkdskStatus','WmiStatus','DriverStatus','OS','Build','Manufacturer','Model','LastBoot','FreeGB','LastHotfix','LastHotfixDate','PatchAgeDays','PatchStale','PendingReboot','CcmExecStatus','SystemLogOldest','UpdateHistoryOldest','ComponentsLastWrite','ComponentsBytes','DismMode','DismExitCode','DismOutput','PatchFailureCount','EventCount','CollectionErrors','HealthStatus','HealthReasons','RecommendedAction','DeepScanRecommended','UptimeDays','FirstPatchFailure','LastPatchFailure','ConsecutiveFailures','CorruptionErrorCount','CorruptionErrorCodes','LatestInstallResult','SystemLogMaxMB','SystemLogMode','SystemLogDays','ApplicationLogMaxMB','ApplicationLogMode','ApplicationLogDays','ApplicationLogOldest','RetentionWarning','ComponentStoreStatus','OSHealth','PatchHealth','StorageHealth','RetentionHealth','StorageEventsTotal','StorageEvents24h','StorageEvents7d','StorageEvents30d','StorageFirstEvent','StorageLastEvent','StorageDevices','StorageCoverageDays','UnexpectedRestartEvents','EventWindowStart','EventWindowEnd','StorageCoverageStart','StorageMigrationDate','StorageBeforeMigration','StorageAfterMigration'
function Export-Report($items,$name,$fields) {
    $path=Join-Path $OutputPath $name
    if ($items.Count) { $items | Select-Object $fields | Export-Csv $path -NoTypeInformation -Encoding UTF8 }
    else { ($fields -join ',') | Set-Content $path -Encoding UTF8 }
}
Export-Report $health 'ServerHealth.csv' $columns
Export-Report $diagnostics 'DiagnosticChecks.csv' @('ComputerName','Check','Status','ExitCode','Detail')
Export-Report $evidence 'CorruptionEvidence.csv' @('ComputerName','Source','Path','Text')
Export-Report $patches 'PatchFailures.csv' @('ComputerName','Date','Title','ResultCode','HResult','ClientApplicationID')
Export-Report $events 'SystemEvents.csv' @('ComputerName','TimeCreated','ID','Provider','Level','RecordId','Message')
Export-Report $errors 'CollectionErrors.csv' @('ComputerName','Check','Error')
Export-Report @($health | Where-Object HealthStatus -eq 'Critical') 'CriticalServers.csv' $columns
Export-Report @($health | Where-Object DeepScanRecommended -eq $true) 'DeepScanCandidates.csv' $columns
$summary=@($health | Select-Object ComputerName,Target,DiagnosticLevel,ServicingLogMatches,SfcStatus,HealthStatus,OSHealth,PatchHealth,StorageHealth,RetentionHealth,ComponentStoreStatus,PatchAgeDays,CorruptionErrorCount,StorageEvents24h,StorageEvents7d,StorageEvents30d,PendingReboot,SystemLogDays,ApplicationLogDays,HealthReasons,RecommendedAction)
Export-Report $summary 'ManagementSummary.csv' @('ComputerName','Target','DiagnosticLevel','OverallHealth','DiagnosticStatus','ElapsedSeconds','SfcEvidenceStatus','AffectedFileCount','AffectedDriverCount','DriverIntegrityStatus','ServicingLogMatches','SfcStatus','HealthStatus','OSHealth','PatchHealth','StorageHealth','RetentionHealth','ComponentStoreStatus','PatchAgeDays','CorruptionErrorCount','StorageEvents24h','StorageEvents7d','StorageEvents30d','PendingReboot','SystemLogDays','ApplicationLogDays','HealthReasons','RecommendedAction')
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
