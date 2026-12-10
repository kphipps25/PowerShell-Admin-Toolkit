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
    param($days,$stale,$scan,$patchCode,$eventCode)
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
    }
    $errs=New-Object 'System.Collections.Generic.List[object]'
    function RecordError($check,$message) {
        $errs.Add([pscustomobject]@{ComputerName=$env:COMPUTERNAME; Check=$check; Error=$message})
    }
    try {
        $os=Get-CimInstance Win32_OperatingSystem
        $cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $h.OS=$os.Caption; $h.Build="$($os.BuildNumber).$($cv.UBR)"; $h.LastBoot=$os.LastBootUpTime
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
    $p=@(); $e=@()
    try {
        $s=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $n=$s.GetTotalHistoryCount()
        if ($n -gt 0) { $h.UpdateHistoryOldest=$s.QueryHistory($n-1,1).Item(0).Date }
        $p=@(& ([scriptblock]::Create($patchCode)) -Days $days)
        $h.PatchFailureCount=$p.Count
    } catch { RecordError 'Update history' $_.Exception.Message }
    try {
        $e=@(& ([scriptblock]::Create($eventCode)) -Days $days)
        $h.EventCount=$e.Count
    } catch { RecordError 'System events' $_.Exception.Message }
    try {
        $h.DismMode=if ($scan) {'ScanHealth'} else {'CheckHealth'}
        $output=& "$env:windir\System32\dism.exe" /Online /Cleanup-Image "/$($h.DismMode)" 2>&1
        $h.DismExitCode=$LASTEXITCODE
        $h.DismOutput=($output | Out-String).Trim()
    } catch { RecordError 'DISM' $_.Exception.Message }
    $h.CollectionErrors=$errs.Count
    if ($errs.Count) { $h.Status='Partial' }
    [pscustomobject]@{Health=[pscustomobject]$h; Patches=$p; Events=$e; Errors=@($errs.ToArray())}
}
foreach ($target in $ComputerName) {
    Write-Host "Auditing $target"
    try {
        $r=Invoke-Command -ComputerName $target -ScriptBlock $remote -ArgumentList $Days,$StaleDays,([bool]$ScanHealth),$patchCode,$eventCode
        $r.Health.Target=$target
        $health.Add($r.Health)
        foreach ($p in $r.Patches) { $patches.Add($p) }
        foreach ($e in $r.Events) { $events.Add($e) }
        foreach ($err in $r.Errors) { $errors.Add($err) }
    } catch {
        $health.Add([pscustomobject]@{ComputerName=$target; Target=$target; CollectedAt=Get-Date; Status='Connection/collection failed'})
        $errors.Add([pscustomobject]@{ComputerName=$target; Check='Remoting'; Error=$_.Exception.Message})
    }
}
# Normalize columns even if first target fails.
$columns='ComputerName','Target','CollectedAt','Status','OS','Build','Manufacturer','Model','LastBoot','FreeGB','LastHotfix','LastHotfixDate','PatchAgeDays','PatchStale','PendingReboot','CcmExecStatus','SystemLogOldest','UpdateHistoryOldest','ComponentsLastWrite','ComponentsBytes','DismMode','DismExitCode','DismOutput','PatchFailureCount','EventCount','CollectionErrors'
function Export-Report($items,$name,$fields) {
    $path=Join-Path $OutputPath $name
    if ($items.Count) { $items | Select-Object $fields | Export-Csv $path -NoTypeInformation -Encoding UTF8 }
    else { ($fields -join ',') | Set-Content $path -Encoding UTF8 }
}
Export-Report $health 'ServerHealth.csv' $columns
Export-Report $patches 'PatchFailures.csv' @('ComputerName','Date','Title','ResultCode','HResult','ClientApplicationID')
Export-Report $events 'SystemEvents.csv' @('ComputerName','TimeCreated','ID','Provider','Message')
Export-Report $errors 'CollectionErrors.csv' @('ComputerName','Check','Error')
Write-Host "Reports: $OutputPath"
