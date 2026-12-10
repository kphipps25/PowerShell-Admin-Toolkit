#requires -Version 5.1
[CmdletBinding()]
param([ValidateRange(1,3650)][int]$Days=365,[datetime]$StartDate=[datetime]::MinValue)
$start=if ($StartDate -ne [datetime]::MinValue) { $StartDate } else { (Get-Date).AddDays(-$Days) }
if ($start -gt (Get-Date)) { throw 'StartDate cannot be in the future.' }
$ids=7,9,11,15,41,51,55,57,98,129,140,153,157,1001,1074,6008
try {
    Get-WinEvent -FilterHashtable @{LogName='System'; ID=$ids; StartTime=$start} -ErrorAction Stop |
        Where-Object {
            $_.Id -in 41,6008,1074,1001 -or
            $_.ProviderName -match 'disk|ntfs|stor|volmgr|partmgr|iastor|vhd|nvme|registry'
        } | ForEach-Object {
            [pscustomobject]@{
                ComputerName=$env:COMPUTERNAME; TimeCreated=$_.TimeCreated
                ID=$_.Id; Provider=$_.ProviderName; Level=$_.Level; RecordId=$_.RecordId; Message=$_.Message
            }
        }
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
}
