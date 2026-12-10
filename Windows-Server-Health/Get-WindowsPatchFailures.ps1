#requires -Version 5.1
[CmdletBinding()]
param([ValidateRange(1,3650)][int]$Days=365,[switch]$IncludeSuccess)
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$count = $searcher.GetTotalHistoryCount()
$cutoff = (Get-Date).AddDays(-$Days)
for ($i=0; $i -lt $count; $i+=100) {
    $batch = $searcher.QueryHistory($i,[Math]::Min(100,$count-$i))
    foreach ($entry in $batch) {
        if ($entry.Date -ge $cutoff -and $entry.Operation -eq 1 -and ($entry.ResultCode -in 3,4,5 -or ($IncludeSuccess -and $entry.ResultCode -eq 2))) {
            [pscustomobject]@{
                ComputerName=$env:COMPUTERNAME; Date=$entry.Date
                Title=$entry.Title; ResultCode=[int]$entry.ResultCode
                HResult=('0x{0:X8}' -f [int]$entry.HResult)
                ClientApplicationID=$entry.ClientApplicationID
            }
        }
    }
}
