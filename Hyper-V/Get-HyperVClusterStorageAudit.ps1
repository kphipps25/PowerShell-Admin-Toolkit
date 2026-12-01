#Requires -Version 5.1
<#
.SYNOPSIS
Read-only Hyper-V CSV storage allocation audit.
.DESCRIPTION
Inventories registered VMs on every cluster node, including powered-off VMs.
Counts virtual capacity once per base disk and reports checkpoint chains separately.
Cross-volume differencing chains, shared parents and scan failures require review.
All GB/TB values use binary units. No guest filesystem or SAN thin-pool inspection.
.EXAMPLE
.\Get-HyperVClusterStorageAudit.ps1 -ClusterName Cluster01
#>
[CmdletBinding()]
param(
    [string]$ClusterName,
    [string]$OutputPath = '.\ClusterStorageReports',
    [ValidateRange(1,99)][int]$LowFreePercent = 15
)
$ErrorActionPreference = 'Stop'
Import-Module FailoverClusters
Import-Module Hyper-V
if (-not $ClusterName) { $ClusterName = Read-Host 'Enter cluster name' }
$cluster = Get-Cluster -Name $ClusterName
$nodes = @(Get-ClusterNode -Cluster $cluster.Name)
$volumes = @(foreach ($csv in Get-ClusterSharedVolume -Cluster $cluster.Name) {
    foreach ($info in $csv.SharedVolumeInfo) {
        [pscustomobject]@{
            Name = $csv.Name
            Path = $info.FriendlyVolumeName.TrimEnd('\')
            State = [string]$csv.State
            Total = $info.Partition.Size
            Free = $info.Partition.FreeSpace
        }
    }
})
if (-not $volumes.Count) { throw 'No CSVs found.' }
$issues = New-Object System.Collections.Generic.List[object]
$attachments = New-Object System.Collections.Generic.List[object]
$files = @{}
$bases = @{}
$seenVM = @{}
function Add-Issue($Node,$VM,$Path,$Message) {
    $issues.Add([pscustomobject]@{Node=$Node; VM=$VM; Path=$Path; Message=$Message})
    Write-Warning "$Node $VM $Path : $Message"
}
function Find-Volume([string]$Path) {
    if (-not $Path) { return }
    $volumes | Where-Object {
        $Path.StartsWith(($_.Path + '\'), [StringComparison]::OrdinalIgnoreCase)
    } | Sort-Object { $_.Path.Length } -Descending | Select-Object -First 1
}
function To-TB($Bytes) { [math]::Round(([double]$Bytes / 1TB),3) }
foreach ($node in $nodes) {
    $hostName = $node.Name
    Write-Host "Scanning $hostName..."
    try { $vms = @(Get-VM -ComputerName $hostName) }
    catch { Add-Issue $hostName '' '' $_.Exception.Message; continue }
    foreach ($vm in $vms) {
        $id = [string]$vm.Id
        if ($seenVM.ContainsKey($id)) {
            Add-Issue $hostName $vm.Name '' 'VM seen on multiple nodes; possible live migration. Rerun during stable placement.'
            continue
        }
        $seenVM[$id] = $true
        try { $disks = @(Get-VMHardDiskDrive -VM $vm) }
        catch { Add-Issue $hostName $vm.Name '' $_.Exception.Message; continue }
        foreach ($disk in $disks) {
            if (-not $disk.Path) {
                Add-Issue $hostName $vm.Name '' 'Disk has no file path (possible pass-through disk).'
                continue
            }
            $path = $disk.Path
            $chain = @()
            $visited = @{}
            try {
                while ($path) {
                    if ($visited.ContainsKey($path)) { throw 'Circular parent chain detected.' }
                    $visited[$path] = $true
                    $vhd = Get-VHD -ComputerName $hostName -Path $path
                    $vol = Find-Volume $vhd.Path
                    $entry = [pscustomobject]@{
                        Path = $vhd.Path
                        VolumePath = if ($vol) { $vol.Path } else { '' }
                        Type = [string]$vhd.VhdType
                        Size = [long]$vhd.Size
                        FileSize = [long]$vhd.FileSize
                    }
                    $chain += $entry
                    $files[$entry.Path] = $entry
                    $path = $vhd.ParentPath
                    if ($path -and -not [IO.Path]::IsPathRooted($path)) {
                        $path = Join-Path (Split-Path $vhd.Path -Parent) $path
                    }
                }
                $leaf = $chain[0]
                $base = $chain[-1]
                $counted = -not $bases.ContainsKey($base.Path)
                if ($counted) { $bases[$base.Path] = $base }
                else { Add-Issue $hostName $vm.Name $disk.Path 'Shared/repeated base disk; allocation counted once. Independent differencing growth may be higher.' }
                if ($chain.Count -gt 1) {
                    Add-Issue $hostName $vm.Name $disk.Path 'Differencing/checkpoint chain: additional growth not included in base allocation.'
                }
                if (@($chain.VolumePath | Sort-Object -Unique).Count -gt 1) {
                    Add-Issue $hostName $vm.Name $disk.Path 'Chain spans volumes; base allocation attributed to base volume.'
                }
                if (-not $base.VolumePath -or -not $leaf.VolumePath) {
                    Add-Issue $hostName $vm.Name $disk.Path 'Disk outside discovered CSV paths; excluded from corresponding CSV totals.'
                }
                $attachments.Add([pscustomobject]@{
                    VM=$vm.Name; VMId=$id; Host=$hostName; VMState=[string]$vm.State
                    DiskPath=$leaf.Path; DiskType=$leaf.Type; LeafVolume=$leaf.VolumePath
                    BasePath=$base.Path; AllocationVolume=$base.VolumePath
                    AllocatedBytes=$leaf.Size; AllocatedTB=(To-TB $leaf.Size)
                    LeafFileTB=(To-TB $leaf.FileSize); ChainFileTB=(To-TB (($chain | Measure-Object FileSize -Sum).Sum))
                    CheckpointOrDifferencing=($chain.Count -gt 1); BaseCounted=$counted
                })
            } catch { Add-Issue $hostName $vm.Name $disk.Path $_.Exception.Message }
        }
    }
}
$summary = @(foreach ($vol in $volumes) {
    $baseDisks = @($bases.Values | Where-Object VolumePath -eq $vol.Path)
    $volumeFiles = @($files.Values | Where-Object VolumePath -eq $vol.Path)
    $allocated = [double](($baseDisks | Measure-Object Size -Sum).Sum)
    $fileBytes = [double](($volumeFiles | Measure-Object FileSize -Sum).Sum)
    $growth = [double]0
    foreach ($base in $baseDisks) {
        if ($base.Type -eq 'Dynamic') { $growth += [math]::Max(0,($base.Size - $base.FileSize)) }
    }
    $valid = ($vol.Total -gt 0 -and $null -ne $vol.Free -and $vol.State -eq 'Online')
    if (-not $valid) { Add-Issue '' '' $vol.Path 'CSV capacity unavailable or volume not online.' }
    $pctFree = if ($valid) { [math]::Round(100 * $vol.Free / $vol.Total,2) }
    $pctAllocated = if ($valid) { [math]::Round(100 * $allocated / $vol.Total,2) }
    $projectedFree = if ($valid) { $vol.Free - $growth }
    $risk = if (-not $valid) {'UNKNOWN'} elseif ($allocated -gt $vol.Total -or $projectedFree -lt 0) {'OVERCOMMITTED'} elseif ($pctFree -lt $LowFreePercent) {'LOW FREE'} else {'OK - measured only'}
    [pscustomobject]@{
        Cluster=$cluster.Name; Volume=$vol.Name; Path=$vol.Path; State=$vol.State
        TotalTB=if ($valid) {To-TB $vol.Total}
        FreeTB=if ($valid) {To-TB $vol.Free}
        UsedTB=if ($valid) {To-TB ($vol.Total-$vol.Free)}
        FreePercent=$pctFree
        VMCount=@($attachments | Where-Object { $_.AllocationVolume -eq $vol.Path -or $_.LeafVolume -eq $vol.Path } | Select-Object -ExpandProperty VMId -Unique).Count
        BaseDiskCount=$baseDisks.Count
        AllocatedTB=To-TB $allocated
        AllocatedPercent=$pctAllocated
        OverallocatedTB=if ($valid) {To-TB ([math]::Max(0,$allocated-$vol.Total))}
        KnownVHDFileTB=To-TB $fileBytes
        DynamicBaseGrowthTB=To-TB $growth
        ProjectedFreeTB=if ($valid) {To-TB $projectedFree}
        Risk=$risk
    }
})
foreach ($row in $summary) {
    $row | Add-Member NoteProperty AuditStatus $(if ($issues.Count) {'REVIEW WARNINGS'} else {'Complete - registered disks'})
}
$folder = Join-Path $OutputPath ("{0}_{1}" -f $cluster.Name,(Get-Date -Format 'yyyyMMdd_HHmmss'))
New-Item -ItemType Directory -Path $folder -Force | Out-Null
$summary | Export-Csv (Join-Path $folder 'VolumeSummary.csv') -NoTypeInformation -Encoding UTF8
$attachments | Export-Csv (Join-Path $folder 'VMDiskDetail.csv') -NoTypeInformation -Encoding UTF8
$files.Values | Export-Csv (Join-Path $folder 'VHDFileInventory.csv') -NoTypeInformation -Encoding UTF8
if ($issues.Count) { $issues | Export-Csv (Join-Path $folder 'AuditWarnings.csv') -NoTypeInformation -Encoding UTF8 }
else { 'Node,VM,Path,Message' | Set-Content (Join-Path $folder 'AuditWarnings.csv') -Encoding UTF8 }
$summary | Sort-Object AllocatedPercent -Descending | Format-Table Volume,TotalTB,FreeTB,AllocatedTB,AllocatedPercent,ProjectedFreeTB,Risk -AutoSize
Write-Host "Reports: $folder"
Write-Host "VMs inventoried: $($seenVM.Count); warnings: $($issues.Count)"
if ($issues.Count) { Write-Warning 'Review AuditWarnings.csv before relying on capacity totals.' }
