#Requires -Version 5.1
<#
.SYNOPSIS
Read-only Hyper-V CSV storage allocation audit (v2.3).
Default reserve: 25 percent. Fixed and dynamic disks counted at maximum virtual size.
Non-CSV physical disks are inventoried separately and flagged for review.
Projected capacity assumes growth of dynamic base disks only; checkpoint growth is excluded.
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
    [ValidateRange(1,99)][int]$LowFreePercent = 25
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
$checkpointRows = New-Object System.Collections.Generic.List[object]
$checkpointIds = @{}
$passThrough = New-Object System.Collections.Generic.List[object]
$vmFiles = @{}
function Add-Issue($Node,$VM,$Path,$Message) {
    $issues.Add([pscustomobject]@{Node=$Node; VM=$VM; Path=$Path; Message=$Message})
    Write-Warning "$Node $VM $Path : $Message"
}
$csvNames = @(Get-ClusterSharedVolume -Cluster $cluster.Name | Select-Object -ExpandProperty Name)
$nonCsvDisks = @(Get-ClusterResource -Cluster $cluster.Name | Where-Object {
    [string]$_.ResourceType -eq 'Physical Disk' -and $_.Name -notin $csvNames
} | ForEach-Object {
    [pscustomobject]@{Cluster=$cluster.Name; Name=$_.Name; State=[string]$_.State; OwnerGroup=[string]$_.OwnerGroup; OwnerNode=[string]$_.OwnerNode}
})
$witnessName = ''
try {
    $quorum = Get-ClusterQuorum -Cluster $cluster.Name
    if ($quorum.QuorumResource) { $witnessName = [string]$quorum.QuorumResource.Name; if (-not $witnessName) { $witnessName = [string]$quorum.QuorumResource } }
} catch { Add-Issue '' '' '' ('Quorum lookup failed: ' + $_.Exception.Message) }
foreach ($resource in $nonCsvDisks) {
    $isWitness = ($resource.Name -eq $witnessName)
    $resource | Add-Member NoteProperty IsQuorumWitness $isWitness
    if ($isWitness) { Write-Host "Quorum witness: $($resource.Name) (excluded)"; continue }
    Add-Issue $resource.OwnerNode '' $resource.Name 'Non-CSV physical disk detected; may be witness, available storage or workload disk. Capacity not included in CSV report.'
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
        # Enumerate checkpoint objects and their disk paths separately from active attachments.
        try {
            $snapshots = @(Get-VMSnapshot -VM $vm)
            foreach ($snap in $snapshots) {
                $snapId = "$id/$($snap.Id)"
                $checkpointIds[$snapId] = $true
                $snapVolumes = @{}
                try {
                    foreach ($sd in @(Get-VMHardDiskDrive -VMSnapshot $snap)) {
                        $sp = $sd.Path
                        $sv = @{}
                        while ($sp) {
                            if ($sv.ContainsKey($sp)) { throw 'Circular checkpoint disk chain.' }
                            $sv[$sp] = $true
                            $sh = Get-VHD -ComputerName $hostName -Path $sp
                            $cv = Find-Volume $sh.Path
                            if ($cv) { $snapVolumes[$cv.Path] = $true }
                            $entry = [pscustomobject]@{
                                Path=$sh.Path; VolumePath=$(if ($cv) {$cv.Path} else {''})
                                Type=[string]$sh.VhdType; Size=[long]$sh.Size; FileSize=[long]$sh.FileSize
                            }
                            $files[$entry.Path] = $entry
                            $vmFiles["$id|$($entry.Path)"] = [pscustomobject]@{VM=$vm.Name; VMId=$id; File=$entry}
                            $sp = $sh.ParentPath
                            if ($sp -and -not [IO.Path]::IsPathRooted($sp)) { $sp = Join-Path (Split-Path $sh.Path -Parent) $sp }
                        }
                    }
                } catch { Add-Issue $hostName $vm.Name '' ('Checkpoint disk scan: ' + $_.Exception.Message) }
                $locations = @($snapVolumes.Keys)
                if (-not $locations.Count) { $locations = @('UNMAPPED') }
                foreach ($location in $locations) {
                    $checkpointRows.Add([pscustomobject]@{
                        VM=$vm.Name; VMId=$id; Host=$hostName; CheckpointId=$snapId
                        Name=$snap.Name; Type=[string]$snap.SnapshotType; Created=$snap.CreationTime
                        AgeDays=[math]::Round(((Get-Date)-$snap.CreationTime).TotalDays,1)
                        VolumePath=$location
                    })
                }
            }
        } catch { Add-Issue $hostName $vm.Name '' ('Checkpoint inventory: ' + $_.Exception.Message) }
        try { $disks = @(Get-VMHardDiskDrive -VM $vm) }
        catch { Add-Issue $hostName $vm.Name '' $_.Exception.Message; continue }
        foreach ($disk in $disks) {
            if (-not $disk.Path) {
                $passThrough.Add([pscustomobject]@{VM=$vm.Name; Host=$hostName; DiskNumber=$disk.DiskNumber; ControllerType=$disk.ControllerType; ControllerNumber=$disk.ControllerNumber; ControllerLocation=$disk.ControllerLocation})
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
                        VolumePath = $(if ($vol) { $vol.Path } else { '' })
                        Type = [string]$vhd.VhdType
                        Size = [long]$vhd.Size
                        FileSize = [long]$vhd.FileSize
                    }
                    $chain += $entry
                    $files[$entry.Path] = $entry
                    $vmFiles["$id|$($entry.Path)"] = [pscustomobject]@{VM=$vm.Name; VMId=$id; File=$entry}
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
                    BasePath=$base.Path; BaseDiskType=$base.Type; AllocationVolume=$base.VolumePath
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
    $diffFiles = @($volumeFiles | Where-Object { $_.Type -eq 'Differencing' })
    $avhdFiles = @($diffFiles | Where-Object { $_.Path -match '\.avhdx?(($baseDisks | Measure-Object Size -Sum).Sum)
    $fixedAllocated = [double](($baseDisks | Where-Object Type -eq 'Fixed' | Measure-Object Size -Sum).Sum)
    $dynamicAllocated = [double](($baseDisks | Where-Object Type -eq 'Dynamic' | Measure-Object Size -Sum).Sum)
    $fileBytes = [double](($volumeFiles | Measure-Object FileSize -Sum).Sum)
    $growth = [double]0
    foreach ($base in $baseDisks) {
        if ($base.Type -eq 'Dynamic') { $growth += [math]::Max([double]0, [double](($base.Size - $base.FileSize))) }
    }
    $valid = ($vol.Total -gt 0 -and $null -ne $vol.Free -and $vol.State -eq 'Online')
    if (-not $valid) { Add-Issue '' '' $vol.Path 'CSV capacity unavailable or volume not online.' }
    $pctFree = if ($valid) { [math]::Round(100 * $vol.Free / $vol.Total,2) }
    $pctAllocated = if ($valid) { [math]::Round(100 * $allocated / $vol.Total,2) }
    $projectedFree = if ($valid) { $vol.Free - $growth }
    $reserve = if ($valid) { [double]$vol.Total * $LowFreePercent / 100 }
    $maxAllocation = if ($valid) { $vol.Total - $reserve }
    $projectedPct = if ($valid) { [math]::Round(100 * $projectedFree / $vol.Total,2) }
    $currentRisk = if (-not $valid) {'UNKNOWN'} elseif ($vol.Free -lt $reserve) {'LOW FREE'} else {'OK'}
    $projectedRisk = if (-not $valid) {'UNKNOWN'} elseif ($projectedFree -lt 0) {'OVERCOMMITTED'} elseif ($projectedFree -lt $reserve) {'BELOW RESERVE'} else {'OK - estimated'}
    $allocationRisk = if (-not $valid) {'UNKNOWN'} elseif ($allocated -gt $vol.Total) {'OVERCOMMITTED'} elseif ($allocated -gt $maxAllocation) {'ABOVE ALLOCATION LIMIT'} else {'OK'}
    $risk = if (-not $valid) {'UNKNOWN'} elseif ($allocated -gt $vol.Total -or $projectedFree -lt 0) {'OVERCOMMITTED'} elseif ($vol.Free -lt $reserve) {'LOW FREE'} elseif ($projectedFree -lt $reserve -or $allocated -gt $maxAllocation) {'AT RISK'} else {'OK - measured only'}
    [pscustomobject]@{
        Cluster=$cluster.Name; Volume=$vol.Name; Path=$vol.Path; State=$vol.State
        TotalTB=$(if ($valid) {To-TB $vol.Total})
        FreeTB=$(if ($valid) {To-TB $vol.Free})
        UsedTB=$(if ($valid) {To-TB ($vol.Total-$vol.Free)})
        FreePercent=$pctFree
        VMCount=@($attachments | Where-Object { $_.AllocationVolume -eq $vol.Path -or $_.LeafVolume -eq $vol.Path } | Select-Object -ExpandProperty VMId -Unique).Count
        BaseDiskCount=$baseDisks.Count
        FixedAllocatedTB=To-TB $fixedAllocated
        DynamicAllocatedTB=To-TB $dynamicAllocated
        OtherAllocatedTB=To-TB ($allocated-$fixedAllocated-$dynamicAllocated)
        AllocatedTB=To-TB $allocated
        RequiredFreePercent=$LowFreePercent
        RequiredFreeTB=$(if ($valid) {To-TB $reserve})
        RecommendedMaxAllocationTB=$(if ($valid) {To-TB $maxAllocation})
        AboveAllocationLimitTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($allocated-$maxAllocation)))})
        CurrentReserveShortfallTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($reserve-$vol.Free)))})
        AllocatedPercent=$pctAllocated
        OverallocatedTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($allocated-$vol.Total)))})
        CheckpointCount=$checkpointCount
        AVHDXFileCount=$avhdFiles.Count
        AVHDXSizeGB=[math]::Round(([double](($avhdFiles | Measure-Object FileSize -Sum).Sum)/1GB),2)
        AVHDXSizeTB=To-TB (($avhdFiles | Measure-Object FileSize -Sum).Sum)
        DifferencingFileCount=$diffFiles.Count
        DifferencingFileTB=To-TB (($diffFiles | Measure-Object FileSize -Sum).Sum)
        KnownVHDFileTB=To-TB $fileBytes
        DynamicBaseGrowthTB=To-TB $growth
        ProjectedFreeTB=$(if ($valid) {To-TB $projectedFree})
        ProjectedFreePercent=$projectedPct
        ProjectedReserveShortfallTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($reserve-$projectedFree)))})
        CurrentRisk=$currentRisk
        AllocationRisk=$allocationRisk
        ProjectedRisk=$projectedRisk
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
if ($nonCsvDisks.Count) { $nonCsvDisks | Export-Csv (Join-Path $folder 'NonCSVClusterDisks.csv') -NoTypeInformation -Encoding UTF8 }
else { 'Cluster,Name,State,OwnerGroup,OwnerNode' | Set-Content (Join-Path $folder 'NonCSVClusterDisks.csv') -Encoding UTF8 }
# VM/volume report: shared files are counted once per VM, not additive across VMs.
$vmSummary = @(foreach ($group in ($vmFiles.Values | Where-Object {$_.File.VolumePath} | Group-Object VMId, {$_.File.VolumePath})) {
    $items = @($group.Group)
    $vpath = $items[0].File.VolumePath
    $vmid = $items[0].VMId
    $attachedBases = @($attachments | Where-Object {$_.VMId -eq $vmid -and $_.AllocationVolume -eq $vpath} | Select-Object -ExpandProperty BasePath -Unique)
    $vf = @($items | ForEach-Object {$_.File})
    $vb = @($vf | Where-Object {$_.Path -in $attachedBases})
    $vg = [double]0
    foreach ($b in $vb) { if ($b.Type -eq 'Dynamic') {$vg += [math]::Max([double]0,[double]($b.Size-$b.FileSize))} }
    $vd = @($vf | Where-Object Type -eq 'Differencing')
    [pscustomobject]@{
        VM=$items[0].VM; VMId=$vmid; VolumePath=$vpath; BaseDiskCount=$vb.Count
        AllocatedTB=To-TB (($vb | Measure-Object Size -Sum).Sum)
        CurrentFileTB=To-TB (($vf | Measure-Object FileSize -Sum).Sum)
        PotentialBaseGrowthTB=To-TB $vg
        DifferencingFileCount=$vd.Count
        DifferencingFileTB=To-TB (($vd | Measure-Object FileSize -Sum).Sum)
        SharedFilesMayOverlap=$true
    }
})
function Export-Report($Rows,$Name,$Header) {
    $dest = Join-Path $folder $Name
    if (@($Rows).Count -gt 0) { $Rows | Export-Csv $dest -NoTypeInformation -Encoding UTF8 }
    else { $Header | Set-Content $dest -Encoding UTF8 }
}
Export-Report $vmSummary 'VMStorageSummary.csv' 'VM,VMId,VolumePath,BaseDiskCount,AllocatedTB,CurrentFileTB,PotentialBaseGrowthTB,DifferencingFileCount,DifferencingFileTB,SharedFilesMayOverlap'
Export-Report $checkpointRows 'CheckpointDetail.csv' 'VM,VMId,Host,CheckpointId,Name,Type,Created,AgeDays,VolumePath'
Export-Report @($files.Values | Where-Object Type -eq 'Differencing') 'CheckpointDiskInventory.csv' 'Path,VolumePath,Type,Size,FileSize'
Export-Report $passThrough 'PassThroughDiskCandidates.csv' 'VM,Host,DiskNumber,ControllerType,ControllerNumber,ControllerLocation'
$onlineVolumes = @($summary | Where-Object {$null -ne $_.TotalTB})
$clusterSummary = [pscustomobject]@{
    Cluster=$cluster.Name; VMCount=$seenVM.Count; VolumeCount=$summary.Count
    CapacityMeasuredVolumes=$onlineVolumes.Count
    TotalTB=To-TB (($volumes | Where-Object {$_.State -eq 'Online' -and $_.Total -gt 0 -and $null -ne $_.Free} | Measure-Object Total -Sum).Sum)
    FreeTB=To-TB (($volumes | Where-Object {$_.State -eq 'Online' -and $_.Total -gt 0 -and $null -ne $_.Free} | Measure-Object Free -Sum).Sum)
    AllocatedTB=To-TB (($bases.Values | Where-Object VolumePath | Measure-Object Size -Sum).Sum)
    UniqueCheckpointCount=$checkpointIds.Count
    AVHDXFileCount=@($files.Values | Where-Object {$_.VolumePath -and $_.Type -eq 'Differencing' -and $_.Path -match '\.avhdx? -Descending | Format-Table Volume,TotalTB,FreePercent,AllocatedTB,AllocatedPercent,CheckpointCount,AVHDXSizeGB,Risk -AutoSize
Write-Host "Reports: $folder"
Write-Host "VMs inventoried: $($seenVM.Count); warnings: $($issues.Count)"
if ($issues.Count) { Write-Warning 'Review AuditWarnings.csv before relying on capacity totals.' }
 })
    $checkpointCount = @($checkpointRows | Where-Object VolumePath -eq $vol.Path | Select-Object -ExpandProperty CheckpointId -Unique).Count
    $allocated = [double](($baseDisks | Measure-Object Size -Sum).Sum)
    $fixedAllocated = [double](($baseDisks | Where-Object Type -eq 'Fixed' | Measure-Object Size -Sum).Sum)
    $dynamicAllocated = [double](($baseDisks | Where-Object Type -eq 'Dynamic' | Measure-Object Size -Sum).Sum)
    $fileBytes = [double](($volumeFiles | Measure-Object FileSize -Sum).Sum)
    $growth = [double]0
    foreach ($base in $baseDisks) {
        if ($base.Type -eq 'Dynamic') { $growth += [math]::Max([double]0, [double](($base.Size - $base.FileSize))) }
    }
    $valid = ($vol.Total -gt 0 -and $null -ne $vol.Free -and $vol.State -eq 'Online')
    if (-not $valid) { Add-Issue '' '' $vol.Path 'CSV capacity unavailable or volume not online.' }
    $pctFree = if ($valid) { [math]::Round(100 * $vol.Free / $vol.Total,2) }
    $pctAllocated = if ($valid) { [math]::Round(100 * $allocated / $vol.Total,2) }
    $projectedFree = if ($valid) { $vol.Free - $growth }
    $reserve = if ($valid) { [double]$vol.Total * $LowFreePercent / 100 }
    $maxAllocation = if ($valid) { $vol.Total - $reserve }
    $projectedPct = if ($valid) { [math]::Round(100 * $projectedFree / $vol.Total,2) }
    $currentRisk = if (-not $valid) {'UNKNOWN'} elseif ($vol.Free -lt $reserve) {'LOW FREE'} else {'OK'}
    $projectedRisk = if (-not $valid) {'UNKNOWN'} elseif ($projectedFree -lt 0) {'OVERCOMMITTED'} elseif ($projectedFree -lt $reserve) {'BELOW RESERVE'} else {'OK - estimated'}
    $allocationRisk = if (-not $valid) {'UNKNOWN'} elseif ($allocated -gt $vol.Total) {'OVERCOMMITTED'} elseif ($allocated -gt $maxAllocation) {'ABOVE ALLOCATION LIMIT'} else {'OK'}
    $risk = if (-not $valid) {'UNKNOWN'} elseif ($allocated -gt $vol.Total -or $projectedFree -lt 0) {'OVERCOMMITTED'} elseif ($vol.Free -lt $reserve) {'LOW FREE'} elseif ($projectedFree -lt $reserve -or $allocated -gt $maxAllocation) {'AT RISK'} else {'OK - measured only'}
    [pscustomobject]@{
        Cluster=$cluster.Name; Volume=$vol.Name; Path=$vol.Path; State=$vol.State
        TotalTB=$(if ($valid) {To-TB $vol.Total})
        FreeTB=$(if ($valid) {To-TB $vol.Free})
        UsedTB=$(if ($valid) {To-TB ($vol.Total-$vol.Free)})
        FreePercent=$pctFree
        VMCount=@($attachments | Where-Object { $_.AllocationVolume -eq $vol.Path -or $_.LeafVolume -eq $vol.Path } | Select-Object -ExpandProperty VMId -Unique).Count
        BaseDiskCount=$baseDisks.Count
        FixedAllocatedTB=To-TB $fixedAllocated
        DynamicAllocatedTB=To-TB $dynamicAllocated
        OtherAllocatedTB=To-TB ($allocated-$fixedAllocated-$dynamicAllocated)
        AllocatedTB=To-TB $allocated
        RequiredFreePercent=$LowFreePercent
        RequiredFreeTB=$(if ($valid) {To-TB $reserve})
        RecommendedMaxAllocationTB=$(if ($valid) {To-TB $maxAllocation})
        AboveAllocationLimitTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($allocated-$maxAllocation)))})
        CurrentReserveShortfallTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($reserve-$vol.Free)))})
        AllocatedPercent=$pctAllocated
        OverallocatedTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($allocated-$vol.Total)))})
        KnownVHDFileTB=To-TB $fileBytes
        DynamicBaseGrowthTB=To-TB $growth
        ProjectedFreeTB=$(if ($valid) {To-TB $projectedFree})
        ProjectedFreePercent=$projectedPct
        ProjectedReserveShortfallTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($reserve-$projectedFree)))})
        CurrentRisk=$currentRisk
        AllocationRisk=$allocationRisk
        ProjectedRisk=$projectedRisk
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
if ($nonCsvDisks.Count) { $nonCsvDisks | Export-Csv (Join-Path $folder 'NonCSVClusterDisks.csv') -NoTypeInformation -Encoding UTF8 }
else { 'Cluster,Name,State,OwnerGroup,OwnerNode' | Set-Content (Join-Path $folder 'NonCSVClusterDisks.csv') -Encoding UTF8 }
$summary | Sort-Object AllocatedPercent -Descending | Format-Table Volume,TotalTB,FreePercent,AllocatedTB,AllocatedPercent,ProjectedFreePercent,Risk -AutoSize
Write-Host "Reports: $folder"
Write-Host "VMs inventoried: $($seenVM.Count); warnings: $($issues.Count)"
if ($issues.Count) { Write-Warning 'Review AuditWarnings.csv before relying on capacity totals.' }
}).Count
    AVHDXSizeTB=To-TB (($files.Values | Where-Object {$_.VolumePath -and $_.Type -eq 'Differencing' -and $_.Path -match '\.avhdx? -Descending | Format-Table Volume,TotalTB,FreePercent,AllocatedTB,AllocatedPercent,ProjectedFreePercent,Risk -AutoSize
Write-Host "Reports: $folder"
Write-Host "VMs inventoried: $($seenVM.Count); warnings: $($issues.Count)"
if ($issues.Count) { Write-Warning 'Review AuditWarnings.csv before relying on capacity totals.' }
 })
    $checkpointCount = @($checkpointRows | Where-Object VolumePath -eq $vol.Path | Select-Object -ExpandProperty CheckpointId -Unique).Count
    $allocated = [double](($baseDisks | Measure-Object Size -Sum).Sum)
    $fixedAllocated = [double](($baseDisks | Where-Object Type -eq 'Fixed' | Measure-Object Size -Sum).Sum)
    $dynamicAllocated = [double](($baseDisks | Where-Object Type -eq 'Dynamic' | Measure-Object Size -Sum).Sum)
    $fileBytes = [double](($volumeFiles | Measure-Object FileSize -Sum).Sum)
    $growth = [double]0
    foreach ($base in $baseDisks) {
        if ($base.Type -eq 'Dynamic') { $growth += [math]::Max([double]0, [double](($base.Size - $base.FileSize))) }
    }
    $valid = ($vol.Total -gt 0 -and $null -ne $vol.Free -and $vol.State -eq 'Online')
    if (-not $valid) { Add-Issue '' '' $vol.Path 'CSV capacity unavailable or volume not online.' }
    $pctFree = if ($valid) { [math]::Round(100 * $vol.Free / $vol.Total,2) }
    $pctAllocated = if ($valid) { [math]::Round(100 * $allocated / $vol.Total,2) }
    $projectedFree = if ($valid) { $vol.Free - $growth }
    $reserve = if ($valid) { [double]$vol.Total * $LowFreePercent / 100 }
    $maxAllocation = if ($valid) { $vol.Total - $reserve }
    $projectedPct = if ($valid) { [math]::Round(100 * $projectedFree / $vol.Total,2) }
    $currentRisk = if (-not $valid) {'UNKNOWN'} elseif ($vol.Free -lt $reserve) {'LOW FREE'} else {'OK'}
    $projectedRisk = if (-not $valid) {'UNKNOWN'} elseif ($projectedFree -lt 0) {'OVERCOMMITTED'} elseif ($projectedFree -lt $reserve) {'BELOW RESERVE'} else {'OK - estimated'}
    $allocationRisk = if (-not $valid) {'UNKNOWN'} elseif ($allocated -gt $vol.Total) {'OVERCOMMITTED'} elseif ($allocated -gt $maxAllocation) {'ABOVE ALLOCATION LIMIT'} else {'OK'}
    $risk = if (-not $valid) {'UNKNOWN'} elseif ($allocated -gt $vol.Total -or $projectedFree -lt 0) {'OVERCOMMITTED'} elseif ($vol.Free -lt $reserve) {'LOW FREE'} elseif ($projectedFree -lt $reserve -or $allocated -gt $maxAllocation) {'AT RISK'} else {'OK - measured only'}
    [pscustomobject]@{
        Cluster=$cluster.Name; Volume=$vol.Name; Path=$vol.Path; State=$vol.State
        TotalTB=$(if ($valid) {To-TB $vol.Total})
        FreeTB=$(if ($valid) {To-TB $vol.Free})
        UsedTB=$(if ($valid) {To-TB ($vol.Total-$vol.Free)})
        FreePercent=$pctFree
        VMCount=@($attachments | Where-Object { $_.AllocationVolume -eq $vol.Path -or $_.LeafVolume -eq $vol.Path } | Select-Object -ExpandProperty VMId -Unique).Count
        BaseDiskCount=$baseDisks.Count
        FixedAllocatedTB=To-TB $fixedAllocated
        DynamicAllocatedTB=To-TB $dynamicAllocated
        OtherAllocatedTB=To-TB ($allocated-$fixedAllocated-$dynamicAllocated)
        AllocatedTB=To-TB $allocated
        RequiredFreePercent=$LowFreePercent
        RequiredFreeTB=$(if ($valid) {To-TB $reserve})
        RecommendedMaxAllocationTB=$(if ($valid) {To-TB $maxAllocation})
        AboveAllocationLimitTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($allocated-$maxAllocation)))})
        CurrentReserveShortfallTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($reserve-$vol.Free)))})
        AllocatedPercent=$pctAllocated
        OverallocatedTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($allocated-$vol.Total)))})
        KnownVHDFileTB=To-TB $fileBytes
        DynamicBaseGrowthTB=To-TB $growth
        ProjectedFreeTB=$(if ($valid) {To-TB $projectedFree})
        ProjectedFreePercent=$projectedPct
        ProjectedReserveShortfallTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($reserve-$projectedFree)))})
        CurrentRisk=$currentRisk
        AllocationRisk=$allocationRisk
        ProjectedRisk=$projectedRisk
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
if ($nonCsvDisks.Count) { $nonCsvDisks | Export-Csv (Join-Path $folder 'NonCSVClusterDisks.csv') -NoTypeInformation -Encoding UTF8 }
else { 'Cluster,Name,State,OwnerGroup,OwnerNode' | Set-Content (Join-Path $folder 'NonCSVClusterDisks.csv') -Encoding UTF8 }
$summary | Sort-Object AllocatedPercent -Descending | Format-Table Volume,TotalTB,FreePercent,AllocatedTB,AllocatedPercent,ProjectedFreePercent,Risk -AutoSize
Write-Host "Reports: $folder"
Write-Host "VMs inventoried: $($seenVM.Count); warnings: $($issues.Count)"
if ($issues.Count) { Write-Warning 'Review AuditWarnings.csv before relying on capacity totals.' }
} | Measure-Object FileSize -Sum).Sum)
    WarningCount=$issues.Count
}
$clusterSummary | Export-Csv (Join-Path $folder 'ClusterSummary.csv') -NoTypeInformation -Encoding UTF8
# Standalone HTML: actual usage and allocation are separate bars; no external scripts.
function Html($Value) { [System.Net.WebUtility]::HtmlEncode([string]$Value) }
function Bar([double]$Percent,[string]$Color) {
    $width = [math]::Min([double]100,[math]::Max([double]0,$Percent/ $scale * 100))
    $w = $width.ToString('0.##',[Globalization.CultureInfo]::InvariantCulture)
    return "<div class='track'><div class='fill' style='width:$w%;background:$Color'></div><i style='left:$mark75%'></i><i class='limit' style='left:$mark100%'></i></div>"
}
$scale = [math]::Max([double]100,[double](($summary | Measure-Object AllocatedPercent -Maximum).Maximum))
$mark75 = ((100-$LowFreePercent)/$scale*100).ToString('0.##',[Globalization.CultureInfo]::InvariantCulture)
$mark100 = (100/$scale*100).ToString('0.##',[Globalization.CultureInfo]::InvariantCulture)
$htmlRows = @(foreach ($row in ($summary | Sort-Object AllocatedPercent -Descending)) {
    $name = Html $row.Volume
    if ($null -eq $row.TotalTB) { "<section><h2>$name</h2>Capacity unavailable</section>"; continue }
    $color = if ($row.AllocatedPercent -gt 100) {'#dc5151'} elseif ($row.AllocatedPercent -gt (100-$LowFreePercent)) {'#e4a33c'} else {'#29966b'}
    $usedBar = Bar (100-$row.FreePercent) '#3978b8'
    $allocationBar = Bar $row.AllocatedPercent $color
    "<section><h2>$name - $(Html $row.Risk)</h2><p>Physical used: $($row.UsedTB) / $($row.TotalTB) TB; free: $($row.FreePercent)%</p>$usedBar<p>Allocated: $($row.AllocatedTB) TB ($($row.AllocatedPercent)%); projected free: $($row.ProjectedFreeTB) TB</p>$allocationBar<p>Checkpoints touching volume: $($row.CheckpointCount); discovered AVHD(X) files: $($row.AVHDXFileCount); size: $($row.AVHDXSizeGB) GB</p></section>"
})
@"
<!doctype html><html><head><meta charset="utf-8"><title>Cluster storage audit</title><style>
body{background:#151515;color:#eee;font:16px Segoe UI,Arial,sans-serif;max-width:1100px;margin:32px auto;padding:0 20px}section{background:#232323;padding:18px;margin:12px 0;border-radius:10px}h2{font-size:18px;margin:0}p{margin:10px 0}.track{position:relative;height:22px;background:#444;border-radius:4px}.fill{height:100%;border-radius:4px}.track i{position:absolute;top:0;height:100%;border-left:2px dashed #f0bb55}.track .limit{border-color:white}
</style></head><body><h1>$(Html $cluster.Name) - Storage audit</h1><p>$(Get-Date) | $($seenVM.Count) VMs | $($issues.Count) warnings | $LowFreePercent% free-space reserve</p><p>Dashed amber: allocation limit; white: physical capacity. Checkpoint counts may overlap volumes. File sizes include discovered chains only. Review warnings; projected growth excludes additional checkpoint growth.</p>$($htmlRows -join [Environment]::NewLine)</body></html>
"@ | Set-Content (Join-Path $folder 'StorageDashboard.html') -Encoding UTF8
$clusterSummary | Format-List
$summary | Sort-Object AllocatedPercent -Descending | Format-Table Volume,TotalTB,FreePercent,AllocatedTB,AllocatedPercent,ProjectedFreePercent,Risk -AutoSize
Write-Host "Reports: $folder"
Write-Host "VMs inventoried: $($seenVM.Count); warnings: $($issues.Count)"
if ($issues.Count) { Write-Warning 'Review AuditWarnings.csv before relying on capacity totals.' }
 })
    $checkpointCount = @($checkpointRows | Where-Object VolumePath -eq $vol.Path | Select-Object -ExpandProperty CheckpointId -Unique).Count
    $allocated = [double](($baseDisks | Measure-Object Size -Sum).Sum)
    $fixedAllocated = [double](($baseDisks | Where-Object Type -eq 'Fixed' | Measure-Object Size -Sum).Sum)
    $dynamicAllocated = [double](($baseDisks | Where-Object Type -eq 'Dynamic' | Measure-Object Size -Sum).Sum)
    $fileBytes = [double](($volumeFiles | Measure-Object FileSize -Sum).Sum)
    $growth = [double]0
    foreach ($base in $baseDisks) {
        if ($base.Type -eq 'Dynamic') { $growth += [math]::Max([double]0, [double](($base.Size - $base.FileSize))) }
    }
    $valid = ($vol.Total -gt 0 -and $null -ne $vol.Free -and $vol.State -eq 'Online')
    if (-not $valid) { Add-Issue '' '' $vol.Path 'CSV capacity unavailable or volume not online.' }
    $pctFree = if ($valid) { [math]::Round(100 * $vol.Free / $vol.Total,2) }
    $pctAllocated = if ($valid) { [math]::Round(100 * $allocated / $vol.Total,2) }
    $projectedFree = if ($valid) { $vol.Free - $growth }
    $reserve = if ($valid) { [double]$vol.Total * $LowFreePercent / 100 }
    $maxAllocation = if ($valid) { $vol.Total - $reserve }
    $projectedPct = if ($valid) { [math]::Round(100 * $projectedFree / $vol.Total,2) }
    $currentRisk = if (-not $valid) {'UNKNOWN'} elseif ($vol.Free -lt $reserve) {'LOW FREE'} else {'OK'}
    $projectedRisk = if (-not $valid) {'UNKNOWN'} elseif ($projectedFree -lt 0) {'OVERCOMMITTED'} elseif ($projectedFree -lt $reserve) {'BELOW RESERVE'} else {'OK - estimated'}
    $allocationRisk = if (-not $valid) {'UNKNOWN'} elseif ($allocated -gt $vol.Total) {'OVERCOMMITTED'} elseif ($allocated -gt $maxAllocation) {'ABOVE ALLOCATION LIMIT'} else {'OK'}
    $risk = if (-not $valid) {'UNKNOWN'} elseif ($allocated -gt $vol.Total -or $projectedFree -lt 0) {'OVERCOMMITTED'} elseif ($vol.Free -lt $reserve) {'LOW FREE'} elseif ($projectedFree -lt $reserve -or $allocated -gt $maxAllocation) {'AT RISK'} else {'OK - measured only'}
    [pscustomobject]@{
        Cluster=$cluster.Name; Volume=$vol.Name; Path=$vol.Path; State=$vol.State
        TotalTB=$(if ($valid) {To-TB $vol.Total})
        FreeTB=$(if ($valid) {To-TB $vol.Free})
        UsedTB=$(if ($valid) {To-TB ($vol.Total-$vol.Free)})
        FreePercent=$pctFree
        VMCount=@($attachments | Where-Object { $_.AllocationVolume -eq $vol.Path -or $_.LeafVolume -eq $vol.Path } | Select-Object -ExpandProperty VMId -Unique).Count
        BaseDiskCount=$baseDisks.Count
        FixedAllocatedTB=To-TB $fixedAllocated
        DynamicAllocatedTB=To-TB $dynamicAllocated
        OtherAllocatedTB=To-TB ($allocated-$fixedAllocated-$dynamicAllocated)
        AllocatedTB=To-TB $allocated
        RequiredFreePercent=$LowFreePercent
        RequiredFreeTB=$(if ($valid) {To-TB $reserve})
        RecommendedMaxAllocationTB=$(if ($valid) {To-TB $maxAllocation})
        AboveAllocationLimitTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($allocated-$maxAllocation)))})
        CurrentReserveShortfallTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($reserve-$vol.Free)))})
        AllocatedPercent=$pctAllocated
        OverallocatedTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($allocated-$vol.Total)))})
        KnownVHDFileTB=To-TB $fileBytes
        DynamicBaseGrowthTB=To-TB $growth
        ProjectedFreeTB=$(if ($valid) {To-TB $projectedFree})
        ProjectedFreePercent=$projectedPct
        ProjectedReserveShortfallTB=$(if ($valid) {To-TB ([math]::Max([double]0, [double]($reserve-$projectedFree)))})
        CurrentRisk=$currentRisk
        AllocationRisk=$allocationRisk
        ProjectedRisk=$projectedRisk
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
if ($nonCsvDisks.Count) { $nonCsvDisks | Export-Csv (Join-Path $folder 'NonCSVClusterDisks.csv') -NoTypeInformation -Encoding UTF8 }
else { 'Cluster,Name,State,OwnerGroup,OwnerNode' | Set-Content (Join-Path $folder 'NonCSVClusterDisks.csv') -Encoding UTF8 }
$summary | Sort-Object AllocatedPercent -Descending | Format-Table Volume,TotalTB,FreePercent,AllocatedTB,AllocatedPercent,ProjectedFreePercent,Risk -AutoSize
Write-Host "Reports: $folder"
Write-Host "VMs inventoried: $($seenVM.Count); warnings: $($issues.Count)"
if ($issues.Count) { Write-Warning 'Review AuditWarnings.csv before relying on capacity totals.' }
