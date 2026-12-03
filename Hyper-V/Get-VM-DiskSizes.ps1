#Requires -Version 5.1
<#
.SYNOPSIS
Reports virtual disk capacities and file sizes for a clustered Hyper-V VM.
.EXAMPLE
.\Get-VM-DiskSizes.ps1 -Cluster Cluster61 -VM Server01
.EXAMPLE
.\Get-VM-DiskSizes.ps1 Cluster61 Server01
.NOTES
Read-only. Run in Windows PowerShell 5.1 with Hyper-V and FailoverClusters modules.
File sizes reflect attached files only, not the entire checkpoint chain.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position=0)]
    [Alias('ClusterName')]
    [ValidateNotNullOrEmpty()]
    [string]$Cluster,

    [Parameter(Mandatory, Position=1)]
    [Alias('VMName')]
    [ValidateNotNullOrEmpty()]
    [string]$VM
)

Import-Module Hyper-V -ErrorAction Stop
Import-Module FailoverClusters -ErrorAction Stop

$Group = Get-ClusterGroup -Cluster $Cluster -ErrorAction Stop |
    Where-Object { $_.Name -eq $VM -and $_.GroupType -eq 'VirtualMachine' }

if (-not $Group) {
    throw "VM cluster role '$VM' not found on '$Cluster'."
}

$OwnerNode = $Group.OwnerNode.Name
$Disks = @(Get-VMHardDiskDrive -VMName $VM -ComputerName $OwnerNode -ErrorAction Stop)

if ($Disks.Count -eq 0) {
    Write-Warning "No virtual disks found for '$VM'."
    return
}

Write-Host "`nCluster: $Cluster" -ForegroundColor Cyan
Write-Host "VM:      $VM" -ForegroundColor Cyan
Write-Host "Host:    $OwnerNode" -ForegroundColor Cyan

$Failed = 0
$Results = @(foreach ($Disk in $Disks) {
    try {
        if (-not $Disk.Path) { throw 'No VHD path (possibly a pass-through disk).' }
        $VHD = Get-VHD -Path $Disk.Path -ComputerName $OwnerNode -ErrorAction Stop
        [PSCustomObject]@{
            DiskName      = Split-Path $VHD.Path -Leaf
            DiskType      = $VHD.VhdType
            CapacityBytes = $VHD.Size
            FileSizeBytes = $VHD.FileSize
            CapacityGB    = [math]::Round($VHD.Size / 1GB, 2)
            FileSizeGB    = [math]::Round($VHD.FileSize / 1GB, 2)
            Path          = $VHD.Path
            ParentPath    = $VHD.ParentPath
        }
    }
    catch {
        $Failed++
        Write-Warning "Unable to read disk '$($Disk.Path)': $($_.Exception.Message)"
    }
})

if ($Results.Count -gt 0) {
    $Results | Format-Table DiskName, DiskType, CapacityGB, FileSizeGB -AutoSize
    $Capacity = ($Results | Measure-Object CapacityBytes -Sum).Sum
    $FileSize = ($Results | Measure-Object FileSizeBytes -Sum).Sum
    Write-Host ('Total provisioned: {0:N2} GB' -f ($Capacity / 1GB)) -ForegroundColor Green
    Write-Host ('Total attached file size: {0:N2} GB' -f ($FileSize / 1GB)) -ForegroundColor Green
    $Results | Format-List DiskName, Path, ParentPath
}
if ($Failed -gt 0) {
    Write-Warning "$Failed disk(s) could not be read. Any totals shown are incomplete."
}
if ($Results | Where-Object { $_.ParentPath }) {
    Write-Warning 'Differencing disks detected. File size totals exclude parent files and other checkpoint files.'
}
