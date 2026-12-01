# Hyper-V storage audit roadmap

## Implemented in v2
- [x] Inventory CSV capacity and remaining space.
- [x] Count fixed and dynamic base VHD capacity at maximum virtual size.
- [x] Attribute individual disks to their CSV, including VMs spanning multiple CSVs.
- [x] Default 25% free-space reserve; report current and projected shortfalls separately.
- [x] Inventory non-CSV physical cluster disks separately.

## Next steps
- [ ] Validate on one Windows Server 2025 Hyper-V cluster against Failover Cluster Manager and Get-VHD.
- [ ] Review checkpoint chains, non-CSV workload disks, and audit warnings before relying on totals.
- [ ] Future: consolidate volume and VM reports across all clusters and datacenters; preserve per-cluster warnings and capacity thresholds.

## Scope
Host-connected iSCSI LUNs presented as CSVs are included. Non-CSV disk capacity and SAN thin-pool capacity are not calculated. Projected growth excludes additional checkpoint growth and is an estimate, not a guarantee.

## Future visual reporting and SharePoint
- [ ] Generate a self-contained HTML storage dashboard modeled on the example stacked horizontal bars: physical used space, allocated growth, remaining unallocated space, and overprovisioned capacity beyond 100%.
- [ ] Show each CSV name, total capacity, physical used/free capacity, maximum allocated VHD capacity, allocation percentage, and projected remaining capacity. Keep actual physical usage and virtual allocation distinct; account for non-VHD usage and flag incomplete scans/checkpoint estimates.
- [ ] Mark 75% recommended allocation and 100% physical capacity; use green through 75%, amber above 75% through 100%, and red above 100% for allocation status. Separately flag actual free space below 25% and projected reserve violations.
- [ ] Add cluster/datacenter filters, report timestamp, warning summary, and VM/disk drill-down when consolidated reporting is implemented.
- [ ] Evaluate approved internal SharePoint publishing options (Power BI web part, SharePoint list/library or supported dashboard integration); confirm permissions, licensing, authentication and refresh requirements before implementation.
- [ ] Consider scheduled read-only collection and automated dashboard refresh with approved service identity; retain historical snapshots for capacity trends. Keep infrastructure data and credentials out of the public GitHub repository.
