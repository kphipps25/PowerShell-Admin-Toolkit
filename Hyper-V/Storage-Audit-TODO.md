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
