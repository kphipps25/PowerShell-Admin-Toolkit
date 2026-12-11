# Windows Server Health Audit

Version 0.6 — SFC evidence and diagnostic progress pilot. Windows PowerShell 5.1, elevated authorized account, WinRM to targets; AD RSAT module only for automatic discovery. Intended for Windows Server 2016/2019/2022/2025; validate on your builds before wider use.

## Diagnostic level comparison

✓ = included; — = not performed.

| Diagnostic | Standard | Deep | Comprehensive |
|---|:---:|:---:|:---:|
| OS version and build | ✓ | ✓ | ✓ |
| Patch failure history | ✓ | ✓ | ✓ |
| Registry corruption error codes | ✓ | ✓ | ✓ |
| DISM CheckHealth | ✓ | — | — |
| DISM ScanHealth | — | ✓ | ✓ |
| CBS.log analysis | ✓ | ✓ | ✓ |
| DISM.log analysis | ✓ | ✓ | ✓ |
| Registry-related events | ✓ | ✓ | ✓ |
| COMPONENTS hive metadata | ✓ | ✓ | ✓ |
| Storage error analysis | ✓ | ✓ | ✓ |
| Monthly storage trends | ✓ | ✓ | ✓ |
| Unexpected shutdowns | ✓ | ✓ | ✓ |
| Pending reboots | ✓ | ✓ | ✓ |
| Event log retention | ✓ | ✓ | ✓ |
| Historical CBS text logs | — | ✓ | ✓ |
| SFC system file verification | — | ✓ | ✓ |
| SCCM WUAHandler.log | — | ✓ | ✓ |
| SCCM UpdatesHandler.log | — | ✓ | ✓ |
| CHKDSK read-only | — | — | ✓ |
| WMI repository verification | — | — | ✓ |
| Driver store enumeration | — | — | ✓ |

Standard is the default for routine audits. Deep is for suspected OS corruption. Comprehensive is intended for targeted troubleshooting during an approved low-activity window. No mode initiates repairs or reboots.

## What the columns mean

| Column | What it evaluates |
|---|---|
| `HealthStatus` | Overall server health, combining OS, patching, storage and event log retention findings, including incomplete diagnostic evidence. |
| `OSHealth` | OS corruption indicators from DISM, registry-related errors, CBS/DISM logs, SFC and other applicable OS diagnostics. |
| `StorageHealth` | Selected storage-related warning/error events, recent event frequency and available log coverage. |
| `PatchHealth` | Patch age, recorded installation failures and pending reboot indicators. Not a substitute for SCCM compliance reporting. |
| `RetentionHealth` | Available System and Application event log history compared with the configured retention target. |
| `ComponentStoreStatus` | DISM component store assessment, distinguishing unverified corruption flags, scan findings, registry errors and unknown results. |
| `DismMode` | Whether DISM CheckHealth or ScanHealth was executed. |
 
### DISM command by diagnostic level

| Diagnostic level | DISM command |
|---|---|
| Standard (default) | `DISM /Online /Cleanup-Image /CheckHealth` |
| Deep | `DISM /Online /Cleanup-Image /ScanHealth` |
| Comprehensive | `DISM /Online /Cleanup-Image /ScanHealth` |

HealthStatus is the overall classification; OSHealth is one category within that assessment. Neither column represents a specific DISM command. For example, a server can have OSHealth = No Issues Detected, StorageHealth = Warning and HealthStatus = Warning. A successful CheckHealth does not prove the component store is free of corruption. Review ComponentStoreStatus, DismMode, DismExitCode and DismOutput for the underlying DISM evidence.

## Quick start

Keep all three scripts in the same directory. From an administrative jump box:

    .\Get-WindowsServerHealth.ps1 -ComputerName SERVER01
    .\Get-WindowsServerHealth.ps1 -ComputerName SERVER01,SERVER02 -Days 365
    .\Get-WindowsServerHealth.ps1 -SearchBase 'OU=Servers,DC=example,DC=com'
    .\Get-WindowsServerHealth.ps1
    .\Get-WindowsServerHealth.ps1 -ComputerName SERVER01 -ScanHealth

Without targets the script discovers enabled AD computers with Windows Server OS names. It uses the current AD domain and skips records without DNS names. Use explicit names for other domains. Targets are processed sequentially. Default is CheckHealth; ScanHealth is opt-in and may be resource intensive. DISM can write diagnostic logs and corruption flags; neither mode requests remediation. No patch installation, reboot, policy or registry edits. Local report files are created.

## Reports

- ServerHealth.csv: inventory, most recent QFE hotfix, age (default stale threshold 60 days), pending reboot indicators, SCCM service state, log retention, COMPONENTS file metadata, DISM exit code and text, and collection status.
- PatchFailures.csv: retained Windows Update installation history with failure, abort or partial success result codes and HRESULT.
- SystemEvents.csv: selected storage and restart events; event IDs require provider/message interpretation.
- CollectionErrors.csv: inaccessible targets and failed checks. Missing data is unknown, not healthy.

Standalone local checks: run Get-WindowsPatchFailures.ps1 or Get-WindowsCorruptionEvents.ps1 with -Days 365 and pipe to Export-Csv if desired.

## Interpretation and RCA

CheckHealth only reads recorded corruption status; an exit code of zero does not guarantee a healthy store. Review DISM output (including localized text); schedule ScanHealth for flagged targets. QFE history is not a complete compliance inventory and latest hotfix is not necessarily a cumulative security update. Compare against SCCM compliance/ADR records. Update history and System logs can be truncated or reset. CcmExec status is not full SCCM health. Pending reboot indicators are not exhaustive. COMPONENTS timestamp does not establish date of corruption.

Correlate affected hosts with healthy controls: hypervisor, datastore/LUN, datacenter, backup jobs, unexpected resets, EDR versions, template and GPO changes. Those external facts require separate collection from management systems. Do not infer causation from timestamps alone. Preserve CBS, DISM, Panther and SCCM WUAHandler/UpdatesHandler logs for affected servers. Error 0x800703F1 is ERROR_BADDB; 0x80070522 indicates missing privilege. Neither identifies the original cause by itself.

Pilot on one known affected and one healthy host; confirm access, output, runtime and counts against local logs. Then expand by OU or small batches. Schedule deep scans only during approved periods. Keep CSVs and logs in approved internal storage; never upload production reports or credentials to this public repository.

Version 0.1 basic collection was validated on one affected Windows Server 2019 host. Version 0.2 basic collection and critical classification were pilot-tested. Version 0.3 and remote ScanHealth require live Windows validation.

## Version 0.2

Download all three scripts together (the patch-history helper now supports IncludeSuccess). Default retention target is 365 days; override with -RetentionDays 180. Reports include CriticalServers.csv, DeepScanCandidates.csv and ManagementSummary.csv. A console summary groups hosts by health status.

In version 0.2 (superseded by the rules below), Critical means DISM reports corruption or retained corruption-related update failures coexist with stale hotfix evidence or a latest unsuccessful installation. Warning covers other observed risk indicators; Unknown covers incomplete evidence unless Critical applies. No Issues Detected is not certification of health. Historical error codes can represent resolved failures; the report is triage, not proof of ongoing corruption. English DISM output recognition may not work on localized hosts. ScanHealth is never automatically triggered. ConsecutiveFailures counts newest retained installation outcomes until the first successful install, within the requested lookback; includes partial and aborted attempts and may be a lower bound, not necessarily failures of one KB. First/last failure dates are only within retained history and lookback. RetentionDays measures observed log age rather than guaranteed capacity; recently built or quiet systems can trigger warnings. No GPO changes are made.

## Version 0.3

    .\Get-WindowsServerHealth.ps1 -ClusterName CLUSTER01
    .\Get-WindowsServerHealth.ps1 -ClusterName CLUSTER01 -StorageCritical24h 100
    .\Get-WindowsServerHealth.ps1 -ComputerName SERVER01 -ScanHealth

Cluster discovery requires FailoverClusters module on the jump box (Windows PowerShell 5.1), connectivity and permissions. All returned nodes are audited sequentially, including unreachable nodes which are reported Unknown. Download all three scripts together.

Separate OSHealth, PatchHealth, StorageHealth, RetentionHealth and overall HealthStatus. A CheckHealth repairable flag is a warning until ScanHealth confirms it; explicit registry errors, non-repairable reports, or strong unresolved update corruption evidence remain critical. A successful clean ScanHealth does not override other health evidence. Patch age uses calendar days (same day = 0).

StorageHealth.csv reports warning/error storage events over retained history and last 24h/7d/30d, first/last date and best-effort device strings from English messages. Informational NTFS events are excluded from storage warning counts but retained in SystemEvents.csv. Critical defaults to 100 qualifying events within 24h (configurable heuristic, not a vendor failure threshold); Warning for other events within 30 days. Historical events outside 30 days alone do not raise severity. Unknown if insufficient history for a clean 30-day assessment. Counts may be lower bounds when lookback or retention is short. UnexpectedRestartEvents counts event records, not distinct incidents. Disk identifiers are historical and can change after reboot; map to actual disks/LUNs separately. A resolved incident may still trigger a recent warning or critical alert until its events age out; review with storage team. No automated disk or storage actions.

EventSummary.csv groups events by server/provider/ID/level with first/last dates. PatchErrorSummary.csv groups HRESULTs across servers. ManagementSummary.csv includes separate statuses and recent storage counts. Do not infer shared root cause solely from matching event IDs.

No live execution of version 0.3 has been performed by the authoring assistant.

## Version 0.4

    .\Get-WindowsServerHealth.ps1 -ClusterName CLUSTER01 -StartDate '2026-10-01'
    .\Get-WindowsServerHealth.ps1 -ClusterName CLUSTER01 -StartDate '2026-07-01' -StorageMigrationDate '2026-10-01'
    .\Get-WindowsServerHealth.ps1 -ComputerName SERVER01 -StartDate '2026-10-01'

Dates above are examples, not assumed migration dates. Use actual cutover dates for each cluster. StartDate overrides Days only for System event collection, including storage and shutdown history; patch history retains its independent Days lookback (default 365). Current DISM, inventory and patch-age checks are unaffected. StorageMigrationDate is optional and labels periods and counts before/after the cutoff, not physical storage attribution. If the collection starts after the migration, the before count is blank. Dates are interpreted in the target's local time; use consistent time zones for comparisons. 

MonthlyStorageTrend.csv includes per-host monthly storage warning/error counts, disk 51/153 separately, coverage start/end and days, partial-month marker, and optional before/after/mixed migration period. Zero counts are generated only for months within observed retained coverage on successfully collected hosts; missing months mean unavailable evidence, not zero. Coverage describes the observed log window, not proof that all events were retained. StorageHealth.csv also shows requested and available event window and before/after counts where available. Counts are lower bounds if logs rolled over. Recent storage counts and classifications use only the selected event window; short windows without evidence remain Unknown where applicable. Use the same cutoffs and comparable coverage for comparisons. 

No remediation or storage changes. Download all three scripts together. Version 0.4 has not been executed on live Windows by the authoring assistant; pilot on a single host before a cluster-wide run.

## Version 0.5 diagnostic levels

    .\Get-WindowsServerHealth.ps1 -ComputerName SERVER01 -Standard
    .\Get-WindowsServerHealth.ps1 -ComputerName SERVER01 -Deep
    .\Get-WindowsServerHealth.ps1 -ComputerName SERVER01 -Comprehensive
    .\Get-WindowsServerHealth.ps1 -ClusterName CLUSTER01 -Standard

Standard is default. Choose one level. Legacy -ScanHealth still performs DISM ScanHealth with standard evidence collection; Deep adds SFC /verifyonly, up to three uncompressed historical CBS logs, and SCCM WUAHandler/UpdatesHandler logs. Comprehensive includes Deep plus CHKDSK without repair switches, winmgmt /verifyrepository and pnputil /enum-drivers. CHKDSK /scan is deliberately omitted because online NTFS scanning may perform self-healing; live read-only CHKDSK can report transient inconsistencies. No repair, reboot or policy change is requested. Use approved low-activity windows for Deep and Comprehensive; run on one server first. 

Standard also reads current CBS.log and DISM.log and selected Kernel-General registry warning/error events. Log reads are bounded to the last 10,000 lines per file by default (-LogTailLines); up to 200 matching lines per file are exported. Compressed archives are not extracted. Historical log matches are warning evidence only, not proof of active corruption. Registry events are a limited indicator, not hive integrity verification. SFC output is interpreted in English and unknown results stay unknown. Driver enumeration is not a full integrity test. DiagnosticChecks.csv records output and status; CorruptionEvidence.csv includes matched lines. Missing logs are recorded as unavailable; zero matches are not proof of health. Keep outputs internal. Existing storage date filters and reports remain available; StartDate does not filter servicing log tails or registry event lookback.

Version 0.5 has not been parser-tested or executed on live Windows by the authoring assistant. Pilot before wider use.

## Version 0.6

- SFC output parsing removes embedded NUL characters and normalizes multiline whitespace. Exit code zero alone never establishes file integrity.
- Deep and Comprehensive collect timestamp-correlated CBS evidence after SFC, including DEPLOY [Pnp] Corrupt file entries and selected [SR] signatures. AffectedFiles.csv lists extracted paths or names; CommonAffectedFiles.csv groups names across servers. These are reported violations, not independently validated file hashes. Correlation is approximate; concurrent servicing may contribute entries. Current CBS and up to three recent uncompressed archives are searched; CABs are not extracted. Missing evidence does not negate SFC's result.
- DriverIntegrityStatus is separate from ComponentStoreStatus and driver enumeration status. A clean DISM result does not override SFC violations. SFC violations remain Critical for triage regardless of driver name, not an automatic repair or rebuild recommendation.
- OverallHealth is the preferred name; HealthStatus remains an identical compatibility column. Known Critical and Warning findings take precedence over incomplete checks. DiagnosticStatus separately indicates Complete, Incomplete, or Failed. Complete means requested checks produced recognized results, not proof of system integrity.
- Live timestamped stage start/finish messages (not continuous native-command percent progress), stage timings in DiagnosticTimings.csv, per-host ElapsedSeconds and total console elapsed time.
- New columns: OverallHealth, DiagnosticStatus, ElapsedSeconds, SfcEvidenceStatus, AffectedFileCount, AffectedDriverCount, DriverIntegrityStatus.
- No changes to diagnostic mode switches, storage filters, or remediation restrictions. Standard remains default. No repair or reboot commands.
- Version 0.6 has not been parser-tested or executed on Windows by the authoring assistant. Pilot on one host first.


## Version 0.6.1 hotfix

Restores the truncated post-SFC CBS evidence block responsible for the v0.6 parser error near WUAHandler.log. No change to diagnostic modes or remediation restrictions. Download the updated main script. Windows parser and live execution validation remain pending.

## Version 0.6.2

Removed duplicate trailing script fragments accidentally introduced during v0.6 generation. The intended script ends after the total elapsed-time message. Source structure reviewed; native PowerShell parser and live validation still pending. Download the main script again; helpers unchanged.
