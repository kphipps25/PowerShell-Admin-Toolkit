# Windows Server Health Audit

Version 0.2 — enhanced pilot release. Windows PowerShell 5.1, elevated authorized account, WinRM to targets; AD RSAT module only for automatic discovery. Intended for Windows Server 2016/2019/2022/2025; validate on your builds before wider use.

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

Version 0.1 basic collection was validated on one affected Windows Server 2019 host. Version 0.2 and remote ScanHealth still require live Windows validation.

## Version 0.2

Download all three scripts together (the patch-history helper now supports IncludeSuccess). Default retention target is 365 days; override with -RetentionDays 180. Reports include CriticalServers.csv, DeepScanCandidates.csv and ManagementSummary.csv. A console summary groups hosts by health status.

Critical means DISM reports corruption or retained corruption-related update failures coexist with stale hotfix evidence or a latest unsuccessful installation. Warning covers other observed risk indicators; Unknown covers incomplete evidence unless Critical applies. No Issues Detected is not certification of health. Historical error codes can represent resolved failures; the report is triage, not proof of ongoing corruption. English DISM output recognition may not work on localized hosts. ScanHealth is never automatically triggered. ConsecutiveFailures counts newest retained installation outcomes until the first successful install, within the requested lookback; includes partial and aborted attempts and may be a lower bound, not necessarily failures of one KB. First/last failure dates are only within retained history and lookback. RetentionDays measures observed log age rather than guaranteed capacity; recently built or quiet systems can trigger warnings. No GPO changes are made.
