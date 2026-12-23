---
name: pc-security-scan
description: Runs this project's read-only MITRE ATT&CK compromise and vulnerability scan of the Windows PC (pc_attack_surface_scan.ps1 with NVD/CISA KEV/EPSS CVE lookup), triages the report against known false positives, and - only after the user approves each list - backs up, applies hardening fixes, updates vulnerable apps and uninstalls apps unused for 90+ days, then re-scans to verify. Use when the user asks to scan, audit, check or harden this PC, look for vulnerabilities, CVEs, malware, intrusion or attack-surface issues, review a scan report, or find and remove unused apps.
---

# PC security scan

Scripts live in `scripts/` next to this file; reports go to `<project>\output\`. Run everything from an
**elevated** session (VS Code "Run as administrator"); without admin the scan skips Prefetch, BAM, event logs
and unused-app detection, and the fix scripts refuse to run.

## Rules

- The scan and summary are read-only. Every change needs the user's OK for that specific list; approval of
  one list does not cover items found later. Present choices in plain words and wait.
- Items in TRIAGE.md "Needs the user's decision" are never bundled into "safe fixes".
- The NVD key comes from the `NVD_API_KEY` user variable; never ask the user to paste it. If missing, tell
  them to run: `[Environment]::SetEnvironmentVariable('NVD_API_KEY', (Read-Host 'NVD API key'), 'User')`
- Stop only processes you started. Reports describe the PC's weak points: keep them in `output\`, not in a
  synced Desktop/OneDrive folder, and never publish them.
- Long steps (scan ~4 min with a key, updates, uninstalls) go in the background; report when they finish.

## Workflow

Copy this checklist into the conversation and tick it off:

```
- [ ] 1 Scan        scripts/Invoke-Scan.ps1                       (background)
- [ ] 2 Summarise   scripts/Get-ScanSummary.ps1                   (compares with the previous run)
- [ ] 3 Triage      each High/Medium vs TRIAGE.md, verified on the machine
- [ ] 4 Ask         real issues: safe fixes | user's-call items | false positives (1-line reason) | unused apps
- [ ] 5 Backup      scripts/Backup-State.ps1 -AclPaths <folders to lock>
- [ ] 6 Harden      scripts/Set-Hardening.ps1 (report) -> -Apply -Only <approved items>
- [ ] 7 Update      scripts/Update-Apps.ps1 -Id ... (dry run) -> -Apply   (background)
- [ ] 8 Uninstall   back up app data -> scripts/Uninstall-Apps.ps1 -Name ... (dry run) -> -Apply
- [ ] 9 Verify      re-run 1-2; report before -> after, what is left and why
```

Step notes:
- **3** Confirm before labelling: `Test-Path` an app's exe before trusting its CVEs; read an unknown app's
  uninstall entry (Publisher, URLInfoAbout); check a process's parent and times.
- **6** Items: `StaleFirewall WritablePath SmbSigning Llmnr AutoRun ProcessAudit ScriptBlockLogging LogSizes`,
  plus the user's-call items `RdpOff UacAlwaysNotify ScriptHostOff` (TRIAGE.md). `-Apply` requires `-Only`.
  `-PathFolders` limits WritablePath to the folders the user approved. Items marked MANUAL are the user's call.
- **7** Ids from the report's winget table (name AND version must match). The script upgrades one at a time,
  retries user-only packages without admin, logs to `output\updates-<date>.log`. Put multi-GB (VS Build Tools)
  and major-version (WSL) updates last. Node.js: defer until VS Code is closed (TRIAGE.md "Updates").
- **8** Names must match the apps CSV exactly. The dry run shows each method (msi, inno, nsis, squirrel,
  chromium, winget, steam-game, manual, interactive). After `-Apply`, tell the user to click through any
  uninstaller window left open (TIMEOUT lines), then re-run for those names to clean up. Log: `output\uninstall-<date>.log`.

## Scripts

| Script | Does | Changes system |
|---|---|---|
| Invoke-Scan.ps1 | runs the scanner with the NVD key, prints report paths; `-SkipCveLookup` for offline | no |
| Get-ScanSummary.ps1 | severity counts, technique diff vs previous run, details, hardening gaps, unused apps | no |
| Backup-State.ps1 | restore point (max 1 per 24 h), firewall/audit/SMB/registry exports, folder ACLs | restore point only |
| Set-Hardening.ps1 | reports items; `-Apply` fixes and re-checks them | with -Apply |
| Update-Apps.ps1 | winget upgrades one at a time, user-scope retry, log | with -Apply |
| Uninstall-Apps.ps1 | per-installer silent uninstall, verify, remove leftovers (folder only when safe) | with -Apply |
| AsUser.ps1 | shared helper: run a command non-elevated via a temporary limited-rights task | - |

Rollback: restore point (`rstrui.exe`), `netsh advfirewall import <backup>\firewall.wfw`,
`auditpol /restore /file:<backup>\auditpol.csv`, `reg import <backup>\*.reg`, `icacls <parent> /restore <acl file>`.
`reg import` restores old values but never deletes values a fix added: remove those with `Remove-ItemProperty`.

## When the scanner itself is wrong

Fix `pc_attack_surface_scan.ps1` at the root cause (e.g. a new false-positive pattern), then parse-check:
`[System.Management.Automation.Language.Parser]::ParseFile('<path>', [ref]$null, [ref]$e); $e.Count`
and re-run. Windows PowerShell 5.1: `$PSScriptRoot` is empty in `param()` defaults of advanced scripts -
resolve such defaults in the script body. Add new known false positives to TRIAGE.md.
