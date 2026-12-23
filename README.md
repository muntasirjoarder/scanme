# scanme: Windows PC security scan and space/speed tools

PowerShell tools that check a Windows 10/11 PC for signs of compromise, weak settings and vulnerable apps,
and find what fills the disk and slows the PC down. The reports change nothing on your PC. Fixes are
separate scripts that do nothing until you name exactly what to change.

There are two ways to use them:

- **On their own**: run the scripts in PowerShell. No other software needed.
- **With [Claude Code](https://claude.com/claude-code)**: two skills in `.claude/skills` let Claude run the
  reports, explain them in plain words and, after you approve each list, apply the fixes.

## What's in here

| Tool | What it does | Changes your PC |
|---|---|---|
| `pc_attack_surface_scan.ps1` | Compromise and hardening scan mapped to MITRE ATT&CK. Checks persistence, credential theft, remote access, defence evasion and more; audits Windows hardening; looks up known vulnerabilities (CVEs) for installed app versions in NIST NVD, CISA's exploited list and FIRST EPSS; lists pending updates and apps unused for 90+ days. | No |
| `pc_beacon_monitor.ps1` | Watches outbound connections for hours or days and flags malware-style "phone home" traffic (regular timing, raw IPs, odd ports, tunnel domains, unsigned programs). | No |
| `.claude/skills/pc-security-scan` | Claude Code skill plus scripts: run the scan, summarise it, back up, apply hardening, update or uninstall apps. | Only with `-Apply` |
| `.claude/skills/pc-space-speed` | Claude Code skill plus scripts: disk space, boot and startup load, heat and throttling, disk health, unexpected shutdowns; clean caches, turn off startup items, move dev caches to another drive. | Only with `-Apply` |

## Privacy and network use

- The scanner goes online only for the vulnerability lookup. It sends product names and version numbers to
  `nvd.nist.gov` and `api.first.org` and downloads CISA's Known Exploited Vulnerabilities list. Use
  `-SkipCveLookup` to run fully offline. Nothing else is uploaded.
- The beacon monitor sends nothing anywhere. It only does reverse-DNS lookups of IPs your PC already talks
  to, and `-NoReverseDns` turns those off.
- **Your reports describe your PC's weak points.** Keep them private: don't post them, and don't save them in a
  synced folder (OneDrive Desktop, Dropbox). `output/` is git-ignored so they can't be committed by mistake.

## Requirements

- Windows 10 or 11 with Windows PowerShell 5.1 (built into Windows). Run the scripts with `powershell.exe`.
- An **elevated** PowerShell (Run as administrator) for full coverage: event logs, Prefetch, drivers and boot
  times need admin. Without it the tools still run but skip those checks.
- Optional: [winget](https://learn.microsoft.com/windows/package-manager/winget/) (the "App Installer" app) for the
  pending-updates list and app updates.
- Optional: a free [NVD API key](https://nvd.nist.gov/developers/request-an-api-key) (CVE lookups are about 10×
  faster with one).
- Optional: [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) adds exact connection and DNS records to the beacon monitor (for whatever its settings file logs).
- Optional: Claude Code, for the skills.

## Download

With git:

```powershell
git clone https://github.com/muntasirjoarder/scanme.git
cd scanme
```

Or click **Code > Download ZIP** on GitHub and extract it. Windows marks files from a ZIP as downloaded from
the internet. After reading the scripts, you can clear that mark:

```powershell
Get-ChildItem -Recurse -File | Unblock-File
```

## Quick start: security scan

1. Open PowerShell as administrator (Start > type `PowerShell` > **Run as administrator**) and go to the folder:

   ```powershell
   cd C:\path\to\scanme
   ```

2. Optional, once: save your NVD API key as a user environment variable. The scanner reads `NVD_API_KEY`.
   Then open a new PowerShell window so it sees the variable.

   ```powershell
   [Environment]::SetEnvironmentVariable('NVD_API_KEY', (Read-Host 'NVD API key'), 'User')
   ```

   Never commit the key. If you keep a copy in a `.env` file in this folder, it is git-ignored; the scripts read the
   environment variable, not the file.

3. Run the scan. It takes a few minutes.

   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\pc_attack_surface_scan.ps1
   ```

   `-ExecutionPolicy Bypass` applies only to this one run; your system setting doesn't change.

4. Open the reports in `output\`:

   | File | Contents |
   |---|---|
   | `AttackSurface-<PC>-<time>.html` | The main report: findings by severity and ATT&CK tactic, hardening checks, what to do |
   | `AttackSurface-<PC>-<time>-findings.csv` | All findings |
   | `AttackSurface-<PC>-<time>-apps.csv` | Installed apps, versions, last used |
   | `AttackSurface-<PC>-<time>-cves.csv` | Known vulnerabilities per app, with the first fixed version |
   | `App-Hardening-Guide-<PC>-<time>.md` | Hardening steps for the apps you actually have |

   A finding is a lead to check, not proof of compromise. Developer tools, admin tools and your own scripts can
   look like attacker activity.

Useful options:

| Option | Effect |
|---|---|
| `-RecentDays 90` | Look further back for new files and events (default 30) |
| `-SkipCveLookup` | No vulnerability lookup; fully offline and faster |
| `-CveLookupAllApps` | Also try to match every other installed app to NVD (slow without a key) |
| `-SkipFileScan`, `-SkipEventLogs`, `-SkipWinget` | Skip the slower parts |
| `-OutDir <folder>` | Write the reports somewhere else |
| `-NvdApiKey <key>` | Use a key without the environment variable (it then shows in your shell history) |

## Beacon monitor

Run it for at least a day that includes a night when the PC is idle:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\pc_beacon_monitor.ps1 -OutDir .\output
```

- Default: 24 hours, a sample every 5 seconds. Change with `-Hours 48 -IntervalSeconds 3`.
- It keeps the PC awake while it runs (`-NoKeepAwake` to allow sleep). Press **Ctrl+C** any time: the report
  is still written from what was captured.
- Without `-OutDir` it writes to your Desktop. If your Desktop syncs to OneDrive, pass `-OutDir`.
- Output: `Beacon-Report-*.html`, `Beacon-Findings-*.csv`, and the raw `Beacon-Capture-*.csv`, which you can
  re-analyse later with `-AnalyzeCsv <file>`.

## Using the Claude Code skills

1. Install [Claude Code](https://claude.com/claude-code).
2. Start it in this folder from an elevated terminal (or VS Code opened with **Run as administrator**). Skills in
   `.claude/skills` are picked up automatically.
3. Ask in plain words, or use the skill name:
   - "Scan this PC for security problems" or `/pc-security-scan`
   - "Free up space on C: and speed up boot" or `/pc-space-speed`

Claude runs the read-only reports first, explains what it found, and asks before each list of changes. The
security skill takes a backup (restore point, registry and firewall exports) before changing settings. Both
skills log every change in `output\`, with an undo command where one exists.

Note: `pc-security-scan/TRIAGE.md` lists false positives seen on the author's PC, and some examples name the
author's tools. Claude still checks each finding on your PC before calling it false.

## Running the skill scripts yourself

All scripts show what they would do unless you add `-Apply`, and `-Apply` needs the exact items you choose.
Full help for any script: `Get-Help .\<script>.ps1 -Full`. In an elevated PowerShell, first allow scripts for
this window only:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
```

### Security (`.claude\skills\pc-security-scan\scripts`)

```powershell
.\Invoke-Scan.ps1                      # run the scanner; reports go to <repo>\output
.\Get-ScanSummary.ps1                  # severity counts, changes since the last scan, hardening gaps, unused apps
.\Set-Hardening.ps1                    # report which hardening items are OK / TODO (no changes)
.\Backup-State.ps1                     # restore point + firewall, audit, SMB and registry exports
.\Set-Hardening.ps1 -Apply -Only SmbSigning,Llmnr,AutoRun
.\Update-Apps.ps1 -Id Google.Chrome    # dry run; add -Apply to upgrade with winget
.\Uninstall-Apps.ps1 -Name 'Exact App Name'   # dry run shows the method; add -Apply
```

Hardening items for `-Only`:

| Item | Change |
|---|---|
| `StaleFirewall` | Remove firewall rules for programs that no longer exist |
| `WritablePath` | Make folders in the system PATH writable by admins only (`-PathFolders` to limit) |
| `SmbSigning` | Require SMB signing |
| `Llmnr` | Turn off LLMNR name resolution |
| `AutoRun` | Turn off AutoRun for all drives |
| `ProcessAudit` | Log process creation with command lines (event 4688) |
| `ScriptBlockLogging` | Log PowerShell script blocks (event 4104) |
| `LogSizes` | Larger Security and PowerShell event logs |
| `RdpOff` | Turn off Remote Desktop and its firewall rules |
| `UacAlwaysNotify` | Set UAC to "Always notify" |
| `ScriptHostOff` | Turn off Windows Script Host (.vbs/.js files); check nothing you use needs it |

The last three change how you use the PC: read `TRIAGE.md` ("Needs the user's decision") first.

### Space and speed (`.claude\skills\pc-space-speed\scripts`)

```powershell
.\Get-SpaceReport.ps1                  # what fills the disks; -Deep adds the Windows component store (5-15 min)
.\Get-SystemReport.ps1                 # heat, boot times, startup apps, services, tasks, disk health, shutdowns
.\Clear-Space.ps1                      # dry run: every cleanable item, its size and how it is cleaned
.\Clear-Space.ps1 -Item UserTemp,ErrorReports,npm -Apply
.\Set-Startup.ps1 -Startup '<name from the system report>' -Task '\<task path>'   # dry run; add -Apply
.\Move-DevCache.ps1 -Name npm,pip -Target 'D:\Users\<you>\DevCache'                 # dry run; add -Apply
```

- `Clear-Space` items: `UserTemp`, `WindowsTemp`, `UpdateDownloads`, `DeliveryOptimization`, `ErrorReports`,
  `RecycleBin`, `ComponentStore`, and dev caches such as `npm`, `pip`, `uv`, `yarn`, `nuget`, `conda`, `playwright`.
  Folder emptying never follows links, skips files in use and refuses system folders.
- `Set-Startup` turns startup apps off with Task Manager's own switch, sets services to Manual (never Disabled)
  and refuses Windows' own services and tasks. Undo: `.\Set-Startup.ps1 -Undo <output\startup-changes-*.csv>`.
- `Move-DevCache` moves each cache and sets the tool's own environment variable (`NPM_CONFIG_CACHE`,
  `PIP_CACHE_DIR`, ...). The default target is `E:\Users\<you>\DevCache`: use `-Target` if you have no E: drive.
  The undo command for each move is in `output\moves-<date>.log`. Restart terminals and editors afterwards.
- Page file, hibernation and restore-point storage are changed in Windows settings, not by script. See
  `pc-space-speed/REFERENCE.md` for when it helps and how to undo it.

## Troubleshooting

| Problem | Fix |
|---|---|
| "running scripts is disabled on this system" | Use `-ExecutionPolicy Bypass` as above, or `Set-ExecutionPolicy -Scope Process Bypass` |
| Warnings that checks were skipped | Run PowerShell as administrator |
| CVE lookup slow or rate-limited | Add an NVD API key, or use `-SkipCveLookup` |
| No pending-updates list | Install "App Installer" from the Microsoft Store to get winget |
| Script blocked after a ZIP download | Read it, then `Unblock-File` (see Download) |

## Repository layout

```
pc_attack_surface_scan.ps1        security scan (standalone)
pc_beacon_monitor.ps1             network beacon monitor (standalone)
.claude/skills/pc-security-scan/  SKILL.md, TRIAGE.md, scripts/
.claude/skills/pc-space-speed/    SKILL.md, REFERENCE.md, scripts/
output/                           your reports, backups and logs (git-ignored, created on first run)
```

## Disclaimer

Provided as is, without warranty. The reports are read-only. The fix scripts do change Windows settings,
uninstall apps and delete cache files when run with `-Apply`. Read what each dry run shows, and back up first.
These tools don't replace antivirus software or a professional incident response.

## License

[MIT](LICENSE): free to use, change and share, including commercially, as long as the copyright notice is kept.
