---
name: pc-space-speed
description: Reports what fills this Windows PC's disks and what slows it down - temp files, Windows Update leftovers, dev caches (npm, pip, conda, NuGet, Hugging Face, Ollama), WSL/Docker disks, big folders and files, page file, hibernation and restore-point storage; boot times and slow-starting items, startup apps, auto-start services and scheduled tasks, memory; heat and throttling (CPU firmware limits, GPU, disk temperatures), disk health (SMART, TRIM), hardware errors, unexpected shutdowns, driver and BIOS age - then, only after the user approves each list, cleans caches, turns off startup items and moves dev caches or WSL disks to another drive. Use when the user asks to free disk space, clean up C:, find what is using space, speed up boot or the PC, check for overheating or throttling, check disk/SSD health, explain freezes or unexpected shutdowns, or move data to another drive.
---

# PC space and speed

Scripts are in `scripts/`; reports go to `<project>\output\` (`space-*.txt/.csv`, `system-*.txt`, logs).
Run elevated (VS Code "Run as administrator"): without admin, system folders, boot times and disk counters
are skipped. Security questions belong to the `pc-security-scan` skill.

## Rules

- Reports are read-only. Every clean, disable or move needs the user's OK for that specific list.
- Never delete the user's own files (Downloads, Desktop, Documents, videos, ISOs): list them with sizes; the
  user moves or deletes them. Recycle Bin and crash dumps are also asked about, not assumed.
- Nothing in REFERENCE.md "Never by hand" is touched by a script; settings items are explained, then done in
  Windows settings or with the command given there, after the OK.
- Explain in plain words: the gain (GB, seconds), the cost, how to undo. Biggest win first.
- Stop only processes you started. Long reports run in the background; report when they finish.

## Workflow

Copy this checklist and tick it off:

```
- [ ] 1 Report     scripts/Get-SpaceReport.ps1 -Deep  +  scripts/Get-SystemReport.ps1     (background, a few min)
- [ ] 2 Explain    space: what is safe to clean | what can move to another drive | user files to review
                   speed: boot time and slow items | startup/services/tasks | heat | health | shutdowns
- [ ] 3 Ask        one list per kind; mark what you recommend and why
- [ ] 4 Clean      scripts/Clear-Space.ps1 (dry run) -> -Apply -Item <approved>
- [ ] 5 Startup    scripts/Set-Startup.ps1 -Startup/-Service/-Task <approved> (dry run) -> -Apply
- [ ] 6 Move       scripts/Move-DevCache.ps1 (dry run) -> -Apply -Name <approved>; WSL, folders: REFERENCE.md
- [ ] 7 Settings   page file, hibernation, restore points, Storage Sense: REFERENCE.md, after the OK
- [ ] 8 Verify     re-run 1; report free GB before -> after, boot seconds, what is left and why
```

Step notes:
- **1** The space report compares free space with its previous run. `-Deep` adds the DISM component store check.
- **2** Read heat and shutdown findings against REFERENCE.md "Warning signs" before calling something a fault.
- **4** `-Apply` requires `-Item`. Dev caches use the tool's own clean command when it is installed. The
  ComponentStore item takes 5-15 minutes: run it in the background.
- **5** Startup apps use Task Manager's own switch; services go to Manual (never Disabled); Windows services
  and tasks are refused. Every run with `-Apply` writes `output\startup-changes-<time>.csv`; undo with
  `-Undo <csv>`. Changes show at the next sign-in or restart.
- **6** Default target `E:\Users\<user>\DevCache\<name>` (made private first: E:\ lets every account write). Tell the user to restart VS Code and terminals afterwards.
  Keep Windows, apps, temp and the page file on the SSD: a hard drive is slower.

## Scripts

| Script | Does | Changes system |
|---|---|---|
| Get-SpaceReport.ps1 | drives, cleanable items, dev caches, system files, WSL disks, user folders, largest folders/files | no |
| Get-SystemReport.ps1 | heat, boot, startup apps, services, tasks, busy now, memory, disks, errors, shutdowns, drivers | no |
| Clear-Space.ps1 | empties approved cleanable items; dry run by default | with -Apply |
| Set-Startup.ps1 | turns off approved startup apps / services / tasks; -Undo | with -Apply |
| Move-DevCache.ps1 | moves approved dev caches by setting the tool's environment variable | with -Apply |

`Lib.ps1` holds the shared code: the list of cleanable items and dev caches (`Get-Buckets`), folder sizes and
emptying (never follows links, skips OneDrive cloud-only files, refuses system folders), startup entries.
To add a cache or cleanable item, add one line to `Get-Buckets`.

See [REFERENCE.md](REFERENCE.md) for what is safe, what never to touch, moving to another drive, settings
items and warning signs.
