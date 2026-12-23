# Triage reference

Check each High/Medium finding against this file before calling it real or false. Verify; do not pattern-match
blindly: the same signal is a false positive here and a compromise elsewhere.

## Known false positives on this PC

| Finding | Why it fires | Confirm by |
|---|---|---|
| T1059.001 script blocks starting `if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage')`, `trap{exit 1};$env:PSModulePath=$PSHOME`, `function Write-Result($Json)`, `$PSDefaultParameterValues['Out-File:Encoding']` | Claude Code's own PowerShell tool wrappers | times match a Claude session |
| T1059.001 "CDXML module wrapper(s)" (Low) and script blocks full of `__cmdletization_` / `Export-ModuleMember -Function 'Update-NetIPsecRule'` | PowerShell generates these when built-in Net*/Defender cmdlets load - the scan itself does | - |
| T1059/T1036 Suspicious process with parent `claude.exe` / `-EncodedCommand`, or parent `cmd.exe` running `chcp 65001 & powershell ... $__claudeCodeScript` | the Claude session that ran the scan | parent chain |
| T1059.001 script blocks starting `# Shared helpers for the pc-space-speed scripts` | the pc-space-speed skill's own `Lib.ps1` | 4104 Path field = `...\pc-space-speed\scripts\Lib.ps1`; time matches a run |
| T1059.001 script block `$Res = 0 $InboxIMEs = (@( '{0000897b-...` | Windows Compatibility Telemetry checking input methods | 4688: powershell.exe parent `C:\Windows\System32\CompatTelRunner.exe` |
| T1219/T1105 Dual-use tool: `BCDEDIT.EXE` | the scan runs bcdedit (elevated) | last-run time = previous scan |
| Dual-use tool: `WEVTUTIL.EXE`, `VSSADMIN.EXE` | uninstallers run `wevtutil um <manifest>` (e.g. Parsec); otherwise only a fix session (the skill's scripts no longer do) | 4688 at the Prefetch time: parent is an uninstaller; time matches `uninstall-*.log` |
| T1204.002 `%APPDATA%\npm\<tool>.cmd` / `.ps1` | npm's generated launchers for global packages (e.g. `codex` = `@openai/codex`) | `npm ls -g --depth=0` lists the package |
| T1053.005 Task registered `pss-asuser-*` / `pss-uninstall-*` (Low) | the skill's temporary limited-rights task (AsUser.ps1) | name |
| T1204.002 Unsigned program executed `%TEMP%\_iu*.tmp` | Inno Setup uninstallers run a temp copy of themselves | time matches an uninstall in `output\uninstall-*.log` |
| T1547.001 Run key / T1546.015 COM / unsigned process under `\WindowsApps\` (Teams, Paint, Widgets) | Store (MSIX) apps are package-signed; Authenticode check says NotSigned | path is `C:\Program Files\WindowsApps\` or a `%LOCALAPPDATA%\Microsoft\WindowsApps` alias |
| T1137 Office trusted location = `...\Microsoft Office\root\Templates\` or `%APPDATA%\Microsoft\Templates` | Office defaults | exact path |
| T1204.002 unsigned files in `%TEMP%\scoped_dir*\CRX_INSTALL`, `%TEMP%\claude\`, `%TEMP%\tmp*\python\` | Chrome extension installs, Claude scratchpads, Python build temp | path |
| T1204.002 `Downloads\pc_attack_surface_scan.ps1` / `pc_beacon_monitor.ps1` from claude.ai | the user's own copies of these scripts | download URL |
| T1176 Bitwarden extension "can steal sessions" | it is the user's password manager | the user confirms |
| T1203 CVEs for an app whose exe is gone (e.g. Firefox 145 with `C:\Program Files\Mozilla Firefox\firefox.exe` missing) | stale uninstall entry | `Test-Path` the exe before recommending an update |

Real signals that look like the above: an unknown parent process, script blocks at times nobody was using a
PowerShell tool, Run keys/COM pointing into `AppData` for apps the user does not recognise, dual-use tools at odd
times. For an unsigned app, read its uninstall entry (Publisher, URLInfoAbout) before judging it.

## Needs the user's decision every time (never "safe fix")

- Remote Desktop on: they may use it. Offer: off (Set-Hardening `RdpOff`), or NLA + VPN only. Check first that
  the current session isn't over RDP (`Get-NetTCPConnection -LocalPort 3389 -State Established`).
- Remote-access tools (Parsec, RustDesk, AnyDesk, TeamViewer): fine if theirs.
- BitLocker: they must save the recovery key somewhere offline first. Legacy BIOS/MBR + TPM 2.0 = no TPM
  unlock until converted to UEFI (`mbr2gpt /validate` first).
- Memory integrity (HVCI): needs a reboot and can block old drivers (Parsec virtual drivers). The user turns
  it on in Windows Security, which lists incompatible drivers first.
- Credential Guard: Enterprise/Education/Server only. On Pro it is not a finding (the scanner skips it).
- UAC "Always notify" (`UacAlwaysNotify`): explain that it closes the silent path for malware to get admin;
  more prompts mainly when changing Windows settings. Give the prompt rule of thumb: did I just ask for this?
  is it the program and publisher I expect? when unsure, No.
- Windows Script Host off (`ScriptHostOff`): first check nothing at startup or in tasks uses wscript/cscript,
  .vbs or .js. Node.js files are unaffected.
- Standard daily account, Office "signed macros only", `npm config set ignore-scripts true`, browser
  settings: workflow changes.
- `E:\Program Files` (or any non-system "Program Files" owned by the user): locking it affects every app in it.
- Profile folders in the machine PATH (`AppData\...\Python\bin`, `nvm`): move them to the user PATH by hand.

## Updates

- Use winget ids from the report's "Updates available via winget" table: match name AND installed version
  (the first word alone once mapped "Microsoft Teams Add-in" to .NET 8).
- Node.js: Claude Code's MCP servers run on node.exe; updating it mid-session hits locked files or kills them.
  Tell the user to run `winget upgrade --id OpenJS.NodeJS.24` after closing VS Code.
- Browsers may finish updating before winget returns; check the exe version afterwards.
- After big updates, check the restore point still exists (`Get-ComputerRestorePoint`). If shadow storage is too
  small, Windows deletes it (System log, volsnap event 36 "user imposed limit"). That event is benign; a
  `vssadmin delete shadows` / `wmic shadowcopy delete` in the 4688 log is not.
- `0x80190193 Forbidden (403)` (seen with Epson Photo+ / Software Updater): the vendor's download server refuses
  winget. Not fixable here; tell the user to update from the vendor's site.

## Unused apps (90+ days)

- Evidence is Prefetch (needs admin), BAM, running processes and services. It is reliable only if Prefetch
  has recent entries for apps the user certainly uses (CODE.EXE, CHROME.EXE): check before trusting "never run".
- Keep: drivers and device suites (Epson Scan 2 carries the scanner driver), runtimes/SDKs other tools need.
- Logon apps can be missed by Prefetch: check `StartupApproved\Run` and whether the process runs.
- Before uninstalling, back up user data the uninstaller may delete: e.g. `%LOCALAPPDATA%\CapCut\User Data\Projects`,
  `~\.ollama\models`, saves inside game folders. Copy to `Documents\<App>-backup`.
- Steam: games need the client; if Steam itself is unused, treat the whole library together, and remove the
  library folder afterwards. EA titles leave a second, orphan uninstall entry - the script removes it.
- Data folders outside the install folder (e.g. `C:\pinokio`) are user files: list them, ask before deleting.
