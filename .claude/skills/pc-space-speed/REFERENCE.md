# Reference

## Never by hand

- `C:\Windows\WinSxS`: use the ComponentStore item (DISM). Deleting files breaks updates.
- `C:\Windows\Installer` and `$PatchCache$`: needed to update, repair or uninstall apps.
- `C:\Windows\System32\DriverStore`, `System Volume Information`: drivers and restore points (resize instead).
- `pagefile.sys`, `hiberfil.sys`, `swapfile.sys`: change in settings (below).
- `Program Files` folders: uninstall the app instead. No symlinks/junctions to another drive.
- App data of installed apps (`AppData\...`), except the caches in `Get-Buckets`.
- OneDrive folders: cloud-only files use no disk space; to free space use right-click > "Free up space".
- "Leftovers" of an uninstalled tool, before deleting: look inside. Still used by something installed (e.g.
  `C:\Espressif\tools` serves the ESP-IDF VS Code extension; `tools\eim_idf.json` names the framework folder), or
  holding personal data (chat/message databases, memory, workspaces, saved logins) → show the user and ask again.
- The harness refuses `Remove-Item` on a folder directly under a drive root (`E:\.ollama`): don't work around it;
  the user deletes it in Explorer.

## Settings items (explain, then do after the OK)

| Item | When | How | Undo |
|---|---|---|---|
| Page file smaller | page file is large and its peak use is far below it | System > About > Advanced system settings > Performance > Settings > Advanced > Virtual memory > Change: untick automatic, C: custom e.g. initial 4096 MB, maximum 16384 MB > Set > restart. Keep it on the SSD. | tick "Automatically manage" |
| Hibernation file | `hiberfil.sys` is large | First `powercfg /q SCHEME_CURRENT SUB_SLEEP HYBRIDSLEEP`: if hybrid sleep is on (index 1) it protects work when power is cut during sleep, and a reduced or removed file turns it off: say so. `powercfg /h /type reduced` keeps Fast Startup at about half the size; `powercfg /hibernate off` removes it (Fast Startup and Hibernate go too) | `powercfg /h /type full` / `powercfg /hibernate on` |
| Restore-point storage | over its cap or C: is short | keep the cap at 6-10 GB; 4 GB was too small for big updates (Windows deleted the restore point) | raise the cap |
| Previous Windows | `C:\Windows.old` exists and the update is fine | Settings > System > Storage > Temporary files > Previous Windows installation(s) | none (can't go back after) |
| Storage Sense | the user wants ongoing cleanup | Settings > System > Storage > Storage Sense: on, temp files, Recycle Bin after 30 days, Downloads never | turn off |
| Fast Startup | boot to desktop is slow and hibernation is on | Control Panel > Power Options > Choose what the power buttons do > Turn on fast startup. Cost: some updates/drivers want a full restart (Restart does a full one) | untick |
| Power plan | Balanced on a desktop that feels sluggish | Settings > System > Power: Best performance. Uses a bit more power | Balanced |

## Moving to another drive

- **Dev caches**: `Move-DevCache.ps1`. Uses each tool's own variable: NPM_CONFIG_CACHE, PIP_CACHE_DIR, UV_CACHE_DIR,
  YARN_CACHE_FOLDER, BUN_INSTALL_CACHE_DIR, NUGET_PACKAGES, GOMODCACHE, CONDA_PKGS_DIRS, PLAYWRIGHT_BROWSERS_PATH,
  PUPPETEER_CACHE_DIR, ELECTRON_CACHE, HF_HOME, OLLAMA_MODELS, GRADLE_USER_HOME. Undo lines are in `output\moves-*.log`.
  pnpm is not moved (its store must be on the same drive as the projects).
- **Target folder**: `E:\Users\<user>\...`, never the drive root: `E:\` lets every account write. `New-PrivateDir`
  (Lib.ps1) makes `E:\Users\<user>` readable only by the user, SYSTEM and Administrators; Move-DevCache does it.
- **WSL distros** (after the OK; the distro must be stopped):
  `wsl --list --verbose`, `wsl --terminate <Distro>` if running, `wsl --manage <Distro> --move E:\Users\<user>\WSL\<Distro>`,
  then `wsl -d <Distro> -- echo ok` and `wsl --terminate <Distro>` (stop what you started). `$env:WSL_UTF8='1'` for readable output. Docker Desktop's own distros: Docker Desktop > Settings > Resources > Advanced > Disk image location.
  To shrink a WSL disk after deleting files inside it: `wsl --manage <Distro> --set-sparse true`.
- **Downloads, Videos, Pictures, Music** (not in OneDrive): Explorer > right-click the folder > Properties >
  Location > Move... > a folder such as `E:\Users\<user>\Downloads` (never the drive root). Windows moves the files.
  Scripted equivalent: `SHSetKnownFolderPath` (shell32; Downloads = `374DE290-123F-4565-9164-39C4925E467B`) to the
  new folder, then `robocopy <old> <new> /E /MOVE /COPY:DAT /DCOPY:DAT /R:1 /W:1` (keeps the Zone.Identifier
  "from the internet" mark). Undo: Properties > Location > Restore Default.
  Folders backed up by OneDrive: change in OneDrive settings, or leave them.
- **Apps and games**: uninstall and reinstall choosing E:, or the launcher's own library setting (Steam, Epic, Xbox app).
- Trade-off: E: here is a hard drive. Big caches, models, media and VMs are fine there; Windows, daily apps, temp
  and the page file stay on the SSD.

## Startup and background: what is usually safe

- Safe to turn off at startup: chat and game launchers (Slack, Discord, Steam), browser preloading (Edge
  "AutoLaunch"/startup boost; also turn off Edge > Settings > System and performance > Startup boost, or Edge
  turns it back on), updaters (Google, Brave, Adobe, Zoom), vendor tray tools, cloud drives the user
  doesn't use, VPN clients the user starts by hand.
- Keep: security software (Sophos, Defender, SecurityHealth), audio driver helpers if their features are used,
  the password manager, VPN/DNS tools the user relies on (NextDNS, Tailscale), printer/scanner services in use.
- Services to Manual: third-party updaters (Google, Brave, Adobe), VPN agents not used daily (Cisco). Never:
  Windows services, security services, NVIDIA Display/LocalSystem Container (needed by NVIDIA settings), WSL/Hyper-V.
- Tasks: vendor updaters can go if winget updates the app. Tasks whose program is missing are leftovers of
  uninstalled apps: safe to disable.
- Several VPN/DNS tools at once (e.g. Cisco + Proton VPN + Tailscale + NextDNS) slow boot and networking and can
  conflict: ask which ones are used.

## Warning signs

| Sign | Meaning | Next step |
|---|---|---|
| C: under 15% or 20 GB free | updates fail, SSD slows (DRAM-less SATA SSDs most) | clean and move first |
| Kernel-Processor-Power 37 events | CPU held back by heat or power limits | clean dust, check cooler, power plan |
| CPU speed well under 100% while busy | throttling | same |
| GPU over ~83 C under load, or "Thermal"/"HW Slowdown" active | GPU overheating | dust, fan curve, airflow |
| SSD over ~70 C, HDD over ~50 C | disk too hot | airflow |
| Wear over 80, read errors rising, disk/Ntfs/WHEA errors | disk or hardware failing | back up now |
| Kernel-Power 41, no bluescreen code, "while asleep" | power was cut during sleep (power strip, outage) | shut down instead of sleeping before switching power off |
| Kernel-Power 41 soon after waking from sleep | freeze on wake: drivers, BIOS, or sleep settings | update chipset/network/audio drivers and BIOS; test with sleep off |
| Kernel-Power 41 with a bluescreen code | crash | read the minidump (`C:\Windows\Minidump`) |
| Boot "Settling after" over ~60 s | too much starts at sign-in | startup apps, services |
| BIOS over 5 years, vendor drivers over 3 years | missed fixes (stability, security) | vendor site; BIOS flashing is the user's call |
| Chipset "SYSTEM" entries dated 2016 or "INF only" | names only, not real drivers | ignore |
