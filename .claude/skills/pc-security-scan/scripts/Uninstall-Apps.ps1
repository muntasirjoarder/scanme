#Requires -Version 5.1
<#
.SYNOPSIS  Uninstalls apps by exact display name (as in Settings > Apps / the scan's apps CSV), choosing a silent
           method per installer type, then verifies the entry is gone and cleans leftovers. Logs to output\.
           Without -Apply it only prints the plan.
.EXAMPLE   .\Uninstall-Apps.ps1 -Name 'RustDesk','PEAK'            # dry run
.EXAMPLE   .\Uninstall-Apps.ps1 -Name 'RustDesk','PEAK' -Apply
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string[]]$Name, [switch]$Apply, [int]$TimeoutSec = 600, [string]$OutDir)
$ErrorActionPreference = 'Continue'
if (-not $OutDir) { $OutDir = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..\output')).Path }
$log = Join-Path $OutDir "uninstall-$(Get-Date -Format 'yyyy-MM-dd').log"
function Log([string]$m) { $l = "$(Get-Date -Format HH:mm:ss) $m"; $l; if ($Apply) { Add-Content -LiteralPath $log -Value $l } }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$uninstKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
function Get-Arp { @(Get-ItemProperty $uninstKeys -ErrorAction SilentlyContinue | Where-Object DisplayName) }

# never delete these wholesale, whatever an InstallLocation says
$SharedRx = '(?i)(^[a-z]:$|\\(Program Files( \(x86\))?|Windows|System32|ProgramData|Users|AppData|Local|Roaming|LocalLow|Programs|common|steamapps|Desktop|Documents|Downloads|OneDrive[^\\]*)$)'
function Get-Loc($e) { "$($e.InstallLocation)".Trim().Trim('"').TrimEnd('\') }
function Test-Deletable([string]$p) { [bool]($p -and $p -notmatch $SharedRx -and $p -ne $env:USERPROFILE.TrimEnd('\') -and ($p -split '\\').Count -ge 3) }

function Split-Cmd([string]$cmd) {
    $c = [Environment]::ExpandEnvironmentVariables($cmd.Trim())
    if ($c -match '^"([^"]+)"\s*(.*)$') { return $Matches[1], $Matches[2] }
    if ($c -match '^(.+?\.exe)\s*(.*)$') { return $Matches[1], $Matches[2] }
    return $c, ''
}
function Get-Plan($e) {
    $u = "$($e.UninstallString)"; $q = "$($e.QuietUninstallString)"
    $plan = { param($m, $exe, $arg) [pscustomobject]@{ Method = $m; Exe = $exe; Args = $arg } }
    if ($u -match 'steam://uninstall/(\d+)') { return & $plan 'steam-game' '' $Matches[1] }
    if ($u -match '^\s*winget\s+uninstall\s+--product-code\s+(\S+)') { return & $plan 'winget' 'winget.exe' "uninstall --product-code $($Matches[1]) --silent --accept-source-agreements --disable-interactivity" }
    if ("$u $q" -match '(?i)msiexec(\.exe)?"?\s+/[IX]\s*(\{[0-9A-F-]{36}\})') { return & $plan 'msi' 'msiexec.exe' "/x $($Matches[2]) /qn /norestart" }
    $cmd = if ($q) { $q } else { $u }
    if (-not $cmd) { if (Test-Deletable (Get-Loc $e)) { return & $plan 'manual' '' '' } else { return & $plan 'none' '' '' } }
    $exe, $arg = Split-Cmd $cmd
    # bare names (cmd.exe, MsiExec.exe) resolve through PATH
    if (-not [IO.Path]::IsPathRooted($exe)) { $found = Get-Command $exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($found) { $exe = $found.Source } }
    $leaf = Split-Path $exe -Leaf
    if ($leaf -match '(?i)^unins\d+\.exe$') { return & $plan 'inno' $exe ((($arg -replace '(?i)/(VERY)?SILENT', '').Trim() + ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART').Trim()) }
    if ($leaf -ieq 'Update.exe' -and $arg -match '--uninstall') { if ($arg -notmatch '(^|\s)-s(\s|$)') { $arg += ' -s' }; return & $plan 'squirrel' $exe $arg.Trim() }
    if ($q) { return & $plan 'quiet' $exe $arg }
    # Chromium browsers (Chrome, Brave, Edge): setup.exe --uninstall is silent with --force-uninstall
    if ($leaf -ieq 'setup.exe' -and $arg -match '--uninstall') { if ($arg -notmatch '--force-uninstall') { $arg += ' --force-uninstall' }; return & $plan 'chromium' $exe $arg.Trim() }
    # NSIS convention; a non-NSIS uninstaller ignores /S and just shows its window
    if ($leaf -match '(?i)^(uninstall|uninst)\.exe$') { return & $plan 'nsis' $exe "$arg /S".Trim() }
    return & $plan 'interactive' $exe $arg
}

. (Join-Path $PSScriptRoot 'AsUser.ps1')   # Invoke-AsUser: winget refuses user-scope packages from an admin token

function Remove-Leftovers($e, [string]$loc, [bool]$DeleteFolder) {
    if ($loc -and (Test-Path -LiteralPath $loc)) {
        # another installed app living in (or under) the same folder: leave the folder alone
        $shared = @(Get-Arp | Where-Object { $_.PSPath -ne $e.PSPath -and $_.UninstallString -and ((Get-Loc $_) -eq $loc -or (Get-Loc $_) -like "$loc\*") })
        $mb = [int]((Get-ChildItem -LiteralPath $loc -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum / 1MB)
        if ($DeleteFolder -and (Test-Deletable $loc) -and -not $shared) { Remove-Item -LiteralPath $loc -Recurse -Force -ErrorAction SilentlyContinue; Log "  removed folder $loc ($mb MB)" }
        else { Log "  leftover folder kept: $loc ($mb MB)$(if ($shared) { ' - shared with ' + ($shared.DisplayName -join ', ') })" }
    }
    if ($loc) {
        # other uninstall entries for the same folder (e.g. an EA entry next to the Steam one) with no uninstaller of their own
        Get-Arp | Where-Object { (Get-Loc $_) -eq $loc -and -not $_.UninstallString -and $_.PSPath -ne $e.PSPath } | ForEach-Object { Remove-Item -LiteralPath $_.PSPath -Recurse -Force; Log "  removed orphan entry $($_.DisplayName) ($($_.PSChildName))" }
        $sh = New-Object -ComObject WScript.Shell
        foreach ($d in "$env:APPDATA\Microsoft\Windows\Start Menu\Programs", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs", [Environment]::GetFolderPath('Desktop'), "$env:PUBLIC\Desktop") {
            Get-ChildItem -LiteralPath $d -Recurse -Filter *.lnk -ErrorAction SilentlyContinue | Where-Object { $sh.CreateShortcut($_.FullName).TargetPath -like "$loc\*" } | ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force; Log "  removed shortcut $($_.Name)" }
        }
        # URL protocols / ProgIDs that would launch the deleted program (not file extensions)
        Get-ChildItem 'HKCU:\Software\Classes' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -notlike '.*' } | ForEach-Object {
            $c = (Get-ItemProperty -LiteralPath "$($_.PSPath)\shell\open\command" -ErrorAction SilentlyContinue).'(default)'
            if ($c -and $c -like "*$loc\*") { Remove-Item -LiteralPath $_.PSPath -Recurse -Force; Log "  removed handler $($_.PSChildName)" }
        }
        $af = @{}; Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | ForEach-Object { $af[$_.InstanceID] = [Environment]::ExpandEnvironmentVariables("$($_.Program)") }
        Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $af[$_.Name] -like "$loc\*" -and -not (Test-Path -LiteralPath $af[$_.Name]) } | ForEach-Object { Remove-NetFirewallRule -Name $_.Name; Log "  removed firewall rule $($_.DisplayName)" }
    }
    if (Test-Path -LiteralPath $e.PSPath) { Remove-Item -LiteralPath $e.PSPath -Recurse -Force; Log "  removed uninstall entry $($e.PSChildName)" }
}

if ($Apply -and -not $isAdmin) { Write-Warning 'Not elevated: machine-wide apps will fail. Restart VS Code as administrator.' }
$all = Get-Arp
foreach ($n in $Name) {
    $entries = @($all | Where-Object DisplayName -eq $n)
    if (-not $entries) { Log "NOT FOUND  $n"; continue }
    foreach ($e in $entries) {
        $p = Get-Plan $e; $loc = Get-Loc $e
        $hive = if ($e.PSPath -match 'HKEY_CURRENT_USER') { 'user' } else { 'machine' }
        if (-not $Apply) { '{0,-40} {1,-8} {2,-11} {3} {4}  [{5}]' -f $n, $hive, $p.Method, $p.Exe, $p.Args, $loc; continue }
        Log "== $n ($hive, $($p.Method))"
        $stop = $false   # 'continue' inside switch only leaves the switch, so steps are skipped with this flag
        $byHand = $p.Method -in 'manual', 'steam-game'
        switch ($p.Method) {
            'none'       { Log '  SKIP: no uninstaller and no safe install folder - remove it from Settings > Apps'; $stop = $true }
            'steam-game' { if ($loc) { Remove-Item -LiteralPath (Join-Path (Split-Path (Split-Path $loc)) "appmanifest_$($p.Args).acf") -Force -ErrorAction SilentlyContinue } }
            'manual'     { }
            'winget'     { $r = if ($isAdmin -and $hive -eq 'user') { Invoke-AsUser "winget $($p.Args)" $TimeoutSec } else { (& winget.exe ($p.Args -split ' ') 2>&1 | Select-Object -Last 1) }; Log "  winget: $r" }
            default {
                if ($p.Exe -ne 'msiexec.exe' -and -not (Test-Path -LiteralPath $p.Exe)) { Log "  uninstaller missing: $($p.Exe) - removing the leftovers by hand"; $byHand = $true; break }
                try {
                    $proc = if ($p.Args) { Start-Process -FilePath $p.Exe -ArgumentList $p.Args -PassThru } else { Start-Process -FilePath $p.Exe -PassThru }
                    $null = $proc.Handle   # makes ExitCode available
                    if ($proc.WaitForExit($TimeoutSec * 1000)) { Log "  exit $($proc.ExitCode)" }
                    else { Log "  TIMEOUT: its window may be waiting for a click (PID $($proc.Id))"; $stop = $true }
                } catch { Log "  ERROR $($_.Exception.Message)"; $stop = $true }
            }
        }
        if ($stop) { continue }
        # many uninstallers hand off to a temp copy and exit at once: wait for the entry to disappear
        if (-not $byHand) { $end = (Get-Date).AddSeconds(90); while ((Get-Date) -lt $end -and (Test-Path -LiteralPath $e.PSPath)) { Start-Sleep -Seconds 3 } }
        if (-not $byHand -and $p.Method -eq 'squirrel' -and (Test-Path -LiteralPath $e.PSPath)) { Log '  Squirrel uninstaller left the app behind: removing it by hand'; $byHand = $true }
        if ($byHand -or -not (Test-Path -LiteralPath $e.PSPath)) { Remove-Leftovers $e $loc $byHand }
        else { Log '  STILL INSTALLED - check for an open uninstaller window, or remove it from Settings > Apps' }
        Log "  result: $(if (Test-Path -LiteralPath $e.PSPath) { 'STILL INSTALLED' } else { 'removed' })"
    }
}
if ($Apply) { "Log: $log" }
