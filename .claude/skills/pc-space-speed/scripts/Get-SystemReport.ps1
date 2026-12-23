#Requires -Version 5.1
<#
.SYNOPSIS  Read-only: what slows the PC. Heat and throttling (CPU firmware limits, GPU, disks), boot times and
           slow-starting items, Fast Startup, startup apps, non-Microsoft auto services and scheduled tasks,
           what is busy now, memory and page file, disk health and TRIM, hardware/disk errors, app hangs and
           crashes, driver and BIOS age. Writes output\system-<time>.txt. Run elevated (boot and disk data).
.EXAMPLE   .\Get-SystemReport.ps1
.EXAMPLE   .\Get-SystemReport.ps1 -Days 60
#>
[CmdletBinding()]
param([int]$Days = 30, [string]$OutDir)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Lib.ps1"
$OutDir = Get-OutDir $OutDir
$admin = Test-Admin; if (-not $admin) { Write-Warning 'Not elevated: boot times, disk counters and some logs are skipped.' }
$since = (Get-Date).AddDays(-$Days)
function Get-Data($e) { $h = @{}; foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $h[$d.Name] = $d.'#text' }; $h }
function Get-Events([hashtable]$f, [int]$Max = 5000) { @(Get-WinEvent -FilterHashtable $f -MaxEvents $Max -ErrorAction SilentlyContinue) }
function Cut([string]$s, [int]$n = 90) { if ($s.Length -gt $n) { $s.Substring(0, $n - 3) + '...' } else { $s } }

# ---------- machine
$os = Get-CimInstance Win32_OperatingSystem; $cs = Get-CimInstance Win32_ComputerSystem; $bios = Get-CimInstance Win32_BIOS; $bb = Get-CimInstance Win32_BaseBoard
$up = (Get-Date) - $os.LastBootUpTime
$plan = (Get-CimInstance -Namespace root\cimv2\power -ClassName Win32_PowerPlan -Filter 'IsActive=True' -ErrorAction SilentlyContinue).ElementName
$fast = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -ErrorAction SilentlyContinue).HiberbootEnabled
$hibOn = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Power' -ErrorAction SilentlyContinue).HibernateEnabled
$biosAge = [math]::Round(((Get-Date) - $bios.ReleaseDate).TotalDays / 365, 1)
Show 'Machine' @(
    [pscustomobject]@{ Item = 'CPU'; Value = "$((Get-CimInstance Win32_Processor | Select-Object -First 1).Name.Trim()), $([Environment]::ProcessorCount) threads" }
    [pscustomobject]@{ Item = 'RAM'; Value = '{0:N1} GB' -f ($cs.TotalPhysicalMemory / 1GB) }
    [pscustomobject]@{ Item = 'Windows'; Value = "$($os.Caption) build $($os.BuildNumber)" }
    [pscustomobject]@{ Item = 'Board / BIOS'; Value = "$($bb.Manufacturer) $($bb.Product), BIOS $($bios.SMBIOSBIOSVersion) from $($bios.ReleaseDate.ToString('yyyy-MM-dd')) ($biosAge years)$(if ($biosAge -ge 5) { ': check the vendor for a newer BIOS' })" }
    [pscustomobject]@{ Item = 'Up since'; Value = "$($os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')) ($([int]$up.TotalDays) d $($up.Hours) h)$(if ($up.TotalDays -ge 7) { ': restart now and then' })" }
    [pscustomobject]@{ Item = 'Power plan'; Value = "$plan" }
    [pscustomobject]@{ Item = 'Fast Startup'; Value = $(if ($hibOn -eq 0) { 'unavailable: hibernation is off' } elseif ($fast -eq 1) { 'on' } else { 'off' }) }
    [pscustomobject]@{ Item = 'Unexpected shutdowns'; Value = "$(@(Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since }).Count) in $Days days (details below and in REFERENCE.md)" }
) Item, Value

# ---------- heat and throttling
$heat = [System.Collections.Generic.List[object]]::new()
$lim = Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Processor-Power'; Id = 37; StartTime = $since }
$heat.Add([pscustomobject]@{ Check = "CPU held back by firmware (last $Days days)"; Result = $(if ($lim) { "$($lim.Count) events, latest $($lim[0].TimeCreated.ToString('yyyy-MM-dd HH:mm')): $(Cut ($lim[0].Message -split "`n")[0] 120)" } else { 'none' }); Meaning = 'heat or power limit slowing the CPU (Kernel-Processor-Power 37)' })
try {
    $c = Get-Counter '\Processor Information(_Total)\% Processor Performance', '\Processor Information(_Total)\% Processor Time' -SampleInterval 1 -MaxSamples 3
    $perf = ($c.CounterSamples | Where-Object Path -like '*performance' | Measure-Object CookedValue -Average).Average
    $load = ($c.CounterSamples | Where-Object Path -like '*processor time' | Measure-Object CookedValue -Average).Average
    $heat.Add([pscustomobject]@{ Check = 'CPU speed now'; Result = ('{0:N0}% of base speed at {1:N0}% load' -f $perf, $load); Meaning = 'well under 100% while busy = throttled' })
} catch { }
foreach ($t in @(Get-CimInstance -Namespace root\wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue)) {
    $heat.Add([pscustomobject]@{ Check = "Board sensor $(Split-Path $t.InstanceName -Leaf)"; Result = ('{0:N0} C' -f ($t.CurrentTemperature / 10 - 273.15)); Meaning = 'ACPI zone: often not the CPU itself' })
}
$smi = Get-Command nvidia-smi -ErrorAction SilentlyContinue
if ($smi) {
    foreach ($g in & $smi.Source --query-gpu=name,temperature.gpu,fan.speed,utilization.gpu,power.draw,power.limit --format=csv,noheader,nounits 2>$null) {
        $v = $g -split ',\s*'
        $heat.Add([pscustomobject]@{ Check = "GPU $($v[0])"; Result = "$($v[1]) C, fan $($v[2])%, load $($v[3])%, power $($v[4]) of $($v[5]) W"; Meaning = 'over ~83 C under load = poor cooling or dust' })
    }
    $why = @(& $smi.Source -q -d PERFORMANCE 2>$null | Where-Object { $_ -match '^\s+(.+?)\s+:\s+Active\s*$' } | ForEach-Object { $Matches[1].Trim() } | Where-Object { $_ -notmatch '^Idle$' })
    $heat.Add([pscustomobject]@{ Check = 'GPU slowed by'; Result = $(if ($why) { $why -join ', ' } else { 'nothing now' }); Meaning = 'Thermal or HW Slowdown = heat' })
}
if ($admin) {
    foreach ($d in Get-PhysicalDisk) {
        $r = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
        if ($r -and $r.Temperature) { $heat.Add([pscustomobject]@{ Check = "Disk $($d.FriendlyName)"; Result = "$($r.Temperature) C$(if ($r.TemperatureMax) { " (max seen $($r.TemperatureMax) C)" })"; Meaning = 'SSD over ~70 C or HDD over ~50 C = too hot' }) }
    }
}
Show 'Heat and throttling' $heat Check, Result, Meaning

# ---------- boot
if ($admin) {
    $boots = Get-Events @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 100 } 8
    Show 'Recent boots (seconds)' ($boots | ForEach-Object { $d = Get-Data $_
        [pscustomobject]@{ When = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm'); Total = [math]::Round([int]$d.BootTime / 1000); 'To desktop' = [math]::Round([int]$d.MainPathBootTime / 1000); 'Settling after' = [math]::Round([int]$d.BootPostBootTime / 1000) } })
    $slow = Get-Events @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 101, 102, 103, 106, 109; StartTime = $since }
    $kind = @{ 101 = 'app'; 102 = 'driver'; 103 = 'service'; 106 = 'background'; 109 = 'device' }
    Show "Slow at startup (last $Days days)" ($slow | ForEach-Object { $d = Get-Data $_; [pscustomobject]@{ Kind = $kind[$_.Id]; Name = $(if ($d.FriendlyName) { $d.FriendlyName } else { $d.Name }); Ms = [int]$d.TotalTime; Extra = [int]$d.DegradationTime } } |
        Group-Object Kind, Name | ForEach-Object { [pscustomobject]@{ Kind = $_.Group[0].Kind; Name = Cut $_.Group[0].Name 60; Times = $_.Count; 'Worst ms' = ($_.Group | Measure-Object Ms -Maximum).Maximum; 'Avg extra ms' = [int]($_.Group | Measure-Object Extra -Average).Average } } |
        Sort-Object 'Avg extra ms' -Descending | Select-Object -First 15)
}

# ---------- startup apps, services, tasks
Show 'Startup apps (Task Manager > Startup)' (Get-StartupEntries | ForEach-Object {
    [pscustomobject]@{ Name = $_.Name; On = $_.Enabled; Where = $_.Where; Publisher = Get-Publisher (Get-ExePath $_.Command); Command = Cut $_.Command 70 } } | Sort-Object { -not $_.On }, Name)

$procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_ }
Show 'Auto-start services, not Microsoft' (Get-CimInstance Win32_Service -Filter "StartMode='Auto'" | ForEach-Object {
    $exe = Get-ExePath $_.PathName; $pub = Get-Publisher $exe
    if ($pub -match 'Microsoft') { return }
    $p = $procs[[int]$_.ProcessId]
    [pscustomobject]@{ Name = $_.Name; DisplayName = Cut $_.DisplayName 45; State = $_.State; Delayed = [bool]$_.DelayedAutoStart; MB = $(if ($p -and $_.ProcessId) { [int]($p.WorkingSet64 / 1MB) } else { '' }); Publisher = $pub } } | Sort-Object Publisher, Name)

Show 'Scheduled tasks, not Microsoft (enabled)' (Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' } | ForEach-Object {
    $i = $_ | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue; $exe = @($_.Actions | Where-Object Execute)[0].Execute
    [pscustomobject]@{ Task = Cut "$($_.TaskPath)$($_.TaskName)" 60; Triggers = (@($_.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace '^MSFT_Task|Trigger$' } | Where-Object { $_ }) | Select-Object -Unique) -join ','
                       'Last run' = $(if ($i -and $i.LastRunTime -gt [datetime]'2000-01-01') { $i.LastRunTime.ToString('yyyy-MM-dd') } else { '' })
                       Publisher = $(if ($exe) { Get-Publisher (Get-ExePath $exe) } else { '(runs a Windows component)' }) } } | Sort-Object Publisher, Task)

# ---------- busy now
$a = @{}; Get-Process | ForEach-Object { if ($null -ne $_.CPU) { $a[$_.Id] = $_.CPU } }
Start-Sleep -Seconds 3
$now = Get-Process | ForEach-Object { [pscustomobject]@{ Name = $_.ProcessName; Cpu = $(if ($a.ContainsKey($_.Id) -and $null -ne $_.CPU) { ($_.CPU - $a[$_.Id]) / 3 / [Environment]::ProcessorCount * 100 } else { 0 }); WS = $_.WorkingSet64 } } |
    Group-Object Name | ForEach-Object { [pscustomobject]@{ Program = $_.Name; Processes = $_.Count; 'CPU %' = [math]::Round(($_.Group | Measure-Object Cpu -Sum).Sum, 1); 'Memory MB' = [int](($_.Group | Measure-Object WS -Sum).Sum / 1MB) } }
Show 'Busy now: CPU (3-second sample)' ($now | Sort-Object 'CPU %' -Descending | Select-Object -First 10)
Show 'Busy now: memory' ($now | Sort-Object 'Memory MB' -Descending | Select-Object -First 10)

# ---------- memory
$pf = @(Get-CimInstance Win32_PageFileUsage)
Show 'Memory' @(
    [pscustomobject]@{ Item = 'RAM in use'; Value = ('{0:N1} of {1:N1} GB ({2:N0}%)' -f (($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / 1MB), ($os.TotalVisibleMemorySize / 1MB), (100 * (1 - $os.FreePhysicalMemory / $os.TotalVisibleMemorySize))) }
    [pscustomobject]@{ Item = 'Committed (RAM + page file)'; Value = ('{0:N1} of {1:N1} GB' -f (($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) / 1MB), ($os.TotalVirtualMemorySize / 1MB)) }
    [pscustomobject]@{ Item = 'Page file'; Value = (($pf | ForEach-Object { "$($_.Name): $($_.AllocatedBaseSize) MB, in use $($_.CurrentUsage) MB, peak $($_.PeakUsage) MB" }) -join '; ') }
) Item, Value

# ---------- disks
$trim = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -ErrorAction SilentlyContinue).DisableDeleteNotification
$defrag = Get-ScheduledTask -TaskPath '\Microsoft\Windows\Defrag\' -TaskName 'ScheduledDefrag' -ErrorAction SilentlyContinue
$dInfo = if ($defrag) { $defrag | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue }
Show 'Disks' (Get-PhysicalDisk | ForEach-Object {
    $r = if ($admin) { $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue }
    $vols = (Get-Partition -DiskNumber $_.DeviceId -ErrorAction SilentlyContinue | Where-Object DriveLetter | ForEach-Object { $v = Get-Volume -DriveLetter $_.DriveLetter; '{0}: {1:N0}% free' -f $_.DriveLetter, (100 * $v.SizeRemaining / $v.Size) }) -join ', '
    [pscustomobject]@{ Disk = $_.FriendlyName; Media = $_.MediaType; Bus = $_.BusType; Health = "$($_.HealthStatus)/$($_.OperationalStatus)"; GB = [int]($_.Size / 1GB); Volumes = $vols
                       Wear = $(if ($r) { $r.Wear }); 'Read err' = $(if ($r) { $r.ReadErrorsTotal }); 'Power-on h' = $(if ($r) { $r.PowerOnHours }) } })
Show 'SSD care' @(
    [pscustomobject]@{ Item = 'TRIM'; Value = $(if ($trim -eq 1) { 'OFF: turn it on (fsutil behavior set DisableDeleteNotify 0)' } else { 'on' }) }
    [pscustomobject]@{ Item = 'Weekly optimise task'; Value = $(if ($defrag) { "$($defrag.State), last run $(if ($dInfo) { $dInfo.LastRunTime.ToString('yyyy-MM-dd') })" } else { 'missing' }) }
) Item, Value

# ---------- errors
$sysErr = Get-Events @{ LogName = 'System'; Level = 1, 2, 3; StartTime = $since } 8000 | Where-Object { $_.ProviderName -match '^(disk|Ntfs|Microsoft-Windows-Ntfs|volmgr|storahci|stornvme|iaStor\w*|Microsoft-Windows-WHEA-Logger|Microsoft-Windows-Kernel-Power|Microsoft-Windows-WER-SystemErrorReporting|EventLog)$' -and -not ($_.ProviderName -eq 'EventLog' -and $_.Id -ne 6008) }
Show "Hardware, disk and shutdown problems (last $Days days)" ($sysErr | Group-Object ProviderName, Id | ForEach-Object {
    [pscustomobject]@{ Source = $_.Group[0].ProviderName -replace '^Microsoft-Windows-'; Id = $_.Group[0].Id; Count = $_.Count; Latest = $_.Group[0].TimeCreated.ToString('yyyy-MM-dd HH:mm'); Message = Cut (($_.Group[0].Message -split "`n")[0]).Trim() 100 } } | Sort-Object Count -Descending)
$kp = Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since }
Show 'Unexpected shutdowns (Kernel-Power 41)' ($kp | ForEach-Object { $d = Get-Data $_
    $wake = Get-Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Power-Troubleshooter'; Id = 1; StartTime = $_.TimeCreated.AddMinutes(-30); EndTime = $_.TimeCreated } 1
    [pscustomobject]@{ When = $_.TimeCreated.ToString('yyyy-MM-dd HH:mm'); 'Bluescreen code' = $d.BugcheckCode; 'Power button held' = [bool][int64]$d.PowerButtonTimestamp
                       'While asleep' = ([int]$d.SleepInProgress -ne 0); 'Woke from sleep < 30 min before' = [bool]$wake } })
$appErr = Get-Events @{ LogName = 'Application'; ProviderName = 'Application Hang', 'Application Error'; StartTime = $since } 3000
Show "Apps that hung or crashed (last $Days days)" ($appErr | ForEach-Object { [pscustomobject]@{ Kind = $(if ($_.ProviderName -eq 'Application Hang') { 'hang' } else { 'crash' }); App = "$($_.Properties[0].Value)" } } |
    Group-Object Kind, App | ForEach-Object { [pscustomobject]@{ Kind = $_.Group[0].Kind; App = $_.Group[0].App; Times = $_.Count } } | Sort-Object Times -Descending | Select-Object -First 12)

# ---------- drivers
Show 'Vendor drivers (display, network, sound, storage, chipset)' (Get-CimInstance Win32_PnPSignedDriver | Where-Object { $_.DriverProviderName -and $_.DriverProviderName -notmatch 'Microsoft' -and $_.DeviceClass -in 'DISPLAY', 'NET', 'MEDIA', 'SCSIADAPTER', 'HDC', 'SYSTEM', 'BLUETOOTH' } |
    Sort-Object DeviceName -Unique | ForEach-Object {
        $age = if ($_.DriverDate -and $_.DriverDate.Year -ge 2000) { [math]::Round(((Get-Date) - $_.DriverDate).TotalDays / 365, 1) }
        # chipset SYSTEM entries are only names (INF files), so their age means nothing; the Management Engine is real software
        $real = $_.DeviceClass -ne 'SYSTEM' -or $_.DeviceName -match 'Management Engine'
        [pscustomobject]@{ Device = Cut $_.DeviceName 50; Class = $_.DeviceClass; Provider = $_.DriverProviderName; Version = $_.DriverVersion; Date = $(if ($age) { $_.DriverDate.ToString('yyyy-MM-dd') } else { 'INF only' }); Note = $(if ($real -and $age -ge 3) { "$age years: check vendor" }) } } |
    Sort-Object Class, Device)

$txt = Join-Path $OutDir "system-$(Get-Date -Format 'yyyy-MM-dd_HH-mm').txt"
Set-Content -LiteralPath $txt -Value $script:ReportText.ToString() -Encoding UTF8
"`nSaved: $txt"
