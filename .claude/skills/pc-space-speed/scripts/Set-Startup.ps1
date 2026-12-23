#Requires -Version 5.1
<#
.SYNOPSIS  Turns off startup apps, auto-start services and scheduled tasks the user picked. Dry run by default.
           Startup apps: Task Manager's own off switch. Services: start type -> Manual (they still start when
           something needs them; never Disabled). Tasks: disabled. Microsoft-signed services are refused.
           With -Apply every previous state is saved first to output\startup-changes-<time>.csv;
           -Undo <that csv> puts it all back. Needs admin for HKLM entries, services and most tasks.
.EXAMPLE   .\Set-Startup.ps1 -Startup 'Steam','Discord' -Service 'AdobeARMservice' -Task '\GoogleUpdateTaskMachineUA'
.EXAMPLE   .\Set-Startup.ps1 -Startup 'Discord' -Apply
.EXAMPLE   .\Set-Startup.ps1 -Undo 'E:\scanme\output\startup-changes-2026-12-23_10-00.csv'
#>
[CmdletBinding()]
param([string[]]$Startup, [string[]]$Service, [string[]]$Task, [switch]$Apply, [string]$Undo, [string]$OutDir)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Lib.ps1"
$OutDir = Get-OutDir $OutDir
$svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services'
function Split-Task([string]$Path) { $i = $Path.LastIndexOf('\'); @{ TaskPath = $Path.Substring(0, $i + 1); TaskName = $Path.Substring($i + 1) } }
function Set-Approved([string]$Key, [string]$Name, [byte[]]$Bytes) {
    if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
    if ($Bytes) { New-ItemProperty -LiteralPath $Key -Name $Name -PropertyType Binary -Value $Bytes -Force | Out-Null }
    else { Remove-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction SilentlyContinue }
}

# ---------- undo
if ($Undo) {
    foreach ($c in Import-Csv -LiteralPath $Undo) {
        try {
            switch ($c.Kind) {
                'Startup' { Set-Approved $c.Location $c.Name $(if ($c.Previous) { [byte[]]($c.Previous -split '-' | ForEach-Object { [Convert]::ToByte($_, 16) }) }) }
                'Service' {
                    $type = @{ Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled' }[$c.Previous]
                    Set-Service -Name $c.Name -StartupType $type
                    if ($c.Previous -eq 'Auto') { Set-ItemProperty -LiteralPath "$svcKey\$($c.Name)" -Name DelayedAutostart -Value ([int]($c.Extra -eq 'True')) -Type DWord }
                }
                'Task' { $t = Split-Task $c.Name; if ($c.Previous -ne 'Disabled') { Enable-ScheduledTask @t | Out-Null } }
            }
            "RESTORED $($c.Kind) $($c.Name) -> $($c.Previous)$(if ($c.Kind -eq 'Service' -and $c.Extra -eq 'True') { ' (delayed)' })"
        } catch { "ERROR $($c.Kind) $($c.Name): $($_.Exception.Message)" }
    }
    return
}
if (-not ($Startup -or $Service -or $Task)) { throw 'Name what to turn off: -Startup, -Service and/or -Task (names as in Get-SystemReport).' }

# ---------- find every target first; stop if any is unknown or refused
$plan = [System.Collections.Generic.List[object]]::new(); $errors = @()
$entries = @(Get-StartupEntries)
foreach ($n in $Startup) {
    $e = @($entries | Where-Object Name -eq $n)
    if ($e.Count -ne 1) { $errors += "startup '$n': $(if ($e) { 'found more than once' } else { 'not found' })"; continue }
    $plan.Add([pscustomobject]@{ Kind = 'Startup'; Name = $n; Location = $e[0].Approved; Previous = $e[0].Raw; Extra = $e[0].Where; Now = $(if ($e[0].Enabled) { 'on' } else { 'off already' }) })
}
foreach ($n in $Service) {
    $s = Get-CimInstance Win32_Service -Filter "Name='$($n -replace "'", "''")'"
    if (-not $s) { $errors += "service '$n': not found"; continue }
    $pub = Get-Publisher (Get-ExePath $s.PathName)
    if ($pub -match 'Microsoft') { $errors += "service '$n': Windows service ($pub), not changed by this skill"; continue }
    $plan.Add([pscustomobject]@{ Kind = 'Service'; Name = $s.Name; Location = $s.DisplayName; Previous = $s.StartMode; Extra = [bool]$s.DelayedAutoStart; Now = "$($s.StartMode)$(if ($s.DelayedAutoStart) { ' (delayed)' }), $($s.State)" })
}
foreach ($n in $Task) {
    $t = Split-Task $n; $st = @(Get-ScheduledTask @t -ErrorAction SilentlyContinue)
    if ($st.Count -ne 1) { $errors += "task '$n': $(if ($st) { "matches $($st.Count) tasks" } else { 'not found' })"; continue }
    $st = $st[0]
    if ($st.TaskPath -like '\Microsoft\*') { $errors += "task '$n': Windows task, not changed by this skill"; continue }
    $plan.Add([pscustomobject]@{ Kind = 'Task'; Name = "$($st.TaskPath)$($st.TaskName)"; Location = ''; Previous = "$($st.State)"; Extra = ''; Now = "$($st.State)" })
}
if ($errors) { throw ("Nothing changed:`n  " + ($errors -join "`n  ")) }

if (-not $Apply) { $plan | ForEach-Object { '{0,-8} {1,-40} now: {2,-22} -> {3}' -f $_.Kind, $_.Name, $_.Now, $(switch ($_.Kind) { 'Startup' { 'off' } 'Service' { 'Manual' } 'Task' { 'Disabled' } }) }; return }

# ---------- apply: save previous states first
$undoCsv = Join-Path $OutDir "startup-changes-$(Get-Date -Format 'yyyy-MM-dd_HH-mm-ss').csv"
$plan | Select-Object Kind, Name, Location, Previous, Extra | Export-Csv -LiteralPath $undoCsv -NoTypeInformation -Encoding UTF8
foreach ($c in $plan) {
    try {
        switch ($c.Kind) {
            'Startup' { Set-Approved $c.Location $c.Name ([byte[]](3, 0, 0, 0) + [BitConverter]::GetBytes((Get-Date).ToFileTime())) }   # what Task Manager writes
            'Service' { Set-Service -Name $c.Name -StartupType Manual }
            'Task'    { $t = Split-Task $c.Name; Disable-ScheduledTask @t | Out-Null }
        }
        $after = switch ($c.Kind) {
            'Startup' { $(if ((@(Get-StartupEntries) | Where-Object Name -eq $c.Name).Enabled) { 'still on' } else { 'off' }) }
            'Service' { (Get-CimInstance Win32_Service -Filter "Name='$($c.Name -replace "'", "''")'").StartMode }
            'Task'    { $t = Split-Task $c.Name; "$((Get-ScheduledTask @t).State)" }
        }
        "DONE  $($c.Kind) $($c.Name): $after"
    } catch { "ERROR $($c.Kind) $($c.Name): $($_.Exception.Message)" }
}
"Undo: .\Set-Startup.ps1 -Undo '$undoCsv'"
