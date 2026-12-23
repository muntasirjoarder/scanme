#Requires -Version 5.1
<#
.SYNOPSIS  Empties cleanable items from Get-SpaceReport. Dry run by default (sizes and method);
           -Apply -Item <names> deletes and logs to output\cleanup-<date>.log.
           Items: UserTemp WindowsTemp UpdateDownloads DeliveryOptimization ErrorReports RecycleBin ComponentStore
                  and dev caches: npm pip uv yarn bun nuget go conda playwright puppeteer electron huggingface ollama gradle
           Dev caches use the tool's own clean command when the tool is installed. Folders are emptied, never removed;
           links are never followed; files in use are skipped.
.EXAMPLE   .\Clear-Space.ps1
.EXAMPLE   .\Clear-Space.ps1 -Apply -Item UserTemp,UpdateDownloads,npm
#>
[CmdletBinding()]
param([string[]]$Item, [switch]$Apply, [string]$OutDir)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Lib.ps1"
$OutDir = Get-OutDir $OutDir
if ($Apply -and -not $Item) { throw 'With -Apply, name the items the user approved: -Item <names>.' }
$all = @(Get-Buckets)
if ($Item) {
    $bad = @($Item | Where-Object { $_ -notin $all.Name }); if ($bad) { throw "Unknown item(s): $($bad -join ', '). Valid: $($all.Name -join ', ')" }
    $all = @($all | Where-Object Name -in $Item)
}
$admin = Test-Admin
$log = Join-Path $OutDir "cleanup-$(Get-Date -Format 'yyyy-MM-dd').log"
function Write-Log([string]$m) { $l = "$(Get-Date -Format 'HH:mm:ss') $m"; $l; if ($Apply) { Add-Content -LiteralPath $log -Value $l } }
function Get-Size($b) { [int64](($b.Paths | ForEach-Object { Get-DirBytes $_ $b.Age $b.Exclude } | Measure-Object -Sum).Sum) }
function Get-Tool($b) { if ($b.Tool -and $b.Clean) { Get-Command $b.Tool -ErrorAction SilentlyContinue | Select-Object -First 1 } }
function Get-Method($b) {
    $t = Get-Tool $b
    if ($t) { "$($b.Tool) $($b.Clean -join ' ')" }
    elseif ($b.Cmd) { $b.How }
    else { 'empty folder' + $(if ($b.Age) { " (files older than $($b.Age) days)" }) }
}
$sysFree = { (Get-PSDrive $env:SystemDrive[0]).Free }
$start = & $sysFree; $total = [int64]0

foreach ($b in $all) {
    $size = Get-Size $b
    if (-not $Apply) {
        $flag = if ($b.Admin -and -not $admin) { '  [needs admin]' } elseif ($b.Mode -eq 'move') { '  [downloads: Move-DevCache keeps them]' } else { '' }
        '{0,-21} {1,8} GB  {2}{3}' -f $b.Name, $(if ($b.Paths.Count) { '{0:N2}' -f ($size / 1GB) } else { '?' }), (Get-Method $b), $flag
        continue
    }
    if ($b.Admin -and -not $admin) { Write-Log "$($b.Name): skipped, needs admin"; continue }
    $f0 = & $sysFree
    try {
        $t = Get-Tool $b
        if ($t) { & $t.Source @($b.Clean) 2>&1 | Out-Null; if ($LASTEXITCODE) { throw "$($b.Tool) exited $LASTEXITCODE" } }
        elseif ($b.Cmd) { & $b.Cmd }
        else { foreach ($p in $b.Paths) { Clear-Path $p $b.Age $b.Exclude } }
        # measured where the item lives; ComponentStore has no folder to measure, so the drive's free space is used
        $freed = if ($b.Paths.Count) { $size - (Get-Size $b) } else { (& $sysFree) - $f0 }
        $total += [math]::Max(0, $freed)
        Write-Log ('{0}: freed {1:N2} GB ({2})' -f $b.Name, ($freed / 1GB), (Get-Method $b))
    } catch { Write-Log "$($b.Name): ERROR $($_.Exception.Message)" }
}
if ($Apply) { Write-Log ('total freed {0:N2} GB; {1}: free {2:N1} -> {3:N1} GB. Log: {4}' -f ($total / 1GB), $env:SystemDrive, ($start / 1GB), ((& $sysFree) / 1GB), $log) }
