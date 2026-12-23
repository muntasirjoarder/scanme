#Requires -Version 5.1
<#
.SYNOPSIS  Upgrades winget packages one at a time and logs each result. A package installed for the user only is
           retried non-elevated. Without -Apply it shows installed -> available for each id.
.EXAMPLE   .\Update-Apps.ps1 -Id Git.Git, PuTTY.PuTTY            # dry run
.EXAMPLE   .\Update-Apps.ps1 -Id Git.Git, PuTTY.PuTTY -Apply
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string[]]$Id, [switch]$Apply, [int]$TimeoutSec = 1800, [string]$OutDir)
if (-not $OutDir) { $OutDir = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..\output')).Path }
. (Join-Path $PSScriptRoot 'AsUser.ps1')
$log = Join-Path $OutDir "updates-$(Get-Date -Format 'yyyy-MM-dd').log"
function Log([string]$m) { $l = "$(Get-Date -Format HH:mm:ss) $m"; $l; if ($Apply) { Add-Content -LiteralPath $log -Value $l } }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$common = '--exact --silent --accept-package-agreements --accept-source-agreements --disable-interactivity'

# what winget currently offers, by id
$pending = @{}
foreach ($l in (winget upgrade --include-unknown --accept-source-agreements --disable-interactivity 2>$null)) {
    foreach ($i in $Id) { if ($l -match "\s$([regex]::Escape($i))\s+(\S.*?)\s+(\S+)\s+winget\s*$") { $pending[$i] = "$($Matches[1]) -> $($Matches[2])" } }
}
foreach ($i in $Id) {
    if (-not $pending.ContainsKey($i)) {
        # 'winget upgrade' can list a package under another source's id (e.g. PuTTY under msstore): ask for this id directly
        foreach ($l in (winget list --id $i --exact --accept-source-agreements --disable-interactivity 2>$null)) { if ($l -match "\s$([regex]::Escape($i))\s+(\S.*?)\s+(\S+)\s+winget\s*$") { $pending[$i] = "$($Matches[1]) -> $($Matches[2])" } }
    }
    if (-not $pending.ContainsKey($i)) { Log "SKIP  $i : no upgrade offered (already current, or the id is wrong)"; continue }
    if (-not $Apply) { '{0,-42} {1}' -f $i, $pending[$i]; continue }
    $out = Join-Path $env:TEMP "pss-wg-$([guid]::NewGuid().ToString('N')).txt"
    # winget skips packages whose installed version it cannot read unless told otherwise
    $flags = $common; if ($pending[$i] -match '^Unknown') { $flags += ' --include-unknown' }
    try {
        $p = Start-Process winget.exe -ArgumentList "upgrade --id $i $flags" -NoNewWindow -PassThru -RedirectStandardOutput $out
        $null = $p.Handle   # makes ExitCode available
        if (-not $p.WaitForExit($TimeoutSec * 1000)) { Log "TIMEOUT $i after $TimeoutSec s (PID $($p.Id) left running)"; continue }
        $text = (Get-Content -LiteralPath $out -ErrorAction SilentlyContinue | Where-Object { $_ -match '\w' -and $_ -notmatch '^\s*[-\\|/]\s*$' } | Select-Object -Last 2) -join ' / '
        if ($isAdmin -and $text -match '(?i)administrator|user scope') {
            Log "      $i : user-scope package, retrying without admin rights"
            $text = Invoke-AsUser "winget upgrade --id $i $flags" $TimeoutSec
        }
        Log ('{0,-5} {1} ({2}) : {3}' -f $(if ($p.ExitCode -eq 0 -or $text -match 'Successfully installed') { 'OK' } else { 'FAIL' }), $i, $pending[$i], $text)
    } finally { Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue }
}
if ($Apply) { "Log: $log" }
