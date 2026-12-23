#Requires -Version 5.1
<#
.SYNOPSIS  Moves dev caches (npm, pip, conda, NuGet, Hugging Face, Ollama, ...) to another drive by setting each
           tool's own environment variable for your account. Dry run by default.
           Mode clear: the old cache is emptied and the tool refills the new place on demand.
           Mode move: contents (downloaded models, Gradle home) are moved with robocopy first; the variable is only
           set if the copy succeeded. Programs started before the change use the old place until restarted.
           Log with undo lines: output\moves-<date>.log
.EXAMPLE   .\Move-DevCache.ps1
.EXAMPLE   .\Move-DevCache.ps1 -Name npm,pip,huggingface -Apply          # to E:\Users\<you>\DevCache\<name>
#>
[CmdletBinding()]
param([string[]]$Name, [string]$Target = "E:\Users\$env:USERNAME\DevCache", [switch]$Apply, [string]$OutDir)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Lib.ps1"
$OutDir = Get-OutDir $OutDir
if ($Apply -and -not $Name) { throw 'With -Apply, name the caches the user approved: -Name <names>.' }
$all = @(Get-Buckets | Where-Object { $_.Area -eq 'DevCache' -and $_.EnvVar })   # caches without a setting for their place can only be cleaned
if ($Name) {
    $bad = @($Name | Where-Object { $_ -notin $all.Name }); if ($bad) { throw "Unknown cache(s): $($bad -join ', '). Valid: $($all.Name -join ', ')" }
    $all = @($all | Where-Object Name -in $Name)
}
if (-not (Test-Path -LiteralPath (Split-Path -Qualifier $Target))) { throw "Drive of $Target not found." }
$log = Join-Path $OutDir "moves-$(Get-Date -Format 'yyyy-MM-dd').log"
function Write-Log([string]$m) { $l = "$(Get-Date -Format 'HH:mm:ss') $m"; $l; if ($Apply) { Add-Content -LiteralPath $log -Value $l } }

foreach ($b in $all) {
    $old = @($b.Paths | Where-Object { Test-Path -LiteralPath $_ }) | Select-Object -First 1
    if (-not $old) { $old = $b.Paths[0] }
    $new = Join-Path $Target $b.Name
    $bytes = Get-DirBytes $old
    $sameDrive = (Split-Path -Qualifier $old) -eq (Split-Path -Qualifier $new)
    if (-not $Apply) {
        $state = if ($old -eq $new) { 'already moved' } elseif ($sameDrive) { "already on $(Split-Path -Qualifier $old)" } else { "-> $new ($($b.Mode))" }
        if ($bytes -or $Name) { '{0,-12} {1,7:N2} GB  {2,-48} {3}  [{4}]' -f $b.Name, ($bytes / 1GB), $old, $state, $b.EnvVar }
        continue
    }
    if ($old -eq $new -or $sameDrive) { Write-Log "$($b.Name): skipped, already at $old"; continue }
    try {
        $prev = [Environment]::GetEnvironmentVariable($b.EnvVar, 'User')
        New-PrivateDir (Split-Path $Target -Parent)   # e.g. E:\Users\<you>: private, so other accounts can't read or poison the caches
        New-Item -ItemType Directory -Path $new -Force | Out-Null
        if ($b.Mode -eq 'move' -and (Test-Path -LiteralPath $old)) {
            & robocopy.exe $old $new /E /MOVE /COPY:DAT /R:1 /W:1 /NP /NFL /NDL /NJH /NJS | Out-Null
            if ($LASTEXITCODE -ge 8) { throw "robocopy failed (exit $LASTEXITCODE); setting not changed, files may be in both places" }
        }
        [Environment]::SetEnvironmentVariable($b.EnvVar, $new, 'User'); Set-Item -Path "env:$($b.EnvVar)" -Value $new
        if ($b.Mode -eq 'clear' -and (Test-Path -LiteralPath $old)) { Clear-DirContents $old }
        $left = Get-DirBytes $old
        $leftNote = if ($left) { '; {0:N2} GB left at the old place (files in use)' -f ($left / 1GB) } else { '' }
        Write-Log ('{0}: {1} -> {2} ({3:N2} GB{4}). UNDO: [Environment]::SetEnvironmentVariable(''{5}'', {6}, ''User'')' -f
            $b.Name, $old, $new, ($bytes / 1GB), $leftNote, $b.EnvVar, $(if ($prev) { "'$prev'" } else { '$null' }))
    } catch { Write-Log "$($b.Name): ERROR $($_.Exception.Message)" }
}
if ($Apply) { "Restart VS Code, terminals and the affected apps so they use the new places. Log: $log" }
