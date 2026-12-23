#Requires -Version 5.1
<#
.SYNOPSIS  Runs pc_attack_surface_scan.ps1 with the NVD key from the user's environment and prints the report paths.
.EXAMPLE   .\Invoke-Scan.ps1
.EXAMPLE   .\Invoke-Scan.ps1 -SkipCveLookup      # offline, faster
#>
[CmdletBinding()]
param([string]$ScanScript, [string]$OutDir, [switch]$SkipCveLookup)

# $PSScriptRoot is empty in param() defaults on Windows PowerShell 5.1, so defaults are resolved here
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..\..')).Path
if (-not $ScanScript) { $ScanScript = Join-Path $root 'pc_attack_surface_scan.ps1' }
if (-not $OutDir)     { $OutDir = Join-Path $root 'output' }
if (-not (Test-Path -LiteralPath $ScanScript)) { throw "Scanner not found: $ScanScript" }

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Not elevated: Prefetch, BAM, event logs, unused-app detection and several checks will be skipped. Restart VS Code with "Run as administrator" for a full scan.' }

# a VS Code session started before the key was saved does not see it in $env: - read the user setting
if (-not $env:NVD_API_KEY) { $env:NVD_API_KEY = [Environment]::GetEnvironmentVariable('NVD_API_KEY', 'User') }
Write-Host "NVD API key: $(if ($env:NVD_API_KEY) { 'found' } else { 'none - CVE lookup is ~10x slower and may hit rate limits' })"

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$console = Join-Path $OutDir 'last-run-console.txt'
$before  = Get-Date
$scanArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ScanScript, '-OutDir', $OutDir)
if ($SkipCveLookup) { $scanArgs += '-SkipCveLookup' }
& powershell.exe @scanArgs *> $console
$code = $LASTEXITCODE

Get-Content -LiteralPath $console -Tail 30
$new = @(Get-ChildItem -LiteralPath $OutDir -File | Where-Object { $_.Name -match '^(AttackSurface|App-Hardening-Guide)-' -and $_.LastWriteTime -ge $before })
if ($code -ne 0 -or -not $new) { throw "Scan failed (exit $code). Console log: $console" }
"`nReport files:"; $new | ForEach-Object { "  $($_.FullName)" }
