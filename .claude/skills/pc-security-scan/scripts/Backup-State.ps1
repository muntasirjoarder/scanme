#Requires -Version 5.1
<#
.SYNOPSIS  Snapshot before any change: restore point, firewall policy, audit policy, SMB config, the registry
           keys Set-Hardening touches, and ACLs of given folders. Prints the backup folder. Needs admin.
.EXAMPLE   .\Backup-State.ps1 -AclPaths 'C:\Lua','E:\tools'
#>
[CmdletBinding()]
# 10 GB: a 4 GB cap was overflowed by multi-GB installs (VS Build Tools) and Windows deleted the restore point (volsnap event 36)
param([string[]]$AclPaths = @(), [string]$OutDir, [uint64]$ShadowMaxBytes = 10GB)
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot '..\..\..\..\output' }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run elevated (VS Code "Run as administrator").' }

$bk = Join-Path (Resolve-Path $OutDir).Path "backup-$(Get-Date -Format 'yyyy-MM-dd_HH-mm')"
New-Item -ItemType Directory -Path $bk -Force | Out-Null

# 1. restore point: the one rollback that covers registry and system files
Enable-ComputerRestore -Drive "$env:SystemDrive\"
# cap shadow storage through CIM, not vssadmin.exe (the scan flags vssadmin runs in Prefetch)
$vol = Get-CimInstance Win32_Volume -Filter "DriveLetter='$env:SystemDrive'"
$ss  = Get-CimInstance Win32_ShadowStorage | Where-Object { $_.Volume.DeviceID -eq $vol.DeviceID }
if ($ss -and $ss.MaxSpace -gt $ShadowMaxBytes) { Set-CimInstance -InputObject $ss -Property @{ MaxSpace = $ShadowMaxBytes } }
$beforeRp = @(Get-ComputerRestorePoint).Count
Checkpoint-Computer -Description 'Before security hardening (pc-security-scan)' -RestorePointType MODIFY_SETTINGS -WarningAction SilentlyContinue
$rp = Get-ComputerRestorePoint | Select-Object -Last 1
# Windows creates at most one restore point per 24 h and only warns, so report what actually exists
if (@(Get-ComputerRestorePoint).Count -gt $beforeRp) { "restore point: #$($rp.SequenceNumber) created" }
elseif ($rp) { "restore point: none created (24 h limit); latest is #$($rp.SequenceNumber) from $($rp.ConvertToDateTime($rp.CreationTime))" }
else { Write-Warning 'No restore point exists - System Protection may be off by policy.' }

# 2. policies and settings
netsh advfirewall export "$bk\firewall.wfw" | Out-Null
auditpol /backup /file:"$bk\auditpol.csv" | Out-Null
Get-SmbServerConfiguration | Select-Object RequireSecuritySignature, EnableSecuritySignature | Out-File "$bk\smb.txt"
foreach ($k in 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient',
               'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
               'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell',
               'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
               'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server',
               'HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings',
               'HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings') {
    reg export $k ("$bk\" + ($k -replace '[\\ ]', '_') + '.reg') /y 2>$null | Out-Null   # a missing key just has nothing to save
}
# 3. folder permissions (restore with: icacls <parent> /restore <file>)
foreach ($p in $AclPaths) {
    if (Test-Path -LiteralPath $p) { icacls $p /save ("$bk\acl-" + ($p -replace '[:\\ ]', '_') + '.txt') /t /c /q | Out-Null }
    else { Write-Warning "ACL path not found: $p" }
}
Get-ChildItem -LiteralPath $bk | ForEach-Object { "  $($_.Name)" }
$bk
