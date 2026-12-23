#Requires -Version 5.1
<#
.SYNOPSIS  Reports the hardening items below; with -Apply, fixes the ones not yet OK and re-checks them.
           Items: StaleFirewall WritablePath SmbSigning Llmnr AutoRun ProcessAudit ScriptBlockLogging LogSizes
                  RdpOff UacAlwaysNotify ScriptHostOff (these three are the user's call - see TRIAGE.md)
           Run Backup-State.ps1 first. Needs admin. -Apply needs -Only with the approved items.
.EXAMPLE   .\Set-Hardening.ps1                                   # report only
.EXAMPLE   .\Set-Hardening.ps1 -Apply -Only StaleFirewall,WritablePath
#>
[CmdletBinding()]
param([switch]$Apply, [string[]]$Only, [string[]]$PathFolders, [string]$OutDir)
$ErrorActionPreference = 'Stop'
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot '..\..\..\..\output' }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run elevated (VS Code "Run as administrator").' }
if ($Apply -and -not $Only) { throw 'With -Apply, name the items the user approved: -Only <items>.' }

function Get-Dword([string]$Key, [string]$Name) { (Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction SilentlyContinue).$Name }
function Set-Dword([string]$Key, [string]$Name, [int]$Value) {
    if (-not (Test-Path -LiteralPath $Key)) { New-Item -Path $Key -Force | Out-Null }
    New-ItemProperty -LiteralPath $Key -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

# ---------- stale firewall rules: inbound allow for a program in a user-writable folder that no longer exists
# (anyone can drop a file at that path and get inbound network access)
$UserWritableRx = '(?i)\\(AppData|Temp|Tmp|Downloads|Users\\Public|ProgramData|\$Recycle\.Bin|Windows\\Tasks|Windows\\Tracing)\\'
function Get-StaleFirewallRules {
    $af = @{}; Get-NetFirewallApplicationFilter | ForEach-Object { $af[$_.InstanceID] = $_.Program }   # pair by ID: pipeline order is not reliable
    foreach ($r in (Get-NetFirewallRule -Direction Inbound -Action Allow)) {
        $p = $af[$r.Name]
        if (-not $p -or $p -in 'Any', 'System') { continue }
        $x = [Environment]::ExpandEnvironmentVariables($p)
        if ($x -match $UserWritableRx -and -not (Test-Path -LiteralPath $x)) { [pscustomobject]@{ Id = $r.Name; Name = $r.DisplayName; Program = $x } }
    }
}

# ---------- writable folders in the machine PATH
$NonAdminSids = 'S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4'          # Everyone, Authenticated Users, Users, INTERACTIVE
$AdminOwners  = 'S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'   # Administrators, SYSTEM, TrustedInstaller
$R = [System.Security.AccessControl.FileSystemRights]
$WriteMask    = $R::CreateFiles -bor $R::CreateDirectories -bor $R::Delete -bor $R::ChangePermissions -bor $R::TakeOwnership
$RenameMask   = $R::Delete -bor $R::DeleteSubdirectoriesAndFiles -bor $R::ChangePermissions -bor $R::TakeOwnership
$ProtectedRx  = '(?i)^(' + ((@($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, "$env:SystemDrive\Users") | Where-Object { $_ } | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(\\|$)'

function Test-Risky([string]$Path, $Mask) {
    $acl = Get-Acl -LiteralPath $Path
    # an owner can rewrite the DACL from a non-elevated process
    $owner = try { ([Security.Principal.NTAccount]$acl.Owner).Translate([Security.Principal.SecurityIdentifier]).Value } catch { $acl.Owner }
    if ($owner -notin $AdminOwners) { return "owned by $($acl.Owner)" }
    foreach ($a in $acl.Access) {
        if ($a.AccessControlType -ne 'Allow' -or ($a.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        $sid = try { $a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' }
        if ($sid -in $NonAdminSids -and ($a.FileSystemRights -band $Mask)) { return "$($a.IdentityReference) has $($a.FileSystemRights)" }
    }
    return $null
}
function Get-WritablePathTargets {
    $folders = $PathFolders
    if (-not $folders) { $folders = [Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';' | Where-Object { $_ } }
    foreach ($f in ($folders | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_).TrimEnd('\') } | Sort-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $f -PathType Container)) { continue }
        $full = (Resolve-Path -LiteralPath $f).Path.TrimEnd('\'); $root = [IO.Path]::GetPathRoot($full).TrimEnd('\')
        $chain = @(); $p = $full; while ($p -and $p -ne $root) { $chain += $p; $p = (Split-Path $p -Parent).TrimEnd('\') }
        # lock the HIGHEST risky folder: the PATH folder if it is writable, or an ancestor that can be renamed and replaced
        $target = $null; $why = $null
        for ($i = 0; $i -lt $chain.Count; $i++) {
            $mask = if ($i -eq 0) { $WriteMask } else { $RenameMask }
            $r = Test-Risky $chain[$i] $mask
            if ($r) { $target = $chain[$i]; $why = $r }
        }
        if (-not $target) { continue }
        $manual = if ($full -like "$env:USERPROFILE\*") { 'folder is in your profile: move it from the machine PATH to the user PATH' }
                  elseif ($target -match $ProtectedRx) { "would change a system folder ($target): fix the PATH folder by hand" }
        [pscustomobject]@{ PathFolder = $full; Lock = $target; Why = $why; AutoFix = -not $manual; Manual = $manual }
    }
}
function Lock-Folder([string]$Path) {
    icacls $Path /setowner '*S-1-5-32-544' /t /c /q | Out-Null
    icacls $Path /inheritance:d /q | Out-Null
    foreach ($s in $NonAdminSids) { icacls $Path /remove:g "*$s" /t /c /q | Out-Null }
    icacls $Path /grant '*S-1-5-32-545:(OI)(CI)(RX)' /q | Out-Null   # programs in it must still run for everyone
}

# ---------- items
$secLog = 'Security'; $psLog = 'Microsoft-Windows-PowerShell/Operational'
function Get-LogMB([string]$n) { [int]((New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration $n).MaximumSizeInBytes / 1MB) }
function Set-LogMB([string]$n, [int]$mb) { $c = New-Object System.Diagnostics.Eventing.Reader.EventLogConfiguration $n; if ($c.MaximumSizeInBytes -lt $mb * 1MB) { $c.MaximumSizeInBytes = $mb * 1MB; $c.SaveChanges() } }
$procAuditGuid = '{0CCE922B-69AE-11D9-BED3-505054503030}'   # Process Creation; GUID works on any Windows language
$tsKey    = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdpGroup = '@FirewallAPI.dll,-28752'                       # "Remote Desktop" rule group, any Windows language
$polSys   = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$wshKeys  = 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows Script Host\Settings'   # 64- and 32-bit wscript/cscript
function Get-RdpRulesOn { @(Get-NetFirewallRule -Group $rdpGroup -ErrorAction SilentlyContinue | Where-Object Enabled -eq 'True').Count }

$items = @(
    [pscustomobject]@{ Name = 'StaleFirewall'; Want = 'no inbound rules for missing programs in user folders'
        Now = { $s = @(Get-StaleFirewallRules); if ($s) { "$($s.Count) stale: " + (($s.Program | Select-Object -Unique) -join '; ') } else { 'none' } }
        Ok  = { @(Get-StaleFirewallRules).Count -eq 0 }
        Fix = { $s = @(Get-StaleFirewallRules); $s | Export-Csv (Join-Path $OutDir "removed-fw-rules-$(Get-Date -Format 'yyyy-MM-dd_HH-mm').csv") -NoTypeInformation; $s | ForEach-Object { Remove-NetFirewallRule -Name $_.Id } } }
    [pscustomobject]@{ Name = 'WritablePath'; Want = 'machine PATH folders writable/ownable by admins only'
        Now = { $t = @(Get-WritablePathTargets); if ($t) { ($t | ForEach-Object { if ($_.AutoFix) { "$($_.PathFolder) -> lock $($_.Lock) ($($_.Why))" } else { "$($_.PathFolder) [MANUAL: $($_.Manual)]" } }) -join '; ' } else { 'all locked' } }
        Ok  = { @(Get-WritablePathTargets | Where-Object AutoFix).Count -eq 0 }
        Fix = { Get-WritablePathTargets | Where-Object AutoFix | Select-Object -ExpandProperty Lock -Unique | ForEach-Object { Lock-Folder $_ } } }
    [pscustomobject]@{ Name = 'SmbSigning'; Want = 'RequireSecuritySignature True'
        Now = { $sh = @(Get-SmbShare | Where-Object Name -notmatch '\$$').Count; "$((Get-SmbServerConfiguration).RequireSecuritySignature) (shares: $sh, sessions: $(@(Get-SmbSession).Count))" }
        Ok  = { (Get-SmbServerConfiguration).RequireSecuritySignature }
        Fix = { Set-SmbServerConfiguration -RequireSecuritySignature $true -Force } }
    [pscustomobject]@{ Name = 'Llmnr'; Want = 'EnableMulticast=0'
        Now = { "EnableMulticast=$(Get-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast')" }
        Ok  = { (Get-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast') -eq 0 }
        Fix = { Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0 } }
    [pscustomobject]@{ Name = 'AutoRun'; Want = 'NoDriveTypeAutoRun=255'
        Now = { "NoDriveTypeAutoRun=$(Get-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun')" }
        Ok  = { (Get-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun') -eq 255 }
        Fix = { Set-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255 } }
    [pscustomobject]@{ Name = 'ProcessAudit'; Want = 'Process Creation success audited, with command lines'
        Now = { "$((auditpol /get /subcategory:$procAuditGuid /r | ConvertFrom-Csv).'Inclusion Setting'); cmdline=$(Get-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled')" }
        Ok  = { ((auditpol /get /subcategory:$procAuditGuid /r | ConvertFrom-Csv).'Inclusion Setting' -match 'Success') -and (Get-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled') -eq 1 }
        Fix = { auditpol /set /subcategory:$procAuditGuid /success:enable | Out-Null; Set-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1 } }
    [pscustomobject]@{ Name = 'ScriptBlockLogging'; Want = 'EnableScriptBlockLogging=1'
        Now = { "EnableScriptBlockLogging=$(Get-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging')" }
        Ok  = { (Get-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging') -eq 1 }
        Fix = { Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1 } }
    [pscustomobject]@{ Name = 'LogSizes'; Want = 'Security >= 128 MB, PowerShell >= 100 MB (so new logging is not rolled over in a day)'
        Now = { "Security=$(Get-LogMB $secLog) MB, PowerShell=$(Get-LogMB $psLog) MB" }
        Ok  = { (Get-LogMB $secLog) -ge 128 -and (Get-LogMB $psLog) -ge 100 }
        Fix = { Set-LogMB $secLog 128; Set-LogMB $psLog 100 } }   # EventLogConfiguration, not wevtutil.exe, which the scan flags
    [pscustomobject]@{ Name = 'RdpOff'; Want = 'Remote Desktop off and its firewall rules disabled'
        Now = { "fDenyTSConnections=$(Get-Dword $tsKey 'fDenyTSConnections'), RDP firewall rules on: $(Get-RdpRulesOn)" }
        Ok  = { (Get-Dword $tsKey 'fDenyTSConnections') -eq 1 -and (Get-RdpRulesOn) -eq 0 }
        Fix = { Set-Dword $tsKey 'fDenyTSConnections' 1; Disable-NetFirewallRule -Group $rdpGroup } }
    [pscustomobject]@{ Name = 'UacAlwaysNotify'; Want = 'UAC slider at the top: ConsentPromptBehaviorAdmin=2, PromptOnSecureDesktop=1'
        Now = { "EnableLUA=$(Get-Dword $polSys 'EnableLUA'), ConsentPromptBehaviorAdmin=$(Get-Dword $polSys 'ConsentPromptBehaviorAdmin'), PromptOnSecureDesktop=$(Get-Dword $polSys 'PromptOnSecureDesktop')" }
        Ok  = { (Get-Dword $polSys 'EnableLUA') -eq 1 -and (Get-Dword $polSys 'ConsentPromptBehaviorAdmin') -eq 2 -and (Get-Dword $polSys 'PromptOnSecureDesktop') -eq 1 }
        Fix = { Set-Dword $polSys 'ConsentPromptBehaviorAdmin' 2; Set-Dword $polSys 'PromptOnSecureDesktop' 1 } }   # EnableLUA=0 (UAC off) is left for the user: it needs a restart
    [pscustomobject]@{ Name = 'ScriptHostOff'; Want = '.vbs/.js files cannot run: WSH Enabled=0 (64- and 32-bit), IgnoreUserSettings=1'
        Now = { "64-bit Enabled=$(Get-Dword $wshKeys[0] 'Enabled'), 32-bit Enabled=$(Get-Dword $wshKeys[1] 'Enabled'), IgnoreUserSettings=$(Get-Dword $wshKeys[0] 'IgnoreUserSettings')" }
        Ok  = { @($wshKeys | Where-Object { (Get-Dword $_ 'Enabled') -ne 0 -or (Get-Dword $_ 'IgnoreUserSettings') -ne 1 }).Count -eq 0 }
        Fix = { foreach ($k in $wshKeys) { Set-Dword $k 'Enabled' 0; Set-Dword $k 'IgnoreUserSettings' 1 } } }   # IgnoreUserSettings: a per-user Enabled=1 can't switch it back on
)
if ($Only) {
    $bad = @($Only | Where-Object { $_ -notin $items.Name }); if ($bad) { throw "Unknown item(s): $($bad -join ', '). Valid: $($items.Name -join ', ')" }
    $items = @($items | Where-Object Name -in $Only)
}

foreach ($it in $items) {
    $ok = [bool](& $it.Ok)
    if (-not $Apply -or $ok) { '{0,-5} {1,-19} {2}' -f $(if ($ok) { 'OK' } else { 'TODO' }), $it.Name, (& $it.Now); continue }
    try { & $it.Fix; $ok = [bool](& $it.Ok); '{0,-5} {1,-19} {2}' -f $(if ($ok) { 'FIXED' } else { 'CHECK' }), $it.Name, (& $it.Now) }
    catch { '{0,-5} {1,-19} {2}' -f 'ERROR', $it.Name, $_.Exception.Message }
}
