#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only, MITRE ATT&CK-mapped compromise assessment + hardening audit for Windows 10/11.

.DESCRIPTION
    Walks the attack chain an intruder follows and looks for the traces each step leaves:

      TA0001 Initial Access      phishing containers (ISO/IMG/VHD/LNK/OneNote/CHM), Office macro
                                 settings, Outlook attachment cache, "ClickFix" Run-dialog commands,
                                 mounted disk images, RDP/SMB brute-force (4625)
      TA0002 Execution           LOLBin command lines, PowerShell suspicious-script log (4104),
                                 PSReadLine history, Prefetch + BAM execution evidence
      TA0003 Persistence         Run/RunOnce, Startup, tasks, services, drivers, WMI, Winlogon,
                                 Active Setup, COM hijacks, IFEO/SilentProcessExit, AppInit/AppCert,
                                 LSA packages, print monitors, netsh helpers, Office test key,
                                 screensaver, PowerShell profiles, new accounts (4720/4732), BITS
      TA0004 Privilege Escalation  unquoted/writable service binaries, writable PATH folders,
                                 AlwaysInstallElevated, accessibility-tool backdoors
      TA0005 Defense Evasion     Defender disabled/excluded/policy-killed, log clearing (1102/104),
                                 firewall inbound rules, rogue root certificates, test-signing,
                                 Windows Update disabled, unsigned/vulnerable drivers
      TA0006 Credential Access   WDigest, LSASS/SAM dumps, unattend passwords, secret files an
                                 infostealer would grab, cookie/password stores, risky extensions
      TA0007 Discovery           AD/network recon tools (Prefetch, files)
      TA0008 Lateral Movement    RDP/WinRM/Remote Registry/SMB shares, remote-admin token policy,
                                 inbound RDP/network logons (4624)
      TA0009 Collection          webcam/microphone use by unknown apps, staged archives
      TA0011 Command and Control remote-access tools, tunnels, live connections from flagged
                                 processes, hosts/proxy/PAC/DNS, DNS cache for dynamic-DNS/tunnels
      TA0010 Exfiltration        DNS cache for paste/file-drop/webhook/Telegram hosts, rclone/mega
      TA0040 Impact              ransom notes, shadow copies, boot recovery disabled, cryptominers

    Then audits Windows hardening and maps each control to the techniques it blocks, and checks
    installed apps (browsers, Office, PDF readers, dev tools, cloud CLIs, archivers, remote-access
    tools, password managers, messaging) for vulnerable versions and risky settings, lists pending
    updates via winget, flags apps not run in 90+ days as uninstall candidates (needs admin for
    Prefetch), and writes a hardening guide for the apps actually installed.
    For each installed app version it looks up published vulnerabilities (CVEs) in the NIST NVD,
    marks those on CISA's Known Exploited Vulnerabilities list, adds FIRST EPSS exploit-likelihood
    scores, works out the first fixed version and tells you exactly what to update.

    It makes NO changes to the system: nothing is deleted, stopped, quarantined or uploaded.
    It writes only its report files (and a temporary winget output file that it removes).
    Network use: only the vulnerability lookup goes online - it sends product names and version
    numbers to nvd.nist.gov and api.first.org and downloads the CISA KEV list. -SkipCveLookup = offline.
    Secret-looking strings are redacted in the report. File contents are never copied
    into the report (except the redacted, truncated command lines it flags).

    Run in an ELEVATED PowerShell for full coverage (event logs, Prefetch, BAM, WMI, drivers).

.PARAMETER OutDir         Where reports are written (default: .\output next to this script).
.PARAMETER RecentDays     How far back to look for new files / events (default 30).
.PARAMETER MaxFiles       Cap on files inspected in the dropped-file scan (default 4000).
.PARAMETER SkipFileScan   Skip the slower file-system sweeps.
.PARAMETER SkipEventLogs  Skip event-log queries.
.PARAMETER SkipWinget     Skip the winget pending-updates check.
.PARAMETER SkipCveLookup  Do not look up published vulnerabilities (works fully offline).
.PARAMETER CveLookupAllApps  Also try to auto-match every other installed app to NVD (slow without an API key).
.PARAMETER NvdApiKey      Free NVD API key (https://nvd.nist.gov/developers/request-an-api-key) - ~10x faster lookups.
                          Can also be set in the NVD_API_KEY environment variable.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\pc_attack_surface_scan.ps1
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\pc_attack_surface_scan.ps1 -RecentDays 90
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\pc_attack_surface_scan.ps1 -NvdApiKey xxxxxxxx-xxxx -CveLookupAllApps
#>
[CmdletBinding()]
param(
    [string]$OutDir,
    [int]$RecentDays = 30,
    [int]$MaxFiles = 4000,
    [switch]$SkipFileScan,
    [switch]$SkipEventLogs,
    [switch]$SkipWinget,
    [switch]$SkipCveLookup,
    [switch]$CveLookupAllApps,
    [string]$NvdApiKey = $env:NVD_API_KEY
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$started = Get-Date
# set here, not in param(): $PSScriptRoot is empty in this script's param defaults on Windows PowerShell 5.1
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot 'output' }
$cutoff  = $started.AddDays(-$RecentDays)
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# ===================================================================== tactics
$T_IA = 'Initial Access';      $T_EX = 'Execution';          $T_PE = 'Persistence'
$T_PR = 'Privilege Escalation';$T_DE = 'Defense Evasion';    $T_CA = 'Credential Access'
$T_DI = 'Discovery';           $T_LM = 'Lateral Movement';   $T_CO = 'Collection'
$T_C2 = 'Command and Control'; $T_XF = 'Exfiltration';       $T_IM = 'Impact'
$TacticOrder = @($T_IA, $T_EX, $T_PE, $T_PR, $T_DE, $T_CA, $T_DI, $T_LM, $T_CO, $T_C2, $T_XF, $T_IM)
$TacticId = @{ $T_IA='TA0001'; $T_EX='TA0002'; $T_PE='TA0003'; $T_PR='TA0004'; $T_DE='TA0005'; $T_CA='TA0006'
               $T_DI='TA0007'; $T_LM='TA0008'; $T_CO='TA0009'; $T_C2='TA0011'; $T_XF='TA0010'; $T_IM='TA0040' }

# ===================================================================== collections
$Findings     = [System.Collections.Generic.List[object]]::new()
$Hardening    = [System.Collections.Generic.List[object]]::new()
$Inventory    = [ordered]@{}
$AutorunPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$FlaggedPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$psMeta       = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')

function Flag {
    param([string]$Severity, [string]$Tactic, [string]$Technique, [string]$Item, [string]$Detail, [string]$Action = '')
    if ($Severity -notin 'High', 'Medium', 'Low', 'Info') { $Severity = 'Info' }
    $Findings.Add([pscustomobject]@{
        Severity = $Severity; Tactic = $Tactic; Technique = $Technique
        Item = (Hide-Secrets $Item); Detail = (Hide-Secrets $Detail); Action = $Action })
}
function Check {
    param([string]$Control, [string]$Status, [string]$Current, [string]$Fix, [string]$Counters)
    if ($Status -notin 'Pass', 'Fail', 'Warn', 'Unknown') { $Status = 'Unknown' }
    $Hardening.Add([pscustomobject]@{
        Control = $Control; Status = $Status; Current = $Current; Fix = $Fix; Counters = $Counters })
}
function Inv([string]$Tactic, [string]$Name, $Rows) { $Inventory["$Tactic :: $Name"] = @($Rows) }
# ---------------------------------------------------------------- report theme (shared by the PC security scripts)
function Enc([object]$s) { [System.Net.WebUtility]::HtmlEncode([string]$s) }
function Format-Inv([double]$d) { return $d.ToString('0.#', [Globalization.CultureInfo]::InvariantCulture) }

$ReportCss = @'
:root{--bg:#f4f5f8;--card:#ffffff;--ink:#141821;--muted:#5f6b7d;--line:#e4e7ec;--soft:#f1f3f6;--accent:#4f46e5;--accent2:#7c3aed;
--red:#c8281c;--redbg:#fde8e6;--amber:#a15c07;--amberbg:#fdf0d2;--blue:#1d5fc8;--bluebg:#dcebff;--green:#08724a;--greenbg:#d6f5e4;
--gray:#475467;--graybg:#eaecf0;--shadow:0 1px 2px rgba(16,24,40,.05),0 2px 8px rgba(16,24,40,.06)}
[data-theme=dark]{--bg:#0c0f15;--card:#141923;--ink:#e7eaf0;--muted:#99a3b3;--line:#262d3a;--soft:#1b212c;--accent:#8f8cff;--accent2:#c084fc;
--red:#ff8b7e;--redbg:#3b1714;--amber:#fbbf4a;--amberbg:#3a2b0e;--blue:#8cc4ff;--bluebg:#11294a;--green:#6ee7a8;--greenbg:#0d3022;
--gray:#cfd5de;--graybg:#262d3a;--shadow:none}
*{box-sizing:border-box}
html{scroll-behavior:smooth;scroll-padding-top:72px}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 "Segoe UI Variable Text","Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;-webkit-font-smoothing:antialiased}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
code,.mono{font-family:"Cascadia Code",Consolas,ui-monospace,monospace;font-size:12px}
.top{position:sticky;top:0;z-index:20;background:var(--card);background:color-mix(in srgb,var(--card) 86%,transparent);backdrop-filter:saturate(1.4) blur(10px);border-bottom:1px solid var(--line)}
.topin{max-width:1480px;margin:auto;display:flex;align-items:center;gap:16px;padding:10px 24px}
.brand{display:flex;gap:10px;align-items:center;font-weight:650;white-space:nowrap}
.logo{width:30px;height:30px;border-radius:9px;background:linear-gradient(135deg,var(--accent),var(--accent2));display:grid;place-items:center;color:#fff;font-weight:800;font-size:12px;letter-spacing:.02em}
nav{display:flex;gap:2px;flex-wrap:wrap;flex:1}
nav a{color:var(--muted);padding:6px 10px;border-radius:8px;font-size:13px}
nav a:hover{background:var(--soft);color:var(--ink);text-decoration:none}
.btn{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:8px;padding:6px 11px;font:inherit;font-size:12.5px;cursor:pointer}
.btn:hover{background:var(--soft)}
main{max-width:1480px;margin:auto;padding:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;box-shadow:var(--shadow);padding:22px 24px;margin:0 0 20px}
.hero{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:28px;align-items:center}
h1{font-size:25px;line-height:1.2;margin:0 0 6px;letter-spacing:-.015em}
h2{font-size:18px;margin:0;letter-spacing:-.01em}
.shead{display:flex;align-items:center;gap:10px;margin-bottom:6px}
.sico{width:28px;height:28px;border-radius:8px;background:var(--soft);display:grid;place-items:center;font-size:14px;color:var(--accent)}
.lead{color:var(--muted);font-size:13px;margin:2px 0 12px}
.meta{display:flex;flex-wrap:wrap;gap:6px;margin:10px 0 16px}
.chip{background:var(--soft);border:1px solid var(--line);border-radius:999px;padding:2px 10px;font-size:12px;color:var(--muted)}
.chip b{color:var(--ink);font-weight:600}
.verdict{border-radius:12px;padding:14px 16px;font-size:15px;font-weight:600;display:flex;gap:12px;align-items:center}
.verdict .vi{width:28px;height:28px;border-radius:50%;display:grid;place-items:center;font-weight:800;flex:none;color:#fff}
.v-red{background:var(--redbg);color:var(--red)}.v-red .vi{background:var(--red)}
.v-amber{background:var(--amberbg);color:var(--amber)}.v-amber .vi{background:var(--amber)}
.v-green{background:var(--greenbg);color:var(--green)}.v-green .vi{background:var(--green)}
.alert{border-radius:12px;padding:14px 16px;background:var(--redbg);color:var(--red);margin:12px 0 0;border:1px solid color-mix(in srgb,var(--red) 30%,transparent)}
.gauges{display:flex;gap:14px}
.gauge{text-align:center;width:146px}
.gauge svg{width:128px;height:128px;display:block;margin:auto}
.gt{fill:none;stroke:var(--soft);stroke-width:11}
.gv{fill:none;stroke-width:11;stroke-linecap:round;transition:stroke-dasharray 1.1s cubic-bezier(.2,.8,.2,1)}
.g-red .gv{stroke:var(--red)}.g-amber .gv{stroke:var(--amber)}.g-green .gv{stroke:var(--green)}.g-blue .gv{stroke:var(--blue)}
.gn{font-size:30px;font-weight:750;text-anchor:middle;fill:var(--ink)}
.gl{font-size:9.5px;text-anchor:middle;fill:var(--muted);letter-spacing:.09em;text-transform:uppercase}
.glabel{font-weight:600;font-size:13px;margin-top:2px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(104px,1fr));gap:10px;margin-top:16px}
.kpi{display:flex;flex-direction:column;gap:2px;padding:12px 14px;border-radius:12px;border:1px solid var(--line);background:var(--card);color:var(--ink);transition:border-color .15s,transform .15s}
.kpi:hover{text-decoration:none;border-color:var(--accent);transform:translateY(-1px)}
.kv{font-size:26px;font-weight:750;line-height:1.1;font-variant-numeric:tabular-nums}
.kl{font-size:12px;color:var(--muted)}
.k-red .kv{color:var(--red)}.k-amber .kv{color:var(--amber)}.k-blue .kv{color:var(--blue)}.k-green .kv{color:var(--green)}.k-gray .kv{color:var(--muted)}
.heat{display:grid;grid-template-columns:repeat(auto-fit,minmax(196px,1fr));gap:10px;margin-top:8px}
.tile{display:block;border-radius:12px;padding:12px 13px;border:1px solid var(--line);background:var(--soft);color:var(--ink);transition:transform .15s}
.tile:hover{text-decoration:none;transform:translateY(-1px)}
.tile .tid{font-size:10.5px;color:var(--muted);letter-spacing:.06em}
.tile .tn{font-weight:650;margin:1px 0 6px}
.tile .tc{font-size:12px;color:var(--muted)}
.tile.hot{background:var(--redbg);border-color:transparent}.tile.hot .tn,.tile.hot .tc{color:var(--red)}
.tile.warm{background:var(--amberbg);border-color:transparent}.tile.warm .tn,.tile.warm .tc{color:var(--amber)}
.tile.ok{background:var(--greenbg);border-color:transparent}.tile.ok .tn{color:var(--green)}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--muted);margin-top:10px}
.legend i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:5px;vertical-align:-1px}
.tw{overflow-x:auto;border:1px solid var(--line);border-radius:12px;margin:10px 0}
table.data{border-collapse:separate;border-spacing:0;width:100%;font-size:12.8px}
table.data th{position:sticky;top:0;background:var(--soft);text-align:left;font-weight:600;padding:9px 11px;border-bottom:1px solid var(--line);cursor:pointer;white-space:nowrap;user-select:none;color:var(--muted);font-size:12px}
table.data th:hover{color:var(--accent)}
table.data th.asc::after{content:" \25B2";font-size:8px}table.data th.desc::after{content:" \25BC";font-size:8px}
table.data td{padding:8px 11px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:break-word;max-width:560px}
table.data td .mono{word-break:break-all}table.data td:has(.pill){white-space:nowrap}
table.data tbody tr:last-child td{border-bottom:0}
table.data tbody tr:hover td{background:var(--soft)}
tr[data-sev=High] td:first-child,tr[data-sev=Fail] td:first-child{box-shadow:inset 3px 0 var(--red)}
tr[data-sev=Medium] td:first-child,tr[data-sev=Warn] td:first-child{box-shadow:inset 3px 0 var(--amber)}
tr[data-sev=Low] td:first-child{box-shadow:inset 3px 0 var(--blue)}
tr[data-sev=Pass] td:first-child,tr[data-sev=OK] td:first-child{box-shadow:inset 3px 0 var(--green)}
.pill{display:inline-block;padding:1px 9px;border-radius:999px;font-size:11.5px;font-weight:650;white-space:nowrap;background:var(--graybg);color:var(--gray)}
.p-High,.p-Fail,.p-YES,.p-AFFECTED,.p-Known{background:var(--redbg);color:var(--red)}
.p-Medium,.p-Warn,.p-verify{background:var(--amberbg);color:var(--amber)}
.p-Low{background:var(--bluebg);color:var(--blue)}
.p-Pass,.p-OK{background:var(--greenbg);color:var(--green)}
.p-HIGH,.p-CRITICAL{background:var(--redbg);color:var(--red)}.p-MEDIUM{background:var(--amberbg);color:var(--amber)}.p-LOW{background:var(--bluebg);color:var(--blue)}
tr[data-sev=HIGH] td:first-child,tr[data-sev=CRITICAL] td:first-child,tr[data-sev=AFFECTED] td:first-child{box-shadow:inset 3px 0 var(--red)}tr[data-sev=MEDIUM] td:first-child,tr[data-sev=verify] td:first-child{box-shadow:inset 3px 0 var(--amber)}
.toolbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:10px 0 -2px}
.toolbar input{flex:0 1 300px;border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:9px;padding:7px 11px;font:inherit;font-size:13px;outline:none}
.toolbar input:focus{border-color:var(--accent);box-shadow:0 0 0 3px color-mix(in srgb,var(--accent) 18%,transparent)}
.fchip{border:1px solid var(--line);background:var(--card);color:var(--muted);border-radius:999px;padding:4px 11px;font:inherit;font-size:12px;cursor:pointer}
.fchip:hover{border-color:var(--accent)}
.fchip.on{background:var(--accent);border-color:var(--accent);color:#fff}
.rc{margin-left:auto;font-size:12px;color:var(--muted)}
details{border:1px solid var(--line);border-radius:12px;margin:10px 0;background:var(--card)}
details>summary{list-style:none;cursor:pointer;padding:12px 16px;font-weight:600;display:flex;align-items:center;gap:10px;flex-wrap:wrap}
details>summary::-webkit-details-marker{display:none}
details>summary::before{content:"\203A";font-size:20px;line-height:1;color:var(--muted);transition:transform .15s;display:inline-block;width:10px}
details[open]>summary::before{transform:rotate(90deg)}
details[open]>summary{border-bottom:1px solid var(--line)}
details>*:not(summary){margin-left:16px;margin-right:16px}
details>*:last-child{margin-bottom:14px}
summary .tid{font-size:11px;color:var(--muted);font-weight:500;letter-spacing:.05em}
summary .sp{margin-left:auto;display:flex;gap:6px}
.muted{color:var(--muted)}
.empty{padding:16px;border:1px dashed var(--line);border-radius:12px;color:var(--muted);text-align:center;margin:10px 0;background:var(--soft)}
.steps{counter-reset:s;list-style:none;padding:0;margin:6px 0 0}
.steps li{counter-increment:s;position:relative;padding:11px 14px 11px 52px;border:1px solid var(--line);border-radius:12px;margin:8px 0;background:var(--card)}
.steps li::before{content:counter(s);position:absolute;left:14px;top:10px;width:26px;height:26px;border-radius:50%;background:linear-gradient(135deg,var(--accent),var(--accent2));color:#fff;font-weight:700;font-size:12px;display:grid;place-items:center}
ul.check{list-style:none;padding:0}ul.check li{padding:5px 0 5px 26px;position:relative}
ul.check li::before{content:"";position:absolute;left:2px;top:8px;width:13px;height:13px;border:2px solid var(--accent);border-radius:4px}
.chart{margin-top:8px}
.bars{display:flex;align-items:flex-end;gap:2px;height:150px;padding-top:6px;border-bottom:1px solid var(--line)}
.bar{flex:1;background:var(--accent);opacity:.75;border-radius:3px 3px 0 0;min-height:2px;position:relative}
.bar:hover{opacity:1}
.bar.idle{background:var(--accent2);opacity:.45}
.bar i{position:absolute;left:0;right:0;bottom:0;background:var(--red);border-radius:3px 3px 0 0}
.axis{display:flex;justify-content:space-between;font-size:11px;color:var(--muted);margin-top:4px}
.footer{color:var(--muted);font-size:12px;text-align:center;padding:10px 0 30px}
@media (max-width:980px){.hero{grid-template-columns:1fr}.gauges{justify-content:center}nav{display:none}}
@media print{.top,.toolbar{display:none}body{background:#fff}.card{box-shadow:none;break-inside:avoid-page}table.data th{position:static}}
'@

$ReportHeadJs = @'
(function(){var r=document.documentElement,t=null;try{t=localStorage.getItem('pcsec-theme')}catch(e){}
if(!t&&window.matchMedia&&matchMedia('(prefers-color-scheme: dark)').matches)t='dark';if(t)r.setAttribute('data-theme',t);})();
'@

$ReportJs = @'
(function(){
var root=document.documentElement;
window.toggleTheme=function(){var d=root.getAttribute('data-theme')==='dark'?'light':'dark';root.setAttribute('data-theme',d);try{localStorage.setItem('pcsec-theme',d)}catch(e){}};
window.setAll=function(open){[].forEach.call(document.querySelectorAll('details'),function(d){d.open=open})};
window.addEventListener('beforeprint',function(){setAll(true)});
var rank={high:0,fail:0,yes:0,affected:0,known:0,medium:1,warn:1,verify:1,low:2,unknown:3,info:3,pass:4,ok:4};
function rk(s){s=(s||'').toLowerCase();return (s in rank)?rank[s]:9}
function val(td){if(!td)return '';var t=td.innerText.trim(),n=parseFloat(t.replace(/[%,\s]/g,''));
 if(/^-?[\d.,]+\s*%?$/.test(t)&&!isNaN(n))return n; var lo=t.toLowerCase(); return (lo in rank)?rank[lo]-100:lo;}
[].forEach.call(document.querySelectorAll('table.data'),function(tb){
 var body=tb.tBodies[0];if(!body)return;var rows=[].slice.call(body.rows);
 [].forEach.call(tb.tHead.rows[0].cells,function(th,i){th.title='Sort';th.addEventListener('click',function(){
  var asc=!th.classList.contains('asc');[].forEach.call(tb.tHead.rows[0].cells,function(h){h.classList.remove('asc','desc')});th.classList.add(asc?'asc':'desc');
  var r=[].slice.call(body.rows);r.sort(function(a,b){var x=val(a.cells[i]),y=val(b.cells[i]);
   if(typeof x==='number'&&typeof y==='number')return asc?x-y:y-x;return asc?String(x).localeCompare(String(y)):String(y).localeCompare(String(x));});
  r.forEach(function(x){body.appendChild(x)});});});
 if(rows.length<6)return;
 var bar=document.createElement('div');bar.className='toolbar';
 var inp=document.createElement('input');inp.type='search';inp.placeholder='Search '+rows.length+' rows';bar.appendChild(inp);
 var sevs=[];rows.forEach(function(r){var s=r.getAttribute('data-sev');if(s&&sevs.indexOf(s)<0)sevs.push(s)});
 sevs.sort(function(a,b){return rk(a)-rk(b)});var on={};
 sevs.forEach(function(s){var n=rows.filter(function(r){return r.getAttribute('data-sev')===s}).length;var c=document.createElement('button');
  c.className='fchip';c.type='button';c.textContent=s+' '+n;c.onclick=function(){on[s]=!on[s];c.classList.toggle('on',!!on[s]);apply()};bar.appendChild(c)});
 var rc=document.createElement('span');rc.className='rc';bar.appendChild(rc);
 function apply(){var q=inp.value.toLowerCase().trim(),any=Object.keys(on).some(function(k){return on[k]}),n=0;
  rows.forEach(function(r){var ok=(!q||r.textContent.toLowerCase().indexOf(q)>=0)&&(!any||on[r.getAttribute('data-sev')]);r.style.display=ok?'':'none';if(ok)n++});
  rc.textContent=n===rows.length?rows.length+' rows':n+' of '+rows.length+' rows';}
 inp.addEventListener('input',apply);var w=tb.parentNode;w.parentNode.insertBefore(bar,w);apply();
});
[].forEach.call(document.querySelectorAll('.gv'),function(c){var d=c.getAttribute('stroke-dasharray');c.setAttribute('stroke-dasharray','0 999');setTimeout(function(){c.setAttribute('stroke-dasharray',d)},80)});
})();
'@

$PillCols = @('Severity', 'Status', 'Verdict', 'Exploited', 'Ransomware')
function ConvertTo-HtmlTable($Rows, [string[]]$Columns, [string[]]$Raw = @(), [string]$Empty = 'Nothing found.') {
    $Rows = @($Rows)
    if ($Rows.Count -eq 0) { return "<div class=""empty"">$(Enc $Empty)</div>" }
    if (-not $Columns) { $Columns = @($Rows[0].PSObject.Properties.Name) }
    $sevCol = $null
    foreach ($c in 'Severity', 'Verdict', 'Status') { if ($Columns -contains $c) { $sevCol = $c; break } }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<div class="tw"><table class="data"><thead><tr>')
    foreach ($c in $Columns) { [void]$sb.Append("<th>$(Enc ($c -creplace '([a-z])([A-Z])', '$1 $2'))</th>") }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in $Rows) {
        $attr = ''
        if ($sevCol) { $sv = [string]$r.$sevCol; if ($sv) { $attr = " data-sev=""$(Enc ($sv -replace '[^A-Za-z]', ''))""" } }
        [void]$sb.Append("<tr$attr>")
        foreach ($c in $Columns) {
            $v = $r.$c
            if ($Raw -contains $c) { [void]$sb.Append("<td>$v</td>"); continue }
            $s = [string]$v
            if ($PillCols -contains $c -and $s -match '^\d+$') {
                if ([int]$s -gt 0) { [void]$sb.Append("<td><span class=""pill p-YES"">$s</span></td>") } else { [void]$sb.Append("<td><span class=""muted"">0</span></td>") }
            } elseif ($PillCols -contains $c -and $s) {
                $cls = $s -replace '[^A-Za-z]', ''
                [void]$sb.Append("<td><span class=""pill p-$cls"">$(Enc $s)</span></td>")
            } elseif ($s -match '^https?://\S+$') {
                $label = ($s -replace '^https?://(www\.)?', '')
                if ($label.Length -gt 48) { $label = $label.Substring(0, 45) + '...' }
                [void]$sb.Append("<td><a href=""$(Enc $s)"" target=""_blank"" rel=""noopener"">$(Enc $label)</a></td>")
            } elseif ($c -in 'SHA256', 'Id', 'CVE', 'Thumbprint', 'Path', 'File', 'Command', 'CommandLine', 'Runs', 'Target', 'Image') {
                [void]$sb.Append("<td><span class=""mono"">$(Enc $s)</span></td>")
            } else { [void]$sb.Append("<td>$(Enc $s)</td>") }
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table></div>')
    return $sb.ToString()
}
function New-Gauge([double]$Value, [string]$Label, [string]$Sub, [string]$Tone) {
    $v = [Math]::Max(0, [Math]::Min(100, $Value))
    $circ = 2 * [Math]::PI * 52
    $dash = Format-Inv ($circ * $v / 100)
    $tot = Format-Inv $circ
    return "<div class=""gauge g-$Tone""><svg viewBox=""0 0 120 120"" role=""img"" aria-label=""$(Enc $Label) $([int]$v)""><circle class=""gt"" cx=""60"" cy=""60"" r=""52""/><circle class=""gv"" cx=""60"" cy=""60"" r=""52"" stroke-dasharray=""$dash $tot"" transform=""rotate(-90 60 60)""/><text x=""60"" y=""62"" class=""gn"">$([int]$v)</text><text x=""60"" y=""82"" class=""gl"">$(Enc $Sub)</text></svg><div class=""glabel"">$(Enc $Label)</div></div>"
}
function New-Kpi($Value, [string]$Label, [string]$Tone = 'gray', [string]$Href = '#') {
    return "<a class=""kpi k-$Tone"" href=""$Href""><span class=""kv"">$(Enc $Value)</span><span class=""kl"">$(Enc $Label)</span></a>"
}
function New-Section([string]$Id, [string]$Icon, [string]$Title, [string]$Lead, [string]$Body, [string]$Count = '') {
    $cnt = ''; if ($Count -ne '') { $cnt = "<span class=""chip""><b>$(Enc $Count)</b></span>" }
    $ld = ''; if ($Lead) { $ld = "<p class=""lead"">$Lead</p>" }
    return "<section class=""card"" id=""$Id""><div class=""shead""><span class=""sico"">$Icon</span><h2>$(Enc $Title)</h2>$cnt</div>$ld$Body</section>"
}
function New-Page([string]$Title, [string]$Brand, [string[]]$Nav, [string]$Body) {
    $navHtml = ($Nav | ForEach-Object { $p = $_ -split '\|', 2; "<a href=""#$($p[0])"">$(Enc $p[1])</a>" }) -join ''
    return @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>$(Enc $Title)</title><script>$ReportHeadJs</script><style>$ReportCss</style></head><body>
<header class="top"><div class="topin"><div class="brand"><span class="logo">PC</span>$(Enc $Brand)</div><nav>$navHtml</nav>
<button class="btn" type="button" onclick="setAll(true)">Expand all</button><button class="btn" type="button" onclick="setAll(false)">Collapse all</button>
<button class="btn" type="button" onclick="toggleTheme()">Theme</button><button class="btn" type="button" onclick="window.print()">Print / PDF</button></div></header>
<main>$Body</main><script>$ReportJs</script></body></html>
"@
}
function Write-Banner([string]$Title, [string]$Sub) {
    $w = 66
    $hz = ([string][char]0x2550) * $w
    $v = [string][char]0x2551
    if ($Sub.Length -gt $w - 3) { $Sub = $Sub.Substring(0, $w - 6) + '...' }
    Write-Host ''
    Write-Host ('  ' + [char]0x2554 + $hz + [char]0x2557) -ForegroundColor DarkCyan
    Write-Host ('  ' + $v) -NoNewline -ForegroundColor DarkCyan; Write-Host ('  ' + $Title).PadRight($w) -NoNewline -ForegroundColor White; Write-Host $v -ForegroundColor DarkCyan
    Write-Host ('  ' + $v) -NoNewline -ForegroundColor DarkCyan; Write-Host ('  ' + $Sub).PadRight($w) -NoNewline -ForegroundColor DarkGray; Write-Host $v -ForegroundColor DarkCyan
    Write-Host ('  ' + [char]0x255A + $hz + [char]0x255D) -ForegroundColor DarkCyan
    Write-Host ''
}
function Write-Rule([string]$Title) {
    $line = ([string][char]0x2500) * [Math]::Max(4, 62 - $Title.Length)
    Write-Host ''
    Write-Host ('  ' + [char]0x2500 + [char]0x2500 + ' ') -NoNewline -ForegroundColor DarkCyan
    Write-Host $Title -NoNewline -ForegroundColor White
    Write-Host (' ' + $line) -ForegroundColor DarkCyan
}
function Write-Stat([string]$Label, [string]$Value, [string]$Color = 'Gray') {
    Write-Host ('    ' + $Label.PadRight(14)) -NoNewline -ForegroundColor DarkGray
    Write-Host $Value -ForegroundColor $Color
}

$script:StepNo = 0
function Step([string]$m) {
    $script:StepNo++
    $el = [int]((Get-Date) - $started).TotalSeconds
    Write-Host ('  {0,2} ' -f $script:StepNo) -NoNewline -ForegroundColor DarkCyan
    Write-Host ([string][char]0x25B8 + ' ') -NoNewline -ForegroundColor Cyan
    Write-Host $m -NoNewline -ForegroundColor Gray
    Write-Host ("  +{0}s" -f $el) -ForegroundColor DarkGray
}

# ===================================================================== helpers
function Hide-Secrets([string]$s) {
    if (-not $s) { return $s }
    $s = $s -replace '(?i)(password|passwd|pwd|secret|token|apikey|api_key|access_key|client_secret)(\s*[=:]\s*)("[^"]*"|\S+)', '$1$2<redacted>'
    # long token-like blobs; pure hex (SHA256 hashes) is kept so you can look it up
    return ($s -replace '(?=[A-Za-z0-9+/_\-]*[g-zG-Z+/])[A-Za-z0-9+/_\-]{40,}={0,2}', '<redacted-blob>')
}
function Get-ShortText([string]$s, [int]$n = 300) {
    if (-not $s) { return '' }
    $s = ($s -replace '\s+', ' ').Trim()
    if ($s.Length -gt $n) { return $s.Substring(0, $n) + '...' }
    return $s
}
function Get-RegValue([string]$Path, [string]$Name) {
    $p = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue
    if ($p) { return $p.$Name }
    return $null
}
function Get-RegDefault([string]$Path) {
    $k = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if ($k) { return $k.GetValue('') }
    return $null
}
function Get-RegValues([string]$Path) {
    # name/value pairs of a key, without PowerShell metadata
    $p = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $p) { return @() }
    return @($p.PSObject.Properties | Where-Object { $psMeta -notcontains $_.Name })
}

$UserWritableRx = '(?i)\\(AppData|Temp|Tmp|Downloads|Users\\Public|ProgramData|\$Recycle\.Bin|Windows\\Tasks|Windows\\Tracing)\\'

$LolbinRx = [ordered]@{
    'PowerShell encoded command'    = '(?i)(powershell|pwsh)(\.exe)?.*\s-(e|ec|en|enc|enco|encod|encodedcommand)\s'
    'PowerShell hidden window'      = '(?i)(powershell|pwsh)(\.exe)?.*\s-w(in|indowstyle)?\s+(h|hidden|1)\b'
    'Invoke-Expression'             = '(?i)\b(iex|invoke-expression)\b'
    'Downloads remote code'         = '(?i)(downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\s|\birm\s|net\.webclient|start-bitstransfer|curl(\.exe)?\s.*https?://|wget\s)'
    'mshta'                         = '(?i)\bmshta(\.exe)?\b'
    'regsvr32 scriptlet'            = '(?i)regsvr32(\.exe)?.*(/i:|scrobj)'
    'rundll32 odd target'           = '(?i)rundll32(\.exe)?.*(javascript:|\\appdata\\|\\temp\\|\\users\\public\\|\\programdata\\|shell32\.dll,\s*shellexec_rundll)'
    'Script host running script'    = '(?i)\b(wscript|cscript)(\.exe)?\b.*\.(js|jse|vbs|vbe|wsf)'
    'certutil download/decode'      = '(?i)certutil(\.exe)?.*(-urlcache|-decode|-decodehex)'
    'bitsadmin transfer'            = '(?i)bitsadmin(\.exe)?.*/(transfer|addfile)'
    'msiexec from URL'              = '(?i)msiexec(\.exe)?.*https?://'
    'Long base64 blob'              = '[A-Za-z0-9+/=]{200,}'
}
function Get-LolbinHits([string]$Command) {
    $hits = @()
    if (-not $Command) { return $hits }
    foreach ($k in $LolbinRx.Keys) { if ($Command -match $LolbinRx[$k]) { $hits += $k } }
    return $hits
}

function Get-ExePath([string]$Command) {
    if ([string]::IsNullOrWhiteSpace($Command)) { return $null }
    $c = [Environment]::ExpandEnvironmentVariables($Command.Trim())
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(.+?\.(exe|dll|sys|bat|cmd|ps1|vbs|vbe|js|jse|wsf|scr|com|hta|msi|cpl|ocx))(\s|,|$)') { return $Matches[1] }
    return ($c -split '\s+')[0]
}
function Resolve-ExePath([string]$Path) {
    if (-not $Path) { return $null }
    $p = [Environment]::ExpandEnvironmentVariables($Path.Trim('"', ' '))
    $p = $p -replace '^\\\?\?\\', '' -replace '^\\\\\?\\', ''
    $p = $p -replace '(?i)^\\SystemRoot', $env:SystemRoot
    $p = $p -replace '(?i)^system32\\', ($env:SystemRoot + '\System32\')
    if (-not [IO.Path]::IsPathRooted($p)) {
        $found = Get-Command $p -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found) { $p = $found.Source }
        elseif (Test-Path -LiteralPath (Join-Path "$env:SystemRoot\System32" $p)) { $p = Join-Path "$env:SystemRoot\System32" $p }
    }
    return $p
}

$SigCache = @{}
function Get-Sig([string]$Path) {
    if (-not $Path) { return [pscustomobject]@{ Status = 'NoPath'; Signer = '' } }
    if ($SigCache.ContainsKey($Path)) { return $SigCache[$Path] }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $r = [pscustomobject]@{ Status = 'FileMissing'; Signer = '' }
    } else {
        $s = Get-AuthenticodeSignature -LiteralPath $Path
        $signer = ''
        if ($s.SignerCertificate) { $signer = ($s.SignerCertificate.Subject -replace '^CN="?([^,"]+)"?.*$', '$1') }
        $r = [pscustomobject]@{ Status = [string]$s.Status; Signer = $signer }
    }
    $SigCache[$Path] = $r
    return $r
}
function Test-MsSigner([string]$Signer) { return [bool]($Signer -match '(?i)^Microsoft (Windows|Corporation)') }

function Test-Entry([string]$Command) {
    # Scores something that will run automatically
    $path    = Resolve-ExePath (Get-ExePath $Command)
    $sig     = Get-Sig $path
    $reasons = [System.Collections.Generic.List[string]]::new()
    $sev     = $null
    foreach ($h in (Get-LolbinHits $Command)) { $reasons.Add($h); $sev = 'High' }
    $inUserDir = [bool]($path -and ($path -match $UserWritableRx))
    switch ($sig.Status) {
        'Valid'        { }
        'NoPath'       { }
        'FileMissing'  { $reasons.Add('target file no longer exists'); if (-not $sev) { $sev = 'Low' } }
        'HashMismatch' { $reasons.Add('signature BROKEN - file altered after signing'); $sev = 'High' }
        default {
            $reasons.Add("not signed ($($sig.Status))")
            if ($inUserDir) { $sev = 'High'; $reasons.Add('runs from a user-writable folder') }
            elseif (-not $sev) { $sev = 'Medium' }
        }
    }
    if ($path) { [void]$AutorunPaths.Add($path) }
    if ($sev -and $path) { [void]$FlaggedPaths.Add($path) }
    return [pscustomobject]@{
        Severity = $sev; Reasons = ($reasons -join '; '); Path = $path
        Sig = $sig.Status; Signer = $sig.Signer; UserDir = $inUserDir; IsMs = (Test-MsSigner $sig.Signer) }
}

# ACL weakness: can ordinary users replace this file / drop files into this folder?
$WeakSids      = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4')   # Everyone, Authenticated Users, Users, Interactive
$FileWriteMask = [long](2 -bor 4 -bor 65536 -bor 262144 -bor 524288 -bor 268435456 -bor 1073741824)
$DirWriteMask  = [long](2 -bor 262144 -bor 524288 -bor 268435456 -bor 1073741824)
function Test-WeakAcl([string]$Path, [long]$Mask) {
    $acl = Get-Acl -LiteralPath $Path
    if (-not $acl) { return $null }
    foreach ($ace in $acl.Access) {
        if ([string]$ace.AccessControlType -ne 'Allow') { continue }
        if (([int]$ace.PropagationFlags -band 2) -ne 0) { continue }   # InheritOnly: does not apply to the object itself
        $sid = ''
        try { $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { }
        if ($WeakSids -contains $sid -and (([long]$ace.FileSystemRights) -band $Mask)) {
            return "$($ace.IdentityReference) has $($ace.FileSystemRights)"
        }
    }
    return $null
}

function Get-Evt([string]$Log, [int[]]$Id, [int]$Max = 500, [int]$Level = 0) {
    if ($SkipEventLogs) { return @() }
    # EndTime: the scan's own activity (e.g. CDXML module loads -> 4104) must not fill the MaxEvents cap
    $f = @{ LogName = $Log; Id = $Id; StartTime = $cutoff; EndTime = $started }
    if ($Level -gt 0) { $f['Level'] = $Level }
    return @(Get-WinEvent -FilterHashtable $f -MaxEvents $Max -ErrorAction SilentlyContinue)
}
function Get-EvtData($Evt) {
    $h = @{}
    try { foreach ($d in ([xml]$Evt.ToXml()).Event.EventData.Data) { if ($d.Name) { $h[[string]$d.Name] = [string]$d.'#text' } } } catch { }
    return $h
}

# Tool-name intelligence
$OffensiveRx = '(?i)^(mimikatz|mimilib|mimidrv|rubeus|sharphound|bloodhound|azurehound|adfind|lazagne|seatbelt|winpeas|nanodump|safetykatz|pypykatz|kerbrute|crackmapexec|netexec|nxc|secretsdump|chisel|ligolo|sliver|xmrig|cpuminer|minerd|nbminer|lolminer|t-rex|phoenixminer|gminer|nicehash|cobaltstrike|meterpreter|sharpup|powerup|certify|whisker|snaffler)(\.exe)?$'
$DualUseRx   = '(?i)^(psexec|psexec64|psexesvc|paexec|procdump|procdump64|rclone|megacmd|megacmdclient|ngrok|nc|nc64|ncat|socat|plink|advanced_ip_scanner|advanced ip scanner|netscan|nmap|angryip|ipscan|wevtutil|vssadmin|bcdedit|ntdsutil)(\.exe)?$'
$RatRx       = '(?i)(anydesk|teamviewer|rustdesk|screenconnect|connectwise control|splashtop|atera|ninjarmm|ninjaone|logmein|gotoassist|goto resolve|remote ?utilities|rutserv|rfusclient|remotepc|supremo|ammyy|ultravnc|tightvnc|realvnc|tigervnc|winvnc|dwservice|dwagent|meshagent|meshcentral|action1|simplehelp|zoho assist|getscreen|aeroadmin|netsupport|client32\.exe|radmin|parsec|level\.io|tactical ?rmm)'
$TunnelRx    = '(?i)\b(ngrok|cloudflared|tailscale|zerotier|frpc|chisel|ligolo|localtonet|playit|pinggy)\b'

Write-Banner 'PC attack-surface & compromise scan  -  MITRE ATT&CK mapped' ("$env:COMPUTERNAME  |  admin: $isAdmin  |  lookback: $RecentDays days  |  read-only")
if (-not $isAdmin) { Write-Host '  ! Not elevated: event logs, Prefetch, BAM, WMI and several settings will be skipped.' -ForegroundColor Yellow; Write-Host '    Re-run from an Administrator PowerShell for full coverage.' -ForegroundColor Yellow; Write-Host '' }

# ===================================================================== baseline
Step 'Baseline: processes, installed software, antivirus'
$procs = @(Get-CimInstance Win32_Process)
$procById = @{}
foreach ($p in $procs) { $procById[[int]$p.ProcessId] = $p }

$uninstKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
                'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*')
$installed = @(Get-ItemProperty -Path $uninstKeys | Where-Object { $_.DisplayName } | ForEach-Object {
    $d = $null
    if ($_.InstallDate -match '^\d{8}$') { try { $d = [datetime]::ParseExact($_.InstallDate, 'yyyyMMdd', $null) } catch { } }
    [pscustomobject]@{ Name = $_.DisplayName; Publisher = $_.Publisher; Version = $_.DisplayVersion; Installed = $d; Location = $_.InstallLocation; Icon = $_.DisplayIcon }
})
$recentInstalls = @($installed | Where-Object { $_.Installed -and $_.Installed -ge $cutoff } | Sort-Object Installed -Descending)
Inv $T_PE "Software installed in the last $RecentDays days" $recentInstalls
foreach ($i in $recentInstalls) {
    if (-not $i.Publisher) {
        Flag 'Low' $T_PE 'T1072/T1204 New software' $i.Name "Installed $($i.Installed.ToString('yyyy-MM-dd')) with no publisher listed. Location: $($i.Location)" 'Confirm you installed it. Unknown "PDF tools", "codecs" and "drivers" are a common malware wrapper.'
    }
}

$avProducts = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct)
Inv $T_DE 'Registered antivirus products' @($avProducts | ForEach-Object { [pscustomobject]@{ Name = $_.displayName; Path = $_.pathToSignedProductExe } })
$mp   = Get-MpComputerStatus
$pref = Get-MpPreference
# productState bit 0x1000 = real-time protection on; a leftover, disabled registration must not count
$activeAv = @($avProducts | Where-Object { $_.displayName -notmatch '(?i)Windows Defender|Microsoft Defender' -and ($_.productState -band 0x1000) })
$thirdPartyAv = $activeAv.Count -gt 0

# =====================================================================  TA0003 PERSISTENCE
Step 'Persistence: registry autostarts'
$runKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnceEx',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows\Run'
)
$runRows = [System.Collections.Generic.List[object]]::new()
foreach ($k in $runKeys) {
    foreach ($p in (Get-RegValues $k)) {
        $cmd = [string]$p.Value
        if (-not $cmd) { continue }
        $a = Test-Entry $cmd
        $runRows.Add([pscustomobject]@{ Key = $k; Name = $p.Name; Command = Hide-Secrets $cmd; Signature = $a.Sig; Signer = $a.Signer })
        if ($a.Severity) {
            Flag $a.Severity $T_PE 'T1547.001 Run keys' $p.Name "$k -> $(Get-ShortText $cmd 300) | $($a.Reasons)" 'Check the file hash on VirusTotal. If unknown, disable it in Task Manager > Startup apps or Autoruns.'
        }
    }
}
$hkcuLoad = Get-RegValue 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Windows' 'Load'
if ($hkcuLoad) { Flag 'High' $T_PE 'T1547.001 Run keys' 'Windows\Load' "Legacy 'Load' value runs: $hkcuLoad" 'Almost never legitimate today. Investigate the target.' }
Inv $T_PE 'Registry Run keys' $runRows

Step 'Persistence: Startup folders'
$shell = New-Object -ComObject WScript.Shell
$startupRows = [System.Collections.Generic.List[object]]::new()
foreach ($dir in @([Environment]::GetFolderPath('Startup'), [Environment]::GetFolderPath('CommonStartup'))) {
    if (-not $dir) { continue }
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force | Where-Object { $_.Name -ne 'desktop.ini' })) {
        $cmd = $f.FullName
        if ($f.Extension -ieq '.lnk' -and $shell) {
            $lnk = $shell.CreateShortcut($f.FullName)
            $cmd = ('"{0}" {1}' -f $lnk.TargetPath, $lnk.Arguments).Trim()
        }
        $a = Test-Entry $cmd
        $startupRows.Add([pscustomobject]@{ File = $f.FullName; Runs = Hide-Secrets $cmd; Signature = $a.Sig; Signer = $a.Signer })
        if ($f.Extension -match '(?i)^\.(vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd|scr|url)$') {
            Flag 'High' $T_PE 'T1547.001 Startup folder' $f.Name "Script in Startup folder: $($f.FullName)" 'Open it in Notepad (do not double-click) to see what it does. Remove if unknown.'
        } elseif ($a.Severity) {
            Flag $a.Severity $T_PE 'T1547.001 Startup folder' $f.Name "$(Get-ShortText $cmd 300) | $($a.Reasons)" 'Verify the target; remove the shortcut if unknown.'
        }
    }
}
Inv $T_PE 'Startup folders' $startupRows

Step 'Persistence: scheduled tasks'
$taskRows = [System.Collections.Generic.List[object]]::new()
foreach ($t in @(Get-ScheduledTask)) {
    $isMsTask = $t.TaskPath -like '\Microsoft\*'
    foreach ($act in $t.Actions) {
        if (-not $act.Execute) { continue }
        $cmd = ("$($act.Execute) $($act.Arguments)").Trim()
        $a = Test-Entry $cmd
        if (-not $isMsTask) {
            $taskRows.Add([pscustomobject]@{
                Task = "$($t.TaskPath)$($t.TaskName)"; State = [string]$t.State; Command = Hide-Secrets (Get-ShortText $cmd 400)
                Signature = $a.Sig; Signer = $a.Signer; Author = $t.Author })
        }
        $sev = $a.Severity
        if ($isMsTask -and $sev -ne 'High') { $sev = $null }     # only strong signals under \Microsoft\ (attackers hide there)
        if ($isMsTask -and $sev -eq 'High') { $a.Reasons += '; hidden among Microsoft tasks' }
        if ($sev) {
            Flag $sev $T_PE 'T1053.005 Scheduled task' "$($t.TaskPath)$($t.TaskName)" "$(Get-ShortText $cmd 400) | $($a.Reasons)" 'Inspect in Task Scheduler. If unknown, Disable it first (keeps evidence), then investigate the file.'
        }
    }
}
Inv $T_PE 'Scheduled tasks (outside \Microsoft\)' $taskRows

Step 'Persistence: services and drivers'
$services = @(Get-CimInstance Win32_Service)
$svcRows = [System.Collections.Generic.List[object]]::new()
foreach ($s in $services) {
    if (-not $s.PathName) { continue }
    $a = Test-Entry $s.PathName
    if (-not $a.IsMs) {
        $svcRows.Add([pscustomobject]@{
            Service = $s.Name; Display = $s.DisplayName; StartMode = $s.StartMode; State = $s.State
            Account = $s.StartName; Path = $s.PathName; Signature = $a.Sig; Signer = $a.Signer })
    }
    if ($a.Severity -and -not $a.IsMs) {
        Flag $a.Severity $T_PE 'T1543.003 Windows service' "$($s.Name) ($($s.DisplayName))" "$($s.PathName) | $($a.Reasons)" 'Research the service. If unknown, set Startup type to Disabled in services.msc and investigate.'
    }
}
Inv $T_PE 'Services (non-Microsoft)' $svcRows

$vulnDriverRx = '(?i)^(rtcore64|rtcore32|gdrv|dbutil_2_3|dbutildrv2|asrdrv\d*|asio64|asio32|iqvw64e|mhyprot\d*|winring0x64|winring0|kprocesshacker|procexp152|aswarpot|zemana|zam64|truesight|ene|amifldrv64|atillk64|phymemx64|glckio2|wnbios|nvflash|speedfan|capcom|blackbonedrv\d*|echo_driver|gmer64|viragt64)\.sys$'
$drvRows = [System.Collections.Generic.List[object]]::new()
foreach ($d in @(Get-CimInstance Win32_SystemDriver)) {
    $path = Resolve-ExePath $d.PathName
    $sig  = Get-Sig $path
    $file = if ($path) { Split-Path $path -Leaf } else { '' }
    if (-not (Test-MsSigner $sig.Signer)) {
        $drvRows.Add([pscustomobject]@{ Driver = $d.Name; State = $d.State; StartMode = $d.StartMode; Path = $path; Signature = $sig.Status; Signer = $sig.Signer })
    }
    if ($d.State -eq 'Running' -and $sig.Status -notin 'Valid', 'NoPath', 'FileMissing') {
        [void]$FlaggedPaths.Add($path)
        Flag 'High' $T_DE 'T1014 Rootkit / T1068 driver' $d.Name "Running kernel driver is not validly signed ($($sig.Status)): $path" 'Kernel-level code you cannot verify. Run a Defender Offline scan; consider a clean reinstall if it is unknown.'
    }
    if ($file -match $vulnDriverRx) {
        Flag 'Medium' $T_PR 'T1068 Bring-your-own-vulnerable-driver' $d.Name "Known abusable driver present ($($d.State)): $path" 'Attackers load drivers like this to kill antivirus. Fine if it belongs to a tool you use (fan control, RGB, overclocking, Process Hacker). Enable the Microsoft vulnerable-driver blocklist.'
    }
}
Inv $T_DE 'Kernel drivers (non-Microsoft)' $drvRows

Step 'Persistence: WMI, Winlogon, IFEO, AppInit/AppCert, LSA, print monitors, netsh, COM'
$wmiRows = [System.Collections.Generic.List[object]]::new()
foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer)) {
    $cls = $c.CimClass.CimClassName
    $detail = ''
    if ($cls -eq 'CommandLineEventConsumer') { $detail = $c.CommandLineTemplate }
    elseif ($cls -eq 'ActiveScriptEventConsumer') { $detail = "$($c.ScriptFileName) $($c.ScriptText)" }
    $wmiRows.Add([pscustomobject]@{ Name = $c.Name; Type = $cls; Detail = Hide-Secrets (Get-ShortText $detail 400) })
    if ($cls -in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        Flag 'High' $T_PE 'T1546.003 WMI event subscription' $c.Name "$cls : $(Get-ShortText $detail 300)" 'Rare on home PCs; a favourite fileless-malware trick. Inspect with Autoruns (WMI tab).'
    }
}
if (-not $isAdmin) { Flag 'Info' $T_PE 'T1546.003 WMI event subscription' 'Not fully checked' 'root\subscription needs admin.' 'Re-run elevated.' }
Inv $T_PE 'WMI event consumers' $wmiRows

$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$wlShell = Get-RegValue $wl 'Shell'; $wlUserinit = Get-RegValue $wl 'Userinit'; $wlTaskman = Get-RegValue $wl 'Taskman'
if ($wlShell -and $wlShell.Trim() -ine 'explorer.exe') { Flag 'High' $T_PE 'T1547.004 Winlogon helper' 'Shell' "Winlogon Shell = '$wlShell' (expected explorer.exe)" 'Strong infection signal. Run a Defender Offline scan.' }
if ($wlUserinit -and ($wlUserinit.Trim().TrimEnd(',').Trim() -ine "$env:SystemRoot\system32\userinit.exe")) { Flag 'High' $T_PE 'T1547.004 Winlogon helper' 'Userinit' "Winlogon Userinit = '$wlUserinit'" 'Should be only userinit.exe. Strong infection signal.' }
if ($wlTaskman) { Flag 'High' $T_PE 'T1547.004 Winlogon helper' 'Taskman' "Winlogon Taskman = '$wlTaskman'" 'Replaces Task Manager; not normal.' }
$hkcuShell = Get-RegValue 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Shell'
if ($hkcuShell) { Flag 'High' $T_PE 'T1547.004 Winlogon helper' 'HKCU Shell' "Per-user Winlogon Shell: '$hkcuShell'" 'Should not exist on a normal PC.' }
foreach ($n in @(Get-ChildItem "$wl\Notify")) {
    $dll = Get-RegValue $n.PSPath 'DllName'
    $sig = Get-Sig (Resolve-ExePath $dll)
    if (-not (Test-MsSigner $sig.Signer)) { Flag 'High' $T_PE 'T1547.004 Winlogon notify' $n.PSChildName "Winlogon Notify DLL: $dll ($($sig.Status))" 'Legacy mechanism abused by malware. Investigate.' }
}

$accessNames = 'sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe'
foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
    $dbg = Get-RegValue $k.PSPath 'Debugger'
    if ($dbg) {
        $sev = 'Medium'; if ($accessNames -contains $k.PSChildName.ToLower()) { $sev = 'High' }
        Flag $sev $T_PE 'T1546.012 IFEO debugger' $k.PSChildName "Launching $($k.PSChildName) actually runs: $dbg" 'Unless a dev tool set this, remove the Debugger value. On an accessibility tool this is a logon-screen backdoor.'
    }
}
foreach ($k in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit')) {
    $mon = Get-RegValue $k.PSPath 'MonitorProcess'
    if ($mon) { Flag 'High' $T_PE 'T1546.012 SilentProcessExit' $k.PSChildName "When $($k.PSChildName) exits, Windows runs: $mon" 'Rarely legitimate. Investigate the monitor process.' }
}
foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
    $v = Get-RegValue $k 'AppInit_DLLs'
    if ($v -and $v.Trim()) { Flag 'High' $T_PE 'T1546.010 AppInit DLLs' $k "DLL injected into every GUI process: $v" 'Almost never legitimate today.' }
}
foreach ($p in (Get-RegValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls')) {
    Flag 'High' $T_PE 'T1546.009 AppCert DLLs' $p.Name "DLL loaded into every process that calls CreateProcess: $($p.Value)" 'Investigate; not used by normal software.'
}

$lsaKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$knownLsa = @('msv1_0', 'scecli', 'rassfm', 'kerberos', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'negoexts', 'livessp', 'wsauth', '""', '')
foreach ($name in 'Authentication Packages', 'Notification Packages', 'Security Packages') {
    foreach ($v in @(Get-RegValue $lsaKey $name) + @(Get-RegValue "$lsaKey\OSConfig" $name)) {
        if ($null -eq $v) { continue }
        if ($knownLsa -notcontains ([string]$v).ToLower()) {
            Flag 'High' $T_PE 'T1547.002/.005 LSA package' "$name : $v" 'Unknown package loaded into LSASS (where your passwords live). Password-filter and SSP malware use this.' 'Look up the DLL name. Some enterprise SSO/password tools add entries; otherwise treat as compromise.'
        }
    }
}
foreach ($m in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors')) {
    $dll = Get-RegValue $m.PSPath 'Driver'
    if (-not $dll) { continue }
    $sig = Get-Sig (Resolve-ExePath $dll)
    if ($sig.Status -ne 'Valid') { Flag 'High' $T_PE 'T1547.010 Port monitor' $m.PSChildName "Print monitor DLL $dll is $($sig.Status)" 'Runs as SYSTEM at boot. Investigate.' }
}
foreach ($p in (Get-RegValues 'HKLM:\SOFTWARE\Microsoft\NetSh')) {
    $sig = Get-Sig (Resolve-ExePath ([string]$p.Value))
    if (-not (Test-MsSigner $sig.Signer)) { Flag 'Medium' $T_PE 'T1546.007 Netsh helper' $p.Name "Non-Microsoft netsh helper DLL: $($p.Value) ($($sig.Status))" 'VPN clients sometimes add these; otherwise investigate.' }
}
foreach ($ac in @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components')) {
    $stub = Get-RegValue $ac.PSPath 'StubPath'
    if (-not $stub) { continue }
    $a = Test-Entry $stub
    if ($a.Severity -eq 'High' -or ($a.Severity -and $a.UserDir)) {
        Flag $a.Severity $T_PE 'T1547.014 Active Setup' $ac.PSChildName "$(Get-ShortText $stub 300) | $($a.Reasons)" 'Runs at every new user logon. Investigate.'
    }
}
foreach ($root in 'HKCU:\Software\Microsoft\Office test\Special\Perf', 'HKLM:\Software\Microsoft\Office test\Special\Perf') {
    if (Test-Path $root) { Flag 'High' $T_PE 'T1137.002 Office test DLL' $root "Office loads this DLL every time it starts: $(Get-RegDefault $root)" 'This key should not exist. Investigate.' }
}
$scr = Get-RegValue 'HKCU:\Control Panel\Desktop' 'SCRNSAVE.EXE'
if ($scr -and (Resolve-ExePath $scr) -notlike "$env:SystemRoot\*") {
    Flag 'Medium' $T_PE 'T1546.002 Screensaver' $scr 'Screensaver runs from outside Windows folder.' 'Screensavers are executables. Verify it.'
}

# COM hijacking: per-user CLSID overriding the machine one
$comRows = [System.Collections.Generic.List[object]]::new()
foreach ($clsid in @(Get-ChildItem 'HKCU:\Software\Classes\CLSID')) {
    foreach ($sub in 'InprocServer32', 'LocalServer32') {
        $val = Get-RegDefault "$($clsid.PSPath)\$sub"
        if (-not $val) { continue }
        $a = Test-Entry $val
        $comRows.Add([pscustomobject]@{ CLSID = $clsid.PSChildName; Type = $sub; Target = $val; Signature = $a.Sig; Signer = $a.Signer })
        if ($a.Severity -in 'High', 'Medium') {
            $shadow = Test-Path "HKLM:\SOFTWARE\Classes\CLSID\$($clsid.PSChildName)"
            $sev = $a.Severity; if ($shadow) { $sev = 'High' }
            $why = $a.Reasons; if ($shadow) { $why += '; overrides a system COM object (classic hijack)' }
            Flag $sev $T_PE 'T1546.015 COM hijacking' $clsid.PSChildName "$sub -> $val | $why" 'Look up the CLSID and DLL. If unknown, export then delete the HKCU CLSID key.'
        }
    }
}
Inv $T_PE 'Per-user COM registrations' $comRows

# PowerShell profiles
$docs = [Environment]::GetFolderPath('MyDocuments')
$profilePaths = @("$PSHOME\Profile.ps1", "$PSHOME\Microsoft.PowerShell_profile.ps1",
                  "$docs\WindowsPowerShell\profile.ps1", "$docs\WindowsPowerShell\Microsoft.PowerShell_profile.ps1",
                  "$docs\PowerShell\profile.ps1", "$docs\PowerShell\Microsoft.PowerShell_profile.ps1",
                  "$env:ProgramFiles\PowerShell\7\profile.ps1")
foreach ($pp in $profilePaths) {
    if (-not (Test-Path -LiteralPath $pp)) { continue }
    $txt = Get-Content -LiteralPath $pp -Raw
    $hits = Get-LolbinHits $txt
    if ($hits.Count -gt 0) { Flag 'High' $T_PE 'T1546.013 PowerShell profile' $pp "Profile runs on every PowerShell start and contains: $($hits -join ', ')" 'Open it and review. Remove anything you did not write.' }
    else { Flag 'Info' $T_PE 'T1546.013 PowerShell profile' $pp 'PowerShell profile exists (runs on every PowerShell start).' 'Fine if you wrote it.' }
}

# BITS jobs
$bits = @(Get-BitsTransfer -AllUsers)
Inv $T_PE 'BITS jobs' @($bits | ForEach-Object { [pscustomobject]@{ Owner = $_.OwnerAccount; Name = $_.DisplayName; State = [string]$_.JobState; Files = Get-ShortText (($_.FileList | ForEach-Object { $_.RemoteName }) -join '; ') 300 } })
foreach ($b in $bits) {
    $remote = ($b.FileList | ForEach-Object { $_.RemoteName }) -join ' '
    if ($remote -and $remote -notmatch '(?i)(microsoft|windowsupdate|windows\.com|msedge|office|bing|live\.com|google|gvt1|mozilla|adobe|nvidia|intel|amd|dell|hp\.com|lenovo)') {
        Flag 'Medium' $T_PE 'T1197 BITS job' $b.DisplayName "BITS job ($($b.JobState)) owned by $($b.OwnerAccount) pulls: $(Get-ShortText $remote 300)" 'BITS survives reboots and is used as a stealthy downloader. Remove with Remove-BitsTransfer if unknown.'
    }
}

# Accounts
$localUsers = @(Get-LocalUser)
Inv $T_PE 'Local accounts' @($localUsers | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = $_.Enabled; LastLogon = $_.LastLogon; PasswordLastSet = $_.PasswordLastSet; Description = $_.Description } })
foreach ($u in $localUsers) {
    if ($u.Enabled -and $u.Name -match '\$$') { Flag 'High' $T_PE 'T1136.001 Local account' $u.Name 'Enabled local account ending in "$" (hidden-account trick).' 'Investigate and disable.' }
    if ($u.Enabled -and $u.PasswordLastSet -and $u.PasswordLastSet -ge $cutoff -and $u.Name -ne $env:USERNAME) {
        Flag 'Low' $T_PE 'T1136.001 Local account' $u.Name "Enabled account; password set $($u.PasswordLastSet)." 'Confirm this account (or its new password) is expected.'
    }
}
$admins = @(Get-LocalGroupMember -Group 'Administrators' | ForEach-Object { [string]$_.Name })
Inv $T_PR 'Administrators group' @($admins | ForEach-Object { [pscustomobject]@{ Member = $_ } })

# =====================================================================  TA0004 PRIVILEGE ESCALATION
Step 'Privilege escalation: service permissions, PATH, installer policy, accessibility tools'
$checkedBins = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($s in $services) {
    if (-not $s.PathName) { continue }
    $path = Resolve-ExePath (Get-ExePath $s.PathName)
    if (-not $path -or -not $checkedBins.Add($path)) { continue }
    if ($s.PathName -notmatch '^\s*"' -and $path -match ' ' -and $s.PathName -match '(?i)^[a-z]:\\') {
        Flag 'Low' $T_PR 'T1574.009 Unquoted service path' $s.Name "Unquoted path with spaces: $($s.PathName)" 'Update or reinstall the vendor software.'
    }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    $weakFile = Test-WeakAcl $path $FileWriteMask
    $weakDir  = Test-WeakAcl (Split-Path $path -Parent) $DirWriteMask
    if ($weakFile) { Flag 'High' $T_PR 'T1574.010 Weak service binary permissions' $s.Name "Non-admins can replace $path ($weakFile). Service runs as $($s.StartName)." 'Fix the file permissions or reinstall the software; any program could swap this binary and get SYSTEM.' }
    elseif ($weakDir) { Flag 'Medium' $T_PR 'T1574.001 Writable service folder (DLL hijack)' $s.Name "Non-admins can write into $(Split-Path $path -Parent) ($weakDir)." 'Remove write access for Users/Everyone on that folder.' }
}
$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
foreach ($dir in @($machinePath -split ';' | Where-Object { $_ })) {
    $d = [Environment]::ExpandEnvironmentVariables($dir)
    if (-not (Test-Path -LiteralPath $d -PathType Container)) { continue }
    $weak = Test-WeakAcl $d $DirWriteMask
    if ($weak) { Flag 'Medium' $T_PR 'T1574.007 Writable system PATH folder' $d "Folder in the machine PATH is writable by non-admins ($weak)." 'Programs running as admin/SYSTEM may load files planted here. Remove write access or move the folder out of the system PATH.' }
}
$aieLM = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
$aieCU = Get-RegValue 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated'
if ($aieLM -eq 1 -and $aieCU -eq 1) { Flag 'High' $T_PR 'T1548 AlwaysInstallElevated' 'Installer policy' 'Any user can install an MSI as SYSTEM.' 'Set both AlwaysInstallElevated values to 0.' }
elseif ($aieLM -eq 1 -or $aieCU -eq 1) { Flag 'Low' $T_PR 'T1548 AlwaysInstallElevated' 'Installer policy' 'Half-enabled (HKLM or HKCU).' 'Set to 0.' }
foreach ($n in $accessNames) {
    $p = Join-Path "$env:SystemRoot\System32" $n
    if (-not (Test-Path -LiteralPath $p)) { continue }
    $orig = [string](Get-Item -LiteralPath $p).VersionInfo.OriginalFilename
    $sig = Get-Sig $p
    if ($orig -match '(?i)^(cmd|powershell|pwsh|explorer|taskmgr|conhost|regedit)\.exe') {
        Flag 'High' $T_PR 'T1546.008 Accessibility backdoor' $n "$n is really $orig - gives a SYSTEM shell at the logon screen." 'Run sfc /scannow, then treat the PC as compromised.'
    } elseif (-not (Test-MsSigner $sig.Signer)) {
        Flag 'High' $T_PR 'T1546.008 Accessibility backdoor' $n "$n is not Microsoft-signed ($($sig.Status))." 'Run sfc /scannow and a Defender Offline scan.'
    }
}

# =====================================================================  TA0002 EXECUTION
Step 'Execution: processes, Run-dialog history, PowerShell history, Prefetch, BAM'
$sysNames = 'svchost.exe','lsass.exe','csrss.exe','winlogon.exe','services.exe','smss.exe','wininit.exe','explorer.exe',
            'taskhostw.exe','spoolsv.exe','dllhost.exe','conhost.exe','rundll32.exe','lsm.exe','sihost.exe','ctfmon.exe','fontdrvhost.exe'
$procRows = [System.Collections.Generic.List[object]]::new()
foreach ($p in $procs) {
    $cmdLine = [string]$p.CommandLine
    $reasons = [System.Collections.Generic.List[string]]::new()
    $sev = $null
    foreach ($h in (Get-LolbinHits $cmdLine)) { $reasons.Add($h); $sev = 'High' }
    if ($p.Name -match $OffensiveRx) { $reasons.Add('known attack/miner tool name'); $sev = 'High' }
    if ($p.ExecutablePath) {
        $sig = Get-Sig $p.ExecutablePath
        if ($sysNames -contains $p.Name.ToLower() -and $p.ExecutablePath -notlike "$env:SystemRoot\*") {
            $reasons.Add('system process name running outside Windows folder (masquerading)'); $sev = 'High'
        }
        $inUser = $p.ExecutablePath -match $UserWritableRx
        if ($sig.Status -eq 'HashMismatch') { $reasons.Add('signature BROKEN'); $sev = 'High' }
        elseif ($sig.Status -ne 'Valid') {
            $reasons.Add("not signed ($($sig.Status))")
            if ($inUser) { $reasons.Add('running from a user-writable folder'); $sev = 'High' }
            elseif (-not $sev) { $sev = 'Low' }
        }
        if (-not (Test-MsSigner $sig.Signer)) {
            $procRows.Add([pscustomobject]@{ PID = $p.ProcessId; Parent = $p.ParentProcessId; Name = $p.Name; Path = $p.ExecutablePath
                Signature = $sig.Status; Signer = $sig.Signer; CommandLine = Hide-Secrets (Get-ShortText $cmdLine 250) })
        }
    }
    if ($sev) {
        if ($p.ExecutablePath) { [void]$FlaggedPaths.Add($p.ExecutablePath) }
        $parent = $procById[[int]$p.ParentProcessId]
        $pn = ''; if ($parent) { $pn = $parent.Name }
        Flag $sev $T_EX 'T1059 / T1036 Suspicious process' "$($p.Name) (PID $($p.ProcessId), parent $pn)" "$($p.ExecutablePath) | $($reasons -join '; ') | $(Get-ShortText $cmdLine 200)" 'Get-FileHash the file and search the hash on VirusTotal. Keep it running if you want a professional to examine it; otherwise disconnect from the network.'
    }
    # Office/browser/PDF spawning shells = classic exploit/macro chain
    $parentP = $procById[[int]$p.ParentProcessId]
    if ($parentP -and $parentP.Name -match '(?i)^(winword|excel|powerpnt|outlook|onenote|msaccess|mspub|acrord32|acrobat|foxitpdfreader)\.exe$' -and
        $p.Name -match '(?i)^(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.exe$') {
        Flag 'High' $T_EX 'T1204.002 / T1566.001 Office spawned a shell' "$($parentP.Name) -> $($p.Name)" (Get-ShortText $cmdLine 300) 'A document is running commands right now. Disconnect from the network and investigate the document you just opened.'
    }
}
Inv $T_EX 'Processes (non-Microsoft signed)' $procRows

# ClickFix / fake-CAPTCHA: commands pasted into Win+R
$runMru = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
$mruRows = [System.Collections.Generic.List[object]]::new()
foreach ($p in (Get-RegValues $runMru)) {
    if ($p.Name -notmatch '^[a-z]$') { continue }
    $cmd = ([string]$p.Value) -replace '\\1$', ''
    $mruRows.Add([pscustomobject]@{ Slot = $p.Name; Command = Hide-Secrets (Get-ShortText $cmd 300) })
    $hits = Get-LolbinHits $cmd
    if ($hits.Count -gt 0 -or $cmd -match '(?i)(powershell|pwsh|mshta|curl|cmd\s*/c|https?://|\bverif|captcha|ray id)') {
        Flag 'High' $T_IA 'T1204.004 ClickFix (malicious copy-paste)' "Run dialog entry '$($p.Name)'" "Someone ran this from Win+R: $(Get-ShortText $cmd 300)" 'Fake "verify you are human" pages trick people into pasting this. If you did not knowingly type it, assume an infostealer ran: change passwords from a clean device and run a Defender Offline scan.'
    }
}
Inv $T_EX 'Run dialog history (Win+R)' $mruRows

$histPath = "$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
if (Test-Path -LiteralPath $histPath) {
    $hist = @(Get-Content -LiteralPath $histPath -Tail 5000)
    $susp = @($hist | Where-Object { (Get-LolbinHits $_).Count -gt 0 -or $_ -match '(?i)(Set-MpPreference|Add-MpPreference|DisableRealtime|vssadmin|wevtutil\s+cl|Clear-EventLog|bcdedit|net\s+user\s+\S+\s+/add|reg\s+save\s+hklm\\(sam|system|security))' })
    if ($susp.Count -gt 0) {
        $sev = 'Low'
        if (@($susp | Where-Object { $_ -match '(?i)(Add-MpPreference|DisableRealtime|vssadmin|wevtutil\s+cl|Clear-EventLog|reg\s+save)' }).Count -gt 0) { $sev = 'Medium' }
        Flag $sev $T_EX 'T1059.001 PowerShell history' "$($susp.Count) suspicious line(s) in PowerShell history" ((@($susp | Select-Object -Last 5) | ForEach-Object { Get-ShortText $_ 150 }) -join '  ||  ') 'Likely your own dev work, but confirm you typed every one of these.'
    }
}

$pfRows = [System.Collections.Generic.List[object]]::new()
$pfFiles = @(Get-ChildItem -LiteralPath "$env:SystemRoot\Prefetch" -Filter *.pf -File)
foreach ($f in $pfFiles) {
    $exe = $f.Name -replace '-[0-9A-F]{8}\.pf$', ''
    if ($exe -match $OffensiveRx) {
        $pfRows.Add([pscustomobject]@{ Program = $exe; LastRun = $f.LastWriteTime; Class = 'attack tool' })
        $tac = $T_CA; if ($exe -match '(?i)(miner|xmrig|nicehash)') { $tac = $T_IM } elseif ($exe -match '(?i)(sharphound|bloodhound|adfind|azurehound|snaffler|seatbelt|winpeas)') { $tac = $T_DI }
        Flag 'High' $tac 'T1588.002 Attack tool executed' $exe "Windows Prefetch shows $exe ran (last $($f.LastWriteTime))." 'Unless you are a pentester, treat the PC as compromised.'
    } elseif ($exe -match $DualUseRx) {
        $pfRows.Add([pscustomobject]@{ Program = $exe; LastRun = $f.LastWriteTime; Class = 'dual-use' })
        $sev = 'Low'; if ($f.LastWriteTime -ge $cutoff) { $sev = 'Medium' }
        $tac = $T_LM
        if ($exe -match '(?i)(rclone|megacmd)') { $tac = $T_XF } elseif ($exe -match '(?i)(scanner|netscan|nmap|ipscan)') { $tac = $T_DI } elseif ($exe -match '(?i)(vssadmin|bcdedit|wevtutil)') { $tac = $T_DE } elseif ($exe -match '(?i)(ngrok|nc|ncat|socat|plink)') { $tac = $T_C2 } elseif ($exe -match '(?i)(procdump|ntdsutil)') { $tac = $T_CA }
        Flag $sev $tac 'T1219/T1105 Dual-use tool executed' $exe "Prefetch: $exe last ran $($f.LastWriteTime)." 'Legit admin tool that attackers also use. Fine only if you ran it.'
    }
}
if ($pfFiles.Count -eq 0) { Flag 'Info' $T_EX 'Prefetch' 'Not checked' 'Prefetch needs admin (or is disabled).' 'Re-run elevated.' }
Inv $T_EX 'Prefetch: notable programs' $pfRows

$bamRows = [System.Collections.Generic.List[object]]::new()
foreach ($sidKey in @(Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings')) {
    foreach ($p in (Get-RegValues $sidKey.PSPath)) {
        if ($p.Name -in 'Version', 'SequenceNumber') { continue }
        $bytes = $p.Value
        if (-not ($bytes -is [byte[]]) -or $bytes.Length -lt 8) { continue }
        $when = [DateTime]::FromFileTime([BitConverter]::ToInt64($bytes, 0))
        if ($when -lt $cutoff) { continue }
        $path = $p.Name -replace '(?i)^\\Device\\HarddiskVolume\d+', $env:SystemDrive
        $leaf = Split-Path $path -Leaf
        $sig = Get-Sig $path
        $bamRows.Add([pscustomobject]@{ Program = $path; LastRun = $when; Signature = $sig.Status; Signer = $sig.Signer })
        if ($leaf -match $OffensiveRx) { Flag 'High' $T_EX 'T1588.002 Attack tool executed' $leaf "BAM shows it ran $when : $path" 'Treat the PC as compromised unless you ran it deliberately.' }
        elseif ($path -match $UserWritableRx -and $sig.Status -notin 'Valid', 'FileMissing', 'NoPath') {
            Flag 'Medium' $T_EX 'T1204.002 Unsigned program executed' $leaf "Ran $when from a user folder, unsigned: $path" 'Hash it and check VirusTotal.'
        } elseif ($path -match $UserWritableRx -and $sig.Status -eq 'FileMissing') {
            Flag 'Low' $T_EX 'T1070.004 Executed then deleted' $leaf "Ran $when from a user folder and is now gone: $path" 'Self-deleting droppers do this; so do installers. Check if you recognise it.'
        }
    }
}
Inv $T_EX "BAM: programs run in the last $RecentDays days (drive letter approximated)" $bamRows

# =====================================================================  TA0005 DEFENSE EVASION
Step 'Defense evasion: Defender, logs, firewall, certificates, boot config'
if ($pref) {
    $excl = @()
    foreach ($prop in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress') {
        foreach ($v in @($pref.$prop)) { if ($v -and ($v -notlike 'N/A*')) { $excl += [pscustomobject]@{ Type = $prop; Value = $v } } }
    }
    Inv $T_DE 'Defender exclusions' $excl
    foreach ($e in $excl) {
        $sev = 'Medium'
        if ($e.Value -match $UserWritableRx -or $e.Value -match '^(?i)[a-z]:\\?$' -or $e.Type -eq 'ExclusionExtension' -or $e.Value -match '(?i)(powershell|cmd|wscript|mshta|rundll32)') { $sev = 'High' }
        Flag $sev $T_DE 'T1562.001 Defender exclusion' $e.Value "$($e.Type) - Defender ignores this." 'If you did not add it, remove it: Windows Security > Virus & threat protection > Manage settings > Exclusions.'
    }
}
if ($mp -and -not $thirdPartyAv) {
    if (-not $mp.RealTimeProtectionEnabled) { Flag 'High' $T_DE 'T1562.001 Defender disabled' 'Real-time protection' 'Real-time protection is OFF and no other antivirus is registered.' 'Turn it back on. Malware switches this off first.' }
    if (-not $mp.BehaviorMonitorEnabled)    { Flag 'High' $T_DE 'T1562.001 Defender disabled' 'Behaviour monitoring' 'Behaviour monitoring is OFF.' 'Turn it back on.' }
    if (-not $mp.IoavProtectionEnabled)     { Flag 'Medium' $T_DE 'T1562.001 Defender disabled' 'Download scanning' 'Scanning of downloads/attachments is OFF.' 'Turn it back on.' }
}
$defPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
foreach ($pair in @(@($defPol, 'DisableAntiSpyware'), @($defPol, 'DisableAntiVirus'),
                    @("$defPol\Real-Time Protection", 'DisableRealtimeMonitoring'), @("$defPol\Real-Time Protection", 'DisableBehaviorMonitoring'),
                    @("$defPol\Real-Time Protection", 'DisableIOAVProtection'), @("$defPol\Real-Time Protection", 'DisableScriptScanning'),
                    @("$defPol\Spynet", 'SpynetReporting'))) {
    $v = Get-RegValue $pair[0] $pair[1]
    if ($pair[1] -eq 'SpynetReporting') { if ($v -eq 0) { Flag 'Medium' $T_DE 'T1562.001 Defender policy' 'Cloud protection disabled by policy' "$($pair[0])\$($pair[1]) = 0" 'Delete the policy value unless your employer set it.' } }
    elseif ($v -eq 1) { Flag 'High' $T_DE 'T1562.001 Defender policy' "$($pair[1]) = 1" "Group Policy switches Defender off: $($pair[0])" 'On a personal PC this is malware. Delete the value and reboot.' }
}
$amsi = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\AMSI\Providers')
if ($amsi.Count -eq 0) { Flag 'Medium' $T_DE 'T1562.001 AMSI providers removed' 'AMSI' 'No AMSI providers registered - scripts are not being scanned in memory.' 'Repair/reinstall your antivirus; check for tampering.' }

foreach ($svcName in 'EventLog', 'wuauserv', 'WinDefend', 'mpssvc', 'wscsvc') {
    $sv = $services | Where-Object { $_.Name -eq $svcName } | Select-Object -First 1
    if ($sv -and $sv.StartMode -eq 'Disabled') {
        $sev = 'High'; if ($svcName -eq 'WinDefend' -and $thirdPartyAv) { $sev = 'Info' }
        Flag $sev $T_DE 'T1562.001/.002 Security service disabled' $svcName "$($sv.DisplayName) is set to Disabled." 'Re-enable it. Malware disables logging, updates, Defender and the firewall.'
    }
}
foreach ($e in (Get-Evt 'Security' @(1102) 50)) { Flag 'High' $T_DE 'T1070.001 Event log cleared' 'Security log cleared' "Cleared $($e.TimeCreated) by $((Get-EvtData $e)['SubjectUserName'])" 'Attackers wipe logs to hide. Unless you did this, investigate.' }
foreach ($e in (Get-Evt 'System' @(104) 50)) { Flag 'High' $T_DE 'T1070.001 Event log cleared' "Log cleared" "$($e.TimeCreated): $(Get-ShortText $e.Message 200)" 'Unless you did this, investigate.' }
foreach ($e in (Get-Evt 'Microsoft-Windows-Windows Defender/Operational' @(5001, 5007, 5010, 5012) 300)) {
    if ($e.Id -eq 5007) {
        if ($e.Message -match '(?i)Exclusions\\') { Flag 'High' $T_DE 'T1562.001 Defender exclusion added' 'Defender config change' "$($e.TimeCreated): $(Get-ShortText $e.Message 300)" 'Confirm you added this exclusion.' }
        elseif ($e.Message -match '(?i)(DisableRealtimeMonitoring|DisableAntiSpyware|DisableBehaviorMonitoring)') { Flag 'High' $T_DE 'T1562.001 Defender weakened' 'Defender config change' "$($e.TimeCreated): $(Get-ShortText $e.Message 300)" 'Confirm you changed this.' }
    } else {
        Flag 'High' $T_DE 'T1562.001 Defender disabled' "Defender event $($e.Id)" "$($e.TimeCreated): $(Get-ShortText $e.Message 200)" 'Protection was switched off. Confirm why.'
    }
}

$afMap = @{}
foreach ($af in @(Get-NetFirewallApplicationFilter)) { $afMap[[string]$af.InstanceID] = $af.Program }
$fwRows = [System.Collections.Generic.List[object]]::new()
foreach ($r in @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow)) {
    $prog = [Environment]::ExpandEnvironmentVariables([string]$afMap[[string]$r.Name])
    if (-not $prog -or $prog -eq 'Any' -or $prog -eq 'System') { continue }
    if ($prog -match $UserWritableRx) {
        $sig = Get-Sig $prog
        $fwRows.Add([pscustomobject]@{ Rule = $r.DisplayName; Program = $prog; Profile = [string]$r.Profile; Signature = $sig.Status; Signer = $sig.Signer })
        $sev = 'Low'; if ($sig.Status -ne 'Valid') { $sev = 'High' }
        Flag $sev $T_DE 'T1562.004 Inbound firewall hole' $r.DisplayName "Inbound allowed for program in user folder: $prog ($($sig.Status))" 'Remove the rule if you do not recognise the program (Windows Defender Firewall with Advanced Security > Inbound Rules).'
    }
}
Inv $T_DE 'Inbound firewall rules for programs in user folders' $fwRows
foreach ($fw in @(Get-NetFirewallProfile)) {
    if (-not $fw.Enabled) { Flag 'High' $T_DE 'T1562.004 Firewall disabled' "$($fw.Name) profile" 'Windows Firewall profile is OFF.' 'Turn it on.' }
}

$machineRoots = @{}
foreach ($c in @(Get-ChildItem Cert:\LocalMachine\Root)) { $machineRoots[$c.Thumbprint] = $true }
$certRows = [System.Collections.Generic.List[object]]::new()
foreach ($c in @(Get-ChildItem Cert:\CurrentUser\Root | Where-Object { -not $machineRoots[$_.Thumbprint] })) {
    $certRows.Add([pscustomobject]@{ Subject = $c.Subject; Issuer = $c.Issuer; NotBefore = $c.NotBefore; Thumbprint = $c.Thumbprint })
    Flag 'Medium' $T_DE 'T1553.004 Rogue root certificate' $c.Subject "User-installed trusted root (thumbprint $($c.Thumbprint), valid from $($c.NotBefore))." 'A rogue root lets an attacker read your HTTPS traffic. Fine if it is Fiddler/Burp/mitmproxy/your company; otherwise remove it in certmgr.msc.'
}
Inv $T_DE 'User-installed root certificates' $certRows

$bcd = ''
if ($isAdmin) { $bcd = (bcdedit /enum '{current}' 2>$null) -join "`n" }
if ($bcd) {
    if ($bcd -match '(?im)^testsigning\s+Yes') { Flag 'High' $T_DE 'T1553.006 Code-signing policy off' 'testsigning' 'Windows will load unsigned kernel drivers.' 'bcdedit /set testsigning off (admin), then investigate why it was on.' }
    if ($bcd -match '(?im)^nointegritychecks\s+Yes') { Flag 'High' $T_DE 'T1553.006 Code-signing policy off' 'nointegritychecks' 'Driver integrity checks disabled.' 'bcdedit /set nointegritychecks off' }
    if ($bcd -match '(?im)^recoveryenabled\s+No') { Flag 'Medium' $T_IM 'T1490 Recovery disabled' 'recoveryenabled No' 'Windows recovery environment disabled - a ransomware pre-step.' 'bcdedit /set recoveryenabled yes' }
    if ($bcd -match '(?im)^bootstatuspolicy\s+IgnoreAllFailures') { Flag 'Medium' $T_IM 'T1490 Recovery disabled' 'bootstatuspolicy' 'Boot failures ignored - a ransomware pre-step.' 'bcdedit /deletevalue bootstatuspolicy' }
}

# =====================================================================  TA0006 CREDENTIAL ACCESS
Step 'Credential access: LSASS protections, dumps, secrets an infostealer would take'
if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -eq 1) {
    Flag 'High' $T_CA 'T1003.001 WDigest enabled' 'UseLogonCredential = 1' 'Windows keeps your password in plain text in memory. Mimikatz-style tools set this.' 'Set it to 0 and reboot, then change your password.'
}
foreach ($u in @('C:\Windows\Panther\Unattend.xml', 'C:\Windows\Panther\Unattended.xml', 'C:\Windows\Panther\Unattend\Unattend.xml',
                 'C:\Windows\System32\Sysprep\unattend.xml', 'C:\Windows\System32\Sysprep\Panther\unattend.xml')) {
    if (Test-Path -LiteralPath $u) {
        if ((Get-Content -LiteralPath $u -Raw) -match '(?i)<(Password|AdministratorPassword)>') { Flag 'Medium' $T_CA 'T1552.001 Password in setup file' $u 'Windows setup file contains a stored password.' 'Delete the file (admin) and change that password.' }
    }
}
$credCount = @((cmdkey /list) | Where-Object { $_ -match '^\s*Target:' }).Count
Flag 'Info' $T_CA 'T1555.004 Windows Credential Manager' "$credCount saved credential(s)" 'Stored in Credential Manager; readable by malware running as you.' 'Remove ones you no longer need (Control Panel > Credential Manager).'

# Browser stores, extensions and policies
$chromium = [ordered]@{
    'Chrome' = "$env:LOCALAPPDATA\Google\Chrome\User Data"; 'Edge' = "$env:LOCALAPPDATA\Microsoft\Edge\User Data"
    'Brave' = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data"; 'Vivaldi' = "$env:LOCALAPPDATA\Vivaldi\User Data"
    'Opera' = "$env:APPDATA\Opera Software\Opera Stable"; 'Opera GX' = "$env:APPDATA\Opera Software\Opera GX Stable"
}
$storeRx   = '(?i)(clients2\.google\.com|edge\.microsoft\.com|extension-updates\.opera\.com)'
$broadHost = @('<all_urls>', '*://*/*', 'http://*/*', 'https://*/*')
$riskyPerm = @('cookies', 'webRequest', 'webRequestBlocking', 'debugger', 'proxy', 'nativeMessaging', 'management', 'clipboardRead', 'declarativeNetRequestWithHostAccess', 'scripting')
function Resolve-ExtName($Manifest, [string]$Dir) {
    $n = [string]$Manifest.name
    if ($n -match '^__MSG_(.+)__$') {
        $key = $Matches[1]
        $locales = @('en', 'en_US', 'en_GB'); if ($Manifest.default_locale) { $locales += [string]$Manifest.default_locale }
        foreach ($l in $locales) {
            $mf = Join-Path $Dir "_locales\$l\messages.json"
            if (Test-Path -LiteralPath $mf) {
                $msgs = Get-Content -LiteralPath $mf -Raw -Encoding UTF8 | ConvertFrom-Json
                $hit = $msgs.PSObject.Properties | Where-Object { $_.Name -ieq $key } | Select-Object -First 1
                if ($hit) { return [string]$hit.Value.message }
            }
        }
    }
    return $n
}
$extRows   = [System.Collections.Generic.List[object]]::new()
$storeRows = [System.Collections.Generic.List[object]]::new()
foreach ($browser in $chromium.Keys) {
    $root = $chromium[$browser]
    if (-not (Test-Path -LiteralPath $root)) { continue }
    $profiles = @(Get-ChildItem -LiteralPath $root -Directory -Force | Where-Object { $_.Name -match '^(Default|Profile \d+)$' })
    if (Test-Path -LiteralPath (Join-Path $root 'Extensions')) { $profiles += Get-Item -LiteralPath $root }
    foreach ($prof in $profiles) {
        foreach ($store in @(@('Cookies', 'Network\Cookies'), @('Cookies', 'Cookies'), @('Saved passwords', 'Login Data'), @('Autofill/cards', 'Web Data'))) {
            $sp = Join-Path $prof.FullName $store[1]
            if (Test-Path -LiteralPath $sp) { $storeRows.Add([pscustomobject]@{ Browser = $browser; Profile = $prof.Name; Store = $store[0]; Path = $sp; Modified = (Get-Item -LiteralPath $sp -Force).LastWriteTime }) }
        }
        foreach ($extDir in @(Get-ChildItem -LiteralPath (Join-Path $prof.FullName 'Extensions') -Directory -Force)) {
            $ver = Get-ChildItem -LiteralPath $extDir.FullName -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if (-not $ver) { continue }
            $m = Get-Content -LiteralPath (Join-Path $ver.FullName 'manifest.json') -Raw -Encoding UTF8 | ConvertFrom-Json
            if (-not $m) { continue }
            $name  = Resolve-ExtName $m $ver.FullName
            $perms = @(@($m.permissions) + @($m.host_permissions) | Where-Object { $_ -is [string] })
            $csMatches = @($m.content_scripts | ForEach-Object { $_.matches } | Where-Object { $_ })
            $isBroad = @(@($perms) + @($csMatches) | Where-Object { $broadHost -contains $_ }).Count -gt 0
            $risky   = @($perms | Where-Object { $riskyPerm -contains $_ })
            $extRows.Add([pscustomobject]@{ Browser = $browser; Profile = $prof.Name; Name = $name; Id = $extDir.Name; Version = $ver.Name
                AllSites = $isBroad; RiskyPerms = ($risky -join ', '); Installed = $extDir.CreationTime; UpdateUrl = [string]$m.update_url })
            if ($m.update_url -and ([string]$m.update_url -notmatch $storeRx)) {
                Flag 'Medium' $T_CA 'T1176 Browser extension (off-store)' "$browser : $name" "Updates from $($m.update_url) (id $($extDir.Name))" 'Remove unless you knowingly installed it from that vendor.'
            }
            if ($isBroad -and $risky.Count -gt 0) {
                $sev = 'Low'; if ($extDir.CreationTime -ge $cutoff) { $sev = 'Medium' }
                Flag $sev $T_CA 'T1176 / T1539 Extension can steal sessions' "$browser : $name" "Reads/changes every site and has: $($risky -join ', '). Installed $($extDir.CreationTime) (id $($extDir.Name))" 'Keep only if you installed it and still use it. Extensions like this can lift session cookies.'
            }
        }
    }
}
foreach ($hive in 'HKLM:', 'HKCU:') {
    foreach ($b in 'Google\Chrome', 'Microsoft\Edge', 'BraveSoftware\Brave', 'Mozilla\Firefox') {
        $base = "$hive\SOFTWARE\Policies\$b"
        if (-not (Test-Path $base)) { continue }
        foreach ($p in (Get-RegValues "$base\ExtensionInstallForcelist")) {
            Flag 'High' $T_PE 'T1176 Force-installed extension' "$b policy" "$base\ExtensionInstallForcelist = $($p.Value)" 'On a personal PC this is a strong malware sign. Delete the policy key, restart the browser, remove the extension.'
        }
        foreach ($name in 'HomepageLocation', 'RestoreOnStartupURLs', 'DefaultSearchProviderSearchURL', 'ProxyServer', 'ProxyPacUrl', 'NewTabPageLocation') {
            $v = Get-RegValue $base $name
            if ($v) { Flag 'Medium' $T_C2 'T1090 / T1185 Browser hijack policy' "$b : $name" "$base -> $v" 'If this is not a work-managed PC, delete it - browser hijacker.' }
        }
    }
}
foreach ($prof in @(Get-ChildItem -LiteralPath "$env:APPDATA\Mozilla\Firefox\Profiles" -Directory -Force)) {
    foreach ($store in @(@('Cookies', 'cookies.sqlite'), @('Saved passwords', 'logins.json'))) {
        $sp = Join-Path $prof.FullName $store[1]
        if (Test-Path -LiteralPath $sp) { $storeRows.Add([pscustomobject]@{ Browser = 'Firefox'; Profile = $prof.Name; Store = $store[0]; Path = $sp; Modified = (Get-Item -LiteralPath $sp -Force).LastWriteTime }) }
    }
    $data = Get-Content -LiteralPath (Join-Path $prof.FullName 'extensions.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($ad in @($data.addons)) {
        if ($ad.type -ne 'extension' -or $ad.location -in 'app-builtin', 'app-system-defaults', 'app-system-addons') { continue }
        $name = $ad.defaultLocale.name
        $extRows.Add([pscustomobject]@{ Browser = 'Firefox'; Profile = $prof.Name; Name = $name; Id = $ad.id; Version = $ad.version; AllSites = ''; RiskyPerms = ''; Installed = ''; UpdateUrl = $ad.location })
        if ($ad.location -ne 'app-profile') { Flag 'Medium' $T_CA 'T1176 Sideloaded extension' "Firefox : $name" "Installed by another program (location $($ad.location), id $($ad.id))" 'Remove if you did not install it.' }
    }
    if (Test-Path -LiteralPath (Join-Path $prof.FullName 'user.js')) { Flag 'Low' $T_DE 'T1185 Firefox user.js' $prof.Name 'user.js overrides Firefox settings at every start.' 'Fine if you created it; otherwise review.' }
}
Inv $T_CA 'Browser extensions' $extRows
Inv $T_CA 'Browser credential/cookie stores (located, never read)' $storeRows
$pwStores = @($storeRows | Where-Object { $_.Store -eq 'Saved passwords' -and (Get-Item -LiteralPath $_.Path -Force).Length -gt 40KB }).Count
if ($pwStores -gt 0) { Flag 'Low' $T_CA 'T1555.003 Passwords saved in browser' "$pwStores browser profile(s) with saved passwords" 'Browser password stores are the #1 thing infostealers take.' 'Move passwords to a dedicated manager (Bitwarden/1Password) and clear them from the browser.' }

# Secret files in the profile
if (-not $SkipFileScan) {
    $secretRx = '(?i)^(\.env(\.[\w-]+)?|\.git-credentials|\.netrc|_netrc|\.pypirc|\.npmrc|\.databrickscfg|\.dockercfg|credentials|accessTokens\.json|msal_token_cache\.(json|bin)|azureProfile\.json|id_rsa|id_dsa|id_ecdsa|id_ed25519|.+\.(pem|key|pfx|p12|ppk|kdbx|ovpn|rdp|tfstate)|terraform\.tfvars|secrets?\.(json|ya?ml|toml))$'
    $secretSkip = '(?i)\\(node_modules|site-packages|\.venv|venv|env\\Lib|\.git\\|dist-packages|vendor|\.cargo|\.rustup|go\\pkg|\.m2|\.gradle|\.nuget)\\'
    $secretRows = [System.Collections.Generic.List[object]]::new()
    $roots = @(Get-ChildItem -LiteralPath $env:USERPROFILE -Directory -Force | Where-Object { $_.Name -notin 'AppData', 'Application Data', 'Local Settings', 'NetHood', 'PrintHood', 'Recent', 'SendTo', 'Templates', 'Start Menu', 'Cookies', 'My Documents' })
    foreach ($r in $roots) {
        foreach ($f in @(Get-ChildItem -LiteralPath $r.FullName -Recurse -Depth 4 -File -Force | Where-Object { $_.Name -match $secretRx -and $_.FullName -notmatch $secretSkip })) {
            if ($f.Name -eq 'credentials' -and $f.DirectoryName -notmatch '(?i)\\\.(aws|azure|docker|config\\gcloud)') { continue }
            $note = ''
            if ($f.Name -match '(?i)^\.npmrc$' -and (Get-Content -LiteralPath $f.FullName -Raw) -match '_authToken') { $note = 'contains auth token' }
            if ($f.Extension -ieq '.rdp' -and (Get-Content -LiteralPath $f.FullName -Raw) -match '(?i)password 51:b:') { $note = 'contains saved RDP password' }
            if ($f.Name -match '^id_(rsa|dsa|ecdsa|ed25519)$') {
                $head = (Get-Content -LiteralPath $f.FullName -TotalCount 3) -join ' '
                if ($head -match 'ENCRYPTED') { $note = 'passphrase-protected' } else { $note = 'check it has a passphrase' }
            }
            $secretRows.Add([pscustomobject]@{ File = $f.FullName; Modified = $f.LastWriteTime; Note = $note })
        }
    }
    foreach ($fixed in @("$env:USERPROFILE\.aws\credentials", "$env:USERPROFILE\.azure\msal_token_cache.json", "$env:USERPROFILE\.azure\msal_token_cache.bin", "$env:USERPROFILE\.databrickscfg", "$env:APPDATA\gcloud\credentials.db", "$env:USERPROFILE\.kube\config", "$env:USERPROFILE\.docker\config.json")) {
        if ((Test-Path -LiteralPath $fixed) -and -not ($secretRows | Where-Object { $_.File -eq $fixed })) { $secretRows.Add([pscustomobject]@{ File = $fixed; Modified = (Get-Item -LiteralPath $fixed -Force).LastWriteTime; Note = 'cloud/CLI credential' }) }
    }
    Inv $T_CA 'Secret/credential files in your profile (contents not read into report)' $secretRows
    if ($secretRows.Count -gt 0) {
        $sev = 'Low'; if (@($secretRows | Where-Object { $_.Note -match 'token|password' }).Count -gt 0) { $sev = 'Medium' }
        Flag $sev $T_CA 'T1552.001/.004 Credentials in files' "$($secretRows.Count) secret file(s) in your profile" '.env files, SSH keys, cloud CLI tokens and certificates are exactly what modern infostealers zip up. See inventory for the list.' 'If this PC may be infected, rotate these keys/tokens from a clean device. Long-term: move secrets to a vault (Azure Key Vault, 1Password CLI, Windows Credential Manager) and passphrase your SSH keys.'
    }
}

# =====================================================================  TA0008 LATERAL MOVEMENT (and remote exposure)
Step 'Lateral movement: remote services, shares, remote-admin policy'
$rdpOff = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$nla    = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
$rdpPort = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'PortNumber'
if ($rdpOff -eq 0) {
    $sev = 'Low'; if ($nla -ne 1) { $sev = 'Medium' }
    Flag $sev $T_LM 'T1021.001 Remote Desktop enabled' "RDP on port $rdpPort" "Remote Desktop accepts connections (NLA=$nla)." 'Turn it off unless you use it. Never port-forward it on your router; use Tailscale/VPN instead.'
}
if ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp') -eq 1) {
    Flag 'Low' $T_LM 'T1219 Remote Assistance enabled' 'Remote Assistance' 'Remote Assistance invitations are allowed.' 'Tech-support scammers love this. System Properties > Remote > untick "Allow Remote Assistance".'
}
if ((Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy') -eq 1) {
    Flag 'Medium' $T_LM 'T1021.002 / T1550.002 Remote admin with local accounts' 'LocalAccountTokenFilterPolicy = 1' 'Local admin accounts get full rights over the network (pass-the-hash friendly).' 'Set to 0 unless a tool you rely on needs it.'
}
foreach ($svcName in 'WinRM', 'RemoteRegistry', 'sshd', 'TermService') {
    $sv = $services | Where-Object { $_.Name -eq $svcName } | Select-Object -First 1
    if ($sv -and $sv.State -eq 'Running' -and $svcName -ne 'TermService') {
        Flag 'Low' $T_LM 'T1021 Remote service running' $svcName "$($sv.DisplayName) is running." 'Stop and disable it unless you use it.'
    }
}
$shareRows = [System.Collections.Generic.List[object]]::new()
foreach ($sh in @(Get-SmbShare | Where-Object { $_.Name -notmatch '^(ADMIN\$|IPC\$|[A-Z]\$|print\$)$' })) {
    $everyone = @(Get-SmbShareAccess -Name $sh.Name | Where-Object { $_.AccountName -match '(?i)(Everyone|Guest|Anonymous|Authenticated Users)' -and [string]$_.AccessControlType -eq 'Allow' })
    $broad = ($everyone | ForEach-Object { "$($_.AccountName):$($_.AccessRight)" }) -join ', '
    $shareRows.Add([pscustomobject]@{ Share = $sh.Name; Path = $sh.Path; BroadAccess = $broad })
    $sev = 'Low'; if ($everyone.Count -gt 0) { $sev = 'Medium' }
    Flag $sev $T_LM 'T1021.002 / T1039 Network share' $sh.Name "Shared folder $($sh.Path); broad access: $broad" 'Remove shares you do not need; never give Everyone write access.'
}
Inv $T_LM 'SMB shares' $shareRows

# =====================================================================  TA0009 COLLECTION
Step 'Collection: webcam / microphone use'
$camRows = [System.Collections.Generic.List[object]]::new()
foreach ($cap in 'webcam', 'microphone') {
    foreach ($k in @(Get-ChildItem "HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$cap\NonPackaged")) {
        $start = Get-RegValue $k.PSPath 'LastUsedTimeStart'
        if (-not $start -or [long]$start -le 0) { continue }
        $when = [DateTime]::FromFileTime([long]$start)
        if ($when -lt $cutoff) { continue }
        $path = $k.PSChildName -replace '#', '\'
        $sig = Get-Sig $path
        $camRows.Add([pscustomobject]@{ Device = $cap; Program = $path; LastUsed = $when; Signature = $sig.Status; Signer = $sig.Signer })
        if (($path -match $UserWritableRx -and $sig.Status -ne 'Valid') -or $FlaggedPaths.Contains($path)) {
            Flag 'High' $T_CO 'T1125 / T1123 Webcam or mic accessed' (Split-Path $path -Leaf) "Unsigned/flagged program used the $cap on $when : $path" 'Revoke access (Settings > Privacy > Camera/Microphone) and investigate the program.'
        }
    }
}
Inv $T_CO "Webcam/microphone use in the last $RecentDays days" $camRows

# =====================================================================  TA0011 C2 / TA0010 EXFIL
Step 'Command and control: remote tools, tunnels, connections, DNS'
$ratSeen = @{}
$ratSources = @()
foreach ($i in $installed) { $ratSources += [pscustomobject]@{ Text = "$($i.Name) $($i.Publisher)"; Where = "installed: $($i.Name)" } }
foreach ($s in $services)  { $ratSources += [pscustomobject]@{ Text = "$($s.Name) $($s.DisplayName) $($s.PathName)"; Where = "service: $($s.Name)" } }
foreach ($p in $procs)     { $ratSources += [pscustomobject]@{ Text = "$($p.Name) $($p.ExecutablePath)"; Where = "running: $($p.Name)" } }
foreach ($src in $ratSources) {
    foreach ($rx in @($RatRx, $TunnelRx)) {
        if ($src.Text -match $rx) {
            $tool = $Matches[1].ToLower()
            if (-not $ratSeen.ContainsKey($tool)) { $ratSeen[$tool] = [System.Collections.Generic.List[string]]::new() }
            if (-not $ratSeen[$tool].Contains($src.Where)) { $ratSeen[$tool].Add($src.Where) }
        }
    }
}
foreach ($tool in $ratSeen.Keys) {
    $isTunnel = $tool -match $TunnelRx
    $sev = 'Medium'; $tech = 'T1219 Remote access software'
    if ($isTunnel) { $sev = 'Low'; $tech = 'T1572 Tunnel / mesh VPN' }
    if ($tool -match '(?i)(netsupport|client32|meshagent|screenconnect|simplehelp|rutserv|ammyy|aeroadmin)') { $sev = 'High' }
    Flag $sev $T_C2 $tech $tool "Found: $(($ratSeen[$tool] | Select-Object -First 5) -join '; ')" 'Remote-control tools are the #1 hands-on-keyboard backdoor (and the tech-support-scam tool). Fine if you installed it; otherwise uninstall and change passwords.'
}

$netRows = [System.Collections.Generic.List[object]]::new()
$minerPorts = @(3333, 4444, 5555, 7777, 8888, 9999, 14433, 14444, 45560, 45700)
foreach ($c in @(Get-NetTCPConnection -State Established, Listen)) {
    $p = $procById[[int]$c.OwningProcess]
    $path = ''; $name = ''
    if ($p) { $path = $p.ExecutablePath; $name = $p.Name }
    $remoteLocal = $c.RemoteAddress -match '^(127\.|::1$|0\.0\.0\.0$|::$)'
    if ($c.State -eq 'Established' -and -not $remoteLocal) {
        $netRows.Add([pscustomobject]@{ Process = $name; PID = $c.OwningProcess; Local = "$($c.LocalAddress):$($c.LocalPort)"; Remote = "$($c.RemoteAddress):$($c.RemotePort)"; Path = $path })
        if ($path -and $FlaggedPaths.Contains($path)) {
            Flag 'High' $T_C2 'T1071 Flagged process online' "$name -> $($c.RemoteAddress):$($c.RemotePort)" "A process flagged elsewhere in this report has a live connection. Path: $path" 'Look up the IP on AbuseIPDB/VirusTotal. Disconnecting from the internet is a sensible precaution.'
        }
        if ($path -and $minerPorts -contains [int]$c.RemotePort -and -not (Test-MsSigner (Get-Sig $path).Signer)) {
            Flag 'Medium' $T_IM 'T1496 Mining pool / C2 port' "$name -> $($c.RemoteAddress):$($c.RemotePort)" "Connection to a port typical of crypto-mining pools or reverse shells. Path: $path" 'Identify the program; unknown = remove.'
        }
    }
    if ($c.State -eq 'Listen' -and $c.LocalAddress -in '0.0.0.0', '::' -and $path -and $path -match $UserWritableRx) {
        $sig = Get-Sig $path
        $sev = 'Low'; if ($sig.Status -ne 'Valid') { $sev = 'Medium' }
        Flag $sev $T_C2 'T1571 / T1205 Listening backdoor?' "$name on port $($c.LocalPort)" "Program in a user folder accepts network connections ($($sig.Status)): $path" 'Dev servers, games and sync tools do this legitimately. Confirm which it is.'
    }
}
Inv $T_C2 'Established outbound connections' $netRows

$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
$hostLines = @(Get-Content -LiteralPath $hostsPath | ForEach-Object { ($_ -replace '#.*$', '').Trim() } | Where-Object { $_ -and $_ -notmatch '(?i)\slocalhost$' })
Inv $T_C2 'Hosts file entries' @($hostLines | ForEach-Object { [pscustomobject]@{ Entry = $_ } })
foreach ($l in $hostLines) {
    if ($l -match '(?i)(microsoft|windowsupdate|defender|msftncsi|avast|avg\.com|kaspersky|eset|bitdefender|norton|mcafee|malwarebytes|sophos|virustotal|google|paypal|bank|apple|github)') {
        Flag 'High' $T_DE 'T1562.001 / T1565 Hosts file tampering' $l 'Redirects or blocks a security, update, search or banking domain.' 'Remove the line unless you added it deliberately (edit hosts in Notepad run as admin).'
    } else { Flag 'Low' $T_C2 'T1565 Hosts file entry' $l 'Custom hosts entry.' 'Fine if you added it for dev work.' }
}
$isKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ((Get-RegValue $isKey 'ProxyEnable') -eq 1 -and (Get-RegValue $isKey 'ProxyServer')) { Flag 'Medium' $T_C2 'T1090 Proxy configured' (Get-RegValue $isKey 'ProxyServer') 'All web traffic goes through this proxy.' 'Remove it in Settings > Network > Proxy unless your VPN/employer set it.' }
if (Get-RegValue $isKey 'AutoConfigURL') { Flag 'Medium' $T_C2 'T1090 PAC script' (Get-RegValue $isKey 'AutoConfigURL') 'A proxy auto-config script decides where traffic goes.' 'Remove unless expected.' }
$winhttp = (netsh winhttp show proxy) -join ' '
if ($winhttp -and $winhttp -notmatch '(?i)Direct access') { Flag 'Low' $T_C2 'T1090 WinHTTP proxy' 'System proxy' (Get-ShortText $winhttp 250) 'Confirm it is expected.' }
Inv $T_C2 'DNS servers' @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { [pscustomobject]@{ Interface = $_.InterfaceAlias; Servers = ($_.ServerAddresses -join ', ') } })

$dnsTunnelRx = '(?i)(duckdns\.org|no-ip\.(com|org|biz|info)|noip\.com|ddns\.net|hopto\.org|zapto\.org|sytes\.net|myftp\.(org|biz)|serveo\.net|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|loca\.lt|localtunnel\.me|portmap\.(io|host)|playit\.gg|pinggy\.(io|link)|bore\.pub)$'
$dnsDropRx   = '(?i)(pastebin\.com|paste\.ee|hastebin\.com|rentry\.co|transfer\.sh|gofile\.io|file\.io|temp\.sh|catbox\.moe|litter\.catbox\.moe|anonfiles|bashupload\.com|filebin\.net|0x0\.st|webhook\.site|pipedream\.net|requestbin|mega\.(nz|io)|tmpfiles\.org|ufile\.io|pixeldrain\.com|oshi\.at)$'
$dnsLowRx    = '(?i)(api\.telegram\.org|cdn\.discordapp\.com|ipinfo\.io|ip-api\.com|api\.ipify\.org|icanhazip\.com|checkip\.amazonaws\.com|ifconfig\.me|myexternalip\.com|wtfismyip\.com)$'
$dnsRows = [System.Collections.Generic.List[object]]::new()
foreach ($name in @(Get-DnsClientCache | Select-Object -ExpandProperty Entry -Unique)) {
    if ($name -match $dnsTunnelRx) { $dnsRows.Add([pscustomobject]@{ Name = $name; Class = 'dynamic DNS / tunnel' }); Flag 'Medium' $T_C2 'T1568.002 / T1572 Dynamic DNS or tunnel' $name 'This PC recently looked up a dynamic-DNS or tunnel domain (common C2 infrastructure).' 'Fine if you use ngrok/cloudflared/DuckDNS yourself; otherwise find which process (Sysmon/Resource Monitor).' }
    elseif ($name -match $dnsDropRx) { $dnsRows.Add([pscustomobject]@{ Name = $name; Class = 'paste / file-drop / webhook' }); Flag 'Medium' $T_XF 'T1567 Exfiltration to web service' $name 'Recent lookup of a paste/file-drop/webhook site often used to stage payloads or exfiltrate data.' 'Fine if you used the site; otherwise investigate.' }
    elseif ($name -match $dnsLowRx) { $dnsRows.Add([pscustomobject]@{ Name = $name; Class = 'IP-lookup / messaging API' }); Flag 'Low' $T_XF 'T1567 / T1016 Stealer-style lookup' $name 'Infostealers check your IP and send loot via Telegram/Discord; so do many normal apps.' 'Only worry if combined with other findings.' }
}
Inv $T_C2 'Notable DNS cache entries' $dnsRows

# =====================================================================  TA0040 IMPACT
Step 'Impact: ransomware readiness, ransom notes, miners'
$shadowCount = -1
# CIM, not vssadmin.exe: running vssadmin would make the next scan flag it in Prefetch
if ($isAdmin) { $shadowCount = @(Get-CimInstance Win32_ShadowCopy).Count }
$noteRx = '(?i)(readme|read_me|read-me|how.?to|decrypt|restore|recover|ransom|_help_|!!!).*\.(txt|html?|hta|rtf)$'
foreach ($dir in @([Environment]::GetFolderPath('Desktop'), $docs, [Environment]::GetFolderPath('MyPictures'), "$env:PUBLIC\Desktop", "$env:SystemDrive\")) {
    foreach ($f in @(Get-ChildItem -LiteralPath $dir -File -Force | Where-Object { $_.Name -match $noteRx -and $_.LastWriteTime -ge $cutoff -and $_.Length -lt 200KB })) {
        $head = (Get-Content -LiteralPath $f.FullName -TotalCount 60) -join ' '
        if ($head -match '(?i)(bitcoin|btc|monero|xmr|decrypt|encrypted|\.onion|tor browser|ransom|your files)') {
            Flag 'High' $T_IM 'T1486 Ransom note' $f.FullName 'File looks like a ransom note.' 'Disconnect from the network now, do not pay, do not reboot repeatedly. Report to ReportCyber (cyber.gov.au) and get professional help.'
        }
    }
}
foreach ($p in @(Get-Process | Where-Object { $_.Path } | Sort-Object CPU -Descending | Select-Object -First 15)) {
    $sig = Get-Sig $p.Path
    if ($p.ProcessName -match '(?i)(xmrig|minerd|cpuminer|nicehash|nbminer|lolminer|t-rex|phoenixminer|gminer|xmr)') {
        Flag 'High' $T_IM 'T1496 Cryptominer' $p.ProcessName "Mining software running: $($p.Path)" 'Unless you mine deliberately, remove it and look for how it got in.'
    } elseif ($p.CPU -gt 600 -and $p.Path -match $UserWritableRx -and $sig.Status -ne 'Valid') {
        Flag 'Medium' $T_IM 'T1496 Resource hijacking?' $p.ProcessName "Unsigned process from user folder has used $([int]$p.CPU) CPU-seconds: $($p.Path)" 'Hidden miners look like this. Check the hash.'
    }
}

# =====================================================================  FILE SWEEP (IA / EX / CA / CO / XF)
if (-not $SkipFileScan) {
    Step "Dropped-file sweep (last $RecentDays days)"
    $binExt    = @('.exe', '.scr', '.com', '.pif', '.msi', '.cpl', '.xll', '.appx', '.msix', '.appinstaller')
    $scriptExt = @('.ps1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.hta', '.bat', '.cmd')
    $contExt   = @('.iso', '.img', '.vhd', '.vhdx', '.lnk', '.one', '.chm', '.svg', '.html', '.htm')
    $archExt   = @('.zip', '.7z', '.rar', '.tar', '.gz', '.cab')
    $hiveRx    = '(?i)^(sam|system|security|ntds\.dit)(\.(save|bak|hiv|hive|dmp))?$'
    $allExt    = @($binExt + $scriptExt + $contExt + $archExt + @('.dll', '.dmp'))
    $lureExt   = @('.iso', '.img', '.vhd', '.vhdx', '.lnk', '.one', '.chm')
    $imageExt  = @('.iso', '.img', '.vhd', '.vhdx', '.one', '.chm')
    $downloads = Join-Path $env:USERPROFILE 'Downloads'
    $outlookCache = "$env:LOCALAPPDATA\Microsoft\Windows\INetCache\Content.Outlook"
    $targets = @(
        @{ Path = $env:TEMP;              Depth = 6; Kind = 'temp' },
        @{ Path = "$env:SystemRoot\Temp"; Depth = 4; Kind = 'temp' },
        @{ Path = $env:PUBLIC;            Depth = 4; Kind = 'public' },
        @{ Path = $downloads;             Depth = 2; Kind = 'downloads' },
        @{ Path = $outlookCache;          Depth = 2; Kind = 'outlook' },
        @{ Path = $env:APPDATA;           Depth = 2; Kind = 'appdata' },
        @{ Path = $env:LOCALAPPDATA;      Depth = 2; Kind = 'localappdata' },
        @{ Path = $env:ProgramData;       Depth = 2; Kind = 'programdata' }
    )
    $skipRx = '(?i)\\(node_modules|\.vscode|site-packages|\.git|WindowsApps|Microsoft\\Windows Defender|Packages|Package Cache|Microsoft\\Edge|Google\\Chrome|Mozilla)\\'
    $doubleExtRx = '(?i)\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|zip|rar|mp4|mp3|csv)\s*\.(exe|scr|com|pif|js|jse|vbs|vbe|hta|bat|cmd|wsf|lnk)$'
    $fileRows = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $count = 0; $capped = $false
    foreach ($t in $targets) {
        if ($capped) { break }
        if (-not $t.Path -or -not (Test-Path -LiteralPath $t.Path)) { continue }
        $kind = $t.Kind
        $files = @(Get-ChildItem -LiteralPath $t.Path -Recurse -Depth $t.Depth -File -Force | Where-Object {
            ($_.LastWriteTime -ge $cutoff -or $_.CreationTime -ge $cutoff) -and $_.FullName -notmatch $skipRx -and
            ($allExt -contains $_.Extension.ToLower() -or $_.Name -match $hiveRx) })
        foreach ($f in $files) {
            if (-not $seen.Add($f.FullName)) { continue }
            $count++; if ($count -gt $MaxFiles) { $capped = $true; break }
            $ext = $f.Extension.ToLower()
            $topLevelDownload = ($kind -eq 'downloads' -and $f.DirectoryName -ieq $downloads)

            # Credential dumps / hive copies
            if ($f.Name -match $hiveRx -or ($ext -eq '.dmp' -and $f.Name -match '(?i)lsass')) {
                Flag 'High' $T_CA 'T1003.001/.002 Credential dump file' $f.FullName "Looks like a dumped password database ($($f.Name), $([math]::Round($f.Length/1MB,1)) MB)." 'Treat all passwords used on this PC as stolen. Delete after a professional has seen it if needed.'
                continue
            }
            if ($ext -eq '.dmp') { continue }
            if ($f.Name -match '(?i)(bloodhound|sharphound|azurehound).*\.(zip|json)$') {
                Flag 'High' $T_DI 'T1087 / T1482 AD recon output' $f.FullName 'BloodHound/SharpHound collection output.' 'Someone mapped your directory. Treat as compromise unless you ran it.'
                continue
            }
            # Staged archives (collection before exfiltration)
            if ($archExt -contains $ext) {
                if ($kind -in 'temp', 'public', 'programdata', 'appdata' -and $f.Length -ge 10MB) {
                    Flag 'Medium' $T_CO 'T1074.001 / T1560.001 Staged archive' $f.FullName "$([math]::Round($f.Length/1MB)) MB archive created $($f.CreationTime) in a staging-type folder." 'Attackers zip data before stealing it. Check what is inside (without running anything).'
                }
                continue
            }
            # Phishing containers
            if ($contExt -contains $ext) {
                $flagIt = $false
                if ($kind -eq 'downloads') { $flagIt = ($lureExt -contains $ext) }
                elseif ($kind -eq 'outlook') { $flagIt = $true }
                elseif ($kind -in @('temp', 'public')) { $flagIt = ($imageExt -contains $ext) }
                if ($flagIt) {
                    $sev = 'Medium'; if ($ext -eq '.lnk' -or $kind -eq 'outlook') { $sev = 'High' }
                    $target = ''
                    if ($ext -eq '.lnk' -and $shell) { $l = $shell.CreateShortcut($f.FullName); $target = " -> $($l.TargetPath) $($l.Arguments)" }
                    Flag $sev $T_IA 'T1566.001 / T1553.005 Phishing container' $f.FullName "$ext file received $($f.CreationTime)$(Get-ShortText $target 200). Disk images and shortcuts are used to dodge Mark-of-the-Web." 'Do not open it. If you already did, check this report for new autoruns/processes created right after that time.'
                }
                continue
            }
            # Executables, DLLs, scripts
            if ($kind -eq 'downloads' -and $scriptExt -contains $ext -and -not $topLevelDownload) { continue }
            if ($kind -eq 'localappdata' -and $ext -in '.js', '.bat', '.cmd', '.dll') { continue }
            if ($kind -in 'downloads', 'outlook', 'programdata' -and $ext -eq '.dll') { continue }
            $sig = Get-Sig $f.FullName
            $isDouble = $f.Name -match $doubleExtRx
            if ($sig.Status -eq 'Valid' -and -not $isDouble) { continue }
            $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
            $zone = @(Get-Content -LiteralPath $f.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue)
            $from = (($zone | Where-Object { $_ -like 'HostUrl=*' } | Select-Object -First 1) -replace '^HostUrl=', '')
            $fileRows.Add([pscustomobject]@{ File = $f.FullName; SizeKB = [math]::Round($f.Length / 1KB); Created = $f.CreationTime; Signature = $sig.Status; SHA256 = $hash; DownloadedFrom = $from })
            $sev = 'Medium'; $why = "unsigned ($($sig.Status))"; $tac = $T_EX; $tech = 'T1204.002 User execution'
            if ($kind -eq 'outlook') { $sev = 'High'; $tac = $T_IA; $tech = 'T1566.001 Email attachment'; $why += '; opened from an Outlook attachment' }
            if ($isDouble) { $sev = 'High'; $why += '; DOUBLE EXTENSION (e.g. invoice.pdf.exe)'; $tech = 'T1036.007 Double extension' }
            if ($AutorunPaths.Contains($f.FullName)) { $sev = 'High'; $why += '; set to auto-start' }
            if ($FlaggedPaths.Contains($f.FullName)) { $sev = 'High'; $why += '; flagged elsewhere in this report' }
            if ($f.Attributes -band [IO.FileAttributes]::Hidden) { $why += '; hidden'; if ($sev -eq 'Medium') { $sev = 'High' } ; $tech = 'T1564.001 Hidden file' }
            if ($sev -eq 'Medium' -and $topLevelDownload -and $binExt -contains $ext) { $sev = 'Low' }
            $detail = "$why; created $($f.CreationTime); SHA256 $hash"
            if ($from) { $detail += "; downloaded from $from" }
            Flag $sev $tac $tech $f.FullName $detail 'Search the SHA256 on virustotal.com (a hash search uploads nothing). Delete if unknown and never run.'
        }
    }
    if ($capped) { Flag 'Info' $T_EX 'Scan cap' 'File sweep capped' "Stopped after $MaxFiles files. Re-run with -MaxFiles 20000 for a full sweep." '' }
    Inv $T_EX "Unsigned executables/scripts created in the last $RecentDays days" $fileRows

    # Mounted disk images right now
    foreach ($img in @(Get-CimInstance -Namespace root\Microsoft\Windows\Storage -ClassName MSFT_DiskImage | Where-Object { $_.Attached })) {
        Flag 'Medium' $T_IA 'T1553.005 Mounted disk image' $img.ImagePath 'An ISO/VHD is mounted right now.' 'Eject it unless you mounted it deliberately (installer media, VMs).'
    }
}

# =====================================================================  Office macro / trust settings (Initial Access)
Step 'Initial access: Office macro and trust settings'
foreach ($ver in @(Get-ChildItem 'HKCU:\Software\Microsoft\Office' | Where-Object { $_.PSChildName -match '^\d+\.\d+$' })) {
    foreach ($app in 'Word', 'Excel', 'PowerPoint', 'Outlook', 'Access', 'Publisher', 'Visio') {
        $sec = "$($ver.PSPath)\$app\Security"
        $vba = Get-RegValue $sec 'VBAWarnings'
        if ($vba -eq 1) { Flag 'High' $T_IA 'T1566.001 / T1204.002 Macros fully enabled' "$app $($ver.PSChildName)" 'All macros run without asking.' "File > Options > Trust Center > Macro Settings > 'Disable all macros with notification' (or without)." }
        $blk = Get-RegValue $sec 'blockcontentexecutionfrominternet'
        if ($blk -eq 0) { Flag 'Medium' $T_IA 'T1566.001 Internet macros allowed' "$app $($ver.PSChildName)" 'Macros in files downloaded from the internet are NOT blocked.' 'Remove this value so Office blocks internet macros.' }
        foreach ($loc in @(Get-ChildItem "$sec\Trusted Locations")) {
            $lp = Get-RegValue $loc.PSPath 'Path'
            if ($lp -and $lp -match '(?i)(Downloads|\\Temp|Desktop|Users\\Public|^\\\\)') {
                Flag 'Medium' $T_IA 'T1137 Risky Office trusted location' "$app : $lp" 'Files in this folder run macros with no prompt.' 'Remove the trusted location (Trust Center > Trusted Locations).'
            }
        }
    }
}

# =====================================================================  EVENT LOGS (multi-tactic)
if (-not $SkipEventLogs) {
    Step 'Event logs: logons, accounts, new services, tasks, PowerShell, BITS'
    $evtNote = $isAdmin
    $fails = Get-Evt 'Security' @(4625) 3000
    if ($fails.Count -gt 0) {
        $byIp = $fails | ForEach-Object { $d = Get-EvtData $_; [pscustomobject]@{ Ip = $d['IpAddress']; User = $d['TargetUserName']; Type = $d['LogonType'] } } | Group-Object Ip | Sort-Object Count -Descending
        foreach ($g in @($byIp | Select-Object -First 10)) {
            if ($g.Count -lt 10) { continue }
            $ip = $g.Name; if (-not $ip -or $ip -eq '-') { $ip = 'local/unknown' }
            $sev = 'Medium'; if ($ip -notmatch '^(127\.|::1|local|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80)') { $sev = 'High' }
            $users = ($g.Group | Select-Object -ExpandProperty User -Unique | Select-Object -First 5) -join ', '
            Flag $sev $T_CA 'T1110 Brute force' "$($g.Count) failed logons from $ip" "Accounts tried: $users" 'If from the internet: you have RDP/SMB exposed. Close the port forward on your router now and use strong unique passwords.'
        }
    }
    $logonRows = [System.Collections.Generic.List[object]]::new()
    foreach ($e in (Get-Evt 'Security' @(4624) 3000)) {
        $d = Get-EvtData $e
        if ($d['LogonType'] -notin '3', '10') { continue }
        $ip = $d['IpAddress']
        if (-not $ip -or $ip -in '-', '::1', '127.0.0.1') { continue }
        $logonRows.Add([pscustomobject]@{ Time = $e.TimeCreated; Type = $d['LogonType']; User = "$($d['TargetDomainName'])\$($d['TargetUserName'])"; From = $ip; Workstation = $d['WorkstationName'] })
    }
    Inv $T_LM 'Inbound network/RDP logons' $logonRows
    foreach ($g in @($logonRows | Where-Object { $_.Type -eq '10' } | Group-Object From)) {
        Flag 'High' $T_LM 'T1021.001 RDP logon' "RDP from $($g.Name)" "$($g.Count) Remote Desktop logon(s), last $(($g.Group | Sort-Object Time -Descending | Select-Object -First 1).Time), user(s): $(($g.Group.User | Select-Object -Unique) -join ', ')" 'If that was not you, someone has been controlling this PC. Disconnect, change passwords from a clean device.'
    }
    foreach ($e in (Get-Evt 'Security' @(4720, 4732, 4728, 4738) 200)) {
        $d = Get-EvtData $e
        if ($e.Id -eq 4720) { Flag 'Medium' $T_PE 'T1136.001 Account created' $d['TargetUserName'] "Created $($e.TimeCreated) by $($d['SubjectUserName'])" 'Confirm you created this account.' }
        elseif ($e.Id -in 4732, 4728 -and $d['TargetUserName'] -match '(?i)(Administrators|Remote Desktop Users|Remote Management Users|Backup Operators)') {
            $member = $d['MemberName']; if (-not $member -or $member -eq '-') { try { $member = (New-Object Security.Principal.SecurityIdentifier($d['MemberSid'])).Translate([Security.Principal.NTAccount]).Value } catch { $member = $d['MemberSid'] } }
            Flag 'Medium' $T_PE 'T1098 Account added to privileged group' "$member -> $($d['TargetUserName'])" "$($e.TimeCreated) by $($d['SubjectUserName'])" 'Confirm this change was yours.'
        }
    }
    $newSvcRows = [System.Collections.Generic.List[object]]::new()
    foreach ($e in (Get-Evt 'System' @(7045) 300)) {
        $d = Get-EvtData $e
        $img = $d['ImagePath']
        $newSvcRows.Add([pscustomobject]@{ Time = $e.TimeCreated; Service = $d['ServiceName']; Image = Hide-Secrets $img; Account = $d['AccountName'] })
        $a = Test-Entry $img
        if ($img -match '(?i)(%comspec%|cmd(\.exe)?\s+/c|\\\\127\.0\.0\.1\\|\\ADMIN\$\\)' -or $d['ServiceName'] -match '(?i)^(psexesvc|paexec|btobto|remcom)') {
            Flag 'High' $T_LM 'T1569.002 Service execution (PsExec-style)' $d['ServiceName'] "$($e.TimeCreated): $(Get-ShortText $img 300)" 'Remote-execution pattern used by attackers moving between machines.'
        } elseif ($a.Severity -in 'High', 'Medium') {
            Flag $a.Severity $T_PE 'T1543.003 New service installed' $d['ServiceName'] "$($e.TimeCreated): $(Get-ShortText $img 300) | $($a.Reasons)" 'Investigate this service.'
        }
    }
    Inv $T_PE 'Services installed recently (event 7045)' $newSvcRows
    $newTaskRows = [System.Collections.Generic.List[object]]::new()
    foreach ($e in (Get-Evt 'Microsoft-Windows-TaskScheduler/Operational' @(106) 300)) {
        $d = Get-EvtData $e
        $newTaskRows.Add([pscustomobject]@{ Time = $e.TimeCreated; Task = $d['TaskName']; By = $d['UserContext'] })
        if ($d['TaskName'] -notlike '\Microsoft\*') { Flag 'Low' $T_PE 'T1053.005 Task registered' $d['TaskName'] "Registered $($e.TimeCreated) by $($d['UserContext'])" 'New tasks right after opening a file/download are a red flag. Cross-check with the scheduled task list.' }
    }
    Inv $T_PE 'Tasks registered recently (event 106)' $newTaskRows
    # A long script is logged in several parts (MessageNumber/MessageTotal) that arrive in any order: rebuild each
    # script from all its parts before judging it, so a later part without the CDXML marker isn't flagged alone
    $sbParts = [ordered]@{}; $cdxmlSb = 0
    foreach ($e in (Get-Evt 'Microsoft-Windows-PowerShell/Operational' @(4104) 1000 3)) {
        $d = Get-EvtData $e
        $id = if ($d['ScriptBlockId']) { $d['ScriptBlockId'] } else { [string]$e.RecordId }
        if (-not $sbParts.Contains($id)) { $sbParts[$id] = [System.Collections.Generic.List[object]]::new() }
        $sbParts[$id].Add([pscustomobject]@{ N = [int]$d['MessageNumber']; Text = $d['ScriptBlockText']; Time = $e.TimeCreated })
    }
    foreach ($parts in $sbParts.Values) {  # one finding per script, not per logged part
        $sorted = @($parts | Sort-Object N -Unique)
        $text = -join @($sorted | ForEach-Object { $_.Text })
        # shortcut: text match is spoofable, so these are summarised below rather than dropped
        if ($text -match '__cmdletization_|PowerShell\.Cmdletization') { $cdxmlSb++; continue }
        Flag 'High' $T_EX 'T1059.001 Suspicious PowerShell (Windows-flagged)' "Script block $($sorted[0].Time)" (Get-ShortText $text 350) 'Windows itself marked this script as suspicious. Identify where it came from (Path field in Event Viewer).'
    }
    if ($cdxmlSb) { Flag 'Low' $T_EX 'T1059.001 Suspicious PowerShell (Windows-flagged)' "$cdxmlSb CDXML module wrapper(s)" 'PowerShell auto-generates these when built-in Net*/Defender cmdlets load (this scan does too). Usually benign.' 'Only investigate if they appear at times nobody was running PowerShell tools.' }
    foreach ($e in (Get-Evt 'Microsoft-Windows-Bits-Client/Operational' @(59) 300)) {
        $d = Get-EvtData $e
        $url = $d['url']
        if ($url -and $url -notmatch '(?i)(microsoft|windowsupdate|windows\.com|msedge|office|bing|live\.com|google|gvt1|mozilla|adobe|nvidia|intel|amd|dell|hp\.com|lenovo|steam|epicgames)') {
            Flag 'Low' $T_C2 'T1197 BITS download' (Get-ShortText $url 150) "BITS job '$($d['name'])' at $($e.TimeCreated)" 'Usually updaters. Investigate unknown hosts.'
        }
    }
    if (-not $isAdmin) { Flag 'Info' $T_LM 'Event logs' 'Security log not read' 'Logon, account and log-clearing checks need admin.' 'Re-run elevated.' }
}

# Defender detection history (multi-tactic)
$statusMap = @{ 0='Unknown'; 1='Detected'; 2='Cleaned'; 3='Quarantined'; 4='Removed'; 5='Allowed'; 6='Blocked'; 102='QuarantineFailed'; 103='RemoveFailed'; 104='AllowFailed'; 105='Abandoned'; 107='BlockedFailed' }
$threatNames = @{}
foreach ($th in @(Get-MpThreat)) { $threatNames[[string]$th.ThreatID] = $th.ThreatName }
$detRows = [System.Collections.Generic.List[object]]::new()
foreach ($d in @(Get-MpThreatDetection | Sort-Object InitialDetectionTime -Descending | Select-Object -First 50)) {
    $st = [int]$d.ThreatStatusID; $name = $threatNames[[string]$d.ThreatID]
    $res = Get-ShortText (($d.Resources) -join '; ') 300
    $detRows.Add([pscustomobject]@{ When = $d.InitialDetectionTime; Threat = $name; Status = $statusMap[$st]; Resources = $res })
    $sev = 'Info'
    if ($st -in 1, 5, 102, 103, 105, 107) { $sev = 'High' } elseif ($d.InitialDetectionTime -ge $cutoff) { $sev = 'Medium' }
    $tac = $T_EX
    if ($name -match '(?i)(PWS|Stealer|Redline|Lumma|Vidar|Raccoon|Stealc|Infostealer)') { $tac = $T_CA; if ($sev -eq 'Medium') { $sev = 'High' } }
    elseif ($name -match '(?i)(Backdoor|RAT|Remcos|AsyncRAT|NjRat|QuasarRAT|CobaltStrike|Meterpreter)') { $tac = $T_C2; if ($sev -eq 'Medium') { $sev = 'High' } }
    elseif ($name -match '(?i)(Ransom)') { $tac = $T_IM; if ($sev -eq 'Medium') { $sev = 'High' } }
    elseif ($name -match '(?i)(CoinMiner|Miner)') { $tac = $T_IM }
    elseif ($name -match '(?i)(Phish|Exploit|Downloader|Dropper)') { $tac = $T_IA }
    Flag $sev $tac 'Defender detection' $name "Detected $($d.InitialDetectionTime); status $($statusMap[$st]); $res" 'If it is a stealer/backdoor, rotate passwords and sessions from a clean device even though it was removed - the theft happens in seconds.'
}
Inv $T_DE 'Defender detection history' $detRows

# =====================================================================  INSTALLED APPS: versions, settings, hardening guide
Step 'Installed apps: versions, risky settings, updates and hardening guide'
$AppChecks = [System.Collections.Generic.List[object]]::new()
$AppGuides = [ordered]@{}
$AppFound  = [System.Collections.Generic.List[object]]::new()
$WingetRows = [System.Collections.Generic.List[object]]::new()

function AppCheck([string]$App, [string]$Setting, [string]$Status, [string]$Current, [string]$Fix) {
    if ($Status -notin 'Pass', 'Fail', 'Warn', 'Unknown') { $Status = 'Unknown' }
    $AppChecks.Add([pscustomobject]@{ App = $App; Setting = $Setting; Status = $Status; Current = (Hide-Secrets $Current); Fix = $Fix })
}
function ConvertTo-Ver([string]$s) {
    if (-not $s) { return $null }
    $m = [regex]::Match($s, '\d+(\.\d+){0,3}')
    if (-not $m.Success) { return $null }
    $v = $m.Value
    if ($v -notmatch '\.') { $v += '.0' }
    try { return [version]$v } catch { return $null }
}
function Test-MinVersion([string]$App, $Entries, [string]$Min, [string]$Why, [string]$Sev = 'High') {
    foreach ($e in @($Entries)) {
        $v = ConvertTo-Ver $e.Version
        if (-not $v) { AppCheck $App 'Version' 'Unknown' "$($e.Version)" "Make sure it is $Min or later. $Why"; continue }
        if ($v -lt [version]$Min) {
            AppCheck $App 'Version' 'Fail' "$($e.Version)" "Update to $Min or later. $Why"
            Flag $Sev $T_IA 'T1203 Vulnerable client software' "$App $($e.Version)" "Older than $Min. $Why" "Update $App now from the vendor site or with winget."
        } else { AppCheck $App 'Version' 'Pass' "$($e.Version)" "At or above $Min." }
    }
}
function Get-TextFile([string]$Path) {
    if ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf)) { return [string](Get-Content -LiteralPath $Path -Raw) }
    return $null
}
function Get-DisabledSvc([string]$Rx) { return @($services | Where-Object { $_.Name -match $Rx -and $_.StartMode -eq 'Disabled' }) }
function Get-FxPref([string]$Raw, [string]$Name) {
    $m = [regex]::Match($Raw, 'user_pref\("' + [regex]::Escape($Name) + '",\s*([^)]+)\);')
    if ($m.Success) { return $m.Groups[1].Value.Trim().Trim('"') }
    return $null
}

function Test-ChromiumApp([string]$App, [string]$BrowserKey, [string]$UserData, [string]$PolicyVendor, [string]$UpdateSvcRx) {
    foreach ($prof in @(Get-ChildItem -LiteralPath $UserData -Directory -Force | Where-Object { $_.Name -match '^(Default|Profile \d+)$' })) {
        $raw = Get-TextFile (Join-Path $prof.FullName 'Preferences')
        if (-not $raw) { continue }
        $p = $prof.Name
        if ($raw -match '"safebrowsing"\s*:\s*\{[^{}]*"enabled"\s*:\s*false') {
            AppCheck $App "Safe Browsing ($p)" 'Fail' 'Off' 'Settings > Privacy and security > Security > Enhanced protection.'
            Flag 'Medium' $T_IA 'T1189 Browser protection off' "$App ($p)" 'Safe Browsing is turned off.' 'Turn on Enhanced protection.'
        } elseif ($raw -match '"safebrowsing"\s*:\s*\{[^{}]*"enhanced"\s*:\s*true') {
            AppCheck $App "Safe Browsing ($p)" 'Pass' 'Enhanced' ''
        } else { AppCheck $App "Safe Browsing ($p)" 'Warn' 'Standard' 'Switch to Enhanced protection (real-time URL and download checks).' }
        if ($BrowserKey -eq 'Edge') {
            if ($raw -match '"smartscreen"\s*:\s*\{[^{}]*"enabled"\s*:\s*false') { AppCheck $App "SmartScreen ($p)" 'Fail' 'Off' 'Settings > Privacy, search, and services > Security > Microsoft Defender SmartScreen: On.' }
            if ($raw -match '"smartscreen"\s*:\s*\{[^{}]*"pua_protection_enabled"\s*:\s*true') { AppCheck $App "Block unwanted apps ($p)" 'Pass' 'On' '' }
            else { AppCheck $App "Block unwanted apps ($p)" 'Warn' 'Off/unknown' 'Turn on "Block potentially unwanted apps".' }
        }
        if ($raw -match '"credentials_enable_service"\s*:\s*false') { AppCheck $App "Password saving ($p)" 'Pass' 'Off' '' }
        else { AppCheck $App "Password saving ($p)" 'Warn' 'Browser offers to save passwords' 'Use a dedicated password manager, turn off "Offer to save passwords" and delete saved ones. Browser stores are the #1 infostealer target.' }
        if ($raw -notmatch '"prompt_for_download"\s*:\s*true') { AppCheck $App "Ask where to save downloads ($p)" 'Warn' 'Downloads save automatically' 'Turn on "Ask where to save each file" so drive-by downloads need a deliberate click.' }
    }
    if ($PolicyVendor) {
        foreach ($hive in 'HKLM:', 'HKCU:') {
            $pk = "$hive\SOFTWARE\Policies\$PolicyVendor"
            if ((Get-RegValue $pk 'SafeBrowsingProtectionLevel') -eq 0) { AppCheck $App 'Safe Browsing policy' 'Fail' "$pk SafeBrowsingProtectionLevel=0" 'Delete this policy unless your employer set it.' }
            if ((Get-RegValue $pk 'SmartScreenEnabled') -eq 0) { AppCheck $App 'SmartScreen policy' 'Fail' "$pk SmartScreenEnabled=0" 'Delete this policy unless your employer set it.' }
            if ((Get-RegValue $pk 'DeveloperToolsAvailability') -eq 1) { AppCheck $App 'DevTools policy' 'Warn' 'Explicitly allowed' 'Fine for developers.' }
        }
    }
    $dis = Get-DisabledSvc $UpdateSvcRx
    if ($dis.Count -gt 0) {
        AppCheck $App 'Auto-update service' 'Fail' "$(($dis | ForEach-Object { $_.Name }) -join ', ') disabled" 'Set the update service back to Automatic (Delayed Start). Browsers patch actively exploited zero-days several times a year.'
        Flag 'High' $T_DE 'T1562.001 Browser updates disabled' $App 'Browser auto-update service is disabled.' 'Re-enable it.'
    } else { AppCheck $App 'Auto-update service' 'Pass' 'Not disabled' '' }
    $n = @($extRows | Where-Object { $_.Browser -eq $BrowserKey }).Count
    $st = 'Pass'; if ($n -gt 15) { $st = 'Warn' }
    AppCheck $App 'Extensions installed' $st "$n" 'Remove any extension you do not use weekly; every extension can read the pages it has access to.'
}

$AppKB = @(
    @{ Name = 'Windows'; Cat = 'Operating system'; Detect = { $true }
       Guide = @('Stay on a supported release: Settings > Windows Update > install the latest feature update and turn on "Get the latest updates as soon as they are available".',
                 'Windows 10: enrol in Extended Security Updates (Settings > Windows Update) or move to Windows 11.',
                 'Windows Security > App & browser control: turn on every Reputation-based protection option (and Smart App Control on a clean install).',
                 'Use a Standard account every day and keep a separate admin account for installs.',
                 'Turn on Device encryption/BitLocker and Find my device; keep the recovery key offline.',
                 'Settings > Apps > Startup: switch off anything you do not need starting with Windows.')
       Check = {
           $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
           $build = [int](Get-RegValue $cv 'CurrentBuildNumber'); $disp = Get-RegValue $cv 'DisplayVersion'; $ed = [string](Get-RegValue $cv 'EditionID')
           $ent = $ed -match '(?i)(Enterprise|Education)'
           $cur = "build $build ($disp), $ed"
           if ($build -lt 22000) {
               AppCheck 'Windows' 'Supported release' 'Warn' $cur 'Windows 10 support ended Oct 2025. It is only patched if enrolled in Extended Security Updates. Check Settings > Windows Update, and plan the move to Windows 11.'
               Flag 'Medium' $T_IA 'T1203 OS out of mainstream support' 'Windows 10' "$cur - only safe with ESU enrolment." 'Confirm ESU is active or upgrade to Windows 11.'
           } elseif ($build -lt 26100 -or ($build -lt 26200 -and -not $ent)) {
               AppCheck 'Windows' 'Supported release' 'Fail' $cur 'This Windows 11 release no longer receives security updates. Install the latest feature update (25H2/26H2).'
               Flag 'High' $T_IA 'T1203 Unsupported OS release' 'Windows' "$cur no longer receives security fixes." 'Settings > Windows Update > install the latest feature update.'
           } else { AppCheck 'Windows' 'Supported release' 'Pass' $cur '' }
       } }

    @{ Name = 'Google Chrome'; Cat = 'Browser'; Rx = '^Google Chrome$'
       Guide = @('Settings > Privacy and security > Security: Enhanced protection.',
                 'Settings > Autofill: turn off "Offer to save passwords" and payment-method saving; use a dedicated password manager.',
                 'Settings > Downloads: turn on "Ask where to save each file".',
                 'chrome://extensions: remove anything you do not use; never allow extensions in Incognito.',
                 'Site settings: block notifications and pop-ups by default (most "your PC is infected" scams start as notifications).',
                 'Privacy and security > Use secure DNS (Cloudflare or Quad9).',
                 'Use a separate browser profile for banking/cloud admin consoles, with no extensions.',
                 'Run Safety Check (chrome://settings/safetyCheck) monthly.')
       Check = { Test-ChromiumApp 'Google Chrome' 'Chrome' "$env:LOCALAPPDATA\Google\Chrome\User Data" 'Google\Chrome' '(?i)^(gupdate|gupdatem|GoogleUpdater)' } }

    @{ Name = 'Microsoft Edge'; Cat = 'Browser'; Rx = '^Microsoft Edge$'
       Guide = @('Settings > Privacy, search, and services > Security: Microsoft Defender SmartScreen On, Block potentially unwanted apps On, Typosquatting checker On.',
                 'Enhance your security on the web: Strict (or Balanced).',
                 'Settings > Passwords: turn off "Offer to save passwords" if you use a password manager.',
                 'Downloads: turn on "Ask me what to do with each download".',
                 'edge://extensions: remove unused extensions; avoid "free VPN" and "PDF converter" extensions.',
                 'Block notifications by default; review allowed sites.',
                 'Use secure DNS.')
       Check = { Test-ChromiumApp 'Microsoft Edge' 'Edge' "$env:LOCALAPPDATA\Microsoft\Edge\User Data" 'Microsoft\Edge' '(?i)^(edgeupdate|edgeupdatem|MicrosoftEdgeElevationService)$' } }

    @{ Name = 'Brave'; Cat = 'Browser'; Rx = '^Brave'
       Guide = @('Settings > Privacy and security > Security: Safe Browsing Standard or Enhanced.',
                 'Keep Shields on (aggressive trackers & ads blocking).',
                 'Turn off built-in password saving if you use a password manager; disable crypto wallet if unused.',
                 'Review brave://extensions; keep the update service enabled.')
       Check = { Test-ChromiumApp 'Brave' 'Brave' "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data" 'BraveSoftware\Brave' '(?i)^(brave|bravem|BraveElevationService)' } }

    @{ Name = 'Mozilla Firefox'; Cat = 'Browser'; Rx = '^Mozilla Firefox'
       Guide = @('Settings > Privacy & Security: HTTPS-Only Mode in all windows.',
                 'Keep "Block dangerous and deceptive content" and "Block dangerous downloads" ticked.',
                 'If you let Firefox save logins, set a Primary Password; better, use a dedicated password manager and untick "Ask to save passwords".',
                 'Enhanced Tracking Protection: Strict.',
                 'about:addons: remove unused add-ons; never turn off add-on signature checks.',
                 'Keep automatic updates on (Settings > General > Firefox Updates).')
       Check = {
           foreach ($prof in @(Get-ChildItem -LiteralPath "$env:APPDATA\Mozilla\Firefox\Profiles" -Directory -Force)) {
               $raw = Get-TextFile (Join-Path $prof.FullName 'prefs.js')
               if (-not $raw) { continue }
               $p = $prof.Name
               foreach ($k in 'browser.safebrowsing.malware.enabled', 'browser.safebrowsing.phishing.enabled', 'browser.safebrowsing.downloads.enabled') {
                   if ((Get-FxPref $raw $k) -eq 'false') { AppCheck 'Mozilla Firefox' "$k ($p)" 'Fail' 'false' 'Tick "Block dangerous and deceptive content" in Privacy & Security.' }
               }
               if ((Get-FxPref $raw 'xpinstall.signatures.required') -eq 'false') {
                   AppCheck 'Mozilla Firefox' "Add-on signatures ($p)" 'Fail' 'not required' 'Remove xpinstall.signatures.required=false; unsigned add-ons can be anything.'
                   Flag 'Medium' $T_DE 'T1176 Add-on signing disabled' "Firefox ($p)" 'Firefox accepts unsigned add-ons.' 'Re-enable signature checks in about:config.'
               }
               $st = 'Warn'; if ((Get-FxPref $raw 'dom.security.https_only_mode') -eq 'true') { $st = 'Pass' }
               AppCheck 'Mozilla Firefox' "HTTPS-Only mode ($p)" $st '' 'Settings > Privacy & Security > HTTPS-Only Mode > all windows.'
               $st = 'Warn'; if ((Get-FxPref $raw 'signon.rememberSignons') -eq 'false') { $st = 'Pass' }
               AppCheck 'Mozilla Firefox' "Password saving ($p)" $st '' 'Untick "Ask to save passwords" or set a Primary Password.'
           }
       } }

    @{ Name = 'Microsoft Office / 365'; Cat = 'Productivity'; Rx = '(?i)^(Microsoft (Office|365)|Microsoft Word|Microsoft Excel)'
       Guide = @('Use Microsoft 365 Apps or Office 2024: Office 2016, 2019 and 2021 no longer receive security fixes.',
                 'File > Options > Trust Center > Macro Settings: "Disable VBA macros except digitally signed macros" (or without notification). Never click "Enable Content" on emailed or downloaded files.',
                 'Trust Center > Protected View: keep all three boxes ticked.',
                 'Trust Center > Trusted Locations: do not add Downloads, Desktop or network shares.',
                 'Outlook: do not download pictures automatically; preview unknown attachments instead of opening; report phishing.',
                 'File > Account > Update Options > Enable Updates.')
       Check = {
           param($entries)
           foreach ($e in @($entries)) {
               if ($e.Name -match '(?i)\b(2007|2010|2013|2016|2019|2021)\b' -and $e.Name -notmatch '365') {
                   AppCheck 'Microsoft Office' 'Supported version' 'Fail' $e.Name 'This Office version no longer gets security updates. Move to Microsoft 365 or Office 2024.'
                   Flag 'High' $T_IA 'T1203 Unsupported Office' $e.Name 'Out-of-support Office is a top target for malicious documents.' 'Upgrade Office.'
               }
           }
           $c2r = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' 'UpdatesEnabled'
           if ("$c2r" -ieq 'False') { AppCheck 'Microsoft Office' 'Automatic updates' 'Fail' 'Disabled' 'File > Account > Update Options > Enable Updates.' }
           elseif ($c2r) { AppCheck 'Microsoft Office' 'Automatic updates' 'Pass' "$c2r" '' }
           foreach ($ver in @(Get-ChildItem 'HKCU:\Software\Microsoft\Office' | Where-Object { $_.PSChildName -match '^\d+\.\d+$' })) {
               foreach ($app in 'Word', 'Excel', 'PowerPoint') {
                   if (-not (Test-Path "$($ver.PSPath)\$app")) { continue }
                   $vba = Get-RegValue "$($ver.PSPath)\$app\Security" 'VBAWarnings'
                   if ($vba -eq 1) { AppCheck "Office $app" 'Macros' 'Fail' 'Enable all macros' 'Trust Center > Macro Settings > Disable VBA macros except digitally signed.' }
                   elseif ($vba -in 3, 4) { AppCheck "Office $app" 'Macros' 'Pass' "VBAWarnings=$vba" '' }
                   else { AppCheck "Office $app" 'Macros' 'Warn' 'Disable with notification (users can click Enable)' 'Choose "Disable VBA macros except digitally signed macros".' }
                   $pv = "$($ver.PSPath)\$app\Security\ProtectedView"
                   $off = @('DisableInternetFilesInPV', 'DisableAttachementsInPV', 'DisableUnsafeLocationsInPV' | Where-Object { (Get-RegValue $pv $_) -eq 1 })
                   if ($off.Count -gt 0) { AppCheck "Office $app" 'Protected View' 'Fail' "Off for: $($off -join ', ')" 'Trust Center > Protected View: tick all three boxes.' }
                   else { AppCheck "Office $app" 'Protected View' 'Pass' 'On' '' }
               }
               $ol = "$($ver.PSPath)\Outlook\Security"
               $l1 = Get-RegValue $ol 'Level1Remove'
               if ($l1) { AppCheck 'Office Outlook' 'Blocked attachment types' 'Warn' "Unblocked: $l1" 'Remove Level1Remove so Outlook keeps blocking dangerous attachment types.' }
           }
       } }

    @{ Name = 'Adobe Acrobat / Reader'; Cat = 'PDF'; Rx = '(?i)^(Adobe Acrobat|Adobe Reader)'
       Guide = @('Edit > Preferences > JavaScript: untick "Enable Acrobat JavaScript" (most PDF exploits need it).',
                 'Preferences > Security (Enhanced): keep Protected Mode and Enhanced Security on.',
                 'Preferences > Trust Manager: untick "Allow opening of non-PDF file attachments with external applications".',
                 'Keep the Adobe update service enabled; the 2017 and 2020 tracks are out of support - use Acrobat (DC).',
                 'For PDFs from strangers, open them in the browser PDF viewer instead.')
       Check = {
           param($entries)
           foreach ($e in @($entries)) {
               if ($e.Name -match '(?i)\b(XI|X|2015|2017|2020)\b') {
                   AppCheck 'Adobe' 'Supported version' 'Fail' $e.Name 'This Acrobat/Reader track is out of support. Install Acrobat Reader (DC).'
                   Flag 'High' $T_IA 'T1203 Unsupported PDF reader' $e.Name 'Unpatched PDF readers are a classic malware entry point.' 'Install the current Acrobat Reader.'
               }
           }
           foreach ($prod in 'Acrobat Reader', 'Adobe Acrobat') {
               foreach ($track in 'DC', '2020', '2017') {
                   $base = "HKCU:\Software\Adobe\$prod\$track"
                   if (-not (Test-Path $base)) { continue }
                   $lock = "HKLM:\SOFTWARE\Policies\Adobe\$prod\$track\FeatureLockDown"
                   $js = Get-RegValue "$base\JSPrefs" 'bEnableJS'
                   if ((Get-RegValue $lock 'bDisableJavaScript') -eq 1 -or $js -eq 0) { AppCheck "$prod $track" 'JavaScript' 'Pass' 'Off' '' }
                   else { AppCheck "$prod $track" 'JavaScript' 'Warn' 'On' 'Edit > Preferences > JavaScript > untick Enable Acrobat JavaScript.' }
                   if ((Get-RegValue "$base\Privileged" 'bProtectedMode') -eq 0 -and (Get-RegValue $lock 'bProtectedMode') -ne 1) {
                       AppCheck "$prod $track" 'Protected Mode' 'Fail' 'Off' 'Preferences > Security (Enhanced) > Enable Protected Mode at startup.'
                   } else { AppCheck "$prod $track" 'Protected Mode' 'Pass' 'On/default' '' }
                   if ((Get-RegValue "$base\TrustManager" 'bEnhancedSecurityStandalone') -eq 0) { AppCheck "$prod $track" 'Enhanced Security' 'Fail' 'Off' 'Preferences > Security (Enhanced) > Enable Enhanced Security.' }
                   if ((Get-RegValue "$base\Originals" 'bAllowOpenFile') -eq 1) { AppCheck "$prod $track" 'Open non-PDF attachments' 'Fail' 'Allowed' 'Trust Manager > untick "Allow opening of non-PDF file attachments".' }
               }
           }
           if ((Get-DisabledSvc '^AdobeARMservice$').Count -gt 0) { AppCheck 'Adobe' 'Update service' 'Fail' 'AdobeARMservice disabled' 'Re-enable Adobe Acrobat Update Service.' }
       } }

    @{ Name = 'VS Code / Cursor / Windsurf'; Cat = 'Developer'; Rx = '(?i)^(Microsoft Visual Studio Code|Cursor|Windsurf|VSCodium)'
       Guide = @('Keep Workspace Trust on and open unfamiliar repos in Restricted Mode; tasks, debuggers and some extensions run code from the workspace.',
                 'Install extensions only from verified publishers and review the list regularly - malicious extensions stealing tokens and crypto wallets have been found on both the VS Code Marketplace and Open VSX.',
                 'Keep the editor and extensions updating automatically.',
                 'AI agents/MCP servers: do not auto-approve terminal commands or file writes in untrusted repos; review each MCP server before adding it.',
                 'Keep secrets out of the workspace (.env in .gitignore at minimum; better, a vault/1Password CLI/Azure Key Vault).',
                 'Protect the GitHub/Microsoft account used for Settings Sync with a passkey.')
       Check = {
           foreach ($flavor in @(@('VS Code', 'Code'), @('VS Code Insiders', 'Code - Insiders'), @('Cursor', 'Cursor'), @('Windsurf', 'Windsurf'), @('VSCodium', 'VSCodium'))) {
               $raw = Get-TextFile "$env:APPDATA\$($flavor[1])\User\settings.json"
               if ($null -eq $raw) { continue }
               $a = $flavor[0]
               if ($raw -match '"security\.workspace\.trust\.enabled"\s*:\s*false') {
                   AppCheck $a 'Workspace Trust' 'Fail' 'Disabled' 'Remove "security.workspace.trust.enabled": false - any repo you open can run code.'
                   Flag 'Medium' $T_EX 'T1204.002 Editor runs untrusted workspaces' $a 'Workspace Trust is disabled.' 'Re-enable Workspace Trust.'
               } else { AppCheck $a 'Workspace Trust' 'Pass' 'Enabled' '' }
               if ($raw -match '"security\.workspace\.trust\.untrustedFiles"\s*:\s*"open"') { AppCheck $a 'Untrusted files' 'Warn' 'Opened in trusted mode' 'Set security.workspace.trust.untrustedFiles to "prompt".' }
               if ($raw -match '"update\.mode"\s*:\s*"none"') { AppCheck $a 'Updates' 'Fail' 'update.mode = none' 'Turn updates back on.' }
               if ($raw -match '"extensions\.autoUpdate"\s*:\s*false') { AppCheck $a 'Extension updates' 'Warn' 'Off' 'Turn extension auto-update on so security fixes arrive.' }
               if ($raw -match '(?i)"chat\.tools\.autoApprove"\s*:\s*true|"(cursor|windsurf)\.[^"]*(yolo|autoRun|autoExecute)[^"]*"\s*:\s*true') {
                   AppCheck $a 'AI agent auto-approve' 'Warn' 'Auto-approve enabled' 'Require approval for terminal commands, especially in repos you did not write.'
               }
           }
           foreach ($ed in @(@('VS Code', "$env:USERPROFILE\.vscode\extensions"), @('Cursor', "$env:USERPROFILE\.cursor\extensions"), @('Windsurf', "$env:USERPROFILE\.windsurf\extensions"))) {
               if (-not (Test-Path -LiteralPath $ed[1])) { continue }
               $exts = @(Get-ChildItem -LiteralPath $ed[1] -Directory | Where-Object { $_.Name -match '^[\w-]+\.[\w.-]+-\d' })
               $st = 'Pass'; if ($exts.Count -gt 40) { $st = 'Warn' }
               AppCheck $ed[0] 'Extensions installed' $st "$($exts.Count)" 'Uninstall extensions you no longer use; check unfamiliar publishers.'
               $recent = @($exts | Where-Object { $_.CreationTime -ge $cutoff })
               if ($recent.Count -gt 0) { AppCheck $ed[0] "Extensions added in the last $RecentDays days" 'Warn' (($recent | ForEach-Object { $_.Name -replace '-\d[\w.-]*$', '' }) -join ', ') 'Confirm you installed each of these.' }
           }
       } }

    @{ Name = 'Git'; Cat = 'Developer'; Rx = '^Git( version|$)'
       Guide = @('Use Git Credential Manager (credential.helper=manager), never "store" (plain-text password file).',
                 'Keep Git for Windows current (git update-git-for-windows); several 2024-2025 bugs allowed code execution when cloning malicious repos.',
                 'Do not set safe.directory=*; add only specific paths you trust.',
                 'Be careful with git clone --recurse-submodules on repos you do not know.',
                 'Use SSH keys with a passphrase or fine-grained PATs with an expiry; sign commits (SSH signing works).')
       Check = {
           param($entries)
           Test-MinVersion 'Git' $entries '2.50.1' 'Earlier versions have known code-execution and credential-leak bugs.' 'Medium'
           $txt = "$(Get-TextFile "$env:USERPROFILE\.gitconfig")`n$(Get-TextFile "$env:ProgramFiles\Git\etc\gitconfig")"
           $helpers = @([regex]::Matches($txt, '(?im)^\s*helper\s*=\s*(.+)$') | ForEach-Object { $_.Groups[1].Value.Trim() })
           if ($helpers -match '(?i)^store') {
               AppCheck 'Git' 'Credential helper' 'Fail' ($helpers -join ', ') 'git config --global credential.helper manager, then delete ~/.git-credentials and revoke the tokens it contained.'
               Flag 'Medium' $T_CA 'T1552.001 Plain-text Git credentials' 'Git credential.helper=store' 'Git stores your passwords/tokens unencrypted.' 'Switch to Git Credential Manager and rotate the tokens.'
           } elseif ($helpers.Count -gt 0) { AppCheck 'Git' 'Credential helper' 'Pass' ($helpers -join ', ') '' }
           if (Test-Path -LiteralPath "$env:USERPROFILE\.git-credentials") { AppCheck 'Git' '.git-credentials file' 'Fail' 'Present (plain text)' 'Delete it after moving to Git Credential Manager; revoke tokens inside.' }
           if ($txt -match '(?im)^\s*directory\s*=\s*\*\s*$') { AppCheck 'Git' 'safe.directory' 'Warn' '*' 'Replace the wildcard with the specific folders you trust.' }
       } }

    @{ Name = 'Python'; Cat = 'Developer'; Rx = '(?i)^(Python \d|Anaconda|Miniconda)'
       Guide = @('Use a supported Python (3.11 or newer; 3.10 reached end of life in October 2026).',
                 'One virtual environment per project (venv or uv); never pip install as Administrator.',
                 'Lock and hash dependencies (uv lock / pip-tools --generate-hashes) and run pip-audit.',
                 'Avoid extra-index-url: mixing indexes enables dependency-confusion attacks. Point index-url at one trusted index.',
                 'Check package names carefully before installing (typosquats such as "requessts").',
                 'Clear notebook outputs and keep credentials out of notebooks and scripts.')
       Check = {
           param($entries)
           $seen = @{}
           foreach ($e in @($entries)) {
               if ($e.Name -match 'Python (\d+)\.(\d+)') {
                   $mm = "$($Matches[1]).$($Matches[2])"
                   if ($seen.ContainsKey($mm)) { continue }
                   $seen[$mm] = $true
                   $maj = [int]$Matches[1]; $min = [int]$Matches[2]
                   if ($maj -lt 3 -or ($maj -eq 3 -and $min -le 10)) {
                       AppCheck 'Python' "Python $mm" 'Fail' 'End of life' 'Uninstall it or upgrade to 3.12+. EOL interpreters get no security fixes.'
                       Flag 'Medium' $T_EX 'T1203 End-of-life runtime' "Python $mm" 'No longer receives security fixes.' 'Upgrade/uninstall.'
                   } else { AppCheck 'Python' "Python $mm" 'Pass' 'Supported' '' }
               }
           }
           foreach ($pi in @("$env:APPDATA\pip\pip.ini", "$env:ProgramData\pip\pip.ini", "$env:USERPROFILE\pip\pip.ini")) {
               $raw = Get-TextFile $pi
               if (-not $raw) { continue }
               if ($raw -match '(?im)^\s*extra-index-url') { AppCheck 'Python' "pip extra-index-url ($pi)" 'Warn' 'Set' 'Dependency-confusion risk: use a single index-url (or a proxy like Artifactory that controls precedence).' }
               if ($raw -match '(?im)^\s*index-url\s*=\s*http://') { AppCheck 'Python' "pip index over HTTP ($pi)" 'Fail' 'http://' 'Use https.' }
               if ($raw -match '(?im)^\s*trusted-host') { AppCheck 'Python' "pip trusted-host ($pi)" 'Warn' 'Set' 'Disables TLS checks for that host; remove unless required.' }
           }
       } }

    @{ Name = 'Node.js / npm'; Cat = 'Developer'; Rx = '^Node\.js'
       Guide = @('Use a supported Node LTS (22, 24 or 26). Odd-numbered and older versions are out of support.',
                 'npm runs install scripts from every dependency - that is how the 2025 Shai-Hulud worms spread. Run "npm config set ignore-scripts true" and allow scripts only for packages that need them, or use pnpm (scripts blocked by default).',
                 'Commit lockfiles, use "npm ci", and run "npm audit" regularly.',
                 'Use 2FA/passkeys on your npm account and granular tokens with an expiry; keep _authToken out of your global .npmrc.',
                 'Check package age and download counts before installing; watch for typosquats.')
       Check = {
           param($entries)
           foreach ($e in @($entries)) {
               $v = ConvertTo-Ver $e.Version
               if (-not $v) { continue }
               if ($v.Major -lt 22 -or $v.Major -in 23, 25) {
                   AppCheck 'Node.js' 'Supported version' 'Fail' "$($e.Version)" 'Upgrade to Node 24 or 26 LTS (nvm-windows / fnm make this painless).'
                   Flag 'Medium' $T_EX 'T1203 End-of-life runtime' "Node.js $($e.Version)" 'No longer receives security fixes.' 'Upgrade Node.'
               } else { AppCheck 'Node.js' 'Supported version' 'Pass' "$($e.Version)" '' }
           }
           $rc = Get-TextFile "$env:USERPROFILE\.npmrc"
           if ($rc -and $rc -match '(?im)^\s*ignore-scripts\s*=\s*true') { AppCheck 'npm' 'ignore-scripts' 'Pass' 'true' '' }
           else { AppCheck 'npm' 'ignore-scripts' 'Warn' 'Install scripts run automatically' 'npm config set ignore-scripts true' }
           if ($rc -and $rc -match '_authToken') { AppCheck 'npm' 'Auth token in .npmrc' 'Warn' 'Present (plain text)' 'Use short-lived granular tokens or npm login with 2FA; never commit .npmrc.' }
       } }

    @{ Name = 'Docker Desktop'; Cat = 'Developer'; Rx = '^Docker Desktop'
       Guide = @('Update to 4.44.3 or later: CVE-2025-9074 let any container reach the Docker Engine API and take over the Windows host.',
                 'Never enable "Expose daemon on tcp://localhost:2375 without TLS".',
                 'Use official/verified images, pin by digest and scan with Docker Scout.',
                 'Mount only project folders into containers, never whole drives.',
                 'Business plan: turn on Enhanced Container Isolation. Use a scoped PAT and 2FA for Docker Hub.',
                 'Turn off "Start Docker Desktop when you sign in" if you rarely use it.')
       Check = {
           param($entries)
           Test-MinVersion 'Docker Desktop' $entries '4.44.3' 'CVE-2025-9074: container-to-host escape.' 'High'
           foreach ($sf in @("$env:APPDATA\Docker\settings-store.json", "$env:APPDATA\Docker\settings.json")) {
               $raw = Get-TextFile $sf
               if (-not $raw) { continue }
               if ($raw -match '(?i)"exposeDockerAPIOnTCP2375"\s*:\s*true') {
                   AppCheck 'Docker Desktop' 'Daemon on TCP 2375' 'Fail' 'Exposed without TLS' 'Settings > General: untick "Expose daemon on tcp://localhost:2375 without TLS".'
                   Flag 'High' $T_PR 'T1610 / T1611 Docker API exposed' 'Docker Desktop' 'Anything on this PC can control Docker (and therefore the host) without authentication.' 'Turn the setting off.'
               } else { AppCheck 'Docker Desktop' 'Daemon on TCP 2375' 'Pass' 'Not exposed' '' }
               $st = 'Warn'; if ($raw -match '(?i)"enhancedContainerIsolation"\s*:\s*true') { $st = 'Pass' }
               AppCheck 'Docker Desktop' 'Enhanced Container Isolation' $st '' 'Available on Docker Business; otherwise be strict about which images you run.'
               break
           }
       } }

    @{ Name = 'WSL'; Cat = 'Developer'; Detect = { @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss').Count -gt 0 }
       Guide = @('Run "wsl --update" and keep each distro patched (sudo apt update && sudo apt upgrade).',
                 'Defender on Windows does not fully protect inside WSL: do not run unknown binaries there either.',
                 'Your WSL home holds SSH keys, cloud CLI tokens and .env files too - same hygiene as Windows.',
                 'With mirrored networking keep the Hyper-V firewall on (firewall=true in .wslconfig).',
                 'Remove distros you no longer use (wsl --unregister <name>).')
       Check = {
           $d = @(Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' | ForEach-Object { Get-RegValue $_.PSPath 'DistributionName' })
           AppCheck 'WSL' 'Distributions' 'Unknown' ($d -join ', ') 'Patch each one regularly.'
           $wc = Get-TextFile "$env:USERPROFILE\.wslconfig"
           if ($wc -and $wc -match '(?im)^\s*firewall\s*=\s*false') { AppCheck 'WSL' 'Hyper-V firewall' 'Warn' 'Disabled' 'Set firewall=true in .wslconfig.' }
       } }

    @{ Name = 'Java'; Cat = 'Runtime'; Rx = '(?i)^(Java\(TM\)|Java \d|Java SE Development Kit|Eclipse Temurin|Amazon Corretto|Azul Zulu|Microsoft Build of OpenJDK|OpenJDK)'
       Guide = @('Uninstall Java unless an app you use needs it.',
                 'Use a supported OpenJDK build (Temurin, Corretto, Microsoft) on LTS 21 or 25 and keep it updated.',
                 'Old Oracle Java 8 installs stop getting updates without a paid subscription and pile up vulnerabilities.')
       Check = {
           param($entries)
           foreach ($e in @($entries)) {
               if ($e.Name -match '(?i)(Java\(TM\) [67]|Java [67] Update|Development Kit [67]\b)') {
                   AppCheck 'Java' $e.Name 'Fail' "$($e.Version)" 'Uninstall - years out of support.'
                   Flag 'High' $T_EX 'T1203 Ancient Java runtime' $e.Name 'Java 6/7 are long out of support.' 'Uninstall it.'
               } elseif ($e.Name -match '(?i)Java 8 Update') { AppCheck 'Java' $e.Name 'Warn' "$($e.Version)" 'Uninstall if unused, or switch to a free supported OpenJDK.' }
               else { AppCheck 'Java' $e.Name 'Unknown' "$($e.Version)" 'Keep on the latest patch of an LTS release.' }
           }
       } }

    @{ Name = 'OpenSSH (your keys and config)'; Cat = 'Developer'; Detect = { Test-Path -LiteralPath "$env:USERPROFILE\.ssh" }
       Guide = @('Put a passphrase on every private key: ssh-keygen -p -f <key>. Prefer ed25519 or hardware-backed ed25519-sk keys.',
                 'Use the ssh-agent service so you type the passphrase once per session.',
                 'Do not set StrictHostKeyChecking no or ForwardAgent yes globally; scope them to specific hosts if needed.',
                 'Remove old public keys from GitHub and servers'' authorized_keys; rotate keys after any compromise.')
       Check = {
           $cfg = Get-TextFile "$env:USERPROFILE\.ssh\config"
           if ($cfg) {
               if ($cfg -match '(?im)^\s*StrictHostKeyChecking\s+(no|off)') { AppCheck 'SSH' 'StrictHostKeyChecking' 'Warn' 'no' 'Remove it (or scope to throwaway lab hosts only).' }
               if ($cfg -match '(?im)^\s*ForwardAgent\s+yes') { AppCheck 'SSH' 'ForwardAgent' 'Warn' 'yes' 'Only forward the agent to hosts you fully trust (or use ProxyJump instead).' }
           }
           foreach ($k in @(Get-ChildItem -LiteralPath "$env:USERPROFILE\.ssh" -File | Where-Object { $_.Name -match '^id_(rsa|dsa|ecdsa|ed25519)(_sk)?$' -or $_.Extension -eq '.pem' })) {
               $head = (Get-Content -LiteralPath $k.FullName -TotalCount 6) -join ' '
               if ($head -match 'ENCRYPTED') { AppCheck 'SSH' "Key $($k.Name)" 'Pass' 'Passphrase-protected' '' }
               elseif ($head -match 'BEGIN OPENSSH PRIVATE KEY') {
                   $prompt = 'Run: ssh-keygen -y -f "' + $k.FullName + '" - if it prints the key without asking for a passphrase, add one with ssh-keygen -p.'
                   AppCheck 'SSH' "Key $($k.Name)" 'Unknown' 'OpenSSH format (cannot tell from header)' $prompt
               } else { AppCheck 'SSH' "Key $($k.Name)" 'Warn' 'No passphrase' 'ssh-keygen -p -f <key> to add one.' }
           }
       } }

    @{ Name = 'AWS CLI'; Cat = 'Cloud CLI'; Rx = '^AWS Command Line Interface'; Detect = { Test-Path -LiteralPath "$env:USERPROFILE\.aws" }
       Guide = @('Use IAM Identity Center (aws configure sso / aws sso login) instead of long-lived access keys.',
                 'Delete or rotate any static keys in ~/.aws/credentials; require MFA; use least-privilege profiles.')
       Check = {
           $raw = Get-TextFile "$env:USERPROFILE\.aws\credentials"
           if ($raw -and $raw -match '(?im)^\s*aws_access_key_id' -and $raw -notmatch '(?im)^\s*aws_session_token') {
               AppCheck 'AWS CLI' 'Long-lived access keys' 'Warn' 'Static keys on disk' 'Move to SSO; delete the keys in IAM once migrated.'
           } elseif ($raw) { AppCheck 'AWS CLI' 'Credentials file' 'Pass' 'Temporary credentials only' '' }
       } }

    @{ Name = 'Azure CLI'; Cat = 'Cloud CLI'; Rx = '^Microsoft Azure CLI'; Detect = { Test-Path -LiteralPath "$env:USERPROFILE\.azure" }
       Guide = @('Sign in with MFA (az login) and az logout when you finish admin work.',
                 'Prefer managed identities or certificate-based service principals over secrets in scripts.',
                 'Never export access tokens to files or environment variables in shared shells.',
                 'Protect your Entra ID admin accounts with phishing-resistant MFA (passkeys) and Conditional Access.')
       Check = {
           if (Test-Path -LiteralPath "$env:USERPROFILE\.azure\msal_token_cache.json") { AppCheck 'Azure CLI' 'Token cache' 'Warn' 'Plain JSON token cache present' 'Update Azure CLI (newer versions encrypt the cache on Windows), then az logout / az login.' }
           elseif (Test-Path -LiteralPath "$env:USERPROFILE\.azure\msal_token_cache.bin") { AppCheck 'Azure CLI' 'Token cache' 'Pass' 'Encrypted (DPAPI)' '' }
           if (Test-Path -LiteralPath "$env:USERPROFILE\.azure\accessTokens.json") { AppCheck 'Azure CLI' 'Legacy accessTokens.json' 'Fail' 'Present' 'Old plain-text token file: delete it and sign in again.' }
       } }

    @{ Name = 'Databricks CLI'; Cat = 'Cloud CLI'; Rx = '(?i)databricks'; Detect = { Test-Path -LiteralPath "$env:USERPROFILE\.databrickscfg" }
       Guide = @('Use OAuth user-to-machine auth (databricks auth login) instead of personal access tokens.',
                 'If PATs are unavoidable, give them short lifetimes; workspace admins can restrict who may create them.',
                 'Never commit .databrickscfg; use separate profiles for prod and dev.')
       Check = {
           $raw = Get-TextFile "$env:USERPROFILE\.databrickscfg"
           if ($raw) {
               $pats = [regex]::Matches($raw, '(?im)^\s*token\s*=').Count
               if ($pats -gt 0) { AppCheck 'Databricks CLI' 'Personal access tokens' 'Warn' "$pats PAT(s) stored in plain text" 'Switch profiles to auth_type = databricks-cli (OAuth) and revoke the PATs.' }
               if ($raw -match '(?im)^\s*auth_type\s*=\s*databricks-cli') { AppCheck 'Databricks CLI' 'OAuth profiles' 'Pass' 'In use' '' }
           }
       } }

    @{ Name = 'GitHub CLI'; Cat = 'Cloud CLI'; Rx = '^GitHub CLI'
       Guide = @('gh stores its token in Windows Credential Manager by default - keep it that way.',
                 'Use the minimum scopes (gh auth refresh -s ...) and review authorised apps on GitHub.',
                 'Protect GitHub with passkeys; enable vigilant mode and commit signing.')
       Check = {
           $raw = Get-TextFile "$env:APPDATA\GitHub CLI\hosts.yml"
           if ($raw -and $raw -match 'oauth_token:') { AppCheck 'GitHub CLI' 'Token storage' 'Warn' 'Token in hosts.yml (plain text)' 'gh auth logout, then gh auth login (uses Credential Manager).' }
           elseif ($raw) { AppCheck 'GitHub CLI' 'Token storage' 'Pass' 'Credential Manager' '' }
       } }

    @{ Name = 'WinSCP'; Cat = 'File transfer'; Rx = '^WinSCP'
       Guide = @('Preferences > Security: set a master password, or stop saving passwords - stealers read saved WinSCP sessions.',
                 'Prefer SSH key authentication (with passphrase, via Pageant).',
                 'Keep WinSCP updated.')
       Check = {
           $sess = @(Get-ChildItem 'HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions' | Where-Object { Get-RegValue $_.PSPath 'Password' })
           $master = Get-RegValue 'HKCU:\Software\Martin Prikryl\WinSCP 2\Configuration\Security' 'UseMasterPassword'
           if ($sess.Count -gt 0 -and $master -ne 1) {
               AppCheck 'WinSCP' 'Saved passwords' 'Fail' "$($sess.Count) session(s) with saved password, no master password" 'Set a master password (Preferences > Security) or remove saved passwords.'
               Flag 'Medium' $T_CA 'T1555 Saved FTP/SSH passwords' 'WinSCP' 'Passwords are stored weakly obfuscated - trivial for stealers.' 'Set a master password.'
           } else { AppCheck 'WinSCP' 'Saved passwords' 'Pass' "master password: $master" '' }
       } }

    @{ Name = 'FileZilla'; Cat = 'File transfer'; Rx = '^FileZilla'
       Guide = @('Edit > Settings > Interface > Passwords: "Save passwords protected by a master password" (otherwise they are stored as base64 = plain text).',
                 'Use SFTP, not plain FTP.',
                 'Download FileZilla only from filezilla-project.org (the bundled-adware installer is optional - decline offers).')
       Check = {
           $hits = @(foreach ($f in 'sitemanager.xml', 'recentservers.xml') { $raw = Get-TextFile "$env:APPDATA\FileZilla\$f"; if ($raw -and $raw -match '<Pass encoding="base64"') { $f } })
           if ($hits.Count -gt 0) {
               AppCheck 'FileZilla' 'Saved passwords' 'Fail' "Plain (base64) passwords in $($hits -join ', ')" 'Turn on master-password protection and change those server passwords.'
               Flag 'Medium' $T_CA 'T1555 Plain-text FTP passwords' 'FileZilla' 'Server passwords are stored as base64 (plain text).' 'Enable a master password and rotate the passwords.'
           } else { AppCheck 'FileZilla' 'Saved passwords' 'Pass' 'None in plain text' '' }
       } }

    @{ Name = 'PuTTY'; Cat = 'File transfer'; Rx = '^PuTTY'
       Guide = @('Update to 0.81+ (CVE-2024-31497 leaked NIST P-521 private keys used with older versions - replace any such key).',
                 'Use Pageant with passphrase-protected keys; do not store proxy passwords in sessions.')
       Check = {
           param($entries)
           Test-MinVersion 'PuTTY' $entries '0.81' 'CVE-2024-31497 exposes P-521 keys.' 'Medium'
           $pp = @(Get-ChildItem 'HKCU:\Software\SimonTatham\PuTTY\Sessions' | Where-Object { Get-RegValue $_.PSPath 'ProxyPassword' })
           if ($pp.Count -gt 0) { AppCheck 'PuTTY' 'Saved proxy passwords' 'Warn' "$($pp.Count) session(s)" 'Remove stored proxy passwords.' }
       } }

    @{ Name = '7-Zip'; Cat = 'Archiver'; Rx = '^7-Zip'
       Guide = @('Update to 25.00 or later (CVE-2025-11001/11002: crafted ZIPs could write files outside the extraction folder). 7-Zip does not update itself - re-check monthly or use winget.',
                 'Tools > Options > 7-Zip > "Propagate Zone.Id stream": Yes (keeps the "downloaded from internet" mark on extracted files so SmartScreen and Office still warn).')
       Check = {
           param($entries)
           Test-MinVersion '7-Zip' $entries '25.0' 'CVE-2025-11001/11002 path traversal to code execution; no auto-update.' 'High'
           $zone = Get-RegValue 'HKCU:\Software\7-Zip\Options' 'WriteZoneIdExtract'
           if ($zone -in 1, 2) { AppCheck '7-Zip' 'Propagate Mark-of-the-Web' 'Pass' "WriteZoneIdExtract=$zone" '' }
           else { AppCheck '7-Zip' 'Propagate Mark-of-the-Web' 'Warn' 'Off (default)' 'Tools > Options > 7-Zip > Propagate Zone.Id stream: Yes.' }
       } }

    @{ Name = 'WinRAR'; Cat = 'Archiver'; Rx = '^WinRAR'
       Guide = @('Update to 7.13 or later: CVE-2025-8088 was exploited in the wild to plant malware in the Startup folder from a crafted RAR.',
                 'WinRAR does not auto-update; consider switching to 7-Zip or Windows'' built-in archive support.')
       Check = { param($entries) Test-MinVersion 'WinRAR' $entries '7.13' 'CVE-2025-8088 exploited zero-day; no auto-update.' 'High' } }

    @{ Name = 'Notepad++'; Cat = 'Editor'; Rx = '^Notepad\+\+'
       Guide = @('Update to 8.8.9 or later: the built-in updater was hijacked between June and December 2025 to deliver malware to selected users.',
                 'If you used its auto-updater in that period, reinstall from notepad-plus-plus.org and look in %TEMP% for update.exe / AutoUpdater.exe / AutoUpgrade.exe.',
                 'Install plugins only through Plugins Admin.')
       Check = {
           param($entries)
           Test-MinVersion 'Notepad++' $entries '8.8.9' 'Updater hijack (Jun-Dec 2025) fixed in 8.8.9.' 'High'
           $iocs = @(Get-ChildItem -LiteralPath $env:TEMP -File -Force | Where-Object { $_.Name -match '(?i)^(AutoUpdater|AutoUpgrade|update|updater)\.exe$' })
           foreach ($i in $iocs) { Flag 'Medium' $T_IA 'T1195.002 Supply-chain update hijack' $i.FullName "Updater-named executable in Temp (signature: $((Get-Sig $i.FullName).Status))." 'Hash it on VirusTotal; this file name matches the Notepad++ hijack indicators (other updaters use similar names).' }
       } }

    @{ Name = 'Remote access tools (AnyDesk / TeamViewer / RustDesk etc.)'; Cat = 'Remote access'; Rx = $RatRx
       Guide = @('Uninstall if you do not use it regularly - it is a ready-made backdoor.',
                 'If you keep it: do not run it as a service; disable unattended access, or protect it with a long unique password plus 2FA.',
                 'Use the access-control list / allowlist so only your own IDs can connect.',
                 'Never install or accept a session because someone called, emailed or messaged you ("bank", "Microsoft", "NBN" scams).',
                 'Keep it updated, and review its connection log for sessions you do not recognise.')
       Check = {
           param($entries)
           foreach ($e in @($entries)) { AppCheck 'Remote access' $e.Name 'Warn' "$($e.Version)" 'Confirm you still need it.' }
           foreach ($s in @($services | Where-Object { "$($_.Name) $($_.DisplayName)" -match $RatRx -and $_.StartMode -eq 'Auto' })) {
               AppCheck 'Remote access' "Service $($s.Name)" 'Warn' 'Starts with Windows' 'Set to Manual (or uninstall) unless you need unattended access.'
           }
           $ad = Get-TextFile "$env:ProgramData\AnyDesk\system.conf"
           if ($ad -and $ad -match 'ad\.anynet\.pwd_hash|ad\.security\.unattended') { AppCheck 'AnyDesk' 'Unattended access' 'Warn' 'Password set' 'Disable unattended access or use a long unique password + 2FA + ACL.' }
           $rd = Get-TextFile "$env:APPDATA\RustDesk\config\RustDesk.toml"
           if ($rd -and $rd -match "(?im)^\s*password\s*=\s*'[^']+'") { AppCheck 'RustDesk' 'Permanent password' 'Warn' 'Set' 'Remove the permanent password unless you need unattended access.' }
       } }

    @{ Name = 'KeePass'; Cat = 'Password manager'; Rx = '^KeePass'
       Guide = @('Update to 2.54+ (CVE-2023-32784: master password recoverable from memory dumps).',
                 'Tools > Triggers: remove any trigger you did not create (attackers use triggers to silently export your database).',
                 'Use a strong master password plus a key file or Windows account; enable auto-lock on idle/minimise.',
                 'Only install plugins you trust; keep an offline backup of the database.')
       Check = {
           param($entries)
           Test-MinVersion 'KeePass' $entries '2.54' 'CVE-2023-32784 memory leak of master password.' 'Medium'
           $cfg = Get-TextFile "$env:APPDATA\KeePass\KeePass.config.xml"
           if ($cfg -and $cfg -match '<Trigger>') {
               AppCheck 'KeePass' 'Triggers' 'Warn' 'Triggers configured' 'Review Tools > Triggers; delete any export/clipboard trigger you did not add.'
               if ($cfg -match '(?i)Export') { Flag 'High' $T_CA 'T1555.005 Password-manager export trigger' 'KeePass trigger' 'A KeePass trigger references Export.' 'Check it immediately (CVE-2023-24055 technique).' }
           } elseif ($cfg) { AppCheck 'KeePass' 'Triggers' 'Pass' 'None' '' }
       } }

    @{ Name = 'Password manager (Bitwarden / 1Password / Proton Pass)'; Cat = 'Password manager'; Rx = '(?i)^(Bitwarden|1Password|Proton Pass|Dashlane|NordPass|Keeper)'
       Guide = @('Short auto-lock timeout and lock on sleep/minimise.',
                 'Protect the vault account with a passkey or authenticator 2FA; store the emergency kit/recovery code offline.',
                 'Turn off the browser''s built-in password manager so passwords live in one encrypted place.',
                 'Run the vault health report (reused/weak/exposed passwords) and fix the worst first.') }

    @{ Name = 'Telegram Desktop'; Cat = 'Messaging'; Rx = '^Telegram Desktop'
       Guide = @('Settings > Privacy and Security > Local Passcode: set one. Infostealers copy the "tdata" folder to take over your account without a password.',
                 'Turn on Two-Step Verification (cloud password).',
                 'Settings > Devices/Active Sessions: terminate anything you do not recognise.',
                 'Do not open .exe/.scr files sent in chats, even from friends.') }

    @{ Name = 'Discord'; Cat = 'Messaging'; Rx = '^Discord'
       Guide = @('Enable 2FA with an authenticator app and review Settings > Devices.',
                 'Never run files sent as a "game I made, can you test it?" - classic token stealer.',
                 'Privacy & Safety: restrict DMs from server members; keep "Keep me safe" message scanning on.',
                 'If an account is hijacked, change the password (this resets the stolen token).') }

    @{ Name = 'Slack / Microsoft Teams'; Cat = 'Collaboration'; Rx = '(?i)^(Slack|Microsoft Teams)'
       Guide = @('Use SSO or 2FA; review signed-in sessions periodically.',
                 'Do not paste secrets/API keys into chats; use a secret-sharing tool.',
                 'Teams: be suspicious of external "IT help desk" chats - a common ransomware entry in 2024-2026; restrict external access if you can.',
                 'Keep the client on automatic updates.') }

    @{ Name = 'Zoom'; Cat = 'Collaboration'; Rx = '^Zoom'
       Guide = @('Keep automatic updates on (Settings > General).',
                 'Use waiting rooms and passcodes for your meetings.',
                 'Never install Zoom from a link in an email/message; fake "update Zoom" pages deliver malware.') }

    @{ Name = 'WhatsApp / Signal'; Cat = 'Messaging'; Rx = '(?i)^(WhatsApp|Signal)'
       Guide = @('Review Linked devices and remove any you do not recognise.',
                 'Turn on the registration lock / PIN (Signal) or two-step verification (WhatsApp).',
                 'Treat "verification code" requests from friends as account-takeover attempts.') }

    @{ Name = 'Cloud sync (OneDrive / Dropbox / Google Drive)'; Cat = 'Storage'; Rx = '(?i)^(Microsoft OneDrive|Dropbox|Google Drive)'
       Guide = @('Make sure version history / file restore is available - it is your ransomware undo button (OneDrive: Restore your OneDrive).',
                 'Protect the account with a passkey or authenticator 2FA.',
                 'Do not sync folders holding .env files, SSH keys or password databases unless they are encrypted.',
                 'Review shared links and "anyone with the link" shares regularly.') }

    @{ Name = 'Steam / Epic Games'; Cat = 'Gaming'; Rx = '(?i)^(Steam|Epic Games Launcher)'
       Guide = @('Steam Guard via the mobile app; Epic: 2FA.',
                 'Never sign in through "vote for my team" or "free skins" links - phishing.',
                 'Do not run game "beta tests" sent by strangers.') }

    @{ Name = 'Tailscale / ZeroTier'; Cat = 'Network'; Rx = '(?i)^(Tailscale|ZeroTier)'
       Guide = @('Use ACLs so devices only reach what they need; enable Tailnet Lock.',
                 'Keep key expiry on for laptops; review the device list for unknown nodes.',
                 'Protect the identity provider account with a passkey.') }
)

foreach ($kb in $AppKB) {
    $entries = @()
    if ($kb.Rx) { $rx = $kb.Rx; $entries = @($installed | Where-Object { $_.Name -match $rx }) }
    $present = $entries.Count -gt 0
    if (-not $present -and $kb.Detect) { $present = [bool](& $kb.Detect) }
    if (-not $present) { continue }
    $vers = (@($entries | ForEach-Object { $_.Version } | Where-Object { $_ } | Select-Object -Unique) -join ', ')
    $AppFound.Add([pscustomobject]@{ App = $kb.Name; Category = $kb.Cat; Versions = $vers; Entries = (@($entries | ForEach-Object { $_.Name } | Select-Object -Unique -First 4) -join '; ') })
    $AppGuides[$kb.Name] = $kb.Guide
    if ($kb.Check) {
        try { & $kb.Check $entries }
        catch { AppCheck $kb.Name 'Check' 'Unknown' "Check failed: $($_.Exception.Message)" 'Review this app manually using the guide.' }
    }
}

# Pending updates for everything winget knows about
if (-not $SkipWinget) {
    $wg = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($wg) {
        $tmp = Join-Path $env:TEMP ('wg_' + [guid]::NewGuid().ToString('N') + '.txt')
        try {
            $proc = Start-Process -FilePath $wg.Source -ArgumentList 'upgrade', '--include-unknown', '--source', 'winget', '--disable-interactivity' -NoNewWindow -PassThru -RedirectStandardOutput $tmp
            if (-not $proc.WaitForExit(180000)) { try { $proc.Kill() } catch { } }
            $lines = @(Get-Content -LiteralPath $tmp -Encoding UTF8 | ForEach-Object { ($_ -split "`r")[-1] })
            $hi = -1
            for ($i = 0; $i -lt $lines.Count; $i++) { if ($lines[$i] -match 'Name\s+Id\s+Version\s+Available') { $hi = $i; break } }
            if ($hi -ge 0) {
                $h = $lines[$hi]
                $b = $h.IndexOf('Name'); $iId = $h.IndexOf(' Id ') + 1; $iVer = $h.IndexOf('Version'); $iAv = $h.IndexOf('Available'); $iSrc = $h.IndexOf('Source')
                for ($i = $hi + 2; $i -lt $lines.Count; $i++) {
                    $l = $lines[$i]
                    if ($l -match '^\s*$' -or $l -match '^\d+ (upgrade|package)') { break }
                    if ($l.Length -le $iAv) { continue }
                    try {
                        $avail = if ($iSrc -gt 0 -and $l.Length -gt $iSrc) { $l.Substring($iAv, $iSrc - $iAv).Trim() } else { $l.Substring($iAv).Trim() }
                        $WingetRows.Add([pscustomobject]@{
                            Name = $l.Substring($b, $iId - $b).Trim(); Id = $l.Substring($iId, $iVer - $iId).Trim()
                            Installed = $l.Substring($iVer, $iAv - $iVer).Trim(); Available = $avail })
                    } catch { }
                }
            }
        } finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
        if ($WingetRows.Count -gt 0) {
            $sev = 'Low'; if ($WingetRows.Count -ge 5) { $sev = 'Medium' }
            Flag $sev $T_IA 'T1203 Outdated software' "$($WingetRows.Count) app(s) have updates" (($WingetRows | Select-Object -First 12 | ForEach-Object { "$($_.Name) $($_.Installed) -> $($_.Available)" }) -join '; ') 'Review the list in the Apps section, then run: winget upgrade --all  (or update apps one by one).'
        }
    } else { AppCheck 'winget' 'Update check' 'Unknown' 'winget not available' 'Install "App Installer" from the Microsoft Store to check every app for updates.' }
}

# ---- unused apps: last run from Prefetch (by exe name), BAM (by path), running processes and services
$UnusedDays = 90
$lastUsedRows = [System.Collections.Generic.List[object]]::new()
if ($pfFiles.Count -eq 0) {
    AppCheck 'Unused apps' 'Last used' 'Unknown' 'Prefetch not readable' 'Re-run elevated to see which apps have not been used.'
} else {
    $pfLast = @{}
    foreach ($f in $pfFiles) { $k = $f.Name -replace '-[0-9A-F]{8}\.pf$', ''; if ($f.LastWriteTime -gt $pfLast[$k]) { $pfLast[$k] = $f.LastWriteTime } }
    $pfSince = ($pfFiles | Sort-Object CreationTime | Select-Object -First 1).CreationTime
    $sharedRoot = '(?i)(^[a-z]:|\\(Program Files( \(x86\))?|Windows|System32|ProgramData|AppData\\(Local|Roaming)|Programs|common))$'
    $genericExe = '(?i)^(unins.*|uninstall.*|update|updater|setup|install.*|.*crash.*|elevation_service|notification_helper|helper|squirrel)\.exe$'
    $skipApp    = '(?i)(Redistributable|Runtime|SDK|Development Kit|Build Tools|Visual Studio Installer|Driver|Virtual Audio|Language Pack|Add-in|Documentation|Bootstrapper|Visual C\+\+|\.NET|Update Health)'
    $svcExe = @($services | Where-Object { $_.State -eq 'Running' -or $_.StartMode -eq 'Auto' } | ForEach-Object { Get-ExePath $_.PathName })
    foreach ($i in ($installed | Sort-Object Name -Unique)) {
        if ($i.Name -match $skipApp) { continue }
        $loc = $i.Location
        if (-not $loc -and $i.Icon) { $loc = Split-Path (($i.Icon -replace ',\s*-?\d+$', '').Trim('"')) -Parent }
        $loc = "$loc".Trim('"').TrimEnd('\')
        if (-not $loc -or $loc -match $sharedRoot -or $loc -match '(?i)\\Package Cache\\' -or -not (Test-Path -LiteralPath $loc -PathType Container)) { continue }
        $exes = @(Get-ChildItem -LiteralPath $loc -Filter *.exe -File -Recurse -Depth 2 | Where-Object { $_.Name -notmatch $genericExe })
        if (-not $exes) { continue }
        # Prefetch names are the exe name upper-cased and cut at 29 chars
        $times = @(foreach ($e in $exes) { $k = $e.Name.ToUpper(); if ($k.Length -gt 29) { $k = $k.Substring(0, 29) }; $pfLast[$k] })
        $times += @($bamRows | Where-Object { $_.Program -like "$loc\*" } | ForEach-Object LastRun)
        # services can sit in a sibling vendor folder (Sophos\Endpoint Defense) and protected processes hide their path
        $vendor = $loc; $parent = Split-Path $loc -Parent; if ($parent -notmatch $sharedRoot) { $vendor = $parent }
        if (@($procs | Where-Object { $_.ExecutablePath -like "$loc\*" }).Count -or @($svcExe | Where-Object { $_ -like "$vendor\*" }).Count) { $times += $started }
        $last = @($times | Where-Object { $_ } | Sort-Object -Descending)[0]
        $lastUsedRows.Add([pscustomobject]@{ App = $i.Name; Version = $i.Version; LastUsed = $last; Folder = $loc })
        if (-not $last -or $last -lt $started.AddDays(-$UnusedDays)) {
            $when = if ($last) { "Last run $($last.ToString('yyyy-MM-dd'))" } else { "No run recorded since $($pfSince.ToString('yyyy-MM-dd'))" }
            AppCheck $i.Name 'Not used recently' 'Warn' $when "Unused for $UnusedDays+ days: uninstall it if you do not need it (Settings > Apps > Installed apps). Every unused app is one more thing to patch."
        }
    }
    Inv $T_IA 'Installed apps: last used (Prefetch, BAM, running)' @($lastUsedRows | Sort-Object LastUsed)
}

$appFails = @($AppChecks | Where-Object Status -eq 'Fail').Count
$appWarns = @($AppChecks | Where-Object Status -eq 'Warn').Count
Inv $T_IA 'All installed applications' @($installed | Sort-Object Name | Select-Object Name, Version, Publisher, Installed)


# =====================================================================  PUBLISHED VULNERABILITIES (NVD + CISA KEV + EPSS)
$CveRows       = [System.Collections.Generic.List[object]]::new()
$CveSummary    = [System.Collections.Generic.List[object]]::new()
$KevHintRows   = [System.Collections.Generic.List[object]]::new()
$script:NvdErrors = 0
$cveNote = ''

# Installed app -> CPE vendor:product used by NVD. Add your own lines here.
$CpeMap = @(
    @{ Rx = '^Google Chrome$';                        Cpe = @('google:chrome') }
    @{ Rx = '^Microsoft Edge$';                       Cpe = @('microsoft:edge_chromium') }
    @{ Rx = '^Mozilla Firefox.*ESR';                  Cpe = @('mozilla:firefox_esr') }
    @{ Rx = '^Mozilla Firefox(?!.*ESR)';              Cpe = @('mozilla:firefox') }
    @{ Rx = '^Mozilla Thunderbird';                   Cpe = @('mozilla:thunderbird') }
    @{ Rx = '^Brave';                                 Cpe = @('brave:brave') }
    @{ Rx = '^Opera( Stable| GX)?';                   Cpe = @('opera:opera_browser') }
    @{ Rx = '^Vivaldi';                               Cpe = @('vivaldi:vivaldi') }
    @{ Rx = '^7-Zip';                                 Cpe = @('7-zip:7-zip') }
    @{ Rx = '^WinRAR';                                Cpe = @('rarlab:winrar') }
    @{ Rx = '^Notepad\+\+';                           Cpe = @('notepad-plus-plus:notepad\+\+') }
    @{ Rx = '^VLC media player';                      Cpe = @('videolan:vlc_media_player') }
    @{ Rx = '^Zoom';                                  Cpe = @('zoom:workplace_desktop', 'zoom:meetings', 'zoom:zoom') }
    @{ Rx = '^(Adobe Acrobat Reader|Adobe Reader)';   Cpe = @('adobe:acrobat_reader_dc', 'adobe:acrobat_reader') }
    @{ Rx = '^Adobe Acrobat(?! Reader)';              Cpe = @('adobe:acrobat_dc', 'adobe:acrobat') }
    @{ Rx = '^Foxit (PDF )?Reader';                   Cpe = @('foxit:pdf_reader') }
    @{ Rx = '^Git( version|$)';                       Cpe = @('git-scm:git') }
    @{ Rx = '^Python \d+\.\d+\.\d+ \(';               Cpe = @('python:python'); VerFromName = $true }
    @{ Rx = '^Node\.js';                              Cpe = @('nodejs:node.js') }
    @{ Rx = '^Docker Desktop';                        Cpe = @('docker:desktop') }
    @{ Rx = '^PuTTY';                                 Cpe = @('putty:putty') }
    @{ Rx = '^WinSCP';                                Cpe = @('winscp:winscp') }
    @{ Rx = '^FileZilla';                             Cpe = @('filezilla-project:filezilla_client') }
    @{ Rx = '^KeePass';                               Cpe = @('keepass:keepass') }
    @{ Rx = '^Microsoft Visual Studio Code';          Cpe = @('microsoft:visual_studio_code') }
    @{ Rx = '^Cursor';                                Cpe = @('anysphere:cursor') }
    @{ Rx = '^AnyDesk';                               Cpe = @('anydesk:anydesk') }
    @{ Rx = '^TeamViewer';                            Cpe = @('teamviewer:teamviewer') }
    @{ Rx = '^RustDesk';                              Cpe = @('rustdesk:rustdesk') }
    @{ Rx = '^Wireshark';                             Cpe = @('wireshark:wireshark') }
    @{ Rx = '^Slack';                                 Cpe = @('slack:slack') }
    @{ Rx = '^Discord';                               Cpe = @('discord:discord') }
    @{ Rx = '^Telegram Desktop';                      Cpe = @('telegram:telegram_desktop') }
    @{ Rx = '^Signal';                                Cpe = @('signal:signal-desktop') }
    @{ Rx = '^LibreOffice';                           Cpe = @('libreoffice:libreoffice') }
    @{ Rx = '^GIMP';                                  Cpe = @('gimp:gimp') }
    @{ Rx = '^OBS Studio';                            Cpe = @('obsproject:obs_studio') }
    @{ Rx = '^Tailscale';                             Cpe = @('tailscale:tailscale') }
    @{ Rx = '^DBeaver';                               Cpe = @('dbeaver:dbeaver') }
    @{ Rx = '^Postman';                               Cpe = @('postman:postman') }
    @{ Rx = '^OpenVPN';                               Cpe = @('openvpn:openvpn', 'openvpn:openvpn_connect') }
    @{ Rx = '^WireGuard';                             Cpe = @('wireguard:wireguard') }
    @{ Rx = '^(Oracle VM )?VirtualBox';               Cpe = @('oracle:vm_virtualbox') }
    @{ Rx = '^VMware Workstation';                    Cpe = @('vmware:workstation') }
    @{ Rx = '^Microsoft Teams';                       Cpe = @('microsoft:teams') }
    @{ Rx = '^(Microsoft )?SQL Server Management Studio'; Cpe = @('microsoft:sql_server_management_studio') }
    @{ Rx = '^Azure Data Studio';                     Cpe = @('microsoft:azure_data_studio') }
    @{ Rx = '^Microsoft Azure CLI';                   Cpe = @('microsoft:azure_cli') }
    @{ Rx = '^PowerShell 7';                          Cpe = @('microsoft:powershell') }
    @{ Rx = '^Bitwarden';                             Cpe = @('bitwarden:bitwarden') }
    @{ Rx = '^1Password';                             Cpe = @('1password:1password') }
    @{ Rx = '^Dropbox';                               Cpe = @('dropbox:dropbox') }
    @{ Rx = '^Steam$';                                Cpe = @('valvesoftware:steam_client') }
    @{ Rx = '^Eclipse Temurin';                       Cpe = @('eclipse:temurin') }
    @{ Rx = '^iTunes';                                Cpe = @('apple:itunes') }
    @{ Rx = '^Audacity';                              Cpe = @('audacityteam:audacity') }
    @{ Rx = '^Greenshot';                             Cpe = @('getgreenshot:greenshot') }
    @{ Rx = '^WhatsApp';                              Cpe = @('whatsapp:whatsapp_desktop') }
    @{ Rx = '^Microsoft OneDrive';                    Cpe = @('microsoft:onedrive') }
    @{ Rx = '^Python Launcher';                       Cpe = @() }
)

function Compare-Ver([string]$a, [string]$b) {
    $pa = @($a -split '[.\-_+]' | Where-Object { $_ -ne '' })
    $pb = @($b -split '[.\-_+]' | Where-Object { $_ -ne '' })
    $n = [Math]::Max($pa.Count, $pb.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $x = '0'; if ($i -lt $pa.Count) { $x = $pa[$i] }
        $y = '0'; if ($i -lt $pb.Count) { $y = $pb[$i] }
        $xi = [long]0; $yi = [long]0
        $xn = [long]::TryParse($x, [ref]$xi); $yn = [long]::TryParse($y, [ref]$yi)
        if ($xn -and $yn) { if ($xi -lt $yi) { return -1 }; if ($xi -gt $yi) { return 1 } }
        else { $c = [string]::Compare($x, $y, $true); if ($c -ne 0) { return [Math]::Sign($c) } }
    }
    return 0
}

$NvdDelay = 6.5
if ($NvdApiKey) { $NvdDelay = 0.7 }
$script:lastNvd = [datetime]::MinValue
function Invoke-Nvd([string]$Url) {
    # Respects NVD rate limits: 5 requests / 30 s without a key, 50 / 30 s with one.
    $wait = $NvdDelay - ((Get-Date) - $script:lastNvd).TotalSeconds
    if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]($wait * 1000)) }
    $headers = @{}
    if ($NvdApiKey) { $headers['apiKey'] = $NvdApiKey }
    for ($try = 1; $try -le 3; $try++) {
        $script:lastNvd = Get-Date
        try { return Invoke-RestMethod -Uri $Url -Headers $headers -TimeoutSec 90 -UseBasicParsing -ErrorAction Stop }
        catch {
            $code = 0
            try { $code = [int]$_.Exception.Response.StatusCode } catch { }
            if ($code -eq 404) { return $null }
            Start-Sleep -Seconds (8 * $try)
        }
    }
    $script:NvdErrors++
    return $null
}

function Get-CveInfo($c) {
    $desc = [string](@($c.descriptions | Where-Object { $_.lang -eq 'en' }) | Select-Object -First 1).value
    $score = $null; $sev = ''
    foreach ($m in 'cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2') {
        $mm = @($c.metrics.$m)
        if ($mm.Count -gt 0 -and $mm[0]) {
            $p = @($mm | Where-Object { $_.type -eq 'Primary' }) | Select-Object -First 1
            if (-not $p) { $p = $mm[0] }
            $score = [double]$p.cvssData.baseScore
            $sev = [string]$p.cvssData.baseSeverity
            if (-not $sev) { $sev = [string]$p.baseSeverity }
            break
        }
    }
    return [pscustomobject]@{ Id = [string]$c.id; Desc = $desc; Score = $score; Severity = $sev; Published = [string]$c.published }
}

function Test-CveApplies($Cve, [string]$Vendor, [string]$Product, [string]$Ver) {
    # Re-evaluates the CVE's affected-version ranges for this vendor:product so we know (a) it really
    # applies to the installed version and (b) the first fixed version.
    $applies = $false; $matched = $false; $allVersions = $false
    $fixed = [System.Collections.Generic.List[string]]::new()
    $prodPlain = $Product -replace '\\', ''
    foreach ($cfg in @($Cve.configurations)) {
        foreach ($node in @($cfg.nodes)) {
            foreach ($m in @($node.cpeMatch)) {
                if (-not $m -or -not $m.vulnerable) { continue }
                $parts = ([string]$m.criteria) -split '(?<!\\):'
                if ($parts.Count -lt 6) { continue }
                if ($parts[3] -ne $Vendor -or ($parts[4] -replace '\\', '') -ne $prodPlain) { continue }
                $matched = $true
                $v = $parts[5] -replace '\\', ''
                if ($v -ne '*' -and $v -ne '-') {
                    if ((Compare-Ver $Ver $v) -eq 0) { $applies = $true }
                    continue
                }
                $ok = $true
                if ($m.versionStartIncluding -and (Compare-Ver $Ver $m.versionStartIncluding) -lt 0) { $ok = $false }
                if ($m.versionStartExcluding -and (Compare-Ver $Ver $m.versionStartExcluding) -le 0) { $ok = $false }
                if ($m.versionEndIncluding   -and (Compare-Ver $Ver $m.versionEndIncluding)   -gt 0) { $ok = $false }
                if ($m.versionEndExcluding   -and (Compare-Ver $Ver $m.versionEndExcluding)   -ge 0) { $ok = $false }
                if ($ok) {
                    $applies = $true
                    if ($m.versionEndExcluding) { $fixed.Add([string]$m.versionEndExcluding) }
                    elseif ($m.versionEndIncluding) { $fixed.Add("after $($m.versionEndIncluding)") }
                    elseif (-not ($m.versionStartIncluding -or $m.versionStartExcluding)) { $allVersions = $true }
                }
            }
        }
    }
    $fx = ''
    if ($fixed.Count -gt 0) { $fx = $fixed[0] }
    return [pscustomobject]@{ Matched = $matched; Applies = $applies; FixedIn = $fx; AllVersions = $allVersions }
}

function Find-WingetFor([string]$AppName, [string]$Version) {
    $first = ($AppName -split '[ (]')[0]
    if ($first.Length -lt 3) { return $null }
    # version must match too: first word alone mapped "Microsoft Teams Add-in" to the .NET row, Python 3.14 to 3.13
    return ($WingetRows | Where-Object { ($_.Name -like "$first*" -or $_.Id -like "*$first*") -and $_.Installed -eq $Version } | Select-Object -First 1)
}

if (-not $SkipCveLookup) {
    Step 'Published vulnerabilities: NVD (exact installed versions) + CISA KEV + EPSS'
    Write-Host '    Sends only product names and version numbers to nvd.nist.gov / api.first.org; downloads the CISA KEV list.' -ForegroundColor DarkGray
    try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }

    # 1. CISA Known Exploited Vulnerabilities catalog
    $kev = @{}
    try {
        $kj = Invoke-RestMethod -Uri 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json' -TimeoutSec 90 -UseBasicParsing -ErrorAction Stop
        foreach ($v in @($kj.vulnerabilities)) { $kev[[string]$v.cveID] = $v }
    } catch { $cveNote += 'CISA KEV catalog could not be downloaded; "exploited in the wild" relies on NVD data only. ' }

    # 2. Build the list of app/version pairs to look up
    $targets = [System.Collections.Generic.List[object]]::new()
    $mappedNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $seenKey = @{}
    foreach ($map in $CpeMap) {
        $rx = $map.Rx
        foreach ($e in @($installed | Where-Object { $_.Name -match $rx })) {
            [void]$mappedNames.Add($e.Name)
            if (@($map.Cpe).Count -eq 0) { continue }
            $src = [string]$e.Version
            if ($map.VerFromName -and $e.Name -match '(\d+\.\d+\.\d+)') { $src = $Matches[1] }
            $vm = [regex]::Match($src, '\d+(\.\d+)+')
            if (-not $vm.Success) { continue }
            $ver = $vm.Value
            $key = "$(@($map.Cpe)[0])|$ver"
            if ($seenKey.ContainsKey($key)) { continue }
            $seenKey[$key] = $true
            $targets.Add([pscustomobject]@{ App = $e.Name; Version = $ver; Cpe = @($map.Cpe) })
        }
    }

    # Optional: discover CPEs for every other installed app (slow without an API key)
    if ($CveLookupAllApps) {
        $skipNames = '(?i)(^Microsoft Visual C\+\+|^Microsoft \.NET|^Windows |Update for|Security Update|Hotfix|Driver|Redistributable|^Microsoft Windows|SDK|Runtime - |^Intel|^NVIDIA|^AMD|^Realtek)'
        foreach ($e in @($installed | Where-Object { -not $mappedNames.Contains($_.Name) -and $_.Name -notmatch $skipNames -and $_.Version } | Select-Object -First 80)) {
            $words = (($e.Name -replace '\(.*?\)', '' -replace '[\d.]+', '').Trim() -split '\s+' | Select-Object -First 3) -join ' '
            if ($words.Length -lt 3) { continue }
            $cr = Invoke-Nvd ('https://services.nvd.nist.gov/rest/json/cpes/2.0?resultsPerPage=50&keywordSearch=' + [uri]::EscapeDataString($words))
            $vp = @($cr.products | ForEach-Object { $p = ([string]$_.cpe.cpeName) -split '(?<!\\):'; if ($p.Count -gt 5 -and $p[2] -eq 'a') { "$($p[3]):$($p[4])" } }) | Group-Object | Sort-Object Count -Descending | Select-Object -First 1
            if (-not $vp) { continue }
            $vm = [regex]::Match([string]$e.Version, '\d+(\.\d+)+')
            if (-not $vm.Success) { continue }
            [void]$mappedNames.Add($e.Name)
            $targets.Add([pscustomobject]@{ App = $e.Name; Version = $vm.Value; Cpe = @($vp.Name); Guessed = $true })
        }
    }

    $eta = [int]($targets.Count * ($NvdDelay + 1))
    Write-Host "    Looking up $($targets.Count) app version(s) in NVD (about $eta s$(if (-not $NvdApiKey) { '; a free NVD API key makes this ~10x faster' }))..." -ForegroundColor DarkGray

    # 3. Query NVD per installed version
    $epssWanted = [System.Collections.Generic.HashSet[string]]::new()
    $perApp = @{}
    foreach ($t in $targets) {
        $found = [ordered]@{}
        foreach ($cpe in $t.Cpe) {
            $vp = $cpe -split ':', 2
            $vendor = $vp[0]; $product = $vp[1]
            $safeVer = $t.Version -replace '[^0-9A-Za-z._-]', ''
            $cpeName = "cpe:2.3:a:${vendor}:${product}:${safeVer}:*:*:*:*:*:*:*"
            $r = Invoke-Nvd ('https://services.nvd.nist.gov/rest/json/cves/2.0?noRejected&isVulnerable&resultsPerPage=500&cpeName=' + [uri]::EscapeDataString($cpeName))
            if ($null -eq $r) {
                $r = Invoke-Nvd ('https://services.nvd.nist.gov/rest/json/cves/2.0?noRejected&resultsPerPage=500&virtualMatchString=' + [uri]::EscapeDataString("cpe:2.3:a:${vendor}:${product}:${safeVer}"))
            }
            foreach ($item in @($r.vulnerabilities)) {
                $c = $item.cve
                if (-not $c -or $found.Contains([string]$c.id)) { continue }
                $ap = Test-CveApplies $c $vendor $product $t.Version
                if ($ap.Matched -and -not $ap.Applies) { continue }
                $info = Get-CveInfo $c
                $k = $kev[$info.Id]
                $exploited = [bool]($k -or $c.cisaExploitAdd)
                $action = ''
                if ($k) { $action = [string]$k.requiredAction } elseif ($c.cisaRequiredAction) { $action = [string]$c.cisaRequiredAction }
                $found[$info.Id] = [pscustomobject]@{
                    App = $t.App; Version = $t.Version; CVE = $info.Id; CVSS = $info.Score; Severity = $info.Severity
                    Exploited = $(if ($exploited) { 'YES' } else { '' }); Ransomware = $(if ($k -and $k.knownRansomwareCampaignUse -eq 'Known') { 'Known' } else { '' })
                    EPSS = ''; FixedIn = $(if ($ap.FixedIn) { $ap.FixedIn } elseif ($ap.AllVersions) { 'no fixed version listed' } else { 'newer version' })
                    Summary = Get-ShortText $info.Desc 240; VendorAction = $action; Link = "https://nvd.nist.gov/vuln/detail/$($info.Id)"
                }
                [void]$epssWanted.Add($info.Id)
            }
            if ($found.Count -gt 0) { break }    # first CPE alias that produced results wins
        }
        $perApp["$($t.App)|$($t.Version)"] = [pscustomobject]@{ Target = $t; Rows = @($found.Values) }
        foreach ($row in $found.Values) { $CveRows.Add($row) }
    }

    # 4. KEV entries whose product matches an installed app we have no CPE mapping for
    if ($kev.Count -gt 0) {
        $skipKev = '(?i)^(windows|win32k|internet explorer|exchange server|sharepoint( server)?|office|\.net framework|edge|chrome|chromium|firefox|windows server)$'
        $instNorm = @($installed | Where-Object { -not $mappedNames.Contains($_.Name) } | ForEach-Object {
            [pscustomobject]@{ E = $_; N = (([string]$_.Name).ToLower() -replace '[^a-z0-9]', ''); P = (([string]$_.Publisher).ToLower() -replace '[^a-z0-9]', '') } })
        foreach ($k in $kev.Values) {
            $kp = ([string]$k.product).ToLower() -replace '[^a-z0-9]', ''
            $kv = ([string]$k.vendorProject).ToLower() -replace '[^a-z0-9]', ''
            if ($kp.Length -lt 4 -or [string]$k.product -match $skipKev) { continue }
            foreach ($i in $instNorm) {
                if ($i.N.Contains($kp) -and ($i.N.Contains($kv) -or $i.P.Contains($kv))) {
                    $KevHintRows.Add([pscustomobject]@{ App = $i.E.Name; Version = $i.E.Version; CVE = [string]$k.cveID; Name = [string]$k.vulnerabilityName
                        Added = [string]$k.dateAdded; Ransomware = [string]$k.knownRansomwareCampaignUse; RequiredAction = [string]$k.requiredAction; Status = 'verify' })
                    break
                }
            }
        }
        # confirm each hint against the installed version using NVD's affected ranges
        foreach ($h in @($KevHintRows | Select-Object -First 40)) {
            $r = Invoke-Nvd ('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + $h.CVE)
            $c = @($r.vulnerabilities)[0].cve
            if (-not $c) { continue }
            $best = $null
            foreach ($m in @($c.configurations | ForEach-Object { $_.nodes } | ForEach-Object { $_.cpeMatch } | Where-Object { $_.vulnerable })) {
                $p = ([string]$m.criteria) -split '(?<!\\):'
                if ($p.Count -gt 5 -and (($h.App.ToLower() -replace '[^a-z0-9]', '').Contains(($p[4] -replace '[^a-z0-9]', '')))) { $best = $p; break }
            }
            $vm = [regex]::Match([string]$h.Version, '\d+(\.\d+)+')
            if ($best -and $vm.Success) {
                $ap = Test-CveApplies $c $best[3] $best[4] $vm.Value
                if ($ap.Matched -and -not $ap.Applies) { $h.Status = 'not affected (version is newer)' }
                elseif ($ap.Applies) {
                    $h.Status = 'AFFECTED'
                    $info = Get-CveInfo $c
                    $CveRows.Add([pscustomobject]@{ App = $h.App; Version = $vm.Value; CVE = $h.CVE; CVSS = $info.Score; Severity = $info.Severity; Exploited = 'YES'
                        Ransomware = $(if ($h.Ransomware -eq 'Known') { 'Known' } else { '' }); EPSS = ''
                        FixedIn = $(if ($ap.FixedIn) { $ap.FixedIn } else { 'newer version' }); Summary = Get-ShortText $info.Desc 240
                        VendorAction = $h.RequiredAction; Link = "https://nvd.nist.gov/vuln/detail/$($h.CVE)" })
                    [void]$epssWanted.Add($h.CVE)
                    $key = "$($h.App)|$($vm.Value)"
                    if (-not $perApp.ContainsKey($key)) { $perApp[$key] = [pscustomobject]@{ Target = [pscustomobject]@{ App = $h.App; Version = $vm.Value; Cpe = @("$($best[3]):$($best[4])") }; Rows = @() } }
                    $perApp[$key].Rows += $CveRows[$CveRows.Count - 1]
                }
            }
        }
    }

    # 5. EPSS: probability each CVE gets exploited in the next 30 days
    $epss = @{}
    $ids = @($epssWanted)
    for ($i = 0; $i -lt $ids.Count; $i += 80) {
        $batch = ($ids[$i..([Math]::Min($i + 79, $ids.Count - 1))]) -join ','
        try {
            $er = Invoke-RestMethod -Uri "https://api.first.org/data/v1/epss?cve=$batch" -TimeoutSec 60 -UseBasicParsing -ErrorAction Stop
            foreach ($d in @($er.data)) { $epss[[string]$d.cve] = [double]$d.epss }
        } catch { $cveNote += 'EPSS scores unavailable. '; break }
    }
    foreach ($row in $CveRows) { if ($epss.ContainsKey($row.CVE)) { $row.EPSS = '{0:P1}' -f $epss[$row.CVE] } }

    # 6. Per-app verdict + fix
    foreach ($key in $perApp.Keys) {
        $pa = $perApp[$key]; $rows = @($pa.Rows)
        $t = $pa.Target
        $kevN = @($rows | Where-Object { $_.Exploited -eq 'YES' }).Count
        $maxScore = 0; foreach ($r in $rows) { if ($r.CVSS -gt $maxScore) { $maxScore = [double]$r.CVSS } }
        $maxEpss = 0.0; foreach ($r in $rows) { if ($epss.ContainsKey($r.CVE) -and $epss[$r.CVE] -gt $maxEpss) { $maxEpss = $epss[$r.CVE] } }
        $target = ''
        foreach ($r in $rows) {
            if ($r.FixedIn -match '^\d+(\.\d+)+$') { if (-not $target -or (Compare-Ver $r.FixedIn $target) -gt 0) { $target = $r.FixedIn } }
        }
        $noFix = @($rows | Where-Object { $_.FixedIn -eq 'no fixed version listed' }).Count
        $wg = Find-WingetFor $t.App $t.Version
        if ($rows.Count -eq 0) {
            $CveSummary.Add([pscustomobject]@{ App = $t.App; Version = $t.Version; KnownFlaws = 0; Exploited = 0; MaxCVSS = ''; MaxEPSS = ''; Fix = 'No published vulnerabilities matched this version.'; Verdict = 'OK' })
            continue
        }
        $fix = 'Update to the latest version'
        if ($target) { $fix = "Update to $target or later" }
        if ($wg) { $fix += " (available now: $($wg.Available); run: winget upgrade --id $($wg.Id))" }
        if ($noFix -gt 0) { $fix += ". $noFix flaw(s) list no fixed version - follow the vendor advisory, restrict use, or replace the app" }
        $kevAct = @($rows | Where-Object { $_.VendorAction } | Select-Object -ExpandProperty VendorAction -Unique | Select-Object -First 1)
        if ($kevAct.Count -gt 0) { $fix += ". CISA: $($kevAct[0])" }
        $verdict = 'Low'
        if ($kevN -gt 0 -or $maxScore -ge 9 -or $maxEpss -ge 0.1) { $verdict = 'High' } elseif ($maxScore -ge 7) { $verdict = 'Medium' }
        $CveSummary.Add([pscustomobject]@{ App = $t.App; Version = $t.Version; KnownFlaws = $rows.Count; Exploited = $kevN; MaxCVSS = $maxScore
            MaxEPSS = $(if ($maxEpss -gt 0) { '{0:P1}' -f $maxEpss } else { '' }); Fix = $fix; Verdict = $verdict })
        $top = @($rows | Sort-Object @{ e = { $_.Exploited -eq 'YES' }; Descending = $true }, @{ e = { [double]$_.CVSS }; Descending = $true } | Select-Object -First 5 | ForEach-Object { $_.CVE }) -join ', '
        $extra = ''; if ($t.Guessed) { $extra = ' (CPE auto-matched - verify)' }
        Flag $verdict $T_IA 'T1203 / T1189 Known vulnerabilities in installed app' "$($t.App) $($t.Version)$extra" "$($rows.Count) published flaw(s), $kevN exploited in the wild, highest CVSS $maxScore. Top: $top" $fix
    }
    $CveRows = @($CveRows | Sort-Object App, @{ e = { $_.Exploited -eq 'YES' }; Descending = $true }, @{ e = { [double]$_.CVSS }; Descending = $true })
    $CveSummary = @($CveSummary | Sort-Object @{ e = { @{ High = 0; Medium = 1; Low = 2; OK = 3 }[$_.Verdict] } }, App)
    if ($script:NvdErrors -gt 0) { $cveNote += "$($script:NvdErrors) NVD request(s) failed (rate limit or network) - re-run later or with -NvdApiKey. " }
    if ($targets.Count -eq 0) { $cveNote += 'No installed apps matched the CPE map; use -CveLookupAllApps to try every app. ' }
} else { $cveNote = 'Vulnerability lookup skipped (-SkipCveLookup).' }


# =====================================================================  HARDENING
Step 'Hardening audit'
if ($mp -and $thirdPartyAv -and -not $mp.RealTimeProtectionEnabled) {
    Check 'Antivirus real-time protection' 'Pass' "Defender off; active: $(($activeAv.displayName | Select-Object -Unique) -join ', ')" 'Keep it updated and run its full scan monthly. Defender-only checks skipped.' 'T1204, T1105'
} elseif ($mp) {
    $s = 'Fail'; if ($mp.RealTimeProtectionEnabled) { $s = 'Pass' }
    Check 'Defender real-time protection' $s "$($mp.RealTimeProtectionEnabled)" 'Keep on (unless another AV is active).' 'T1204, T1105'
    $s = 'Fail'; if ($mp.IsTamperProtected) { $s = 'Pass' }
    Check 'Defender Tamper Protection' $s "$($mp.IsTamperProtected)" 'Windows Security > Virus & threat protection > Manage settings > Tamper Protection: On.' 'T1562.001'
    $s = 'Pass'; if ($mp.AntivirusSignatureAge -gt 3) { $s = 'Fail' }
    Check 'Defender signatures current' $s "$($mp.AntivirusSignatureAge) day(s) old" 'Update-MpSignature' 'T1562.001'
    $fsa = $mp.FullScanAge; $txt = "$fsa day(s) ago"; if ($null -eq $fsa -or $fsa -ge 4294967295) { $txt = 'never' }
    $s = 'Pass'; if ($txt -eq 'never' -or $fsa -gt 30) { $s = 'Warn' }
    Check 'Recent full scan' $s $txt 'Run a Full scan and a Microsoft Defender Offline scan.' 'all'
}
if ($pref) {
    $s = 'Warn'; if ($pref.PUAProtection -eq 1) { $s = 'Pass' }
    Check 'Block potentially unwanted apps' $s "$($pref.PUAProtection)" 'Set-MpPreference -PUAProtection Enabled' 'T1176, T1219'
    $s = 'Warn'; if ($pref.MAPSReporting -gt 0 -and $pref.SubmitSamplesConsent -ne 2) { $s = 'Pass' }
    Check 'Cloud-delivered protection' $s "MAPS=$($pref.MAPSReporting)" 'Turn on cloud-delivered protection and automatic sample submission.' 'zero-day malware'
    $s = 'Warn'; if ($pref.EnableNetworkProtection -eq 1) { $s = 'Pass' }
    Check 'Network protection' $s "$($pref.EnableNetworkProtection)" 'Set-MpPreference -EnableNetworkProtection Enabled (blocks known-bad domains for all apps).' 'T1071, T1566.002'
    $s = 'Warn'; if ($pref.EnableControlledFolderAccess -eq 1) { $s = 'Pass' }
    Check 'Controlled folder access' $s "$($pref.EnableControlledFolderAccess)" 'Windows Security > Ransomware protection. Allow-list your dev tools.' 'T1486'
    $asrOn = @($pref.AttackSurfaceReductionRules_Actions | Where-Object { $_ -in 1, 6 }).Count
    $s = 'Fail'; if ($asrOn -ge 8) { $s = 'Pass' } elseif ($asrOn -ge 1) { $s = 'Warn' }
    Check 'Attack Surface Reduction rules' $s "$asrOn rule(s) in Block/Warn" 'Enable ASR: block Office child processes, obfuscated scripts, LSASS credential theft, executables from email, untrusted USB processes, abused vulnerable drivers, WMI persistence, PsExec/WMI process creation. Start in Audit mode.' 'T1204.002, T1059, T1003.001, T1546.003, T1068'
}
foreach ($fw in @(Get-NetFirewallProfile)) { $s = 'Fail'; if ($fw.Enabled) { $s = 'Pass' }; Check "Firewall ($($fw.Name))" $s "$($fw.Enabled)" 'Keep all profiles on; default inbound = Block.' 'T1021, T1571' }
$polSys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$lua = Get-RegValue $polSys 'EnableLUA'; $cpba = Get-RegValue $polSys 'ConsentPromptBehaviorAdmin'
$s = 'Pass'; if ($lua -ne 1 -or $cpba -eq 0) { $s = 'Fail' } elseif ($cpba -ne 2) { $s = 'Warn' }
Check 'UAC set to Always notify' $s "EnableLUA=$lua, ConsentPromptBehaviorAdmin=$cpba" 'Move the UAC slider to the top.' 'T1548.002'
$me = "$env:USERDOMAIN\$env:USERNAME"
$s = 'Pass'; if ($admins -contains $me) { $s = 'Warn' }
Check 'Daily account is Standard (not admin)' $s "Admins: $($admins -join ', ')" 'Create a separate admin account; demote your daily one. Single biggest blocker of system-wide malware.' 'T1543, T1547, T1562'
$guest = Get-LocalUser -Name 'Guest'
$s = 'Pass'; if ($guest -and $guest.Enabled) { $s = 'Fail' }; Check 'Guest account disabled' $s "$($guest.Enabled)" 'Disable-LocalUser Guest' 'T1078.001'
$smb = Get-SmbServerConfiguration
if ($smb) {
    $s = 'Pass'; if ($smb.EnableSMB1Protocol) { $s = 'Fail' }; Check 'SMBv1 disabled' $s "$($smb.EnableSMB1Protocol)" 'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol' 'T1210'
    $s = 'Warn'; if ($smb.RequireSecuritySignature) { $s = 'Pass' }; Check 'SMB signing required' $s "$($smb.RequireSecuritySignature)" 'Set-SmbServerConfiguration -RequireSecuritySignature $true' 'T1557.001'
} else { Check 'SMB configuration' 'Unknown' 'needs admin' 'Re-run elevated.' 'T1210' }
$s = 'Pass'; $cur = 'RDP off'; if ($rdpOff -eq 0) { $cur = "RDP ON (NLA=$nla)"; $s = 'Warn'; if ($nla -ne 1) { $s = 'Fail' } }
Check 'Remote Desktop off (or NLA + VPN only)' $s $cur 'Disable if unused; never expose 3389 to the internet.' 'T1021.001, T1110'
$llmnr = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
$s = 'Warn'; if ($llmnr -eq 0) { $s = 'Pass' }; Check 'LLMNR disabled' $s "EnableMulticast=$llmnr" 'Set HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient EnableMulticast=0 (DWORD). Stops Responder-style hash theft on shared Wi-Fi.' 'T1557.001'
# Confirm-SecureBootUEFI throws both without admin and on Legacy BIOS; firmware_type tells them apart
if ($env:firmware_type -eq 'Legacy') { Check 'Secure Boot' 'Fail' 'Unsupported: PC starts in Legacy BIOS mode' 'Convert the system disk with mbr2gpt, then in the firmware turn CSM off and Secure Boot on (also needed for BitLocker with a TPM 2.0).' 'T1542' }
else {
    try { $sb = Confirm-SecureBootUEFI -ErrorAction Stop; $s = 'Fail'; if ($sb) { $s = 'Pass' }; Check 'Secure Boot' $s "$sb" 'Enable in UEFI settings.' 'T1542' }
    catch { Check 'Secure Boot' 'Unknown' 'needs admin' 'msinfo32 > Secure Boot State.' 'T1542' }
}
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
if ($bl) { $s = 'Fail'; if ([string]$bl.ProtectionStatus -eq 'On') { $s = 'Pass' }; Check 'Drive encryption' $s "$($bl.ProtectionStatus)" 'Turn on BitLocker/Device Encryption; keep the recovery key offline.' 'T1005 (stolen device)' }
else { Check 'Drive encryption' 'Unknown' 'needs admin or Windows Home' 'Settings > Privacy & security > Device encryption.' 'T1005' }
$lastHf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($lastHf) { $days = [int]((Get-Date) - $lastHf.InstalledOn).TotalDays; $s = 'Pass'; if ($days -gt 45) { $s = 'Fail' } elseif ($days -gt 31) { $s = 'Warn' }; Check 'Windows updates recent' $s "Last update $days day(s) ago" 'Settings > Windows Update. Also update browsers, Office, Java/Python/Node runtimes.' 'T1203, T1068, T1190' }
$ps2 = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root
if ($ps2) { $s = 'Pass'; if ([string]$ps2.State -eq 'Enabled') { $s = 'Fail' }; Check 'PowerShell 2.0 removed' $s "$($ps2.State)" 'Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root' 'T1059.001 (logging/AMSI bypass)' }
$sbl = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
$s = 'Warn'; if ($sbl -eq 1) { $s = 'Pass' }; Check 'PowerShell script-block logging' $s "EnableScriptBlockLogging=$sbl" 'Set HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging EnableScriptBlockLogging=1. Makes future investigations possible.' 'T1059.001 detection'
$ap = (auditpol /get /subcategory:"Process Creation" 2>$null) -join ' '
if ($ap) { $s = 'Warn'; if ($ap -match '(?i)Success') { $s = 'Pass' }; Check 'Process-creation auditing' $s (Get-ShortText $ap 120) 'auditpol /set /subcategory:"Process Creation" /success:enable  (and enable command-line logging policy). Better: install Sysmon.' 'detection' }
$sysmon = $services | Where-Object { $_.Name -match '^Sysmon(64)?$' }
$s = 'Warn'; if ($sysmon) { $s = 'Pass' }; Check 'Sysmon installed' $s "$([bool]$sysmon)" 'Install Microsoft Sysmon with a community config (e.g. SwiftOnSecurity/olafhartong) for detailed process/network logs.' 'detection for all tactics'
$ppl = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
$s = 'Warn'; if ($ppl -in 1, 2) { $s = 'Pass' }; Check 'LSA protection' $s "RunAsPPL=$ppl" 'Windows Security > Device security > Core isolation > Local Security Authority protection.' 'T1003.001'
$wd = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
$s = 'Pass'; if ($wd -eq 1) { $s = 'Fail' }; Check 'WDigest plaintext passwords off' $s "UseLogonCredential=$wd" 'Set to 0.' 'T1003.001'
$dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard
if ($dg) {
    $run = @($dg.SecurityServicesRunning)
    $s = 'Warn'; if ($run -contains 2) { $s = 'Pass' }; Check 'Memory integrity (HVCI)' $s "SecurityServicesRunning=$($run -join ',')" 'Core isolation > Memory integrity: On.' 'T1068, T1014'
    # Credential Guard is licensed only on Enterprise/Education/Server, not Pro: don't warn where it can't be turned on
    if ((Get-CimInstance Win32_OperatingSystem).Caption -match 'Enterprise|Server|(?<!Pro )Education') {
        $s = 'Warn'; if ($run -contains 1) { $s = 'Pass' }; Check 'Credential Guard' $s "SecurityServicesRunning=$($run -join ',')" 'Enable Credential Guard.' 'T1003.001, T1550.002'
    }
}
$vdb = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config' 'VulnerableDriverBlocklistEnable'
$s = 'Warn'; if ($vdb -eq 1 -or ($dg -and @($dg.SecurityServicesRunning) -contains 2)) { $s = 'Pass' }; Check 'Vulnerable driver blocklist' $s "VulnerableDriverBlocklistEnable=$vdb" 'Windows Security > Device security > Core isolation > Microsoft Vulnerable Driver Blocklist: On.' 'T1068 (BYOVD)'
$latfp = Get-RegValue $polSys 'LocalAccountTokenFilterPolicy'
$s = 'Pass'; if ($latfp -eq 1) { $s = 'Fail' }; Check 'Remote UAC restrictions for local accounts' $s "LocalAccountTokenFilterPolicy=$latfp" 'Set to 0.' 'T1550.002, T1021.002'
$s = 'Pass'; if ($aieLM -eq 1 -or $aieCU -eq 1) { $s = 'Fail' }; Check 'AlwaysInstallElevated off' $s "HKLM=$aieLM HKCU=$aieCU" 'Set both to 0.' 'T1548'
$hideExt = Get-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced' 'HideFileExt'
$s = 'Pass'; if ($hideExt -ne 0) { $s = 'Warn' }; Check 'File extensions visible' $s "HideFileExt=$hideExt" 'File Explorer > View > Show > File name extensions.' 'T1036.007'
$autorun = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
$s = 'Warn'; if ($autorun -eq 255) { $s = 'Pass' }; Check 'AutoRun/AutoPlay off' $s "NoDriveTypeAutoRun=$autorun" 'Settings > Bluetooth & devices > AutoPlay: Off.' 'T1091'
$wsh = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Script Host\Settings' 'Enabled'
$s = 'Warn'; if ("$wsh" -eq '0') { $s = 'Pass' }; Check 'Windows Script Host disabled' $s "Enabled=$wsh" 'Set HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings Enabled=0 (DWORD). Kills .js/.vbs email malware.' 'T1059.005, T1059.007'
$ss = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
$s = 'Pass'; if ($ss -eq 'Off') { $s = 'Fail' }; Check 'SmartScreen' $s "SmartScreenEnabled=$ss" 'App & browser control > Reputation-based protection: all On.' 'T1204.002, T1566.002'
$s = 'Warn'; if ($shadowCount -gt 0) { $s = 'Pass' } elseif ($shadowCount -lt 0) { $s = 'Unknown' }
Check 'Shadow copies / restore points exist' $s "shadow copies: $shadowCount" 'Turn on System Protection for C: and keep an OFFLINE or immutable backup (external drive unplugged, or versioned cloud backup).' 'T1490, T1486'
Check 'Accounts: passkeys / app-based 2FA everywhere' 'Unknown' 'cannot be checked locally' 'Email, Microsoft, Google, GitHub, cloud consoles, banking, domain registrar. Infostealers bypass SMS codes by stealing session cookies, so also sign out of all sessions after any scare.' 'T1539, T1078'

# =====================================================================  REPORT
Step 'Writing report'

$Coverage = @(
    [pscustomobject]@{ Tactic = $T_IA; Checks = 'ISO/IMG/VHD/LNK/OneNote/CHM in Downloads & Outlook cache; mounted images; Office macro/internet-macro/trusted-location settings; ClickFix Win+R history; Office spawning shells; brute-force (4625); vulnerable/end-of-life apps and risky app settings; pending updates (winget); published CVEs for each installed version (NVD + CISA KEV + EPSS)'; Blind = 'The phishing email/web page itself; browser zero-days; trojanised but validly signed installers'; Complement = 'Email filtering, browser auto-update, SmartScreen + Network protection' }
    [pscustomobject]@{ Tactic = $T_EX; Checks = 'LOLBin command lines in processes/autoruns; Prefetch & BAM execution evidence; PowerShell 4104 warnings and history; unsigned recent executables with SHA256 + download URL'; Blind = 'Code that ran and fully cleaned up before Prefetch/BAM recorded it; in-memory only payloads'; Complement = 'Sysmon, script-block logging (enable now for next time)' }
    [pscustomobject]@{ Tactic = $T_PE; Checks = 'Run/RunOnce/Load, Startup, tasks (+event 106), services (+7045), WMI, Winlogon/Notify, IFEO/SilentProcessExit, AppInit/AppCert, LSA packages, print monitors, netsh, Active Setup, COM hijack, Office test, screensaver, PS profiles, BITS, accounts (4720/4732), forced extensions'; Blind = 'Bootkits/UEFI implants; DLL side-loading inside legit signed apps; less common keys (Autoruns covers ~200+ locations)'; Complement = 'Sysinternals Autoruns with VirusTotal check' }
    [pscustomobject]@{ Tactic = $T_PR; Checks = 'Weak ACLs on service binaries/folders; writable machine PATH; unquoted paths; AlwaysInstallElevated; accessibility backdoors; vulnerable drivers; UAC level; admin daily account'; Blind = 'Unpatched kernel/app exploits; token manipulation in memory'; Complement = 'Windows Update, standard user account' }
    [pscustomobject]@{ Tactic = $T_DE; Checks = 'Defender state, exclusions, policy kill-switches, config-change events, AMSI providers; log clearing; disabled security services; firewall profiles + inbound holes; rogue root certs; test-signing; unsigned running drivers; hosts tampering; hidden executables'; Blind = 'Kernel rootkits that hide files/processes from Windows APIs (this script asks Windows, so it can be lied to)'; Complement = 'Microsoft Defender Offline scan (boots outside Windows)' }
    [pscustomobject]@{ Tactic = $T_CA; Checks = 'WDigest; LSASS/SAM dump files; unattend passwords; Credential Manager count; browser cookie/password stores; risky/off-store extensions; secret files (.env, SSH keys, cloud CLI tokens, kdbx, rdp); brute-force'; Blind = 'Keyloggers and clipboard hijackers living in memory; theft that already happened (stolen cookies leave no trace on disk)'; Complement = 'Assume-breach rotation of passwords/tokens if any stealer signal' }
    [pscustomobject]@{ Tactic = $T_DI; Checks = 'Recon tools in Prefetch/processes (SharpHound, AdFind, network scanners); BloodHound output files'; Blind = 'Built-in recon (whoami, net, ipconfig) is indistinguishable from normal use without command-line logging'; Complement = 'Sysmon / process-creation auditing' }
    [pscustomobject]@{ Tactic = $T_LM; Checks = 'RDP/NLA, Remote Assistance, WinRM, Remote Registry, sshd, SMB shares, LocalAccountTokenFilterPolicy, RDP & network logons (4624), PsExec-style services (7045)'; Blind = 'Movement from this PC to others on your network'; Complement = 'Router logs; scan other household PCs too' }
    [pscustomobject]@{ Tactic = $T_CO; Checks = 'Webcam/microphone use by unsigned/flagged apps; large archives staged in Temp/ProgramData/Public'; Blind = 'Screenshots and keystrokes captured in memory'; Complement = 'Webcam indicator LED; privacy settings review' }
    [pscustomobject]@{ Tactic = $T_C2; Checks = 'Remote-access tools (installed/services/running); tunnels; live connections of flagged processes; listening user-folder programs; hosts, proxy, PAC, WinHTTP, DNS servers; DNS cache for dynamic-DNS/tunnels; browser proxy/hijack policies; BITS URLs'; Blind = 'C2 over normal HTTPS to cloud services (Slack/Discord/Google) from a process that looks legit'; Complement = 'Router/DNS filtering (NextDNS, Quad9), Defender Network protection' }
    [pscustomobject]@{ Tactic = $T_XF; Checks = 'DNS cache for paste/file-drop/webhook/Telegram/IP-lookup hosts; rclone/MEGAcmd execution'; Blind = 'Volume of data that left; exfil over HTTPS to common sites'; Complement = 'Router traffic stats; cloud account access logs' }
    [pscustomobject]@{ Tactic = $T_IM; Checks = 'Ransom notes; shadow copies; boot recovery disabled; miners (names, CPU, pool ports); Controlled folder access'; Blind = 'Data destruction in progress on network/cloud drives'; Complement = 'Offline/immutable backups (3-2-1)' }
)
foreach ($c in $Coverage) {
    $c | Add-Member -NotePropertyName ID -NotePropertyValue $TacticId[$c.Tactic]
    $c | Add-Member -NotePropertyName High -NotePropertyValue (@($Findings | Where-Object { $_.Tactic -eq $c.Tactic -and $_.Severity -eq 'High' }).Count)
    $c | Add-Member -NotePropertyName Medium -NotePropertyValue (@($Findings | Where-Object { $_.Tactic -eq $c.Tactic -and $_.Severity -eq 'Medium' }).Count)
}

$sevOrder = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
$nHigh = @($Findings | Where-Object Severity -eq 'High').Count
$nMed  = @($Findings | Where-Object Severity -eq 'Medium').Count
$nLow  = @($Findings | Where-Object Severity -eq 'Low').Count
$nFail = @($Hardening | Where-Object Status -eq 'Fail').Count
$nWarn = @($Hardening | Where-Object Status -eq 'Warn').Count
$verdict = 'No strong compromise signals. Do the hardening items and the next steps for peace of mind.'
if ($nHigh -gt 0) { $verdict = "$nHigh HIGH finding(s). Treat this PC as possibly compromised until each one is explained." }
elseif ($nMed -gt 0) { $verdict = "$nMed item(s) to review. Many will be legitimate software - check each." }
$stealerSignal = @($Findings | Where-Object { $_.Severity -eq 'High' -and $_.Tactic -in $T_CA, $T_C2, $T_XF, $T_IA }).Count -gt 0

$hSorted = @($Hardening | Sort-Object { @{ Fail = 0; Warn = 1; Unknown = 2; Pass = 3 }[$_.Status] })
$AppSorted = @($AppChecks | Sort-Object { @{ Fail = 0; Warn = 1; Unknown = 2; Pass = 3 }[$_.Status] }, App)
$commonGuide = @('Uninstall apps you have not used in the last few months - every installed app is attack surface.',
                 'Install software only from the vendor site, the Microsoft Store or winget; never from ads, download-aggregator sites or links in messages.',
                 'Leave automatic updates on; for apps without auto-update (7-Zip, WinRAR, PuTTY, many dev tools) run "winget upgrade" monthly.',
                 'Never run apps as administrator unless they genuinely need it.',
                 'Turn off "start with Windows" for apps you only use occasionally (Settings > Apps > Startup).',
                 'Do not let apps save passwords locally; keep them in one password manager protected by 2FA.')
$gsb = New-Object System.Text.StringBuilder
$msb = New-Object System.Text.StringBuilder
[void]$msb.AppendLine("# App hardening guide - $env:COMPUTERNAME")
[void]$msb.AppendLine('')
[void]$msb.AppendLine("Generated $($started.ToString('yyyy-MM-dd HH:mm')) by pc_attack_surface_scan.ps1. Only apps found on this PC are listed. Tick items off as you go.")
[void]$msb.AppendLine('')
[void]$msb.AppendLine('## Every app')
foreach ($g in $commonGuide) { [void]$msb.AppendLine("- [ ] $g") }
[void]$gsb.Append('<details open><summary>Every app<span class="sp"><span class="pill">general</span></span></summary><ul class="check">')
foreach ($g in $commonGuide) { [void]$gsb.Append("<li>$(Enc $g)</li>") }
[void]$gsb.Append('</ul></details>')
foreach ($name in $AppGuides.Keys) {
    $first = ($name -split '[ /]')[0]
    $issues = @($AppChecks | Where-Object { ($_.App -eq $name -or $_.App -like "$first*" -or $name -like "*$($_.App)*") -and $_.Status -in 'Fail', 'Warn' })
    $nf = @($issues | Where-Object Status -eq 'Fail').Count
    $nw = @($issues | Where-Object Status -eq 'Warn').Count
    $tag = ''; if ($issues.Count -gt 0) { $tag = " - $nf fail, $nw warn" }
    $openAttr = ''; if ($nf -gt 0) { $openAttr = ' open' }
    $info = $AppFound | Where-Object { $_.App -eq $name } | Select-Object -First 1
    $tagPills = ''
    if ($nf) { $tagPills += "<span class=""pill p-Fail"">$nf fail</span>" }
    if ($nw) { $tagPills += "<span class=""pill p-Warn"">$nw warn</span>" }
    if (-not $tagPills) { $tagPills = '<span class="pill p-OK">no issues found</span>' }
    [void]$gsb.Append("<details$openAttr><summary>$(Enc $name) <span class=""muted"" style=""font-weight:400"">$(Enc $info.Category)$(if ($info.Versions) { ' &middot; ' + (Enc $info.Versions) })</span><span class=""sp"">$tagPills</span></summary>")
    [void]$msb.AppendLine('')
    [void]$msb.AppendLine("## $name")
    if ($info.Versions) { [void]$msb.AppendLine("Installed: $($info.Versions)") }
    if ($issues.Count -gt 0) {
        [void]$gsb.Append('<p><b>Found on this PC:</b></p><ul>')
        [void]$msb.AppendLine('')
        [void]$msb.AppendLine('**Found on this PC:**')
        foreach ($i in $issues) {
            [void]$gsb.Append("<li><span class=""pill p-$($i.Status)"">$(Enc $i.Status)</span> <b>$(Enc $i.Setting)</b>: $(Enc $i.Current) &rarr; $(Enc $i.Fix)</li>")
            [void]$msb.AppendLine("- **$($i.Status)** $($i.Setting): $($i.Current) -> $($i.Fix)")
        }
        [void]$gsb.Append('</ul>')
    }
    [void]$gsb.Append('<p><b>Hardening steps</b></p><ul class="check">')
    [void]$msb.AppendLine('')
    [void]$msb.AppendLine('**Hardening steps:**')
    foreach ($g in @($AppGuides[$name])) { [void]$gsb.Append("<li>$(Enc $g)</li>"); [void]$msb.AppendLine("- [ ] $g") }
    [void]$gsb.Append('</ul></details>')
}
if ($WingetRows.Count -gt 0) {
    [void]$msb.AppendLine('')
    [void]$msb.AppendLine('## Updates available (winget)')
    foreach ($w in $WingetRows) { [void]$msb.AppendLine("- [ ] $($w.Name): $($w.Installed) -> $($w.Available)  (winget upgrade --id $($w.Id))") }
}
$csb = New-Object System.Text.StringBuilder
foreach ($sum in @($CveSummary | Where-Object { $_.KnownFlaws -gt 0 })) {
    $rows = @($CveRows | Where-Object { $_.App -eq $sum.App -and $_.Version -eq $sum.Version })
    $openAttr = ''; if ($sum.Verdict -eq 'High') { $openAttr = ' open' }
    $xp = ''; if ($sum.Exploited -gt 0) { $xp = "<span class=""pill p-YES"">$($sum.Exploited) exploited</span>" }
    [void]$csb.Append("<details$openAttr><summary>$(Enc $sum.App) <span class=""muted"" style=""font-weight:400"">$(Enc $sum.Version)</span><span class=""sp""><span class=""pill p-$($sum.Verdict)"">$($sum.Verdict)</span><span class=""pill"">$($sum.KnownFlaws) CVEs</span>$xp</span></summary>")
    [void]$csb.Append("<div class=""verdict v-$(if ($sum.Verdict -eq 'High') { 'red' } elseif ($sum.Verdict -eq 'Medium') { 'amber' } else { 'green' })"" style=""margin-top:12px;font-size:13.5px""><span class=""vi"">&#10148;</span><span>$(Enc $sum.Fix)</span></div>")
    [void]$csb.Append((ConvertTo-HtmlTable @($rows | Select-Object -First 40) @('CVE', 'CVSS', 'Severity', 'Exploited', 'Ransomware', 'EPSS', 'FixedIn', 'Summary', 'Link')))
    if ($rows.Count -gt 40) { [void]$csb.Append("<p class=""muted"">...and $($rows.Count - 40) more in the CVE CSV.</p>") }
    [void]$csb.Append('</details>')
}
$cveDetailHtml = $csb.ToString()
if ($CveSummary.Count -gt 0 -or $KevHintRows.Count -gt 0) {
    [void]$msb.AppendLine('')
    [void]$msb.AppendLine('## Published vulnerabilities (NVD / CISA KEV / EPSS)')
    if ($cveNote) { [void]$msb.AppendLine("_$($cveNote.Trim())_") }
    foreach ($sum in @($CveSummary | Where-Object { $_.KnownFlaws -gt 0 })) {
        [void]$msb.AppendLine('')
        [void]$msb.AppendLine("### [$($sum.Verdict)] $($sum.App) $($sum.Version)")
        [void]$msb.AppendLine("$($sum.KnownFlaws) flaw(s), $($sum.Exploited) exploited in the wild, highest CVSS $($sum.MaxCVSS), highest EPSS $($sum.MaxEPSS)")
        [void]$msb.AppendLine('')
        [void]$msb.AppendLine("- [ ] **Fix:** $($sum.Fix)")
        foreach ($r in @($CveRows | Where-Object { $_.App -eq $sum.App -and $_.Version -eq $sum.Version } | Select-Object -First 10)) {
            $ex = ''; if ($r.Exploited) { $ex = ' **EXPLOITED**' }
            [void]$msb.AppendLine("  - [$($r.CVE)]($($r.Link)) CVSS $($r.CVSS)$ex, fixed in $($r.FixedIn): $($r.Summary)")
        }
    }
    $aff = @($KevHintRows | Where-Object { $_.Status -ne 'not affected (version is newer)' })
    if ($aff.Count -gt 0) {
        [void]$msb.AppendLine('')
        [void]$msb.AppendLine('### Exploited flaws to verify (apps without a version mapping)')
        foreach ($h in $aff) { [void]$msb.AppendLine("- [ ] [$($h.Status)] $($h.App) $($h.Version): $($h.CVE) $($h.Name) -> $($h.RequiredAction)") }
    }
}
$guideHtml = $gsb.ToString()

$stamp    = $started.ToString('yyyy-MM-dd_HH-mm')
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$htmlPath = Join-Path $OutDir "AttackSurface-$env:COMPUTERNAME-$stamp.html"
$csvPath  = Join-Path $OutDir "AttackSurface-$env:COMPUTERNAME-$stamp-findings.csv"
$elapsed  = [int]((Get-Date) - $started).TotalSeconds

# ---- scores
$kevCount  = @($CveRows | Where-Object { $_.Exploited -eq 'YES' }).Count
$riskScore = [Math]::Min(100, $nHigh * 18 + $nMed * 5 + $nLow + 12 * $kevCount)
$riskBand = 'clean'; $riskTone = 'green'
if ($riskScore -ge 70) { $riskBand = 'critical'; $riskTone = 'red' } elseif ($riskScore -ge 40) { $riskBand = 'elevated'; $riskTone = 'red' } elseif ($riskScore -ge 10) { $riskBand = 'review'; $riskTone = 'amber' }
$hPass = @($Hardening | Where-Object Status -eq 'Pass').Count
$hScored = @($Hardening | Where-Object { $_.Status -in 'Pass', 'Fail', 'Warn' }).Count
$hardScore = 0; if ($hScored) { $hardScore = 100 * ($hPass + 0.5 * $nWarn) / $hScored }
$hardTone = 'red'; if ($hardScore -ge 80) { $hardTone = 'green' } elseif ($hardScore -ge 60) { $hardTone = 'amber' }
$aScored = @($AppChecks | Where-Object { $_.Status -in 'Pass', 'Fail', 'Warn' })
$appScore = 100
if ($aScored.Count) { $appScore = 100 * (@($aScored | Where-Object Status -eq 'Pass').Count + 0.5 * @($aScored | Where-Object Status -eq 'Warn').Count) / $aScored.Count }
$appScore = [Math]::Max(0, $appScore - 8 * @($CveSummary | Where-Object Verdict -eq 'High').Count)
$appTone = 'red'; if ($appScore -ge 80) { $appTone = 'green' } elseif ($appScore -ge 60) { $appTone = 'amber' }
$vClass = 'v-green'; $vIcon = '&#10003;'
if ($nHigh -gt 0) { $vClass = 'v-red'; $vIcon = '!' } elseif ($nMed -gt 0) { $vClass = 'v-amber'; $vIcon = '?' }
$cveApps = @($CveSummary | Where-Object { $_.KnownFlaws -gt 0 })

# ---- hero
$kpi = (New-Kpi $nHigh 'High findings' $(if ($nHigh) { 'red' } else { 'green' }) '#findings') +
       (New-Kpi $nMed 'Medium findings' $(if ($nMed) { 'amber' } else { 'green' }) '#findings') +
       (New-Kpi $nLow 'Low findings' 'blue' '#findings') +
       (New-Kpi $nFail 'Hardening fails' $(if ($nFail) { 'red' } else { 'green' }) '#hardening') +
       (New-Kpi $cveApps.Count 'Vulnerable apps' $(if ($cveApps.Count) { 'amber' } else { 'green' }) '#vulns') +
       (New-Kpi $kevCount 'Exploited CVEs' $(if ($kevCount) { 'red' } else { 'green' }) '#vulns') +
       (New-Kpi $WingetRows.Count 'Updates pending' $(if ($WingetRows.Count) { 'amber' } else { 'green' }) '#apps')
$alertHtml = ''
if ($stealerSignal) { $alertHtml = '<div class="alert"><b>Credential-theft or remote-control signals present.</b> From a different, clean device: change your email password first, then the rest; use "sign out of all sessions" (Google, Microsoft, GitHub, cloud consoles, banking); revoke API keys, PATs and CLI tokens; then clean or reinstall this PC.</div>' }
$hero = @"
<section class="card" id="summary"><div class="hero"><div>
<h1>Attack-surface &amp; compromise assessment</h1>
<div class="meta"><span class="chip"><b>$(Enc $env:COMPUTERNAME)</b></span><span class="chip">user <b>$(Enc $env:USERNAME)</b></span><span class="chip">$(Enc $started.ToString('ddd d MMM yyyy, HH:mm'))</span><span class="chip">administrator <b>$(if ($isAdmin) { 'yes' } else { 'no - partial scan' })</b></span><span class="chip">lookback <b>$RecentDays days</b></span><span class="chip">runtime <b>$elapsed s</b></span><span class="chip">read-only</span><span class="chip">MITRE ATT&amp;CK mapped</span></div>
<div class="verdict $vClass"><span class="vi">$vIcon</span><span>$(Enc $verdict)</span></div>$alertHtml
<div class="kpis">$kpi</div></div>
<div class="gauges">$(New-Gauge $riskScore 'Compromise risk' $riskBand $riskTone)$(New-Gauge $hardScore 'Hardening' 'score' $hardTone)$(New-Gauge $appScore 'App hygiene' 'score' $appTone)</div>
</div></section>
"@

# ---- attack chain heat map
$tiles = New-Object System.Text.StringBuilder
foreach ($c in $Coverage) {
    $low = @($Findings | Where-Object { $_.Tactic -eq $c.Tactic -and $_.Severity -eq 'Low' }).Count
    $cls = 'ok'; $txt = 'clear'
    if ($c.High -gt 0) { $cls = 'hot' } elseif ($c.Medium -gt 0) { $cls = 'warm' }
    $bits = @(); if ($c.High) { $bits += "$($c.High) high" }; if ($c.Medium) { $bits += "$($c.Medium) medium" }; if ($low) { $bits += "$low low" }
    if ($bits.Count) { $txt = $bits -join ' &middot; ' }
    [void]$tiles.Append("<a class=""tile $cls"" href=""#tac-$($c.ID)""><div class=""tid"">$($c.ID)</div><div class=""tn"">$(Enc $c.Tactic)</div><div class=""tc"">$txt</div></a>")
}
$chainBody = "<div class=""heat"">$($tiles.ToString())</div><div class=""legend""><span><i style=""background:var(--red)""></i>high findings</span><span><i style=""background:var(--amber)""></i>medium findings</span><span><i style=""background:var(--green)""></i>clear</span></div>" +
             "<details><summary>What each stage checks, what no script can see, and what covers the gap</summary>$(ConvertTo-HtmlTable $Coverage @('ID','Tactic','High','Medium','Checks','Blind','Complement'))</details>"

# ---- findings by tactic
$fb = New-Object System.Text.StringBuilder
foreach ($tac in $TacticOrder) {
    $rows = @($Findings | Where-Object { $_.Tactic -eq $tac } | Sort-Object { $sevOrder[$_.Severity] })
    $h = @($rows | Where-Object Severity -eq 'High').Count; $m = @($rows | Where-Object Severity -eq 'Medium').Count; $l = @($rows | Where-Object Severity -eq 'Low').Count
    $open = ''; if ($h -gt 0 -or $m -gt 0) { $open = ' open' }
    $pills = ''
    if ($h) { $pills += "<span class=""pill p-High"">$h high</span>" }
    if ($m) { $pills += "<span class=""pill p-Medium"">$m medium</span>" }
    if ($l) { $pills += "<span class=""pill p-Low"">$l low</span>" }
    if (-not $pills) { $pills = '<span class="pill p-OK">clear</span>' }
    [void]$fb.Append("<details id=""tac-$($TacticId[$tac])""$open><summary><span class=""tid"">$($TacticId[$tac])</span>$(Enc $tac)<span class=""sp"">$pills</span></summary>")
    [void]$fb.Append((ConvertTo-HtmlTable $rows @('Severity', 'Technique', 'Item', 'Detail', 'Action') -Empty 'No findings for this stage.'))
    [void]$fb.Append('</details>')
}

# ---- inventory
$ib = New-Object System.Text.StringBuilder
foreach ($k in $Inventory.Keys) {
    $rows = @($Inventory[$k])
    [void]$ib.Append("<details><summary>$(Enc $k)<span class=""sp""><span class=""pill"">$($rows.Count)</span></span></summary>$(ConvertTo-HtmlTable $rows)</details>")
}

# ---- apps, vulnerabilities, guide
$updatesHtml = "<details$(if ($WingetRows.Count) { ' open' })><summary>Updates available via winget<span class=""sp""><span class=""pill $(if ($WingetRows.Count) { 'p-Warn' } else { 'p-OK' })"">$($WingetRows.Count)</span></span></summary>" +
               "$(ConvertTo-HtmlTable $WingetRows @('Name','Id','Installed','Available') -Empty 'Everything winget knows about is up to date.')" +
               $(if ($WingetRows.Count) { '<p class="muted">Update everything: <code>winget upgrade --all</code> (review the list first), or one app: <code>winget upgrade --id &lt;Id&gt;</code>.</p>' } else { '' }) + '</details>'
$appsBody = (ConvertTo-HtmlTable $AppSorted @('Status','App','Setting','Current','Fix') -Empty 'No known apps detected.') + $updatesHtml
$vulnBody = (ConvertTo-HtmlTable $CveSummary @('Verdict','App','Version','KnownFlaws','Exploited','MaxCVSS','MaxEPSS','Fix') -Empty 'No published vulnerabilities matched your installed versions.') + $cveDetailHtml +
            "<details><summary>Exploited flaws in apps without a version mapping (CISA KEV name match)<span class=""sp""><span class=""pill"">$($KevHintRows.Count)</span></span></summary><p class=""muted"">AFFECTED = NVD ranges confirm your version is vulnerable; verify = check the vendor advisory for your version.</p>$(ConvertTo-HtmlTable $KevHintRows @('Status','App','Version','CVE','Name','Added','Ransomware','RequiredAction'))</details>"
$nextBody = @'
<ol class="steps">
<li><b>Microsoft Defender Offline scan</b> &mdash; Windows Security &gt; Virus &amp; threat protection &gt; Scan options. It runs before Windows starts, so rootkits cannot hide from it.</li>
<li><b>Sysinternals Autoruns</b> &mdash; Options &gt; Scan Options &gt; Check VirusTotal.com, then hide Microsoft entries. It covers far more autostart locations than any script.</li>
<li><b>Second-opinion scanner</b> &mdash; Malwarebytes Free or ESET Online Scanner.</li>
<li><b>Watch the network</b> &mdash; run <code>pc_beacon_monitor.ps1</code> for 24-48 hours (including a night) to catch anything calling home.</li>
<li><b>Turn on logging now</b> &mdash; script-block logging, process auditing and Sysmon, so there is evidence if something happens later.</li>
<li><b>Confirmed compromise?</b> Copy documents only (no programs) to an external drive, reset Windows, restore, then rotate every credential from a clean device. Report it to ReportCyber (cyber.gov.au); IDCARE helps with identity theft.</li>
</ol>
'@

$body = $hero +
    (New-Section 'chain' '&#10070;' 'Attack chain overview' 'Each tile is one stage of an attack (MITRE ATT&amp;CK tactic). Click a tile to jump to its findings.' $chainBody) +
    (New-Section 'findings' '&#9888;' 'Findings by tactic' 'Severity is a heuristic &mdash; unsigned does not mean malicious. Search a SHA256 on virustotal.com before deleting anything. Secret-looking strings are redacted.' $fb.ToString() "$($Findings.Count) total") +
    (New-Section 'hardening' '&#9881;' 'Hardening audit' 'Windows security controls, each mapped to the attack techniques it blocks.' (ConvertTo-HtmlTable $hSorted @('Status','Control','Current','Fix','Counters')) "$hPass of $hScored passing") +
    (New-Section 'apps' '&#9638;' 'Installed apps: settings and versions' "$($AppFound.Count) known app(s) checked &middot; $appFails failure(s) &middot; $appWarns warning(s). A tick-box version of the guide is saved next to this report as App-Hardening-Guide .md." $appsBody) +
    (New-Section 'vulns' '&#10038;' 'Published vulnerabilities in your apps' "NIST NVD records matched to your exact versions, CISA Known Exploited Vulnerabilities (attackers use these now) and FIRST EPSS (chance of exploitation in the next 30 days). Fix <b>Exploited = YES</b> and High first. $(Enc $cveNote)" $vulnBody "$(@($CveRows).Count) CVEs") +
    (New-Section 'guide' '&#10004;' 'Hardening guide for your apps' 'Only apps found on this PC. Items marked Fail/Warn were found on this machine.' $guideHtml) +
    (New-Section 'next' '&#10148;' 'Next steps' '' $nextBody) +
    (New-Section 'inventory' '&#9776;' 'Raw inventory' 'Everything collected, grouped by tactic. Cookie, password and secret files are only located &mdash; their contents are never in this report.' $ib.ToString()) +
    "<div class=""footer"">Generated by pc_attack_surface_scan.ps1 on $(Enc $env:COMPUTERNAME) &middot; $(Enc $started.ToString('yyyy-MM-dd HH:mm')) &middot; read-only scan, nothing was changed</div>"

$html = New-Page "Attack-surface scan - $env:COMPUTERNAME" 'PC security report' @('summary|Summary', 'chain|Attack chain', 'findings|Findings', 'hardening|Hardening', 'apps|Apps', 'vulns|Vulnerabilities', 'guide|Guide', 'next|Next steps', 'inventory|Inventory') $body

[IO.File]::WriteAllText($htmlPath, $html, [Text.Encoding]::UTF8)
$mdPath     = Join-Path $OutDir "App-Hardening-Guide-$env:COMPUTERNAME-$stamp.md"
$appCsvPath = Join-Path $OutDir "AttackSurface-$env:COMPUTERNAME-$stamp-apps.csv"
[IO.File]::WriteAllText($mdPath, $msb.ToString(), [Text.Encoding]::UTF8)
$AppSorted | Export-Csv -LiteralPath $appCsvPath -NoTypeInformation -Encoding UTF8
$cveCsvPath = Join-Path $OutDir "AttackSurface-$env:COMPUTERNAME-$stamp-cves.csv"
@($CveRows) | Export-Csv -LiteralPath $cveCsvPath -NoTypeInformation -Encoding UTF8
@($Findings | Sort-Object { [array]::IndexOf($TacticOrder, $_.Tactic) }, { $sevOrder[$_.Severity] }) | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8

$col = 'Green'; if ($nHigh) { $col = 'Red' } elseif ($nMed) { $col = 'Yellow' }
Write-Rule "Scan complete in $elapsed s"
Write-Stat 'Verdict' $verdict $col
Write-Stat 'Findings' ("High {0}    Medium {1}    Low {2}" -f $nHigh, $nMed, $nLow) $col
foreach ($tac in $TacticOrder) {
    $h = @($Findings | Where-Object { $_.Tactic -eq $tac -and $_.Severity -eq 'High' }).Count
    $m = @($Findings | Where-Object { $_.Tactic -eq $tac -and $_.Severity -eq 'Medium' }).Count
    if ($h -or $m) {
        Write-Host ('      ' + $tac.PadRight(24)) -NoNewline -ForegroundColor DarkGray
        Write-Host ("high {0}  medium {1}" -f $h, $m) -ForegroundColor $(if ($h) { 'Red' } else { 'Yellow' })
    }
}
Write-Stat 'Scores' ("Risk {0}/100 ({1})    Hardening {2}/100    App hygiene {3}/100" -f [int]$riskScore, $riskBand, [int]$hardScore, [int]$appScore) $col
Write-Stat 'Hardening' ("{0} pass, {1} fail, {2} warn" -f $hPass, $nFail, $nWarn) $(if ($nFail) { 'Yellow' } else { 'Green' })
Write-Stat 'Apps' ("{0} known apps checked, {1} fail, {2} warn, {3} update(s) pending" -f $AppFound.Count, $appFails, $appWarns, $WingetRows.Count) $(if ($appFails) { 'Yellow' } else { 'Green' })
$cveCol = 'Green'; if (@($cveApps | Where-Object Verdict -eq 'High').Count) { $cveCol = 'Red' } elseif ($cveApps.Count) { $cveCol = 'Yellow' }
Write-Stat 'CVEs' ("{0} published flaw(s) in {1} app version(s), {2} exploited in the wild" -f @($CveRows).Count, $cveApps.Count, $kevCount) $cveCol
foreach ($c in @($cveApps | Select-Object -First 8)) {
    Write-Host ('      [' + $c.Verdict + '] ') -NoNewline -ForegroundColor $(if ($c.Verdict -eq 'High') { 'Red' } elseif ($c.Verdict -eq 'Medium') { 'Yellow' } else { 'Gray' })
    Write-Host "$($c.App) $($c.Version)" -ForegroundColor White
    Write-Host "          $($c.Fix)" -ForegroundColor DarkGray
}
if ($cveNote) { Write-Stat 'Note' $cveNote 'DarkGray' }
Write-Rule 'Files'
Write-Stat 'Report' $htmlPath 'Cyan'
Write-Stat 'App guide' $mdPath
Write-Stat 'CSV' $csvPath
Write-Stat '' $appCsvPath
Write-Stat '' $cveCsvPath
Write-Host ''
Invoke-Item -LiteralPath $htmlPath
