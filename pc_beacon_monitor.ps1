#Requires -Version 5.1
<#
.SYNOPSIS
    Watches outbound network connections for hours/days and flags malware-style "phone home" traffic.

.DESCRIPTION
    Most malware that survives on a PC has to talk to its operator. It usually does that on a
    schedule ("beaconing": e.g. every 60 s +/- a little jitter), to odd ports, to raw IP addresses,
    to dynamic-DNS / tunnel domains, or keeps one long connection open from an unsigned program.
    Point-in-time scans miss this; watching over time catches it.

    Capture: every -IntervalSeconds the script records each TCP connection (including SYN_SENT =
    failed attempts, and TIME_WAIT = connections that just closed, which catches short beacons),
    which program owns it, whether that program is signed, the DNS name behind the IP, and whether
    you were idle at the time. If Sysmon is installed (recommended) its exact connection (ID 3) and
    DNS (ID 22) events for the same window are added - exact for whatever its config logs.

    Analysis: groups traffic per program + destination, measures how regular the timing is,
    and scores each group. Output: HTML report + CSV findings + raw capture CSV (re-analysable).

    Read-only: it changes no settings, kills nothing, sends nothing anywhere. While running it asks
    Windows not to sleep (use -NoKeepAwake to skip); that request ends when the script ends.
    Press Ctrl+C at any time - the report is still produced from what was captured.

    Run in an ELEVATED PowerShell so it can see which program owns every connection.

.PARAMETER Hours            How long to watch (default 24; include a night when the PC is idle).
.PARAMETER IntervalSeconds  Sampling interval (default 5).
.PARAMETER AnalyzeCsv       Re-analyse an existing capture CSV instead of capturing.
.PARAMETER NoKeepAwake      Allow the PC to sleep (capture pauses while asleep).
.PARAMETER NoReverseDns     Do not reverse-lookup IPs that had no DNS name.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\pc_beacon_monitor.ps1
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\pc_beacon_monitor.ps1 -Hours 48 -IntervalSeconds 3
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\pc_beacon_monitor.ps1 -AnalyzeCsv "$env:USERPROFILE\Desktop\Beacon-Capture-PC-20261222-1200.csv"
#>
[CmdletBinding()]
param(
    [double]$Hours = 24,
    [int]$IntervalSeconds = 5,
    [string]$OutDir = [Environment]::GetFolderPath('Desktop'),
    [string]$AnalyzeCsv,
    [switch]$NoKeepAwake,
    [switch]$NoReverseDns
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($IntervalSeconds -lt 1) { $IntervalSeconds = 1 }

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class BeaconNative {
    [StructLayout(LayoutKind.Sequential)] public struct LASTINPUTINFO { public uint cbSize; public uint dwTime; }
    [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LASTINPUTINFO plii);
    [DllImport("kernel32.dll")] public static extern uint SetThreadExecutionState(uint esFlags);
    public static uint IdleSeconds() {
        LASTINPUTINFO l = new LASTINPUTINFO();
        l.cbSize = (uint)Marshal.SizeOf(l);
        if (!GetLastInputInfo(ref l)) return 0;
        return unchecked((uint)Environment.TickCount - l.dwTime) / 1000;
    }
}
"@ -ErrorAction SilentlyContinue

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

function Step([string]$m) {
    Write-Host ('  ' + [char]0x25B8 + ' ') -NoNewline -ForegroundColor Cyan
    Write-Host $m -ForegroundColor Gray
}

# ------------------------------------------------------------------ shared knowledge
$UserWritableRx = '(?i)\\(AppData|Temp|Tmp|Downloads|Users\\Public|ProgramData|\$Recycle\.Bin)\\'
$TunnelRx = '(?i)(duckdns\.org|no-ip\.(com|org|biz|info)|noip\.com|ddns\.net|hopto\.org|zapto\.org|sytes\.net|myftp\.(org|biz)|serveo\.net|ngrok(-free)?\.(io|app|dev)|trycloudflare\.com|loca\.lt|localtunnel\.me|portmap\.(io|host)|playit\.gg|pinggy\.(io|link)|bore\.pub|\.onion)$'
$DropRx   = '(?i)(pastebin\.com|paste\.ee|hastebin\.com|rentry\.co|transfer\.sh|gofile\.io|file\.io|temp\.sh|catbox\.moe|bashupload\.com|filebin\.net|0x0\.st|webhook\.site|pipedream\.net|mega\.(nz|io)|tmpfiles\.org|ufile\.io|pixeldrain\.com|oshi\.at|api\.telegram\.org|discord(app)?\.com|cdn\.discordapp\.com|ipinfo\.io|ip-api\.com|api\.ipify\.org|icanhazip\.com|ifconfig\.me)$'
$TorPorts   = @(9001, 9030, 9040, 9050, 9051, 9150)
$MinerPorts = @(3333, 4444, 5555, 7777, 14433, 14444, 45560, 45700)
$CommonPorts = @(80, 443, 53, 853, 993, 995, 465, 587, 143, 110, 22, 5222, 5223, 3478, 19302, 8443, 3389)
# Signed programs that legitimately check in on a timer (only trusted when the signature is valid)
$ChattyRx = '(?i)^(chrome|msedge|msedgewebview2|firefox|brave|opera|vivaldi|code|cursor|windsurf|slack|teams|ms-teams|discord|spotify|onedrive|onedrive\.sync\.service|filecoauth|dropbox|googledrivefs|zoom|telegram|whatsapp|signal|steam|steamwebhelper|epicgameslauncher|outlook|olk|searchhost|searchapp|svchost|msmpeng|mssense|nissrv|smartscreen|backgroundtaskhost|runtimebroker|widgets|phoneexperiencehost|nvcontainer|nvdisplay\.container|googleupdate|updater|microsoftedgeupdate|officeclicktorun|1password|bitwarden|tailscaled|tailscale-ipn|docker.*|com\.docker\..*|wsl.*|vmmem.*|python|node|git.*|ssh)$'

$SigCache = @{}
function Get-Sig([string]$Path) {
    if (-not $Path) { return [pscustomobject]@{ Status = 'NoPath'; Signer = '' } }
    if ($SigCache.ContainsKey($Path)) { return $SigCache[$Path] }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { $r = [pscustomobject]@{ Status = 'FileMissing'; Signer = '' } }
    else {
        $s = Get-AuthenticodeSignature -LiteralPath $Path
        $signer = ''
        if ($s.SignerCertificate) { $signer = ($s.SignerCertificate.Subject -replace '^CN="?([^,"]+)"?.*$', '$1') }
        $r = [pscustomobject]@{ Status = [string]$s.Status; Signer = $signer }
    }
    $SigCache[$Path] = $r
    return $r
}
function ConvertTo-Date($v) {
    if ($v -is [datetime]) { return $v }
    return [datetime]::Parse([string]$v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
}
function Test-MsSigner([string]$s) { return [bool]($s -match '(?i)^Microsoft (Windows|Corporation)') }
function Get-BaseDomain([string]$n) {
    if (-not $n) { return '' }
    $p = @($n.TrimEnd('.').ToLower().Split('.'))
    if ($p.Count -le 2) { return ($p -join '.') }
    if ($p[-2] -in 'com', 'net', 'org', 'gov', 'edu', 'co', 'ac', 'asn', 'id', 'or', 'ne') { return ($p[-3..-1] -join '.') }
    return ($p[-2..-1] -join '.')
}
function Test-PrivateIp([string]$ip) { return [bool]($ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|fd[0-9a-f]{2}:|fc[0-9a-f]{2}:)') }

# ------------------------------------------------------------------ capture state
$ipNames  = @{}      # IP -> HashSet of DNS names seen for it
function Add-IpName([string]$ip, [string]$name) {
    if (-not $ip -or -not $name) { return }
    $ip = $ip -replace '^::ffff:', ''
    if (-not $ipNames.ContainsKey($ip)) { $ipNames[$ip] = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase) }
    [void]$ipNames[$ip].Add($name.TrimEnd('.'))
}
function Update-DnsCache {
    foreach ($d in @(Get-DnsClientCache)) { if ([int]$d.Type -in 1, 28 -and $d.Data) { Add-IpName ([string]$d.Data) ([string]$d.Entry) } }
}

$Instances = [System.Collections.Generic.List[object]]::new()
$active    = @{}
$recentClosed = @{}  # "lport|rip|rport" -> time, to avoid double-counting the TIME_WAIT tail
$procCache = @{}
$svcByPid  = @{}
$buffer    = [System.Collections.Generic.List[object]]::new()
$started   = Get-Date
$stamp     = $started.ToString('yyyyMMdd-HHmmss')   # seconds: two runs started in the same minute must not share files
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$captureCsv = Join-Path $OutDir "Beacon-Capture-$env:COMPUTERNAME-$stamp.csv"

function Update-ServiceMap {
    $script:svcByPid = @{}
    foreach ($s in @(Get-CimInstance Win32_Service | Where-Object { $_.ProcessId -gt 0 })) {
        $k = [int]$s.ProcessId
        if (-not $script:svcByPid.ContainsKey($k)) { $script:svcByPid[$k] = [System.Collections.Generic.List[string]]::new() }
        $script:svcByPid[$k].Add([string]$s.Name)
    }
}
function Get-ProcInfo([int]$ProcId) {
    $p = Get-Process -Id $ProcId -ErrorAction SilentlyContinue
    $name = ''; if ($p) { $name = [string]$p.ProcessName }
    if ($procCache.ContainsKey($ProcId) -and $procCache[$ProcId].Name -eq $name) { return $procCache[$ProcId] }
    $path = ''; if ($p) { $path = [string]$p.Path }
    if (-not $path) {
        $cim = Get-CimInstance Win32_Process -Filter "ProcessId=$ProcId"
        if ($cim) { $path = [string]$cim.ExecutablePath; if (-not $name) { $name = ([string]$cim.Name) -replace '\.exe$', '' } }
    }
    if ($ProcId -eq 4) { $name = 'System' }
    $sig = Get-Sig $path
    $svc = ''; if ($svcByPid.ContainsKey($ProcId)) { $svc = ($svcByPid[$ProcId] | Select-Object -First 4) -join ',' }
    $info = [pscustomobject]@{ Name = $name; Path = $path; Sig = $sig.Status; Signer = $sig.Signer; Services = $svc }
    $procCache[$ProcId] = $info
    return $info
}
function Close-Instance($i) {
    if ($ipNames.ContainsKey($i.RemoteAddress)) { $i.Names = (@($ipNames[$i.RemoteAddress]) | Select-Object -First 3) -join ';' }
    $i.End = $i.LastSeen
    $Instances.Add($i)
    $buffer.Add($i)
    $recentClosed["$($i.LocalPort)|$($i.RemoteAddress)|$($i.RemotePort)"] = $i.LastSeen
}
function Save-Buffer {
    if ($buffer.Count -eq 0) { return }
    # a locked file (open in Excel, antivirus) must not end a long watch: keep the rows and retry at the next flush
    try {
        $buffer | Select-Object @{ n = 'Start'; e = { $_.Start.ToString('o') } }, @{ n = 'End'; e = { $_.End.ToString('o') } }, Pid, Process, Path, Signature, Signer, Services, RemoteAddress, RemotePort, LocalPort, Established, TimeWaitOnly, IdleAtStart, Preexisting, Samples, Names, Source |
            Export-Csv -LiteralPath $captureCsv -NoTypeInformation -Encoding UTF8 -Append -ErrorAction Stop
        $buffer.Clear()
    }
    catch { Write-Host "  ! Could not write the capture file, will retry: $($_.Exception.Message)" -ForegroundColor Yellow }
}

# ------------------------------------------------------------------ analysis
function Get-Bursts($times, [double]$gapSec) {
    # collapse connections opened together into one "check-in"
    $out = [System.Collections.Generic.List[datetime]]::new()
    $last = [datetime]::MinValue
    foreach ($t in $times) { if (($t - $last).TotalSeconds -gt $gapSec) { $out.Add($t) }; $last = $t }
    return , $out
}
function Get-Regularity($times, [double]$gapSec) {
    $b = Get-Bursts $times $gapSec
    $n = $b.Count
    $res = [pscustomobject]@{ CheckIns = $n; Median = $null; CV = $null; Regular = $false }
    if ($n -lt 4) { return $res }
    $d = [System.Collections.Generic.List[double]]::new()
    for ($j = 1; $j -lt $n; $j++) { $d.Add(($b[$j] - $b[$j - 1]).TotalSeconds) }
    $sorted = @($d | Sort-Object)
    $median = $sorted[[int][Math]::Floor($sorted.Count / 2)]
    $mean = ($d | Measure-Object -Average).Average
    $var = 0.0; foreach ($x in $d) { $var += ($x - $mean) * ($x - $mean) }
    $sd = [Math]::Sqrt($var / $d.Count)
    $cv = 0.0; if ($mean -gt 0) { $cv = $sd / $mean }
    # robust: share of intervals within 20% of the median (tolerates a few missed samples / sleeps)
    $near = @($d | Where-Object { [Math]::Abs($_ - $median) -le [Math]::Max(0.2 * $median, $gapSec) }).Count / $d.Count
    $res.Median = [Math]::Round($median, 1)
    $res.CV = [Math]::Round($cv, 2)
    $res.Regular = ($n -ge 6 -and $median -ge 10 -and $median -le 21600 -and ($cv -le 0.35 -or $near -ge 0.7))
    return $res
}
function Format-Interval($s) {
    if ($null -eq $s) { return '' }
    if ($s -lt 120) { return "$([int]$s) s" }
    if ($s -lt 7200) { return "$([Math]::Round($s / 60, 1)) min" }
    return "$([Math]::Round($s / 3600, 1)) h"
}
function Get-GroupKey($i) {
    $who = $i.Path; if (-not $who) { $who = $i.Process }
    $dest = [string]$i.RemoteAddress
    if ($i.Names) { $dest = Get-BaseDomain (([string]$i.Names -split ';')[0]) }
    return "$who|$dest|$($i.RemotePort)"
}
function Invoke-Analysis([object[]]$Inst, [datetime]$From, [datetime]$To, [string]$Mode) {
    Step 'Analysing captured traffic'
    $source = 'Polling (sampled every ' + $IntervalSeconds + ' s)'
    $dnsRows = @()

    # Prefer Sysmon's exact records when available
    $sys3 = @()
    if ($Mode -eq 'live') {
        $sys3 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 3; StartTime = $From; EndTime = $To } -MaxEvents 200000 -ErrorAction SilentlyContinue)
        $sys22 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 22; StartTime = $From; EndTime = $To } -MaxEvents 200000 -ErrorAction SilentlyContinue)
        foreach ($e in $sys22) {
            $h = @{}; foreach ($dd in ([xml]$e.ToXml()).Event.EventData.Data) { $h[[string]$dd.Name] = [string]$dd.'#text' }
            foreach ($m in [regex]::Matches($h['QueryResults'], '(\d{1,3}(\.\d{1,3}){3})')) { Add-IpName $m.Value $h['QueryName'] }
            $dnsRows += [pscustomobject]@{ Time = $e.TimeCreated; Image = $h['Image']; Query = $h['QueryName'] }
        }
    }
    if ($sys3.Count -gt 0) {
        # Sysmon logs only what its config includes (e.g. SwiftOnSecurity: user folders, LOLBins, risky ports), so its exact
        # records replace the sampled row for the same connection and the sampled rows for everything else are kept
        $source = "Polling every $IntervalSeconds s + Sysmon event 3 ($($sys3.Count) connections, exact for the programs its config logs)"
        $sysInst = foreach ($e in $sys3) {
            $h = @{}; foreach ($dd in ([xml]$e.ToXml()).Event.EventData.Data) { $h[[string]$dd.Name] = [string]$dd.'#text' }
            if ($h['Initiated'] -ne 'true') { continue }
            $ip = $h['DestinationIp'] -replace '^::ffff:', ''
            if ($ip -match '^(127\.|::1$|0\.0\.0\.0$)') { continue }
            $sig = Get-Sig $h['Image']
            if ($h['DestinationHostname']) { Add-IpName $ip $h['DestinationHostname'] }
            [pscustomobject]@{ Start = $e.TimeCreated; End = $e.TimeCreated; Pid = [int]$h['ProcessId']; Process = ([IO.Path]::GetFileNameWithoutExtension($h['Image'])); Path = $h['Image']
                Signature = $sig.Status; Signer = $sig.Signer; Services = ''; RemoteAddress = $ip; RemotePort = [int]$h['DestinationPort']; LocalPort = [int]$h['SourcePort']
                Established = $true; TimeWaitOnly = $false; IdleAtStart = $false; Preexisting = $false; Samples = 1; Names = $h['DestinationHostname']; Source = 'sysmon' }
        }
        $sysKeys = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($s in @($sysInst)) { [void]$sysKeys.Add("$($s.LocalPort)|$($s.RemoteAddress)|$($s.RemotePort)") }
        $Inst = @(@($Inst) | Where-Object { -not $sysKeys.Contains("$($_.LocalPort)|$(([string]$_.RemoteAddress) -replace '^::ffff:', '')|$($_.RemotePort)") }) + @($sysInst)
    }

    # Normalise types (CSV import gives strings)
    foreach ($i in $Inst) {
        $i.Start = ConvertTo-Date $i.Start; $i.End = ConvertTo-Date $i.End; $i.RemotePort = [int]$i.RemotePort
        foreach ($b in 'Established', 'TimeWaitOnly', 'IdleAtStart', 'Preexisting') { $i.$b = ([string]$i.$b -eq 'True') }
        if (-not $i.Names -and $ipNames.ContainsKey([string]$i.RemoteAddress)) { $i.Names = (@($ipNames[[string]$i.RemoteAddress]) | Select-Object -First 3) -join ';' }
    }

    # TIME_WAIT rows have no owner: attribute them to the program that used the same destination
    $ownerByDest = @{}
    foreach ($i in $Inst) { if (-not $i.TimeWaitOnly -and $i.Path) { $ownerByDest["$($i.RemoteAddress)|$($i.RemotePort)"] = $i } }
    foreach ($i in $Inst) {
        if ($i.TimeWaitOnly) {
            $o = $ownerByDest["$($i.RemoteAddress)|$($i.RemotePort)"]
            if ($o) { $i.Process = $o.Process; $i.Path = $o.Path; $i.Signature = $o.Signature; $i.Signer = $o.Signer; $i.Services = "$($o.Services) (attributed)" }
            else { $i.Process = '(closed before owner seen)' }
        }
    }

    # Reverse DNS for public IPs that never had a name
    $rdns = @{}
    if (-not $NoReverseDns) {
        $raw = @($Inst | Where-Object { -not $_.Names -and -not (Test-PrivateIp $_.RemoteAddress) } | Group-Object RemoteAddress | Sort-Object Count -Descending | Select-Object -First 60)
        foreach ($g in $raw) {
            try { $t = [System.Net.Dns]::GetHostEntryAsync($g.Name); if ($t.Wait(2500)) { $rdns[$g.Name] = $t.Result.HostName } } catch { }
        }
    }

    $Results = [System.Collections.Generic.List[object]]::new()
    $groups = $Inst | Group-Object { Get-GroupKey $_ }
    $hoursTotal = [Math]::Max(0.01, ($To - $From).TotalHours)
    foreach ($g in $groups) {
        $first = $g.Group[0]
        $parts = $g.Name -split '\|'
        $dest = $parts[1]; $port = [int]$parts[2]
        $ips = @($g.Group | Select-Object -ExpandProperty RemoteAddress -Unique)
        $names = @($g.Group | Where-Object { $_.Names } | ForEach-Object { $_.Names -split ';' } | Select-Object -Unique -First 4)
        $isRawIp = ($names.Count -eq 0)
        if ($isRawIp -and $rdns.ContainsKey($ips[0])) { $names = @("rDNS: $($rdns[$ips[0]])") }
        $starts = @($g.Group | Where-Object { -not $_.Preexisting } | ForEach-Object { $_.Start } | Sort-Object)
        $reg = Get-Regularity $starts ([double]($IntervalSeconds * 2 + 1))
        $failed = @($g.Group | Where-Object { -not $_.Established -and -not $_.TimeWaitOnly }).Count
        $longest = 0.0; foreach ($i in $g.Group) { $dur = ($i.End - $i.Start).TotalMinutes; if ($dur -gt $longest) { $longest = $dur } }
        $idleShare = 0; if ($g.Count -gt 0) { $idleShare = [int](100 * @($g.Group | Where-Object { $_.IdleAtStart }).Count / $g.Count) }
        $span = 0.0; if ($starts.Count -gt 1) { $span = ($starts[-1] - $starts[0]).TotalHours }

        $path = [string]$first.Path; $proc = [string]$first.Process
        $sigStatus = [string]$first.Signature; $signer = [string]$first.Signer
        $isMs = Test-MsSigner $signer
        $trust = 'signed'
        if ($isMs) { $trust = 'microsoft' }
        elseif (-not $path) { $trust = 'unknown' }
        elseif ($sigStatus -ne 'Valid') { $trust = 'untrusted' }
        if ($path -and $path -match $UserWritableRx -and $sigStatus -ne 'Valid') { $trust = 'untrusted' }
        $chatty = ($trust -in 'microsoft', 'signed') -and ($proc -match $ChattyRx)
        $private = Test-PrivateIp $ips[0]

        $signals = [System.Collections.Generic.List[string]]::new()
        $score = 0
        if ($reg.Regular) { $signals.Add("regular check-ins every ~$(Format-Interval $reg.Median) (CV $($reg.CV))"); $score += 3 }
        if ($dest -match $TunnelRx) { $signals.Add('dynamic-DNS / tunnel / Tor domain'); $score += 4 }
        if ($dest -match $DropRx) { $signals.Add('paste / file-drop / webhook / messaging-API host'); $score += 2 }
        if ($TorPorts -contains $port) { $signals.Add("Tor port $port"); $score += 4 }
        if ($MinerPorts -contains $port) { $signals.Add("mining-pool / reverse-shell style port $port"); $score += 3 }
        if ($isRawIp -and -not $private -and $proc -notmatch '^(svchost|System)$') { $signals.Add('raw IP address (no DNS name)'); $score += 1 }
        if ($CommonPorts -notcontains $port -and -not $private) { $signals.Add("uncommon port $port"); $score += 1 }
        if ($failed -ge 10) { $signals.Add("$failed failed connection attempts (dead or blocked server)"); $score += 2 }
        if ($longest -ge 60 -and $proc -notmatch $ChattyRx) { $signals.Add("connection held open $([int]$longest) min"); $score += 1 }
        if ($idleShare -ge 60 -and $reg.Regular) { $signals.Add("$idleShare% while you were idle"); $score += 1 }
        if ($trust -eq 'untrusted') { $signals.Add("program not validly signed ($sigStatus)"); $score += 3 }
        if ($path -and $path -match $UserWritableRx) { $signals.Add('program runs from a user-writable folder'); $score += 1 }
        if ($sigStatus -eq 'FileMissing') { $signals.Add('program file has since disappeared'); $score += 2 }

        $sev = 'Info'
        if ($trust -eq 'microsoft' -and $score -lt 4) { $sev = 'Info' }
        elseif ($trust -eq 'untrusted' -and $score -ge 6) { $sev = 'High' }
        elseif ($score -ge 7) { $sev = 'High' }
        elseif ($score -ge 4 -and -not $chatty) { $sev = 'Medium' }
        elseif ($score -ge 3) { $sev = 'Low' }
        if ($chatty -and $sev -eq 'Medium' -and $dest -notmatch $TunnelRx -and $TorPorts -notcontains $port) { $sev = 'Low' }

        $lookup = ''
        if (-not $private) {
            $ipEnc = [uri]::EscapeDataString($ips[0])
            $lookup = "<a href=""https://www.virustotal.com/gui/ip-address/$ipEnc"">VT</a> &middot; <a href=""https://www.abuseipdb.com/check/$ipEnc"">AbuseIPDB</a>"
            if (-not $isRawIp -and $dest -notmatch '^rDNS') { $lookup += " &middot; <a href=""https://www.virustotal.com/gui/domain/$([uri]::EscapeDataString($dest))"">VT domain</a>" }
        }
        $Results.Add([pscustomobject]@{
            Severity = $sev; Score = $score; Program = $proc; Path = $path; Signer = $(if ($signer) { $signer } else { $sigStatus }); Service = [string]$first.Services
            Destination = $dest; Names = ($names -join ', '); IPs = (($ips | Select-Object -First 3) -join ', ') + $(if ($ips.Count -gt 3) { " (+$($ips.Count - 3))" } else { '' })
            Port = $port; Connections = $g.Count; CheckIns = $reg.CheckIns; Interval = (Format-Interval $reg.Median); CV = $reg.CV
            SpanHours = [Math]::Round($span, 1); Idle = "$idleShare%"; Signals = ($signals -join '; '); Lookup = $lookup; Key = $g.Name })
    }

    # DNS-only beacons and tunnelling (Sysmon 22)
    $DnsFindings = [System.Collections.Generic.List[object]]::new()
    foreach ($g in @($dnsRows | Group-Object { "$($_.Image)|$(Get-BaseDomain $_.Query)" })) {
        $img = ($g.Name -split '\|')[0]; $base = ($g.Name -split '\|')[1]
        $sig = Get-Sig $img
        $uniqueSub = @($g.Group | Select-Object -ExpandProperty Query -Unique).Count
        $longLabel = @($g.Group | Where-Object { ($_.Query -split '\.') | Where-Object { $_.Length -ge 40 } }).Count
        $reg = Get-Regularity @($g.Group | ForEach-Object { $_.Time } | Sort-Object) 2
        $sig2 = @()
        if ($uniqueSub -ge 50) { $sig2 += "$uniqueSub unique sub-domains (possible DNS tunnelling)" }
        if ($longLabel -ge 10) { $sig2 += "$longLabel queries with very long labels" }
        if ($reg.Regular -and -not (Test-MsSigner $sig.Signer) -and [IO.Path]::GetFileNameWithoutExtension($img) -notmatch $ChattyRx) { $sig2 += "regular lookups every ~$(Format-Interval $reg.Median)" }
        if ($base -match $TunnelRx) { $sig2 += 'dynamic-DNS / tunnel domain' }
        if ($sig2.Count -eq 0) { continue }
        $sev = 'Medium'; if ($sig.Status -ne 'Valid' -or $uniqueSub -ge 200) { $sev = 'High' }
        $DnsFindings.Add([pscustomobject]@{ Severity = $sev; Program = $img; Signature = $sig.Status; Domain = $base; Queries = $g.Count; Signals = ($sig2 -join '; ') })
    }

    # ---------------------------------------------------------------- report
    $order = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
    $sorted = @($Results | Sort-Object { $order[$_.Severity] }, @{ e = { $_.Score }; Descending = $true }, @{ e = { $_.Connections }; Descending = $true })
    $flagged = @($sorted | Where-Object { $_.Severity -in 'High', 'Medium', 'Low' })
    $nH = @($sorted | Where-Object Severity -eq 'High').Count + @($DnsFindings | Where-Object Severity -eq 'High').Count
    $nM = @($sorted | Where-Object Severity -eq 'Medium').Count + @($DnsFindings | Where-Object Severity -eq 'Medium').Count
    $nL = @($sorted | Where-Object Severity -eq 'Low').Count
    $byProg = @($Inst | Group-Object Process | Sort-Object Count -Descending | Select-Object -First 40 | ForEach-Object {
        $p = $_.Group[0]
        [pscustomobject]@{ Program = $_.Name; Path = $p.Path; Signer = $(if ($p.Signer) { $p.Signer } else { $p.Signature }); Connections = $_.Count
            Destinations = @($_.Group | ForEach-Object { if ($_.Names) { Get-BaseDomain (($_.Names -split ';')[0]) } else { $_.RemoteAddress } } | Select-Object -Unique).Count } })

    $verdict = 'No malware-style network behaviour stood out in this window.'
    if ($nH -gt 0) { $verdict = "$nH HIGH item(s): a program behaved like malware calling home. Investigate each one now." }
    elseif ($nM -gt 0) { $verdict = "$nM item(s) to review. Most will be legitimate updaters or sync clients - confirm each program." }
    $cov = ''
    if ($sys3.Count -eq 0) { $cov = "Sampled every $IntervalSeconds s, so very short connections can be missed (TIME_WAIT tracking recovers most). Install Sysmon for complete, exact capture next time." }
    else { $cov = "Sysmon's exact records were used for the programs its settings file logs; other programs were sampled every $IntervalSeconds s, so their very short connections can be missed." }
    if (-not $isAdmin) { $cov += ' Not elevated: some connections could not be tied to a program.' }

    $htmlPath = Join-Path $OutDir "Beacon-Report-$env:COMPUTERNAME-$stamp.html"
    $csvPath  = Join-Path $OutDir "Beacon-Findings-$env:COMPUTERNAME-$stamp.csv"

    # ---- activity timeline (connections per time bucket; red = traffic from flagged pairs)
    $flagKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $Results) { if ($r.Severity -in 'High', 'Medium') { [void]$flagKeys.Add($r.Key) } }
    $spanMin = [Math]::Max(1, ($To - $From).TotalMinutes)
    $bucketMin = 60
    if ($spanMin -le 240) { $bucketMin = 10 } elseif ($spanMin -le 1440) { $bucketMin = 30 } elseif ($spanMin -gt 4320) { $bucketMin = 120 }
    $nb = [int][Math]::Ceiling($spanMin / $bucketMin)
    if ($nb -gt 180) { $bucketMin = [Math]::Ceiling($spanMin / 180); $nb = [int][Math]::Ceiling($spanMin / $bucketMin) }
    if ($nb -lt 1) { $nb = 1 }
    $tot = New-Object int[] $nb; $flg = New-Object int[] $nb; $idl = New-Object int[] $nb
    foreach ($i in $Inst) {
        $b = [int][Math]::Floor(($i.Start - $From).TotalMinutes / $bucketMin)
        if ($b -lt 0) { $b = 0 }; if ($b -ge $nb) { $b = $nb - 1 }
        $tot[$b]++
        if ($i.IdleAtStart) { $idl[$b]++ }
        if ($flagKeys.Contains((Get-GroupKey $i))) { $flg[$b]++ }
    }
    $max = ($tot | Measure-Object -Maximum).Maximum; if (-not $max) { $max = 1 }
    $bars = [System.Text.StringBuilder]::new()
    for ($b = 0; $b -lt $nb; $b++) {
        $h = Format-Inv ([Math]::Max(1.5, 100 * $tot[$b] / $max))
        $fh = '0'; if ($tot[$b]) { $fh = Format-Inv (100 * $flg[$b] / $tot[$b]) }
        $cls = 'bar'; if ($tot[$b] -and $idl[$b] -gt $tot[$b] / 2) { $cls = 'bar idle' }
        $t0 = $From.AddMinutes($b * $bucketMin).ToString('ddd HH:mm')
        $tip = "$t0 - $($tot[$b]) connection(s)"; if ($flg[$b]) { $tip += ", $($flg[$b]) from flagged programs" }; if ($cls -eq 'bar idle') { $tip += ' (you were away)' }
        [void]$bars.Append("<div class=""$cls"" style=""height:$h%"" title=""$(Enc $tip)""><i style=""height:$fh%""></i></div>")
    }
    $mid = $From.AddMinutes($spanMin / 2)
    $chartBody = "<div class=""chart""><div class=""bars"">$($bars.ToString())</div><div class=""axis""><span>$(Enc $From.ToString('ddd d MMM HH:mm'))</span><span>$(Enc $mid.ToString('ddd HH:mm'))</span><span>$(Enc $To.ToString('ddd d MMM HH:mm'))</span></div></div>" +
                 "<div class=""legend""><span><i style=""background:var(--accent)""></i>connections ($bucketMin-minute buckets)</span><span><i style=""background:var(--accent2);opacity:.5""></i>you were away</span><span><i style=""background:var(--red)""></i>share from flagged programs</span></div>"

    # ---- hero
    $netScore = [Math]::Min(100, $nH * 25 + $nM * 8 + $nL * 2)
    $netTone = 'green'; $netBand = 'quiet'
    if ($netScore -ge 50) { $netTone = 'red'; $netBand = 'suspicious' } elseif ($netScore -ge 15) { $netTone = 'amber'; $netBand = 'review' }
    $capScore = 35; $capBand = 'sampled'; $capTone = 'amber'
    if ($sys3.Count -gt 0) { $capScore = 100; $capBand = 'sysmon'; $capTone = 'green' } elseif ($isAdmin) { $capScore = 70; $capBand = 'sampled' }
    $vClass = 'v-green'; $vIcon = '&#10003;'
    if ($nH -gt 0) { $vClass = 'v-red'; $vIcon = '!' } elseif ($nM -gt 0) { $vClass = 'v-amber'; $vIcon = '?' }
    $nDest = @($Results | Select-Object -ExpandProperty Destination -Unique).Count
    $nProg = @($Inst | Select-Object -ExpandProperty Process -Unique).Count
    $kpi = (New-Kpi $nH 'High' $(if ($nH) { 'red' } else { 'green' }) '#flagged') +
           (New-Kpi $nM 'Medium' $(if ($nM) { 'amber' } else { 'green' }) '#flagged') +
           (New-Kpi $nL 'Low' 'blue' '#flagged') +
           (New-Kpi (@($Inst).Count) 'Connections' 'gray' '#activity') +
           (New-Kpi $nProg 'Programs' 'gray' '#talkers') +
           (New-Kpi $nDest 'Destinations' 'gray' '#all') +
           (New-Kpi ([Math]::Round($hoursTotal, 1)) 'Hours watched' 'gray' '#activity')
    $covHtml = ''; if ($cov) { $covHtml = "<p class=""lead"" style=""margin-top:12px"">$(Enc $cov)</p>" }
    $hero = @"
<section class="card" id="summary"><div class="hero"><div>
<h1>Network beacon monitor</h1>
<div class="meta"><span class="chip"><b>$(Enc $env:COMPUTERNAME)</b></span><span class="chip">$(Enc $From.ToString('ddd d MMM HH:mm')) &rarr; $(Enc $To.ToString('ddd d MMM HH:mm'))</span><span class="chip">source <b>$(Enc $source)</b></span><span class="chip">administrator <b>$(if ($isAdmin) { 'yes' } else { 'no' })</b></span><span class="chip">$($Results.Count) program/destination pairs</span><span class="chip">read-only</span></div>
<div class="verdict $vClass"><span class="vi">$vIcon</span><span>$(Enc $verdict)</span></div>$covHtml
<div class="kpis">$kpi</div></div>
<div class="gauges">$(New-Gauge $netScore 'Network risk' $netBand $netTone)$(New-Gauge $capScore 'Capture quality' $capBand $capTone)</div>
</div></section>
"@
    $howto = @'
<ol class="steps">
<li><b>Identify the program.</b> Is the path software you installed, and is it signed by the vendor you expect?</li>
<li><b>Check the destination.</b> Click VT / AbuseIPDB: known-bad IPs and domains show detections immediately. A brand-new domain, a hosting-provider IP with no name, or a dynamic-DNS name for a "normal" app is suspicious.</li>
<li><b>Check the file.</b> <code>Get-FileHash -Algorithm SHA256 "path"</code> and search the hash on virustotal.com.</li>
<li><b>Still unsure?</b> Block it temporarily with an outbound Windows Firewall rule and see what breaks, or ask the vendor.</li>
<li><b>Confirmed malicious?</b> Disconnect from the network, change passwords from a different device, sign out of all sessions, and reinstall Windows. Report it to ReportCyber (cyber.gov.au).</li>
</ol>
'@
    $dnsBody = '<div class="empty">DNS-level detection needs Sysmon DNS logging (event 22). Install Sysmon to enable it.</div>'
    if ($dnsRows.Count -gt 0) { $dnsBody = ConvertTo-HtmlTable $DnsFindings @('Severity','Program','Signature','Domain','Queries','Signals') -Empty 'No DNS beaconing or tunnelling patterns found.' }
    $allBody = "<details><summary>Show all $($sorted.Count) program/destination pairs</summary>$(ConvertTo-HtmlTable $sorted @('Severity','Program','Destination','Names','IPs','Port','Connections','CheckIns','Interval','CV','Idle','Signals','Signer','Path','Lookup') @('Lookup'))</details>"

    $body = $hero +
        (New-Section 'activity' '&#9636;' 'Activity over time' 'Each bar is one time slice. Malware that phones home keeps a steady red share even in the faded "away" bars, when nobody is using the PC. Hover a bar for details.' $chartBody) +
        (New-Section 'flagged' '&#9888;' 'Flagged traffic' 'Regular = connects on a fixed schedule (CV is timing variation; under 0.35 is machine-like). Idle = share of connections made while nobody used the PC. Signed updaters and sync clients also check in regularly &mdash; what matters is <b>which program</b> and <b>where to</b>.' (ConvertTo-HtmlTable $flagged @('Severity','Program','Destination','Port','CheckIns','Interval','CV','Idle','Signals','IPs','Lookup','Path') @('Lookup') -Empty 'Nothing behaved like malware calling home in this window.') "$($flagged.Count) flagged") +
        (New-Section 'dns' '&#10070;' 'DNS beacons and tunnelling' 'Malware sometimes talks only through DNS lookups. This needs Sysmon.' $dnsBody) +
        (New-Section 'howto' '&#10148;' 'How to check a flagged item' '' $howto) +
        (New-Section 'talkers' '&#9638;' 'Top talkers' 'Programs that made the most connections.' (ConvertTo-HtmlTable $byProg @('Program','Connections','Destinations','Signer','Path'))) +
        (New-Section 'all' '&#9776;' 'All traffic' "Raw capture saved to <span class=""mono"">$(Enc $captureCsv)</span> &mdash; re-analyse any time with <code>-AnalyzeCsv</code>." $allBody) +
        "<div class=""footer"">Generated by pc_beacon_monitor.ps1 on $(Enc $env:COMPUTERNAME) &middot; read-only, nothing was changed</div>"
    $html = New-Page "Beacon monitor - $env:COMPUTERNAME" 'Network beacon monitor' @('summary|Summary', 'activity|Activity', 'flagged|Flagged', 'dns|DNS', 'howto|How to check', 'talkers|Top talkers', 'all|All traffic') $body
    [IO.File]::WriteAllText($htmlPath, $html, [Text.Encoding]::UTF8)
    @($sorted | Select-Object Severity, Score, Program, Path, Signer, Destination, Names, IPs, Port, Connections, CheckIns, Interval, CV, SpanHours, Idle, Signals) | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8

    $col = 'Green'; if ($nH) { $col = 'Red' } elseif ($nM) { $col = 'Yellow' }
    Write-Rule 'Beacon analysis complete'
    Write-Stat 'Verdict' $verdict $col
    Write-Stat 'Findings' ("High {0}    Medium {1}    Low {2}" -f $nH, $nM, $nL) $col
    Write-Stat 'Traffic' ("{0} connections, {1} programs, {2} destinations over {3} h" -f @($Inst).Count, $nProg, $nDest, [Math]::Round($hoursTotal, 1))
    Write-Stat 'Source' $source
    foreach ($f in @($flagged | Where-Object { $_.Severity -in 'High', 'Medium' } | Select-Object -First 10)) {
        Write-Host ('      [' + $f.Severity + '] ') -NoNewline -ForegroundColor $(if ($f.Severity -eq 'High') { 'Red' } else { 'Yellow' })
        Write-Host ("{0} -> {1}:{2}" -f $f.Program, $f.Destination, $f.Port) -ForegroundColor White
        Write-Host ("          {0}" -f $f.Signals) -ForegroundColor DarkGray
    }
    Write-Rule 'Files'
    Write-Stat 'Report' $htmlPath 'Cyan'
    Write-Stat 'Findings CSV' $csvPath
    if ($Mode -eq 'live') { Write-Stat 'Raw capture' $captureCsv }
    Write-Host ''
    Invoke-Item -LiteralPath $htmlPath
}

# ------------------------------------------------------------------ re-analyse mode
if ($AnalyzeCsv) {
    $rows = @(Import-Csv -LiteralPath $AnalyzeCsv)
    if ($rows.Count -eq 0) { Write-Host "No rows in $AnalyzeCsv" -ForegroundColor Red; return }
    $from = ($rows | ForEach-Object { ConvertTo-Date $_.Start } | Measure-Object -Minimum).Minimum
    $to   = ($rows | ForEach-Object { ConvertTo-Date $_.End } | Measure-Object -Maximum).Maximum
    foreach ($r in $rows) { if ($r.Names) { foreach ($n in ($r.Names -split ';')) { Add-IpName $r.RemoteAddress $n } } }
    Invoke-Analysis $rows $from $to 'csv'
    return
}

# ------------------------------------------------------------------ live capture
$end = $started.AddHours($Hours)
Write-Banner 'Network beacon monitor  -  watching for malware calling home' ("$env:COMPUTERNAME  |  until $($end.ToString('ddd HH:mm'))  |  every $IntervalSeconds s  |  Ctrl+C = stop and report")
if (-not $isAdmin) { Write-Host '  ! Not elevated - some connections will not be tied to a program. Re-run as Administrator for best results.' -ForegroundColor Yellow }
if (Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue) { Write-Host '  + Sysmon detected - its exact records will be added to the analysis.' -ForegroundColor Green }
else { Write-Host '  i Tip: Sysmon (Microsoft Sysinternals) makes this exact; without it short connections can slip between samples.' -ForegroundColor DarkGray }
Write-Host '  i Use the PC normally and leave it on overnight - malware is easiest to spot when you are away.' -ForegroundColor DarkGray
Write-Stat 'Raw capture' $captureCsv
Write-Host 
if (-not $NoKeepAwake) { [void][BeaconNative]::SetThreadExecutionState([uint32]2147483649) }   # ES_CONTINUOUS | ES_SYSTEM_REQUIRED

Update-ServiceMap; Update-DnsCache
$lastDns = Get-Date; $lastSvc = Get-Date; $lastFlush = Get-Date; $lastStatus = Get-Date
$firstSample = $true
try {
    while ((Get-Date) -lt $end) {
        $tick = Get-Date
        $idle = $false; try { $idle = ([BeaconNative]::IdleSeconds() -ge 600) } catch { }
        $seen = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($c in @(Get-NetTCPConnection -State Established, SynSent, TimeWait -ErrorAction SilentlyContinue)) {
            $ra = [string]$c.RemoteAddress
            if ($ra -match '^(127\.|::1$|0\.0\.0\.0$|::$)') { continue }
            $state = [string]$c.State
            $ownerPid = [int]$c.OwningProcess
            if ($state -eq 'TimeWait') {
                $tail = "$($c.LocalPort)|$ra|$($c.RemotePort)"
                if ($recentClosed.ContainsKey($tail)) { continue }      # tail of a connection we already recorded
                $ownerPid = 0
            }
            $k = "$ownerPid|$($c.LocalPort)|$ra|$($c.RemotePort)"
            [void]$seen.Add($k)
            if ($active.ContainsKey($k)) {
                $i = $active[$k]; $i.LastSeen = $tick; $i.Samples++
                if ($state -eq 'Established') { $i.Established = $true }
                continue
            }
            if ($ownerPid -gt 0) { $pinfo = Get-ProcInfo $ownerPid } else { $pinfo = [pscustomobject]@{ Name = '(closed)'; Path = ''; Sig = 'NoPath'; Signer = ''; Services = '' } }
            $active[$k] = [pscustomobject]@{
                Start = $tick; End = $tick; LastSeen = $tick; Pid = $ownerPid; Process = $pinfo.Name; Path = $pinfo.Path; Signature = $pinfo.Sig; Signer = $pinfo.Signer
                Services = $pinfo.Services; RemoteAddress = $ra; RemotePort = [int]$c.RemotePort; LocalPort = [int]$c.LocalPort
                Established = ($state -eq 'Established'); TimeWaitOnly = ($state -eq 'TimeWait'); IdleAtStart = $idle; Preexisting = $firstSample
                Samples = 1; Names = ''; Source = 'poll' }
        }
        foreach ($k in @($active.Keys)) { if (-not $seen.Contains($k)) { Close-Instance $active[$k]; $active.Remove($k) } }
        $firstSample = $false

        if (((Get-Date) - $lastDns).TotalSeconds -ge 30) {
            Update-DnsCache; $lastDns = Get-Date
            foreach ($rk in @($recentClosed.Keys)) { if (((Get-Date) - $recentClosed[$rk]).TotalMinutes -gt 10) { $recentClosed.Remove($rk) } }
        }
        if (((Get-Date) - $lastSvc).TotalMinutes -ge 10) { Update-ServiceMap; $lastSvc = Get-Date }
        if (((Get-Date) - $lastFlush).TotalSeconds -ge 60) { Save-Buffer; $lastFlush = Get-Date }
        if (((Get-Date) - $lastStatus).TotalMinutes -ge 15) {
            $lastStatus = Get-Date
            $el = (Get-Date) - $started
            $pct = [int][Math]::Min(100, 100 * $el.TotalMinutes / [Math]::Max(1, ($end - $started).TotalMinutes))
            $filled = [int]($pct / 5)
            $barTxt = ([string][char]0x2588) * $filled + ([string][char]0x2591) * (20 - $filled)
            Write-Host ('  ' + $barTxt + ' ') -NoNewline -ForegroundColor Cyan
            Write-Host ("{0,3}%  {1}h{2:00}m  {3} connections  {4} open  {5} programs" -f $pct, [int][Math]::Floor($el.TotalHours), $el.Minutes, ($Instances.Count + $active.Count), $active.Count, @($procCache.Values | Select-Object -ExpandProperty Name -Unique).Count) -ForegroundColor DarkGray
        }
        $sleep = $IntervalSeconds - ((Get-Date) - $tick).TotalSeconds
        if ($sleep -gt 0) { Start-Sleep -Milliseconds ([int]($sleep * 1000)) }
    }
}
finally {
    foreach ($k in @($active.Keys)) { Close-Instance $active[$k] }
    $active.Clear()
    Save-Buffer
    if (-not $NoKeepAwake) { [void][BeaconNative]::SetThreadExecutionState([uint32]2147483648) }   # back to normal sleep behaviour
    Update-DnsCache
    if ($Instances.Count -gt 0) { Invoke-Analysis @($Instances.ToArray()) $started (Get-Date) 'live' }
    else { Write-Host 'No outbound connections were recorded.' -ForegroundColor Yellow }
}
