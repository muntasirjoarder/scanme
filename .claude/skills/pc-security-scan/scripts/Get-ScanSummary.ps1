#Requires -Version 5.1
<#
.SYNOPSIS  Read-only. Summarises the newest scan in output\ and compares it with the previous run:
           severity counts, High/Medium by technique, High/Medium details, failing hardening checks, unused apps.
.EXAMPLE   .\Get-ScanSummary.ps1
#>
[CmdletBinding()]
param([string]$OutDir)
if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot '..\..\..\..\output' }

$runs = @(Get-ChildItem -LiteralPath $OutDir -Filter 'AttackSurface-*-findings.csv' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
if (-not $runs) { throw "No scan results in $OutDir - run Invoke-Scan.ps1 first." }
$stem = $runs[0].FullName -replace '-findings\.csv$', ''
$new  = @(Import-Csv -LiteralPath $runs[0].FullName)
$old  = @(); if ($runs.Count -gt 1) { $old = @(Import-Csv -LiteralPath $runs[1].FullName) }

function Format-Sev($rows) { ($rows | Group-Object Severity | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ' }
function Select-HM($rows) { @($rows | Where-Object Severity -in 'High', 'Medium') }
function Limit([string]$s, [int]$n) { $s = $s -replace '\s+', ' '; if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s } }

"== Latest:   $($runs[0].Name)  -> $($new.Count) findings ($(Format-Sev $new))"
if ($old) { "== Previous: $($runs[1].Name)  -> $($old.Count) findings ($(Format-Sev $old))" }

"`n== High/Medium by technique$(if ($old) { ' (previous -> latest)' })"
$hmNew = Select-HM $new; $hmOld = Select-HM $old
foreach ($t in @(($hmNew + $hmOld) | Select-Object -ExpandProperty Technique -Unique)) {
    $n = @($hmNew | Where-Object Technique -eq $t).Count
    if ($old) { '{0,4} -> {1,-4} {2}' -f @($hmOld | Where-Object Technique -eq $t).Count, $n, $t } else { '{0,4}  {1}' -f $n, $t }
}

"`n== High/Medium details (PowerShell script blocks grouped by their opening text)"
$psRx = 'T1059\.001 Suspicious PowerShell'
$hmNew | Where-Object Technique -match $psRx | Group-Object { Limit $_.Detail 70 } | Sort-Object Count -Descending | ForEach-Object { '  {0,3}x script block: {1}' -f $_.Count, $_.Name }
$hmNew | Where-Object Technique -notmatch $psRx | ForEach-Object { '  [{0}] {1} | {2} | {3}' -f $_.Severity, $_.Technique, (Limit $_.Item 90), (Limit $_.Detail 200) }

$htmlPath = "$stem.html"
if (Test-Path -LiteralPath $htmlPath) {
    $html = Get-Content -LiteralPath $htmlPath -Raw
    $i = $html.IndexOf('id="hardening"')
    if ($i -ge 0) {
        $sec = $html.Substring($i); $sec = $sec.Substring(0, [Math]::Max(0, $sec.IndexOf('</table>')))
        "`n== Hardening checks not passing"
        [regex]::Matches($sec, '<tr data-sev="(Fail|Warn|Unknown)"><td>.*?</td><td>(.*?)</td><td>(.*?)</td><td>(.*?)</td>') |
            ForEach-Object { [Net.WebUtility]::HtmlDecode(('  {0,-7} {1} | {2} | fix: {3}' -f $_.Groups[1].Value, $_.Groups[2].Value, (Limit $_.Groups[3].Value 80), (Limit $_.Groups[4].Value 110))) }
    }
}

$appsPath = "$stem-apps.csv"
if (Test-Path -LiteralPath $appsPath) {
    $apps = @(Import-Csv -LiteralPath $appsPath)
    "`n== App checks: $(@($apps | Where-Object Status -eq 'Fail').Count) fail, $(@($apps | Where-Object Status -eq 'Warn').Count) warn"
    $apps | Where-Object Status -eq 'Fail' | ForEach-Object { '  FAIL {0} | {1} | {2}' -f $_.App, $_.Setting, (Limit $_.Current 100) }
    $unused = @($apps | Where-Object Setting -eq 'Not used recently')
    "`n== Apps not used in 90+ days: $($unused.Count)"
    $unused | Sort-Object Current, App | ForEach-Object { '  {0,-50} {1}' -f $_.App, $_.Current }
    if (@($apps | Where-Object { $_.App -eq 'Unused apps' -and $_.Status -eq 'Unknown' }).Count) { '  (not checked: the scan was not elevated)' }
}
