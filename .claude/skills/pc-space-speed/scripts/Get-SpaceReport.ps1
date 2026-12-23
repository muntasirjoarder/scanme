#Requires -Version 5.1
<#
.SYNOPSIS  Read-only: what fills the disks. Drives, cleanable items, dev caches, system files (page file,
           hibernation, restore points, Windows.old, component store with -Deep), WSL/Docker disks, user
           folders, largest folders and files. Compares free space with the previous run.
           Writes output\space-<time>.txt and .csv. Run elevated for system folders. Takes a few minutes.
.EXAMPLE   .\Get-SpaceReport.ps1
.EXAMPLE   .\Get-SpaceReport.ps1 -Deep        # adds the DISM component store analysis (1-3 min more)
#>
[CmdletBinding()]
param([switch]$Deep, [int]$Top = 12, [string]$OutDir)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\Lib.ps1"
$OutDir = Get-OutDir $OutDir
$stamp = Get-Date -Format 'yyyy-MM-dd_HH-mm'
$admin = Test-Admin; if (-not $admin) { Write-Warning 'Not elevated: system folders are counted as 0.' }
$csv = [System.Collections.Generic.List[object]]::new()
function Add-Row($Section, $Name, $Path, [double]$Bytes, $Note) { $csv.Add([pscustomobject]@{ Section = $Section; Name = $Name; Path = $Path; GB = [math]::Round($Bytes / 1GB, 2); Note = $Note }) }
function GB([double]$b) { '{0:N2}' -f ($b / 1GB) }

# ---------- drives
$prev = Get-ChildItem -LiteralPath $OutDir -Filter 'space-*.csv' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime | Select-Object -Last 1
$prevFree = @{}; if ($prev) { Import-Csv -LiteralPath $prev.FullName | Where-Object Section -eq 'Drive' | ForEach-Object { $prevFree[$_.Name] = [double]$_.GB } }
$drives = foreach ($v in Get-Volume | Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Fixed' } | Sort-Object DriveLetter) {
    $media = try { $n = (Get-Partition -DriveLetter $v.DriveLetter).DiskNumber; (Get-PhysicalDisk | Where-Object DeviceId -eq "$n").MediaType } catch { '' }
    $pct = if ($v.Size) { [math]::Round(100 * $v.SizeRemaining / $v.Size) } else { 0 }
    $flag = if ($pct -lt 15 -or ("$($v.DriveLetter):" -eq $env:SystemDrive -and $v.SizeRemaining -lt 20GB)) { 'LOW: keep >= 15% free (and >= 20 GB on the Windows drive)' } else { '' }
    $was = if ($prevFree.ContainsKey("$($v.DriveLetter):")) { '{0:+0.0;-0.0;0} GB' -f ($v.SizeRemaining / 1GB - $prevFree["$($v.DriveLetter):"]) } else { '' }
    Add-Row 'Drive' "$($v.DriveLetter):" '' $v.SizeRemaining "$pct% free"
    [pscustomobject]@{ Drive = "$($v.DriveLetter):"; Label = $v.FileSystemLabel; Media = $media; SizeGB = GB $v.Size; FreeGB = GB $v.SizeRemaining; Free = "$pct%"; 'Since last run' = $was; Note = $flag }
}
Show "Drives$(if ($prev) { " (last run: $($prev.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))" })" $drives

# ---------- cleanable items and dev caches
$rows = foreach ($b in Get-Buckets) {
    $bytes = [int64](($b.Paths | ForEach-Object { Get-DirBytes $_ $b.Age $b.Exclude } | Measure-Object -Sum).Sum)
    if ($b.Area -eq 'DevCache' -and -not $bytes) { continue }
    $note = $b.Note
    if ($b.Area -eq 'DevCache') {
        $where = $b.Paths[0]
        if ($b.Tool -and -not (Get-Command $b.Tool -ErrorAction SilentlyContinue)) { $note = (@('tool not installed: leftover', $note) | Where-Object { $_ }) -join '; ' }
        if ($where -notlike "$env:SystemDrive*") { $note = (@("already on $($where.Substring(0, 2))", $note) | Where-Object { $_ }) -join '; ' }
    }
    if ($b.Admin -and -not $admin) { $note = "needs admin; $note" }
    Add-Row $b.Area $b.Name ($b.Paths -join '; ') $bytes $note
    [pscustomobject]@{ Item = $b.Name; Kind = $b.Area; GB = $(if ($b.Paths.Count) { GB $bytes } else { '?' }); Note = $note }
}
Show 'Cleanable (Clear-Space.ps1) and dev caches (Move-DevCache.ps1 moves them)' $rows

# ---------- system files: settings, never deleted by hand
$sys = [System.Collections.Generic.List[object]]::new()
foreach ($pf in Get-CimInstance Win32_PageFileUsage) {
    $auto = (Get-CimInstance Win32_ComputerSystem).AutomaticManagedPagefile
    $sys.Add([pscustomobject]@{ Item = 'Page file'; Path = $pf.Name; GB = GB ($pf.AllocatedBaseSize * 1MB); Note = "in use now $($pf.CurrentUsage) MB, peak since boot $($pf.PeakUsage) MB; $(if ($auto) { 'Windows-managed' } else { 'custom size' })" })
}
$hib = Get-ChildItem -LiteralPath "$env:SystemDrive\" -Filter 'hiberfil.sys' -Force -ErrorAction SilentlyContinue   # Get-Item can't open it
$sys.Add([pscustomobject]@{ Item = 'Hibernation file'; Path = "$env:SystemDrive\hiberfil.sys"; GB = $(if ($hib) { GB $hib.Length } else { '0' }); Note = $(if ($hib) { 'powercfg /hibernate off removes it (also turns off Fast Startup)' } else { 'off' }) })
$vol = Get-CimInstance Win32_Volume -Filter "DriveLetter='$env:SystemDrive'"
$ss = Get-CimInstance Win32_ShadowStorage -ErrorAction SilentlyContinue | Where-Object { $_.Volume.DeviceID -eq $vol.DeviceID }
if ($ss) { $sys.Add([pscustomobject]@{ Item = 'Restore points'; Path = 'System Volume Information'; GB = GB $ss.UsedSpace; Note = "cap $(GB $ss.MaxSpace) GB; restore points: $(@(Get-CimInstance Win32_ShadowCopy -ErrorAction SilentlyContinue).Count)" }) }
$old = "$env:SystemDrive\Windows.old"
if (Test-Path -LiteralPath $old) { $sys.Add([pscustomobject]@{ Item = 'Previous Windows'; Path = $old; GB = GB (Get-DirBytes $old); Note = 'Settings > System > Storage > Temporary files > Previous Windows installation(s)' }) }
$sys.Add([pscustomobject]@{ Item = 'Installer cache'; Path = "$env:SystemRoot\Installer"; GB = GB (Get-DirBytes "$env:SystemRoot\Installer"); Note = 'never delete: needed to update or remove apps' })
if ($Deep) {
    # DISM waits while Windows is installing updates (TiWorker busy): give up after 5 minutes instead of hanging
    $tmp = [IO.Path]::GetTempFileName()
    $p = Start-Process "$env:SystemRoot\System32\dism.exe" -ArgumentList '/Online /Cleanup-Image /AnalyzeComponentStore' -RedirectStandardOutput $tmp -NoNewWindow -PassThru
    $d = if ($p.WaitForExit(300000)) { Get-Content -LiteralPath $tmp | Where-Object { $_ -match '^\s*(Actual Size|Shared with Windows|Backups and Disabled|Cache and Temporary|Date of Last Cleanup|Number of Reclaimable|Component Store Cleanup Recommended)' } }
         else { $p.Kill(); 'not measured: Windows is busy installing updates, try -Deep later' }
    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
    $sys.Add([pscustomobject]@{ Item = 'Component store (WinSxS)'; Path = "$env:SystemRoot\WinSxS"; GB = ''; Note = ($d | ForEach-Object { $_.Trim() -replace '\s{2,}', ' ' }) -join '; ' })
}
$sys | ForEach-Object { Add-Row 'System' $_.Item $_.Path $(if ("$($_.GB)" -match '^[\d.,]+$') { [double]($_.GB -replace ',', '') * 1GB } else { 0 }) $_.Note }
Show 'System files (change in settings, never delete by hand)' $sys

# ---------- WSL and Docker disks
$vhd = [System.Collections.Generic.List[object]]::new()
foreach ($k in Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction SilentlyContinue) {
    $p = Get-ItemProperty -LiteralPath $k.PSPath
    if (-not $p.BasePath) { continue }
    $file = Join-Path ($p.BasePath -replace '^\\\\\?\\', '') $(if ($p.VhdFileName) { $p.VhdFileName } else { 'ext4.vhdx' })
    $vhd.Add([pscustomobject]@{ Distro = $p.DistributionName; Bytes = (Get-DirBytes $file); Path = $file })
}
Get-ChildItem -LiteralPath "$env:LOCALAPPDATA\Docker" -Recurse -Filter '*.vhdx' -Force -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notin $vhd.Path } |
    ForEach-Object { $vhd.Add([pscustomobject]@{ Distro = 'Docker Desktop'; Bytes = $_.Length; Path = $_.FullName }) }
$vhd | ForEach-Object { Add-Row 'WSL' $_.Distro $_.Path $_.Bytes '' }
Show 'WSL / Docker virtual disks (grow, never shrink by themselves)' ($vhd | Select-Object Distro, @{ n = 'GB'; e = { GB $_.Bytes } }, Path)

# ---------- user folders (real location; OneDrive cloud-only files are not counted)
$usf = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders'
$known = [ordered]@{ Desktop = 'Desktop'; Documents = 'Personal'; Downloads = '{374DE290-123F-4565-9164-39C4925E467B}'; Pictures = 'My Pictures'; Videos = 'My Video'; Music = 'My Music' }
$folders = foreach ($n in $known.Keys) {
    $p = [Environment]::ExpandEnvironmentVariables("$($usf.($known[$n]))"); if (-not $p) { continue }
    $bytes = Get-DirBytes $p
    Add-Row 'Folder' $n $p $bytes ''
    [pscustomobject]@{ Folder = $n; GB = GB $bytes; Path = $p; Note = $(if (-not (Test-Path -LiteralPath $p)) { 'missing' } elseif ($p -match 'OneDrive') { 'OneDrive: use "Free up space" in OneDrive' } elseif ($p -like "$env:SystemDrive*") { 'can move: Properties > Location' } else { '' }) }
}
Show 'User folders' $folders

# ---------- largest folders and files
$big = [System.Collections.Generic.List[object]]::new()
$skipRoot = 'Windows', 'Users', '$Recycle.Bin', 'System Volume Information', 'Recovery', '$WinREAgent', 'Config.Msi', 'Documents and Settings'
$roots = [ordered]@{
    "$env:SystemDrive\" = { Get-ChildItem -LiteralPath "$env:SystemDrive\" -Directory -Force -ErrorAction SilentlyContinue | Where-Object Name -notin $skipRoot }
    $env:USERPROFILE    = { Get-ChildItem -LiteralPath $env:USERPROFILE -Directory -Force -ErrorAction SilentlyContinue | Where-Object Name -ne 'AppData' }
    $env:LOCALAPPDATA   = { Get-ChildItem -LiteralPath $env:LOCALAPPDATA -Directory -Force -ErrorAction SilentlyContinue }
    $env:APPDATA        = { Get-ChildItem -LiteralPath $env:APPDATA -Directory -Force -ErrorAction SilentlyContinue }
}
foreach ($r in $roots.Keys) {
    $sizes = foreach ($d in & $roots[$r]) { if (Test-Link $d) { continue }; [pscustomobject]@{ Folder = $d.FullName; Bytes = (Get-DirBytes $d.FullName -BigFiles $big) } }
    $sizes = @($sizes | Sort-Object Bytes -Descending | Select-Object -First $Top)
    $sizes | ForEach-Object { Add-Row 'Largest' (Split-Path $_.Folder -Leaf) $_.Folder $_.Bytes $r }
    Show "Largest folders in $r" ($sizes | Select-Object @{ n = 'GB'; e = { GB $_.Bytes } }, Folder)
}
$files = @($big | Sort-Object Length -Descending | Select-Object -First 15)
$files | ForEach-Object { Add-Row 'BigFile' $_.Name $_.FullName $_.Length $_.LastWriteTime.ToString('yyyy-MM-dd') }
Show 'Files of 1 GB or more (outside Windows)' ($files | Select-Object @{ n = 'GB'; e = { GB $_.Length } }, @{ n = 'Modified'; e = { $_.LastWriteTime.ToString('yyyy-MM-dd') } }, FullName)

$txt = Join-Path $OutDir "space-$stamp.txt"; $csvPath = Join-Path $OutDir "space-$stamp.csv"
Set-Content -LiteralPath $txt -Value $script:ReportText.ToString() -Encoding UTF8
$csv | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
"`nSaved: $txt`n       $csvPath"
