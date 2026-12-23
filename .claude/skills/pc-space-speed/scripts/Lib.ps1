# Shared helpers for the pc-space-speed scripts. Dot-source:  . "$PSScriptRoot\Lib.ps1"

function Get-OutDir([string]$OutDir) {
    if (-not $OutDir) { $OutDir = Join-Path $PSScriptRoot '..\..\..\..\output' }
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
    (Resolve-Path -LiteralPath $OutDir).Path
}
function Test-Admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }

# ---------- report output: printed and kept for the .txt copy
$script:ReportText = [System.Text.StringBuilder]::new()
function Show([string]$Title, $Rows, [string[]]$Props) {
    $p = @{}; if ($Props) { $p.Property = $Props }
    $body = if (@($Rows).Count) { (@($Rows) | Format-Table @p -AutoSize -Wrap | Out-String -Width 260).TrimEnd() } else { '  (none)' }
    $null = $script:ReportText.AppendLine("`n== $Title").AppendLine($body)
    "`n== $Title"; $body
}

# ---------- sizes and deletion
$CloudOnly = 0x400000 -bor 0x40000 -bor 0x1000   # RecallOnDataAccess, RecallOnOpen, Offline: OneDrive files not on this disk
function Test-Link([IO.FileSystemInfo]$e) {
    # junctions and symlinks only: OneDrive folders are reparse points too but hold real files
    [bool](($e.Attributes -band [IO.FileAttributes]::ReparsePoint) -and (Get-Item -LiteralPath $e.FullName -Force -ErrorAction SilentlyContinue).LinkType)
}
function Get-DirBytes {
    # bytes on this disk; never follows links (no double counting, no loops); optional list of files >= $BigMin
    param([string]$Path, [int]$OlderThanDays = 0, [string[]]$Exclude = @(), [System.Collections.Generic.List[object]]$BigFiles, [int64]$BigMin = 1GB)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return [int64]0 }
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer) { return [int64]$item.Length }
    $cut = (Get-Date).AddDays(-$OlderThanDays); $sum = [int64]0
    $stack = [System.Collections.Generic.Stack[IO.DirectoryInfo]]::new(); $stack.Push([IO.DirectoryInfo]::new($item.FullName))
    while ($stack.Count) {
        $d = $stack.Pop()
        try { $entries = @($d.EnumerateFileSystemInfos()) } catch { continue }   # access denied
        foreach ($e in $entries) {
            if ($e.Name -in $Exclude) { continue }
            # link check on folders only: every OneDrive file is a reparse point, and a file link adds ~0 bytes
            if ($e -is [IO.DirectoryInfo]) { if (-not (Test-Link $e)) { $stack.Push($e) }; continue }
            if (([int]$e.Attributes -band $CloudOnly) -or ($OlderThanDays -and $e.LastWriteTime -ge $cut)) { continue }
            $sum += $e.Length
            if ($null -ne $BigFiles -and $e.Length -ge $BigMin) { $BigFiles.Add($e) }
        }
    }
    $sum
}
function Clear-DirContents {
    # deletes what is inside $Path, never $Path itself: files older than N days, then empty folders.
    # Links are left alone (never followed); files in use are skipped.
    param([string]$Path, [int]$OlderThanDays = 0, [string[]]$Exclude = @())
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return }
    $full = (Get-Item -LiteralPath $Path -Force).FullName.TrimEnd('\')
    $never = @($env:SystemDrive, $env:SystemRoot, $env:USERPROFILE, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:LOCALAPPDATA, $env:APPDATA, "$env:SystemDrive\Users") | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
    if ($full -in $never -or $full -match '^[A-Za-z]:$') { throw "refusing to empty $full" }
    $cut = (Get-Date).AddDays(-$OlderThanDays); $dirs = [System.Collections.Generic.List[IO.DirectoryInfo]]::new()
    $stack = [System.Collections.Generic.Stack[IO.DirectoryInfo]]::new(); $stack.Push([IO.DirectoryInfo]::new($full))
    while ($stack.Count) {
        $d = $stack.Pop()
        try { $entries = @($d.EnumerateFileSystemInfos()) } catch { continue }
        foreach ($e in $entries) {
            if ($e.Name -in $Exclude -or (Test-Link $e)) { continue }
            if ($e -is [IO.DirectoryInfo]) { $stack.Push($e); $dirs.Add($e); continue }
            if ($OlderThanDays -and $e.LastWriteTime -ge $cut) { continue }
            try { if ($e.IsReadOnly) { $e.IsReadOnly = $false }; $e.Delete() } catch { }   # in use or denied: leave it
        }
    }
    # deepest first; the time is the one read before any deletion; a folder that is not empty stays
    foreach ($x in ($dirs | Sort-Object { $_.FullName.Length } -Descending)) {
        if ($OlderThanDays -and $x.LastWriteTime -ge $cut) { continue }
        try { $x.Delete() } catch { }
    }
}
function New-PrivateDir([string]$Path) {
    # other drives often let every account write (E:\ grants Authenticated Users Modify): data moved there
    # gets a folder only this user, SYSTEM and Administrators can open, like the profile it came from
    if (Test-Path -LiteralPath $Path) { return }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    icacls $Path /inheritance:r /grant:r "*${me}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /q | Out-Null
    if ($LASTEXITCODE) { throw "could not restrict $Path (icacls exit $LASTEXITCODE)" }
}
function Clear-Path([string]$Path, [int]$OlderThanDays = 0, [string[]]$Exclude = @()) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) { Remove-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue }
    else { Clear-DirContents $Path $OlderThanDays $Exclude }
}

# ---------- what can be cleaned or moved
function Get-EnvPath([string]$Name) {   # a location the user already set wins over the default
    foreach ($s in 'Process', 'User', 'Machine') { $v = [Environment]::GetEnvironmentVariable($Name, $s); if ($v) { return [Environment]::ExpandEnvironmentVariables($v) } }
}
function Get-Buckets {
    $la = $env:LOCALAPPDATA; $up = $env:USERPROFILE; $w = $env:SystemRoot; $wer = "$env:ProgramData\Microsoft\Windows\WER"
    $list = @(
        @{ Name = 'UserTemp'; Area = 'Clean'; Paths = @($env:TEMP); Age = 2; Exclude = @('claude'); Note = 'your temp files older than 2 days (Claude Code''s folder skipped)' }
        @{ Name = 'WindowsTemp'; Area = 'Clean'; Paths = @("$w\Temp"); Age = 2; Admin = $true; Note = 'Windows temp files older than 2 days' }
        @{ Name = 'UpdateDownloads'; Area = 'Clean'; Paths = @("$w\SoftwareDistribution\Download"); Admin = $true; How = 'stop update services, empty folder, start them again'; Note = 'downloaded Windows updates; fetched again if needed'
           Cmd = { $run = @(Get-Service wuauserv, bits | Where-Object Status -eq 'Running'); $run | Stop-Service -Force; try { Clear-DirContents "$env:SystemRoot\SoftwareDistribution\Download" } finally { $run | Start-Service } } }
        @{ Name = 'DeliveryOptimization'; Area = 'Clean'; Paths = @("$w\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"); Admin = $true; Cmd = { Delete-DeliveryOptimizationCache -Force }; How = 'Delete-DeliveryOptimizationCache'; Note = 'update pieces shared with other PCs' }
        @{ Name = 'ErrorReports'; Area = 'Clean'; Paths = @("$wer\ReportArchive", "$wer\ReportQueue", "$la\CrashDumps", "$w\Minidump", "$w\LiveKernelReports", "$w\MEMORY.DMP"); Admin = $true; Note = 'crash dumps and error reports (keep them if a crash is being investigated)' }
        @{ Name = 'RecycleBin'; Area = 'Clean'; Paths = @("$env:SystemDrive\`$Recycle.Bin"); Admin = $true; Cmd = { Clear-RecycleBin -DriveLetter "$($env:SystemDrive[0])" -Force -ErrorAction SilentlyContinue }; How = 'Clear-RecycleBin'; Note = 'Recycle Bin on C:, all accounts: the user may want something back' }
        @{ Name = 'ComponentStore'; Area = 'Clean'; Paths = @(); Admin = $true; Cmd = { & "$env:SystemRoot\System32\dism.exe" /Online /Cleanup-Image /StartComponentCleanup /NoRestart | Out-Null }; How = 'DISM /StartComponentCleanup'; Note = 'superseded Windows components; size only with -Deep; takes 5-15 min' }
        # dev caches. Tool + Clean: the tool's own clean command. Mode clear: refilled on demand; move: slow to download again
        @{ Name = 'npm'; Area = 'DevCache'; Paths = @("$la\npm-cache"); EnvVar = 'NPM_CONFIG_CACHE'; Tool = 'npm'; Clean = @('cache', 'clean', '--force'); Mode = 'clear' }
        @{ Name = 'pip'; Area = 'DevCache'; Paths = @("$la\pip\Cache"); EnvVar = 'PIP_CACHE_DIR'; Tool = 'pip'; Clean = @('cache', 'purge'); Mode = 'clear' }
        @{ Name = 'uv'; Area = 'DevCache'; Paths = @("$la\uv\cache"); EnvVar = 'UV_CACHE_DIR'; Tool = 'uv'; Clean = @('cache', 'clean'); Mode = 'clear' }
        @{ Name = 'yarn'; Area = 'DevCache'; Paths = @("$la\Yarn\Cache"); EnvVar = 'YARN_CACHE_FOLDER'; Tool = 'yarn'; Clean = @('cache', 'clean'); Mode = 'clear' }
        @{ Name = 'bun'; Area = 'DevCache'; Paths = @("$up\.bun\install\cache"); EnvVar = 'BUN_INSTALL_CACHE_DIR'; Tool = 'bun'; Clean = @('pm', 'cache', 'rm'); Mode = 'clear' }
        @{ Name = 'nuget'; Area = 'DevCache'; Paths = @("$up\.nuget\packages"); EnvVar = 'NUGET_PACKAGES'; Tool = 'dotnet'; Clean = @('nuget', 'locals', 'global-packages', '--clear'); Mode = 'clear' }
        @{ Name = 'go'; Area = 'DevCache'; Paths = @("$up\go\pkg\mod"); EnvVar = 'GOMODCACHE'; Tool = 'go'; Clean = @('clean', '-modcache'); Mode = 'clear' }
        @{ Name = 'conda'; Area = 'DevCache'; Paths = @("$up\miniconda3\pkgs", "$up\anaconda3\pkgs", "$up\.conda\pkgs"); EnvVar = 'CONDA_PKGS_DIRS'; Tool = 'conda'; Clean = @('clean', '--all', '-y'); Mode = 'clear' }
        @{ Name = 'playwright'; Area = 'DevCache'; Paths = @("$la\ms-playwright"); EnvVar = 'PLAYWRIGHT_BROWSERS_PATH'; Mode = 'move'; Note = 'browsers for Playwright (and its MCP server); moved, not re-downloaded' }
        @{ Name = 'puppeteer'; Area = 'DevCache'; Paths = @("$up\.cache\puppeteer"); EnvVar = 'PUPPETEER_CACHE_DIR'; Mode = 'move'; Note = 'browsers for Puppeteer' }
        @{ Name = 'electron'; Area = 'DevCache'; Paths = @("$la\electron\Cache"); EnvVar = 'ELECTRON_CACHE'; Mode = 'clear' }
        @{ Name = 'cpptools'; Area = 'DevCache'; Paths = @("$la\Microsoft\vscode-cpptools\ipch"); Mode = 'clear'; Note = 'VS Code C/C++ IntelliSense cache; rebuilt as needed (cap: C_Cpp.intelliSenseCacheSize)' }
        @{ Name = 'huggingface'; Area = 'DevCache'; Paths = @("$up\.cache\huggingface"); EnvVar = 'HF_HOME'; Mode = 'move'; Note = 'downloaded AI models' }
        @{ Name = 'ollama'; Area = 'DevCache'; Paths = @("$up\.ollama\models"); EnvVar = 'OLLAMA_MODELS'; Tool = 'ollama'; Mode = 'move'; Note = 'downloaded AI models' }
        @{ Name = 'gradle'; Area = 'DevCache'; Paths = @("$up\.gradle"); EnvVar = 'GRADLE_USER_HOME'; Mode = 'move'; Note = 'Gradle home (caches and settings)' }
    )
    foreach ($h in $list) {
        $o = [pscustomobject]@{ Name = $h.Name; Area = $h.Area; Paths = @($h.Paths); Age = [int]$h.Age; Exclude = @($h.Exclude); Admin = [bool]$h.Admin
                                Cmd = $h.Cmd; How = $h.How; EnvVar = $h.EnvVar; Tool = $h.Tool; Clean = $h.Clean; Mode = $h.Mode; Note = $h.Note }
        if ($o.EnvVar) { $v = Get-EnvPath $o.EnvVar; if ($v) { $o.Paths = @($v) } }
        $o
    }
}

# ---------- startup entries (Task Manager's Startup tab)
$ApprovedRoot = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
function New-StartupEntry([string]$Where, [string]$Name, [string]$Command, [string]$Approved) {
    $raw = (Get-ItemProperty -LiteralPath $Approved -Name $Name -ErrorAction SilentlyContinue).$Name
    # Task Manager's switch: no value or an even first byte = on, odd = off
    [pscustomobject]@{ Where = $Where; Name = $Name; Enabled = (-not $raw -or ($raw[0] % 2 -eq 0)); Command = $Command; Approved = $Approved
                       Raw = $(if ($raw) { [BitConverter]::ToString([byte[]]$raw) } else { '' }) }
}
function Get-StartupEntries {
    $runs = @(
        @{ Where = 'HKCU Run'; Key = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Approved = "HKCU:\$ApprovedRoot\Run" }
        @{ Where = 'HKLM Run'; Key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'; Approved = "HKLM:\$ApprovedRoot\Run" }
        @{ Where = 'HKLM Run32'; Key = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Approved = "HKLM:\$ApprovedRoot\Run32" }
    )
    foreach ($r in $runs) {
        $k = Get-Item -LiteralPath $r.Key -ErrorAction SilentlyContinue; if (-not $k) { continue }
        foreach ($n in $k.GetValueNames() | Where-Object { $_ }) { New-StartupEntry $r.Where $n "$($k.GetValue($n))" $r.Approved }
    }
    $shell = New-Object -ComObject Shell.Application
    foreach ($f in @(@{ Where = 'User Startup'; Dir = [Environment]::GetFolderPath('Startup'); Approved = "HKCU:\$ApprovedRoot\StartupFolder" },
                     @{ Where = 'Common Startup'; Dir = [Environment]::GetFolderPath('CommonStartup'); Approved = "HKLM:\$ApprovedRoot\StartupFolder" })) {
        if (-not $f.Dir) { continue }
        foreach ($i in Get-ChildItem -LiteralPath $f.Dir -File -Force -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini') {
            $cmd = $i.FullName
            if ($i.Extension -eq '.lnk') { try { $cmd = $shell.NameSpace($i.DirectoryName).ParseName($i.Name).GetLink.Path } catch { } }
            New-StartupEntry $f.Where $i.Name $cmd $f.Approved
        }
    }
}

# ---------- programs
function Get-ExePath([string]$Command) {
    $c = [Environment]::ExpandEnvironmentVariables("$Command").Trim()
    if ($c -match '^"([^"]+)"') { return $Matches[1] }
    if ($c -match '^(.+?\.(exe|com|bat|cmd|lnk|ps1|vbs|js))(\s|$)') { return $Matches[1] }
    ($c -split '\s')[0]
}
$script:PubCache = @{}
function Get-Publisher([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) { return '(file missing)' }
    if (-not $script:PubCache.ContainsKey($Path)) {
        $s = try { Get-AuthenticodeSignature -LiteralPath $Path } catch { $null }   # e.g. Store app aliases can't be opened
        $script:PubCache[$Path] = if (-not $s) { '(unreadable)' } elseif ($s.Status -ne 'Valid') { "(unsigned: $($s.Status))" }
                                  elseif ($s.SignerCertificate.Subject -match 'O="?([^",]+)') { $Matches[1] } else { $s.SignerCertificate.Subject }
    }
    $script:PubCache[$Path]
}
