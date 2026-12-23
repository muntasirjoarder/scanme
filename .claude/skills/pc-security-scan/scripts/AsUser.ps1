# Dot-source this. Invoke-AsUser runs a command line NON-elevated as the signed-in user, through a temporary
# limited-rights scheduled task (winget refuses user-scope packages from an admin token), and returns its last output lines.
function Invoke-AsUser([string]$CommandLine, [int]$TimeoutSec = 600) {
    $tmp = Join-Path $env:TEMP "pss-$([guid]::NewGuid().ToString('N'))"
    Set-Content -LiteralPath "$tmp.ps1" -Value "& { $CommandLine } *> '$tmp.txt'; `"EXIT=`$LASTEXITCODE`" | Add-Content -LiteralPath '$tmp.txt'"
    $task = 'pss-asuser-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$tmp.ps1`""
    $pri = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $task -Action $act -Principal $pri -Force | Out-Null
    try {
        Start-ScheduledTask -TaskName $task
        $end = (Get-Date).AddSeconds($TimeoutSec)
        while ((Get-Date) -lt $end -and -not ((Test-Path "$tmp.txt") -and (Select-String -LiteralPath "$tmp.txt" -Pattern '^EXIT=' -Quiet))) { Start-Sleep -Seconds 2 }
        if (Test-Path "$tmp.txt") { (Get-Content -LiteralPath "$tmp.txt" | Where-Object { $_.Trim() } | Select-Object -Last 2) -join ' / ' } else { 'TIMEOUT' }
    } finally { Unregister-ScheduledTask -TaskName $task -Confirm:$false; Remove-Item "$tmp.ps1", "$tmp.txt" -Force -ErrorAction SilentlyContinue }
}
