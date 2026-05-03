<#
.SYNOPSIS
    Extract URLs from Chrome/Edge history databases via raw binary reading.
    No sqlite3 required — works over remote shell.
.NOTES
    Run as Administrator. Edit CONFIG section.
#>

# ============ CONFIG ============
$TargetUser = "CHANGE_ME"  # Set to "*" to scan all users
# ================================

$c = $env:COMPUTERNAME
Write-Output "===== BROWSER HISTORY EXTRACTION — $c — $(Get-Date) ====="

$users = if ($TargetUser -eq "*") {
    Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | Where-Object { $_.Name -notin @("Public","Default","Default User") }
} else {
    Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | Where-Object { $_.Name -match $TargetUser }
}

foreach ($user in $users) {
    $paths = @(
        @{Name="$($user.Name) — Chrome"; Path="$($user.FullName)\AppData\Local\Google\Chrome\User Data\Default\History"},
        @{Name="$($user.Name) — Edge"; Path="$($user.FullName)\AppData\Local\Microsoft\Edge\User Data\Default\History"}
    )
    foreach ($p in $paths) {
        if (Test-Path $p.Path) {
            Write-Output ""
            Write-Output "===== $($p.Name) ====="
            $tmp = "$env:TEMP\hist_$(Get-Random).tmp"
            Copy-Item $p.Path $tmp -Force
            $bytes = [System.IO.File]::ReadAllBytes($tmp)
            $text = [System.Text.Encoding]::ASCII.GetString($bytes)
            $urls = [regex]::Matches($text, 'https?://[a-zA-Z0-9\.\-_/\?\&\=\%\+\#\@\!\~\,\;\:]+') | ForEach-Object { $_.Value } | Sort-Object -Unique
            if ($urls) {
                Write-Output "  $($urls.Count) URLs found:"
                foreach ($u in $urls) { Write-Output "  $u" }
            } else { Write-Output "  [--] No URLs found in binary" }
            Remove-Item $tmp -Force -EA SilentlyContinue
        }
    }
}

Write-Output ""
Write-Output "===== END — $c ====="
