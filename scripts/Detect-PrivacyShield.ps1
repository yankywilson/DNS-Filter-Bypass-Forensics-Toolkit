<#
.SYNOPSIS
    7-method historical detection for PrivacyShield Browser.
    Catches current installs AND evidence of past installs that were removed.
.NOTES
    Run as Administrator.
#>

$c = $env:COMPUTERNAME
Write-Output "===== PRIVACYSHIELD HISTORICAL CHECK — $c — $(Get-Date) ====="

Write-Output ""
Write-Output "--- PREFETCH ---"
$pf = Get-ChildItem "C:\Windows\Prefetch\PRIVACYSHIELD*" -EA SilentlyContinue
if ($pf) { foreach ($f in $pf) { Write-Output "[!!] $($f.Name) — $($f.LastWriteTime)" } } else { Write-Output "[OK] No prefetch" }

Write-Output ""
Write-Output "--- APP DATA (all users) ---"
$allUsers = Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | Where-Object { $_.Name -notin @("Public","Default","Default User") }
foreach ($u in $allUsers) {
    $pkg = Get-ChildItem "$($u.FullName)\AppData\Local\Packages\*PrivacyShield*" -EA SilentlyContinue
    if ($pkg) { foreach ($k in $pkg) { Write-Output "[!!] $($u.Name) — $($k.FullName) — $([math]::Round((Get-ChildItem $k.FullName -Recurse -Force -EA SilentlyContinue | Measure-Object -Property Length -Sum).Sum/1MB,1))MB" } }
}
Write-Output "[--] Scan complete"

Write-Output ""
Write-Output "--- WINDOWSAPPS INSTALL FOLDER ---"
$wa = Get-ChildItem "C:\Program Files\WindowsApps\*PrivacyShield*" -EA SilentlyContinue
if ($wa) { foreach ($w in $wa) { Write-Output "[!!] $($w.FullName) — $($w.LastWriteTime)" } } else { Write-Output "[OK] No install folder" }

Write-Output ""
Write-Output "--- APPX REGISTRY ---"
$pkg = Get-AppxPackage -AllUsers -EA SilentlyContinue | Where-Object { $_.Name -match "PrivacyShield" }
if ($pkg) { foreach ($p in $pkg) { Write-Output "[!!] $($p.PackageFullName) — $($p.Status)" } } else { Write-Output "[OK] Not in AppX registry" }

Write-Output ""
Write-Output "--- MICROSOFT STORE DEPLOYMENT LOG ---"
$storeLog = Get-WinEvent -LogName "Microsoft-Windows-AppXDeploymentServer/Operational" -MaxEvents 10000 -EA SilentlyContinue | Where-Object { $_.Message -match "PrivacyShield|privacy.shield|privacy-shield" }
if ($storeLog) {
    Write-Output "[!!] $($storeLog.Count) Store events:"
    foreach ($e in $storeLog) { Write-Output "    $($e.TimeCreated) — ID $($e.Id) — $($e.Message.Split("`n")[0].Trim())" }
} else { Write-Output "[OK] No Store deployment events" }

Write-Output ""
Write-Output "--- BINARY STRING SEARCH (browser databases) ---"
foreach ($u in $allUsers) {
    $histFiles = @(
        "$($u.FullName)\AppData\Local\Google\Chrome\User Data\Default\History",
        "$($u.FullName)\AppData\Local\Microsoft\Edge\User Data\Default\History",
        "$($u.FullName)\AppData\Local\Google\Chrome\User Data\Default\Visited Links",
        "$($u.FullName)\AppData\Local\Microsoft\Edge\User Data\Default\Visited Links"
    )
    foreach ($hf in $histFiles) {
        if (Test-Path $hf) {
            try {
                $bytes = [System.IO.File]::ReadAllBytes($hf)
                $text = [System.Text.Encoding]::ASCII.GetString($bytes)
                if ($text -match "privacy.shield|privacy-shield|PrivacyShield") {
                    Write-Output "[!!] $($u.Name) — $(Split-Path $hf -Leaf) contains PrivacyShield references"
                }
            } catch {}
        }
    }
}
Write-Output "[--] Binary search complete"

Write-Output ""
Write-Output "--- FIREWALL LOG ---"
if (Test-Path "C:\Windows\System32\LogFiles\Firewall\pfirewall.log") {
    $fwHits = Select-String "privacy-shield" "C:\Windows\System32\LogFiles\Firewall\pfirewall.log" -EA SilentlyContinue
    if ($fwHits) { Write-Output "[!!] $($fwHits.Count) firewall log entries"; $fwHits | Select-Object -First 5 | ForEach-Object { Write-Output "    $_" } }
    else { Write-Output "[OK] No hits" }
} else { Write-Output "[--] No firewall log" }

Write-Output ""
Write-Output "===== END — $c ====="
