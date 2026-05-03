<#
.SYNOPSIS
    Detect if a specific domain user has ever logged into this machine.
.NOTES
    Run as Administrator. Edit CONFIG section.
#>

# ============ CONFIG ============
$TargetUser = "CHANGE_ME"
$TargetSID  = "S-1-5-21-CHANGE-ME"
# ================================

$c = $env:COMPUTERNAME
Write-Output "===== USER ACCOUNT AUDIT — $c — $(Get-Date) ====="
Write-Output "Target: $TargetUser"

Write-Output ""
Write-Output "--- USER PROFILE ON DISK ---"
$prof = Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | Where-Object { $_.Name -match $TargetUser }
if ($prof) { foreach ($p in $prof) { Write-Output "[!!] FOUND: $($p.FullName) — Last modified: $($p.LastWriteTime)" } } else { Write-Output "[OK] No profile folder found" }

Write-Output ""
Write-Output "--- REGISTRY PROFILE LIST ---"
$profileList = Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" -EA SilentlyContinue
$regHit = $false
foreach ($sid in $profileList) {
    $path = (Get-ItemProperty $sid.PSPath -EA SilentlyContinue).ProfileImagePath
    if ($path -match $TargetUser) { $regHit = $true; Write-Output "[!!] FOUND: SID $($sid.PSChildName) — $path" }
}
if (-not $regHit) { Write-Output "[OK] No registry profile entry found" }

Write-Output ""
Write-Output "--- LOGON EVENTS (Security Log) ---"
$logons = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 5000 -EA SilentlyContinue | Where-Object { $_.Message -match $TargetUser }
if ($logons) {
    Write-Output "[!!] $($logons.Count) logon events found"
    $logons | Select-Object -First 10 | ForEach-Object {
        $type = if ($_.Message -match "Logon Type:\s+(\d+)") { $Matches[1] } else { "?" }
        $typeDesc = switch ($type) { "2"{"Interactive"} "3"{"Network"} "7"{"Unlock"} "10"{"RDP"} "11"{"Cached"} default{"Type $type"} }
        Write-Output "    $($_.TimeCreated) — $typeDesc"
    }
} else { Write-Output "[OK] No logon events found" }

Write-Output ""
Write-Output "--- PROFILE SIZE ---"
if ($prof) { foreach ($p in $prof) { $size = (Get-ChildItem $p.FullName -Recurse -Force -EA SilentlyContinue | Measure-Object -Property Length -Sum).Sum; Write-Output "[!!] $($p.FullName): $([math]::Round($size/1MB, 1)) MB" } }
else { Write-Output "[--] N/A" }

Write-Output ""
Write-Output "--- BROWSER DATA ---"
if ($prof) {
    foreach ($p in $prof) {
        $chrome = "$($p.FullName)\AppData\Local\Google\Chrome\User Data\Default\History"
        $edge = "$($p.FullName)\AppData\Local\Microsoft\Edge\User Data\Default\History"
        $ps_app = Get-ChildItem "$($p.FullName)\AppData\Local\Packages\PrivacyShield*" -EA SilentlyContinue
        if (Test-Path $chrome) { Write-Output "[!!] Chrome History: $([math]::Round((Get-Item $chrome).Length/1KB))KB" }
        if (Test-Path $edge) { Write-Output "[!!] Edge History: $([math]::Round((Get-Item $edge).Length/1KB))KB" }
        if ($ps_app) { foreach ($a in $ps_app) { Write-Output "[!!] PRIVACYSHIELD APP DATA: $($a.FullName)" } }
        if (-not (Test-Path $chrome) -and -not (Test-Path $edge) -and -not $ps_app) { Write-Output "[--] No browser data" }
    }
} else { Write-Output "[--] N/A" }

Write-Output ""
Write-Output "--- RECENT FILES ---"
$recent = "C:\Users\$TargetUser\AppData\Roaming\Microsoft\Windows\Recent"
if (Test-Path $recent) {
    $files = Get-ChildItem $recent -EA SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 10
    if ($files) { Write-Output "[!!] Recent items:"; foreach ($f in $files) { Write-Output "    $($f.LastWriteTime) — $($f.Name)" } }
} else { Write-Output "[--] N/A" }

Write-Output ""
Write-Output "--- NET USER INFO ---"
$netUser = net user $TargetUser /domain 2>&1
if ($netUser -match "Last logon") { $lastLogon = ($netUser | Select-String "Last logon").ToString().Trim(); Write-Output "[!!] $lastLogon" }
else { Write-Output "[--] User not found" }

Write-Output ""
Write-Output "===== END AUDIT — $c ====="
