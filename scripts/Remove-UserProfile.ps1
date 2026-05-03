<#
.SYNOPSIS
    Safely remove a domain user's profile from a machine.
    WMI removal with manual fallback, registry cleanup, verification.
.NOTES
    Run as Administrator. Edit CONFIG section.
#>

# ============ CONFIG ============
$TargetUser = "CHANGE_ME"
$TargetSID  = "S-1-5-21-CHANGE-ME"
# ================================

$c = $env:COMPUTERNAME
Write-Output "===== REMOVE $TargetUser PROFILE — $c — $(Get-Date) ====="

# Check if logged in
$loggedIn = query user 2>$null | Select-String $TargetUser
if ($loggedIn) {
    Write-Output "[!!] USER IS CURRENTLY LOGGED IN — ABORTING"
    Write-Output "    Log the user out first, then re-run."
    return
}

# Remove via WMI
Write-Output ""
Write-Output "--- REMOVING PROFILE VIA WMI ---"
$profile = Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $TargetSID -or $_.SID -eq "$TargetSID.bak" -or $_.LocalPath -match $TargetUser }
if ($profile) {
    foreach ($p in $profile) {
        Write-Output "  Found: $($p.LocalPath) — SID: $($p.SID) — Loaded: $($p.Loaded)"
        if ($p.Loaded) { Write-Output "  [!!] Profile is loaded — cannot remove" }
        else {
            try { $p | Remove-CimInstance; Write-Output "  [OK] Removed via WMI" }
            catch { Write-Output "  [!!] WMI failed: $($_.Exception.Message) — falling back to manual" }
        }
    }
} else { Write-Output "  [--] No WMI entry — will clean manually" }

# Manual folder cleanup
Write-Output ""
Write-Output "--- CLEANING PROFILE FOLDER ---"
$folders = Get-ChildItem "C:\Users" -Directory -Force -EA SilentlyContinue | Where-Object { $_.Name -match "^$TargetUser$" }
if ($folders) {
    foreach ($f in $folders) {
        try { Remove-Item $f.FullName -Recurse -Force -EA Stop; Write-Output "  [OK] Deleted $($f.FullName)" }
        catch {
            Write-Output "  [!!] Could not delete — attempting takeown..."
            takeown /F $f.FullName /R /D Y 2>$null | Out-Null
            icacls $f.FullName /grant Administrators:F /T 2>$null | Out-Null
            Remove-Item $f.FullName -Recurse -Force -EA SilentlyContinue
            if (Test-Path $f.FullName) { Write-Output "  [!!] Still exists — may need reboot" } else { Write-Output "  [OK] Deleted after takeown" }
        }
    }
} else { Write-Output "  [--] No folder found" }

# Registry cleanup
Write-Output ""
Write-Output "--- CLEANING REGISTRY ---"
$regPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"
Get-ChildItem $regPath -EA SilentlyContinue | ForEach-Object {
    $props = Get-ItemProperty $_.PSPath -EA SilentlyContinue
    if ($props.ProfileImagePath -match $TargetUser -or $_.PSChildName -match $TargetSID) {
        try { Remove-Item $_.PSPath -Recurse -Force; Write-Output "  [OK] Removed: $($_.PSChildName)" }
        catch { Write-Output "  [!!] Failed: $($_.PSChildName) — $($_.Exception.Message)" }
    }
}

# Verify
Write-Output ""
Write-Output "--- VERIFICATION ---"
$folderGone = -not (Test-Path "C:\Users\$TargetUser")
$regGone = -not (Get-ChildItem $regPath -EA SilentlyContinue | Where-Object { $_.PSChildName -match $TargetSID })
$wmiGone = -not (Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $TargetSID -or $_.SID -eq "$TargetSID.bak" -or $_.LocalPath -match $TargetUser })
if ($folderGone) { Write-Output "  [OK] Profile folder gone" } else { Write-Output "  [!!] Profile folder still exists" }
if ($regGone) { Write-Output "  [OK] Registry entry gone" } else { Write-Output "  [!!] Registry entry still exists" }
if ($wmiGone) { Write-Output "  [OK] WMI entry gone" } else { Write-Output "  [!!] WMI entry still exists" }

Write-Output ""
Write-Output "===== END — $c ====="
