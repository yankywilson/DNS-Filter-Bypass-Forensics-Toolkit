<#
.SYNOPSIS
    Deep historical presence check — profile service logs, decoded timestamps, NTFS remnants.
.NOTES
    Run as Administrator. Edit CONFIG section. Runs in under 1 minute.
#>

# ============ CONFIG ============
$TargetUser = "CHANGE_ME"
$TargetSID  = "S-1-5-21-CHANGE-ME"
# ================================

$c = $env:COMPUTERNAME
Write-Output "===== HISTORICAL PRESENCE — $c — $(Get-Date) ====="

Write-Output ""
Write-Output "--- USER PROFILE SERVICE LOG ---"
$profEvents = Get-WinEvent -LogName "Microsoft-Windows-User Profile Service/Operational" -MaxEvents 5000 -EA SilentlyContinue | Where-Object { $_.Message -match "$TargetUser|$TargetSID" }
if ($profEvents) {
    Write-Output "[!!] $($profEvents.Count) events:"
    foreach ($e in $profEvents) { Write-Output "    $($e.TimeCreated) — ID $($e.Id) — $($e.Message.Split("`n")[0].Trim())" }
} else { Write-Output "[--] None found" }

Write-Output ""
Write-Output "--- SECURITY LOG (logon events only) ---"
try {
    $logons = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624,4625,4634,4647} -MaxEvents 20000 -EA SilentlyContinue | Where-Object { $_.Message -match "$TargetUser|$TargetSID" }
    if ($logons) {
        Write-Output "[!!] $($logons.Count) logon events:"
        Write-Output "    Earliest: $($logons[-1].TimeCreated)"
        Write-Output "    Latest:   $($logons[0].TimeCreated)"
        $logons | Select-Object -First 10 | ForEach-Object { Write-Output "    $($_.TimeCreated) — ID $($_.Id)" }
    } else { Write-Output "[--] None found" }
} catch { Write-Output "[--] Could not query security log" }

Write-Output ""
Write-Output "--- REGISTRY PROFILE ENTRY ---"
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" -EA SilentlyContinue | ForEach-Object {
    $props = Get-ItemProperty $_.PSPath -EA SilentlyContinue
    if ($props.ProfileImagePath -match $TargetUser) {
        Write-Output "[!!] SID: $($_.PSChildName)"
        Write-Output "    ProfileImagePath: $($props.ProfileImagePath)"
        Write-Output "    State: $($props.State)"
        if ($props.LocalProfileLoadTimeHigh -and $props.LocalProfileLoadTimeLow) {
            try {
                $ft = ([long]$props.LocalProfileLoadTimeHigh -shl 32) -bor [long]$props.LocalProfileLoadTimeLow
                Write-Output "    Last Profile Load: $([datetime]::FromFileTime($ft))"
            } catch { Write-Output "    Last Profile Load: (parse error)" }
        }
    }
}

Write-Output ""
Write-Output "--- NTFS CHECK ---"
if (Test-Path "C:\Users\$TargetUser") {
    $dir = Get-Item "C:\Users\$TargetUser" -Force -EA SilentlyContinue
    Write-Output "[!!] Folder EXISTS — Created: $($dir.CreationTime) Modified: $($dir.LastWriteTime)"
} else {
    $remnants = Get-ChildItem "C:\Users" -Force -EA SilentlyContinue | Where-Object { $_.Name -match $TargetUser }
    if ($remnants) { foreach ($r in $remnants) { Write-Output "[!!] Remnant: $($r.FullName) — Created: $($r.CreationTime)" } }
    else { Write-Output "[--] No folder or remnants" }
}

Write-Output ""
Write-Output "===== END — $c ====="
