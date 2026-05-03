<#
.SYNOPSIS
    Full endpoint audit — filter bypass detection + target user investigation.
.DESCRIPTION
    Checks for PrivacyShield Browser, VPN/proxy apps, suspicious browser extensions,
    DNS filter status, DNS config, Microsoft Store block, browser history sizes,
    user profiles, and a specific target user's presence on the machine.
    All output to console — nothing saved to disk.
.NOTES
    Run as Administrator via remote shell (ScreenConnect, PSExec, etc.)
    Edit the CONFIG section below before running.
#>

# ============ CONFIG ============
$TargetUser = "CHANGE_ME"          # Domain username to investigate
$TargetSID  = "S-1-5-21-CHANGE-ME" # User's domain SID
# ================================

$c = $env:COMPUTERNAME
Write-Output "===== FULL AUDIT — $c — $(Get-Date) ====="

# 1. TARGET USER PROFILE
Write-Output ""
Write-Output "--- TARGET USER: $TargetUser ---"
$prof = Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | Where-Object { $_.Name -match $TargetUser }
if ($prof) { foreach ($p in $prof) { Write-Output "[!!] FOLDER: $($p.FullName) — Modified: $($p.LastWriteTime) — $([math]::Round((Get-ChildItem $p.FullName -Recurse -Force -EA SilentlyContinue | Measure-Object -Property Length -Sum).Sum/1MB,1))MB" } }
$regHit = $false
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList" -EA SilentlyContinue | ForEach-Object {
    $props = Get-ItemProperty $_.PSPath -EA SilentlyContinue
    if ($props.ProfileImagePath -match $TargetUser -or $_.PSChildName -match $TargetSID) { $regHit = $true; Write-Output "[!!] REGISTRY: SID $($_.PSChildName) — $($props.ProfileImagePath)" }
}
$profEvents = Get-WinEvent -LogName "Microsoft-Windows-User Profile Service/Operational" -MaxEvents 5000 -EA SilentlyContinue | Where-Object { $_.Message -match "$TargetUser|$TargetSID" }
if ($profEvents) { Write-Output "[!!] PROFILE SERVICE LOG: $($profEvents.Count) events — Latest: $($profEvents[0].TimeCreated) — Earliest: $($profEvents[-1].TimeCreated)" }
if (-not $prof -and -not $regHit -and -not $profEvents) { Write-Output "[OK] Not found" }

# 2. PRIVACYSHIELD
Write-Output ""
Write-Output "--- PRIVACYSHIELD ---"
$psFound = $false
$pkg = Get-AppxPackage -AllUsers -EA SilentlyContinue | Where-Object { $_.Name -match "PrivacyShield" }
if ($pkg) { $psFound = $true; foreach ($p in $pkg) { Write-Output "[!!] INSTALLED: $($p.PackageFullName)" } }
$proc = Get-Process -Name "*PrivacyShield*" -EA SilentlyContinue
if ($proc) { $psFound = $true; Write-Output "[!!] RUNNING: $($proc.Count) processes" }
$pf = Get-ChildItem "C:\Windows\Prefetch\PRIVACYSHIELD*" -EA SilentlyContinue
if ($pf) { $psFound = $true; foreach ($f in $pf) { Write-Output "[!!] PREFETCH: $($f.Name) — $($f.LastWriteTime)" } }
$wa = Get-ChildItem "C:\Program Files\WindowsApps\*PrivacyShield*" -EA SilentlyContinue
if ($wa) { $psFound = $true; foreach ($w in $wa) { Write-Output "[!!] INSTALL FOLDER: $($w.FullName)" } }
Get-ChildItem "C:\Users\*\AppData\Local\Packages\*PrivacyShield*" -EA SilentlyContinue | ForEach-Object { $psFound = $true; Write-Output "[!!] APP DATA: $($_.FullName)" }
$storeLog = Get-WinEvent -LogName "Microsoft-Windows-AppXDeploymentServer/Operational" -MaxEvents 10000 -EA SilentlyContinue | Where-Object { $_.Message -match "PrivacyShield|privacy.shield|privacy-shield" }
if ($storeLog) { $psFound = $true; Write-Output "[!!] STORE LOG: $($storeLog.Count) events"; $storeLog | Select-Object -First 3 | ForEach-Object { Write-Output "    $($_.TimeCreated) — $($_.Message.Split("`n")[0].Trim())" } }
Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | Where-Object { $_.Name -notin @("Public","Default","Default User") } | ForEach-Object {
    $user = $_.Name
    @("$($_.FullName)\AppData\Local\Google\Chrome\User Data\Default\History","$($_.FullName)\AppData\Local\Microsoft\Edge\User Data\Default\History") | ForEach-Object {
        if (Test-Path $_) { try { $bytes = [System.IO.File]::ReadAllBytes($_); $text = [System.Text.Encoding]::ASCII.GetString($bytes); if ($text -match "privacy.shield|privacy-shield|PrivacyShield") { $psFound = $true; Write-Output "[!!] BROWSER DB: $user — $(Split-Path $_ -Leaf) contains PrivacyShield references" } } catch {} }
    }
}
if (-not $psFound) { Write-Output "[OK] No trace found" }

# 3. SUSPICIOUS STORE APPS
Write-Output ""
Write-Output "--- SUSPICIOUS STORE APPS ---"
$pat = "Psiphon|Ultrasurf|Freegate|Lantern|Hotspot.?Shield|Hola.?VPN|Betternet|Windscribe|ProtonVPN|TunnelBear|CyberGhost|Surfshark|ExpressVPN|NordVPN|PureVPN|IPVanish|Brave|Epic.?Privacy|DuckDuckGo.*Browser|Proxy|Anonymo|OpenVPN|WireGuard|Shadowsocks|V2Ray|Clash|UrbanVPN|TouchVPN|SetupVPN|ZenMate|Browsec|TorBrowser|Surge"
$apps = Get-AppxPackage -AllUsers -EA SilentlyContinue | Where-Object { $_.Name -match $pat }
if ($apps) { foreach ($a in $apps) { Write-Output "[!!] $($a.Name) v$($a.Version)" } } else { Write-Output "[OK] None" }

# 4. INSTALLED VPN/PROXY PROGRAMS
Write-Output ""
Write-Output "--- INSTALLED VPN/PROXY ---"
$kw = "Psiphon|Ultrasurf|Freegate|Lantern|Hotspot Shield|Hola VPN|Betternet|Windscribe|ProtonVPN|TunnelBear|CyberGhost|Surfshark|ExpressVPN|NordVPN|PureVPN|IPVanish|Private Internet Access|Tor Browser|Epic Privacy|Brave Browser|OpenVPN|WireGuard|Shadowsocks|V2Ray|Clash|Urban VPN|Touch VPN|ZenMate|Browsec|Anonymizer|UltraVPN|TorGuard|Hide\.me|Mullvad|Speedify|StrongVPN|VyprVPN"
$found = $false
@("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*","HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*") | ForEach-Object {
    Get-ItemProperty $_ -EA SilentlyContinue | Where-Object { $_.DisplayName -match $kw } | ForEach-Object { $found = $true; Write-Output "[!!] $($_.DisplayName)" }
}
if (-not $found) { Write-Output "[OK] None" }

# 5. SUSPICIOUS PROCESSES
Write-Output ""
Write-Output "--- SUSPICIOUS PROCESSES ---"
$pnames = "privacyshield|psiphon|ultrasurf|freegate|lantern|openvpn|wireguard|shadowsocks|v2ray|clash|^tor$|brave|hotspotshield|betternet|windscribe|protonvpn|tunnelbear|cyberghost|surfshark|expressvpn|nordvpn"
$rp = Get-Process -EA SilentlyContinue | Where-Object { $_.ProcessName -match $pnames }
if ($rp) { foreach ($r in $rp) { Write-Output "[!!] PID $($r.Id): $($r.ProcessName) — $($r.Path)" } } else { Write-Output "[OK] None" }

# 6. PREFETCH
Write-Output ""
Write-Output "--- PREFETCH (past execution) ---"
$pfkw = "PRIVACYSHIELD|PSIPHON|ULTRASURF|FREEGATE|OPENVPN|WIREGUARD|TOR\.EXE|SHADOWSOCKS|V2RAY|CLASH|LANTERN|BRAVE"
$pfhits = Get-ChildItem "C:\Windows\Prefetch\*.pf" -EA SilentlyContinue | Where-Object { $_.Name -match $pfkw }
if ($pfhits) { foreach ($h in $pfhits) { Write-Output "[!!] $($h.Name) — $($h.LastWriteTime)" } } else { Write-Output "[OK] Clean" }

# 7. BROWSER EXTENSIONS
Write-Output ""
Write-Output "--- BROWSER EXTENSIONS ---"
$extHits = 0
Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | Where-Object { $_.Name -notin @("Public","Default","Default User") } | ForEach-Object {
    $user = $_.Name
    @("$($_.FullName)\AppData\Local\Google\Chrome\User Data\Default\Extensions","$($_.FullName)\AppData\Local\Microsoft\Edge\User Data\Default\Extensions") | ForEach-Object {
        Get-ChildItem $_ -Directory -EA SilentlyContinue | ForEach-Object {
            $mf = Get-ChildItem $_.FullName -Recurse -Filter "manifest.json" -EA SilentlyContinue | Select-Object -First 1
            if ($mf) { try { $j = Get-Content $mf.FullName -Raw -EA SilentlyContinue | ConvertFrom-Json -EA SilentlyContinue; if ($j.name -match "(?i)vpn|proxy|tunnel|privacy|anonymo|ultrasurf|hola|betternet|browsec|zenmate|touch.?vpn|setup.?vpn|windscribe|hotspot|unblock|bypass") { Write-Output "[!!] $user — $($j.name)"; $extHits++ } } catch {} }
        }
    }
}
if ($extHits -eq 0) { Write-Output "[OK] None" }

# 8. DNSFILTER
Write-Output ""
Write-Output "--- DNSFILTER ---"
$svc = Get-Service -Name "*dnsfilter*","*DNSFilter*" -EA SilentlyContinue
if ($svc -and $svc.Status -eq "Running") { Write-Output "[OK] Running" }
elseif ($svc) { Write-Output "[!!] STOPPED — $($svc.Status)" }
else { Write-Output "[!!] NOT INSTALLED" }

# 9. DNS CONFIG
Write-Output ""
Write-Output "--- DNS CONFIG ---"
Get-DnsClientServerAddress -AddressFamily IPv4 -EA SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 } | ForEach-Object {
    $addrs = $_.ServerAddresses -join ", "
    $flag = if ($addrs -match "127\.0\.0\.2|103\.247\.(36|37)\.(36|37)") { "[OK]" } elseif ($addrs -match "1\.1\.1\.1|8\.8\.8\.8|9\.9\.9\.9") { "[!!]" } else { "[--]" }
    Write-Output "$flag $($_.InterfaceAlias): $addrs"
}

# 10. MICROSOFT STORE
Write-Output ""
Write-Output "--- MICROSOFT STORE ---"
$sb = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore" -Name "RemoveWindowsStore" -EA SilentlyContinue
if ($sb -and $sb.RemoveWindowsStore -eq 1) { Write-Output "[OK] BLOCKED" } else { Write-Output "[!!] NOT BLOCKED" }

# 11. BROWSER HISTORY SIZE
Write-Output ""
Write-Output "--- BROWSER HISTORY SIZE ---"
Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | Where-Object { $_.Name -notin @("Public","Default","Default User") } | ForEach-Object {
    $user = $_.Name
    @(@{B="Chrome";P="$($_.FullName)\AppData\Local\Google\Chrome\User Data\Default\History"},@{B="Edge";P="$($_.FullName)\AppData\Local\Microsoft\Edge\User Data\Default\History"}) | ForEach-Object {
        if (Test-Path $_.P) { $sz = (Get-Item $_.P).Length; $flag = if ($sz -lt 100KB) { "[!!] SMALL" } else { "[OK]" }; Write-Output "$flag $user $($_.B): $([math]::Round($sz/1KB))KB" }
    }
}

# 12. USER PROFILES
Write-Output ""
Write-Output "--- USER PROFILES ---"
Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | Where-Object { $_.Name -notin @("Public","Default","Default User") } | ForEach-Object { Write-Output "  $($_.Name) — $($_.LastWriteTime)" }

Write-Output ""
Write-Output "===== END — $c ====="
