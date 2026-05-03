<#
.SYNOPSIS
    DNS filter bypass detection — scans for proxy browsers, VPNs, and bypass tools.
.DESCRIPTION
    Checks Microsoft Store apps, installed programs, running processes, browser extensions,
    prefetch history, DNS filter agent, DNS config, and Microsoft Store block status.
    Console output only.
.NOTES
    Run as Administrator.
#>

$c = $env:COMPUTERNAME
Write-Output "===== FILTER BYPASS AUDIT — $c — $(Get-Date) ====="

Write-Output ""
Write-Output "--- PRIVACYSHIELD ---"
$pkg = Get-AppxPackage -AllUsers -EA SilentlyContinue | Where-Object { $_.Name -match "PrivacyShield" }
if ($pkg) { foreach ($p in $pkg) { Write-Output "[!!] INSTALLED: $($p.PackageFullName)" } } else { Write-Output "[OK] Not installed" }
$proc = Get-Process -Name "*PrivacyShield*" -EA SilentlyContinue
if ($proc) { Write-Output "[!!] RUNNING: $($proc.Count) processes" }
Get-ChildItem "C:\Users\*\AppData\Local\Packages\*PrivacyShield*" -EA SilentlyContinue | ForEach-Object { Write-Output "[!!] APP DATA: $($_.FullName)" }

Write-Output ""
Write-Output "--- SUSPICIOUS STORE APPS ---"
$pat = "Psiphon|Ultrasurf|Freegate|Lantern|Hotspot.?Shield|Hola.?VPN|Betternet|Windscribe|ProtonVPN|TunnelBear|CyberGhost|Surfshark|ExpressVPN|NordVPN|PureVPN|IPVanish|Brave|Epic.?Privacy|DuckDuckGo.*Browser|Proxy|Anonymo|OpenVPN|WireGuard|Shadowsocks|V2Ray|Clash|UrbanVPN|TouchVPN|SetupVPN|ZenMate|Browsec|TorBrowser|Surge"
$apps = Get-AppxPackage -AllUsers -EA SilentlyContinue | Where-Object { $_.Name -match $pat }
if ($apps) { foreach ($a in $apps) { Write-Output "[!!] $($a.Name) v$($a.Version)" } } else { Write-Output "[OK] None found" }

Write-Output ""
Write-Output "--- INSTALLED VPN/PROXY PROGRAMS ---"
$kw = "Psiphon|Ultrasurf|Freegate|Lantern|Hotspot Shield|Hola VPN|Betternet|Windscribe|ProtonVPN|TunnelBear|CyberGhost|Surfshark|ExpressVPN|NordVPN|PureVPN|IPVanish|Private Internet Access|Tor Browser|Epic Privacy|Brave Browser|OpenVPN|WireGuard|Shadowsocks|V2Ray|Clash|Urban VPN|Touch VPN|ZenMate|Browsec|Anonymizer|UltraVPN|TorGuard|Hide\.me|Mullvad|Speedify|StrongVPN|VyprVPN"
$found = $false
@("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*","HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*") | ForEach-Object {
    Get-ItemProperty $_ -EA SilentlyContinue | Where-Object { $_.DisplayName -match $kw } | ForEach-Object { $found = $true; Write-Output "[!!] $($_.DisplayName) — $($_.InstallLocation)" }
}
if (-not $found) { Write-Output "[OK] None found" }

Write-Output ""
Write-Output "--- SUSPICIOUS PROCESSES ---"
$pnames = "privacyshield|psiphon|ultrasurf|freegate|lantern|openvpn|wireguard|shadowsocks|v2ray|clash|^tor$|brave|hotspotshield|betternet|windscribe|protonvpn|tunnelbear|cyberghost|surfshark|expressvpn|nordvpn"
$rp = Get-Process -EA SilentlyContinue | Where-Object { $_.ProcessName -match $pnames }
if ($rp) { foreach ($r in $rp) { Write-Output "[!!] PID $($r.Id): $($r.ProcessName) — $($r.Path)" } } else { Write-Output "[OK] None running" }

Write-Output ""
Write-Output "--- PREFETCH ---"
$pfkw = "PRIVACYSHIELD|PSIPHON|ULTRASURF|FREEGATE|OPENVPN|WIREGUARD|TOR\.EXE|SHADOWSOCKS|V2RAY|CLASH|LANTERN|BRAVE"
$pfhits = Get-ChildItem "C:\Windows\Prefetch\*.pf" -EA SilentlyContinue | Where-Object { $_.Name -match $pfkw }
if ($pfhits) { foreach ($h in $pfhits) { Write-Output "[!!] $($h.Name) — Last: $($h.LastWriteTime)" } } else { Write-Output "[OK] No suspicious prefetch" }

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
if ($extHits -eq 0) { Write-Output "[OK] None found" }

Write-Output ""
Write-Output "--- DNSFILTER ---"
$svc = Get-Service -Name "*dnsfilter*","*DNSFilter*" -EA SilentlyContinue
if ($svc -and $svc.Status -eq "Running") { Write-Output "[OK] Running" }
elseif ($svc) { Write-Output "[!!] STOPPED — $($svc.Status)" }
else { Write-Output "[!!] NOT INSTALLED" }

Write-Output ""
Write-Output "--- DNS CONFIG ---"
Get-DnsClientServerAddress -AddressFamily IPv4 -EA SilentlyContinue | Where-Object { $_.ServerAddresses.Count -gt 0 } | ForEach-Object {
    $addrs = $_.ServerAddresses -join ", "
    $flag = if ($addrs -match "127\.0\.0\.2|103\.247\.(36|37)\.(36|37)") { "[OK]" } elseif ($addrs -match "1\.1\.1\.1|8\.8\.8\.8|9\.9\.9\.9") { "[!!]" } else { "[--]" }
    Write-Output "$flag $($_.InterfaceAlias): $addrs"
}

Write-Output ""
Write-Output "--- MICROSOFT STORE ---"
$sb = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\WindowsStore" -Name "RemoveWindowsStore" -EA SilentlyContinue
if ($sb -and $sb.RemoveWindowsStore -eq 1) { Write-Output "[OK] BLOCKED" } else { Write-Output "[!!] NOT BLOCKED" }

Write-Output ""
Write-Output "--- BROWSER HISTORY SIZE ---"
Get-ChildItem "C:\Users" -Directory -EA SilentlyContinue | Where-Object { $_.Name -notin @("Public","Default","Default User") } | ForEach-Object {
    $user = $_.Name
    @(@{B="Chrome";P="$($_.FullName)\AppData\Local\Google\Chrome\User Data\Default\History"},@{B="Edge";P="$($_.FullName)\AppData\Local\Microsoft\Edge\User Data\Default\History"}) | ForEach-Object {
        if (Test-Path $_.P) { $sz = (Get-Item $_.P).Length; $flag = if ($sz -lt 100KB) { "[!!] SMALL" } else { "[OK]" }; Write-Output "$flag $user $($_.B): $([math]::Round($sz/1KB))KB" }
    }
}

Write-Output ""
Write-Output "===== END AUDIT — $c ====="
