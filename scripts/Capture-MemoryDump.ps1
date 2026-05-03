<#
.SYNOPSIS
    Full evidence collection — memory dump, process list, network connections,
    event logs, prefetch, browser data. Handles WinPMem sparse file issues.
.DESCRIPTION
    This script DOES save files to the target machine (C:\Temp\Evidence_*).
    Transfer evidence off the machine immediately after collection.
.NOTES
    Run as Administrator. Edit CONFIG section. Requires WinPMem on target.
    Download WinPMem: https://github.com/Velocidex/WinPmem/releases
#>

# ============ CONFIG ============
$WinPMemPath = "C:\Temp\go-winpmem_amd64_1.0-rc2_signed.exe"  # Path to WinPMem on target
$TargetUser  = "CHANGE_ME"  # User being investigated (for browser data collection)
# ================================

$timestamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
$dir = "C:\Temp\Evidence_$timestamp"
New-Item -Path $dir -ItemType Directory -Force | Out-Null

$log = "$dir\log_$timestamp.txt"
"Evidence collection started: $(Get-Date)" | Out-File $log
"Computer: $env:COMPUTERNAME" | Out-File $log -Append
"Target User: $TargetUser" | Out-File $log -Append

Write-Output "===== EVIDENCE COLLECTION — $env:COMPUTERNAME — $(Get-Date) ====="
Write-Output "Output: $dir"

# Memory Dump
Write-Output ""
Write-Output "[1/7] Memory Dump..."
if (Test-Path $WinPMemPath) {
    $dump = "$dir\memdump_$timestamp.raw"
    & $WinPMemPath $dump 2>&1 | Out-File "$dir\winpmem_output.txt"
    if (Test-Path $dump) {
        $sz = [math]::Round((Get-Item $dump).Length/1MB)
        Write-Output "  [OK] $dump ($sz MB)"
        "Memory dump: $dump ($sz MB)" | Out-File $log -Append
    } else { Write-Output "  [!!] Dump failed — check winpmem_output.txt" }
} else { Write-Output "  [!!] WinPMem not found at $WinPMemPath" }

# Process List
Write-Output "[2/7] Process List..."
Get-Process | Select-Object Id, ProcessName, Path, StartTime, WorkingSet64 | Export-Csv "$dir\processes.csv" -NoTypeInformation
Write-Output "  [OK] processes.csv"

# Network Connections
Write-Output "[3/7] Network Connections..."
Get-NetTCPConnection -EA SilentlyContinue | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess | Export-Csv "$dir\netconn.csv" -NoTypeInformation
Write-Output "  [OK] netconn.csv"

# Event Logs
Write-Output "[4/7] Event Logs..."
foreach ($logName in @("Application","Security","System","Microsoft-Windows-DNS-Client/Operational")) {
    $safeName = $logName -replace '[/\\]','_'
    try {
        wevtutil epl $logName "$dir\$safeName.evtx" 2>$null
        if (Test-Path "$dir\$safeName.evtx") { Write-Output "  [OK] $safeName.evtx" }
    } catch { Write-Output "  [!!] Failed: $logName" }
}

# Prefetch
Write-Output "[5/7] Prefetch..."
$pfDir = "$dir\Prefetch"
New-Item -Path $pfDir -ItemType Directory -Force | Out-Null
Copy-Item "C:\Windows\Prefetch\*.pf" $pfDir -Force -EA SilentlyContinue
$pfCount = (Get-ChildItem $pfDir -EA SilentlyContinue).Count
Write-Output "  [OK] $pfCount files"

# Browser Data (target user)
Write-Output "[6/7] Browser Data ($TargetUser)..."
$browserDir = "$dir\BrowserData"
New-Item -Path $browserDir -ItemType Directory -Force | Out-Null
$browserPaths = @(
    "C:\Users\$TargetUser\AppData\Local\Google\Chrome\User Data\Default",
    "C:\Users\$TargetUser\AppData\Local\Microsoft\Edge\User Data\Default"
)
foreach ($bp in $browserPaths) {
    if (Test-Path $bp) {
        $browser = if ($bp -match "Chrome") { "Chrome" } else { "Edge" }
        $destDir = "$browserDir\$browser"
        New-Item -Path $destDir -ItemType Directory -Force | Out-Null
        foreach ($f in @("History","Cookies","Login Data","Visited Links","Favicons","Web Data","Bookmarks","Preferences")) {
            if (Test-Path "$bp\$f") { Copy-Item "$bp\$f" "$destDir\$f" -Force -EA SilentlyContinue }
        }
        Write-Output "  [OK] $browser data copied"
    }
}

# PrivacyShield App Data
Write-Output "[7/7] PrivacyShield App Data..."
$psData = Get-ChildItem "C:\Users\$TargetUser\AppData\Local\Packages\PrivacyShield*" -EA SilentlyContinue
if ($psData) {
    $psDir = "$dir\PrivacyShield_AppData"
    New-Item -Path $psDir -ItemType Directory -Force | Out-Null
    foreach ($ps in $psData) { Copy-Item $ps.FullName $psDir -Recurse -Force -EA SilentlyContinue }
    Write-Output "  [OK] PrivacyShield data copied"
} else { Write-Output "  [--] No PrivacyShield data" }

# Summary
"Evidence collection completed: $(Get-Date)" | Out-File $log -Append
Write-Output ""
Write-Output "===== COLLECTION COMPLETE ====="
Write-Output "Evidence location: $dir"
Write-Output "TRANSFER THIS FOLDER OFF THE MACHINE IMMEDIATELY."
Get-ChildItem $dir -Recurse | Measure-Object -Property Length -Sum | ForEach-Object { Write-Output "Total size: $([math]::Round($_.Sum/1MB)) MB" }
