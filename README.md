# DNS Filter Bypass Forensics Toolkit

**Defensive forensics scripts for IT security teams** to detect, investigate, and remediate unauthorized filter bypass activity on managed Windows endpoints.

This toolkit was developed during a real-world incident response engagement where a user on a managed network was discovered using an encrypted proxy browser to circumvent DNS-based content filtering. These scripts are the detection and investigation tools built to audit the fleet, trace the user's activity across multiple machines, and confirm the scope of the breach.

> **This is a blue team / defensive toolkit.** It does not contain bypass tools, proxy configurations, or instructions on how to circumvent content filters. Every script here is designed to **find and stop** bypass activity, not enable it.

## Use Cases

- **Incident Response:** A user is suspected of bypassing your DNS filter — investigate which machines they used and what they did
- **Fleet Compliance Auditing:** Scan endpoints to confirm DNS filtering agents are installed, running, and not being circumvented
- **Forensic Evidence Collection:** Capture memory dumps and browser artifacts when a privacy-focused browser leaves no local history
- **Remediation:** Remove unauthorized user profiles and verify cleanup across investigated machines

## Scripts

### Fleet Auditing

| Script | Purpose |
|--------|---------|
| `Full-Audit.ps1` | Complete endpoint forensic scan — detects bypass tools, checks filter agent health, audits DNS config, finds target user presence, flags browser anomalies |
| `Filter-Bypass-Audit.ps1` | Focused compliance check — is the filter running? Is the Store blocked? Are there bypass apps, VPN extensions, or suspicious prefetch entries? |

### Forensic Investigation

| Script | Purpose |
|--------|---------|
| `Find-UserProfile.ps1` | Determine if a specific user ever logged into this machine — profile folder, registry SID, security log, browser data |
| `Find-UserHistory.ps1` | Deep historical analysis — decoded profile load timestamps, profile service event logs, NTFS remnants of deleted profiles |
| `Extract-BrowserHistory.ps1` | Recover URLs from Chrome/Edge using raw binary extraction — no sqlite3 required, works over remote shell |
| `Detect-PrivacyShield.ps1` | 7-method detection for PrivacyShield Browser — catches active installs and forensic traces of removed installs |
| `Capture-MemoryDump.ps1` | Volatile evidence collection — RAM dump via WinPMem, processes, network connections, event logs, prefetch, browser data |

### Remediation

| Script | Purpose |
|--------|---------|
| `Remove-UserProfile.ps1` | Safely remove a domain user's profile after investigation — WMI removal, registry cleanup, verification |

## Why These Exist

DNS-based content filters work by intercepting DNS queries and blocking prohibited domains. Encrypted proxy browsers defeat this entirely — the local DNS resolver is never queried, so the filter never sees the destination. These browsers also leave no local forensic trail: no history, no cookies, no cache.

The **only** way to recover what was accessed is through volatile memory (RAM) forensics and Windows artifact analysis:

| Forensic Source | Normal Browser | Proxy Browser |
|----------------|---------------|---------------|
| Browser history DB | Full URL history | Only proxy infrastructure URLs |
| DNS client logs | Every domain queried | Only the proxy domain |
| Network traces | Destination IPs visible | Encrypted tunnel to single proxy IP |
| **Memory dump** | URLs in RAM | **URLs in RAM** ✓ |
| **Prefetch files** | App execution record | **App execution record** ✓ |
| **Store deployment log** | Install events | **Install events** ✓ |
| **Profile service log** | User logon timestamps | **User logon timestamps** ✓ |

This toolkit targets every recovery method that works.

## How to Use

Run remotely via backstage shell (ScreenConnect, ConnectWise, PSExec) as Administrator. All output goes to console only — nothing written to disk (except `Capture-MemoryDump.ps1`).

1. Edit the `CONFIG` section at the top of each script with your target username and SID
2. Paste into your remote shell
3. Copy console output for your records

## What It Detects

**Proxy/Privacy Browsers:** PrivacyShield and similar NW.js-based encrypted proxy browsers distributed via Microsoft Store.

**VPN/Tunnel Apps:** 35+ VPN and proxy applications (Psiphon, Ultrasurf, Tor, commercial VPN clients).

**Browser Extensions:** VPN, proxy, and anonymizer extensions in Chrome and Edge.

**Infrastructure Gaps:** Missing filter agents, unfiltered DNS resolvers, Microsoft Store not blocked.

**Forensic Anomalies:** Empty browser history (proxy browser indicator), deleted profiles with surviving registry entries.

## Requirements

- Windows 10/11, PowerShell 5.1+, Administrator privileges
- WinPMem for memory dumps — [Download](https://github.com/Velocidex/WinPmem/releases)

## License

MIT
