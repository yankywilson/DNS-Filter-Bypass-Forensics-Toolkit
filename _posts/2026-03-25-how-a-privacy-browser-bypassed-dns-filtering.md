---
layout: default
title: "How a Privacy Browser Bypassed DNS Filtering for 13 Months — And How We Caught It"
date: 2026-03-25
author: Security Team
tags: [incident-response, forensics, dns-filtering, privacyshield, powershell]
---

# How a Privacy Browser Bypassed DNS Filtering for 13 Months — And How We Caught It

*A real-world incident response walkthrough for IT security teams*

---

## The Call That Started It All

A routine check on a managed workstation turned into one of the more interesting filter bypass cases I've worked. A user had been accessing explicit content on a company workstation — but the DNS filter showed zero blocked requests, zero alerts, nothing. The machine looked clean from every dashboard we had.

It wasn't clean.

The user had installed **PrivacyShield Browser** from the Microsoft Store 13 months earlier. For over a year, every piece of web traffic from that machine was routed through an encrypted proxy, completely invisible to our DNS filtering, our firewall, and our monitoring. No logs. No alerts. No history.

This post walks through how the bypass worked, why every standard forensic method failed, what actually worked, and the detection toolkit we built as a result.

---

## What Is PrivacyShield Browser?

PrivacyShield Browser is an NW.js application — a full Chromium browser engine bundled with a Node.js runtime, packaged as a Microsoft Store app. It looks like a normal browser. It installs like a normal app. But under the hood, it does one critical thing differently:

**Every single web request is tunneled through an encrypted proxy.**

The user types `example.com` into PrivacyShield. Instead of the operating system resolving `example.com` through DNS (where the filter would intercept it), PrivacyShield wraps the entire request in TLS and sends it to its proxy server at `route.privacy-shield.app` on port 443. The proxy resolves the DNS remotely, fetches the content, and sends it back through the encrypted tunnel.

From the network's perspective, the machine is just making HTTPS connections to one domain. That's it. Normal traffic.

### Why This Defeats DNS Filtering

| What the filter expects | What actually happens |
|---|---|
| DNS query for `explicit-site.com` → filter blocks it | No DNS query is ever generated |
| Filter sees destination domain in DNS logs | Only `route.privacy-shield.app` appears |
| Agent on endpoint intercepts OS-level DNS | PrivacyShield bypasses OS DNS entirely |
| Firewall inspects destination IPs | All traffic goes to one proxy IP on port 443 |

Every DNS filtering method fails — network-level, agent-based, transparent proxy, DNS-over-HTTPS blocking, sinkholing, response policy zones. All of them. The DNS query for the destination domain simply never exists on the local network.

### Why This Defeats Local Forensics

PrivacyShield is designed to leave no trace:

- **Browser history databases** → contain only `privacy-shield.app` infrastructure URLs
- **Cookies** → only proxy session cookies
- **Login data** → empty
- **Visited links** → empty
- **DNS client event log** → only shows queries for `route.privacy-shield.app`
- **Network traces (ETL)** → only TLS connections to the proxy IP

We pulled every standard forensic artifact from that machine. Every single one came back empty of actual browsing data. PrivacyShield did exactly what it was designed to do.

---

## What Actually Worked: Memory Forensics

Here's the thing about encrypted proxy browsers — they still have to render web pages. The Chromium engine inside PrivacyShield has to decode HTML, render images, execute JavaScript, and display content to the user. All of that happens in RAM.

**URLs, page content, image data, search queries, and account credentials exist in volatile memory while the browser is running — and often persist until the next reboot.**

We captured a full memory dump using [WinPMem](https://github.com/Velocidex/WinPmem/releases) while the proxy browser was still running. 17.4 GB of raw RAM, written to disk.

Then we extracted every URL pattern from the dump using byte-level string extraction.

> **Technical note:** Standard `strings.exe` doesn't work on WinPMem dumps because they're NTFS sparse files — you get zero output. We built a chunked PowerShell reader that processes the dump in 100 MB blocks using .NET FileStream and extracts ASCII URL patterns via regex from each chunk.

**The result: 40,575 unique URLs recovered from a single memory dump.** Everything the user had browsed — sites visited, search queries, account logins, personal emails — all recovered from RAM despite the proxy browser's design to leave no local trace.

---

## The Microsoft Store Problem

One detail that made this case worse: PrivacyShield is distributed through the **Microsoft Store**.

This matters because:

1. **No admin rights needed.** Standard users can install Store apps without elevated privileges. Software restriction policies that block `.exe` and `.msi` installers don't apply.

2. **Implicit trust.** Many endpoint protection and application whitelisting solutions exempt Store apps from scrutiny.

3. **Easy reinstallation.** When we removed PrivacyShield and blocked the Store via registry policy, the user reinstalled it within hours. The registry block didn't hold because it wasn't enforced via domain GPO.

4. **Auto-updates.** Even if you block a specific version, the Store can silently update the app to a new one.

The broader trend here is concerning. Security researchers have documented similar NW.js-based browser hijackers being distributed through the Store. The Microsoft Store's trust model is being actively exploited as a distribution channel for applications that undermine network security controls.

---

## Building the Detection Toolkit

After the initial incident response, we needed to answer two questions:

1. **Was this the only machine?** The user had logged into multiple workstations across the organization.
2. **Was anyone else doing this?** The entire fleet needed to be audited.

We built a set of PowerShell scripts that could be run remotely via backstage shell with zero footprint on the target — all output to console, nothing saved to disk.

### PrivacyShield Detection (7 Methods)

Not just "is it installed right now" — we needed to catch machines where it **was** installed and later removed:

1. **Prefetch files** — Windows Prefetch records that `PrivacyShield.exe` was executed, with a last-run timestamp. Survives uninstallation.
2. **AppData packages** — PrivacyShield stores data in `AppData\Local\Packages\PrivacyShield*`. May survive uninstallation.
3. **WindowsApps folder** — Installation directory remnants under `C:\Program Files\WindowsApps\`.
4. **AppX package registry** — `Get-AppxPackage -AllUsers` for currently registered packages.
5. **Store deployment log** — `Microsoft-Windows-AppXDeploymentServer/Operational` event log records every Store install and uninstall. **Most reliable historical indicator** — survives app removal and profile deletion.
6. **Binary string search** — Read Chrome/Edge history databases at the byte level and search for `privacy-shield` strings.
7. **Windows Firewall log** — Connections to `privacy-shield.app` if logging is enabled.

### User Presence Detection

For tracing a specific user across machines:

- **Profile folder on disk** — obvious but can be deleted
- **Registry ProfileList** — survives profile folder deletion, includes `.bak` entries from corrupted profiles
- **Profile Service event log** — records every profile load/unload with timestamps, maps users to TEMP profiles
- **Security event log** — logon events (4624) with logon type classification
- **Registry profile load timestamp** — decoded FILETIME value showing the last successful profile load, even when the profile is corrupted or deleted

### Browser History Without sqlite3

Most remote shells don't have `sqlite3` available, and installing it leaves artifacts. Our solution: read the SQLite database files as raw bytes and regex-extract URL patterns from the binary data. You don't get timestamps or visit counts, but you get every URL the browser ever recorded — which is what matters for triage.

```powershell
$bytes = [System.IO.File]::ReadAllBytes($historyDbPath)
$text = [System.Text.Encoding]::ASCII.GetString($bytes)
$urls = [regex]::Matches($text, 'https?://[a-zA-Z0-9\.\-_/\?\&\=\%\+\#\@\!\~\,\;\:]+')
```

Simple, no dependencies, works over any remote shell.

---

## What We Found

The fleet audit covered 56 machines. The bypass activity was isolated to one machine. But the audit also exposed that **over half the active fleet was non-compliant** — DNS filter agents had silently stopped reporting on nearly half the machines with no alerts generated. The same agent dropout pattern that let this user operate unfiltered for 13 months was a systemic issue.

The incident drove a complete remediation:

- Filter agents reinstalled on all non-compliant machines
- Microsoft Store blocked fleet-wide via Group Policy
- Wi-Fi DNS hardened to use filtered resolvers
- Monthly compliance audits using the fleet audit script
- Monitoring and alerting for filter agent health
- User profiles removed from all investigated machines

---

## The Toolkit

We've open-sourced the complete detection toolkit:

[**DNS-Filter-Bypass-Forensics-Toolkit on GitHub →**](https://github.com/CHANGE_TO_YOUR_USERNAME/DNS-Filter-Bypass-Forensics-Toolkit)

8 PowerShell scripts, zero dependencies, all console-output-only:

| Script | Purpose |
|--------|---------|
| `Full-Audit.ps1` | Complete endpoint scan — bypass tools + user investigation + infrastructure |
| `Filter-Bypass-Audit.ps1` | Focused compliance check |
| `Find-UserProfile.ps1` | Was this user ever on this machine? |
| `Find-UserHistory.ps1` | Deep historical presence with decoded timestamps |
| `Extract-BrowserHistory.ps1` | Pull URLs from Chrome/Edge without sqlite3 |
| `Detect-PrivacyShield.ps1` | 7-method historical detection |
| `Capture-MemoryDump.ps1` | Full evidence collection with WinPMem |
| `Remove-UserProfile.ps1` | Profile removal with verification |

---

## Key Takeaways

### For DNS Filtering Providers
- Block `route.privacy-shield.app` and `*.privacy-shield.app` immediately
- Classify PrivacyShield under Proxy/Anonymizer and Filter Bypass categories
- Monitor for similar NW.js-based proxy browsers appearing on the Microsoft Store
- Consider SNI-based detection for TLS connections to known proxy domains

### For IT Administrators
- Block the Microsoft Store via GPO unless there's a business requirement
- Don't rely on DNS filtering alone — endpoint application control is needed
- Monitor filter agent **health**, not just blocked requests
- An agent that silently stops reporting is worse than no agent — at least a missing agent shows a gap in your dashboard
- Audit your fleet regularly, not just after incidents
- Lock down Wi-Fi DNS to filtered resolvers — a machine that bypasses Ethernet DNS on Wi-Fi is unprotected

### For Incident Responders
- When a privacy/proxy browser is involved, skip browser history and go straight to memory forensics
- WinPMem produces sparse files — standard `strings.exe` returns nothing. Use chunked byte-level extraction
- Windows Profile Service logs (`Microsoft-Windows-User Profile Service/Operational`) are gold for mapping user sessions to machines and TEMP profiles
- The Store deployment log (`AppXDeploymentServer/Operational`) is the most reliable historical indicator of Store app installation — survives uninstallation and profile deletion
- Don't trust browser history file sizes as an absence indicator — check the binary content

---

*This post is based on a real incident response engagement. All identifying details have been removed. The detection toolkit is open source and available for use in any managed Windows environment.*

[**Get the toolkit →**](https://github.com/CHANGE_TO_YOUR_USERNAME/DNS-Filter-Bypass-Forensics-Toolkit)
