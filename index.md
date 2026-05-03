---
layout: default
title: DNS Filter Bypass Forensics Toolkit
---

# DNS Filter Bypass Forensics Toolkit

**Defensive forensics scripts for IT security teams** to detect, investigate, and remediate unauthorized DNS filter bypass activity on managed Windows endpoints.

Built during a real-world incident response engagement. Open source. Zero dependencies beyond built-in Windows tools.

---

## The Toolkit

8 PowerShell scripts — all console-output-only, designed to run over remote shell with zero footprint on the target.

| Script | Purpose |
|--------|---------|
| `Full-Audit.ps1` | Complete endpoint forensic scan |
| `Filter-Bypass-Audit.ps1` | Focused compliance check |
| `Find-UserProfile.ps1` | User presence detection |
| `Find-UserHistory.ps1` | Deep historical analysis with decoded timestamps |
| `Extract-BrowserHistory.ps1` | Browser URL recovery without sqlite3 |
| `Detect-PrivacyShield.ps1` | 7-method historical detection |
| `Capture-MemoryDump.ps1` | Volatile evidence collection |
| `Remove-UserProfile.ps1` | Profile removal with verification |

[**View the Repository →**](https://github.com/CHANGE_TO_YOUR_USERNAME/DNS-Filter-Bypass-Forensics-Toolkit)

---

## Blog

{% for post in site.posts %}
### [{{ post.title }}]({{ post.url | relative_url }})
*{{ post.date | date: "%B %d, %Y" }}* — {{ post.excerpt | strip_html | truncatewords: 40 }}

---
{% endfor %}
