# SOC RDP Brute-Force Detector

> Built on real infrastructure. Tested against real attackers.
> 355 failed logins caught. 5 countries tracked. 5 IPs auto-blocked. 0 manual steps.

![Dashboard](screenshots/dashboard.png)

---

## What This Is

A real-time Security Operations Center (SOC) pipeline that monitors Windows 
Security Event Logs for RDP brute-force attacks, enriches every event with 
GeoIP data, automatically blocks attacker IPs via Windows Firewall, and 
displays everything on a live HTML dashboard.

No third-party SIEM. No agents. No commercial tools.
Pure PowerShell + HTML + JavaScript running on a standard Windows Server.

---

## Real-World Results

This system was deployed on a live cloud Windows Server with RDP port 3389 
exposed to the internet. Within 22 minutes of going live, the first attack arrived.

| Metric | Result |
|---|---|
| Failed logins detected | 355 |
| Countries tracked | 5+ |
| Attacker IPs auto-blocked | 5 |
| Manual steps required | 0 |
| Detection-to-block time | < 3 seconds |
| Legitimate logins | 1 (own IP, Chennai) |

**Attack sources observed:**
- 🇱🇹 Lithuania — 4 IPs from same /24 subnet, 74 attempts each, coordinated sweep
- 🇫🇷 France — 120 attempts, mixed username wordlist
- 🇩🇪 Germany — high-speed scanner, generic wordlist
- 🇨🇳 China — fastest volume, moved through usernames rapidly
- 🇷🇺 Russia — lower volume, unusual targeted usernames

**Usernames targeted by attackers:**
Administrator · admin · guest · backup · user · test · support · 
the server's own hostname · random wordlist strings

---

## Architecture
```
Windows Security Event Log
        │
        ▼
  RDP_Monitor.ps1          ← Polls Get-WinEvent every 10s
        │
        ├── Parse-EventMessage     ← Regex extracts IP, user, logon type
        ├── Test-BruteForce        ← Sliding window counter per IP
        ├── Get-GeoIP              ← Enrichment via ip-api.com (cached)
        ├── Write-JsonLine         ← NDJSON append to rdp_events.json
        ├── Write-Alert            ← Severity-rated alert to rdp_alerts.json
        └── New-NetFirewallRule    ← Auto-block on threshold breach
                │
                ▼
    Start-DashboardServer.ps1     ← Lightweight HTTP server (localhost:8080)
                │
                ▼
        soc_dashboard.html        ← Live dashboard, polls every 8s
```

---

## Features

**Detection**
- Monitors Event ID 4625 (failed login) and 4624 (successful login)
- Filters to Logon Type 10 (RemoteInteractive/RDP) and Type 3 (Network) only
- Eliminates local system noise — no false positives from service accounts
- Tracks unique Event Record IDs to prevent duplicate processing on restart

**Automated Response**
- Sliding time-window brute-force detection (configurable threshold + window)
- Auto-blocks attacker IP via `New-NetFirewallRule` — zero human input
- Severity classification: MEDIUM / HIGH / CRITICAL based on attempt count
- High-risk country flagging (CN, RU, KP, IR, BY — configurable)

**GeoIP Enrichment**
- Country, city, ISP, and coordinates for every source IP
- In-memory cache — known IPs never re-queried
- Rate limiter (1 req/sec) — stays within ip-api.com free tier
- Private/loopback IP detection and skip

**Logging**
- NDJSON format — one compact JSON object per line, append-only
- Crash-safe — a mid-write failure loses one entry, never the whole file
- Rolling trim to configurable max entries (default 500)
- Separate files for events, alerts, and stats

**Live Dashboard**
- KPI cards: failed logins, successful logins, active alerts, unique IPs, uptime
- Real-time event table with filters by IP, username, event type, country
- Top attacking IPs bar chart
- Threat alert panel with severity badges
- Live ticker feed
- Toast notifications on new events and detections
- Polls every 8 seconds with cache-busting fetch

---

## File Structure
```
SOC-RDP-BruteForce-Detector/
│
├── RDP_Monitor.ps1              # Main detection + response engine
├── Start-DashboardServer.ps1    # Local HTTP server for dashboard
├── soc_dashboard.html           # Live SOC dashboard
│
├── rdp_events.json              # Auto-created: NDJSON event log
├── rdp_alerts.json              # Auto-created: brute-force alerts
├── rdp_stats.json               # Auto-created: live stats snapshot
│
└── screenshots/
    ├── dashboard.png            # Full dashboard view
    ├── live-attack.png          # Live attack in progress
    └── blocked-ips.png          # Firewall rules created
```

---

## Quick Start

### Prerequisites
- Windows Server or Windows 10/11
- PowerShell 5.1+
- Run as Administrator (required for Event Log access and firewall rules)
- Port 3389 open (to receive RDP traffic you want to monitor)

### Step 1 — Set execution policy
```powershell
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
```

### Step 2 — Enable audit policy (required once)
```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Credential Validation" /success:enable /failure:enable
```

### Step 3 — Start the monitor (Admin terminal)
```powershell
cd C:\SOC-RDP-BruteForce-Detector
.\RDP_Monitor.ps1
```

### Step 4 — Start the dashboard server (second terminal)
```powershell
.\Start-DashboardServer.ps1
```

### Step 5 — Open the dashboard
```
http://localhost:8080/soc_dashboard.html
```

---

## Configuration

All settings are in the `$Config` block at the top of `RDP_Monitor.ps1`:
```powershell
$Config = @{
    BruteThreshold    = 5        # failures before alert fires
    BruteWindowSecs   = 300      # sliding window (5 minutes)
    PollIntervalSecs  = 10       # how often to check for new events
    MaxLogEntries     = 500      # rolling log size
    GeoIPRateLimit    = 1        # seconds between GeoIP API calls
    WhitelistIPs      = @("127.0.0.1", "::1", "YOUR.OWN.IP.HERE")
    HighRiskCountries = @("CN","RU","KP","IR","BY")
}
```

**Important:** Add your own IP to `WhitelistIPs` before running to prevent self-lockout.

---

## Key Engineering Decisions

**Why NDJSON instead of a JSON array?**
A JSON array file corrupts completely if the process crashes mid-write. NDJSON (one object per line) is append-only — a crash loses at most one line. The dashboard parses line-by-line and skips any malformed entries silently. This is how production log systems work.

**Why filter 4624 events so strictly?**
Event ID 4624 (successful login) fires hundreds of times per hour from local service accounts, scheduled tasks, and system processes — all with no source IP. Without filtering to Logon Type 10 (RemoteInteractive) and Type 3 (Network) only, 90% of the data is noise that would generate false positives.

**Why does a blocked IP still show FAILED in the log?**
The Windows Firewall block operates at the network layer. The RDP authentication layer logs the event before the firewall rule fully evaluates the connection. This is expected behaviour. The dashboard shows a BLOCKED badge so operators know the auto-response already fired.

**Why no external SIEM or agent?**
Intentional. The goal was to understand the full detection pipeline from raw event to dashboard using only built-in Windows capabilities and code written from scratch. Every component is transparent and auditable.

---

## What I Learned

Building this on real infrastructure against real attacks taught me things no lab environment replicates:

- Attackers operate as infrastructure, not individuals — coordinated subnet sweeps from the same /24 block, identical failure signatures, automated wordlists
- Detection without automated response is just notification — you need the full loop: detect → enrich → decide → respond → log → display
- Reliability engineering is different from feature engineering — null checks, rate limiting, crash-safe logging, and rolling file trims only matter when something goes wrong on a live system
- The auth and network layers are independent — understanding where in the stack each component operates changes how you interpret log data

---

## Limitations and Future Work

- [ ] Email / Microsoft Teams alert on brute-force detection
- [ ] Subnet-aware detection (flag coordinated /24 sweeps)
- [ ] VirusTotal / AbuseIPDB reputation lookup per attacker IP
- [ ] Auto-report confirmed attackers to AbuseIPDB
- [ ] Scheduled auto-unblock after 24h cooldown
- [ ] Daily automated PDF threat report
- [ ] Wazuh / Elastic SIEM integration

---

## Disclaimer

This tool is built for defensive security monitoring on systems you own and 
are authorised to monitor. Do not deploy against systems you do not own. 
The GeoIP data is approximate and should not be used as definitive attribution.

---

## Author

**Bharath G** — Cybersecurity Engineer · Blue Team  
Chennai, India  
Built and tested on live infrastructure · March 2026

---

## License

MIT License — free to use, modify, and distribute with attribution.
```

---

## GitHub Topics (paste into the Topics field on your repo page)
```
powershell  rdp  brute-force  soc  blue-team  threat-detection  
windows-security  incident-response  cybersecurity  siem  
geolocation  firewall  event-log  real-time  dashboard
```

---

## Pinned Repository Description (shown on your GitHub profile)
```
Real-time RDP brute-force detector — caught 355 live attacks 
from 5 countries, auto-blocked all of them. PowerShell + 
HTML dashboard. Zero manual steps. Built on live infrastructure.
