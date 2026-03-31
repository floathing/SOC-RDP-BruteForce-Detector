# ==============================================================================
# SOC RDP BRUTE FORCE DETECTION SYSTEM  -  PowerShell 5.1 Compatible
# Monitors Event IDs 4625 (failed) & 4624 (success)
# Auto-blocks IPs after threshold failures | Serves live HTML dashboard
# ==============================================================================
# REQUIREMENTS:
#   - Run as Administrator
#   - Windows 10/11 or Windows Server 2012+
#   - PowerShell 5.1  (NO PS7 features - ?? and ?. removed)
#   - Audit Policy: "Audit Logon Events" must be enabled
#
# USAGE:
#   Right-click PowerShell -> Run as Administrator
#   cd C:\path\to\script\folder
#   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
#   .\RDP_BruteForce_SOC.ps1
#   Then open browser: http://localhost:8080
# ==============================================================================

#Requires -RunAsAdministrator

# --- PS5.1 NULL-COALESCING HELPER (replaces the ?? operator) -----------------
function Coalesce {
    param($Value, $Default)
    if ($null -ne $Value -and "$Value" -ne "") { return $Value }
    return $Default
}

# --- CONFIGURATION ------------------------------------------------------------
$CONFIG = @{
    BlockThreshold      = 20
    HardBlockThreshold  = 30
    PollIntervalSeconds = 10
    JsonLogPath         = "$PSScriptRoot\rdp_events.json"
    BlockedIpsPath      = "$PSScriptRoot\blocked_ips.json"
    HttpPort            = 8080
    GeoApiUrl           = "http://ip-api.com/json/{IP}?fields=status,country,countryCode,regionName,city,isp,org,query"
    MaxEventsToKeep     = 500
    WhitelistIPs        = @("127.0.0.1", "::1", "0.0.0.0")
    DashboardPath       = "$PSScriptRoot\dashboard.html"
}

# --- GLOBALS ------------------------------------------------------------------
$Global:FailedAttempts = @{}
$Global:BlockedIPs     = @{}
$Global:GeoCache       = @{}
$Global:EventsLog      = New-Object System.Collections.Generic.List[PSObject]
$Global:Stats          = @{
    TotalFailed   = 0
    TotalSuccess  = 0
    TotalBlocked  = 0
    ActiveThreats = 0
    StartTime     = (Get-Date).ToString("o")
    LastUpdated   = ""
}
$Global:HttpListener  = $null
$Global:LastEventTime = (Get-Date).AddMinutes(-5)

# --- WRITE-LOG ----------------------------------------------------------------
function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $colors = @{ INFO="Cyan"; WARN="Yellow"; ERROR="Red"; SUCCESS="Green"; BLOCK="Magenta" }
    if ($colors.ContainsKey($Level)) { $color = $colors[$Level] } else { $color = "White" }
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] [$Level] $Message" -ForegroundColor $color
}

# --- ATOMIC JSON WRITE --------------------------------------------------------
function Write-JsonSafe {
    param([string]$Path, [object]$Data)
    try {
        $json     = $Data | ConvertTo-Json -Depth 10 -Compress
        $tmp      = "$Path.tmp"
        [System.IO.File]::WriteAllText($tmp, $json, [System.Text.Encoding]::UTF8)
        Move-Item -Path $tmp -Destination $Path -Force
    } catch {
        Write-Log "Failed to write JSON to ${Path}: $_" "ERROR"
    }
}

# --- LOAD EXISTING DATA -------------------------------------------------------
function Initialize-Data {
    if (Test-Path $CONFIG.BlockedIpsPath) {
        try {
            $loaded = Get-Content $CONFIG.BlockedIpsPath -Raw | ConvertFrom-Json
            foreach ($p in $loaded.PSObject.Properties) { $Global:BlockedIPs[$p.Name] = $p.Value }
            Write-Log "Loaded $($Global:BlockedIPs.Count) previously blocked IPs" "INFO"
        } catch { Write-Log "Starting fresh (blocked IPs)" "WARN" }
    }
    if (Test-Path $CONFIG.JsonLogPath) {
        try {
            $ex = Get-Content $CONFIG.JsonLogPath -Raw | ConvertFrom-Json
            if ($ex.events) { foreach ($e in $ex.events) { $Global:EventsLog.Add($e) } }
            Write-Log "Loaded $($Global:EventsLog.Count) existing events" "INFO"
        } catch { Write-Log "Starting fresh (event log)" "WARN" }
    }
}

# --- GEOLOCATION --------------------------------------------------------------
function Get-GeoLocation {
    param([string]$IP)
    if ($Global:GeoCache.ContainsKey($IP)) { return $Global:GeoCache[$IP] }

    $privateRanges = @("^10\.", "^192\.168\.", "^172\.(1[6-9]|2[0-9]|3[01])\.", "^127\.", "^::1$", "^0\.0\.0\.0$", "^-$", "^$")
    foreach ($r in $privateRanges) {
        if ($IP -match $r) {
            $g = @{ country="Local/Private"; countryCode="LO"; city="Internal"; isp="Internal Network"; flag="[LAN]" }
            $Global:GeoCache[$IP] = $g; return $g
        }
    }

    try {
        $url = $CONFIG.GeoApiUrl -replace "\{IP\}", $IP
        $res = Invoke-RestMethod -Uri $url -TimeoutSec 5 -ErrorAction Stop
        if ($res.status -eq "success") {
            $g = @{
                country     = (Coalesce $res.country     "Unknown")
                countryCode = (Coalesce $res.countryCode "??")
                city        = (Coalesce $res.city        "Unknown")
                region      = (Coalesce $res.regionName  "")
                isp         = (Coalesce $res.isp         "Unknown")
                org         = (Coalesce $res.org         "")
                flag        = "[$(if($res.countryCode){$res.countryCode.ToUpper()}else{'??'})]"
            }
            $Global:GeoCache[$IP] = $g; return $g
        }
    } catch { Write-Log "Geo lookup failed for ${IP}: $_" "WARN" }

    $fb = @{ country="Unknown"; countryCode="??"; city="Unknown"; isp="Unknown"; flag="[??]" }
    $Global:GeoCache[$IP] = $fb; return $fb
}

# --- SUBSTATUS DESCRIPTION ----------------------------------------------------
function Get-SubStatusDesc {
    param([string]$Code)
    $map = @{
        "0xC000006A"="Wrong Password"; "0xC0000064"="User Does Not Exist";
        "0xC000006D"="Bad Username/Auth"; "0xC000006F"="Outside Logon Hours";
        "0xC0000071"="Password Expired"; "0xC0000072"="Account Disabled";
        "0xC0000193"="Account Expired"; "0xC0000234"="Account Locked Out";
        "0xC000015B"="Logon Type Not Granted"
    }
    if ($Code -and $map.ContainsKey($Code)) { return $map[$Code] }
    if ($Code) { return $Code }
    return "Unknown"
}

# --- SEVERITY -----------------------------------------------------------------
function Get-Severity {
    param([int]$n)
    if ($n -ge 30) { return "CRITICAL" }
    if ($n -ge 20) { return "HIGH" }
    if ($n -ge 10) { return "MEDIUM" }
    if ($n -ge 5)  { return "LOW" }
    return "INFO"
}

# --- PARSE 4625 ---------------------------------------------------------------
function Parse-FailedLogin {
    param($Event)
    $msg  = if ($Event.Message) { $Event.Message } else { "" }
    $xml  = $null
    try { $xml = [xml]$Event.ToXml() } catch {}

    $srcIP  = "-"; $user = "-"; $ws = "-"; $lt = "-"; $fr = "-"

    if ($xml) {
        foreach ($d in $xml.Event.EventData.Data) {
            $v = if ($d.'#text') { $d.'#text' } else { "-" }
            switch ($d.Name) {
                "IpAddress"       { if ($v -ne "-" -and $v) { $srcIP = $v } }
                "TargetUserName"  { if ($v -ne "-" -and $v) { $user  = $v } }
                "WorkstationName" { if ($v -ne "-" -and $v) { $ws    = $v } }
                "LogonType"       { $lt = $v }
                "SubStatus"       { $fr = Get-SubStatusDesc $v }
            }
        }
    }

    # Regex fallback
    if ($srcIP -eq "-" -and $msg -match "Source Network Address:\s+(\S+)") { $srcIP = $Matches[1].Trim() }
    if ($user  -eq "-" -and $msg -match "Account Name:\s+(\S+)")           { $user  = $Matches[1].Trim() }
    if ($ws    -eq "-" -and $msg -match "Workstation Name:\s+(\S+)")        { $ws    = $Matches[1].Trim() }

    $srcIP = $srcIP -replace "^::ffff:", ""
    if (@("-","","ANONYMOUS LOGON",$null) -contains $user) { $user = "Unknown" }
    if (-not $ws -or $ws -eq "-") { $ws = "N/A" }

    return @{ SourceIP=$srcIP; Username=$user; Workstation=$ws; LogonType=$lt; FailReason=$fr }
}

# --- BLOCK IP -----------------------------------------------------------------
function Block-IPAddress {
    param([string]$IP, [string]$Reason = "Brute Force", [int]$Count = 0)
    if ($CONFIG.WhitelistIPs -contains $IP -or $IP -eq "-" -or $IP -eq "") {
        Write-Log "Skipping whitelisted/invalid IP: $IP" "WARN"; return $false
    }
    $rule = "SOC_BLOCK_$IP"
    if (-not (Get-NetFirewallRule -DisplayName $rule -ErrorAction SilentlyContinue)) {
        try {
            New-NetFirewallRule -DisplayName $rule -Direction Inbound -Action Block `
                -RemoteAddress $IP -Protocol Any `
                -Description "SOC Auto-Block: $Reason ($Count attempts)" -ErrorAction Stop | Out-Null
            Write-Log "BLOCKED: $IP ($Count attempts)" "BLOCK"
        } catch {
            Write-Log "Firewall rule failed for ${IP}: $_" "ERROR"; return $false
        }
    } else {
        Write-Log "Already blocked: $IP" "WARN"
    }
    $geo = Get-GeoLocation $IP
    $Global:BlockedIPs[$IP] = @{
        IP=$IP; BlockedAt=(Get-Date).ToString("o"); Reason=$Reason
        AttemptCount=$Count; Country=$geo.country; City=$geo.city; Flag=$geo.flag; RuleName=$rule
    }
    Write-JsonSafe -Path $CONFIG.BlockedIpsPath -Data $Global:BlockedIPs
    return $true
}

# --- UNBLOCK IP ---------------------------------------------------------------
function Unblock-IPAddress {
    param([string]$IP)
    try {
        Remove-NetFirewallRule -DisplayName "SOC_BLOCK_$IP" -ErrorAction Stop
        $Global:BlockedIPs.Remove($IP)
        Write-JsonSafe -Path $CONFIG.BlockedIpsPath -Data $Global:BlockedIPs
        Write-Log "Unblocked: $IP" "SUCCESS"; return $true
    } catch {
        Write-Log "Unblock failed for ${IP}: $_" "ERROR"; return $false
    }
}

# --- PROCESS EVENTS -----------------------------------------------------------
function Process-Events {
    Write-Log "Polling since $($Global:LastEventTime.ToString('HH:mm:ss'))..." "INFO"
    $nowTime   = Get-Date
    $newEvents = New-Object System.Collections.Generic.List[PSObject]

    # 4625 Failed logins
    try {
        $evts = Get-WinEvent -FilterHashtable @{ LogName="Security"; Id=4625; StartTime=$Global:LastEventTime } -ErrorAction SilentlyContinue
        if ($evts) {
            foreach ($evt in $evts) {
                $f  = Parse-FailedLogin $evt
                $ip = $f.SourceIP
                if ($ip -ne "-" -and $ip -ne "") {
                    if (-not $Global:FailedAttempts.ContainsKey($ip)) { $Global:FailedAttempts[$ip] = 0 }
                    $Global:FailedAttempts[$ip]++
                }
                $geo = Get-GeoLocation $ip
                $cnt = if ($Global:FailedAttempts.ContainsKey($ip)) { $Global:FailedAttempts[$ip] } else { 1 }
                $sev = Get-Severity $cnt
                $blk = $Global:BlockedIPs.ContainsKey($ip)

                $obj = [PSCustomObject]@{
                    id          = [System.Guid]::NewGuid().ToString()
                    eventId     = 4625; type="FAILED"
                    timestamp   = $evt.TimeCreated.ToString("o")
                    sourceIP    = $ip;  username=$f.Username; workstation=$f.Workstation
                    logonType   = $f.LogonType; failReason=$f.FailReason
                    country     = $geo.country; countryCode=$geo.countryCode
                    city        = $geo.city;    isp=$geo.isp; flag=$geo.flag
                    attemptCount= $cnt; isBlocked=$blk; severity=$sev
                }
                $newEvents.Add($obj)
                $Global:Stats.TotalFailed++

                if (-not $blk) {
                    if ($cnt -ge $CONFIG.HardBlockThreshold) { Block-IPAddress -IP $ip -Reason "Hard Block" -Count $cnt }
                    elseif ($cnt -ge $CONFIG.BlockThreshold)  { Block-IPAddress -IP $ip -Reason "Brute Force" -Count $cnt }
                }
            }
        }
    } catch { Write-Log "4625 query error: $_" "ERROR" }

    # 4624 Successful logins (RDP only)
    try {
        $evts = Get-WinEvent -FilterHashtable @{ LogName="Security"; Id=4624; StartTime=$Global:LastEventTime } -ErrorAction SilentlyContinue
        if ($evts) {
            foreach ($evt in $evts) {
                $xml = $null; try { $xml = [xml]$evt.ToXml() } catch {}
                $lt="-"; $ip="-"; $un="-"; $ws="-"
                if ($xml) {
                    foreach ($d in $xml.Event.EventData.Data) {
                        $v = if ($d.'#text') { $d.'#text' } else { "-" }
                        switch ($d.Name) {
                            "LogonType"       { $lt = $v }
                            "IpAddress"       { if ($v -ne "-" -and $v) { $ip = $v } }
                            "TargetUserName"  { $un = $v }
                            "WorkstationName" { if ($v -ne "-" -and $v) { $ws = $v } }
                        }
                    }
                }
                if ($lt -ne "10") { continue }
                $ip = $ip -replace "^::ffff:", ""
                if ($ip -eq "-" -or $ip -eq "") { continue }
                if (@("SYSTEM","-","","ANONYMOUS LOGON",$null) -contains $un) { continue }

                $geo = Get-GeoLocation $ip
                $cnt = if ($Global:FailedAttempts.ContainsKey($ip)) { $Global:FailedAttempts[$ip] } else { 0 }
                $blk = $Global:BlockedIPs.ContainsKey($ip)

                $obj = [PSCustomObject]@{
                    id          = [System.Guid]::NewGuid().ToString()
                    eventId     = 4624; type="SUCCESS"
                    timestamp   = $evt.TimeCreated.ToString("o")
                    sourceIP    = $ip; username=(Coalesce $un "Unknown"); workstation=(Coalesce $ws "N/A")
                    logonType   = $lt; failReason="N/A"
                    country     = $geo.country; countryCode=$geo.countryCode
                    city        = $geo.city;    isp=$geo.isp; flag=$geo.flag
                    attemptCount= $cnt; isBlocked=$blk; severity=if($blk){"CRITICAL"}else{"LOW"}
                }
                $newEvents.Add($obj)
                $Global:Stats.TotalSuccess++
                if ($cnt -gt 3) { Write-Log "ALERT: $ip succeeded after $cnt failures!" "WARN" }
            }
        }
    } catch { Write-Log "4624 query error: $_" "ERROR" }

    # Merge & save
    if ($newEvents.Count -gt 0) {
        foreach ($e in $newEvents) { $Global:EventsLog.Add($e) }
        while ($Global:EventsLog.Count -gt $CONFIG.MaxEventsToKeep) { $Global:EventsLog.RemoveAt(0) }
        Write-Log "Processed $($newEvents.Count) events (Total: $($Global:EventsLog.Count))" "SUCCESS"
    }

    $Global:Stats.LastUpdated   = (Get-Date).ToString("o")
    $Global:Stats.TotalBlocked  = $Global:BlockedIPs.Count
    $Global:Stats.ActiveThreats = ($Global:FailedAttempts.Values | Where-Object { $_ -ge 5 } | Measure-Object).Count

    $top = $Global:FailedAttempts.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object {
        $g = Get-GeoLocation $_.Key
        @{ ip=$_.Key; count=$_.Value; country=$g.country; flag=$g.flag; blocked=$Global:BlockedIPs.ContainsKey($_.Key) }
    }

    Write-JsonSafe -Path $CONFIG.JsonLogPath -Data @{
        stats        = $Global:Stats
        events       = $Global:EventsLog.ToArray()
        topAttackers = @($top)
        blockedIPs   = @($Global:BlockedIPs.Values)
        failCounts   = $Global:FailedAttempts
    }
    $Global:LastEventTime = $nowTime
}

# --- GENERATE DASHBOARD HTML --------------------------------------------------
function Generate-Dashboard {
    $html = @'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SOC RDP Threat Monitor</title>
<link href="https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Exo+2:wght@400;600;800&display=swap" rel="stylesheet">
<style>
:root{--bg:#070b12;--bg2:#0d1320;--bg3:#111927;--border:#1a2a3a;--accent:#00d4ff;--accent2:#ff3c6e;--success:#00e676;--text:#c8d8e8;--text2:#6a8099;--mono:'Share Tech Mono',monospace;--sans:'Exo 2',sans-serif;--critical:#ff1744;--high:#ff5722;--medium:#ffc107;--low:#69f0ae;--info:#40c4ff}
*{margin:0;padding:0;box-sizing:border-box}
body{background:var(--bg);color:var(--text);font-family:var(--sans);min-height:100vh;overflow-x:hidden}
body::before{content:'';position:fixed;inset:0;z-index:9999;pointer-events:none;background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,0.04) 2px,rgba(0,0,0,0.04) 4px)}
header{display:flex;align-items:center;justify-content:space-between;padding:16px 28px;background:linear-gradient(90deg,#020810,var(--bg2));border-bottom:1px solid var(--border);position:sticky;top:0;z-index:100}
.logo{display:flex;align-items:center;gap:12px}
.logo-icon{width:38px;height:38px;background:linear-gradient(135deg,var(--accent),var(--accent2));border-radius:8px;display:flex;align-items:center;justify-content:center;font-size:18px}
.logo-text{font-size:13px;font-weight:800;letter-spacing:3px;color:var(--accent);text-transform:uppercase}
.logo-sub{font-size:10px;color:var(--text2);letter-spacing:2px}
.header-right{display:flex;align-items:center;gap:20px}
.live-badge{display:flex;align-items:center;gap:6px;font-family:var(--mono);font-size:11px;color:var(--success);background:rgba(0,230,118,0.08);border:1px solid rgba(0,230,118,0.2);padding:4px 10px;border-radius:20px}
.pulse{width:7px;height:7px;border-radius:50%;background:var(--success);animation:pulse 1.5s infinite}
@keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.5;transform:scale(1.3)}}
.stats-bar{display:grid;grid-template-columns:repeat(5,1fr);gap:1px;background:var(--border);border-bottom:1px solid var(--border)}
.stat-card{background:var(--bg2);padding:20px 24px;display:flex;flex-direction:column;gap:4px;position:relative}
.stat-card::after{content:'';position:absolute;bottom:0;left:0;right:0;height:2px}
.stat-card.failed::after{background:var(--accent2)}.stat-card.success::after{background:var(--success)}
.stat-card.blocked::after{background:var(--critical)}.stat-card.threats::after{background:var(--medium)}.stat-card.uptime::after{background:var(--accent)}
.stat-label{font-size:10px;letter-spacing:2px;color:var(--text2);text-transform:uppercase}
.stat-value{font-family:var(--mono);font-size:28px;line-height:1}
.stat-card.failed .stat-value{color:var(--accent2)}.stat-card.success .stat-value{color:var(--success)}
.stat-card.blocked .stat-value{color:var(--critical)}.stat-card.threats .stat-value{color:var(--medium)}.stat-card.uptime .stat-value{color:var(--accent)}
.stat-trend{font-size:10px;color:var(--text2);font-family:var(--mono)}
.tl-wrap{background:var(--bg2);border-bottom:1px solid var(--border)}
.tl-hdr{padding:10px 20px 6px;font-size:9px;letter-spacing:2px;color:var(--text2);text-transform:uppercase;display:flex;justify-content:space-between}
#tlCanvas{width:100%;height:90px;display:block}
.main-grid{display:grid;grid-template-columns:1fr 310px;gap:1px;background:var(--border)}
.panel{background:var(--bg2);display:flex;flex-direction:column}
.ph{display:flex;align-items:center;justify-content:space-between;padding:14px 20px;border-bottom:1px solid var(--border);background:var(--bg3)}
.pt{font-size:11px;font-weight:600;letter-spacing:2px;text-transform:uppercase;color:var(--accent)}
.pc{font-family:var(--mono);font-size:11px;color:var(--text2);background:var(--bg);padding:2px 8px;border-radius:10px}
.fb{display:flex;gap:8px;padding:12px 20px;border-bottom:1px solid var(--border);background:var(--bg)}
.fbtn{font-family:var(--mono);font-size:10px;letter-spacing:1px;padding:4px 12px;border-radius:4px;border:1px solid var(--border);background:transparent;color:var(--text2);cursor:pointer;transition:all .15s;text-transform:uppercase}
.fbtn.active,.fbtn:hover{border-color:var(--accent);color:var(--accent);background:rgba(0,212,255,.05)}
.fbtn.fa.active{border-color:var(--accent2);color:var(--accent2);background:rgba(255,60,110,.05)}
.fbtn.fs.active{border-color:var(--success);color:var(--success);background:rgba(0,230,118,.05)}
.fbtn.fb2.active{border-color:var(--critical);color:var(--critical);background:rgba(255,23,68,.05)}
.si{flex:1;background:var(--bg2);border:1px solid var(--border);color:var(--text);font-family:var(--mono);font-size:11px;padding:4px 12px;border-radius:4px;outline:none}
.si:focus{border-color:var(--accent)}
.tw{overflow:auto;flex:1}
table{width:100%;border-collapse:collapse;font-size:12px}
thead th{text-align:left;padding:10px 14px;font-size:9px;letter-spacing:2px;color:var(--text2);text-transform:uppercase;background:var(--bg);border-bottom:1px solid var(--border);position:sticky;top:0;z-index:10;white-space:nowrap;cursor:pointer}
thead th:hover{color:var(--accent)}
tbody tr{border-bottom:1px solid rgba(26,42,58,.5);transition:background .1s}
tbody tr:hover{background:rgba(0,212,255,.03)}
tbody tr.nr{animation:rs .4s ease}
@keyframes rs{from{opacity:0;transform:translateX(-8px)}to{opacity:1;transform:none}}
td{padding:8px 14px;vertical-align:middle;font-family:var(--mono);white-space:nowrap}
.bx{display:inline-flex;align-items:center;gap:4px;font-size:9px;letter-spacing:1px;padding:2px 7px;border-radius:3px;font-weight:600;text-transform:uppercase}
.bx.FAILED{background:rgba(255,60,110,.15);color:var(--accent2);border:1px solid rgba(255,60,110,.3)}
.bx.SUCCESS{background:rgba(0,230,118,.1);color:var(--success);border:1px solid rgba(0,230,118,.2)}
.bx.CRITICAL{background:rgba(255,23,68,.2);color:var(--critical);border:1px solid rgba(255,23,68,.3)}
.bx.HIGH{background:rgba(255,87,34,.15);color:var(--high);border:1px solid rgba(255,87,34,.3)}
.bx.MEDIUM{background:rgba(255,193,7,.1);color:var(--medium);border:1px solid rgba(255,193,7,.2)}
.bx.LOW{background:rgba(105,240,174,.1);color:var(--low);border:1px solid rgba(105,240,174,.2)}
.bx.INFO{background:rgba(64,196,255,.1);color:var(--info);border:1px solid rgba(64,196,255,.2)}
.bx.BLK{background:rgba(255,23,68,.25);color:#ff6b6b;border:1px solid rgba(255,23,68,.5)}
.ipc{color:var(--accent);font-size:11px}.ipc.bi{color:var(--critical);text-decoration:line-through}
.uc{color:var(--text);font-size:11px}.gc{color:var(--text2);font-size:11px}
.sidebar{background:var(--bg2);border-left:1px solid var(--border)}
.ss{border-bottom:1px solid var(--border)}
.ssh{padding:12px 16px;font-size:9px;letter-spacing:2px;color:var(--text2);text-transform:uppercase;background:var(--bg3);display:flex;justify-content:space-between}
.ai{display:flex;align-items:center;gap:10px;padding:10px 16px;border-bottom:1px solid rgba(26,42,58,.4)}
.ar{font-family:var(--mono);font-size:10px;color:var(--text2);width:18px}
.ainfo{flex:1;min-width:0}
.aip{font-family:var(--mono);font-size:11px;color:var(--accent)}.aip.bl{color:var(--critical)}
.ageo{font-size:10px;color:var(--text2)}
.acnt{font-family:var(--mono);font-size:13px;font-weight:600;min-width:32px;text-align:right}
.bw{height:3px;background:var(--bg);border-radius:2px;margin-top:4px}
.bf{height:100%;border-radius:2px;background:linear-gradient(90deg,var(--accent2),var(--critical));transition:width .5s}
.bli{padding:10px 16px;border-bottom:1px solid rgba(26,42,58,.4)}
.blr{display:flex;align-items:center;justify-content:space-between}
.bla{font-family:var(--mono);font-size:11px;color:var(--critical)}
.blm{font-size:10px;color:var(--text2);margin-top:2px}
.ub{font-family:var(--mono);font-size:9px;padding:3px 8px;border:1px solid rgba(255,23,68,.4);background:transparent;color:var(--critical);border-radius:3px;cursor:pointer}
.ub:hover{background:rgba(255,23,68,.1)}
#ac{position:fixed;top:70px;right:20px;display:flex;flex-direction:column;gap:8px;z-index:9998;pointer-events:none}
.at{background:var(--bg3);border:1px solid var(--critical);border-left:4px solid var(--critical);padding:12px 16px;border-radius:6px;max-width:320px;animation:ti .3s ease;pointer-events:all}
.at.warn{border-color:var(--medium);border-left-color:var(--medium)}
@keyframes ti{from{opacity:0;transform:translateX(20px)}to{opacity:1;transform:none}}
.att{font-size:11px;font-weight:600;color:var(--critical);letter-spacing:1px}
.at.warn .att{color:var(--medium)}
.atm{font-family:var(--mono);font-size:10px;color:var(--text);margin-top:4px}
.es{padding:50px 20px;text-align:center;color:var(--text2);font-family:var(--mono);font-size:12px}
.ei{font-size:28px;margin-bottom:10px;opacity:.3}
::-webkit-scrollbar{width:4px;height:4px}::-webkit-scrollbar-track{background:var(--bg)}::-webkit-scrollbar-thumb{background:var(--border);border-radius:2px}
.footer{padding:10px 28px;background:var(--bg);border-top:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;font-family:var(--mono);font-size:10px;color:var(--text2)}
</style>
</head>
<body>
<header>
  <div class="logo">
    <div class="logo-icon">&#128737;</div>
    <div><div class="logo-text">SOC RDP Monitor</div><div class="logo-sub">Real-Time Threat Detection v2.1</div></div>
  </div>
  <div class="header-right">
    <span id="cs" style="font-family:var(--mono);font-size:11px;color:var(--text2)">&#9679; Connecting...</span>
    <div class="live-badge"><div class="pulse"></div> LIVE</div>
    <span id="lu" style="font-family:var(--mono);font-size:11px;color:var(--text2)">-</span>
  </div>
</header>

<div class="stats-bar">
  <div class="stat-card failed"><div class="stat-label">Failed Logins</div><div class="stat-value" id="sf">0</div><div class="stat-trend">Event ID 4625</div></div>
  <div class="stat-card success"><div class="stat-label">Successful RDP</div><div class="stat-value" id="ss">0</div><div class="stat-trend">Event ID 4624 (Type 10)</div></div>
  <div class="stat-card blocked"><div class="stat-label">IPs Blocked</div><div class="stat-value" id="sb">0</div><div class="stat-trend">Firewall rules active</div></div>
  <div class="stat-card threats"><div class="stat-label">Active Threats</div><div class="stat-value" id="st">0</div><div class="stat-trend">5+ failed attempts</div></div>
  <div class="stat-card uptime"><div class="stat-label">Monitor Uptime</div><div class="stat-value" id="su">00:00:00</div><div class="stat-trend" id="stl">-</div></div>
</div>

<div class="tl-wrap">
  <div class="tl-hdr"><span>Activity Timeline (last 60 min)</span><span id="tll" style="font-family:var(--mono);font-size:10px"></span></div>
  <canvas id="tlCanvas"></canvas>
</div>

<div class="main-grid">
  <div class="panel">
    <div class="ph"><div class="pt">Security Events</div><span class="pc" id="ec">0 events</span></div>
    <div class="fb">
      <button class="fbtn active" onclick="setF('ALL',this)">All</button>
      <button class="fbtn fa" onclick="setF('FAILED',this)">Failed</button>
      <button class="fbtn fs" onclick="setF('SUCCESS',this)">Success</button>
      <button class="fbtn fb2" onclick="setF('BLOCKED',this)">Blocked</button>
      <input class="si" id="si" placeholder="Search IP / user / country..." oninput="renderT()">
    </div>
    <div class="tw">
      <table><thead><tr>
        <th onclick="srt('timestamp')">Time</th><th>Type</th><th onclick="srt('severity')">Severity</th>
        <th onclick="srt('sourceIP')">Source IP</th><th onclick="srt('username')">User</th>
        <th>Location</th><th onclick="srt('attemptCount')">Attempts</th><th>ISP / Host</th>
      </tr></thead>
      <tbody id="tb"><tr><td colspan="8"><div class="es"><div class="ei">&#128225;</div>Waiting for events...</div></td></tr></tbody>
      </table>
    </div>
  </div>
  <div class="sidebar">
    <div class="ss"><div class="ssh">Top Attackers</div><div id="ta"><div class="es" style="padding:30px"><div class="ei" style="font-size:20px">&#128126;</div>No data</div></div></div>
    <div class="ss"><div class="ssh"><span>Blocked IPs</span><span id="bc" style="font-family:var(--mono)">0</span></div><div id="bl"><div class="es" style="padding:20px"><div class="ei" style="font-size:16px">&#9989;</div>None blocked</div></div></div>
  </div>
</div>

<div class="footer">
  <span>SOC RDP Monitor v2.1 &mdash; PS5.1 Compatible</span>
  <span>Next poll: <span id="cd">10</span>s</span>
  <span id="fs">Events: 0</span>
</div>
<div id="ac"></div>

<script>
var allEvts=[],topAtk=[],blkIPs=[],stats={},curF='ALL',sKey='timestamp',sAsc=false,prevBlk=0,prevFail=0,startT=null,pollInt=10,cdown=pollInt;

function fetchData(){
  var xhr=new XMLHttpRequest();
  xhr.open('GET','rdp_events.json?_='+Date.now(),true);
  xhr.onreadystatechange=function(){
    if(xhr.readyState!==4)return;
    if(xhr.status===200){
      try{
        var d=JSON.parse(xhr.responseText);
        stats=d.stats||{};allEvts=d.events||[];topAtk=d.topAttackers||[];blkIPs=d.blockedIPs||[];
        if(!startT&&stats.StartTime)startT=new Date(stats.StartTime);
        updStats();renderT();renderAtk();renderBlk();renderTL();chkAlerts();
        document.getElementById('cs').textContent='\u25CF Connected';
        document.getElementById('cs').style.color='var(--success)';
        document.getElementById('lu').textContent='Updated '+new Date().toLocaleTimeString();
        document.getElementById('fs').textContent='Events: '+allEvts.length;
      }catch(e){
        document.getElementById('cs').textContent='\u25CF Parse error';
        document.getElementById('cs').style.color='var(--accent2)';
      }
    }else{
      document.getElementById('cs').textContent='\u25CF HTTP '+xhr.status;
      document.getElementById('cs').style.color='var(--accent2)';
    }
  };
  xhr.send();cdown=pollInt;
}

function updStats(){
  document.getElementById('sf').textContent=stats.TotalFailed||0;
  document.getElementById('ss').textContent=stats.TotalSuccess||0;
  document.getElementById('sb').textContent=stats.TotalBlocked||0;
  document.getElementById('st').textContent=stats.ActiveThreats||0;
  if(startT)document.getElementById('stl').textContent='Since '+startT.toLocaleTimeString();
}

function setF(f,btn){
  curF=f;
  var bs=document.querySelectorAll('.fbtn');
  for(var i=0;i<bs.length;i++)bs[i].classList.remove('active');
  btn.classList.add('active');renderT();
}

function srt(k){if(sKey===k){sAsc=!sAsc;}else{sKey=k;sAsc=false;}renderT();}

function renderT(){
  var q=document.getElementById('si').value.toLowerCase();
  var bset={};for(var i=0;i<blkIPs.length;i++){var x=blkIPs[i].IP||blkIPs[i].ip;if(x)bset[x]=1;}
  var fil=[];
  for(var i=0;i<allEvts.length;i++){
    var e=allEvts[i];
    if(curF==='FAILED'&&e.type!=='FAILED')continue;
    if(curF==='SUCCESS'&&e.type!=='SUCCESS')continue;
    if(curF==='BLOCKED'&&!bset[e.sourceIP])continue;
    if(q){var h=[e.sourceIP,e.username,e.country,e.city,e.isp,e.workstation].join(' ').toLowerCase();if(h.indexOf(q)===-1)continue;}
    fil.push(e);
  }
  fil.sort(function(a,b){
    var av=a[sKey]||'',bv=b[sKey]||'';
    if(sKey==='timestamp'){av=new Date(av).getTime();bv=new Date(bv).getTime();}
    if(sKey==='attemptCount'){av=parseInt(av)||0;bv=parseInt(bv)||0;}
    var c=av<bv?-1:av>bv?1:0;return sAsc?c:-c;
  });
  document.getElementById('ec').textContent=fil.length+' events';
  var tb=document.getElementById('tb');
  if(!fil.length){tb.innerHTML='<tr><td colspan="8"><div class="es"><div class="ei">&#128269;</div>No matching events</div></td></tr>';return;}
  var r='',lim=Math.min(fil.length,200);
  for(var i=0;i<lim;i++){
    var e=fil[i],isB=!!bset[e.sourceIP],ts=new Date(e.timestamp);
    var sv=e.severity||'INFO',ipc=isB?'ipc bi':'ipc';
    var bt=isB?' <span class="bx BLK">BLOCKED</span>':'';
    r+='<tr class="'+(i<3?'nr':'')+'">';
    r+='<td style="color:var(--text2);font-size:10px">'+ts.toLocaleTimeString()+'<br><span style="font-size:9px;color:var(--text2)">'+ts.toLocaleDateString()+'</span></td>';
    r+='<td><span class="bx '+e.type+'">'+(e.type==='FAILED'?'&#x2717;':'&#x2713;')+' '+e.type+'</span></td>';
    r+='<td><span class="bx '+sv+'">'+sv+'</span></td>';
    r+='<td class="'+ipc+'">'+(e.sourceIP||'-')+bt+'</td>';
    r+='<td class="uc">'+(e.username||'-')+'</td>';
    r+='<td class="gc">'+(e.flag||'')+' '+(e.city?e.city+', ':''+(e.country||'Unknown'))+'</td>';
    r+='<td style="text-align:center"><span class="bx '+sv+'">'+(e.attemptCount||0)+'</span></td>';
    r+='<td class="gc" style="max-width:130px;overflow:hidden;text-overflow:ellipsis">'+(e.isp||e.workstation||'-')+'</td>';
    r+='</tr>';
  }
  tb.innerHTML=r;
}

function renderAtk(){
  if(!topAtk||!topAtk.length)return;
  var mx=topAtk[0].count||1,h='';
  for(var i=0;i<topAtk.length;i++){
    var a=topAtk[i],pct=Math.round(a.count/mx*100);
    var cc=a.count>=30?'var(--critical)':a.count>=20?'var(--high)':'var(--medium)';
    h+='<div class="ai"><div class="ar">#'+(i+1)+'</div><div class="ainfo"><div class="aip'+(a.blocked?' bl':'')+'">'+a.ip+'</div>';
    h+='<div class="ageo">'+(a.flag||'')+' '+(a.country||'Unknown')+'</div>';
    h+='<div class="bw"><div class="bf" style="width:'+pct+'%"></div></div></div>';
    h+='<div class="acnt" style="color:'+cc+'">'+a.count+'</div></div>';
  }
  document.getElementById('ta').innerHTML=h;
}

function renderBlk(){
  document.getElementById('bc').textContent=blkIPs.length;
  if(!blkIPs.length){document.getElementById('bl').innerHTML='<div class="es" style="padding:20px"><div class="ei" style="font-size:16px">&#9989;</div>None blocked</div>';return;}
  var h='',lim=Math.min(blkIPs.length,20);
  for(var i=0;i<lim;i++){
    var b=blkIPs[i],ip=b.IP||b.ip,ba=b.BlockedAt?new Date(b.BlockedAt).toLocaleString():'-';
    h+='<div class="bli"><div class="blr"><span class="bla">&#128683; '+ip+'</span>';
    h+='<button class="ub" onclick="reqUB(\''+ip+'\')">UNBLOCK</button></div>';
    h+='<div class="blm">'+(b.Flag||'')+' '+(b.Country||'')+' - '+(b.AttemptCount||0)+' attempts</div>';
    h+='<div class="blm" style="color:var(--text2)">'+(b.Reason||'')+' - '+ba+'</div></div>';
  }
  document.getElementById('bl').innerHTML=h;
}

function reqUB(ip){showA('UNBLOCK','Run as Admin: Unblock-IPAddress -IP "'+ip+'"','warn');}

function renderTL(){
  var cv=document.getElementById('tlCanvas'),ctx=cv.getContext('2d'),now=Date.now(),bk=60,bms=60000;
  var fl=[],sl=[];for(var i=0;i<bk;i++){fl.push(0);sl.push(0);}
  for(var i=0;i<allEvts.length;i++){
    var e=allEvts[i],age=now-new Date(e.timestamp).getTime();
    if(age>bk*bms)continue;
    var idx=bk-1-Math.floor(age/bms);
    if(idx<0||idx>=bk)continue;
    if(e.type==='FAILED')fl[idx]++;else if(e.type==='SUCCESS')sl[idx]++;
  }
  var mx=1;for(var i=0;i<bk;i++){if(fl[i]>mx)mx=fl[i];if(sl[i]>mx)mx=sl[i];}
  var W=cv.offsetWidth,H=90;cv.width=W;cv.height=H;ctx.clearRect(0,0,W,H);var bw=W/bk;
  for(var i=0;i<bk;i++){var h=(fl[i]/mx)*(H-12),x=i*bw;ctx.fillStyle=fl[i]>0?'rgba(255,60,110,.7)':'rgba(255,60,110,.1)';ctx.fillRect(x+1,H-h-3,bw-2,h);}
  for(var i=0;i<bk;i++){if(sl[i]>0){var h=(sl[i]/mx)*(H-12),x=i*bw;ctx.fillStyle='rgba(0,230,118,.8)';ctx.fillRect(x+1,H-h-3,bw-2,h);}}
  var tf=0,ts2=0;for(var i=0;i<bk;i++){tf+=fl[i];ts2+=sl[i];}
  document.getElementById('tll').textContent='Failed: '+tf+'  Success: '+ts2;
}

function chkAlerts(){
  var nb=(stats.TotalBlocked||0)-prevBlk;
  if(nb>0&&blkIPs.length>0){var lt=blkIPs[blkIPs.length-1],ip=(lt&&(lt.IP||lt.ip))||'?',co=(lt&&lt.Country)||'?';showA('IP BLOCKED',ip+' ('+co+') - Firewall rule applied','error');prevBlk=stats.TotalBlocked||0;}
  var nf=(stats.TotalFailed||0)-prevFail;
  if(nf>20)showA('SPIKE DETECTED',nf+' new failures in last poll','warn');
  prevFail=stats.TotalFailed||0;
}

function showA(t,m,tp){
  var c=document.getElementById('ac'),d=document.createElement('div');
  d.className='at'+(tp==='warn'?' warn':'');
  d.innerHTML='<div class="att">'+t+'</div><div class="atm">'+m+'</div>';
  c.appendChild(d);setTimeout(function(){if(d.parentNode)d.parentNode.removeChild(d);},6000);
}

setInterval(function(){
  cdown=Math.max(0,cdown-1);document.getElementById('cd').textContent=cdown;
  if(startT){var up=Math.floor((Date.now()-startT)/1000);document.getElementById('su').textContent=('0'+Math.floor(up/3600)).slice(-2)+':'+('0'+Math.floor(up%3600/60)).slice(-2)+':'+('0'+(up%60)).slice(-2);}
},1000);

fetchData();
setInterval(fetchData,pollInt*1000);
</script>
</body>
</html>
'@
    [System.IO.File]::WriteAllText($CONFIG.DashboardPath, $html, [System.Text.Encoding]::UTF8)
    Write-Log "Dashboard written to: $($CONFIG.DashboardPath)" "SUCCESS"
}

# --- HTTP SERVER --------------------------------------------------------------
function Start-HttpServer {
    $listener = New-Object System.Net.HttpListener
    $listener.Prefixes.Add("http://localhost:$($CONFIG.HttpPort)/")
    $listener.Start()
    $Global:HttpListener = $listener
    Write-Log "HTTP server on port $($CONFIG.HttpPort)" "SUCCESS"

    $rs = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
    $rs.Open()
    $rs.SessionStateProxy.SetVariable("listener", $listener)
    $rs.SessionStateProxy.SetVariable("config",   $CONFIG)

    $ps = [System.Management.Automation.PowerShell]::Create()
    $ps.Runspace = $rs
    [void]$ps.AddScript({
        while ($listener.IsListening) {
            try {
                $ctx  = $listener.GetContext()
                $resp = $ctx.Response
                $resp.Headers.Add("Access-Control-Allow-Origin","*")
                $path = $ctx.Request.Url.LocalPath.TrimStart('/')
                $fp   = $null
                if ($path -eq "" -or $path -eq "index.html") { $fp=$config.DashboardPath; $resp.ContentType="text/html; charset=utf-8" }
                elseif ($path -eq "rdp_events.json") { $fp=$config.JsonLogPath; $resp.ContentType="application/json"; $resp.Headers.Add("Cache-Control","no-cache,no-store") }
                elseif ($path -eq "blocked_ips.json") { $fp=$config.BlockedIpsPath; $resp.ContentType="application/json" }

                if ($fp -and (Test-Path $fp)) {
                    $bytes=$([System.IO.File]::ReadAllBytes($fp))
                    $resp.ContentLength64=$bytes.Length
                    $resp.OutputStream.Write($bytes,0,$bytes.Length)
                } else {
                    $resp.StatusCode=404
                    $b=[System.Text.Encoding]::UTF8.GetBytes('{"error":"not found"}')
                    $resp.OutputStream.Write($b,0,$b.Length)
                }
                $resp.OutputStream.Close()
            } catch {}
        }
    })
    [void]$ps.BeginInvoke()
    return $ps
}

# --- AUDIT POLICY -------------------------------------------------------------
function Enable-AuditPolicy {
    Write-Log "Setting audit policy..." "INFO"
    try {
        $null = auditpol /set /subcategory:"Logon" /success:enable /failure:enable 2>&1
        $null = auditpol /set /subcategory:"Other Logon/Logoff Events" /success:enable /failure:enable 2>&1
        Write-Log "Audit policy set (logon success+failure)" "SUCCESS"
    } catch { Write-Log "Could not auto-set audit policy. Enable in Group Policy manually." "WARN" }
}

# --- CLEANUP ------------------------------------------------------------------
function Cleanup {
    Write-Log "Shutting down..." "WARN"
    if ($Global:HttpListener -and $Global:HttpListener.IsListening) {
        $Global:HttpListener.Stop(); $Global:HttpListener.Close()
    }
    Write-Log "Stopped." "INFO"
}

# --- MAIN ---------------------------------------------------------------------
Clear-Host
Write-Host ""
Write-Host "  =====================================================  " -ForegroundColor Cyan
Write-Host "    SOC RDP BRUTE FORCE DETECTION SYSTEM v2.1 (PS5.1)  " -ForegroundColor Cyan
Write-Host "  =====================================================  " -ForegroundColor Cyan
Write-Host ""
Write-Log "Block threshold : $($CONFIG.BlockThreshold) failures"     "INFO"
Write-Log "Hard block      : $($CONFIG.HardBlockThreshold) failures"  "INFO"
Write-Log "Poll interval   : $($CONFIG.PollIntervalSeconds)s"         "INFO"
Write-Log "JSON log        : $($CONFIG.JsonLogPath)"                  "INFO"
Write-Log "Dashboard       : http://localhost:$($CONFIG.HttpPort)"    "INFO"
Write-Host ""

Enable-AuditPolicy
Initialize-Data
Generate-Dashboard
$httpJob = Start-HttpServer
Process-Events

Write-Host ""
Write-Log "Dashboard live: http://localhost:$($CONFIG.HttpPort)" "SUCCESS"
Write-Log "Press Ctrl+C to stop." "INFO"
Write-Host ""

Register-EngineEvent -SourceIdentifier PowerShell.Exiting -Action { Cleanup } | Out-Null

try {
    while ($true) {
        Start-Sleep -Seconds $CONFIG.PollIntervalSeconds
        Process-Events
    }
} finally {
    Cleanup
}
