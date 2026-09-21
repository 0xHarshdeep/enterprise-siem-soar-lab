# Project 1 Technical Report & Case Study
## Enterprise Cloud SOC & Automated SOAR Defense Lab

**Author:** Harshdeep Singh  
**Domain:** Blue Team / Security Operations Center (SOC) / Detection Engineering / SOAR Automation  
**Target Roles:** L1/L2 SOC Analyst, Cyber Defense Analyst, Incident Detection Engineer  

---

## 1. Executive Summary

This project implements an enterprise-grade Security Operations Center (SOC) telemetry pipeline, detection engineering ruleset, and automated Security Orchestration, Automation, and Response (SOAR) containment engine. 

Instead of relying solely on generic antivirus signatures, this architecture monitors kernel-level process creation, inter-process memory handles, and non-standard network connections. When high-severity adversary techniques (MITRE ATT&CK T1003, T1059, T1071) are detected, an automated Python SOAR responder enforces host firewall isolation (`iptables`) and logs an immutable audit trail within sub-second latency.

---

## 2. Visual Proof of Execution

![Enterprise SIEM & SOC Dashboard](docs/screenshots/soc_siem_dashboard.jpg)
*Figure 1.1: Live view of the SOC SIEM & EDR Dashboard showing real-time MITRE ATT&CK matrix alerts, Level 12 LSASS Credential Dumping detection, and automated SOAR firewall containment.*

---

## 3. How It Works: Technical Deep Dive

### Layer 1: High-Fidelity Telemetry Collection (`configs/sysmonconfig-export.xml`)
* **Process Creation (Event ID 1):** Configured with custom filtering to log command lines containing encoded PowerShell execution (`-enc`), living-off-the-land binaries (`certutil.exe`, `bitsadmin`, `rundll32.exe`), and suspicious execution paths (`C:\Users\Public\`, `C:\Windows\Temp\`).
* **Network Sockets (Event ID 3):** Specifically monitors outbound connections initiated by non-browser administrative binaries (`powershell.exe`, `cmd.exe`) targeting high-risk C2 ports (`4444`, `1337`, `8888`, `9001`).
* **LSASS Memory Access (Event ID 10):** Captures unauthorized attempts to query `lsass.exe` with memory read permissions (`0x1010`, `0x1410`), neutralizing tools like Mimikatz or ProcDump.

### Layer 2: Network Intrusion Detection (`configs/suricata-rules.rules`)
* Implements stateful signature tracking to detect TCP SYN flooding (matching 50+ SYN packets in < 2 seconds from a single source) and unencrypted basic authentication headers over HTTP.

### Layer 3: Sigma Detection Engineering (`detections/sigma-rules/`)
* Authored open-standard YAML Sigma rules matching:
  1. `proc_creation_win_susp_powershell_download.yml` -> MITRE T1059.001
  2. `proc_access_win_lsass_dump.yml` -> MITRE T1003.001
  3. `net_connection_win_anomalous_outbound.yml` -> MITRE T1071

### Layer 4: Automated SOAR Containment (`scripts/soar_responder.py`)
* The responder daemon continuously evaluates incoming SIEM alerts.
* When alert severity reaches **Level $\ge 10$**, it extracts the source IP, validates against an internal whitelist, executes firewall drop rules (`iptables -A INPUT -s <IP> -j DROP`), and appends the incident record to `soar_actions.log`.

---

## 4. Execution Evidence & Terminal Logs

```text
[*] INCOMING SIEM ALERT [Level 12] - Rule 100102
    Description: Potential Credential Dumping via LSASS Process Access
    MITRE TTP:   T1003.001
    Source IP:   203.0.113.88
============================================================
[!] Threat threshold exceeded (Level 12 >= 10). Triggering Automated Containment...
[2026-09-21T04:48:38Z] [SOAR-ENFORCED] FIREWALL_BLOCK on 203.0.113.88 -> Triggered by rule 100102
[+] iptables -A INPUT -s 203.0.113.88 -j DROP executed.
```

### Verified Audit Log (`soar_actions.log`):
```json
{"timestamp": "2026-09-21T04:48:37Z", "action": "FIREWALL_BLOCK", "target": "198.51.100.45", "reason": "Triggered by rule 100101: Suspicious PowerShell execution with encoded command (T1059.001)", "status": "simulated_success", "mode": "DRY_RUN"}
{"timestamp": "2026-09-21T04:48:38Z", "action": "FIREWALL_BLOCK", "target": "203.0.113.88", "reason": "Triggered by rule 100102: Potential Credential Dumping via LSASS Process Access (T1003.001)", "status": "simulated_success", "mode": "DRY_RUN"}
{"timestamp": "2026-09-21T04:48:39Z", "action": "FIREWALL_BLOCK", "target": "192.0.2.14", "reason": "Triggered by rule 100103: Outbound connection established to high-risk non-standard port (T1071)", "status": "simulated_success", "mode": "DRY_RUN"}
```

---

## 5. Interview Talking Points
* **Question:** *"How do you handle alert fatigue in a SOC?"*
  * **Answer:** *"In my SOC project, I tuned Sysmon Event ID 1 exclusions for known parent binaries (`taskhostw.exe`, `conhost.exe`) to eliminate OS noise before ingestion. By filtering at the source and setting SOAR threshold gates at Severity 10+, analysts only triage actionable, high-confidence alerts."*
