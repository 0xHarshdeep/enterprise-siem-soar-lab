#!/usr/bin/env python3
"""
Enterprise Cloud SOC & SOAR Web Console
Live interactive dashboard displaying real-time SIEM alerts, Sysmon telemetry,
MITRE ATT&CK matrix mappings, and automated SOAR firewall containment.
"""

import os
import json
from datetime import datetime, timezone
from flask import Flask, render_template, jsonify, request

app = Flask(__name__)

# State store for demonstration
ALERTS = [
    {
        "id": "ALT-1001",
        "timestamp": "2026-09-21 04:48:38 UTC",
        "rule_id": "100102",
        "name": "Potential Credential Dumping via LSASS Process Access",
        "technique": "T1003.001 - OS Credential Dumping",
        "level": 12,
        "severity": "CRITICAL",
        "source_ip": "203.0.113.88",
        "process": "C:\\Windows\\System32\\rundll32.exe",
        "soar_status": "FIREWALL_CONTAINED"
    },
    {
        "id": "ALT-1002",
        "timestamp": "2026-09-21 04:48:37 UTC",
        "rule_id": "100101",
        "name": "Suspicious PowerShell Execution with Encoded Command",
        "technique": "T1059.001 - PowerShell",
        "level": 10,
        "severity": "HIGH",
        "source_ip": "198.51.100.45",
        "process": "powershell.exe -enc SQBFAFgA...",
        "soar_status": "FIREWALL_CONTAINED"
    },
    {
        "id": "ALT-1003",
        "timestamp": "2026-09-21 04:48:39 UTC",
        "rule_id": "100103",
        "name": "Outbound Connection Established to High-Risk C2 Port",
        "technique": "T1071.001 - Web Protocols",
        "level": 11,
        "severity": "CRITICAL",
        "source_ip": "192.0.2.14",
        "process": "powershell.exe -> 192.0.2.14:4444",
        "soar_status": "FIREWALL_CONTAINED"
    },
    {
        "id": "ALT-1004",
        "timestamp": "2026-09-21 04:47:15 UTC",
        "rule_id": "100050",
        "name": "Benign Administrative Kerberos Ticket Renewal",
        "technique": "T1078 - Valid Accounts",
        "level": 3,
        "severity": "LOW",
        "source_ip": "10.0.1.15",
        "process": "lsass.exe",
        "soar_status": "MONITORED"
    }
]

BLOCKED_IPS = [
    {"ip": "203.0.113.88", "timestamp": "04:48:38 UTC", "rule": "Rule 100102 (LSASS Dump)", "action": "iptables -A INPUT -s 203.0.113.88 -j DROP"},
    {"ip": "198.51.100.45", "timestamp": "04:48:37 UTC", "rule": "Rule 100101 (PowerShell Cradle)", "action": "iptables -A INPUT -s 198.51.100.45 -j DROP"},
    {"ip": "192.0.2.14", "timestamp": "04:48:39 UTC", "rule": "Rule 100103 (C2 Port 4444)", "action": "iptables -A INPUT -s 192.0.2.14 -j DROP"}
]

@app.route("/")
def index():
    return render_template("index.html", alerts=ALERTS, blocked_ips=BLOCKED_IPS)

@app.route("/api/alerts")
def get_alerts():
    return jsonify({"alerts": ALERTS, "blocked_ips": BLOCKED_IPS})

@app.route("/api/simulate", methods=["POST"])
def simulate():
    data = request.json or {}
    attack_type = data.get("type", "lsass")
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    
    if attack_type == "lsass":
        new_alert = {
            "id": f"ALT-{1000 + len(ALERTS) + 1}",
            "timestamp": now_str,
            "rule_id": "100102",
            "name": "Potential Credential Dumping via LSASS Process Access",
            "technique": "T1003.001 - OS Credential Dumping",
            "level": 12,
            "severity": "CRITICAL",
            "source_ip": f"203.0.113.{50 + len(ALERTS)}",
            "process": "C:\\Windows\\System32\\rundll32.exe comsvcs.dll, MiniDump",
            "soar_status": "FIREWALL_CONTAINED"
        }
        BLOCKED_IPS.insert(0, {
            "ip": new_alert["source_ip"],
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            "rule": "Rule 100102 (LSASS Dump)",
            "action": f"iptables -A INPUT -s {new_alert['source_ip']} -j DROP"
        })
    elif attack_type == "powershell":
        new_alert = {
            "id": f"ALT-{1000 + len(ALERTS) + 1}",
            "timestamp": now_str,
            "rule_id": "100101",
            "name": "Suspicious PowerShell Execution with Encoded Command",
            "technique": "T1059.001 - PowerShell",
            "level": 10,
            "severity": "HIGH",
            "source_ip": f"198.51.100.{20 + len(ALERTS)}",
            "process": "powershell.exe -NoP -w hidden -enc SQBFAFgA...",
            "soar_status": "FIREWALL_CONTAINED"
        }
        BLOCKED_IPS.insert(0, {
            "ip": new_alert["source_ip"],
            "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
            "rule": "Rule 100101 (PowerShell Cradle)",
            "action": f"iptables -A INPUT -s {new_alert['source_ip']} -j DROP"
        })
    else:
        new_alert = {
            "id": f"ALT-{1000 + len(ALERTS) + 1}",
            "timestamp": now_str,
            "rule_id": "100020",
            "name": "Standard User Authentication Request",
            "technique": "T1078 - Valid Accounts",
            "level": 2,
            "severity": "LOW",
            "source_ip": "10.0.2.45",
            "process": "sshd / pam_unix",
            "soar_status": "MONITORED"
        }
    
    ALERTS.insert(0, new_alert)
    return jsonify({"status": "success", "alert": new_alert})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=False)
