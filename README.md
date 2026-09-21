# Enterprise SIEM, EDR & Automated Threat Detection Lab
**Stack:** Wazuh 4.8 (SIEM/EDR) + Suricata IDS + Sysmon + auditd + Python SOAR | **ATT&CK:** T1059, T1003.001, T1110, T1071

## Architecture
```
Windows (Sysmon EID 1,3,10) ─┐
Linux (auditd execve/ptrace) ─┼─> Wazuh Manager -> Indexer/Dashboard (:5601)
Suricata eve.json ────────────┘         └─> alerts.json ─> SOAR daemon ─> iptables/netsh + webhook
```

## Quick start
```bash
cd enterprise-siem-soar-lab
export WEBHOOK_URL="https://hooks.slack.com/services/XXX"  # or Discord/Slack
export DRY_RUN=true   # set false for real blocking
docker compose up -d --build
# dashboard: https://localhost:5601 admin/admin
```

## Detection engineering
Custom rules in `config/wazuh/rules/local_rules.xml`:
| Rule | ATT&CK | Source | Logic |
|------|--------|--------|-------|
| 100101 | T1059 | Sysmon EID1 | LOLBin + encoded/download keywords |
| 100102 | T1003.001 | Sysmon EID10 | lsass.exe + high grantedAccess mask |
| 100103 | T1110 | auth logs | 8 fails / 120s (frequency rule) |
| 100104 | T1071 | Suricata | severity 1-2 forwarded |
| 100105 | T1059.004 | auditd | ncat/curl/wget/python execve |

Tune: raise frequency to 12 if noisy, exclude `GRANTED 0x1000` (Query only), allowlist backup agents by agent.name.

## SOAR daemon
`soar/soar_daemon.py` tails alerts.json:
- Filters level>=12 or critical rule IDs
- Extracts srcip, skips cooldown (1h), blocks via iptables / netsh
- POSTs structured JSON `{timestamp, rule_id, mitre, agent, srcip, blocked}` to webhook
- Test: `python soar/soar_daemon.py --once soar/tests/sample_alert.json --dry-run`

## Validation
1. `python -m py_compile soar/soar_daemon.py`
2. Atomic Red Team: `Invoke-AtomicTest T1003.001`, `T1059.001` -> confirm alert + block
3. `iptables -L INPUT -n | grep DROP` shows attacker IP

## Visual Proof & Interactive Web Console
![Enterprise SIEM & SOC Dashboard](docs/screenshots/soc_siem_dashboard.jpg)
*Real screenshot captured directly from live console running on Firefox.*

* **Launch Interactive Web Console:** `./run_dashboard.sh` (Access at [http://127.0.0.1:5001](http://127.0.0.1:5001))
* **Full Technical Case Study Report:** [PROJECT_REPORT.md](./PROJECT_REPORT.md)

## Resume bullets
Copy as-is — matches implementation above.
