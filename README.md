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

## Dashboard data is a demo

The numbers at the top of the console screenshot (142,890 events, 3 blocks, 410 ms MTTR, a fixed
2026-09-21 clock) are **static demo values in `dashboard/templates/index.html`**, not a measurement
from a running sensor. The console exists to show the alert/response UI; the telemetry and SOAR
logic live in `config/` and `soar/soar_daemon.py`.

## What is real and what is not

**Real, verified on 2026-12-22**

- `soar/soar_daemon.py` compiles and runs offline against `soar/tests/sample_alert.json`
  (`python soar/soar_daemon.py --once soar/tests/sample_alert.json --dry-run` prints
  `[DRY-RUN] would block 203.0.113.45`).
- Five Wazuh rules (`config/wazuh/rules/local_rules.xml`: 100101–100105) map to
  T1059, T1003.001, T1110, T1071, T1059.004; Suricata local rules (sids 1000001–1000003)
  and auditd rules are in `config/` and match the README table.
- `docker-compose.yml`, the SOAR Dockerfile, dashboard Flask app and `run_dashboard.sh` exist in the repo.

**Not claimed / limitations**

- **No live end-to-end run is recorded in this repo.** There is no captured Wazuh `alerts.json`,
  no firewall log, and no Atomic Red Team transcript checked in — the validation steps in
  "Validation" are the procedure to run, not a log of a completed run.
- **The dashboard screenshot shows sample data.** `dashboard/app.py` ships with a hard-coded
  `ALERTS` demo list (the 2026-09-21 timestamps and 203.0.113.0/198.51.100.0 addresses are
  documentation-range test values). It is a UI demo, not a capture from a production SOC.
- The SOAR daemon was only exercised with `--dry-run` here; real `iptables`/`netsh`
  blocking and webhook delivery were not executed on a live alert stream.
- The lab is Windows/Linux VM + Docker based; nothing was run in a cloud environment despite
  the report's "Cloud SOC" wording.

