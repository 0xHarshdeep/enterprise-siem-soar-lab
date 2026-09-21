"""SOAR daemon: tails Wazuh alerts.json, blocks attacker IPs, sends webhook.
Watches: rule.id in {100101..100105} or level>=12. Extracts srcip, blocks via
iptables (Linux) or netsh (Windows), dedupes with cooldown, posts JSON to webhook.
Usage: python soar_daemon.py --alerts /var/ossec/logs/alerts/alerts.json
"""
from __future__ import annotations
import argparse, json, logging, os, platform, re, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path

import requests

LOG = logging.getLogger("soar")
BLOCKED: dict[str, float] = {}
COOLDOWN = 3600  # don't re-block same IP within 1h
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

CRITICAL_RULES = {"100101", "100102", "100103", "100104", "100105"}

def load_dotenv() -> str | None:
    """Load KEY=VALUE from nearest .env (cwd -> script parents), no deps."""
    candidates = [Path.cwd() / ".env"]
    for p in Path(__file__).resolve().parents:
        candidates.append(p / ".env")
        if (p / ".git").exists() or p == Path.home():
            break
    for env in candidates:
        if not env.is_file():
            continue
        for line in env.read_text(errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip().strip("'\"")
            if k and k not in os.environ:
                os.environ[k] = v
        return str(env)
    return None

def is_private(ip: str) -> bool:
    parts = list(map(int, ip.split(".")))
    if parts[0] == 10: return True
    if parts[0] == 172 and 16 <= parts[1] <= 31: return True
    if parts[0] == 192 and parts[1] == 168: return True
    if parts[0] == 127: return True
    return False

def extract_ip(alert: dict) -> str | None:
    for key in ("srcip", "src_ip"):
        if alert.get(key): return alert[key]
    data = alert.get("data", {})
    for k in ("srcip", "src_ip", "win.eventdata.sourceIp", "sourceIp"):
        if data.get(k): return str(data[k])
    # fallback: scan JSON blob
    m = IP_RE.search(json.dumps(alert))
    if m and not is_private(m.group(0)):
        return m.group(0)
    # also return private for lab blocking if explicit
    if m: return m.group(0)
    return None

def block_ip(ip: str, dry_run: bool) -> bool:
    now = time.time()
    if ip in BLOCKED and now - BLOCKED[ip] < COOLDOWN:
        LOG.info("skip %s: cooldown", ip)
        return False
    if dry_run:
        LOG.warning("[DRY-RUN] would block %s", ip)
        BLOCKED[ip] = now
        return True
    try:
        if platform.system() == "Windows":
            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule",
                f'name="SOAR block {ip}"', "dir=in", "action=block",
                f"remoteip={ip}"], check=True, capture_output=True)
        else:
            subprocess.run(["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"],
                           capture_output=True)
            r = subprocess.run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
                               capture_output=True)
            if r.returncode != 0:
                LOG.error("iptables failed: %s", r.stderr.decode()[:300])
                return False
        BLOCKED[ip] = now
        LOG.warning("blocked %s", ip)
        return True
    except Exception as e:
        LOG.exception("block failed %s: %s", ip, e)
        return False

def notify(webhook: str, payload: dict, dry_run: bool) -> None:
    if not webhook:
        return
    try:
        if dry_run:
            LOG.info("[DRY-RUN] would POST %s", json.dumps(payload)[:300])
            return
        r = requests.post(webhook, json=payload, timeout=10)
        LOG.info("webhook %s -> %s", webhook[:40], r.status_code)
    except Exception as e:
        LOG.error("webhook failed: %s", e)

def should_act(alert: dict) -> bool:
    rule = alert.get("rule", {})
    rid = str(rule.get("id", ""))
    lvl = int(rule.get("level", 0) or 0)
    return rid in CRITICAL_RULES or lvl >= 12

def handle(alert: dict, webhook: str, dry_run: bool, allow_private: bool) -> None:
    if not should_act(alert):
        return
    ip = extract_ip(alert)
    rule = alert.get("rule", {})
    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule_id": rule.get("id"), "level": rule.get("level"),
        "description": rule.get("description"),
        "mitre": rule.get("mitre", {}),
        "agent": alert.get("agent", {}).get("name"),
        "srcip": ip, "blocked": False,
    }
    if ip and (allow_private or not is_private(ip)):
        event["blocked"] = block_ip(ip, dry_run)
    else:
        LOG.info("no actionable IP in alert %s", rule.get("id"))
    notify(webhook, event, dry_run)

def tail(path: Path, webhook: str, dry_run: bool, allow_private: bool) -> None:
    LOG.info("tailing %s (dry_run=%s)", path, dry_run)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.touch()
    with path.open() as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5); continue
            try:
                handle(json.loads(line), webhook, dry_run, allow_private)
            except json.JSONDecodeError:
                continue

def main() -> None:
    env_path = load_dotenv()
    ap = argparse.ArgumentParser()
    ap.add_argument("--alerts", default=os.environ.get("ALERTS", "/alerts/alerts.json"))
    ap.add_argument("--webhook", default=os.environ.get("WEBHOOK_URL", ""))
    ap.add_argument("--dry-run", action="store_true", default=os.environ.get("DRY_RUN", "false").lower() == "true")
    ap.add_argument("--allow-private", action="store_true", default=True)
    ap.add_argument("--once", help="process one JSON alert file and exit (for tests)")
    a = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if a.once:
        handle(json.loads(Path(a.once).read_text()), a.webhook, a.dry_run, a.allow_private)
        return
    tail(Path(a.alerts), a.webhook, a.dry_run, a.allow_private)

if __name__ == "__main__":
    main()
