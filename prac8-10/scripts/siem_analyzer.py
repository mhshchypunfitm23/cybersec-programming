import json
from collections import Counter

LOG_PATH = "logs/ids_ips_alerts.jsonl"
alerts = []
with open(LOG_PATH, "r", encoding="utf-8") as f:
    for line in f:
        if line.strip():
            alerts.append(json.loads(line))

print(f"=== SIEM DASHBOARD SUMMARY (Total Events: {len(alerts)}) ===")
print("By Severity:", dict(Counter(a["severity"] for a in alerts)))
print("By Signature (SID):", dict(Counter(f"SID-{a['sid']} ({a['alert']})" for a in alerts)))
print("By Action:", dict(Counter(a["action"] for a in alerts)))
print("Top Attacker IPs:", dict(Counter(a["src_ip"] for a in alerts)))
print("\n=== CRITICAL & HIGH ALERTS STREAM ===")
for a in alerts:
    if a["severity"] in ("CRITICAL", "HIGH"):
        print(f"[{a['ts']}] [{a['severity']}] SID:{a['sid']} SRC:{a['src_ip']} -> {a['action']} | {a['alert']}")
