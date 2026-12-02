import time, json, os
from collections import defaultdict
from flask import Flask, request, jsonify

app = Flask(__name__)
LOG_FILE = "/logs/ids_ips_alerts.jsonl"

# Налаштування режимів: IPS_ENABLED (True = блокувати атакуючий IP, False = лише IDS-алерти)
IPS_ENABLED = os.environ.get("IPS_MODE", "1") == "1"
REQ_HISTORY = defaultdict(list)
BLOCKED_IPS = {}

def write_alert(severity, sid, msg, src_ip, action):
    rec = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "severity": severity,
        "sid": sid,
        "alert": msg,
        "src_ip": src_ip,
        "action": action
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")

@app.before_request
def inspect_traffic():
    src = request.remote_addr
    now = time.time()

    # Перевірка активного IPS-блокування
    if IPS_ENABLED and src in BLOCKED_IPS:
        if now < BLOCKED_IPS[src]:
            write_alert("CRITICAL", 1000099, "IPS DROP: Blocked malicious source IP", src, "DROP")
            return jsonify({"error": "Blocked by IPS policy", "src_ip": src}), 403
        else:
            del BLOCKED_IPS[src]

    # Відстеження частоти запитів (виявлення флуду / сканування)
    REQ_HISTORY[src] = [t for t in REQ_HISTORY[src] if now - t < 5.0]
    REQ_HISTORY[src].append(now)

    if len(REQ_HISTORY[src]) > 15:
        action = "BLOCK_AND_ALERT" if IPS_ENABLED else "ALERT_ONLY"
        write_alert("CRITICAL", 1000002, "Flood / High-Rate Scan Detected", src, action)
        if IPS_ENABLED:
            BLOCKED_IPS[src] = now + 30
            return jsonify({"error": "IPS Triggered: Flood blocked"}), 403

@app.route("/")
def home():
    return "Target Production Server (Protected by IDS/IPS)"

@app.route("/login", methods=["POST"])
def login():
    src = request.remote_addr
    user = request.form.get("username", "")
    pwd = request.form.get("password", "")
    # Сигнатура SID 1000003: Brute-Force перебір паролів
    if len(REQ_HISTORY[src]) >= 5:
        action = "BLOCK_AND_ALERT" if IPS_ENABLED else "ALERT_ONLY"
        write_alert("HIGH", 1000003, f"HTTP Login Brute-Force Attempt (user={user})", src, action)
        if IPS_ENABLED:
            BLOCKED_IPS[src] = time.time() + 30
            return jsonify({"error": "IPS Blocked Brute-Force source"}), 403
    if user == "admin" and pwd == "P@ssw0rd2026":
        return jsonify({"status": "ok"}), 200
    return jsonify({"status": "unauthorized"}), 401

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
