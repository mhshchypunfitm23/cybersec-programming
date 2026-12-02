import sqlite3, subprocess, logging
from flask import Flask, request, jsonify

app = Flask(__name__)
logging.basicConfig(filename='/var/log/webapp.log', level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')

def init_db():
    conn = sqlite3.connect('/tmp/corp.db')
    c = conn.cursor()
    c.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)')
    c.execute('DELETE FROM users')
    c.execute("INSERT INTO users VALUES (1, 'admin', 'SuperSecretAdmin2026!', 'administrator')")
    c.execute("INSERT INTO users VALUES (2, 'auditor', 'AuditPass123', 'user')")
    conn.commit()
    conn.close()

@app.route('/')
def index():
    return "Corporate DMZ Portal v1.2 (Apache/Werkzeug)"

@app.route('/login', methods=['POST'])
def login():
    user = request.form.get('username', '')
    pwd = request.form.get('password', '')
    logging.info(f"LOGIN_ATTEMPT user={user} ip={request.remote_addr}")
    conn = sqlite3.connect('/tmp/corp.db')
    c = conn.cursor()
    # Вразливість 1: SQL-ін'єкція (конкатенація рядків)
    query = f"SELECT username, role FROM users WHERE username='{user}' AND password='{pwd}'"
    try:
        row = c.execute(query).fetchone()
    except Exception as e:
        logging.error(f"SQL_ERROR query={query} err={e}")
        return jsonify({"status": "error", "detail": str(e)}), 500
    if row:
        logging.warning(f"LOGIN_SUCCESS user={row[0]} role={row[1]}")
        return jsonify({"status": "ok", "user": row[0], "role": row[1]})
    return jsonify({"status": "fail"}), 401

@app.route('/diag/ping', methods=['GET'])
def ping():
    host = request.args.get('host', '127.0.0.1')
    logging.warning(f"DIAG_CMD host={host} ip={request.remote_addr}")
    # Вразливість 2: OS Command Injection (shell=True)
    out = subprocess.check_output(f"ping -c 1 {host}", shell=True, stderr=subprocess.STDOUT, text=True)
    return jsonify({"output": out})

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=8080)
