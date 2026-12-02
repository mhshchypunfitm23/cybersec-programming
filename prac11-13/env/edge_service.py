import subprocess, logging
from flask import Flask, request, jsonify

app = Flask(__name__)
logging.basicConfig(filename='/var/log/edge_audit.log', level=logging.INFO, format='%(asctime)s [%(levelname)s] %(message)s')

@app.route('/')
def index():
    return "Enterprise Edge Gateway v2.4 (Ubuntu/Flask)"

@app.route('/api/lookup', methods=['GET'])
def lookup():
    target = request.args.get('host', '127.0.0.1')
    logging.warning(f"API_LOOKUP src={request.remote_addr} input={target}")
    # Вразливість 1: Command Injection (shell=True без санітизації)
    res = subprocess.check_output(f"getent hosts {target}", shell=True, stderr=subprocess.STDOUT, text=True)
    return jsonify({"status": "ok", "result": res})

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080)
