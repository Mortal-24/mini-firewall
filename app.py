from flask import Flask, jsonify, render_template, request
import threading
import mini_firewall as fw

app = Flask(__name__)

# ----------------- Logs -----------------
def logs():
    with open("firewall.log", "r") as f:
        return f.readlines()

def logs_json():
    entries = []
    for line in logs():
        parts = line.split(" | ")
        if len(parts) == 2:
            timestamp, message = parts
            entries.append({"timestamp": timestamp, "message": message.strip()})
    return entries

# ----------------- Routes -----------------
@app.route("/")
def home():
    return render_template("app.html")

@app.route("/logs", methods=["GET"])
def get_logs():
    return jsonify(logs_json())

@app.route("/scan", methods=["POST"])
def scan_ports():
    ip = request.form.get("ip")
    ports = request.form.get("ports")
    # For demo, just return what user entered
    return f"Scanning IP: {ip} on ports: {ports}"

# ----------------- Start Firewall -----------------
if __name__ == "__main__":
    
    app.run(debug=True, port=5000)
