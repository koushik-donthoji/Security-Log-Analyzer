from flask import Flask, render_template, jsonify, request
from log_collector import start_collector, get_logs, get_threats, get_stats, ingest_log, register_callback
from alerting import dispatch_alert, get_alert_log
import threading

app = Flask(__name__)

# Wire alerting into the collector
register_callback(lambda event, data: dispatch_alert(data) if event == "threat" else None)

#  Routes

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/stats")
def api_stats():
    return jsonify(get_stats())

@app.route("/api/threats")
def api_threats():
    limit = int(request.args.get("limit", 50))
    return jsonify(get_threats(limit))

@app.route("/api/logs")
def api_logs():
    limit = int(request.args.get("limit", 100))
    return jsonify(get_logs(limit))

@app.route("/api/alerts")
def api_alerts():
    return jsonify(get_alert_log())

@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    """Accept custom log lines via POST (for Filebeat / custom agents)."""
    data = request.get_json()
    if not data or "log" not in data:
        return jsonify({"error": "Missing 'log' field"}), 400

    lines = data["log"] if isinstance(data["log"], list) else [data["log"]]
    source = data.get("source", "api")
    results = []
    for line in lines:
        entry, threats = ingest_log(line, source)
        results.append({"log": entry, "threats_found": len(threats)})

    return jsonify({"processed": len(results), "results": results})

@app.route("/api/threat_rules")
def api_threat_rules():
    from threat_engine import THREAT_RULES
    return jsonify(THREAT_RULES)

if __name__ == "__main__":
    # Start log collector with simulation
    start_collector(simulate=True)
    print("\n🛡️  SIEM Dashboard running at http://localhost:5000\n")
    app.run(debug=False, port=5000, threaded=True)
