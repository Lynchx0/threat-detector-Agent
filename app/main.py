from __future__ import annotations

import json
import os
import threading
from collections import Counter

from flask import Flask, jsonify, render_template, request

from app.engine import load_events, run_detection
from app.models import Alert
from app.response_actions import QUARANTINE_DIR, WEBHOOK_LOG

LOG_FILE = os.environ.get("LOG_FILE", "/app/data/sample_logs.ndjson")

app = Flask(__name__, template_folder="templates", static_folder="static")

_state_lock = threading.Lock()
_alerts: list[Alert] = []


def _load_initial_alerts():
    global _alerts
    if os.path.exists(LOG_FILE):
        events = load_events(LOG_FILE)
        with _state_lock:
            _alerts = run_detection(events)


_load_initial_alerts()


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/alerts")
def api_alerts():
    category = request.args.get("category")
    severity = request.args.get("severity")
    agent_id = request.args.get("agent_id")

    with _state_lock:
        items = [a.to_dict() for a in _alerts]

    if category:
        items = [a for a in items if a["threat_category"] == category]
    if severity:
        items = [a for a in items if a["severity"] == severity]
    if agent_id:
        items = [a for a in items if a["agent_id"] == agent_id]

    items.sort(key=lambda a: a["timestamp"], reverse=True)
    return jsonify(items)


@app.route("/api/stats")
def api_stats():
    with _state_lock:
        items = [a.to_dict() for a in _alerts]

    by_category = Counter(a["threat_category"] for a in items)
    by_severity = Counter(a["severity"] for a in items)
    by_agent = Counter(a["agent_id"] for a in items)

    return jsonify({
        "total_alerts": len(items),
        "by_category": dict(by_category.most_common()),
        "by_severity": dict(sorted(by_severity.items(), key=lambda kv: kv[0])),
        "by_agent": dict(by_agent.most_common()),
    })


@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    """
    Accepts a JSON body of either a single event object or a list of
    events (same shape as a line in sample_logs.ndjson), runs the
    detectors against them, and appends any new alerts. Lets you demo
    the tool live instead of only against the bundled sample dataset.
    """
    payload = request.get_json(force=True, silent=True)
    if payload is None:
        return jsonify({"error": "expected JSON body"}), 400

    events = payload if isinstance(payload, list) else [payload]
    new_alerts = run_detection(events)

    with _state_lock:
        _alerts.extend(new_alerts)

    return jsonify({"ingested_events": len(events), "new_alerts": len(new_alerts)}), 201


@app.route("/api/quarantine")
def api_quarantine():
    flagged_path = os.path.join(QUARANTINE_DIR, "flagged_files.json")
    flagged = {}
    if os.path.exists(flagged_path):
        with open(flagged_path, "r", encoding="utf-8") as f:
            flagged = json.load(f)
    return jsonify({"flagged_files": flagged})


@app.route("/internal/mock-webhook", methods=["POST"])
def mock_webhook():
    """
    Stands in for a real SOAR/Slack/ticketing webhook so the automated
    response flow is demonstrable without external credentials. Just
    logs what it received and returns 200.
    """
    payload = request.get_json(force=True, silent=True) or {}
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    with open(WEBHOOK_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps({"received": payload}) + "\n")
    return jsonify({"status": "received", "alert_id": payload.get("alert_id")}), 200


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok", "alerts_loaded": len(_alerts)})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=False)
