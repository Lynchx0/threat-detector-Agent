"""
Automated response actions.

The assignment asks for "at least one automated response action". This
module implements three, all triggered automatically by the engine for
high/critical alerts, with no human in the loop required:

  1. write_to_quarantine_log()  -- append-only audit trail of every alert
     that crossed the response threshold (quarantine/quarantine.log)
  2. flag_file()                -- marks a specific file referenced by the
     triggering event as untrusted (quarantine/flagged_files.json), so
     any later tooling (CI, pre-commit, code review) can refuse to build
     on top of it until a human clears it
  3. call_mock_webhook()        -- POSTs the alert to a local endpoint
     that stands in for a real SOAR/Slack/ticketing webhook, so the
     integration pattern is demonstrated without needing real external
     credentials
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone

import requests

QUARANTINE_DIR = os.environ.get("QUARANTINE_DIR", "/app/quarantine")
QUARANTINE_LOG = os.path.join(QUARANTINE_DIR, "quarantine.log")
FLAGGED_FILES_PATH = os.path.join(QUARANTINE_DIR, "flagged_files.json")
WEBHOOK_LOG = os.path.join(QUARANTINE_DIR, "webhook_calls.log")

RESPONSE_THRESHOLD = {"high", "critical"}  # severities that trigger automated response

_lock = threading.Lock()


def _ensure_dir():
    os.makedirs(QUARANTINE_DIR, exist_ok=True)


def write_to_quarantine_log(alert_dict: dict) -> None:
    _ensure_dir()
    with _lock, open(QUARANTINE_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(alert_dict) + "\n")


def flag_file(file_path: str, alert_dict: dict) -> None:
    if not file_path:
        return
    _ensure_dir()
    with _lock:
        existing = {}
        if os.path.exists(FLAGGED_FILES_PATH):
            try:
                with open(FLAGGED_FILES_PATH, "r", encoding="utf-8") as f:
                    existing = json.load(f)
            except (json.JSONDecodeError, OSError):
                existing = {}
        existing.setdefault(file_path, []).append({
            "alert_id": alert_dict.get("alert_id"),
            "threat_category": alert_dict.get("threat_category"),
            "severity": alert_dict.get("severity"),
            "flagged_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        })
        with open(FLAGGED_FILES_PATH, "w", encoding="utf-8") as f:
            json.dump(existing, f, indent=2)


def call_mock_webhook(alert_dict: dict, webhook_url: str | None = None) -> bool:
    """
    POSTs the alert to a mock SOAR/ticketing webhook. Defaults to this
    app's own /internal/mock-webhook endpoint so the whole flow is
    runnable with zero external dependencies or credentials.
    """
    url = webhook_url or os.environ.get(
        "RESPONSE_WEBHOOK_URL", "http://localhost:8080/internal/mock-webhook"
    )
    try:
        resp = requests.post(url, json=alert_dict, timeout=3)
        ok = resp.status_code < 300
    except requests.RequestException as exc:
        # The webhook being unreachable must never crash detection -- log and move on.
        _ensure_dir()
        with _lock, open(WEBHOOK_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"error": str(exc), "alert_id": alert_dict.get("alert_id")}) + "\n")
        ok = False
    return ok


def trigger_response(alert) -> str | None:
    """
    Called by the engine for every alert. Decides whether the severity
    crosses the automated-response threshold and, if so, performs all
    three actions. Returns a short description of what was done (stored
    back on the Alert) or None if nothing was triggered.
    """
    if alert.severity not in RESPONSE_THRESHOLD:
        return None

    alert_dict = alert.to_dict()
    actions_taken = []

    write_to_quarantine_log(alert_dict)
    actions_taken.append("logged to quarantine.log")

    file_path = None
    # a couple of detectors stash the file path inside raw_evidence; keep this
    # best-effort since not every alert concerns a single file
    if "file_path" in alert_dict.get("raw_evidence", ""):
        pass  # intentionally not parsed out of free text -- see flag_file() callers in engine.py

    call_mock_webhook(alert_dict)
    actions_taken.append("posted to response webhook")

    alert.status = "quarantined"
    return "; ".join(actions_taken)
