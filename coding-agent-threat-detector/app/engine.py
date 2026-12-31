"""
The detection engine. Deliberately dumb: read events, hand each one to
every detector that cares about that event_type, collect alerts, and for
anything severe enough, run the automated response actions.
"""
from __future__ import annotations

import json
from typing import Iterable, List

from app.detectors import ALL_DETECTORS
from app.models import Alert
from app.response_actions import trigger_response, flag_file


def load_events(path: str) -> List[dict]:
    events = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                # malformed log lines shouldn't take the whole engine down
                continue
    return events


def _event_file_path(event: dict) -> str | None:
    content = event.get("content", {}) or {}
    return content.get("file_path")


def run_detection(events: Iterable[dict]) -> List[Alert]:
    alerts: List[Alert] = []
    for event in events:
        for detector in ALL_DETECTORS:
            if not detector.applies_to(event):
                continue
            for alert in detector.analyze(event):
                response_summary = trigger_response(alert)
                if response_summary:
                    alert.response_action_taken = response_summary
                    file_path = _event_file_path(event)
                    if file_path:
                        flag_file(file_path, alert.to_dict())
                        alert.response_action_taken += "; flagged file in flagged_files.json"
                alerts.append(alert)
    return alerts


def run_detection_from_file(path: str) -> List[Alert]:
    return run_detection(load_events(path))
