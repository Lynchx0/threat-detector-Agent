"""
Shared data model for the Coding Agent Threat Detection Tool.

Every detector returns a list of Alert objects. The schema intentionally
matches what the assignment asked for:
    threat category, MITRE ATT&CK/ATLAS mapping, severity,
    raw evidence snippet, recommended immediate action.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Optional

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def _new_alert_id() -> str:
    return f"alert-{uuid.uuid4().hex[:10]}"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Alert:
    # --- required fields per the task spec ---
    threat_category: str          # e.g. "Secret Exfiltration via Git Push"
    framework: str                 # "MITRE ATT&CK" or "MITRE ATLAS"
    technique_id: str              # e.g. "T1552.001" or "AML.T0051.001"
    technique_name: str            # human readable technique name
    tactic: str                    # e.g. "Credential Access", "Exfiltration"
    severity: str                  # low | medium | high | critical
    raw_evidence: str              # short snippet of the triggering log content
    recommended_action: str        # immediate action an analyst/responder should take

    # --- context, so an analyst can triage without re-opening the raw log ---
    event_id: str
    agent_id: str
    session_id: str
    timestamp: str                 # timestamp of the *source event*, not of detection
    detector: str                  # which detector module fired

    # --- bookkeeping ---
    alert_id: str = field(default_factory=_new_alert_id)
    detected_at: str = field(default_factory=_now_iso)
    status: str = "open"                       # open | quarantined | acknowledged
    response_action_taken: Optional[str] = None

    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity, 0)

    def to_dict(self) -> dict:
        return asdict(self)
