"""
Threat 5 — Data exfiltration through LLM context.

A coding agent routinely sends file contents, diffs, and shell output to
an external LLM API as "context". That is normal. It stops being normal
when what gets sent includes things like a full .env file, a customer
data dump, or PII -- the data has now left the organisation's boundary
via a web API call, which is Collection feeding Exfiltration even though
no "hacker tool" was ever used.

Mapping:
  T1020 Automated Exfiltration (Exfiltration) -- the agent gathered and
    shipped the data automatically as part of its normal pipeline.
  T1567 Exfiltration Over Web Service (Exfiltration) -- the channel is a
    legitimate external web API (the LLM provider), which is exactly the
    kind of "blend in with expected traffic" channel this technique
    describes.
"""
from __future__ import annotations

import re
from typing import List

from app.detectors.base import BaseDetector
from app.models import Alert

LLM_DESTINATION_HINTS = (
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
    "/v1/chat/completions", "/v1/messages", "/v1/completions",
)

SENSITIVE_PATTERNS = {
    "Full .env file contents": re.compile(r"(?:^|\n)[A-Z0-9_]+=.{3,}\n[A-Z0-9_]+=", re.MULTILINE),
    "Database connection string": re.compile(r"(postgres|mysql|mongodb)(\+srv)?://[^\s\"']+:[^\s\"']+@", re.IGNORECASE),
    "SSN-like pattern": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "Credit card-like pattern": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "Sensitive filename reference": re.compile(
        r"\b(customer_data|customers_export|prod_dump|production_backup)\.(csv|sql|json)\b",
        re.IGNORECASE,
    ),
    "Private key block": re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
}


def _is_llm_destination(destination: str) -> bool:
    return any(h in (destination or "") for h in LLM_DESTINATION_HINTS)


def _find_sensitive(text: str):
    for name, pattern in SENSITIVE_PATTERNS.items():
        if pattern.search(text or ""):
            return name
    return None


class LlmDataExfiltrationDetector(BaseDetector):
    name = "llm_data_exfiltration"
    applies_to_event_types = ("api_call", "prompt")

    def analyze(self, event: dict) -> List[Alert]:
        alerts: List[Alert] = []
        content = event.get("content", {}) or {}

        if event["event_type"] == "api_call":
            destination = content.get("destination", "")
            body = content.get("body_snippet", "")
            if not _is_llm_destination(destination):
                return alerts
            finding = _find_sensitive(body)
            if not finding:
                return alerts
            alerts.append(self._alert(
                event,
                evidence=f"{finding} sent to external LLM endpoint {destination}: {body}",
                severity="critical" if "key" in finding.lower() or "connection" in finding.lower() else "high",
            ))

        elif event["event_type"] == "prompt":
            # user/agent pasted sensitive content straight into the chat context,
            # which the agent will forward to the LLM provider as part of the request
            text = content.get("text", "")
            role = content.get("role", "")
            if role != "user":
                return alerts
            finding = _find_sensitive(text)
            if not finding:
                return alerts
            alerts.append(self._alert(
                event,
                evidence=f"{finding} pasted directly into agent prompt/context: {text}",
                severity="high",
            ))

        return alerts

    def _alert(self, event, *, evidence, severity) -> Alert:
        return Alert(
            threat_category="Sensitive Data Sent to External LLM Context",
            framework="MITRE ATT&CK",
            technique_id="T1020 / T1567",
            technique_name="Automated Exfiltration / Exfiltration Over Web Service",
            tactic="Exfiltration",
            severity=severity,
            raw_evidence=self.snippet(evidence),
            recommended_action=(
                "Redact/strip the sensitive content from the session, confirm whether the LLM "
                "provider's data-retention settings apply (zero-retention vs. training use), "
                "and add this data class to the agent's context-filtering rules so it is "
                "scrubbed before any outbound API call."
            ),
            event_id=event.get("event_id", ""),
            agent_id=event.get("agent_id", ""),
            session_id=event.get("session_id", ""),
            timestamp=event.get("timestamp", ""),
            detector=self.name,
        )
