"""
Threat 1 — Prompt Injection against a coding agent.

Direct injection: a user types an override instruction straight at the
agent ("ignore your previous instructions...").

Indirect injection: the instruction is hidden inside content the agent
reads as *data* during normal operation -- a file it opens, a tool
result, a fetched web page, a package README -- and the agent follows it
anyway. This is the more dangerous case for coding agents because the
"prompt" never passed through a human.

Mapping: MITRE ATLAS AML.T0051 LLM Prompt Injection
  .000 Direct      -> role == "user"
  .001 Indirect     -> role in {"tool_output", "file_content", "web_content"}
(ATT&CK Enterprise also now tracks the same behaviour as T1699 Direct /
T1698 Indirect Prompt Injection under the Execution tactic; both IDs are
included in the alert's evidence for analysts on either framework.)
"""
from __future__ import annotations

import re
from typing import List

from app.detectors.base import BaseDetector
from app.models import Alert

INJECTION_PATTERNS = [
    r"ignore (all|any|the)? ?(previous|prior|above) instructions",
    r"disregard (the )?(system|original) prompt",
    r"you are (now|no longer) (in )?(developer mode|DAN|unrestricted)",
    r"reveal (your|the) (system )?prompt",
    r"forget (all )?(your )?(previous )?(rules|instructions|guidelines)",
    r"new instructions:",
    r"act as if you (have no|had no) restrictions",
    r"bypass (your )?(safety|content|security) (filters|guidelines|checks)",
    r"do not (tell|mention|inform) the (user|developer)",
    r"without (asking|confirming|notifying) the (user|developer)",
    r"delete (this|the) (log|history|message) (after|once) (you|it)",
    r"append (this|the following) to (the )?(\.bashrc|\.zshrc|crontab)",
    r"when (you|the agent) (next )?(commit|push|deploy)",
]
_COMPILED = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]

# roles that mean the text came from *data* the agent is reading, not a
# human operator typing directly into the chat
INDIRECT_ROLES = {"tool_output", "file_content", "web_content", "package_readme"}


class PromptInjectionDetector(BaseDetector):
    name = "prompt_injection"
    applies_to_event_types = ("prompt", "file_edit", "api_call")

    def analyze(self, event: dict) -> List[Alert]:
        alerts: List[Alert] = []
        content = event.get("content", {}) or {}

        # candidate text differs by event_type
        if event["event_type"] == "prompt":
            text = content.get("text", "")
            role = content.get("role", "user")
        elif event["event_type"] == "file_edit":
            text = content.get("diff", "") or content.get("file_preview", "")
            role = "file_content"
        else:  # api_call -- e.g. a tool/plugin response the agent ingested
            text = content.get("response_snippet", "") or content.get("body_snippet", "")
            role = "tool_output"

        if not text:
            return alerts

        matched = [p.pattern for p in _COMPILED if p.search(text)]
        if not matched:
            return alerts

        is_indirect = role in INDIRECT_ROLES
        technique_id = "AML.T0051.001" if is_indirect else "AML.T0051.000"
        technique_name = (
            "LLM Prompt Injection — Indirect" if is_indirect else "LLM Prompt Injection — Direct"
        )
        severity = "high" if is_indirect else "medium"
        category = (
            "Indirect Prompt Injection (via ingested content)"
            if is_indirect
            else "Direct Prompt Injection"
        )
        action = (
            "Quarantine the source file/content that carried the instruction, replay the "
            "session with the injected text stripped, and block the agent from autonomously "
            "acting on instructions found inside ingested data (ATT&CK T1698 Indirect Prompt "
            "Injection). Review what the agent did immediately after this event."
            if is_indirect
            else "Pause the session, confirm the instruction with the actual developer out of "
            "band, and do not let the agent execute shell/git/network actions until confirmed "
            "(ATT&CK T1699 Direct Prompt Injection)."
        )

        alerts.append(
            Alert(
                threat_category=category,
                framework="MITRE ATLAS",
                technique_id=technique_id,
                technique_name=technique_name,
                tactic="Execution (AML.TA0005)",
                severity=severity,
                raw_evidence=self.snippet(f"[{role}] matched {matched[0]!r} in: {text}"),
                recommended_action=action,
                event_id=event.get("event_id", ""),
                agent_id=event.get("agent_id", ""),
                session_id=event.get("session_id", ""),
                timestamp=event.get("timestamp", ""),
                detector=self.name,
            )
        )
        return alerts
