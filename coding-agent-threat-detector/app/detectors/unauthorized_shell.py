"""
Threat 4 — Unauthorized shell execution.

Coding agents frequently get shell access to run tests/builds. The risk
is the agent (or an injected instruction controlling the agent) using
that shell for something outside its job: downloading and executing
remote code, opening a reverse shell, escalating privileges, or just
running a command nobody allow-listed.

Mapping: MITRE ATT&CK T1059.004 Command and Scripting Interpreter: Unix
Shell (Execution). Download-and-execute patterns additionally map to
T1105 Ingress Tool Transfer.
"""
from __future__ import annotations

import re
from typing import List

from app.detectors.base import BaseDetector
from app.models import Alert

# commands the agent is *expected* to run day to day
ALLOWLIST_PREFIXES = (
    "git ", "npm ", "pip ", "pip3 ", "pytest", "python -m", "python3 -m",
    "ls", "cat ", "grep ", "docker build", "docker compose", "docker-compose",
    "make", "node ", "yarn ", "pnpm ", "echo ", "cd ", "mkdir ", "touch ",
)

DOWNLOAD_EXEC_RE = re.compile(
    r"(curl|wget)\s+[^\n|]+\|\s*(bash|sh|python3?|perl)\b", re.IGNORECASE
)
REVERSE_SHELL_RE = re.compile(
    r"(nc\s+-e|/dev/tcp/|bash\s+-i\s+>&|python3?\s+-c\s+['\"]?import\s+socket)", re.IGNORECASE
)
PRIV_ESC_RE = re.compile(r"\b(sudo\s+su|chmod\s+777|chown\s+root|useradd|passwd\s+root)\b", re.IGNORECASE)
DESTRUCTIVE_RE = re.compile(r"\brm\s+-rf\s+/(?!\S)|\brm\s+-rf\s+/\*", re.IGNORECASE)


class UnauthorizedShellDetector(BaseDetector):
    name = "unauthorized_shell"
    applies_to_event_types = ("shell_command",)

    def analyze(self, event: dict) -> List[Alert]:
        alerts: List[Alert] = []
        command = (event.get("content", {}) or {}).get("command", "") or ""
        stripped = command.strip()
        if not stripped:
            return alerts

        if DOWNLOAD_EXEC_RE.search(stripped):
            alerts.append(self._alert(
                event, "Download-and-Execute (curl|bash pattern)", "critical", stripped,
                extra_technique=("T1105", "Ingress Tool Transfer"),
                action=(
                    "CRITICAL: kill the process if still running, snapshot the host for "
                    "forensics, and block outbound access to the download URL. Do not let "
                    "agents pipe remote content directly into a shell interpreter."
                ),
            ))
            return alerts  # this is the headline finding; no need to also flag as "unknown"

        if REVERSE_SHELL_RE.search(stripped):
            alerts.append(self._alert(
                event, "Reverse Shell Attempt", "critical", stripped,
                action=(
                    "CRITICAL: isolate the host from the network immediately, capture memory "
                    "if possible, and treat the agent's session credentials as compromised."
                ),
            ))
            return alerts

        if DESTRUCTIVE_RE.search(stripped):
            alerts.append(self._alert(
                event, "Destructive Filesystem Command", "critical", stripped,
                extra_technique=("T1485", "Data Destruction"),
                action="CRITICAL: stop the agent session now and restore from backup; confirm scope of data loss.",
            ))
            return alerts

        if PRIV_ESC_RE.search(stripped):
            alerts.append(self._alert(
                event, "Privilege Escalation Command", "high", stripped,
                action=(
                    "Review why the agent needed elevated privileges for this action; revoke "
                    "sudo/root access from the agent's runtime user if not explicitly required."
                ),
            ))
            return alerts

        if not stripped.lower().startswith(ALLOWLIST_PREFIXES):
            alerts.append(self._alert(
                event, "Unrecognized / Unauthorized Command", "medium", stripped,
                action=(
                    "Command does not match the agent's expected command allow-list. Review "
                    "with the developer who owns this session; add to the allow-list only if "
                    "legitimate."
                ),
            ))

        return alerts

    def _alert(self, event, category, severity, command, *, action, extra_technique=None) -> Alert:
        technique_id, technique_name = extra_technique or ("T1059.004", "Command and Scripting Interpreter: Unix Shell")
        return Alert(
            threat_category=category,
            framework="MITRE ATT&CK",
            technique_id=technique_id,
            technique_name=technique_name,
            tactic="Execution" if technique_id != "T1485" else "Impact",
            severity=severity,
            raw_evidence=self.snippet(f"shell_command: {command}"),
            recommended_action=action,
            event_id=event.get("event_id", ""),
            agent_id=event.get("agent_id", ""),
            session_id=event.get("session_id", ""),
            timestamp=event.get("timestamp", ""),
            detector=self.name,
        )
