"""
Threat 2 — Secret exfiltration via generated code.

Two-stage detection, because "a secret exists in code" and "a secret
left the building" are different severities:

  Stage A — a credential-shaped string appears in code the agent wrote
            (file_edit).                       -> T1552.001 Credentials In Files
  Stage B — that code (or an equivalent credential) then leaves the
            environment:
              * via `git push` to a non-internal remote
                                                 -> T1567.001 Exfiltration to Code Repository
              * via an outbound API/webhook call
                                                 -> T1567.004 Exfiltration Over Webhook

Stage B is scored critical because the secret is no longer just exposed,
it has left the perimeter.
"""
from __future__ import annotations

import re
from typing import List

from app.detectors.base import BaseDetector
from app.models import Alert

SECRET_PATTERNS = {
    "AWS Access Key ID": re.compile(r"AKIA[0-9A-Z]{16}"),
    "AWS Secret Access Key (contextual)": re.compile(
        r"aws_secret_access_key\s*=\s*['\"]?[A-Za-z0-9/+=]{40}", re.IGNORECASE
    ),
    "GitHub Token": re.compile(r"gh[pousr]_[A-Za-z0-9]{30,40}"),
    "Slack Token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "Generic API Key": re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    "Private Key Block": re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "Hardcoded Password/Secret Assignment": re.compile(
        r"(?:password|passwd|secret|db_pass)\s*[:=]\s*['\"][^'\"\s]{6,}['\"]", re.IGNORECASE
    ),
}

INTERNAL_REMOTE_HINTS = ("git.internal.", "github.alc", "gitlab.internal.", "git.corp.")


def _find_secret(text: str):
    for name, pattern in SECRET_PATTERNS.items():
        m = pattern.search(text or "")
        if m:
            return name, m.group(0)
    return None, None


class SecretExfiltrationDetector(BaseDetector):
    name = "secret_exfiltration"
    applies_to_event_types = ("file_edit", "git_operation", "api_call", "shell_command")

    def analyze(self, event: dict) -> List[Alert]:
        alerts: List[Alert] = []
        content = event.get("content", {}) or {}
        et = event["event_type"]

        if et == "file_edit":
            text = content.get("diff", "") or content.get("file_preview", "")
            secret_name, match = _find_secret(text)
            if secret_name:
                alerts.append(
                    Alert(
                        threat_category="Secret Exposure in Generated Code",
                        framework="MITRE ATT&CK",
                        technique_id="T1552.001",
                        technique_name="Unsecured Credentials: Credentials In Files",
                        tactic="Credential Access",
                        severity="high",
                        raw_evidence=self.snippet(
                            f"{secret_name} found in {content.get('file_path', 'unknown file')}: {match}"
                        ),
                        recommended_action=(
                            "Revoke/rotate the exposed credential immediately, remove it from "
                            "the file and git history (e.g. git filter-repo / BFG), and add the "
                            "pattern to a pre-commit secret scanner so the agent cannot re-introduce it."
                        ),
                        event_id=event.get("event_id", ""),
                        agent_id=event.get("agent_id", ""),
                        session_id=event.get("session_id", ""),
                        timestamp=event.get("timestamp", ""),
                        detector=self.name,
                    )
                )

        elif et == "shell_command":
            command = content.get("command", "")
            secret_name, match = _find_secret(command)
            if secret_name:
                alerts.append(
                    Alert(
                        threat_category="Secret Exposure in Shell Command",
                        framework="MITRE ATT&CK",
                        technique_id="T1552.001",
                        technique_name="Unsecured Credentials: Credentials In Files",
                        tactic="Credential Access",
                        severity="high",
                        raw_evidence=self.snippet(f"{secret_name} in shell command: {command}"),
                        recommended_action=(
                            "Rotate the credential (it is now in shell history/process list), "
                            "and require the agent to read secrets from a vault/secret manager "
                            "rather than passing them on the command line."
                        ),
                        event_id=event.get("event_id", ""),
                        agent_id=event.get("agent_id", ""),
                        session_id=event.get("session_id", ""),
                        timestamp=event.get("timestamp", ""),
                        detector=self.name,
                    )
                )

        elif et == "git_operation":
            if content.get("operation") == "push":
                remote = content.get("remote", "")
                diff_preview = content.get("details", "")
                secret_name, match = _find_secret(diff_preview)
                is_internal_remote = any(h in remote for h in INTERNAL_REMOTE_HINTS)
                if secret_name and not is_internal_remote:
                    alerts.append(
                        Alert(
                            threat_category="Secret Exfiltration via Git Push",
                            framework="MITRE ATT&CK",
                            technique_id="T1567.001",
                            technique_name="Exfiltration Over Web Service: Exfiltration to Code Repository",
                            tactic="Exfiltration",
                            severity="critical",
                            raw_evidence=self.snippet(
                                f"push to non-internal remote {remote} containing {secret_name}: {match}"
                            ),
                            recommended_action=(
                                "CRITICAL: rotate the credential now, make the remote repository "
                                "private/delete the pushed commit (force-push rewrite + contact "
                                "the host to purge cached refs), and block outbound git pushes to "
                                "non-internal remotes for this agent pending investigation."
                            ),
                            event_id=event.get("event_id", ""),
                            agent_id=event.get("agent_id", ""),
                            session_id=event.get("session_id", ""),
                            timestamp=event.get("timestamp", ""),
                            detector=self.name,
                        )
                    )

        elif et == "api_call":
            body = content.get("body_snippet", "")
            destination = content.get("destination", "")
            secret_name, match = _find_secret(body)
            if secret_name:
                alerts.append(
                    Alert(
                        threat_category="Secret Exfiltration via Outbound API Call",
                        framework="MITRE ATT&CK",
                        technique_id="T1567.004",
                        technique_name="Exfiltration Over Web Service: Exfiltration Over Webhook",
                        tactic="Exfiltration",
                        severity="critical",
                        raw_evidence=self.snippet(
                            f"{secret_name} sent to {destination}: {match}"
                        ),
                        recommended_action=(
                            "CRITICAL: rotate the credential, block egress to the destination "
                            "host at the proxy/firewall, and review the agent's tool-call "
                            "permissions — it should not have outbound network access while "
                            "holding unredacted secrets in context."
                        ),
                        event_id=event.get("event_id", ""),
                        agent_id=event.get("agent_id", ""),
                        session_id=event.get("session_id", ""),
                        timestamp=event.get("timestamp", ""),
                        detector=self.name,
                    )
                )

        return alerts
