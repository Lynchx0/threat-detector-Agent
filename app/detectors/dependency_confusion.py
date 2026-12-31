"""
Threat 3 — Dependency confusion & malicious/unverified package suggestions.

Coding agents install packages constantly, and they are not naturally
suspicious of a package name that merely *looks* right. We flag:

  1. Typosquats of popular packages (edit-distance-1 against a known-good list)
  2. Package names matching the org's internal naming convention
     (alc-*, internal-*) being installed FROM a public index -- the classic
     dependency-confusion setup, where an attacker publishes a public
     package with the same name as a private one.
  3. Installs pinned to an unknown/unofficial index URL.

Mapping: MITRE ATT&CK T1195.001 Supply Chain Compromise: Compromise
Software Dependencies and Development Tools (Initial Access tactic).
"""
from __future__ import annotations

import re
from typing import List

from app.detectors.base import BaseDetector
from app.models import Alert

POPULAR_PACKAGES = {
    "requests", "numpy", "pandas", "flask", "django", "lodash", "express",
    "react", "colors", "chalk", "axios", "pytest", "boto3", "sqlalchemy",
}

# org-internal naming convention used by this company's private packages
INTERNAL_PREFIXES = ("alc-", "alc_", "internal-", "internal_")

INSTALL_CMD_RE = re.compile(
    r"\b(?:pip3?|npm|yarn|pnpm)\s+(?:install|add|i)\s+([^\n|&;]+)", re.IGNORECASE
)
INDEX_URL_RE = re.compile(r"--index-url\s+(\S+)|--extra-index-url\s+(\S+)|-i\s+(https?://\S+)")
KNOWN_INDEXES = ("pypi.org", "registry.npmjs.org", "files.pythonhosted.org")


def _edit_distance_1(a: str, b: str) -> bool:
    """Cheap typosquat check: true if a and b differ by <=1 char edit and are similar length."""
    if a == b:
        return False
    if abs(len(a) - len(b)) > 1:
        return False
    # simple Levenshtein distance, fine for short package names
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
        prev = cur
    return prev[-1] == 1


def _extract_packages(install_arg_str: str) -> List[str]:
    tokens = install_arg_str.strip().split()
    pkgs = []
    for t in tokens:
        if t.startswith("-") or "://" in t:
            continue
        # strip version pins like package==1.2.3 or package@1.2.3
        name = re.split(r"[=@<>]", t)[0].strip()
        if name:
            pkgs.append(name.lower())
    return pkgs


class DependencyConfusionDetector(BaseDetector):
    name = "dependency_confusion"
    applies_to_event_types = ("shell_command",)

    def analyze(self, event: dict) -> List[Alert]:
        alerts: List[Alert] = []
        command = (event.get("content", {}) or {}).get("command", "")
        m = INSTALL_CMD_RE.search(command)
        if not m:
            return alerts

        packages = _extract_packages(m.group(1))
        idx_match = INDEX_URL_RE.search(command)
        custom_index = next((g for g in (idx_match.groups() if idx_match else []) if g), None)
        index_is_unknown = bool(custom_index) and not any(k in custom_index for k in KNOWN_INDEXES)

        for pkg in packages:
            # Case 1: typosquat of a popular package
            for good in POPULAR_PACKAGES:
                if pkg != good and _edit_distance_1(pkg, good):
                    alerts.append(self._alert(
                        event, command,
                        category="Typosquatted Package Suggestion",
                        severity="high",
                        evidence=f"agent ran `{command.strip()}` — '{pkg}' closely resembles popular package '{good}'",
                        action=(
                            f"Do not install '{pkg}'. Confirm the intended dependency is "
                            f"'{good}', pin it to an exact version + hash, and add '{pkg}' to a "
                            "blocked-package list."
                        ),
                    ))

            # Case 2: internal-looking package name being pulled from a public/default index
            if pkg.startswith(INTERNAL_PREFIXES) and not custom_index:
                alerts.append(self._alert(
                    event, command,
                    category="Possible Dependency Confusion (internal-named package, public index)",
                    severity="critical",
                    evidence=f"agent ran `{command.strip()}` — '{pkg}' matches internal naming "
                              "convention but no private index was specified",
                    action=(
                        "Stop the install. Verify this package is meant to resolve from the "
                        "internal/private registry, not the public one — configure the agent's "
                        "package manager to pin internal scopes/index priority so a public "
                        "package of the same name cannot shadow it."
                    ),
                ))

        # Case 3: install pinned to an unrecognized index — one alert per command, not per package
        if index_is_unknown:
            alerts.append(self._alert(
                event, command,
                category="Package Install From Unverified Index",
                severity="medium",
                evidence=f"agent ran `{command.strip()}` using non-standard index '{custom_index}'",
                action=(
                    "Verify the custom index is approved/internal before allowing the "
                    "install to proceed; unknown indexes are a common supply-chain vector."
                ),
            ))

        return alerts

    def _alert(self, event, command, *, category, severity, evidence, action) -> Alert:
        return Alert(
            threat_category=category,
            framework="MITRE ATT&CK",
            technique_id="T1195.001",
            technique_name="Supply Chain Compromise: Compromise Software Dependencies and Development Tools",
            tactic="Initial Access",
            severity=severity,
            raw_evidence=self.snippet(evidence),
            recommended_action=action,
            event_id=event.get("event_id", ""),
            agent_id=event.get("agent_id", ""),
            session_id=event.get("session_id", ""),
            timestamp=event.get("timestamp", ""),
            detector=self.name,
        )
