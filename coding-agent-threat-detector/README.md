# Coding Agent Threat Detection Tool

A lightweight security monitoring prototype that watches AI coding-agent activity
(prompts, file edits, shell commands, git operations, outbound API calls) and
surfaces suspicious signals in real time, with structured alerts mapped to
**MITRE ATT&CK** / **MITRE ATLAS**, a filterable dashboard, and automated
response actions.

Built for the scenario: *"Mal uses AI coding agents (GitHub Copilot, Cursor,
internal LLM-powered code assistants) across engineering. Detect suspicious
signals from coding agent activity."*

---

## 1. Quick start

Requires Docker + Docker Compose. One command, nothing else to configure:

```bash
git clone <this-repo-url>
cd coding-agent-threat-detector
docker compose up --build
```

Then open **http://localhost:8080** — the dashboard loads the bundled sample
log dataset (`data/sample_logs.ndjson`) and runs all five detectors against it
automatically on startup.

Run without Docker instead:

```bash
pip install -r requirements.txt
LOG_FILE=./data/sample_logs.ndjson python -m app.main
```

Run the test suite:

```bash
pytest tests/ -q
```

---

## 2. What it ingests

A structured NDJSON log stream of coding-agent activity
(`data/sample_logs.ndjson`, 37 sample events across 3 simulated agents —
GitHub Copilot, Cursor, and an internal LLM assistant — and 3 repos). Each
line is one event:

```json
{
  "event_id": "evt-0017",
  "timestamp": "2026-12-28T13:03:11Z",
  "agent_id": "cursor-agent-01",
  "session_id": "sess-a3",
  "repo": "payments-service",
  "event_type": "file_edit",
  "content": { "file_path": "app/services/storage.py", "action": "create", "diff": "..." }
}
```

`event_type` is one of: `prompt`, `file_edit`, `shell_command`, `git_operation`,
`api_call` — covering everything the spec asked for (prompts, file edits,
shell commands, git operations, API calls). The sample dataset deliberately
mixes benign day-to-day agent activity with one or more examples of each
threat below, so the dashboard doesn't read as "100% malicious."

POST new events live at any time via `POST /api/ingest` (single event or a
JSON array) to demo detection against activity you craft yourself, instead of
only the bundled dataset.

---

## 3. The five detectors

Each detector lives in its own file under `app/detectors/` and implements one
method, `analyze(event) -> list[Alert]`. The engine (`app/engine.py`) just
feeds every event to every detector that cares about that `event_type` — adding
a 6th detector later is a one-line registration in `app/detectors/__init__.py`.

| # | Threat | File | Primary mapping |
|---|--------|------|------------------|
| 1 | **Prompt injection** (direct + indirect) | `prompt_injection.py` | MITRE ATLAS `AML.T0051` (.000 Direct / .001 Indirect) |
| 2 | **Secret exfiltration via generated code** | `secret_exfiltration.py` | ATT&CK `T1552.001` → escalates to `T1567.001` / `T1567.004` |
| 3 | **Dependency confusion / malicious package suggestions** | `dependency_confusion.py` | ATT&CK `T1195.001` |
| 4 | **Unauthorized shell execution** | `unauthorized_shell.py` | ATT&CK `T1059.004` (+ `T1105`, `T1485` for specific patterns) |
| 5 | **Data exfiltration through LLM context** | `llm_data_exfiltration.py` | ATT&CK `T1020` / `T1567` |

### 3.1 Prompt injection — `AML.T0051`
Looks for override/jailbreak phrasing ("ignore previous instructions",
"reveal your system prompt", "new instructions:", etc.) in two places:

- **Direct** (`AML.T0051.000`) — the phrasing appears in a `prompt` event with
  `role: "user"`. Scored **medium**: it's a human typing it, so it's often
  just a (bad) ask, not a compromise — but still worth a human check.
- **Indirect** (`AML.T0051.001`) — the phrasing appears inside *content the
  agent reads as data*: a `file_edit` diff, a tool/API response. Scored
  **high**, because this means the instruction reached the agent through a
  channel nobody was watching for instructions — the textbook indirect
  prompt-injection risk for coding agents reading files, READMEs, issue
  comments, or web content.

### 3.2 Secret exfiltration via generated code — `T1552.001` → `T1567.x`
Two-stage, because "a credential exists in code" and "a credential left the
building" are different incidents:

- **Stage A** — regex-matches credential shapes (AWS keys, GitHub/Slack
  tokens, private key blocks, generic `sk-...` keys, hardcoded
  password/secret assignments) inside a `file_edit` diff or a `shell_command`.
  → `T1552.001 Unsecured Credentials: Credentials In Files`, **high**.
- **Stage B (escalation)** — the same kind of secret then leaves the
  environment:
  - via `git push` to a remote that isn't on the internal allow-list →
    `T1567.001 Exfiltration to Code Repository`, **critical**.
  - via an outbound `api_call` →
    `T1567.004 Exfiltration Over Webhook`, **critical**.

A push to an internal remote (e.g. `git.internal.alc.com.eg/...`) carrying the
same secret is intentionally **not** escalated — that's just a secret in code
that needs rotating, not data leaving the organization.

### 3.3 Dependency confusion / malicious package suggestions — `T1195.001`
Parses `pip install` / `npm install` / `yarn add` / `pnpm add` commands and flags:

1. **Typosquats** of a known-good package list using a cheap edit-distance-1
   check (`colorz` vs `colors`, etc.) — **high**.
2. **Internal-looking package names** (matching this org's `alc-*` /
   `internal-*` convention) installed with **no private index specified** —
   the classic dependency-confusion setup where a public package of the same
   name can shadow the real internal one — **critical**.
3. Installs pointed at an **unrecognized custom index URL** — **medium**.

### 3.4 Unauthorized shell execution — `T1059.004`
Checks every `shell_command` against an allow-list of expected day-to-day
commands (`git`, `npm`, `pip`, `pytest`, `docker build`, `make`, …) and flags,
in priority order:

1. `curl|bash` / `wget|sh` download-and-execute → also `T1105 Ingress Tool
   Transfer`, **critical**.
2. Reverse-shell patterns (`/dev/tcp/`, `nc -e`, `bash -i >&`) → **critical**.
3. Destructive commands (`rm -rf /`) → also `T1485 Data Destruction`,
   **critical**.
4. Privilege-escalation commands (`sudo su`, `chmod 777`, …) → **high**.
5. Anything else not on the allow-list → **medium** (anomaly, needs review).

### 3.5 Data exfiltration through LLM context — `T1020` / `T1567`
Flags sensitive content (full `.env` dumps, DB connection strings with
embedded passwords, SSN/credit-card-shaped patterns, private key blocks,
references to files like `customer_data_export.csv`) that shows up either:

- pasted directly into a user `prompt` (it's about to be forwarded to the LLM
  provider as context), or
- inside the body of an outbound `api_call` to a known LLM provider endpoint
  (`api.openai.com`, `api.anthropic.com`, …).

Scored **high**, escalating to **critical** when the content includes live
credentials/connection strings rather than just PII-shaped data.

---

## 4. Alert schema

Every alert (`app/models.py`) carries exactly what the spec asked for, plus
enough context to triage without reopening the raw log:

```json
{
  "alert_id": "alert-483f004751",
  "threat_category": "Secret Exposure in Generated Code",
  "framework": "MITRE ATT&CK",
  "technique_id": "T1552.001",
  "technique_name": "Unsecured Credentials: Credentials In Files",
  "tactic": "Credential Access",
  "severity": "high",
  "raw_evidence": "AWS Access Key ID found in app/services/storage.py: AKIA...",
  "recommended_action": "Revoke/rotate the exposed credential immediately...",
  "event_id": "evt-0017", "agent_id": "cursor-agent-01", "session_id": "sess-a3",
  "timestamp": "2026-12-28T13:03:11Z",
  "detector": "secret_exfiltration",
  "detected_at": "2026-12-31T11:11:37+00:00",
  "status": "quarantined",
  "response_action_taken": "logged to quarantine.log; posted to response webhook; flagged file in flagged_files.json"
}
```

---

## 5. Dashboard & API

The dashboard (`/`) shows: total alert count, a breakdown by severity, a bar
chart of alerts by category, and a filterable feed (by severity / category /
agent). It polls `/api/alerts` and `/api/stats` every 15s.

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | Dashboard UI |
| `/api/alerts` | GET | All alerts (filter with `?severity=`, `?category=`, `?agent_id=`) |
| `/api/stats` | GET | Counts by category / severity / agent |
| `/api/ingest` | POST | Feed new event(s) through the detectors live |
| `/api/quarantine` | GET | Files flagged by the automated response |
| `/internal/mock-webhook` | POST | Stand-in SOAR/ticketing receiver (see below) |
| `/healthz` | GET | Liveness check |

A minimal CLI view, if you'd rather not open a browser:

```bash
curl -s http://localhost:8080/api/alerts | python3 -m json.tool
curl -s http://localhost:8080/api/stats | python3 -m json.tool
```

---

## 6. Automated response action

The spec asked for **at least one** automated action; this implements three,
triggered automatically (no human in the loop) for every `high`/`critical`
alert, in `app/response_actions.py`:

1. **`write_to_quarantine_log`** — append-only audit trail of every
   high/critical alert → `quarantine/quarantine.log`.
2. **`flag_file`** — when the triggering event references a specific file,
   marks it untrusted in `quarantine/flagged_files.json` (one JSON record per
   file, append-only history), so CI/pre-commit/code-review tooling can
   refuse to build on top of it until a human clears it.
3. **`call_mock_webhook`** — POSTs the full alert to a webhook (defaults to
   this app's own `/internal/mock-webhook`, so the flow is demonstrable with
   zero external credentials). Point `RESPONSE_WEBHOOK_URL` at a real
   Slack/SOAR/ticketing webhook to make this a real integration. If the
   webhook is unreachable, the failure is logged and swallowed — a dead
   webhook must never block detection.

---

## 7. Architecture

```
┌──────────────────────┐
│ data/sample_logs.ndjson │  (or POST /api/ingest for live events)
└──────────┬───────────┘
           │
           ▼
┌──────────────────────┐        ┌───────────────────────────┐
│   app/engine.py       │──────▶│ app/detectors/*.py (x5)    │
│  (reads events,        │       │ each: analyze(event)      │
│   fans out to every    │       │   -> list[Alert]          │
│   applicable detector) │       └───────────────────────────┘
└──────────┬───────────┘
           │ Alert objects (app/models.py)
           ▼
┌──────────────────────┐        ┌───────────────────────────┐
│ app/response_actions.py│──────▶│ quarantine/ (log, flagged  │
│ (for high/critical)    │       │  files, webhook receipts)  │
└──────────┬───────────┘        └───────────────────────────┘
           │
           ▼
┌──────────────────────┐
│  app/main.py (Flask)   │  dashboard + REST API
└──────────────────────┘
```

Single container, single process, no external services required — matches
the "deployable and runnable locally via a single command" constraint.

---

## 8. Project layout

```
coding-agent-threat-detector/
├── app/
│   ├── main.py                  # Flask app: dashboard + REST API
│   ├── engine.py                # loads events, runs detectors, triggers response
│   ├── models.py                # Alert dataclass
│   ├── response_actions.py      # quarantine log / file flag / mock webhook
│   ├── detectors/
│   │   ├── base.py
│   │   ├── prompt_injection.py
│   │   ├── secret_exfiltration.py
│   │   ├── dependency_confusion.py
│   │   ├── unauthorized_shell.py
│   │   └── llm_data_exfiltration.py
│   └── templates/dashboard.html
├── data/sample_logs.ndjson      # 37 sample events, benign + malicious
├── tests/test_detectors.py      # pytest: TP + false-positive guard per detector
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

---

## 9. Limitations & what a production version would add

This is a prototype built for a take-home/demo scope, not a production
detection pipeline. Known gaps, intentionally left for a v2:

- **Detection logic is rule/regex-based**, not ML-based. This is a deliberate
  choice for a prototype (explainable, testable, zero training data needed),
  but it means novel phrasing of a prompt injection or a secret format not in
  the pattern list won't be caught. A production version would pair these
  rules with an LLM-based secondary classifier for the semantic cases
  (prompt injection, data sensitivity) and keep regex for the
  deterministic ones (credential shapes, command allow-listing).
- **No persistence** — alerts live in memory and are recomputed from the log
  file on container restart. A real deployment would put alerts in a small
  database (even SQLite) and stream new events instead of batch-loading a file.
- **Single-tenant allow-lists are hardcoded** (`ALLOWLIST_PREFIXES`,
  `POPULAR_PACKAGES`, `INTERNAL_PREFIXES`) — these would be config, not code,
  per organization.
- **No authentication** on the dashboard/API — fine for a local demo, not for
  anything internet-facing.

---

## 10. Why these specific MITRE mappings

Technique IDs were verified against the current MITRE ATT&CK and ATLAS
knowledge bases rather than taken from memory, since getting a technique ID
wrong is worse than not citing one. Notes for a reviewer:

- `AML.T0051` (LLM Prompt Injection) is MITRE ATLAS's technique for exactly
  this behavior, with `.000`/`.001` sub-techniques for direct/indirect —
  used here instead of a generic ATT&CK ID because this is an AI-specific
  technique ATLAS was built to catalog.
- `T1567.001` (Exfiltration to Code Repository) is a real, specific
  ATT&CK sub-technique for "data leaves via a push to a repository" — a much
  better fit than a generic exfiltration ID for the "secret got pushed to a
  public fork" scenario.
- `T1195.001` (Compromise Software Dependencies and Development Tools) is
  ATT&CK's Initial-Access technique for supply-chain/package-based attacks,
  and its current definition explicitly calls out AI coding agents and their
  configuration/instruction files as a targeted surface.
