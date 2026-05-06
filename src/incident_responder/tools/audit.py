"""Append-only JSONL audit log.

Every investigation read, every proposed action, every approval decision,
and every mock execution gets a line in here. This is the governance story.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class AuditLog:
    def __init__(self, audit_dir: Path, run_id: str | None = None) -> None:
        audit_dir.mkdir(parents=True, exist_ok=True)
        if run_id is None:
            run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.run_id = run_id
        self.path = audit_dir / f"run-{run_id}.jsonl"
        self._write({"event": "run_started", "run_id": run_id})

    def _write(self, payload: dict[str, Any]) -> None:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            **payload,
        }
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    # -- public API -----------------------------------------------------------

    def incident_loaded(self, incident: dict[str, Any]) -> None:
        self._write({
            "event": "incident_loaded",
            "incident_id": incident.get("id"),
            "title": incident.get("title"),
            "severity": incident.get("severity"),
        })

    def tool_call(self, name: str, args: dict[str, Any], result: Any) -> None:
        self._write({
            "event": "tool_call",
            "tool": name,
            "args": args,
            "result": _truncate(result),
        })

    def proposal(self, action: str, args: dict[str, Any], rationale: str) -> None:
        self._write({
            "event": "action_proposed",
            "action": action,
            "args": args,
            "rationale": rationale,
        })

    def decision(self, action: str, approved: bool, analyst: str = "cli-user") -> None:
        self._write({
            "event": "approval_decision",
            "action": action,
            "approved": approved,
            "analyst": analyst,
        })

    def mock_execution(self, action: str, args: dict[str, Any], outcome: str) -> None:
        self._write({
            "event": "mock_executed",
            "action": action,
            "args": args,
            "outcome": outcome,
            "would_have_called": _graph_equivalent(action, args),
        })

    def agent_message(self, role: str, text: str) -> None:
        self._write({"event": "agent_message", "role": role, "text": _truncate(text)})

    def run_finished(self, summary: str) -> None:
        self._write({"event": "run_finished", "summary": summary})


def _truncate(value: Any, limit: int = 4000) -> Any:
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    if len(text) <= limit:
        return value
    return text[:limit] + f"... [truncated {len(text) - limit} chars]"


def _graph_equivalent(action: str, args: dict[str, Any]) -> str:
    """The Graph call we *would have* made — printed in the audit log so
    reviewers can see exactly what the agent intended."""
    upn = args.get("user_principal_name", "{upn}")
    device = args.get("device_id", "{deviceId}")
    grant = args.get("grant_id", "{grantId}")
    return {
        "block_user_signin": f"PATCH /v1.0/users/{upn}  body: {{ accountEnabled: false }}",
        "revoke_user_sessions": f"POST /v1.0/users/{upn}/revokeSignInSessions",
        "require_password_reset": (
            f"PATCH /v1.0/users/{upn}  body: "
            f"{{ passwordProfile: {{ forceChangePasswordNextSignIn: true }} }}"
        ),
        "isolate_device": (
            f"POST /v1.0/security/deviceManagement/managedDevices/{device}/isolate"
        ),
        "revoke_oauth_grant": f"DELETE /v1.0/oauth2PermissionGrants/{grant}",
        "notify_manager": "POST /v1.0/teams/{teamId}/channels/{channelId}/messages",
    }.get(action, f"<no Graph mapping for action '{action}'>")
