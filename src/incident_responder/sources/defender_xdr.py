"""Defender XDR incident source.

Calls Microsoft Graph Security `/security/incidents` using a confidential
client (client credentials flow). Read-only — never modifies state.

Required app-registration permission (application, admin-consented):
  SecurityIncident.Read.All
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import httpx


GRAPH_BASE = "https://graph.microsoft.com/v1.0"
TOKEN_HOST = "https://login.microsoftonline.com"


class DefenderXdrIncidentSource:
    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        since: timedelta = timedelta(hours=24),
        max_incidents: int = 25,
    ) -> None:
        if not all([tenant_id, client_id, client_secret]):
            raise ValueError(
                "Defender source requires DEFENDER_TENANT_ID, "
                "DEFENDER_CLIENT_ID, and DEFENDER_CLIENT_SECRET"
            )
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.since = since
        self.max_incidents = max_incidents

    def _token(self) -> str:
        url = f"{TOKEN_HOST}/{self.tenant_id}/oauth2/v2.0/token"
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "scope": "https://graph.microsoft.com/.default",
            "grant_type": "client_credentials",
        }
        with httpx.Client(timeout=30) as client:
            resp = client.post(url, data=data)
            resp.raise_for_status()
            return resp.json()["access_token"]

    def fetch(self) -> list[dict[str, Any]]:
        cutoff = datetime.now(timezone.utc) - self.since
        filter_clause = (
            f"createdDateTime ge {cutoff.isoformat().replace('+00:00', 'Z')} "
            f"and status ne 'resolved'"
        )
        url = (
            f"{GRAPH_BASE}/security/incidents"
            f"?$filter={filter_clause}&$top={self.max_incidents}"
            f"&$expand=alerts"
        )
        headers = {"Authorization": f"Bearer {self._token()}"}
        with httpx.Client(timeout=60) as client:
            resp = client.get(url, headers=headers)
            resp.raise_for_status()
            payload = resp.json()
        return [_normalize(i) for i in payload.get("value", [])]


def _normalize(raw: dict[str, Any]) -> dict[str, Any]:
    """Trim the Graph payload to the shape our agent expects."""
    return {
        "id": raw.get("id"),
        "title": raw.get("displayName") or raw.get("title"),
        "severity": (raw.get("severity") or "medium").lower(),
        "category": raw.get("classification") or raw.get("determination") or "unknown",
        "status": raw.get("status"),
        "createdDateTime": raw.get("createdDateTime"),
        "description": raw.get("description") or "",
        "evidence": _extract_evidence(raw.get("alerts", [])),
        "_raw_alert_count": len(raw.get("alerts", [])),
    }


def _extract_evidence(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []
    for alert in alerts:
        for item in alert.get("evidence", []) or []:
            kind = item.get("@odata.type", "").split(".")[-1]
            evidence.append({
                "type": kind,
                **{k: v for k, v in item.items() if not k.startswith("@")},
            })
    return evidence
