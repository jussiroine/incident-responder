"""Common interface for anything that produces incidents."""

from __future__ import annotations

from typing import Any, Protocol


class IncidentSource(Protocol):
    """An incident source returns a list of incident dicts.

    Each incident dict should follow the loose Defender XDR shape:
    {
      "id": str,
      "title": str,
      "severity": "informational" | "low" | "medium" | "high",
      "category": str,
      "status": "active" | "inProgress" | "resolved",
      "createdDateTime": ISO8601,
      "evidence": [ ... ],   # mixed user / device / oauthApplication
      "description": str,
    }
    """

    def fetch(self) -> list[dict[str, Any]]: ...
