"""Incident source adapters: local files or Defender XDR."""

from incident_responder.sources.base import IncidentSource
from incident_responder.sources.local import LocalFileIncidentSource
from incident_responder.sources.defender_xdr import DefenderXdrIncidentSource

__all__ = [
    "IncidentSource",
    "LocalFileIncidentSource",
    "DefenderXdrIncidentSource",
]
