"""In-memory mock state for Entra/Defender — no real Graph calls happen here."""

from incident_responder.mocks.entra_state import MOCK_TENANT, MockTenant

__all__ = ["MOCK_TENANT", "MockTenant"]
