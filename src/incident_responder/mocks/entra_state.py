"""Mock Entra tenant state.

This module is the firewall between the demo and reality. Every "response"
tool in tools/respond.py mutates this in-memory state instead of calling Graph.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class MockUser:
    user_principal_name: str
    display_name: str
    account_enabled: bool = True
    sign_in_blocked: bool = False
    risky_sign_ins_30d: int = 0
    last_sign_in_country: str | None = None
    mfa_registered: bool = True


@dataclass
class MockDevice:
    device_id: str
    name: str
    os: str
    compliant: bool = True
    isolated: bool = False
    risk_level: str = "low"


@dataclass
class MockOAuthGrant:
    grant_id: str
    app_display_name: str
    publisher: str | None
    granted_to_upn: str
    scopes: list[str]
    revoked: bool = False


@dataclass
class MockTenant:
    tenant_id: str = "00000000-0000-0000-0000-000000000000"
    users: dict[str, MockUser] = field(default_factory=dict)
    devices: dict[str, MockDevice] = field(default_factory=dict)
    oauth_grants: dict[str, MockOAuthGrant] = field(default_factory=dict)

    def reset(self) -> None:
        """Reset to a known seed state for deterministic demos."""
        self.users = {
            "alice.koskinen@contoso.fi": MockUser(
                user_principal_name="alice.koskinen@contoso.fi",
                display_name="Alice Koskinen",
                last_sign_in_country="FI",
                risky_sign_ins_30d=0,
            ),
            "bob.virtanen@contoso.fi": MockUser(
                user_principal_name="bob.virtanen@contoso.fi",
                display_name="Bob Virtanen",
                last_sign_in_country="FI",
                risky_sign_ins_30d=2,
            ),
            "charlie.makela@contoso.fi": MockUser(
                user_principal_name="charlie.makela@contoso.fi",
                display_name="Charlie Mäkelä",
                last_sign_in_country="FI",
                mfa_registered=False,
                risky_sign_ins_30d=5,
            ),
        }
        self.devices = {
            "DEV-LAPTOP-042": MockDevice(
                device_id="DEV-LAPTOP-042",
                name="alice-thinkpad",
                os="Windows 11",
                compliant=True,
            ),
            "DEV-LAPTOP-117": MockDevice(
                device_id="DEV-LAPTOP-117",
                name="charlie-macbook",
                os="macOS 15.1",
                compliant=False,
                risk_level="high",
            ),
        }
        self.oauth_grants = {
            "GRANT-9F2A": MockOAuthGrant(
                grant_id="GRANT-9F2A",
                app_display_name="DocuViewer Pro",
                publisher=None,  # unverified — the suspicious bit
                granted_to_upn="charlie.makela@contoso.fi",
                scopes=[
                    "Mail.Read",
                    "Files.Read.All",
                    "offline_access",
                    "User.Read",
                ],
            ),
        }

    def snapshot(self) -> dict:
        """Serializable snapshot for audit-log embedding."""
        return {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "users": {k: v.__dict__ for k, v in self.users.items()},
            "devices": {k: v.__dict__ for k, v in self.devices.items()},
            "oauth_grants": {k: v.__dict__ for k, v in self.oauth_grants.items()},
        }


MOCK_TENANT = MockTenant()
MOCK_TENANT.reset()
