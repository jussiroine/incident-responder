"""Read-only investigation tools the agent can call freely.

These query the mock tenant. In a production build they would call
Microsoft Graph (Identity Protection, Defender, etc.) — the function
signatures and return shapes deliberately match what those APIs return.
"""

from __future__ import annotations

import json
from typing import Annotated

from pydantic import Field

from incident_responder.mocks import MOCK_TENANT


def get_user_profile(
    user_principal_name: Annotated[
        str,
        Field(description="The userPrincipalName (UPN) of the user, e.g. alice@contoso.fi"),
    ],
) -> str:
    """Get core profile information about a user: account enabled state,
    MFA registration, sign-in block status, and risky sign-in counters
    over the last 30 days."""
    user = MOCK_TENANT.users.get(user_principal_name.lower())
    if user is None:
        return json.dumps({"found": False, "user_principal_name": user_principal_name})
    return json.dumps({"found": True, **user.__dict__})


def get_recent_signins(
    user_principal_name: Annotated[
        str, Field(description="The UPN of the user to get sign-in history for.")
    ],
    hours: Annotated[
        int, Field(description="How many hours of history to return.", ge=1, le=168)
    ] = 24,
) -> str:
    """Get a synthetic recent sign-in trail for the user. Returns a list
    of sign-ins with country, IP, app, and risk classification."""
    # Synthetic data — varies by user to make demos interesting.
    user = MOCK_TENANT.users.get(user_principal_name.lower())
    if user is None:
        return json.dumps({"sign_ins": [], "note": "user not found"})

    if user.user_principal_name.startswith("charlie"):
        sign_ins = [
            {"ts": "T-30m", "country": "FI", "ip": "85.76.x.x", "app": "Outlook", "risk": "low"},
            {"ts": "T-15m", "country": "RU", "ip": "5.45.x.x", "app": "Outlook", "risk": "high",
             "risk_reason": "atypicalTravel"},
            {"ts": "T-2m",  "country": "RU", "ip": "5.45.x.x", "app": "Graph Explorer",
             "risk": "high", "risk_reason": "anonymizedIPAddress"},
        ]
    elif user.user_principal_name.startswith("bob"):
        sign_ins = [
            {"ts": "T-3h", "country": "FI", "ip": "85.76.x.x", "app": "Teams", "risk": "low"},
            {"ts": "T-1h", "country": "FI", "ip": "85.76.x.x", "app": "Outlook", "risk": "low"},
        ]
    else:
        sign_ins = [
            {"ts": "T-1h", "country": "FI", "ip": "85.76.x.x", "app": "Outlook", "risk": "low"},
        ]
    return json.dumps({"hours": hours, "sign_ins": sign_ins})


def get_device_posture(
    device_id: Annotated[str, Field(description="The Intune/Entra device ID.")],
) -> str:
    """Get the compliance and risk posture of a managed device."""
    device = MOCK_TENANT.devices.get(device_id)
    if device is None:
        return json.dumps({"found": False, "device_id": device_id})
    return json.dumps({"found": True, **device.__dict__})


def get_oauth_grant(
    grant_id: Annotated[
        str, Field(description="The OAuth2PermissionGrant ID from the incident evidence.")
    ],
) -> str:
    """Inspect an OAuth consent grant: app name, publisher verification,
    scopes, and which user authorized it."""
    grant = MOCK_TENANT.oauth_grants.get(grant_id)
    if grant is None:
        return json.dumps({"found": False, "grant_id": grant_id})
    payload = {"found": True, **grant.__dict__}
    payload["publisher_verified"] = grant.publisher is not None
    return json.dumps(payload)


def list_users() -> str:
    """List all users in the tenant. Useful when the agent needs to
    correlate an incident to a user it hasn't seen yet."""
    return json.dumps([
        {"upn": u.user_principal_name, "display_name": u.display_name}
        for u in MOCK_TENANT.users.values()
    ])


INVESTIGATION_TOOLS: list = [
    get_user_profile,
    get_recent_signins,
    get_device_posture,
    get_oauth_grant,
    list_users,
]
