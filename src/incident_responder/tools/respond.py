"""Response tools — gated behind human-in-the-loop approval.

These functions are *factories*: build_response_tools() returns closures
bound to a specific AuditLog and ApprovalGate so the agent's tool calls
are intercepted, prompted to the analyst, and only then mock-executed.

Real Microsoft Graph calls are intentionally absent. The audit log records
the equivalent Graph operation that would have fired — see audit.py.
"""

from __future__ import annotations

import asyncio
from typing import Annotated, Callable

from pydantic import Field

from incident_responder.mocks import MOCK_TENANT
from incident_responder.tools.audit import AuditLog


class ApprovalGate:
    """Caller-injected callback that decides whether a proposed action runs.

    The CLI provides a Rich-driven prompt; tests can substitute an
    auto-approve or auto-deny implementation.
    """

    def __init__(
        self,
        prompt: Callable[[str, dict, str], bool],
        auto_approve: bool = False,
    ) -> None:
        self._prompt = prompt
        self._auto = auto_approve

    async def ask(self, action: str, args: dict, rationale: str) -> bool:
        if self._auto:
            return True
        # The prompt callback does blocking I/O (Rich Confirm.ask).
        # Run it on a thread so we don't freeze the async event loop.
        return await asyncio.to_thread(self._prompt, action, args, rationale)


def _rationale_from_args(args: dict) -> str:
    return args.pop("_rationale", "(no rationale provided by agent)")


def build_response_tools(audit: AuditLog, gate: ApprovalGate) -> list:
    """Build a list of response tool callables bound to this run's
    audit log and approval gate."""

    async def block_user_signin(
        user_principal_name: Annotated[
            str, Field(description="The UPN of the user whose sign-in should be blocked.")
        ],
        rationale: Annotated[
            str,
            Field(description="One-sentence justification — shown to the analyst for approval."),
        ],
    ) -> str:
        """Block a user from signing in (sets accountEnabled=false in Entra).
        Use when the account is suspected compromised and you need to stop
        further damage immediately. Reversible via account re-enable."""
        args = {"user_principal_name": user_principal_name}
        audit.proposal("block_user_signin", args, rationale)
        approved = await gate.ask("block_user_signin", args, rationale)
        audit.decision("block_user_signin", approved)
        if not approved:
            return "REJECTED by analyst — action not executed."

        user = MOCK_TENANT.users.get(user_principal_name.lower())
        if user is None:
            outcome = f"User {user_principal_name} not found in tenant."
        else:
            user.account_enabled = False
            user.sign_in_blocked = True
            outcome = (
                f"Mock-executed: {user_principal_name} accountEnabled=false, "
                f"sign-in blocked. (No real Graph call was made.)"
            )
        audit.mock_execution("block_user_signin", args, outcome)
        return outcome

    async def revoke_user_sessions(
        user_principal_name: Annotated[
            str, Field(description="The UPN of the user whose active sessions should be revoked.")
        ],
        rationale: Annotated[str, Field(description="Justification for the analyst.")],
    ) -> str:
        """Revoke all refresh tokens and active sessions for the user.
        Forces re-authentication everywhere. Lower blast radius than a
        full block — use when you want to disrupt an active attacker
        but keep the user productive after re-auth + MFA."""
        args = {"user_principal_name": user_principal_name}
        audit.proposal("revoke_user_sessions", args, rationale)
        approved = await gate.ask("revoke_user_sessions", args, rationale)
        audit.decision("revoke_user_sessions", approved)
        if not approved:
            return "REJECTED by analyst — action not executed."

        user = MOCK_TENANT.users.get(user_principal_name.lower())
        if user is None:
            outcome = f"User {user_principal_name} not found."
        else:
            outcome = (
                f"Mock-executed: revoked all sign-in sessions for "
                f"{user_principal_name}. (Mock — no real Graph call.)"
            )
        audit.mock_execution("revoke_user_sessions", args, outcome)
        return outcome

    async def require_password_reset(
        user_principal_name: Annotated[str, Field(description="The UPN of the user.")],
        rationale: Annotated[str, Field(description="Justification for the analyst.")],
    ) -> str:
        """Force the user to change their password at next sign-in.
        Use when credential compromise is suspected but not confirmed."""
        args = {"user_principal_name": user_principal_name}
        audit.proposal("require_password_reset", args, rationale)
        approved = await gate.ask("require_password_reset", args, rationale)
        audit.decision("require_password_reset", approved)
        if not approved:
            return "REJECTED by analyst — action not executed."
        outcome = (
            f"Mock-executed: forceChangePasswordNextSignIn=true for "
            f"{user_principal_name}. (Mock — no real Graph call.)"
        )
        audit.mock_execution("require_password_reset", args, outcome)
        return outcome

    async def isolate_device(
        device_id: Annotated[str, Field(description="The Intune/Entra device ID to isolate.")],
        rationale: Annotated[str, Field(description="Justification for the analyst.")],
    ) -> str:
        """Network-isolate a managed device via Defender for Endpoint.
        The device retains a Defender management channel but loses all
        other connectivity. Use for confirmed malware or data-exfil
        suspicions on a single endpoint."""
        args = {"device_id": device_id}
        audit.proposal("isolate_device", args, rationale)
        approved = await gate.ask("isolate_device", args, rationale)
        audit.decision("isolate_device", approved)
        if not approved:
            return "REJECTED by analyst — action not executed."

        device = MOCK_TENANT.devices.get(device_id)
        if device is None:
            outcome = f"Device {device_id} not found."
        else:
            device.isolated = True
            outcome = (
                f"Mock-executed: device {device_id} ({device.name}) network-isolated. "
                f"(Mock — no real Defender call.)"
            )
        audit.mock_execution("isolate_device", args, outcome)
        return outcome

    async def revoke_oauth_grant(
        grant_id: Annotated[
            str,
            Field(description="The OAuth2PermissionGrant ID returned by get_oauth_grant."),
        ],
        rationale: Annotated[str, Field(description="Justification for the analyst.")],
    ) -> str:
        """Revoke a delegated OAuth consent grant. Use for suspicious
        third-party app consent — typical after a consent-phishing attack."""
        args = {"grant_id": grant_id}
        audit.proposal("revoke_oauth_grant", args, rationale)
        approved = await gate.ask("revoke_oauth_grant", args, rationale)
        audit.decision("revoke_oauth_grant", approved)
        if not approved:
            return "REJECTED by analyst — action not executed."

        grant = MOCK_TENANT.oauth_grants.get(grant_id)
        if grant is None:
            outcome = f"Grant {grant_id} not found."
        else:
            grant.revoked = True
            outcome = (
                f"Mock-executed: revoked OAuth grant {grant_id} "
                f"({grant.app_display_name}). (Mock — no real Graph call.)"
            )
        audit.mock_execution("revoke_oauth_grant", args, outcome)
        return outcome

    async def notify_manager(
        user_principal_name: Annotated[
            str, Field(description="The UPN of the affected user.")
        ],
        message: Annotated[
            str,
            Field(description="Short message to send to the user's manager via Teams."),
        ],
        rationale: Annotated[str, Field(description="Justification for the analyst.")],
    ) -> str:
        """Post a Teams message to the affected user's manager. Use as a
        non-disruptive complement to other actions — keeps the business
        in the loop without blocking work."""
        args = {"user_principal_name": user_principal_name, "message": message}
        audit.proposal("notify_manager", args, rationale)
        approved = await gate.ask("notify_manager", args, rationale)
        audit.decision("notify_manager", approved)
        if not approved:
            return "REJECTED by analyst — action not executed."
        outcome = (
            f"Mock-executed: Teams message dispatched to manager of "
            f"{user_principal_name}: \"{message[:80]}...\""
        )
        audit.mock_execution("notify_manager", args, outcome)
        return outcome

    return [
        block_user_signin,
        revoke_user_sessions,
        require_password_reset,
        isolate_device,
        revoke_oauth_grant,
        notify_manager,
    ]


# Names only — used for documentation and type hints.
RESPONSE_TOOLS = [
    "block_user_signin",
    "revoke_user_sessions",
    "require_password_reset",
    "isolate_device",
    "revoke_oauth_grant",
    "notify_manager",
]
