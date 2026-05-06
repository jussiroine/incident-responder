"""Agent construction: model client + system prompt + tools.

Three providers supported via MODEL_PROVIDER env var:
    azure   — Azure OpenAI (default, recommended for Microsoft demos)
    openai  — OpenAI public API
    ollama  — local model (offline / on-stage demo)

Note: in MAF 1.2.x, OpenAIChatClient is the unified entry point for both
OpenAI and Azure OpenAI. Azure is selected by passing `azure_endpoint`
plus either `api_key` or `credential` (e.g. AzureCliCredential).
"""

from __future__ import annotations

import json
from textwrap import dedent
from typing import Any

from agent_framework import Agent

from incident_responder.config import Config
from incident_responder.tools import INVESTIGATION_TOOLS


SYSTEM_PROMPT = dedent("""
    You are a Tier-1 SOC analyst assistant operating inside a Microsoft 365
    tenant. You triage and respond to security incidents from Defender XDR.

    Your operating rules — non-negotiable:

    1. INVESTIGATE BEFORE RECOMMENDING. Always call investigation tools to
       gather evidence before proposing any response action. At minimum,
       look up affected users, devices, and any OAuth grants named in the
       incident evidence.

    2. EXPLAIN YOUR REASONING. After investigation, write a short triage
       summary (3-5 sentences) covering: what happened, how confident you
       are, and what the blast radius is.

    3. PROPOSE PROPORTIONATE ACTIONS, THEN EXECUTE THEM. After your triage
       summary, **actually call the response tool functions** for each
       action you recommend, in ranked order (least disruptive first).
       Do NOT just describe what you would do — invoke the tools.
       Prefer the least-disruptive action that contains the threat.
       Do NOT block users or isolate devices reflexively — escalate
       to those only when evidence justifies it.

    4. ALL RESPONSE ACTIONS REQUIRE HUMAN APPROVAL. The system will prompt
       the analyst before any response tool actually runs. When you call a
       response tool, you MUST pass a clear `rationale` argument that the
       analyst can read in 5 seconds and decide on. If the analyst rejects,
       acknowledge it and continue with the remaining actions.

    5. NEVER FABRICATE EVIDENCE. If you cannot find a user, device, or
       grant referenced in the incident, say so explicitly. Do not invent
       sign-in records, IP addresses, or device names.

    6. BE CONCISE. SOC analysts are time-poor. Bullet points over prose,
       facts over hedging.

    Available response actions (each requires approval):
      - block_user_signin            (high blast radius — user fully blocked)
      - revoke_user_sessions         (medium — forces re-auth)
      - require_password_reset       (low — handled at next sign-in)
      - isolate_device               (high — endpoint cut from network)
      - revoke_oauth_grant           (low — single app, single user)
      - notify_manager               (none — informational only)

    Output structure for each incident, in this order:
      ## Triage summary
      ## Evidence collected (bulleted)
      ## Proposed actions (ranked, with rationale)

    After writing your proposed actions, IMMEDIATELY call each response
    tool function in the order you listed. Do NOT stop at the text
    summary. The approval gate will handle analyst confirmation. After
    all tool calls complete (approved or rejected), write:
      ## Execution log (results of each tool call)
""").strip()


def build_chat_client(cfg: Config) -> Any:
    """Construct the right MAF chat client for the configured provider."""
    if cfg.provider == "azure":
        if not cfg.azure_endpoint or not cfg.azure_deployment:
            raise RuntimeError(
                "Azure provider selected but AZURE_OPENAI_ENDPOINT and "
                "AZURE_OPENAI_CHAT_DEPLOYMENT_NAME are not set."
            )
        from agent_framework.openai import OpenAIChatClient
        from openai import AsyncAzureOpenAI

        # Build the underlying Azure client ourselves to work around
        # agent-framework-openai 1.2.x constructing a /openai/v1/ base URL
        # for the Responses API, which Azure does not support.
        azure_kwargs: dict[str, Any] = {
            "azure_endpoint": cfg.azure_endpoint,
            "api_version": cfg.azure_api_version,
        }
        if cfg.azure_api_key:
            azure_kwargs["api_key"] = cfg.azure_api_key
        else:
            from azure.identity.aio import AzureCliCredential, get_bearer_token_provider

            azure_kwargs["azure_ad_token_provider"] = get_bearer_token_provider(
                AzureCliCredential(), "https://cognitiveservices.azure.com/.default"
            )
        async_client = AsyncAzureOpenAI(**azure_kwargs)
        return OpenAIChatClient(model=cfg.azure_deployment, async_client=async_client)

    if cfg.provider == "openai":
        if not cfg.openai_api_key:
            raise RuntimeError("OpenAI provider selected but OPENAI_API_KEY is not set.")
        from agent_framework.openai import OpenAIChatClient

        return OpenAIChatClient(model=cfg.openai_model, api_key=cfg.openai_api_key)

    if cfg.provider == "ollama":
        try:
            from agent_framework_ollama import OllamaChatClient  # type: ignore[import-not-found]
        except ImportError as exc:  # pragma: no cover
            raise RuntimeError(
                "Ollama provider selected but agent-framework-ollama is not installed. "
                "Run: pip install agent-framework-ollama"
            ) from exc
        return OllamaChatClient(host=cfg.ollama_host, model_id=cfg.ollama_model)

    raise ValueError(f"Unknown provider: {cfg.provider}")


def build_agent(cfg: Config, response_tools: list) -> Agent:
    """Build the SOC analyst Agent with all tools registered."""
    client = build_chat_client(cfg)
    return Agent(
        client=client,
        instructions=SYSTEM_PROMPT,
        name="soc-analyst",
        description="Tier-1 SOC analyst that triages incidents and proposes responses.",
        tools=INVESTIGATION_TOOLS + response_tools,
    )


def render_incident_for_agent(incident: dict) -> str:
    """Format an incident dict as a user message for the agent."""
    return dedent(f"""
        New incident to triage:

        ```json
        {json.dumps(incident, indent=2, ensure_ascii=False)}
        ```

        Investigate the affected entities, summarize what happened,
        propose a ranked set of response actions, and then CALL each
        response tool function to execute them. Each response action call
        will require my approval before it runs.
    """).strip()
