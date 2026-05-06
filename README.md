# Incident Responder

An AI-driven security incident response demo built on **Microsoft Agent
Framework** 1.0. Pulls incidents from Defender XDR or local sample files,
investigates them with an LLM-backed agent, proposes ranked response
actions, and mock-executes them through a human-in-the-loop approval
gate. Runs entirely from the CLI.

> **No real Graph API writes happen.** All response actions mutate an
> in-memory mock tenant. The audit log records the equivalent Graph call
> that *would* have fired, so you can see exactly what the agent
> intended.

## Why this exists

Most agentic-AI demos either (a) skip governance entirely or (b) over-
engineer it to the point of being unwatchable on stage. This is the
middle path: a working agent that triages real-shape incidents, with a
crisp HITL gate, an append-only audit log, and a clean separation between
read-only investigation and write-side response. Use it as conference
demo material, podcast content, or a leave-behind reference architecture
for client conversations about AI guardrails.

See [`governance.md`](./governance.md) for the design rationale.

## Quick start

```bash
git clone <this repo>
cd incident-responder

# Recommended: uv or a virtualenv
python -m venv .venv && source .venv/bin/activate

pip install -e .

cp .env.example .env
# Edit .env: set MODEL_PROVIDER and the matching credentials.

# If using Azure OpenAI without an API key:
az login

# Run a single sample incident with the agent:
incident-responder run --source local --incident impossible_travel

# Or run all four samples in sequence:
incident-responder run --source local

# List what's available:
incident-responder list-samples

# View the latest audit log:
incident-responder show-audit
```

## CLI

```
incident-responder run            Triage incidents and propose responses
incident-responder list-samples   List bundled sample incidents
incident-responder reset-mocks    Reset in-memory tenant state to seed
incident-responder show-state     Dump current mock tenant as JSON
incident-responder show-audit     Print the latest audit log
```

`run` accepts:

- `--source local|defender` — incident source (default `local`)
- `--incident NAME` — for `local` only, name of a sample (omit to run all)
- `--since 1h|24h|7d` — for `defender` only, how far back to look

## Model providers

Set `MODEL_PROVIDER` in `.env` to one of:

| Provider | When to use | Required env |
| --- | --- | --- |
| `azure` | Microsoft-aligned demos | `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_CHAT_DEPLOYMENT_NAME`. Auth via `AZURE_OPENAI_API_KEY` *or* `az login`. |
| `openai` | Quick validation | `OPENAI_API_KEY` |
| `ollama` | Offline / on-stage demo | `pip install agent-framework-ollama`, set `OLLAMA_HOST` and `OLLAMA_MODEL_ID` |

The Ollama option pairs nicely with Qwen 2.5 14B or Llama 3.1 8B for
demos at venues with unreliable WiFi.

## Bundled sample incidents

| Name | Scenario | Expected response shape |
| --- | --- | --- |
| `impossible_travel` | Atypical-travel sign-in (FI → RU in 13 min, anon IP, no MFA) | revoke sessions + force password reset + (consider block) |
| `oauth_consent_grant` | Consent to unverified app with `Mail.Read` + `Files.Read.All` | revoke OAuth grant + revoke sessions |
| `mass_sharepoint_download` | 22× baseline file download from confidential site | notify manager + revoke sessions; full block if escalation |
| `malware_endpoint` | Defender detected credential-stealer with lsass injection | isolate device + revoke sessions for signed-in user + force password reset |

The mock tenant is seeded with three users (alice / bob / charlie) and
two devices. Charlie is the high-risk persona (no MFA, prior risky
sign-ins). See `src/incident_responder/mocks/entra_state.py`.

## Defender XDR mode

`--source defender` calls `GET /security/incidents` on Microsoft Graph.
You need an Entra app registration with the application permission
`SecurityIncident.Read.All` (admin consented). Provide the credentials
in `.env` via `DEFENDER_TENANT_ID`, `DEFENDER_CLIENT_ID`, and
`DEFENDER_CLIENT_SECRET`.

This path is **read-only**. Response actions still go through the mock
layer — wiring them to real Graph mutations is intentionally out of
scope for this demo.

## Audit log

Every run writes a JSONL file to `./audit/run-<timestamp>.jsonl` containing:

- `incident_loaded` — what was triaged
- `tool_call` — every investigation tool invocation with args + result
- `action_proposed` — agent's proposed response with rationale
- `approval_decision` — analyst's approve/reject decision
- `mock_executed` — the resulting state change *and* the equivalent
  Graph API call that would have fired in production

This file is the deliverable when you discuss governance with a CISO.

## Project layout

```
src/incident_responder/
    cli.py                 Typer + Rich CLI
    agent.py               ChatAgent factory + system prompt
    config.py              Env-driven config
    sources/               Incident sources (local, Defender XDR)
    tools/
        investigate.py     Read-only tools (free for the agent to call)
        respond.py         Mock response tools (HITL-gated)
        audit.py           Append-only JSONL writer
    mocks/
        entra_state.py     In-memory tenant state
samples/                   Sample incident JSON files
audit/                     Generated at runtime
```

## DevUI

MAF ships a browser-based debugger. To inspect agent traces while
iterating:

```bash
agent-framework devui
```

Then point it at the agent module per the MAF docs.

## Demo narrative (suggested)

1. Show the alert volume problem — flash the four sample incidents.
2. Run `--incident impossible_travel`. Let the audience watch the agent
   investigate, then read its rationale aloud.
3. **Reject** the first proposed action deliberately. Show that the
   agent acknowledges, the audit log records the rejection, and the
   agent moves to the next proposal.
4. Approve the rest. Show the audit log file.
5. Run `--incident malware_endpoint` to show contextual reasoning — the
   agent picks `isolate_device` here, not for the previous incident.
6. Close on the governance frame: HITL gate, audit log, model
   swappability, mock layer.

## License

MIT.
