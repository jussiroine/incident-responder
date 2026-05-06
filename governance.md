# Governance design notes

This document explains the deliberate design choices behind the demo
and how they map to the controls a CISO will look for before agreeing
to put an agentic system anywhere near a production tenant.

It is written for security leaders, not framework authors.

## The threat model we're designing against

Two failure modes dominate when you give an LLM authority over a
security tooling chain:

1. **Confident wrong actions.** The model misreads an incident,
   recommends a destructive response, and the response runs because
   nothing was watching the gap between "the model said so" and "the
   tenant changed."
2. **No paper trail.** Something was changed in the tenant, but the
   chain of reasoning that produced the change is gone. Post-incident
   review becomes archaeology.

Every design choice below exists to close one of those two gaps.

## Five controls baked into the architecture

### 1. Read / write separation at the tool layer

`tools/investigate.py` and `tools/respond.py` are different modules with
different rules. Investigation tools are stateless reads against the
tenant — the agent calls them freely. Response tools mutate state and
are gated. The split is enforced in code, not just policy: a developer
adding a new investigation tool cannot accidentally bypass the approval
flow because the approval logic lives in `respond.py` and is bound at
construction time.

This is the same control pattern that the Microsoft Graph permission
model already encodes (`*.Read.All` vs `*.ReadWrite.All`) — we just
mirror it inside the agent's own tool surface so the principle is
visible to anyone reading the code.

### 2. Human-in-the-loop on every write

No response tool runs without an explicit approval. The approval
prompt shows three things and only three things: the action name, the
arguments, and the agent's rationale. The analyst should be able to
read it in under five seconds and decide.

The implementation is intentionally simple: each response tool calls
`gate.ask(...)` before any state change. There is no clever middleware
the analyst has to trust; the gate is right there in the function body.
If you want to verify the gate is in place, you read six small
functions.

The `AUTO_APPROVE` env var exists for unattended testing and is
deliberately a per-run flag, not a tenant-wide setting. It would be the
first thing to remove in any production fork.

### 3. The mock layer is a first-class component

`mocks/entra_state.py` is the firewall between the demo and reality.
Response tools mutate this in-memory state instead of calling Graph.
The audit log records the equivalent Graph operation — for example:

```text
event: mock_executed
action: block_user_signin
would_have_called: PATCH /v1.0/users/{upn}  body: { accountEnabled: false }
```

Two things follow from this:

- A reviewer can read the audit log and verify exactly what the agent
  intended to do, without having to also trust the model.
- Wiring the demo to a real tenant becomes a single, isolated diff:
  replace the body of each response tool with a Graph call. The
  approval flow, audit log, and rationale handling are unchanged.

### 4. Append-only audit log with full chain-of-reasoning

`audit/run-<timestamp>.jsonl` records every event in the run, in order:

| Event | When |
| --- | --- |
| `run_started` | At process start |
| `incident_loaded` | When an incident is pulled from a source |
| `tool_call` | Every investigation tool invocation (args + result) |
| `agent_message` | The agent's user-visible reasoning |
| `action_proposed` | The agent proposes a response action |
| `approval_decision` | The analyst's approve / reject, with `analyst` field |
| `mock_executed` | The mock execution + the equivalent Graph operation |
| `run_finished` | At process end |

Two properties matter for governance review:

- **Append-only.** The file is opened in append mode, never rewritten.
  In a production deployment you would ship these to an immutable sink
  (Sentinel, an event hub, an SIEM bucket with object-lock).
- **The agent's rationale is captured at decision time, not
  reconstructed afterwards.** This is the single biggest gap in most
  AI-action systems: by the time someone reviews what happened, the
  context window that produced the decision is long gone.

### 5. Model swappability via a single config switch

`MODEL_PROVIDER=azure|openai|ollama` is the only thing that changes
between a Microsoft-aligned production deployment, a quick local test,
and an offline conference demo. The agent contract — system prompt,
tools, output structure, approval flow — is identical across all three.

This matters for two reasons:

- It lets you run sensitivity analysis cheaply: re-run the same incident
  set against three different models and compare audit logs.
- It makes a model-deprecation event a configuration change rather than
  a code change, which is the only sustainable posture as the model
  landscape keeps shifting under everyone.

## What this demo deliberately does *not* do

- **Real Graph writes.** Out of scope. The mock layer is the point.
- **Multi-tenant isolation.** A production fork would need per-tenant
  approval policies, per-tenant audit sinks, and a model selection
  policy that respects tenant data residency.
- **Adversarial robustness on the prompt.** The system prompt is good
  enough for a controlled demo but is not hardened against prompt
  injection embedded in incident descriptions. In production you would
  layer Prompt Shields (Azure AI Content Safety) or equivalent in front
  of any incident text the model sees.
- **Action chaining without approval.** The current design prompts on
  every action. A production fork might allow a "policy bundle" — a
  pre-approved sequence for well-understood incident classes — but
  that policy itself must then go through change management and be
  versioned in the audit log.

## Mapping to common control frameworks

| Framework | Control | How it shows up here |
| --- | --- | --- |
| NIST AI RMF | GOVERN-1.5 (mechanisms for human oversight) | HITL gate on every response tool |
| NIST AI RMF | MEASURE-2.7 (logging system actions) | Append-only JSONL audit log |
| ISO/IEC 42001 | A.6.2.4 (human oversight) | Same as above |
| ISO/IEC 42001 | A.7.4 (data and system records) | Audit log + mock state snapshots |
| EU AI Act, Art. 14 | Human oversight for high-risk AI | The approval gate is the named oversight mechanism |
| EU AI Act, Art. 12 | Automatic recording of events | Audit log meets this for the agent's actions |
| Microsoft Cloud Security Benchmark | LT-3 (centralized log management) | Audit log is JSONL ready for SIEM ingestion |
| Microsoft Cloud Security Benchmark | IM-7 (restrict resource access) | Read/write tool separation |

## When to graduate from this demo to production

Three gates, in order:

1. **Replace the mock layer with real Graph calls inside a sandbox
   tenant.** Run the full incident set. The audit log should be
   identical except for the `mock_executed` outcomes becoming real
   Graph response codes.
2. **Add OpenTelemetry export and ship traces somewhere durable.**
   MAF emits OTel natively — pipe to App Insights or your APM of
   choice.
3. **Define the policy bundle.** Which incident classes can the agent
   propose actions for? Which actions are *never* eligible for
   auto-approval, even with policy? Which roles can approve which
   actions? Write this down before you turn off the per-action prompt.

Only after all three should the gate be relaxed for any class of
incident, and even then the relaxation should be auditable on a
per-class basis.
