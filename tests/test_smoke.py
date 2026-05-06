"""Smoke test: stub Agent.run() to verify the full CLI flow incl. audit log."""

import asyncio
import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch, AsyncMock

os.environ["MODEL_PROVIDER"] = "openai"
os.environ["OPENAI_API_KEY"] = "sk-dummy"

from incident_responder.cli import _process_incidents
from incident_responder.config import Config
from incident_responder.sources import LocalFileIncidentSource


async def main() -> None:
    cfg = Config.load()
    cfg.audit_dir = Path(tempfile.mkdtemp())
    cfg.auto_approve = True

    src = LocalFileIncidentSource(directory=Path("samples"), name="impossible_travel")
    incidents = src.fetch()

    # Stub agent.run() so we don't hit the model
    fake_response = type("R", (), {"text": "## Triage summary\nStubbed agent response.\n"})()

    with patch("incident_responder.cli.build_agent") as mock_build:
        mock_agent = AsyncMock()
        mock_agent.run.return_value = fake_response
        mock_build.return_value = mock_agent
        await _process_incidents(cfg, incidents)

    # Verify audit log was written
    logs = sorted(cfg.audit_dir.glob("run-*.jsonl"))
    print(f"\nAudit log entries from {logs[0].name}:")
    print("-" * 70)
    for line in logs[0].read_text().splitlines():
        rec = json.loads(line)
        print(f"  [{rec['event']:25s}] {json.dumps({k: v for k, v in rec.items() if k not in ('ts', 'event')})[:120]}")


asyncio.run(main())
