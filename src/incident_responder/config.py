"""Configuration loaded from environment / .env file."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv

load_dotenv()

ProviderName = Literal["azure", "openai", "ollama"]


@dataclass
class Config:
    provider: ProviderName

    # Azure OpenAI
    azure_endpoint: str | None
    azure_deployment: str | None
    azure_api_version: str
    azure_api_key: str | None

    # OpenAI
    openai_api_key: str | None
    openai_model: str

    # Ollama
    ollama_host: str
    ollama_model: str

    # Defender XDR
    defender_tenant_id: str | None
    defender_client_id: str | None
    defender_client_secret: str | None

    # Demo behaviour
    audit_dir: Path
    auto_approve: bool

    @classmethod
    def load(cls) -> "Config":
        provider = os.getenv("MODEL_PROVIDER", "azure").lower()
        if provider not in {"azure", "openai", "ollama"}:
            raise ValueError(f"Unknown MODEL_PROVIDER: {provider}")

        return cls(
            provider=provider,  # type: ignore[arg-type]
            azure_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT"),
            azure_deployment=os.getenv("AZURE_OPENAI_CHAT_DEPLOYMENT_NAME"),
            azure_api_version=os.getenv("AZURE_OPENAI_API_VERSION", "2025-03-01-preview"),
            azure_api_key=os.getenv("AZURE_OPENAI_API_KEY") or None,
            openai_api_key=os.getenv("OPENAI_API_KEY") or None,
            openai_model=os.getenv("OPENAI_CHAT_MODEL_ID", "gpt-4o"),
            ollama_host=os.getenv("OLLAMA_HOST", "http://localhost:11434"),
            ollama_model=os.getenv("OLLAMA_MODEL_ID", "qwen2.5:14b"),
            defender_tenant_id=os.getenv("DEFENDER_TENANT_ID") or None,
            defender_client_id=os.getenv("DEFENDER_CLIENT_ID") or None,
            defender_client_secret=os.getenv("DEFENDER_CLIENT_SECRET") or None,
            audit_dir=Path(os.getenv("AUDIT_DIR", "./audit")).resolve(),
            auto_approve=os.getenv("AUTO_APPROVE", "0") == "1",
        )
