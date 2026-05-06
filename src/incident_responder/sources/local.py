"""Local-file incident source: reads JSON files from a directory."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


class LocalFileIncidentSource:
    """Reads incident JSON files from a directory.

    A specific incident can be selected by name (with or without .json
    extension); otherwise all files in the directory are returned.
    """

    def __init__(self, directory: Path, name: str | None = None) -> None:
        self.directory = directory
        self.name = name

    def fetch(self) -> list[dict[str, Any]]:
        if not self.directory.exists():
            raise FileNotFoundError(
                f"Samples directory does not exist: {self.directory}"
            )

        if self.name:
            candidate = self.name if self.name.endswith(".json") else f"{self.name}.json"
            path = self.directory / candidate
            if not path.exists():
                available = sorted(p.stem for p in self.directory.glob("*.json"))
                raise FileNotFoundError(
                    f"Incident '{self.name}' not found. Available: {available}"
                )
            return [_load(path)]

        return [_load(p) for p in sorted(self.directory.glob("*.json"))]


def _load(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)
