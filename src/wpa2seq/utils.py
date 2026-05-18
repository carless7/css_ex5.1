from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def hx(data: bytes) -> str:
    """Return lowercase hexadecimal representation."""
    return data.hex()


def unhex(value: str) -> bytes:
    """Accept a hex string possibly split with spaces/newlines."""
    return bytes.fromhex("".join(value.split()))


def mac(data: bytes) -> str:
    return ":".join(f"{x:02x}" for x in data)


def read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text())


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")
