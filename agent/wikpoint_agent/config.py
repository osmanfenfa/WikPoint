"""Where the agent keeps its enrollment credentials and log."""
from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path


def state_dir() -> Path:
    override = os.environ.get("WIKPOINT_AGENT_HOME")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "WikPoint"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "WikPoint"
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "wikpoint"


@dataclass
class AgentConfig:
    server: str
    device_id: str
    device_token: str
    ca_file: str | None = None
    heartbeat_interval: int = 60
    posture_interval: int = 900
    scan_paths: list[str] = field(default_factory=list)

    @property
    def path(self) -> Path:
        return state_dir() / "agent.json"

    def save(self) -> None:
        d = state_dir()
        d.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        # Create with owner-only permissions before writing the token (POSIX).
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(asdict(self), f, indent=2)
        os.replace(tmp, self.path)

    @classmethod
    def load(cls) -> "AgentConfig | None":
        p = state_dir() / "agent.json"
        if not p.exists():
            return None
        data = json.loads(p.read_text(encoding="utf-8"))
        known = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**known)

    @staticmethod
    def delete() -> bool:
        p = state_dir() / "agent.json"
        if p.exists():
            p.unlink()
            return True
        return False
