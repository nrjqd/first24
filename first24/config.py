"""Settings, read once from the environment."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_env(path: Path = ROOT / ".env") -> None:
    """Read KEY=value lines. Variables that are already set win."""
    if path.exists():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            k, sep, v = line.partition("=")
            if sep and k.strip() and not k.lstrip().startswith("#") and v.strip():
                os.environ.setdefault(k.strip(), v.strip().strip("\"'"))


load_env()


def _f(name, default):
    return float(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("FIRST24_DATA", ROOT / "data")))
    model: str = field(default_factory=lambda: os.environ.get("FIRST24_MODEL", "claude-opus-5-6"))
    effort: str = field(default_factory=lambda: os.environ.get("FIRST24_EFFORT", "medium"))
    # Anthropic-compatible local server (for example Ollama) used only for offline development.
    dev_base_url: str = field(default_factory=lambda: os.environ.get("FIRST24_DEV_BASE_URL", ""))
    daily_usd: float = field(default_factory=lambda: _f("FIRST24_DAILY_USD", 10))
    case_usd: float = field(default_factory=lambda: _f("FIRST24_CASE_USD", 2))
    cases_per_workspace: int = field(default_factory=lambda: int(_f("FIRST24_CASES_PER_WORKSPACE", 6)))
    max_turns: int = field(default_factory=lambda: int(_f("FIRST24_MAX_TURNS", 24)))
    lease_seconds: float = field(default_factory=lambda: _f("FIRST24_LEASE_SECONDS", 12))
    rescan_seconds: float = field(default_factory=lambda: _f("FIRST24_RESCAN_SECONDS", 1800))
    draft: bool = True  # the benchmark turns this off, because it only scores the verdict
    samples_dir: Path = ROOT / "samples"
    seed_dir: Path = ROOT / "seed"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "first24.db"

    @property
    def llm_ready(self) -> bool:
        return bool(self.dev_base_url or os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_PROFILE"))
