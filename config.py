"""Osinterax configuration - tiny .env loader + typed settings."""

import os
from dataclasses import dataclass, field
from pathlib import Path

_ENV_PATH = Path(__file__).parent / ".env"


def _load_env() -> None:
    if not _ENV_PATH.exists():
        return
    for raw in _ENV_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_env()


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    emailrep_key: str = field(default_factory=lambda: os.getenv("EMAILREP_API_KEY", ""))
    numverify_key: str = field(default_factory=lambda: os.getenv("NUMVERIFY_API_KEY", ""))
    serpapi_key: str = field(default_factory=lambda: os.getenv("SERPAPI_KEY", ""))
    github_token: str = field(default_factory=lambda: os.getenv("GITHUB_TOKEN", ""))
    hibp_key: str = field(default_factory=lambda: os.getenv("HIBP_API_KEY", ""))

    request_timeout: float = field(default_factory=lambda: float(os.getenv("REQUEST_TIMEOUT", "15")))
    holehe_timeout: int = field(default_factory=lambda: int(os.getenv("HOLEHE_TIMEOUT", "8")))
    maigret_timeout: int = field(default_factory=lambda: int(os.getenv("MAIGRET_TIMEOUT", "15")))
    maigret_top_sites: int = field(default_factory=lambda: int(os.getenv("MAIGRET_TOP_SITES", "15")))
    numverify_base_url: str = field(
        default_factory=lambda: os.getenv("NUMVERIFY_BASE_URL", "https://apilayer.net/api/validate")
    )
    enable_ghunt: bool = field(default_factory=lambda: _env_bool("ENABLE_GHUNT", False))

    def has_emailrep(self) -> bool:
        return bool(self.emailrep_key.strip())

    def has_numverify(self) -> bool:
        return bool(self.numverify_key.strip())

    def has_serpapi(self) -> bool:
        return bool(self.serpapi_key.strip())


settings = Settings()
