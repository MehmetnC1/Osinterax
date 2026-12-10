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
        default_factory=lambda: os.getenv("NUMVERIFY_BASE_URL", "https://api.apilayer.net/numverify/validate")
    )
    enable_ghunt: bool = field(default_factory=lambda: _env_bool("ENABLE_GHUNT", False))

    # --- Local LLM (Ollama) ---
    ollama_host: str = field(default_factory=lambda: os.getenv("OLLAMA_HOST", "http://127.0.0.1:11435"))
    planner_model: str = field(default_factory=lambda: os.getenv("PLANNER_MODEL", "qwen2.5-coder:7b"))
    synth_model: str = field(default_factory=lambda: os.getenv("SYNTH_MODEL", "qwen2.5-coder:7b"))
    llm_temperature: float = field(default_factory=lambda: float(os.getenv("LLM_TEMPERATURE", "0.2")))
    llm_num_ctx: int = field(default_factory=lambda: int(os.getenv("LLM_NUM_CTX", "4096")))
    llm_timeout: float = field(default_factory=lambda: float(os.getenv("LLM_TIMEOUT", "240")))
    ollama_autostart: bool = field(default_factory=lambda: _env_bool("OLLAMA_AUTOSTART", True))

    def has_emailrep(self) -> bool:
        return bool(self.emailrep_key.strip())

    def has_numverify(self) -> bool:
        return bool(self.numverify_key.strip())

    def has_serpapi(self) -> bool:
        return bool(self.serpapi_key.strip())


settings = Settings()
