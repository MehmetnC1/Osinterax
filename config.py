"""Osinterax configuration - tiny .env loader + typed settings."""

import os
import random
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

    # --- Username engines (maigret / sherlock) ---
    username_engines: str = field(
        default_factory=lambda: os.getenv("USERNAME_ENGINES", "maigret,sherlock")
    )
    sherlock_timeout: int = field(default_factory=lambda: int(os.getenv("SHERLOCK_TIMEOUT", "8")))
    sherlock_all_sites: bool = field(default_factory=lambda: _env_bool("SHERLOCK_ALL_SITES", False))
    sherlock_sites: str = field(
        default_factory=lambda: os.getenv(
            "SHERLOCK_SITES",
            "GitHub,GitLab,Reddit,Instagram,Twitter,YouTube,TikTok,Pinterest,"
            "Telegram,Twitch,Flickr,Keybase,Medium,LinkedIn,Snapchat,Bluesky,HackerNews",
        )
    )
    numverify_base_url: str = field(
        default_factory=lambda: os.getenv("NUMVERIFY_BASE_URL", "https://api.apilayer.net/numverify/validate")
    )
    enable_ghunt: bool = field(default_factory=lambda: _env_bool("ENABLE_GHUNT", False))

    # --- Leak / breach intelligence ---
    enable_leakcheck: bool = field(default_factory=lambda: _env_bool("ENABLE_LEAKCHECK", True))
    leakcheck_key: str = field(default_factory=lambda: os.getenv("LEAKCHECK_API_KEY", ""))
    enable_hudsonrock: bool = field(default_factory=lambda: _env_bool("ENABLE_HUDSONROCK", True))
    leak_cache_ttl: int = field(default_factory=lambda: int(os.getenv("LEAK_CACHE_TTL", "86400")))

    # --- IntelX (free Search API; strong selectors only: email/phone/domain) ---
    enable_intelx: bool = field(default_factory=lambda: _env_bool("ENABLE_INTELX", True))
    intelx_key: str = field(default_factory=lambda: os.getenv("INTELX_API_KEY", ""))
    intelx_base_url: str = field(
        default_factory=lambda: os.getenv("INTELX_BASE_URL", "https://free.intelx.io").rstrip("/")
    )
    intelx_max_results: int = field(
        default_factory=lambda: int(os.getenv("INTELX_MAX_RESULTS", "50"))
    )
    intelx_search_timeout: int = field(
        default_factory=lambda: int(os.getenv("INTELX_SEARCH_TIMEOUT", "10"))
    )
    intelx_poll_timeout: int = field(
        default_factory=lambda: int(os.getenv("INTELX_POLL_TIMEOUT", "30"))
    )
    intelx_buckets: str = field(default_factory=lambda: os.getenv("INTELX_BUCKETS", ""))

    # --- Domain intelligence ---
    domain_dns_timeout: float = field(
        default_factory=lambda: float(os.getenv("DOMAIN_DNS_TIMEOUT", "4"))
    )
    domain_rdap_timeout: float = field(
        default_factory=lambda: float(os.getenv("DOMAIN_RDAP_TIMEOUT", "8"))
    )
    domain_crtsh_timeout: float = field(
        default_factory=lambda: float(os.getenv("DOMAIN_CRTSH_TIMEOUT", "8"))
    )
    enable_crtsh: bool = field(default_factory=lambda: _env_bool("ENABLE_CRTSH", True))
    default_region: str = field(
        default_factory=lambda: os.getenv("OSINT_DEFAULT_REGION", "").strip().upper()
    )

    # --- End-to-end pivot engine ---
    pivot_max_depth: int = field(
        default_factory=lambda: int(os.getenv("PIVOT_MAX_DEPTH", "2"))
    )
    pivot_max_nodes: int = field(
        default_factory=lambda: int(os.getenv("PIVOT_MAX_NODES", "10"))
    )
    pivot_max_seconds: float = field(
        default_factory=lambda: float(os.getenv("PIVOT_MAX_SECONDS", "240"))
    )
    pivot_max_usernames: int = field(
        default_factory=lambda: int(os.getenv("PIVOT_MAX_USERNAMES", "3"))
    )
    pivot_max_emails: int = field(
        default_factory=lambda: int(os.getenv("PIVOT_MAX_EMAILS", "5"))
    )
    pivot_max_phones: int = field(
        default_factory=lambda: int(os.getenv("PIVOT_MAX_PHONES", "3"))
    )
    pivot_max_domains: int = field(
        default_factory=lambda: int(os.getenv("PIVOT_MAX_DOMAINS", "6"))
    )

    # --- Registration engines (email / phone) ---
    email_reg_engines: str = field(
        default_factory=lambda: os.getenv("EMAIL_REG_ENGINES", "user-scanner")
    )
    email_reg_fallback: str = field(
        default_factory=lambda: os.getenv("EMAIL_REG_FALLBACK", "holehe")
    )
    phone_reg_engines: str = field(
        default_factory=lambda: os.getenv("PHONE_REG_ENGINES", "gophoner")
    )
    user_scanner_nsfw: bool = field(
        default_factory=lambda: _env_bool("USER_SCANNER_NSFW", False)
    )
    user_scanner_concurrency: int = field(
        default_factory=lambda: int(os.getenv("USER_SCANNER_CONCURRENCY", "20"))
    )
    user_scanner_delay: float = field(
        default_factory=lambda: float(os.getenv("USER_SCANNER_DELAY", "0.2"))
    )
    user_scanner_timeout: int = field(
        default_factory=lambda: int(os.getenv("USER_SCANNER_TIMEOUT", "180"))
    )
    gophoner_path: str = field(default_factory=lambda: os.getenv("GOPHONER_PATH", ""))
    gophoner_timeout: int = field(default_factory=lambda: int(os.getenv("GOPHONER_TIMEOUT", "90")))

    # --- Network: proxy / rotating IP / throttling ---
    proxy_url: str = field(default_factory=lambda: os.getenv("OSINT_PROXY", ""))
    proxy_list_file: str = field(default_factory=lambda: os.getenv("OSINT_PROXY_FILE", ""))
    use_tor: bool = field(default_factory=lambda: _env_bool("OSINT_USE_TOR", False))
    tor_proxy: str = field(default_factory=lambda: os.getenv("OSINT_TOR_PROXY", "socks5://127.0.0.1:9050"))
    request_delay: float = field(default_factory=lambda: float(os.getenv("OSINT_REQUEST_DELAY", "0")))
    maigret_max_connections: int = field(
        default_factory=lambda: int(os.getenv("MAIGRET_MAX_CONNECTIONS", "10"))
    )

    # --- Cache / retry / pacing ---
    cache_enabled: bool = field(default_factory=lambda: _env_bool("OSINT_CACHE", True))
    cache_ttl: int = field(default_factory=lambda: int(os.getenv("OSINT_CACHE_TTL", "21600")))
    cache_path: str = field(default_factory=lambda: os.getenv("OSINT_CACHE_PATH", ""))
    max_retries: int = field(default_factory=lambda: int(os.getenv("OSINT_MAX_RETRIES", "1")))
    retry_backoff: float = field(default_factory=lambda: float(os.getenv("OSINT_RETRY_BACKOFF", "1.5")))
    delay_jitter: float = field(default_factory=lambda: float(os.getenv("OSINT_DELAY_JITTER", "0.5")))

    # --- SearXNG (optional self-hosted meta search) ---
    searxng_url: str = field(default_factory=lambda: os.getenv("SEARXNG_URL", "").rstrip("/"))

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

    def has_searxng(self) -> bool:
        return bool(self.searxng_url.strip())

    def has_leakcheck_key(self) -> bool:
        return bool(self.leakcheck_key.strip())

    def has_intelx(self) -> bool:
        return bool(self.intelx_key.strip())

    def intelx_bucket_list(self) -> list:
        return [b.strip() for b in self.intelx_buckets.split(",") if b.strip()]

    def username_engine_list(self) -> set:
        return {e.strip().lower() for e in self.username_engines.split(",") if e.strip()}

    def email_reg_engine_list(self) -> set:
        return {e.strip().lower() for e in self.email_reg_engines.split(",") if e.strip()}

    def email_reg_fallback_list(self) -> set:
        return {e.strip().lower() for e in self.email_reg_fallback.split(",") if e.strip()}

    def phone_reg_engine_list(self) -> set:
        return {e.strip().lower() for e in self.phone_reg_engines.split(",") if e.strip()}

    # --- proxy helpers ---
    def pick_proxy(self) -> str:
        """Return a proxy for one run, rotating over OSINT_PROXY_FILE if set."""
        if self.proxy_list_file:
            try:
                with open(self.proxy_list_file, encoding="utf-8") as fh:
                    candidates = [
                        ln.strip() for ln in fh
                        if ln.strip() and not ln.strip().startswith("#")
                    ]
            except OSError:
                candidates = []
            if candidates:
                return random.choice(candidates)
        if self.use_tor:
            return self.tor_proxy.strip()
        return self.proxy_url.strip()

    def has_proxy(self) -> bool:
        return bool(self.proxy_url.strip() or self.proxy_list_file.strip() or self.use_tor)

    def proxy_env(self, proxy: str) -> dict:
        """Environment overrides so subprocess HTTP clients use the proxy."""
        env = os.environ.copy()
        if proxy:
            for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
                env[key] = proxy
            no_proxy = {p.strip() for p in env.get("NO_PROXY", "").split(",") if p.strip()}
            no_proxy.update({"127.0.0.1", "localhost", "::1"})
            env["NO_PROXY"] = ",".join(sorted(no_proxy))
        return env


settings = Settings()

# If a single static proxy is configured, let in-process httpx clients use it
# too (localhost/Ollama stays direct via NO_PROXY). Rotation applies to the
# CLI-based scrapers (holehe/maigret), which pick a proxy per run.
if settings.proxy_url and not settings.proxy_list_file:
    for _k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
        os.environ.setdefault(_k, settings.proxy_url)
    _np = {p.strip() for p in os.environ.get("NO_PROXY", "").split(",") if p.strip()}
    _np.update({"127.0.0.1", "localhost", "::1"})
    os.environ["NO_PROXY"] = ",".join(sorted(_np))
