"""Deterministic end-to-end pivot engine.

Starting from one seed (username / email / phone / domain), this module scans
the seed, extracts new identifiers from every collector result, and re-scans
the strongest discoveries within a bounded breadth-first budget. Every new
entity keeps its provenance (parent, collector source, depth) so the resulting
graph can be audited.

The engine deliberately does not use an LLM for extraction or routing.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any, Callable, Iterable, Optional
from urllib.parse import urlparse

import phonenumbers
import tldextract

from config import settings

_TLD = tldextract.TLDExtract(suffix_list_urls=(), fallback_to_snapshot=True)

PIVOTABLE = ("username", "email", "phone", "domain")
ENTITY_ORDER = ("username", "email", "phone", "domain", "name", "url", "ip")

EMAIL_RE = re.compile(
    r"(?<![\w.+-])([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})(?![\w.-])",
    re.IGNORECASE,
)
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)
PHONE_RE = re.compile(r"(?<![\w])(?:\+?\d[\d\s().-]{6,}\d)(?![\w])")
HOST_RE = re.compile(
    r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)

_ROLE_EMAILS = {
    "abuse", "admin", "administrator", "billing", "careers", "contact",
    "do-not-reply", "donotreply", "help", "hello", "info", "jobs", "legal",
    "mail", "marketing", "newsletter", "no-reply", "noreply", "office",
    "postmaster", "press", "privacy", "sales", "security", "support", "team",
    "webmaster",
}
_EMAIL_PROVIDERS = {
    "aol.com", "fastmail.com", "gmail.com", "gmx.com", "gmx.net", "hey.com",
    "hotmail.com", "icloud.com", "live.com", "mail.com", "mail.ru", "me.com",
    "msn.com", "outlook.com", "proton.me", "protonmail.com", "tutanota.com",
    "yahoo.com", "yandex.com", "yandex.ru", "zoho.com",
}
_DENY_DOMAIN_EXACT = {
    "about.me", "archive.org", "behance.net", "bit.ly", "bluesky.app",
    "bsky.app", "cloudflare.com", "discord.com", "dribbble.com", "facebook.com",
    "fb.com", "flickr.com", "github.com", "github.io", "github.blog",
    "gitlab.com", "gist.github.com", "google.com", "gravatar.com",
    "hackernews.com", "instagram.com", "keybase.io", "linkedin.com",
    "linktr.ee", "medium.com", "microsoft.com", "notion.so", "pinterest.com",
    "quora.com", "reddit.com", "snapchat.com", "soundcloud.com", "spotify.com",
    "steampowered.com", "t.me", "telegram.org", "tiktok.com", "tumblr.com",
    "twitch.tv", "twitter.com", "vimeo.com", "w3.org", "wikipedia.org",
    "wordpress.com", "x.com", "ycombinator.com", "youtube.com", "example.com",
    "example.net", "example.org", "localhost", "schema.org", "json-schema.org",
    "googleapis.com", "gstatic.com", "googleusercontent.com", "cloudfront.net",
    "amazonaws.com", "azurewebsites.net", "herokuapp.com", "netlify.app",
    "vercel.app", "pages.dev", "wixsite.com", "blogspot.com", "substack.com",
    "readthedocs.io", "gitbook.io", "doubleclick.net",
}
_DENY_DOMAIN_SUFFIXES = (
    ".github.io", ".gitlab.io", ".wordpress.com", ".blogspot.com",
    ".netlify.app", ".vercel.app", ".pages.dev", ".herokuapp.com",
    ".azurewebsites.net", ".cloudfront.net", ".amazonaws.com",
    ".googleusercontent.com", ".gstatic.com", ".googleapis.com",
    ".wixsite.com", ".notion.site", ".substack.com", ".readthedocs.io",
)
_USERNAME_DENY = {
    "admin", "contact", "email", "facebook", "github", "google", "info",
    "instagram", "linkedin", "login", "mail", "noreply", "office", "support",
    "telegram", "twitter", "user", "username", "webmaster", "youtube",
}
_NAME_DENY = {
    "admin", "contact", "customer service", "github", "google", "instagram",
    "linkedin", "n/a", "none", "null", "privacy service", "redacted",
    "support", "unknown",
}
_SKIP_KEYS = {
    "error", "message", "query", "raw_output", "provider", "identifier_type",
    "method", "bucket", "media", "systemid", "date", "created_at", "expiration",
    "last_changed", "status", "handle", "engine", "unresponsive_engines",
    "scanners", "duration_ms", "source", "category", "count", "truncated",
}
_USERNAME_KEYS = {
    "username", "login", "preferred_username", "preferredusername",
    "twitter_username", "handle", "account", "accounts.username",
    "top_logins", "logins",
}
_NAME_KEYS = {
    "name", "display_name", "displayname", "formatted", "full_name",
    "fullname", "company", "registrant", "owner", "real_name",
}
_HOST_KEYS = {
    "domain", "domains", "host", "hostname", "website", "blog", "url",
    "link", "profile_url", "profileurl", "subdomains", "value",
    "html_url", "opt_out_url",
}


@dataclass
class PivotEntity:
    type: str
    value: str
    parent: str
    parent_type: str
    source: str
    depth: int
    evidence: str = ""
    auto: bool = True
    queued: bool = False
    scanned: bool = False

    def key(self) -> tuple[str, str]:
        return (self.type, entity_key(self.type, self.value))

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PivotNode:
    type: str
    value: str
    depth: int
    parent: Optional[str] = None
    parent_type: Optional[str] = None
    source: str = "seed"
    evidence: str = ""
    status: str = "queued"
    error: Optional[str] = None
    duration_ms: int = 0
    report: Any = None

    def key(self) -> tuple[str, str]:
        return (self.type, entity_key(self.type, self.value))

    def to_dict(self) -> dict:
        out = {
            "type": self.type,
            "value": self.value,
            "depth": self.depth,
            "parent": self.parent,
            "parent_type": self.parent_type,
            "source": self.source,
            "evidence": self.evidence,
            "status": self.status,
            "error": self.error,
            "duration_ms": self.duration_ms,
        }
        if self.report is not None:
            if hasattr(self.report, "to_dict"):
                out["report"] = self.report.to_dict()
            elif isinstance(self.report, dict):
                out["report"] = self.report
        return out


@dataclass
class PivotConfig:
    max_depth: int = 2
    max_nodes: int = 10
    max_seconds: float = 240.0
    max_usernames: int = 3
    max_emails: int = 5
    max_phones: int = 3
    max_domains: int = 6
    max_entities: int = 500

    def limit_for(self, node_type: str) -> int:
        return {
            "username": self.max_usernames,
            "email": self.max_emails,
            "phone": self.max_phones,
            "domain": self.max_domains,
        }.get(node_type, 0)


@dataclass
class PivotResult:
    seed: str
    seed_type: str
    config: PivotConfig
    started_at: datetime = field(default_factory=datetime.now)
    elapsed_ms: int = 0
    status: str = "processing"
    stopped_reason: Optional[str] = None
    nodes: list = field(default_factory=list)
    entities: list = field(default_factory=list)
    search_results: list = field(default_factory=list)
    dorks: list = field(default_factory=list)
    errors: list = field(default_factory=list)

    def entity_counts(self) -> dict:
        return dict(Counter(e["type"] for e in self.entities))

    def to_dict(self) -> dict:
        return {
            "seed": self.seed,
            "seed_type": self.seed_type,
            "generated_at": self.started_at.isoformat(),
            "elapsed_ms": self.elapsed_ms,
            "status": self.status,
            "stopped_reason": self.stopped_reason,
            "errors": self.errors,
            "config": asdict(self.config),
            "entity_counts": self.entity_counts(),
            "nodes": [n if isinstance(n, dict) else n.to_dict() for n in self.nodes],
            "entities": self.entities,
            "search_results": self.search_results,
            "dorks": self.dorks,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False, default=str)


# --------------------------------------------------------------------------- #
# Normalisation / filtering
# --------------------------------------------------------------------------- #
def registrable(host: str) -> str:
    host = (host or "").strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    ext = _TLD(host)
    if not ext.domain or not ext.suffix:
        return ""
    return f"{ext.domain}.{ext.suffix}"


def domain_from_value(value: str, deny: bool = True) -> str:
    value = (value or "").strip()
    if not value or "@" in value and "://" not in value:
        return ""
    if "://" in value:
        try:
            host = urlparse(value).hostname or ""
        except ValueError:
            return ""
    else:
        host = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        host = host.split(":", 1)[0]
    host = host.strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or _is_ip(host):
        return ""
    if not HOST_RE.match(host):
        return ""
    if deny and (
        host in _DENY_DOMAIN_EXACT
        or any(host.endswith("." + denied) for denied in _DENY_DOMAIN_EXACT)
        or any(host.endswith(sfx) for sfx in _DENY_DOMAIN_SUFFIXES)
    ):
        return ""
    return host


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_email(value: str, allow_denied: bool = False) -> Optional[str]:
    value = (value or "").strip().lower()
    if value.startswith("mailto:"):
        value = value[7:]
    match = EMAIL_RE.fullmatch(value)
    if not match:
        return None
    local, domain = value.rsplit("@", 1)
    if local in _ROLE_EMAILS or local.startswith(("noreply", "no-reply", "donotreply", "do-not-reply")):
        return None
    if not allow_denied and domain in _DENY_DOMAIN_EXACT:
        return None
    return value


def normalize_username(value: str) -> Optional[str]:
    value = (value or "").strip().lstrip("@")
    if not value or len(value) < 3 or len(value) > 64:
        return None
    if "@" in value or " " in value or value.lower().startswith(("http://", "https://")):
        return None
    if not re.fullmatch(r"[A-Za-z0-9._-]+", value):
        return None
    if value.isdigit():
        return None
    if value.lower() in _USERNAME_DENY:
        return None
    return value


def normalize_phone(value: str, default_region: Optional[str] = None,
                    strict: bool = True) -> Optional[str]:
    raw = (value or "").strip()
    if not raw:
        return None
    if raw.startswith("00"):
        raw = "+" + raw[2:]
    try:
        number = phonenumbers.parse(raw, default_region)
    except phonenumbers.NumberParseException:
        return None
    if strict and not phonenumbers.is_valid_number(number):
        return None
    if not strict and not phonenumbers.is_possible_number(number):
        return None
    return phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.E164)


def normalize_name(value: str) -> Optional[str]:
    value = re.sub(r"\s+", " ", (value or "").strip())
    if len(value) < 2 or len(value) > 80:
        return None
    if EMAIL_RE.search(value) or URL_RE.search(value) or "http" in value.lower():
        return None
    if value.lower() in _NAME_DENY:
        return None
    if value.startswith("@"):
        return None
    if not any(c.isalpha() for c in value):
        return None
    return value


def normalize_node_value(value: str, node_type: str,
                         allow_denied: bool = False) -> Optional[str]:
    if node_type == "email":
        return normalize_email(value, allow_denied=allow_denied)
    if node_type == "username":
        return normalize_username(value)
    if node_type == "phone":
        return normalize_phone(value, strict=False) or value.strip()
    if node_type == "domain":
        return domain_from_value(value, deny=not allow_denied)
    return None


def entity_key(entity_type: str, value: str) -> str:
    if entity_type in ("email", "domain", "username", "name"):
        return value.strip().lower().rstrip(".")
    return value.strip()


def _is_provider_domain(domain: str) -> bool:
    return domain.lower() in _EMAIL_PROVIDERS


def _source_allows_domain(source: str, seed_type: str) -> bool:
    # Search-result hosts are usually unrelated third-party pages. Pivot into
    # domains only when they come from an explicit profile/blog/subdomain field.
    if source == "search":
        return False
    return source not in {"user-scanner", "holehe", "gophoner", "phoneinfoga"}


def _key_hint(path: tuple[str, ...]) -> str:
    return ".".join(str(p).lower() for p in path if not isinstance(p, int))


def _last_key(path: tuple[str, ...]) -> str:
    for part in reversed(path):
        if not isinstance(part, int):
            return str(part).lower()
    return ""


# --------------------------------------------------------------------------- #
# Extraction
# --------------------------------------------------------------------------- #
def _walk(value: Any, path: tuple = ()) -> Iterable[tuple[tuple, str]]:
    if isinstance(value, dict):
        for key, item in value.items():
            key = str(key)
            if key.lower() in _SKIP_KEYS:
                continue
            yield from _walk(item, path + (key,))
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            yield from _walk(item, path + (idx,))
    elif isinstance(value, str):
        yield path, value


def _add_entity(out: list, seen: set, entity_type: str, value: Optional[str],
                node: PivotNode, source: str, evidence: str,
                seed_type: str, default_region: Optional[str],
                auto: bool = True) -> None:
    if not value:
        return
    if entity_type == "email":
        value = normalize_email(value)
        if not value:
            return
    if entity_type == "domain":
        if not _source_allows_domain(source, seed_type):
            return
        if _is_provider_domain(value):
            return
        if node.type == "domain" and value == node.value:
            return
    if entity_type == "phone":
        value = normalize_phone(value, default_region, strict=True)
        if not value:
            return
    if entity_type == "name":
        value = normalize_name(value)
        if not value:
            return
    if entity_type == "url":
        value = value.strip().rstrip(").,;\"'")
        if not value.lower().startswith(("http://", "https://")):
            return
    if entity_type == "ip":
        if not _is_ip(value):
            return
        value = value.strip()
    if entity_type not in ("username", "email", "phone", "domain", "name", "url", "ip"):
        return
    key = (entity_type, entity_key(entity_type, value))
    if key in seen:
        return
    seen.add(key)
    out.append(PivotEntity(
        type=entity_type, value=value, parent=node.value,
        parent_type=node.type, source=source, depth=node.depth + 1,
        evidence=evidence, auto=auto,
    ))


def extract_entities(report: Any, node: PivotNode, remaining: int,
                     default_region: Optional[str] = None) -> tuple[list, list]:
    """Extract identifiers + search results from one report."""
    entities: list = []
    search_results: list = []
    seen: set = set()
    collectors = ((getattr(report, "raw_data", None) or {}).get("collectors") or [])

    for collector in collectors:
        source = str(collector.get("source") or "unknown")
        status = collector.get("status")
        data = collector.get("data")
        if status not in ("ok", "no_data") or not isinstance(data, (dict, list)):
            continue
        category = collector.get("category")
        auto = category != "search"

        if category == "search" and status == "ok":
            for item in (data.get("results") if isinstance(data, dict) else []) or []:
                if not isinstance(item, dict):
                    continue
                search_results.append({
                    "parent": node.value,
                    "parent_type": node.type,
                    "source": source,
                    "query": data.get("query"),
                    "title": item.get("title"),
                    "link": item.get("link"),
                    "snippet": item.get("snippet"),
                })
                if len(search_results) >= 100:
                    break

        for path, text in _walk(data):
            if len(entities) >= remaining:
                break
            text = text.strip()
            if not text or len(text) > 5000:
                continue
            hint = _key_hint(path)
            last = _last_key(path)
            evidence = f"{source}:{'.'.join(str(p) for p in path)}"

            for email in EMAIL_RE.findall(text):
                _add_entity(entities, seen, "email", email, node, source,
                            evidence, node.type, default_region, auto=auto)

            for url in URL_RE.findall(text)[:20]:
                _add_entity(entities, seen, "url", url, node, source,
                            evidence, node.type, default_region, auto=auto)
                if category != "search":
                    host_value = domain_from_value(url)
                    if host_value:
                        _add_entity(entities, seen, "domain", host_value, node, source,
                                    evidence, node.type, default_region, auto=auto)

            if _is_ip(text) and any(h in hint for h in ("ip", "dns.a", "dns.aaaa", "ips")):
                _add_entity(entities, seen, "ip", text, node, source,
                            evidence, node.type, default_region, auto=False)

            if category != "search" and "@" not in text and len(text) <= 253 \
                    and last in _HOST_KEYS:
                host_value = domain_from_value(text)
                if host_value:
                    _add_entity(entities, seen, "domain", host_value, node, source,
                                evidence, node.type, default_region, auto=auto)

            if last in _USERNAME_KEYS:
                for candidate in re.split(r"[\s,;|]+", text):
                    candidate = candidate.split(":", 1)[0].strip()
                    _add_entity(entities, seen, "username", candidate, node, source,
                                evidence, node.type, default_region, auto=auto)

            if last in _NAME_KEYS and not (
                source == "leakcheck" and "sources" in hint
            ):
                _add_entity(entities, seen, "name", text, node, source,
                            evidence, node.type, default_region, auto=auto)

            if last in ("phone", "tel", "mobile", "cell", "whatsapp") \
                    or text.startswith("+"):
                for candidate in PHONE_RE.findall(text):
                    _add_entity(entities, seen, "phone", candidate, node, source,
                                evidence, node.type, default_region, auto=auto)

    return entities, search_results


# --------------------------------------------------------------------------- #
# Dork suggestions
# --------------------------------------------------------------------------- #
def build_dorks(seed: str, seed_type: str, entities: list) -> list:
    targets = [PivotEntity(seed_type, seed, "", "seed", "seed", 0)]
    for item in entities:
        targets.append(PivotEntity(**item))
    out = []
    seen = set()
    for item in targets:
        if item.type == "email":
            queries = [
                f'"{item.value}"',
                f'"{item.value}" filetype:pdf',
                f'"{item.value}" -site:facebook.com',
            ]
        elif item.type == "username":
            queries = [
                f'"{item.value}"',
                f'"{item.value}" site:github.com',
                f'"{item.value}" filetype:pdf',
                f'"{item.value}" (email OR contact OR cv)',
            ]
        elif item.type == "phone":
            queries = [
                f'"{item.value}"',
                f'"{item.value}" site:facebook.com',
                f'"{item.value}" filetype:pdf',
            ]
        elif item.type == "domain":
            queries = [
                f"site:{item.value}",
                f"site:{item.value} filetype:pdf",
                f'"@{item.value}"',
            ]
        else:
            continue
        for query in queries:
            if query in seen:
                continue
            seen.add(query)
            out.append({
                "target": item.value,
                "target_type": item.type,
                "query": query,
                "executed": False,
            })
            if len(out) >= 60:
                return out
    return out


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #
class PivotEngine:
    def __init__(self, agent=None, config: Optional[PivotConfig] = None,
                 progress: Optional[Callable[[str, Any], None]] = None) -> None:
        from agent import OsintAgent

        self.agent = agent or OsintAgent()
        self.config = config or PivotConfig(
            max_depth=settings.pivot_max_depth,
            max_nodes=settings.pivot_max_nodes,
            max_seconds=settings.pivot_max_seconds,
            max_usernames=settings.pivot_max_usernames,
            max_emails=settings.pivot_max_emails,
            max_phones=settings.pivot_max_phones,
            max_domains=settings.pivot_max_domains,
        )
        self.progress = progress
        self._client = None
        self._default_region: Optional[str] = settings.default_region or None

    def _emit(self, event: str, payload: Any) -> None:
        if self.progress:
            try:
                self.progress(event, payload)
            except Exception:  # noqa: BLE001
                pass

    async def run(self, seed: str, seed_type: str) -> PivotResult:
        config = self.config
        result = PivotResult(seed=seed, seed_type=seed_type, config=config)
        started = time.perf_counter()
        seed_value = normalize_node_value(seed, seed_type, allow_denied=True)
        if not seed_value:
            result.status = "invalid_input"
            result.errors.append(f"invalid {seed_type}: {seed}")
            result.stopped_reason = "invalid_input"
            return result

        result.seed = seed_value
        result.status = "processing"
        queue: deque[PivotNode] = deque([
            PivotNode(type=seed_type, value=seed_value, depth=0)
        ])
        seen_nodes = {(seed_type, entity_key(seed_type, seed_value))}
        scanned_per_type: Counter = Counter()
        all_entities: list = []
        all_entity_keys: set = {(seed_type, entity_key(seed_type, seed_value))}
        all_search: list = []
        nodes_done = 0

        if seed_type == "phone":
            try:
                parsed = phonenumbers.parse(seed_value, self._default_region)
                self._default_region = phonenumbers.region_code_for_number(parsed)
            except phonenumbers.NumberParseException:
                pass

        import httpx
        self._client = httpx.AsyncClient()
        try:
            while queue:
                elapsed = time.perf_counter() - started
                if nodes_done >= config.max_nodes:
                    result.stopped_reason = "node_budget"
                    break
                if elapsed >= config.max_seconds:
                    result.stopped_reason = "time_budget"
                    break

                node = queue.popleft()
                if node.depth > config.max_depth:
                    continue
                limit = config.limit_for(node.type)
                if node.depth > 0 and scanned_per_type[node.type] >= limit:
                    continue

                node.status = "running"
                self._emit("node_start", node)
                node_started = time.perf_counter()
                try:
                    report = await self.agent.process_identifier(
                        node.value, node.type, client=self._client,
                        include_removal=False,
                    )
                    node.report = report
                    node.status = report.status
                except Exception as exc:  # noqa: BLE001
                    node.status = "error"
                    node.error = str(exc)
                    result.errors.append(f"{node.type}:{node.value}: {exc}")
                node.duration_ms = int((time.perf_counter() - node_started) * 1000)
                nodes_done += 1
                scanned_per_type[node.type] += 1
                result.nodes.append(node)
                self._emit("node_done", node)

                if node.report is None:
                    continue

                found, search = extract_entities(
                    node.report, node, max(0, config.max_entities - len(all_entities)),
                    self._default_region,
                )
                all_search.extend(search)

                for entity in found:
                    if len(all_entities) >= config.max_entities:
                        break
                    key = entity.key()
                    if key in all_entity_keys:
                        continue
                    all_entity_keys.add(key)
                    all_entities.append(entity)
                    if entity.type not in PIVOTABLE or not entity.auto:
                        continue
                    if entity.depth > config.max_depth:
                        continue
                    if scanned_per_type[entity.type] >= config.limit_for(entity.type):
                        continue
                    if key in seen_nodes:
                        continue
                    seen_nodes.add(key)
                    entity.queued = True
                    queue.append(PivotNode(
                        type=entity.type, value=entity.value, depth=entity.depth,
                        parent=node.value, parent_type=node.type,
                        source=entity.source, evidence=entity.evidence,
                    ))

                if len(all_entities) >= config.max_entities:
                    result.stopped_reason = "entity_budget"
                    queue.clear()
                    break

                # Keep enough headroom for the final node check.
                if nodes_done >= config.max_nodes and queue:
                    result.stopped_reason = "node_budget"
                    break
                if time.perf_counter() - started >= config.max_seconds and queue:
                    result.stopped_reason = "time_budget"
                    break

            if result.stopped_reason is None:
                result.stopped_reason = "complete" if not queue else "budget"
        finally:
            await self._client.aclose()

        for entity in all_entities:
            if entity.queued:
                entity.scanned = any(
                    n.type == entity.type and entity_key(n.type, n.value) == entity.key()[1]
                    for n in result.nodes
                )

        result.nodes = [n.to_dict() for n in result.nodes]
        result.entities = [e.to_dict() for e in all_entities]
        result.search_results = all_search[:200]
        result.dorks = build_dorks(result.seed, result.seed_type, result.entities)
        result.elapsed_ms = int((time.perf_counter() - started) * 1000)
        result.status = "complete" if result.nodes else "error"
        return result
