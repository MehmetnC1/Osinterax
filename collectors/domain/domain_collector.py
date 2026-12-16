"""Domain intelligence collector - DNS, RDAP and certificate transparency.

Passive by default: queries DNS resolvers, the public RDAP service and crt.sh.
It does not fetch the target website itself. Partial failures are reported as
warnings so DNS/RDAP data can still be used.
"""

import asyncio
from typing import Any, Optional
from urllib.parse import quote

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from config import settings
from collectors.base import CollectorResult, Timer

_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA")


def normalize_domain(value: str) -> str:
    value = (value or "").strip().lower().rstrip(".")
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0]
    value = value.split("?", 1)[0].split("#", 1)[0]
    value = value.split(":", 1)[0]
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        pass
    return value


def _txt_values(rdata) -> str:
    try:
        return "".join(part.decode("utf-8", "replace") for part in rdata.strings)
    except Exception:  # noqa: BLE001
        return str(rdata)


async def _resolve_type(domain: str, rdtype: str) -> tuple[list, Optional[str]]:
    timeout = max(1.0, settings.domain_dns_timeout)
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    try:
        answer = await resolver.resolve(domain, rdtype, lifetime=timeout,
                                        raise_on_no_answer=False)
        if answer.rrset is None:
            return [], None
        values = []
        for rdata in answer:
            if rdtype == "MX":
                exchange = str(rdata.exchange).rstrip(".").lower()
                values.append(exchange or ".")
            elif rdtype == "TXT":
                values.append(_txt_values(rdata))
            else:
                values.append(str(rdata).rstrip("."))
        return values, None
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return [], None
    except Exception as exc:  # noqa: BLE001
        return [], f"{rdtype}: {type(exc).__name__}"


async def _dns_all(domain: str) -> tuple[dict, list]:
    results = await asyncio.gather(
        *[_resolve_type(domain, rdtype) for rdtype in _RECORD_TYPES],
        return_exceptions=True,
    )
    dns = {}
    errors = []
    for rdtype, item in zip(_RECORD_TYPES, results):
        if isinstance(item, Exception):
            errors.append(f"{rdtype}: {type(item).__name__}")
            continue
        values, error = item
        if values:
            dns[rdtype] = values
        if error:
            errors.append(error)
    return dns, errors


def _vcard_value(entity: dict, key: str) -> list:
    vcard = entity.get("vcardArray") or []
    if len(vcard) < 2 or not isinstance(vcard[1], list):
        return []
    out = []
    for item in vcard[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == key:
            value = item[3]
            if isinstance(value, list):
                value = " ".join(str(v) for v in value if v)
            if value:
                out.append(str(value))
    return out


def _rdap_summary(data: dict) -> dict:
    if not isinstance(data, dict):
        return {}
    events = {}
    for event in data.get("events") or []:
        action = event.get("eventAction")
        if action and event.get("eventDate"):
            events[action] = event["eventDate"]

    entities = []
    names = []
    emails = []
    for entity in data.get("entities") or []:
        roles = entity.get("roles") or []
        fn = _vcard_value(entity, "fn")
        org = _vcard_value(entity, "org")
        mail = _vcard_value(entity, "email")
        names += fn + org
        emails += mail
        entities.append({
            "roles": roles,
            "name": fn[0] if fn else (org[0] if org else None),
            "email": mail[0] if mail else None,
        })

    registrar = next(
        (e["name"] for e in entities if "registrar" in (e.get("roles") or []) and e.get("name")),
        None,
    )
    registrant = next(
        (e["name"] for e in entities if "registrant" in (e.get("roles") or []) and e.get("name")),
        None,
    )
    return {
        "handle": data.get("handle"),
        "status": data.get("status") or [],
        "registration": events.get("registration"),
        "expiration": events.get("expiration"),
        "last_changed": events.get("last changed"),
        "registrar": registrar,
        "registrant": registrant,
        "nameservers": [
            str(ns.get("ldhName") or "").lower()
            for ns in (data.get("nameservers") or [])
            if ns.get("ldhName")
        ],
        "entities": entities[:20],
        "names": list(dict.fromkeys(n for n in names if n))[:20],
        "emails": list(dict.fromkeys(e.lower() for e in emails if e))[:20],
    }


async def _rdap(client: httpx.AsyncClient, domain: str) -> tuple[dict, Optional[str]]:
    try:
        resp = await client.get(
            f"https://rdap.org/domain/{quote(domain, safe='')}",
            headers={"Accept": "application/rdap+json", "User-Agent": "Osinterax/0.1"},
            follow_redirects=True,
            timeout=settings.domain_rdap_timeout,
        )
        if resp.status_code == 404:
            return {}, None
        if resp.status_code != 200:
            return {}, f"rdap http {resp.status_code}"
        return _rdap_summary(resp.json()), None
    except Exception as exc:  # noqa: BLE001
        return {}, f"rdap {type(exc).__name__}"


async def _crtsh(client: httpx.AsyncClient, domain: str) -> tuple[list, Optional[str]]:
    if not settings.enable_crtsh:
        return [], None
    try:
        resp = await client.get(
            "https://crt.sh/",
            params={"q": domain, "output": "json"},
            headers={"User-Agent": "Mozilla/5.0 (Osinterax)"},
            timeout=settings.domain_crtsh_timeout,
        )
        if resp.status_code != 200:
            return [], f"crtsh http {resp.status_code}"
        try:
            rows = resp.json()
        except Exception:  # noqa: BLE001
            return [], "crtsh non-json response"
        subdomains = set()
        for row in rows:
            for name in str(row.get("name_value") or "").splitlines():
                clean = name.strip().lower().lstrip("*.").rstrip(".")
                if clean == domain or clean.endswith("." + domain):
                    subdomains.add(clean)
            if len(subdomains) >= 200:
                break
        return sorted(subdomains)[:200], None
    except Exception as exc:  # noqa: BLE001
        return [], f"crtsh {type(exc).__name__}"


async def collect(
    domain: str,
    identifier_type: str = "domain",
    client: Optional[httpx.AsyncClient] = None,
) -> CollectorResult:
    timer = Timer()
    domain = normalize_domain(domain)
    if identifier_type != "domain" or not domain or "." not in domain:
        return CollectorResult(
            source="domain", category="domain", status="skipped",
            error="invalid domain", duration_ms=timer.elapsed_ms(),
        )

    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        (dns, dns_errors), (rdap, rdap_error), (subdomains, crtsh_error) = await asyncio.gather(
            _dns_all(domain),
            _rdap(client, domain),
            _crtsh(client, domain),
        )

        warnings = []
        if dns_errors:
            warnings.append("; ".join(dns_errors[:5]))
        if rdap_error:
            warnings.append(rdap_error)
        if crtsh_error:
            warnings.append(crtsh_error)

        ips = sorted(set(
            (dns.get("A") or []) + (dns.get("AAAA") or [])
        ))
        has_data = bool(dns or rdap or subdomains)
        return CollectorResult(
            source="domain", category="domain",
            status="ok" if has_data else "no_data",
            data={
                "provider": "domain",
                "domain": domain,
                "dns": dns,
                "rdap": rdap,
                "subdomains": subdomains,
                "ips": ips,
                "emails": rdap.get("emails") or [],
                "names": rdap.get("names") or [],
                "warnings": warnings,
            },
            duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="domain", category="domain", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
