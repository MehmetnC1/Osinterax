"""Hudson Rock collector - infostealer exposure for email / username.

Uses Hudson Rock's free Cavalier OSINT API (no key). Infostealer logs are not
general breach dumps: they indicate malware infections that captured credentials.

Docs: https://www.hudsonrock.com/free-tools
"""

from typing import Optional

import httpx

from collectors.base import CollectorResult, Timer
from config import settings

_BASE = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/"
_ENDPOINT = {"email": "search-by-email", "username": "search-by-username"}
_PARAM = {"email": "email", "username": "username"}


def _compact_stealers(stealers: list) -> list:
    out = []
    for item in (stealers or [])[:20]:
        if not isinstance(item, dict):
            continue
        out.append({
            "stealer_family": item.get("stealer_family"),
            "date_compromised": item.get("date_compromised"),
            "operating_system": item.get("operating_system"),
            "computer_name": item.get("computer_name"),
            "antiviruses": (item.get("antiviruses") or [])[:5],
            "top_logins": (item.get("top_logins") or [])[:5],
        })
    return out


async def collect(
    identifier: str,
    identifier_type: str,
    client: Optional[httpx.AsyncClient] = None,
) -> CollectorResult:
    timer = Timer()
    if not settings.enable_hudsonrock:
        return CollectorResult(
            source="hudsonrock", category="leak", status="skipped",
            error="ENABLE_HUDSONROCK=false", duration_ms=timer.elapsed_ms(),
        )
    if identifier_type not in _ENDPOINT:
        return CollectorResult(
            source="hudsonrock", category="leak", status="skipped",
            error="hudsonrock supports email/username only", duration_ms=timer.elapsed_ms(),
        )

    url = _BASE + _ENDPOINT[identifier_type]
    params = {_PARAM[identifier_type]: identifier}
    headers = {"Accept": "application/json", "User-Agent": "Osinterax/0.1"}
    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        resp = await client.get(
            url, params=params, headers=headers,
            timeout=settings.request_timeout + 10,
        )
        if resp.status_code == 429:
            return CollectorResult(
                source="hudsonrock", category="leak", status="error",
                error="hudsonrock rate limited (429)",
                data={"rate_limited": True}, duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code != 200:
            body = resp.text.strip()[:200]
            return CollectorResult(
                source="hudsonrock", category="leak", status="error",
                error=f"http {resp.status_code}" + (f": {body}" if body else ""),
                duration_ms=timer.elapsed_ms(),
            )

        text = resp.text.strip()
        if text and not text.startswith("{"):
            return CollectorResult(
                source="hudsonrock", category="leak", status="no_data",
                data={
                    "provider": "hudsonrock", "identifier_type": identifier_type,
                    "count": 0, "message": text[:200],
                },
                duration_ms=timer.elapsed_ms(),
            )

        d = resp.json()
        stealers = d.get("stealers") or []
        total = len(stealers) if isinstance(stealers, list) else 0
        compact = _compact_stealers(stealers)
        return CollectorResult(
            source="hudsonrock", category="leak",
            status="ok" if compact else "no_data",
            data={
                "provider": "hudsonrock", "identifier_type": identifier_type,
                "count": total,
                "stealers": compact,
                "truncated": total > 20,
                "total_corporate_services": d.get("total_corporate_services"),
                "total_user_services": d.get("total_user_services"),
                "message": d.get("message"),
            },
            duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="hudsonrock", category="leak", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
