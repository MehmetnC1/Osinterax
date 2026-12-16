"""LeakCheck collector - breach exposure by email / username / phone.

Uses the free Public API by default (breach sources + exposed field names, no
values). If LEAKCHECK_API_KEY is set, the Pro API is used and a compact,
non-secret subset of records is included.

Docs: https://docs.leakcheck.io/
"""

from typing import Optional
from urllib.parse import quote

import httpx

from collectors.base import CollectorResult, Timer
from config import settings

_PUBLIC_API = "https://leakcheck.io/api/public"
_PRO_API = "https://leakcheck.io/api/v2/query/{identifier}"


def _compact_sources(sources: list) -> list:
    out = []
    for item in (sources or [])[:50]:
        if isinstance(item, dict):
            out.append({"name": item.get("name"), "date": item.get("date")})
        else:
            out.append({"name": str(item), "date": ""})
    return out


def _compact_records(records: list) -> list:
    out = []
    for row in (records or [])[:20]:
        if not isinstance(row, dict):
            continue
        out.append({
            "email": row.get("email"),
            "username": row.get("username"),
            "phone": row.get("phone"),
            "name": row.get("name"),
            "origin": row.get("origin") or row.get("database_name") or row.get("breach"),
            "date": row.get("date") or row.get("breach_date"),
            "has_password": bool(row.get("password")),
            "has_hash": bool(row.get("hashed_password") or row.get("hash")),
        })
    return out


async def collect(
    identifier: str,
    identifier_type: str,
    client: Optional[httpx.AsyncClient] = None,
) -> CollectorResult:
    timer = Timer()
    if not settings.enable_leakcheck:
        return CollectorResult(
            source="leakcheck", category="leak", status="skipped",
            error="ENABLE_LEAKCHECK=false", duration_ms=timer.elapsed_ms(),
        )

    pro = settings.has_leakcheck_key()
    headers = {"Accept": "application/json", "User-Agent": "Osinterax/0.1"}
    params: dict = {}
    if pro:
        url = _PRO_API.format(identifier=quote(identifier, safe=""))
        headers["X-API-Key"] = settings.leakcheck_key
        params["limit"] = 100
    else:
        url = _PUBLIC_API
        params["check"] = identifier

    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        resp = await client.get(
            url, params=params, headers=headers,
            timeout=settings.request_timeout + 10,
        )
        if resp.status_code in (401, 403):
            return CollectorResult(
                source="leakcheck", category="leak", status="error",
                error="invalid LEAKCHECK_API_KEY", duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code == 429:
            return CollectorResult(
                source="leakcheck", category="leak", status="error",
                error="leakcheck rate limited (429)",
                data={"rate_limited": True}, duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code != 200:
            try:
                body = resp.json()
                message = body.get("error") or body.get("message") or resp.text[:200]
            except Exception:  # noqa: BLE001
                message = resp.text.strip()[:200]
            lowered = str(message).lower()
            if "api key" in lowered or "x-api-key" in lowered or (
                "api" in lowered and "key" in lowered
            ):
                message = "invalid LEAKCHECK_API_KEY"
            return CollectorResult(
                source="leakcheck", category="leak", status="error",
                error=f"http {resp.status_code}: {message}",
                duration_ms=timer.elapsed_ms(),
            )

        d = resp.json()
        message = d.get("message") or d.get("error")
        found = int(d.get("found") or 0)
        sources = _compact_sources(d.get("sources") or [])
        fields = (d.get("fields") or [])[:40]
        records = _compact_records(d.get("result") or [])
        method = "pro" if pro else "public"

        if not d.get("success", True) and not found and not sources:
            return CollectorResult(
                source="leakcheck", category="leak", status="no_data",
                data={
                    "provider": "leakcheck", "method": method,
                    "identifier_type": identifier_type,
                    "found": 0, "message": message or "no breach data found",
                },
                duration_ms=timer.elapsed_ms(),
            )

        has_data = bool(found or sources)
        return CollectorResult(
            source="leakcheck", category="leak",
            status="ok" if has_data else "no_data",
            data={
                "provider": "leakcheck", "method": method,
                "identifier_type": identifier_type,
                "found": found,
                "source_count": len(d.get("sources") or []),
                "sources": sources,
                "fields": fields,
                "records": records,
                "truncated": len(d.get("sources") or []) > 50,
                "message": message,
            },
            duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="leakcheck", category="leak", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
