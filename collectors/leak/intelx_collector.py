"""IntelX collector - free Search API exposure for email / phone.

IntelX only accepts strong selectors (email, phone, domain, IP, URL, ...), so
usernames/names are skipped. The free tier exposes the Search API on
free.intelx.io (50 searches/day, fair use); it does not include the Leaks API
or exports. Each Osinterax scan performs one search and returns result metadata
only (names/dates/buckets), never file contents.

Docs: https://help.intelx.io/api/
"""

import asyncio
import time
from typing import Optional

import httpx

from collectors.base import CollectorResult, Timer
from config import settings

_SEARCH = "/intelligent/search"
_RESULT = "/intelligent/search/result"
_TERMINATE = "/intelligent/search/terminate"


def _body_message(resp: httpx.Response) -> str:
    try:
        body = resp.json()
        return str(body.get("message") or body.get("error") or body.get("status") or "")[:200]
    except Exception:  # noqa: BLE001
        return resp.text.strip()[:200]


def _http_error(resp: httpx.Response) -> CollectorResult:
    msg = _body_message(resp)
    if resp.status_code in (401, 403):
        return CollectorResult(
            source="intelx", category="leak", status="error",
            error="invalid INTELX_API_KEY or bucket access",
        )
    if resp.status_code == 402:
        return CollectorResult(
            source="intelx", category="leak", status="error",
            error="intelx no credits/daily limit (402)",
            data={"rate_limited": True},
        )
    if resp.status_code == 429:
        return CollectorResult(
            source="intelx", category="leak", status="error",
            error="intelx rate limited (429)",
            data={"rate_limited": True},
        )
    if resp.status_code == 400:
        return CollectorResult(
            source="intelx", category="leak", status="error",
            error=f"invalid selector/term: {msg}" if msg else "invalid selector/term",
        )
    return CollectorResult(
        source="intelx", category="leak", status="error",
        error=f"http {resp.status_code}" + (f": {msg}" if msg else ""),
    )


def _compact_records(records: list) -> list:
    out = []
    for rec in records[:25]:
        if not isinstance(rec, dict):
            continue
        out.append({
            "name": str(rec.get("name") or "")[:200],
            "date": rec.get("date"),
            "bucket": rec.get("bucket"),
            "media": rec.get("media"),
            "xscore": rec.get("xscore"),
            "systemid": rec.get("systemid"),
        })
    return out


async def collect(
    identifier: str,
    identifier_type: str,
    client: Optional[httpx.AsyncClient] = None,
) -> CollectorResult:
    timer = Timer()
    if not settings.enable_intelx:
        return CollectorResult(
            source="intelx", category="leak", status="skipped",
            error="ENABLE_INTELX=false", duration_ms=timer.elapsed_ms(),
        )
    if identifier_type not in ("email", "phone"):
        return CollectorResult(
            source="intelx", category="leak", status="skipped",
            error="intelx supports email/phone strong selectors only",
            duration_ms=timer.elapsed_ms(),
        )
    if not settings.has_intelx():
        return CollectorResult(
            source="intelx", category="leak", status="skipped",
            error="INTELX_API_KEY not set", duration_ms=timer.elapsed_ms(),
        )

    base = settings.intelx_base_url.rstrip("/")
    headers = {
        "X-Key": settings.intelx_key,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": "Osinterax/0.1",
    }
    payload = {
        "term": identifier,
        "buckets": settings.intelx_bucket_list(),
        "lookuplevel": 0,
        "maxresults": settings.intelx_max_results,
        "timeout": settings.intelx_search_timeout,
        "datefrom": "",
        "dateto": "",
        "sort": 2,
        "media": 0,
        "terminate": [],
    }
    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        resp = await client.post(
            base + _SEARCH, json=payload, headers=headers,
            timeout=settings.request_timeout + 10,
        )
        if resp.status_code != 200:
            result = _http_error(resp)
            result.duration_ms = timer.elapsed_ms()
            return result

        started = resp.json()
        search_id = started.get("id")
        if not search_id:
            msg = _body_message(resp)
            return CollectorResult(
                source="intelx", category="leak", status="error",
                error=f"invalid selector/term: {msg}" if msg else "search could not start",
                duration_ms=timer.elapsed_ms(),
            )

        records = []
        seen = set()
        finished = False
        max_results = max(1, settings.intelx_max_results)
        deadline = time.monotonic() + max(5, settings.intelx_poll_timeout)

        while time.monotonic() < deadline:
            await asyncio.sleep(1.0)
            page = await client.get(
                base + _RESULT, params={"id": search_id, "limit": max_results},
                headers=headers, timeout=settings.request_timeout + 10,
            )
            if page.status_code != 200:
                result = _http_error(page)
                result.duration_ms = timer.elapsed_ms()
                return result

            d = page.json()
            status = d.get("status")
            for rec in d.get("records") or []:
                key = rec.get("systemid") or rec.get("storageid")
                if not key:
                    key = (rec.get("name"), rec.get("date"), rec.get("bucket"))
                if key in seen:
                    continue
                seen.add(key)
                records.append(rec)
                if len(records) >= max_results:
                    break

            if status in (1, 2, 4):
                finished = True
                if status == 2:
                    return CollectorResult(
                        source="intelx", category="leak", status="error",
                        error="intelx search id not found", duration_ms=timer.elapsed_ms(),
                    )
                if status == 4:
                    return CollectorResult(
                        source="intelx", category="leak", status="error",
                        error="intelx search error", duration_ms=timer.elapsed_ms(),
                    )
                break
            if len(records) >= max_results:
                break

        limited = len(records) >= max_results
        partial = not finished and not limited

        if not finished and not records:
            return CollectorResult(
                source="intelx", category="leak", status="error",
                error=f"timeout waiting for results after {settings.intelx_poll_timeout}s",
                data={"partial": True}, duration_ms=timer.elapsed_ms(),
            )

        if not finished:
            try:
                await client.get(
                    base + _TERMINATE, params={"id": search_id},
                    headers=headers, timeout=5,
                )
            except Exception:  # noqa: BLE001
                pass

        buckets = {}
        for rec in records:
            bucket = rec.get("bucket") or "unknown"
            buckets[bucket] = buckets.get(bucket, 0) + 1

        return CollectorResult(
            source="intelx", category="leak",
            status="ok" if records else "no_data",
            data={
                "provider": "intelx",
                "identifier_type": identifier_type,
                "count": len(records),
                "buckets": buckets,
                "records": _compact_records(records),
                "truncated": len(records) > 25 or limited,
                "partial": partial,
            },
            duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="intelx", category="leak", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
