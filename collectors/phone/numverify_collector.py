"""Numverify (APILayer) collector - phone validation, carrier and location.

APILayer's current auth uses the `apikey` header against
https://api.apilayer.net/numverify/validate
"""

from typing import Optional

import httpx

from collectors.base import CollectorResult, Timer
from config import settings


async def collect(phone: str, client: Optional[httpx.AsyncClient] = None) -> CollectorResult:
    timer = Timer()
    if not settings.has_numverify():
        return CollectorResult(
            source="numverify", category="phone", status="skipped",
            error="NUMVERIFY_API_KEY not set", duration_ms=timer.elapsed_ms(),
        )

    headers = {"apikey": settings.numverify_key}
    params = {"number": phone}
    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        resp = await client.get(
            settings.numverify_base_url, params=params, headers=headers,
            timeout=settings.request_timeout,
        )
        if resp.status_code != 200:
            return CollectorResult(
                source="numverify", category="phone", status="error",
                error=f"http {resp.status_code}", duration_ms=timer.elapsed_ms(),
            )
        d = resp.json()
        if d.get("success") is False or d.get("error"):
            err = d.get("error", {})
            info = err.get("info") if isinstance(err, dict) else str(err)
            return CollectorResult(
                source="numverify", category="phone", status="error",
                error=(info or "numverify error"), duration_ms=timer.elapsed_ms(),
            )
        return CollectorResult(
            source="numverify", category="phone",
            status="ok" if d.get("valid") else "no_data",
            data={
                "valid": d.get("valid"),
                "number": d.get("number"),
                "international_format": d.get("international_format"),
                "country_name": d.get("country_name"),
                "location": d.get("location"),
                "carrier": d.get("carrier"),
                "line_type": d.get("line_type"),
            },
            duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="numverify", category="phone", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
