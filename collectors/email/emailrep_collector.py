"""EmailRep.io collector - email reputation / risk signals."""

from typing import Optional

import httpx

from collectors.base import CollectorResult, Timer
from config import settings

_API = "https://emailrep.io/{email}"


async def collect(email: str, client: Optional[httpx.AsyncClient] = None) -> CollectorResult:
    timer = Timer()
    if not settings.has_emailrep():
        return CollectorResult(
            source="emailrep", category="email", status="skipped",
            error="EMAILREP_API_KEY not set", duration_ms=timer.elapsed_ms(),
        )

    headers = {"Key": settings.emailrep_key, "User-Agent": "Osinterax/0.1"}
    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        resp = await client.get(
            _API.format(email=email), headers=headers, timeout=settings.request_timeout
        )
        if resp.status_code == 200:
            d = resp.json()
            return CollectorResult(
                source="emailrep", category="email", status="ok",
                data={
                    "reputation": d.get("reputation"),
                    "suspicious": d.get("suspicious"),
                    "references": d.get("references"),
                    "details": d.get("details", {}),
                    "profiles": d.get("details", {}).get("profiles", []),
                },
                duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code == 404:
            return CollectorResult(
                source="emailrep", category="email", status="no_data",
                data={"message": "email not seen in EmailRep"}, duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code in (401, 403):
            return CollectorResult(
                source="emailrep", category="email", status="error",
                error="invalid EMAILREP_API_KEY", duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code == 429:
            return CollectorResult(
                source="emailrep", category="email", status="error",
                error="emailrep rate limited (429)", duration_ms=timer.elapsed_ms(),
            )
        return CollectorResult(
            source="emailrep", category="email", status="error",
            error=f"http {resp.status_code}", duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="emailrep", category="email", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
