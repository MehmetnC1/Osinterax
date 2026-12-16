"""SerpAPI collector - Google search / dorking for a person identifier."""

from typing import Optional

import httpx

from collectors.base import CollectorResult, Timer
from config import settings

_API = "https://serpapi.com/search.json"


def _build_query(identifier: str, identifier_type: str) -> str:
    if identifier_type == "domain":
        return f"site:{identifier}"
    if identifier_type in ("email", "phone", "name"):
        return f'"{identifier}"'
    # Usernames are usually single tokens; quoting them yields zero results.
    return identifier


async def collect(
    identifier: str,
    identifier_type: str,
    client: Optional[httpx.AsyncClient] = None,
) -> CollectorResult:
    timer = Timer()
    if not settings.has_serpapi():
        return CollectorResult(
            source="serpapi", category="search", status="skipped",
            error="SERPAPI_KEY not set", duration_ms=timer.elapsed_ms(),
        )

    params = {
        "engine": "google",
        "q": _build_query(identifier, identifier_type),
        "num": 10,
        "api_key": settings.serpapi_key,
    }
    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        resp = await client.get(_API, params=params, timeout=settings.request_timeout + 10)
        if resp.status_code != 200:
            return CollectorResult(
                source="serpapi", category="search", status="error",
                error=f"http {resp.status_code}", duration_ms=timer.elapsed_ms(),
            )
        d = resp.json()
        if d.get("error"):
            return CollectorResult(
                source="serpapi", category="search", status="error",
                error=str(d["error"]), duration_ms=timer.elapsed_ms(),
            )
        results = []
        for item in d.get("organic_results", [])[:10]:
            results.append({
                "title": item.get("title"),
                "link": item.get("link"),
                "snippet": item.get("snippet"),
            })
        return CollectorResult(
            source="serpapi", category="search",
            status="ok" if results else "no_data",
            data={"query": params["q"], "results": results, "count": len(results)},
            duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="serpapi", category="search", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
