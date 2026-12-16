"""SearXNG collector - self-hosted meta search (Google/Bing/DDG behind one API).

Enable JSON output in SearXNG (search.formats includes `json`) and set
SEARXNG_URL, e.g. http://127.0.0.1:8080.
"""

from typing import Optional

import httpx

from collectors.base import CollectorResult, Timer
from config import settings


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
    if not settings.has_searxng():
        return CollectorResult(
            source="searxng", category="search", status="skipped",
            error="SEARXNG_URL not set", duration_ms=timer.elapsed_ms(),
        )

    query = _build_query(identifier, identifier_type)
    params = {
        "q": query,
        "format": "json",
        "language": "tr",
        "safesearch": 0,
        "categories": "general",
        "pageno": 1,
    }
    headers = {"Accept": "application/json", "User-Agent": "Osinterax/0.1"}
    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        resp = await client.get(
            f"{settings.searxng_url}/search", params=params, headers=headers,
            timeout=settings.request_timeout + 5,
        )
        if resp.status_code == 403:
            return CollectorResult(
                source="searxng", category="search", status="error",
                error="SearXNG JSON disabled (add 'json' to search.formats in settings.yml)",
                duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code == 429:
            return CollectorResult(
                source="searxng", category="search", status="error",
                error="searxng rate limited (429)", duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code != 200:
            return CollectorResult(
                source="searxng", category="search", status="error",
                error=f"http {resp.status_code}", duration_ms=timer.elapsed_ms(),
            )

        d = resp.json()
        results = []
        for item in (d.get("results") or [])[:10]:
            results.append({
                "title": item.get("title"),
                "link": item.get("url"),
                "snippet": item.get("content"),
                "engine": item.get("engine"),
            })
        unresponsive = d.get("unresponsive_engines") or []
        if not results and unresponsive:
            names = []
            for item in unresponsive[:5]:
                names.append(str(item[0]) if isinstance(item, (list, tuple)) and item else str(item))
            return CollectorResult(
                source="searxng", category="search", status="error",
                error=f"searxng engines unresponsive: {', '.join(names)}",
                data={"query": query, "unresponsive_engines": unresponsive, "count": 0},
                duration_ms=timer.elapsed_ms(),
            )
        return CollectorResult(
            source="searxng", category="search",
            status="ok" if results else "no_data",
            data={
                "query": query, "results": results, "count": len(results),
                "unresponsive_engines": unresponsive,
            },
            duration_ms=timer.elapsed_ms(),
        )
    except (httpx.ConnectError, httpx.ConnectTimeout) as exc:
        return CollectorResult(
            source="searxng", category="search", status="skipped",
            error=f"SearXNG unreachable at {settings.searxng_url} ({exc})",
            duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="searxng", category="search", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
