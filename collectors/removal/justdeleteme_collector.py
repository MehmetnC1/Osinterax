"""JustDeleteMe collector - maps found services to account-deletion links.

Data source: https://github.com/jdm-contrib/jdm  (_data/sites.json)
The dataset is fetched once and cached in-process.
"""

from typing import Optional

import httpx

from collectors.base import CollectorResult, Timer

_DATASET_URL = (
    "https://raw.githubusercontent.com/jdm-contrib/jdm/master/_data/sites.json"
)
_cache: Optional[list] = None


async def _get_dataset(client: httpx.AsyncClient) -> list:
    global _cache
    if _cache is not None:
        return _cache
    resp = await client.get(_DATASET_URL, timeout=30.0, follow_redirects=True)
    resp.raise_for_status()
    _cache = resp.json()
    return _cache


def _match(service: str, dataset: list) -> list:
    target = service.strip().lower()
    if not target:
        return []
    matches = []
    for entry in dataset:
        name = (entry.get("name") or "").strip().lower()
        if not name:
            continue
        if name == target or name in target or target in name:
            matches.append({
                "service": entry.get("name"),
                "delete_url": entry.get("url"),
                "difficulty": entry.get("difficulty"),
                "notes": entry.get("notes"),
            })
    return matches[:3]


async def collect(
    found_services: list,
    client: Optional[httpx.AsyncClient] = None,
) -> CollectorResult:
    timer = Timer()
    if not found_services:
        return CollectorResult(
            source="justdeleteme", category="removal", status="no_data",
            data={"removal": []}, duration_ms=timer.elapsed_ms(),
        )

    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        dataset = await _get_dataset(client)
        removal = []
        seen = set()
        for svc in found_services:
            for m in _match(svc, dataset):
                key = m.get("delete_url")
                if key and key not in seen:
                    seen.add(key)
                    removal.append(m)
        return CollectorResult(
            source="justdeleteme", category="removal",
            status="ok" if removal else "no_data",
            data={"removal": removal, "count": len(removal)},
            duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="justdeleteme", category="removal", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
