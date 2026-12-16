"""Gravatar collector - public profile linked to an email (MD5 hash)."""

import hashlib
from typing import Optional

import httpx

from collectors.base import CollectorResult, Timer
from config import settings

_API = "https://gravatar.com/{hash}.json"


async def collect(email: str, client: Optional[httpx.AsyncClient] = None) -> CollectorResult:
    timer = Timer()
    email = email.strip().lower()
    if "@" not in email:
        return CollectorResult(
            source="gravatar", category="email", status="no_data",
            error="not an email", duration_ms=timer.elapsed_ms(),
        )

    digest = hashlib.md5(email.encode("utf-8")).hexdigest()
    headers = {"Accept": "application/json", "User-Agent": "Osinterax/0.1"}
    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        resp = await client.get(
            _API.format(hash=digest), headers=headers, timeout=settings.request_timeout
        )
        if resp.status_code == 404:
            return CollectorResult(
                source="gravatar", category="email", status="no_data",
                data={"message": "no Gravatar profile for this email"},
                duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code == 429:
            return CollectorResult(
                source="gravatar", category="email", status="error",
                error="gravatar rate limited (429)", duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code != 200:
            return CollectorResult(
                source="gravatar", category="email", status="error",
                error=f"http {resp.status_code}", duration_ms=timer.elapsed_ms(),
            )

        d = resp.json()
        entries = d.get("entry") or []
        if not entries:
            return CollectorResult(
                source="gravatar", category="email", status="no_data",
                data={"message": "empty gravatar entry"}, duration_ms=timer.elapsed_ms(),
            )
        e = entries[0]
        name = e.get("name") or {}
        accounts = [
            {
                "domain": a.get("domain"),
                "username": a.get("username"),
                "url": a.get("url"),
                "display": a.get("display"),
            }
            for a in (e.get("accounts") or [])
        ]
        return CollectorResult(
            source="gravatar", category="email", status="ok",
            data={
                "display_name": e.get("displayName"),
                "preferred_username": e.get("preferredUsername"),
                "about_me": e.get("aboutMe"),
                "profile_url": e.get("profileUrl"),
                "thumbnail_url": e.get("thumbnailUrl"),
                "name": name.get("formatted") if isinstance(name, dict) else name,
                "location": e.get("currentLocation"),
                "accounts": accounts,
                "account_count": len(accounts),
                "urls": [
                    {"title": u.get("title"), "value": u.get("value")}
                    for u in (e.get("urls") or [])
                ],
            },
            duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="gravatar", category="email", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
