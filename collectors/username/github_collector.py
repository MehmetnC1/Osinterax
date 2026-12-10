"""GitHub collector - enrich a username with its GitHub profile."""

from typing import Optional

import httpx

from collectors.base import CollectorResult, Timer
from config import settings

_API = "https://api.github.com/users/{username}"


async def collect(username: str, client: Optional[httpx.AsyncClient] = None) -> CollectorResult:
    timer = Timer()
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "Osinterax/0.1"}
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"

    owns_client = client is None
    client = client or httpx.AsyncClient()
    try:
        resp = await client.get(
            _API.format(username=username), headers=headers, timeout=settings.request_timeout
        )
        if resp.status_code == 200:
            d = resp.json()
            return CollectorResult(
                source="github", category="username", status="ok",
                data={
                    "login": d.get("login"),
                    "name": d.get("name"),
                    "company": d.get("company"),
                    "blog": d.get("blog"),
                    "location": d.get("location"),
                    "bio": d.get("bio"),
                    "twitter_username": d.get("twitter_username"),
                    "public_repos": d.get("public_repos"),
                    "followers": d.get("followers"),
                    "following": d.get("following"),
                    "created_at": d.get("created_at"),
                    "profile_url": d.get("html_url"),
                },
                duration_ms=timer.elapsed_ms(),
            )
        if resp.status_code == 404:
            return CollectorResult(
                source="github", category="username", status="no_data",
                data={"message": "username not found on GitHub"},
                duration_ms=timer.elapsed_ms(),
            )
        return CollectorResult(
            source="github", category="username", status="error",
            error=f"http {resp.status_code}", duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="github", category="username", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if owns_client:
            await client.aclose()
