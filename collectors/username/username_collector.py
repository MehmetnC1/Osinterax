"""Username mapping collection module - checks where a username appears across sites."""

import httpx
from typing import Dict, Any, List
import asyncio

USERNAME_SITES = {
    "github": "https://github.com/{username}",
    "twitter": "https://twitter.com/{username}",
    "gitlab": "https://gitlab.com/{username}",
    "stackoverflow": "https://stackoverflow.com/users/{username}",
    "reddit": "https://www.reddit.com/user/{username}",
    "medium": "https://medium.com/@{username}",
    "deviantart": "https://{username}.deviantart.com",
    "lastfm": "https://last.fm/user/{username}",
    "soundcloud": "https://soundcloud.com/{username}",
    "twitch": "https://twitch.tv/{username}",
}

USERNAME_API_ENDPOINTS = {
    "namechk": "https://api.namechk.com/v4/{username}",
    "knowem": "https://knowem.com/{username}",
}


async def check_username_profile(username: str, site: str, client: httpx.AsyncClient) -> Dict[str, Any]:
    """Check if a username exists on a specific site."""
    url_pattern = USERNAME_SITES.get(site)
    if not url_pattern:
        return {"site": site, "status": "unknown", "found": False, "url": None}

    url = url_pattern.format(username=username)
    try:
        response = await client.get(url, timeout=10.0, follow_redirects=True)
        # Consider "found" if we get a 200 OK page (not custom 404)
        found = response.status_code == 200
        return {"site": site, "status": "found" if found else "not_found", "found": found, "url": url}
    except Exception as e:
        return {"site": site, "status": f"error_{str(e)}", "found": False, "url": url}


async def check_all_usernames(username: str) -> Dict[str, Any]:
    """Check username across all configured sites."""
    async with httpx.AsyncClient() as client:
        results = []
        for site in USERNAME_SITES:
            result = await check_username_profile(username, site, client)
            results.append(result)

        # Also check API-based services
        api_results = []
        for api_name, api_url in USERNAME_API_ENDPOINTS.items():
            try:
                resp = await client.get(api_url.format(username=username), timeout=10.0)
                api_results.append({"service": api_name, "status": "found" if resp.status_code == 200 else "not_found"})
            except Exception:
                api_results.append({"service": api_name, "status": "error"})

        return {
            "username": username,
            "profiles": results,
        "api_checks": api_results,
            "total_sites_checked": len(USERNAME_SITES) + len(USERNAME_API_ENDPOINTS)
        }