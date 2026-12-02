"""Breach and data breach collection module using Have I Been Pwned API."""

import httpx
from typing import Dict, Any, List, Optional
import asyncio

BREACH_API_URL = "https://haveibeenpwned.com/api/v3"


async def check_breaches(email: str, client: httpx.AsyncClient) -> Dict[str, Any]:
    """Check if an email has been involved in data breaches."""
    try:
        response = await client.get(
            f"{BREACH_API_URL}/breachedaccount/{email}",
            headers={"User-Agent": "Osinterax-MVP"},
            timeout=15.0
        )
        if response.status_code == 200:
            return {"breaches": response.json(), "status": "verified"}
        elif response.status_code == 404:
            return {"breaches": [], "status": "clean"}
        else:
            return {"breaches": [], "status": f"error_{response.status_code}"}
    except Exception as e:
        return {"breaches": [], "status": f"exception_{str(e)}"}


async def check_pastes(email: str, client: httpx.AsyncClient) -> Dict[str, Any]:
    """Check if an email appears in data pastes."""
    try:
        response = await client.get(
            f"{BREACH_API_URL}/pastes/{email}",
            headers={"User-Agent": "Osinterax-MVP"},
            timeout=15.0
        )
        if response.status_code == 200:
            return {"pastes": response.json(), "status": "verified"}
        return {"pastes": [], "status": "none"}
    except Exception as e:
        return {"pastes": [], "status": f"exception_{str(e)}"}


async def get_breach_summary(email: str) -> Dict[str, Any]:
    """Get breach summary for an email."""
    async with httpx.AsyncClient() as client:
        breach_result = await check_breaches(email, client)
        paste_result = await check_pastes(email, client)
        return {
            "email": email,
            "breaches": breach_result,
            "pastes": paste_result,
            "overall_status": "compromised" if breach_result["status"] == "verified" and breach_result["breaches"] else "clean"
        }