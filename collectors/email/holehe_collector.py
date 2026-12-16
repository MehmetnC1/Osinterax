"""Holehe collector - finds which sites an email address is registered on.

Wraps the `holehe` CLI (https://github.com/megadose/holehe).
"""

import asyncio
import shutil

from collectors.base import CollectorResult, Timer
from config import settings
_LEGEND_MARKERS = ("Email used", "websites checked", "Twitter :", "Github :", "For BTC")


async def collect(email: str) -> CollectorResult:
    timer = Timer()
    binary = shutil.which("holehe")
    if not binary:
        return CollectorResult(
            source="holehe",
            category="email",
            status="skipped",
            error="holehe CLI not installed (pip install holehe)",
            duration_ms=timer.elapsed_ms(),
        )

    proxy = settings.pick_proxy() if settings.has_proxy() else ""

    cmd = [
        binary, email,
        "--no-color", "--no-clear", "-NP",
        "-T", str(settings.holehe_timeout),
    ]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=settings.proxy_env(proxy),
        )
        out, _err = await asyncio.wait_for(
            proc.communicate(), timeout=settings.holehe_timeout + 40
        )
    except asyncio.TimeoutError:
        return CollectorResult(
            source="holehe", category="email", status="error",
            error="holehe timed out", duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="holehe", category="email", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )

    used, rate_limited, not_found = [], 0, 0
    for line in out.decode(errors="replace").splitlines():
        line = line.strip()
        if line.startswith("[+]"):
            if any(m in line for m in _LEGEND_MARKERS):
                continue
            site = line[3:].strip()
            if site:
                used.append(site)
        elif line.startswith("[x]"):
            rate_limited += 1
        elif line.startswith("[-]"):
            not_found += 1

    return CollectorResult(
        source="holehe",
        category="email",
        status="ok" if used else "no_data",
        data={
            "registered_on": used,
            "count": len(used),
            "rate_limited": rate_limited,
            "not_found": not_found,
        },
        duration_ms=timer.elapsed_ms(),
    )
