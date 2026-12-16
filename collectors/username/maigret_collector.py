"""Maigret collector - username presence across hundreds of sites.

Wraps the `maigret` CLI (https://github.com/soxoj/maigret) and parses its
simple JSON report. Only accounts with status "Claimed" are treated as found.
"""

import asyncio
import glob
import json
import os
import shutil
import tempfile

from collectors.base import CollectorResult, Timer
from config import settings


async def collect(username: str) -> CollectorResult:
    timer = Timer()
    binary = shutil.which("maigret")
    if not binary:
        return CollectorResult(
            source="maigret", category="username", status="skipped",
            error="maigret CLI not installed (pip install maigret)",
            duration_ms=timer.elapsed_ms(),
        )

    proxy = settings.pick_proxy() if settings.has_proxy() else ""

    tmpdir = tempfile.mkdtemp(prefix="maigret_")
    cmd = [
        binary, username,
        "--top-sites", str(settings.maigret_top_sites),
        "--timeout", str(settings.maigret_timeout),
        "-n", str(settings.maigret_max_connections),
        "--no-color", "--no-progressbar",
        "-J", "simple", "-fo", tmpdir,
    ]
    if proxy:
        cmd += ["--proxy", proxy]
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=settings.proxy_env(proxy),
        )
        # maigret can be slow: generous cap.
        await asyncio.wait_for(
            proc.communicate(),
            timeout=(settings.maigret_timeout * max(settings.maigret_top_sites, 1)) + 60,
        )
    except asyncio.TimeoutError:
        return CollectorResult(
            source="maigret", category="username", status="error",
            error="maigret timed out", duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="maigret", category="username", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )

    files = glob.glob(os.path.join(tmpdir, "report_*_simple.json"))
    accounts = []
    try:
        if files:
            with open(files[0], encoding="utf-8") as fh:
                raw = json.load(fh)
            for site_name, entry in raw.items():
                status = (entry.get("status") or {}).get("status")
                if status != "Claimed":
                    continue
                ids = (entry.get("status") or {}).get("ids", {})
                accounts.append({
                    "site": site_name,
                    "url": entry.get("url_user") or ids.get("url"),
                    "fullname": ids.get("fullname"),
                    "location": ids.get("location"),
                })
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    return CollectorResult(
        source="maigret",
        category="username",
        status="ok" if accounts else "no_data",
        data={"accounts": accounts, "count": len(accounts),
              "sites_scanned": settings.maigret_top_sites},
        duration_ms=timer.elapsed_ms(),
    )
