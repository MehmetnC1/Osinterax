"""GHunt collector (optional) - Google account info from an email.

GHunt requires authenticated Google cookies (`ghunt login`). It is disabled
unless ENABLE_GHUNT=true and the `ghunt` binary is available.
"""

import asyncio
import json
import os
import shutil
import tempfile

from collectors.base import CollectorResult, Timer
from config import settings


async def collect(email: str) -> CollectorResult:
    timer = Timer()
    if not settings.enable_ghunt:
        return CollectorResult(
            source="ghunt", category="email", status="skipped",
            error="ENABLE_GHUNT=false (requires Google cookies via 'ghunt login')",
            duration_ms=timer.elapsed_ms(),
        )

    binary = shutil.which("ghunt")
    if not binary:
        return CollectorResult(
            source="ghunt", category="email", status="skipped",
            error="ghunt CLI not installed", duration_ms=timer.elapsed_ms(),
        )

    tmpdir = tempfile.mkdtemp(prefix="ghunt_")
    outfile = os.path.join(tmpdir, "ghunt.json")
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "email", email, "-o", "json", "-f", outfile,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
        )
        await asyncio.wait_for(proc.communicate(), timeout=settings.request_timeout + 30)
        if not os.path.exists(outfile):
            return CollectorResult(
                source="ghunt", category="email", status="error",
                error="ghunt produced no output (not logged in?)", duration_ms=timer.elapsed_ms(),
            )
        data = json.loads(open(outfile, encoding="utf-8").read())
        return CollectorResult(
            source="ghunt", category="email", status="ok",
            data=data, duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="ghunt", category="email", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        try:
            shutil.rmtree(tmpdir, ignore_errors=True)
        except Exception:  # noqa: BLE001
            pass
