"""GHunt collector (optional) - Google account info from an email.

GHunt v2 requires authenticated Google cookies (`ghunt login`). It stays
disabled unless ENABLE_GHUNT=true and the `ghunt` binary is available.
JSON export uses: ghunt email <email> --json <file>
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
            error="ghunt CLI not installed (pipx install ghunt)",
            duration_ms=timer.elapsed_ms(),
        )

    proxy = settings.pick_proxy() if settings.has_proxy() else ""
    tmpdir = tempfile.mkdtemp(prefix="ghunt_")
    outfile = os.path.join(tmpdir, "ghunt.json")
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "email", email, "--json", outfile,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=settings.proxy_env(proxy),
        )
        out, err = await asyncio.wait_for(
            proc.communicate(), timeout=settings.request_timeout + 60
        )
        if not os.path.exists(outfile) or os.path.getsize(outfile) == 0:
            detail = (err or out).decode(errors="replace").strip()[-200:]
            return CollectorResult(
                source="ghunt", category="email", status="error",
                error=f"ghunt produced no output (logged in?): {detail}",
                duration_ms=timer.elapsed_ms(),
            )
        with open(outfile, encoding="utf-8") as fh:
            data = json.load(fh)
        return CollectorResult(
            source="ghunt", category="email",
            status="ok" if data else "no_data",
            data=data, duration_ms=timer.elapsed_ms(),
        )
    except json.JSONDecodeError as exc:
        return CollectorResult(
            source="ghunt", category="email", status="error",
            error=f"invalid ghunt JSON: {exc}", duration_ms=timer.elapsed_ms(),
        )
    except asyncio.TimeoutError:
        return CollectorResult(
            source="ghunt", category="email", status="error",
            error="ghunt timed out", duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="ghunt", category="email", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
