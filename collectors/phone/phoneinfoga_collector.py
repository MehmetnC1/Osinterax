"""PhoneInfoga collector (optional) - phone OSINT scanner.

Wraps the PhoneInfoga Go binary (https://github.com/sundowndev/phoneinfoga).
If the binary is not installed the collector skips gracefully.
"""

import asyncio
import shutil

from collectors.base import CollectorResult, Timer
from config import settings


async def collect(phone: str) -> CollectorResult:
    timer = Timer()
    binary = shutil.which("phoneinfoga")
    if not binary:
        return CollectorResult(
            source="phoneinfoga", category="phone", status="skipped",
            error="phoneinfoga binary not installed (Go tool, see GitHub releases)",
            duration_ms=timer.elapsed_ms(),
        )

    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "scan", "-n", phone,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out, _err = await asyncio.wait_for(
            proc.communicate(), timeout=settings.request_timeout + 45
        )
    except asyncio.TimeoutError:
        return CollectorResult(
            source="phoneinfoga", category="phone", status="error",
            error="phoneinfoga timed out", duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="phoneinfoga", category="phone", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )

    text = out.decode(errors="replace").strip()
    return CollectorResult(
        source="phoneinfoga", category="phone",
        status="ok" if text else "no_data",
        data={"raw_output": text[:4000]},
        duration_ms=timer.elapsed_ms(),
    )
