"""PhoneInfoga collector - phone OSINT scanner.

Wraps the PhoneInfoga Go binary (https://github.com/sundowndev/phoneinfoga).
If the binary is not installed the collector skips gracefully. Output is parsed
into local-format fields and per-category Google-dork counts.
"""

import asyncio
import shutil

from collectors.base import CollectorResult, Timer
from config import settings

_FIELD_PREFIXES = {
    "Raw local:": "raw",
    "Local:": "local",
    "E164:": "e164",
    "International:": "international",
    "Country:": "country",
}


def _parse(text: str) -> dict:
    local: dict = {}
    dorks: dict = {}
    scanners: list = []
    current_category = None
    in_dorks = False

    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("Running scan"):
            continue
        if line.startswith("Results for "):
            scanner = line[len("Results for "):].strip()
            scanners.append(scanner)
            in_dorks = scanner == "googlesearch"
            current_category = None
            continue
        if line.endswith(":") and not line.startswith("URL:"):
            current_category = line[:-1].strip()
            if in_dorks:
                dorks.setdefault(current_category, 0)
            continue
        if line.startswith("URL:") and in_dorks and current_category:
            dorks[current_category] += 1
            continue
        for prefix, key in _FIELD_PREFIXES.items():
            if line.startswith(prefix):
                local[key] = line[len(prefix):].strip()
                break

    return {"scanners": scanners, "local": local, "dorks": dorks}


async def collect(phone: str) -> CollectorResult:
    timer = Timer()
    binary = shutil.which("phoneinfoga")
    if not binary:
        return CollectorResult(
            source="phoneinfoga", category="phone", status="skipped",
            error="phoneinfoga binary not installed (see GitHub releases)",
            duration_ms=timer.elapsed_ms(),
        )

    proxy = settings.pick_proxy() if settings.has_proxy() else ""
    try:
        proc = await asyncio.create_subprocess_exec(
            binary, "scan", "-n", phone,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=settings.proxy_env(proxy),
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
    parsed = _parse(text)
    has_data = bool(parsed["local"] or parsed["dorks"])
    return CollectorResult(
        source="phoneinfoga", category="phone",
        status="ok" if has_data else "no_data",
        data={
            "scanners": parsed["scanners"],
            "local": parsed["local"],
            "dorks": parsed["dorks"],
            "dork_total": sum(parsed["dorks"].values()),
            "raw_output": text[:2000],
        },
        duration_ms=timer.elapsed_ms(),
    )
