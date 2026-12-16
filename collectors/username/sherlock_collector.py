"""Sherlock collector - username presence across social networks.

Wraps the `sherlock` CLI (https://github.com/sherlock-project/sherlock).
By default only a curated set of high-value sites is checked (SHERLOCK_SITES);
set SHERLOCK_ALL_SITES=true for the full 400+ list. Results are parsed from
Sherlock's `[+] Site: URL` stdout lines.
"""

import asyncio
import re
import shutil
import tempfile

from collectors.base import CollectorResult, Timer
from config import settings

_FOUND_RE = re.compile(r"^\[\+\]\s*(.+?):\s*(https?://\S+)\s*$", re.MULTILINE)


def _site_list() -> list[str]:
    return [s.strip() for s in settings.sherlock_sites.split(",") if s.strip()]


async def collect(username: str) -> CollectorResult:
    timer = Timer()
    binary = shutil.which("sherlock")
    if not binary:
        return CollectorResult(
            source="sherlock", category="username", status="skipped",
            error="sherlock CLI not installed (pipx install sherlock-project)",
            duration_ms=timer.elapsed_ms(),
        )

    sites = [] if settings.sherlock_all_sites else _site_list()
    cmd = [
        binary, username,
        "--timeout", str(settings.sherlock_timeout),
        "--no-color", "--print-found", "--local",
    ]
    if sites:
        for site in sites:
            cmd += ["--site", site]
    proxy = settings.pick_proxy() if settings.has_proxy() else ""
    if proxy:
        cmd += ["--proxy", proxy]

    tmpdir = tempfile.mkdtemp(prefix="sherlock_")
    cmd += ["--folderoutput", tmpdir]
    scanned = len(sites) if sites else 481
    overall = min(600, settings.sherlock_timeout * max(scanned, 8) + 45)

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=tmpdir,
            env=settings.proxy_env(proxy),
        )
        out, err = await asyncio.wait_for(proc.communicate(), timeout=overall)
    except asyncio.TimeoutError:
        shutil.rmtree(tmpdir, ignore_errors=True)
        return CollectorResult(
            source="sherlock", category="username", status="error",
            error="sherlock timed out", duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        shutil.rmtree(tmpdir, ignore_errors=True)
        return CollectorResult(
            source="sherlock", category="username", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )

    shutil.rmtree(tmpdir, ignore_errors=True)
    text = out.decode(errors="replace")
    errtext = err.decode(errors="replace")
    accounts = []
    seen = set()
    for match in _FOUND_RE.finditer(text):
        site = match.group(1).strip()
        url = match.group(2).strip()
        if url in seen:
            continue
        seen.add(url)
        accounts.append({"site": site, "url": url})

    if not accounts and (proc.returncode != 0 or "ERROR:" in text):
        detail = (text or errtext).strip()[-200:]
        return CollectorResult(
            source="sherlock", category="username", status="error",
            error=detail or f"sherlock exit {proc.returncode}",
            duration_ms=timer.elapsed_ms(),
        )

    return CollectorResult(
        source="sherlock", category="username",
        status="ok" if accounts else "no_data",
        data={
            "accounts": accounts,
            "count": len(accounts),
            "sites_scanned": scanned,
            "all_sites": settings.sherlock_all_sites,
        },
        duration_ms=timer.elapsed_ms(),
    )
