"""user-scanner collector - email registration across 200+ sites.

Primary email-registration engine. Uses the JSON output mode and only reports
sites where the email is actually registered (no --all noise).

Install: pipx install user-scanner
Repo: https://github.com/kaifcodec/user-scanner
"""

import asyncio
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Optional

from collectors.base import CollectorResult, Timer
from config import settings

_BINARY_CANDIDATES = (
    "user-scanner",
    str(Path.home() / ".local" / "bin" / "user-scanner"),
)

_REGISTERED = {"registered", "found", "success", "exists"}


def _find_binary() -> Optional[str]:
    for candidate in _BINARY_CANDIDATES:
        found = shutil.which(candidate) if os.path.sep not in candidate else candidate
        if found and os.path.isfile(found) and os.access(found, os.X_OK):
            return found
    return None


def _proxy_file() -> tuple[Optional[str], Optional[str]]:
    """Return (proxy_file, temp_file_to_cleanup)."""
    if settings.proxy_list_file.strip():
        return settings.proxy_list_file.strip(), None
    if not settings.has_proxy():
        return None, None
    proxy = settings.pick_proxy()
    if not proxy:
        return None, None
    fd, path = tempfile.mkstemp(prefix="osinterax-us-proxy-", suffix=".txt")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(proxy.strip() + "\n")
    return path, path


def _parse_hits(items: list) -> list:
    hits = []
    seen = set()
    for item in items or []:
        if not isinstance(item, dict):
            continue
        status = str(item.get("status") or "").strip().lower()
        if status and status not in _REGISTERED:
            continue
        extra = item.get("extra") or {}
        site = item.get("site_name") or item.get("site") or ""
        url = extra.get("profile") or item.get("url") or ""
        username = extra.get("login") or extra.get("username") or ""
        key = (site.lower(), url, str(username))
        if key in seen:
            continue
        seen.add(key)
        hits.append({
            "site": site,
            "url": url,
            "category": item.get("category"),
            "username": username,
            "matched_by": extra.get("matched_by"),
        })
    return hits


async def collect(
    identifier: str,
    identifier_type: str,
    client=None,
) -> CollectorResult:
    del client  # subprocess based
    timer = Timer()
    if identifier_type != "email":
        return CollectorResult(
            source="user-scanner", category="email", status="skipped",
            error="user-scanner supports email only", duration_ms=timer.elapsed_ms(),
        )
    if "user-scanner" not in settings.email_reg_engine_list():
        return CollectorResult(
            source="user-scanner", category="email", status="skipped",
            error="not in EMAIL_REG_ENGINES", duration_ms=timer.elapsed_ms(),
        )
    binary = _find_binary()
    if not binary:
        return CollectorResult(
            source="user-scanner", category="email", status="skipped",
            error="user-scanner not installed (pipx install user-scanner)",
            duration_ms=timer.elapsed_ms(),
        )

    out_fd, out_path = tempfile.mkstemp(prefix="osinterax-us-", suffix=".json")
    os.close(out_fd)
    proxy_file, proxy_tmp = _proxy_file()
    cmd = [
        binary, "-e", identifier,
        "-f", "json", "-o", out_path,
        "-t", str(max(5, int(settings.request_timeout))),
        "-C", str(settings.user_scanner_concurrency),
        "-d", str(settings.user_scanner_delay),
    ]
    if not settings.user_scanner_nsfw:
        cmd.append("--no-nsfw")
    if proxy_file:
        cmd += ["-P", proxy_file]

    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=settings.user_scanner_timeout,
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return CollectorResult(
                source="user-scanner", category="email", status="error",
                error=f"timeout after {settings.user_scanner_timeout}s",
                duration_ms=timer.elapsed_ms(),
            )

        err_text = stderr.decode("utf-8", "replace").strip()
        raw = ""
        if os.path.exists(out_path):
            with open(out_path, encoding="utf-8") as fh:
                raw = fh.read().strip()

        if not raw:
            lowered = err_text.lower()
            rate_limited = "429" in lowered or "rate limit" in lowered
            return CollectorResult(
                source="user-scanner", category="email", status="error",
                error=err_text[-500:] or f"no JSON output (exit {proc.returncode})",
                data={"rate_limited": rate_limited},
                duration_ms=timer.elapsed_ms(),
            )

        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            return CollectorResult(
                source="user-scanner", category="email", status="error",
                error=f"invalid JSON output: {exc}",
                duration_ms=timer.elapsed_ms(),
            )

        items = payload if isinstance(payload, list) else payload.get("results", [])
        hits = _parse_hits(items)
        return CollectorResult(
            source="user-scanner", category="email",
            status="ok" if hits else "no_data",
            data={
                "provider": "user-scanner",
                "count": len(hits),
                "registered_on": hits[:100],
                "truncated": len(hits) > 100,
                "rate_limited": False,
            },
            duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="user-scanner", category="email", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        for path in (out_path, proxy_tmp):
            if path:
                try:
                    os.unlink(path)
                except OSError:
                    pass
