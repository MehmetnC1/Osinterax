"""gophoner collector - phone registration across common services.

Uses the all-modules JSON mode. gophoner's global flags only expose --no-log,
so proxy support is provided through standard HTTP(S)_PROXY environment vars.

Install: scripts/gophoner_install.sh
License: PolyForm Internal Use 1.0.0 (see upstream LICENSE)
Repo: https://github.com/M4elstr0m/gophoner
"""

import asyncio
import json
import os
import shutil
from pathlib import Path
from typing import Optional

from collectors.base import CollectorResult, Timer
from config import settings

_INSTALL_PATH = Path.home() / ".local" / "share" / "osinterax-tools" / "gophoner" / "gophoner"


def _find_binary() -> Optional[str]:
    candidates = [
        settings.gophoner_path.strip(),
        shutil.which("gophoner") or "",
        str(_INSTALL_PATH),
    ]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _clean_phone(identifier: str) -> str:
    cleaned = "".join(ch for ch in identifier if ch.isdigit() or ch == "+")
    if not cleaned.startswith("+"):
        cleaned = "+" + cleaned
    return cleaned


def _parse_results(payload: dict) -> tuple[list, list]:
    hits = []
    errors = []
    for item in payload.get("results") or []:
        if not isinstance(item, dict):
            continue
        indicator = str(item.get("indicator") or "").strip().upper()
        module = item.get("module") or ""
        if indicator == "REGISTERED":
            hits.append({"site": module, "url": "", "module": module})
        elif indicator == "ERROR":
            errors.append({"module": module, "error": item.get("error") or "unknown error"})
    return hits, errors


async def collect(
    identifier: str,
    identifier_type: str,
    client=None,
) -> CollectorResult:
    del client  # subprocess based
    timer = Timer()
    if identifier_type != "phone":
        return CollectorResult(
            source="gophoner", category="phone", status="skipped",
            error="gophoner supports phone only", duration_ms=timer.elapsed_ms(),
        )
    if "gophoner" not in settings.phone_reg_engine_list():
        return CollectorResult(
            source="gophoner", category="phone", status="skipped",
            error="not in PHONE_REG_ENGINES", duration_ms=timer.elapsed_ms(),
        )
    binary = _find_binary()
    if not binary:
        return CollectorResult(
            source="gophoner", category="phone", status="skipped",
            error="gophoner not installed (scripts/gophoner_install.sh)",
            duration_ms=timer.elapsed_ms(),
        )

    cmd = [
        binary, "check",
        "-t", _clean_phone(identifier),
        "-A", "--json", "--no-log", "--no-update",
    ]
    env = os.environ.copy()
    proxy = settings.pick_proxy()
    if proxy:
        env.update(settings.proxy_env(proxy))

    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        try:
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=settings.gophoner_timeout,
            )
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return CollectorResult(
                source="gophoner", category="phone", status="error",
                error=f"timeout after {settings.gophoner_timeout}s",
                duration_ms=timer.elapsed_ms(),
            )

        raw = stdout.decode("utf-8", "replace").strip()
        err_text = stderr.decode("utf-8", "replace").strip()
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return CollectorResult(
                source="gophoner", category="phone", status="error",
                error=(err_text or raw or f"exit {proc.returncode}")[-500:],
                duration_ms=timer.elapsed_ms(),
            )

        hits, errors = _parse_results(payload)
        data = {
            "provider": "gophoner",
            "count": len(hits),
            "registered_on": hits[:50],
            "errors": errors[:20],
            "truncated": len(hits) > 50,
        }
        if hits:
            status = "ok"
            error = None
        elif errors:
            status = "error"
            error = f"{len(errors)} module error(s)"
        else:
            status = "no_data"
            error = None
        return CollectorResult(
            source="gophoner", category="phone", status=status,
            data=data, error=error, duration_ms=timer.elapsed_ms(),
        )
    except Exception as exc:  # noqa: BLE001
        return CollectorResult(
            source="gophoner", category="phone", status="error",
            error=str(exc), duration_ms=timer.elapsed_ms(),
        )
    finally:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
                await proc.communicate()
            except Exception:  # noqa: BLE001
                pass
