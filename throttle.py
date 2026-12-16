"""Per-source request pacing with jitter.

Collectors run concurrently, so pacing is keyed per source: repeated scans of
the same kind (e.g. narrowing a name, scanning several emails) get spaced out
instead of firing bursts. Jitter avoids a fixed, detectable rhythm.
"""

import asyncio
import random
import time
from typing import Dict

from config import settings

_last_run: Dict[str, float] = {}


async def pace(source: str) -> None:
    delay = settings.request_delay
    if delay <= 0:
        return
    jitter = random.uniform(0, settings.delay_jitter) if settings.delay_jitter > 0 else 0.0
    elapsed = time.monotonic() - _last_run.get(source, 0.0)
    wait = (delay + jitter) - elapsed
    if wait > 0:
        await asyncio.sleep(wait)
    _last_run[source] = time.monotonic()


def reset() -> None:
    _last_run.clear()
