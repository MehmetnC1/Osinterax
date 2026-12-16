"""Shared collector primitives."""

import time
from dataclasses import dataclass, field, asdict
from typing import Any, Optional


@dataclass
class CollectorResult:
    """Uniform result returned by every collector.

    status:
        ok       -> data collected successfully
        no_data  -> ran fine but nothing found
        skipped  -> not configured (missing key/binary) or disabled
        error    -> collector failed; error message attached
    """

    source: str
    category: str  # email | username | phone | search | removal
    status: str
    data: Any = None
    error: Optional[str] = None
    duration_ms: int = 0
    cached: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


class Timer:
    """Context manager measuring elapsed milliseconds."""

    def __init__(self) -> None:
        self.start = time.perf_counter()

    def elapsed_ms(self) -> int:
        return int((time.perf_counter() - self.start) * 1000)
