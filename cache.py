"""Tiny SQLite cache for collector results.

Caching repeated identifiers avoids re-hitting scrapers/APIs within a TTL,
which is the cheapest way to dodge rate limits. Only successful (ok) and
genuine no_data results are cached; errors and rate-limited responses are not.
"""

import json
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

from config import settings

_DEFAULT_PATH = Path(__file__).parent / ".cache" / "osinterax.sqlite"


def _db_path() -> Path:
    raw = (settings.cache_path or "").strip()
    path = Path(raw) if raw else _DEFAULT_PATH
    if not path.is_absolute():
        path = Path(__file__).parent / path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def _connection() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(_db_path(), timeout=5)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS cache ("
            "key TEXT PRIMARY KEY, payload TEXT NOT NULL, created_at REAL NOT NULL)"
        )
        yield conn
        conn.commit()
    finally:
        conn.close()


def make_key(source: str, category: str, identifier: str, scope: str = "") -> str:
    key = f"{source}:{category}:{identifier.strip().lower()}"
    return f"{key}:{scope.strip().lower()}" if scope else key


def get(key: str, ttl: int) -> Optional[dict]:
    if not settings.cache_enabled:
        return None
    try:
        with _connection() as conn:
            row = conn.execute(
                "SELECT payload, created_at FROM cache WHERE key = ?", (key,)
            ).fetchone()
    except sqlite3.Error:
        return None
    if not row:
        return None
    payload, created_at = row
    if ttl and (time.time() - created_at) > ttl:
        return None
    try:
        return json.loads(payload)
    except (TypeError, ValueError):
        return None


def put(key: str, payload: dict) -> None:
    if not settings.cache_enabled:
        return
    try:
        blob = json.dumps(payload, ensure_ascii=False, default=str)
        with _connection() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO cache(key, payload, created_at) VALUES (?, ?, ?)",
                (key, blob, time.time()),
            )
    except (sqlite3.Error, TypeError, ValueError):
        pass


def purge(ttl: int) -> int:
    """Drop rows older than ttl; returns number of removed rows."""
    if not ttl:
        return 0
    cutoff = time.time() - ttl
    try:
        with _connection() as conn:
            cur = conn.execute("DELETE FROM cache WHERE created_at < ?", (cutoff,))
            return cur.rowcount
    except sqlite3.Error:
        return 0


def stats() -> dict[str, Any]:
    try:
        with _connection() as conn:
            total = conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
            newest = conn.execute("SELECT MAX(created_at) FROM cache").fetchone()[0]
    except sqlite3.Error:
        return {"entries": 0, "newest": None, "path": str(_db_path())}
    return {"entries": total, "newest": newest, "path": str(_db_path())}
