"""A tiny JSON file cache, so repeat scans don't re-hit the public APIs."""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

DAY = 86_400


def max_age(offline: bool, online: float = DAY) -> float:
    """How old an entry may be: offline there is nothing newer, so any age will do."""
    return float("inf") if offline else online


def cache_dir() -> Path:
    base = os.environ.get("WEBSCAN_CACHE_DIR")
    path = Path(base) if base else Path.home() / ".cache" / "webscan-light"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _path_for(namespace: str, key: str) -> Path:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
    directory = cache_dir() / namespace
    directory.mkdir(parents=True, exist_ok=True)
    return directory / f"{digest}.json"


def get(namespace: str, key: str, max_age: float = DAY) -> Any | None:
    # A broken cache (unwritable directory, damaged file) is only ever a miss.
    try:
        payload = json.loads(_path_for(namespace, key).read_text(encoding="utf-8"))
        if time.time() - payload["_cached_at"] > max_age:
            return None
        return payload["value"]
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):  # RuntimeError: no home directory
        return None


def put(namespace: str, key: str, value: Any) -> None:
    try:
        _path_for(namespace, key).write_text(json.dumps({"_cached_at": time.time(), "value": value}),
                                             encoding="utf-8")
    except (OSError, RuntimeError):
        pass  # a broken cache must never break a scan
