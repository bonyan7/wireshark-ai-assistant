"""Remember which API key worked last so later requests start with it.

Only the index and the key count are stored; key values never appear in this
file.  A missing or unreadable state file simply means "start with the first
key", which is always safe.
"""

from __future__ import annotations

import json
from pathlib import Path

from .config import KEY_STATE_FILE
from .protocol import write_json_atomic


def load_active_index(config_dir: Path, key_count: int) -> int:
    """Return a valid starting index for the current key list."""
    if key_count <= 0:
        return 0

    path = config_dir / KEY_STATE_FILE
    try:
        raw = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return 0

    value = raw.get("active_index") if isinstance(raw, dict) else raw
    try:
        index = int(value)
    except (TypeError, ValueError):
        return 0
    return index if 0 <= index < key_count else 0


def save_active_index(config_dir: Path, index: int, key_count: int) -> bool:
    """Persist the working key index, returning False if it cannot be saved.

    Failure to save this hint must never fail a user request, so errors are
    reported only through the boolean result.
    """
    if key_count <= 0:
        return False
    try:
        safe_index = max(0, min(int(index), key_count - 1))
    except (TypeError, ValueError):
        safe_index = 0

    try:
        write_json_atomic(
            config_dir / KEY_STATE_FILE,
            {
                "version": 1,
                "active_index": safe_index,
                "key_count": key_count,
            },
        )
    except OSError:
        return False
    return True
