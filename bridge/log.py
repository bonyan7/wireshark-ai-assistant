"""Append-only, secret-free job logging."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Optional

from .redact import redact_text, truncate_text

MAX_LOG_BYTES = 2 * 1024 * 1024


def _safe(value: Any, limit: int = 1500) -> str:
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
    return truncate_text(redact_text(text, True), limit)


def log_event(job_dir: Optional[Path], event: str, level: str = "info", **fields: Any) -> None:
    if job_dir is None:
        return
    try:
        path = job_dir / "bridge.log"
        if path.is_file() and path.stat().st_size > MAX_LOG_BYTES:
            path.write_text("", encoding="utf-8")
        record = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime()),
            "level": level,
            "event": event,
        }
        for key, value in fields.items():
            if value is not None:
                record[key] = _safe(value)
        line = json.dumps(record, ensure_ascii=False) + "\n"
        with path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(line)
    except OSError:
        # Logging must never break the assistant.
        pass


def tail_log(job_dir: Optional[Path], lines: int = 60) -> str:
    if job_dir is None:
        return ""
    path = job_dir / "bridge.log"
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(content.splitlines()[-max(1, lines) :])
