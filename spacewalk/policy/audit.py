"""Append-only redacted JSONL audit log for Spacewalk."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from spacewalk.policy.redaction import Redactor


class AuditLogger:
    """Thread-safe append-only JSONL audit logger with mandatory pre-log redaction."""

    def __init__(self, path: Path, redactor: Redactor | None = None) -> None:
        self.path = Path(path)
        self.redactor = redactor or Redactor()
        self._lock = threading.Lock()

    def log(self, event_type: str, **fields: Any) -> dict[str, Any]:
        """Redact all fields and append one JSON line to the audit log."""
        safe_fields, redacted_categories = self.redactor.redact_value(fields)
        record: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            **safe_fields,
        }
        if redacted_categories:
            record["redacted_categories"] = redacted_categories

        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        return record

    def read_entries(self) -> list[dict[str, Any]]:
        """Read all logged entries from disk."""
        if not self.path.exists():
            return []
        with self._lock:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines if line.strip()]
