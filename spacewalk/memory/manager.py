"""Lightweight local 3-tier MemoryManager (Session -> Short-Term -> Long-Term SQLite FTS5)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from spacewalk.policy.redaction import Redactor


MemoryTier = Literal["session", "short_term", "long_term"]


class MemoryEntry(BaseModel):
    """A single structured memory item across session, short-term, or long-term tiers."""

    model_config = ConfigDict(extra="forbid")

    memory_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    tier: MemoryTier
    kind: Literal["event", "failure", "fix", "preference", "playbook"]
    summary: str
    detail: str = ""
    tool_name: str = ""
    fix_instruction: str = ""
    tags: list[str] = Field(default_factory=list)
    importance: float = Field(default=0.5, ge=0.0, le=1.0)
    recurrence: int = Field(default=1, ge=1)
    created_at: float = Field(default_factory=time.time)
    expires_at: float | None = None


class MemoryManager:
    """Manages Session (RAM), Short-Term (SQLite TTL), and Long-Term (SQLite FTS5) memory."""

    def __init__(
        self,
        db_path: Path = Path("data/spacewalk_memory.db"),
        *,
        session_capacity: int = 100,
        short_term_ttl_sec: float = 7 * 24 * 3600.0,
        promotion_importance_threshold: float = 0.75,
        promotion_recurrence_threshold: int = 2,
    ) -> None:
        self.db_path = Path(db_path)
        self.short_term_ttl_sec = short_term_ttl_sec
        self.promotion_importance_threshold = promotion_importance_threshold
        self.promotion_recurrence_threshold = promotion_recurrence_threshold
        self.redactor = Redactor()
        self._lock = threading.Lock()
        self._session: deque[MemoryEntry] = deque(maxlen=session_capacity)

        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS short_term_memory (
                    memory_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    fix_instruction TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    importance REAL NOT NULL,
                    recurrence INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS long_term_memory (
                    memory_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    fix_instruction TEXT NOT NULL,
                    tags_json TEXT NOT NULL,
                    importance REAL NOT NULL,
                    recurrence INTEGER NOT NULL,
                    created_at REAL NOT NULL
                );

                CREATE VIRTUAL TABLE IF NOT EXISTS ltm_fts USING fts5(
                    memory_id UNINDEXED,
                    tool_name,
                    summary,
                    detail,
                    fix_instruction,
                    tags
                );
                """
            )

    def _redact_entry(self, entry: MemoryEntry) -> MemoryEntry:
        s_sum, _ = self.redactor.redact_text(entry.summary)
        s_det, _ = self.redactor.redact_text(entry.detail)
        s_fix, _ = self.redactor.redact_text(entry.fix_instruction)
        return entry.model_copy(
            update={"summary": s_sum, "detail": s_det, "fix_instruction": s_fix}
        )

    # --- Tier 1: Session Memory ---

    def record_session(
        self,
        *,
        kind: Literal["event", "failure", "fix", "preference", "playbook"],
        summary: str,
        detail: str = "",
        tool_name: str = "",
        fix_instruction: str = "",
        tags: list[str] | None = None,
        importance: float = 0.5,
    ) -> MemoryEntry:
        """Record an event in Session memory; automatically persist/promote if warranted."""
        entry = self._redact_entry(
            MemoryEntry(
                tier="session",
                kind=kind,
                summary=summary,
                detail=detail,
                tool_name=tool_name,
                fix_instruction=fix_instruction,
                tags=list(tags or []),
                importance=importance,
            )
        )
        with self._lock:
            self._session.append(entry)

        # Decide whether to persist to Short-Term or promote directly to Long-Term
        if self.should_promote_to_long_term(entry):
            return self.save_long_term(entry)
        if kind in {"failure", "preference"} or importance >= 0.45:
            return self.save_short_term(entry)
        return entry

    def get_session_entries(self, limit: int = 20) -> list[MemoryEntry]:
        with self._lock:
            items = list(self._session)
        return items[-limit:]

    # --- Promotion Policy (Short-Term -> Long-Term) ---

    def should_promote_to_long_term(self, entry: MemoryEntry) -> bool:
        """Deterministic gate deciding which memories graduate to Long-Term Memory."""
        if entry.kind in {"fix", "playbook"} and bool(entry.fix_instruction.strip()):
            return True
        if entry.importance >= self.promotion_importance_threshold:
            return True
        if entry.recurrence >= self.promotion_recurrence_threshold:
            return True
        return False

    # --- Tier 2: Short-Term Memory (SQLite with TTL) ---

    def save_short_term(self, entry: MemoryEntry) -> MemoryEntry:
        safe = self._redact_entry(
            entry.model_copy(
                update={
                    "tier": "short_term",
                    "expires_at": time.time() + self.short_term_ttl_sec,
                }
            )
        )
        with self._lock, self._connect() as conn:
            # Check if a similar short-term entry already exists -> bump recurrence & maybe promote!
            row = conn.execute(
                "SELECT memory_id, recurrence FROM short_term_memory WHERE tool_name = ? AND summary = ?",
                (safe.tool_name, safe.summary),
            ).fetchone()
            if row is not None:
                new_rec = int(row["recurrence"]) + 1
                conn.execute(
                    "UPDATE short_term_memory SET recurrence = ?, expires_at = ? WHERE memory_id = ?",
                    (new_rec, safe.expires_at, row["memory_id"]),
                )
                safe = safe.model_copy(update={"memory_id": row["memory_id"], "recurrence": new_rec})
            else:
                conn.execute(
                    """
                    INSERT OR REPLACE INTO short_term_memory
                    (memory_id, kind, summary, detail, tool_name, fix_instruction, tags_json, importance, recurrence, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        safe.memory_id,
                        safe.kind,
                        safe.summary,
                        safe.detail,
                        safe.tool_name,
                        safe.fix_instruction,
                        json.dumps(safe.tags),
                        safe.importance,
                        safe.recurrence,
                        safe.created_at,
                        safe.expires_at,
                    ),
                )

        if self.should_promote_to_long_term(safe):
            return self.save_long_term(safe)
        return safe

    def prune_expired_short_term(self) -> int:
        now = time.time()
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM short_term_memory WHERE expires_at < ?", (now,))
            return cur.rowcount

    # --- Tier 3: Long-Term Memory (SQLite FTS5) ---

    def save_long_term(self, entry: MemoryEntry) -> MemoryEntry:
        safe = self._redact_entry(entry.model_copy(update={"tier": "long_term", "expires_at": None}))
        tags_text = " ".join(safe.tags)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO long_term_memory
                (memory_id, kind, summary, detail, tool_name, fix_instruction, tags_json, importance, recurrence, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    safe.memory_id,
                    safe.kind,
                    safe.summary,
                    safe.detail,
                    safe.tool_name,
                    safe.fix_instruction,
                    json.dumps(safe.tags),
                    safe.importance,
                    safe.recurrence,
                    safe.created_at,
                ),
            )
            conn.execute("DELETE FROM ltm_fts WHERE memory_id = ?", (safe.memory_id,))
            conn.execute(
                """
                INSERT INTO ltm_fts (memory_id, tool_name, summary, detail, fix_instruction, tags)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    safe.memory_id,
                    safe.tool_name,
                    safe.summary,
                    safe.detail,
                    safe.fix_instruction,
                    tags_text,
                ),
            )
        return safe

    def recall(
        self,
        query: str,
        *,
        tool_name: str = "",
        limit: int = 5,
    ) -> list[MemoryEntry]:
        """Search Long-Term Memory (FTS5) + active Short-Term Memory for relevant learned fixes."""
        tokens = [t for t in "".join(ch if ch.isalnum() else " " for ch in query).split() if len(t) >= 2]
        if tool_name:
            tokens.insert(0, tool_name)
        fts_query = " OR ".join(dict.fromkeys(tokens[:8]))

        results: list[MemoryEntry] = []
        seen_ids: set[str] = set()

        with self._lock, self._connect() as conn:
            # 1. Long-Term Memory FTS5 search
            if fts_query:
                rows = conn.execute(
                    """
                    SELECT l.* FROM ltm_fts f
                    JOIN long_term_memory l ON l.memory_id = f.memory_id
                    WHERE ltm_fts MATCH ?
                    ORDER BY l.importance DESC, l.recurrence DESC, l.created_at DESC
                    LIMIT ?
                    """,
                    (fts_query, limit),
                ).fetchall()
                for r in rows:
                    if r["memory_id"] in seen_ids:
                        continue
                    seen_ids.add(r["memory_id"])
                    results.append(self._row_to_entry(r, "long_term"))

            # 2. Fallback exact tool match in Long-Term Memory if FTS returned few hits
            if tool_name and len(results) < limit:
                rows2 = conn.execute(
                    """
                    SELECT * FROM long_term_memory
                    WHERE tool_name = ?
                    ORDER BY importance DESC, created_at DESC
                    LIMIT ?
                    """,
                    (tool_name, limit - len(results)),
                ).fetchall()
                for r in rows2:
                    if r["memory_id"] in seen_ids:
                        continue
                    seen_ids.add(r["memory_id"])
                    results.append(self._row_to_entry(r, "long_term"))

            # 3. Short-Term Memory recent matches
            if len(results) < limit:
                now = time.time()
                rows3 = conn.execute(
                    """
                    SELECT * FROM short_term_memory
                    WHERE expires_at >= ?
                    ORDER BY created_at DESC
                    LIMIT 25
                    """,
                    (now,),
                ).fetchall()
                q_lower = query.lower()
                for r in rows3:
                    if r["memory_id"] in seen_ids:
                        continue
                    haystack = f"{r['tool_name']} {r['summary']} {r['detail']} {r['fix_instruction']}".lower()
                    if (tool_name and r["tool_name"] == tool_name) or any(t.lower() in haystack for t in tokens):
                        seen_ids.add(r["memory_id"])
                        results.append(self._row_to_entry(r, "short_term"))
                        if len(results) >= limit:
                            break

        return results[:limit]

    def stats(self) -> dict[str, int]:
        with self._lock, self._connect() as conn:
            stm = conn.execute("SELECT COUNT(*) FROM short_term_memory").fetchone()[0]
            ltm = conn.execute("SELECT COUNT(*) FROM long_term_memory").fetchone()[0]
        return {
            "session": len(self._session),
            "short_term": int(stm),
            "long_term": int(ltm),
        }

    @staticmethod
    def _row_to_entry(row: sqlite3.Row, tier: MemoryTier) -> MemoryEntry:
        return MemoryEntry(
            memory_id=row["memory_id"],
            tier=tier,
            kind=row["kind"],
            summary=row["summary"],
            detail=row["detail"],
            tool_name=row["tool_name"],
            fix_instruction=row["fix_instruction"],
            tags=json.loads(row["tags_json"]),
            importance=float(row["importance"]),
            recurrence=int(row["recurrence"]),
            created_at=float(row["created_at"]),
            expires_at=float(row["expires_at"]) if tier == "short_term" else None,
        )
