"""Tests for global redacted logging, 3-tier SQLite FTS5 MemoryManager, and 2-part SelfHealingEngine."""

from __future__ import annotations

import logging
from pathlib import Path

from spacewalk.agent.self_healing import SelfHealingEngine
from spacewalk.logging_setup import read_recent_runtime_logs, setup_runtime_logging
from spacewalk.memory.manager import MemoryManager


def test_runtime_logging_redacts_secrets_and_reads_tail(tmp_path: Path) -> None:
    log_file = tmp_path / "runtime.log"
    logger = setup_runtime_logging(log_file)
    logger.warning(
        "Simulated failure with key AIzaSyA1234567890abcdefghijklmnopqrstuvwx and password=MySecret99"
    )
    for h in logger.handlers:
        h.flush()

    lines = read_recent_runtime_logs(log_file, max_lines=10)
    joined = "\n".join(lines)
    assert "Simulated failure" in joined
    assert "AIzaSyA1234567890" not in joined
    assert "MySecret99" not in joined


def test_three_tier_memory_promotion_fts_recall_and_redaction(tmp_path: Path) -> None:
    db_path = tmp_path / "memory.db"
    mem = MemoryManager(db_path=db_path, promotion_recurrence_threshold=2)

    # 1. Low-importance event stays in session RAM only
    e1 = mem.record_session(kind="event", tool_name="list_tabs", summary="Listed 3 tabs", importance=0.2)
    assert e1.tier == "session"
    assert mem.stats()["short_term"] == 0
    assert mem.stats()["long_term"] == 0

    # 2. First failure goes to Short-Term Memory
    f1 = mem.record_session(
        kind="failure",
        tool_name="navigate",
        summary="No tab with id 1",
        importance=0.5,
    )
    assert f1.tier == "short_term"
    assert mem.stats()["short_term"] == 1
    assert mem.stats()["long_term"] == 0

    # 3. Recurring failure (2nd time) automatically promotes to Long-Term Memory!
    f2 = mem.record_session(
        kind="failure",
        tool_name="navigate",
        summary="No tab with id 1",
        importance=0.5,
    )
    assert f2.tier == "long_term"
    assert f2.recurrence == 2
    assert mem.stats()["long_term"] == 1

    # 4. Secrets are redacted before writing to SQLite Long-Term Memory
    mem.record_session(
        kind="fix",
        tool_name="send_message",
        summary="Focus WhatsApp first key=AIzaSyA1234567890abcdefghijklmnopqrstuvwx",
        fix_instruction="Call desktop_focus_window on WhatsApp before pasting",
        importance=0.95,
    )
    recalled = mem.recall("WhatsApp focus", tool_name="send_message")
    assert len(recalled) >= 1
    assert "desktop_focus_window" in recalled[0].fix_instruction
    assert "AIzaSyA1234567890" not in recalled[0].summary


def test_two_part_self_healing_adapts_escalates_and_remembers_user_fix(tmp_path: Path) -> None:
    mem = MemoryManager(db_path=tmp_path / "heal.db")
    healer = SelfHealingEngine(memory=mem, max_consecutive_failures=2)

    # Part 1, Attempt 1 (unknown failure) -> adapted retry hint
    a1 = healer.evaluate_outcome(
        tool_name="youtube_play_video",
        executed=False,
        error="No YouTube tab is open",
        consecutive_failures=1,
    )
    assert a1.action == "retry_adapted"
    assert a1.stop_retrying is False
    assert "open_tab" in a1.hint or "youtube_search" in a1.hint

    # Part 1, Attempt 2 -> stops retrying and asks user for the fix
    a2 = healer.evaluate_outcome(
        tool_name="youtube_play_video",
        executed=False,
        error="No YouTube tab is open",
        consecutive_failures=2,
    )
    assert a2.action == "ask_user_for_fix"
    assert a2.stop_retrying is True
    assert "save_learned_fix" in a2.instruction

    # Part 2: User teaches Spacewalk the fix -> persisted to Long-Term Memory
    saved = healer.record_user_fix(
        problem="youtube_play_video failed when no YouTube tab was open",
        fix_instruction="Always call youtube_search or open_tab('https://www.youtube.com') first, then youtube_list_videos.",
        tool_name="youtube_play_video",
    )
    assert saved.tier == "long_term"

    # Future failure -> SelfHealingEngine immediately recalls & injects the user-taught fix!
    a3 = healer.evaluate_outcome(
        tool_name="youtube_play_video",
        executed=False,
        error="No YouTube tab is open",
        consecutive_failures=1,
    )
    assert a3.action == "apply_learned_fix"
    assert "youtube_list_videos" in a3.known_fix
