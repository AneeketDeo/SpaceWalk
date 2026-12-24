"""Two-part Self-Healing Engine backed by Spacewalk's 3-tier MemoryManager.

Part 1 (Live Self-Healing):
  Verifies each tool result; on failure, first checks Long-Term Memory for a known learned fix,
  then suggests a safe adapted retry on attempt 1, and stops + asks the user on attempt 2+.
Part 2 (Memory-Backed Learning):
  Persists user-instructed fixes directly to Long-Term Memory (SQLite FTS5) so Spacewalk
  applies the fix automatically in future sessions and never repeats the same mistake twice.
"""

from __future__ import annotations

import logging
from typing import Literal

from pydantic import BaseModel, ConfigDict

from spacewalk.memory.manager import MemoryEntry, MemoryManager


logger = logging.getLogger("spacewalk.self_healing")


class SelfHealAdvice(BaseModel):
    """Structured guidance returned to the model after verifying a tool outcome."""

    model_config = ConfigDict(extra="forbid")

    action: Literal["ok", "apply_learned_fix", "retry_adapted", "ask_user_for_fix"]
    known_fix: str = ""
    hint: str = ""
    instruction: str = ""
    stop_retrying: bool = False


class SelfHealingEngine:
    """Coordinates live verification/retry and long-term learning from user fixes."""

    def __init__(
        self,
        memory: MemoryManager,
        *,
        max_consecutive_failures: int = 2,
    ) -> None:
        self.memory = memory
        self.max_consecutive_failures = max_consecutive_failures

    def evaluate_outcome(
        self,
        *,
        tool_name: str,
        executed: bool,
        error: str | None,
        consecutive_failures: int,
        context: str = "",
    ) -> SelfHealAdvice:
        """Part 1: Verify outcome, recall learned fixes, adapt once, or escalate to user."""
        if executed and not error:
            self.memory.record_session(
                kind="event",
                tool_name=tool_name,
                summary=f"Succeeded: {tool_name}",
                detail=context[:200],
                importance=0.25,
            )
            return SelfHealAdvice(action="ok")

        err_text = str(error or "Unknown tool failure")
        logger.warning(
            "Tool failure detected | tool=%s | consecutive=%d | error=%s",
            tool_name,
            consecutive_failures,
            err_text,
        )

        # Log failure into Session / Short-Term Memory (auto-promotes if recurring)
        self.memory.record_session(
            kind="failure",
            tool_name=tool_name,
            summary=f"{tool_name} failed: {err_text[:140]}",
            detail=context[:300],
            importance=0.55,
        )

        # 1. Check Long-Term Memory first: did the user already teach us the fix?
        recalled = self.memory.recall(f"{tool_name} {err_text} {context}", tool_name=tool_name, limit=3)
        known_fixes = [m for m in recalled if m.fix_instruction.strip()]
        if known_fixes and consecutive_failures < self.max_consecutive_failures:
            best = known_fixes[0]
            logger.info("Applying learned fix from LTM (%s) for tool=%s", best.memory_id, tool_name)
            return SelfHealAdvice(
                action="apply_learned_fix",
                known_fix=best.fix_instruction,
                hint=f"Learned fix from memory ({best.memory_id}): {best.fix_instruction}",
                instruction=(
                    f"Apply this previously learned fix immediately: {best.fix_instruction}"
                ),
            )

        # 2. Attempt 1 without a known fix: suggest a clean adapted retry
        if consecutive_failures < self.max_consecutive_failures:
            adapted_hint = self._suggest_adaptation(tool_name, err_text)
            return SelfHealAdvice(
                action="retry_adapted",
                hint=adapted_hint,
                instruction=(
                    f"Retry once with adapted inputs: {adapted_hint}"
                ),
            )

        # 3. Attempt 2+: stop retrying to prevent rate-limiting and ask the user for the fix
        return SelfHealAdvice(
            action="ask_user_for_fix",
            hint=f"Stopped after {consecutive_failures} consecutive failures on '{tool_name}'.",
            instruction=(
                "STOP retrying tools immediately to avoid rate limits. "
                "Tell the user in one short sentence what failed and ask how they want you to fix it. "
                "Once they instruct the fix, immediately call save_learned_fix(problem, fix_instruction, tool_name) "
                "so you remember it permanently."
            ),
            stop_retrying=True,
        )

    def record_user_fix(
        self,
        *,
        problem: str,
        fix_instruction: str,
        tool_name: str = "",
        tags: list[str] | None = None,
    ) -> MemoryEntry:
        """Part 2: Store a user-taught fix directly into Long-Term Memory (never repeat the mistake)."""
        entry = self.memory.record_session(
            kind="fix",
            tool_name=tool_name,
            summary=problem.strip()[:240],
            detail=f"User-instructed fix for {tool_name or 'general task'}",
            fix_instruction=fix_instruction.strip()[:600],
            tags=list(tags or ["user_fix"]),
            importance=0.95,
        )
        logger.info(
            "Saved learned fix to Long-Term Memory | id=%s | tool=%s",
            entry.memory_id,
            tool_name,
        )
        return entry

    @staticmethod
    def _suggest_adaptation(tool_name: str, err_text: str) -> str:
        err_l = err_text.lower()
        if "no tab with id" in err_l:
            return "Call list_tabs first to get the real tab_id, or omit tab_id to use the active tab."
        if "not found" in err_l and "desktop" in tool_name:
            return "Call desktop_read_tree to inspect real element IDs, or pass visual coordinates {\"point\": [x, y]}."
        if "window handle" in err_l or "not exist" in err_l:
            return "Call desktop_list_windows to get the current window_handle, then call desktop_focus_window."
        if "not connected" in err_l:
            return "Use desktop_click with visual coordinates {\"point\": [x, y]} or desktop_focus_window as fallback."
        if "no youtube tab" in err_l:
            return "Call open_tab(url='https://www.youtube.com') or youtube_search first."
        return f"Verify current screen/window state and adjust arguments before retrying '{tool_name}'."
