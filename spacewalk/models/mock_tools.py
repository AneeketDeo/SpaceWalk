"""Deterministic mock tool handlers for Milestone 2 testing and demos."""

from __future__ import annotations

from typing import Any

from spacewalk.policy.executor import GuardedExecutor


def register_mock_tools(executor: GuardedExecutor) -> dict[str, Any]:
    """Register safe mock browser/desktop tools on GuardedExecutor and return mutable mock state."""
    state: dict[str, Any] = {
        "tabs": [
            {"tab_id": 1, "title": "Mock Docs - Spacewalk", "url": "http://localhost:8000/docs"},
            {"tab_id": 2, "title": "Mock Inbox", "url": "http://localhost:8000/inbox"},
        ],
        "active_tab_id": 1,
        "clicks": [],
        "typed": [],
    }

    executor.register_handler("list_tabs", lambda _args: {"tabs": list(state["tabs"])})
    executor.register_handler(
        "switch_tab",
        lambda args: state.__setitem__("active_tab_id", args["tab_id"])
        or {"active_tab_id": args["tab_id"]},
    )
    executor.register_handler(
        "read_page",
        lambda args: {
            "tab_id": args["tab_id"],
            "title": "Mock Docs - Spacewalk",
            "text": "Spacewalk Mock Page: Click 'Run Check' to validate status.",
        },
    )
    executor.register_handler(
        "find_elements",
        lambda args: {
            "tab_id": args["tab_id"],
            "matches": [
                {"element_id": "btn-run-check", "role": "button", "text": "Run Check"}
            ],
        },
    )
    executor.register_handler(
        "click",
        lambda args: state["clicks"].append(args) or {"clicked": args["element_id"], "status": "ok"},
    )
    executor.register_handler(
        "type_text",
        lambda args: state["typed"].append(args) or {"typed_len": len(args["text"]), "status": "ok"},
    )
    executor.register_handler(
        "desktop_list_windows",
        lambda _args: {
            "windows": [
                {"window_handle": 1001, "title": "Spacewalk Mock Notepad", "app": "notepad.exe"}
            ]
        },
    )
    executor.register_handler(
        "delete_item",
        lambda args: {"deleted": args["target_description"]},
    )
    executor.register_handler(
        "run_shell",
        lambda args: {"stdout": f"mock-output for: {args['command']}"},
    )
    return state
