"""Unified clean exception handling and redacted rotating runtime logger for Spacewalk."""

from __future__ import annotations

import asyncio
import logging
import sys
import threading
from logging.handlers import RotatingFileHandler
from pathlib import Path

from spacewalk.policy.redaction import Redactor


_REDACTOR = Redactor()


class _RedactingFormatter(logging.Formatter):
    """Log formatter that guarantees secrets/PII are redacted before hitting disk."""

    def format(self, record: logging.LogRecord) -> str:
        raw = super().format(record)
        safe, _ = _REDACTOR.redact_text(raw)
        return safe


def setup_runtime_logging(
    log_path: Path = Path("audit/spacewalk_runtime.log"),
    *,
    level: int = logging.INFO,
) -> logging.Logger:
    """Configure rotating file logger and install global Python/thread exception hooks."""
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("spacewalk")
    logger.setLevel(level)

    # Avoid duplicate handlers if called multiple times
    resolved = str(log_path.resolve())
    if not any(
        isinstance(h, RotatingFileHandler) and getattr(h, "baseFilename", "") == resolved
        for h in logger.handlers
    ):
        handler = RotatingFileHandler(
            log_path,
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
        handler.setFormatter(
            _RedactingFormatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        logger.addHandler(handler)

    def _sys_excepthook(exc_type, exc_value, exc_tb) -> None:
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        logger.error("Unhandled exception", exc_info=(exc_type, exc_value, exc_tb))

    def _thread_excepthook(args: threading.ExceptHookArgs) -> None:
        logger.error(
            "Unhandled thread exception in '%s'",
            args.thread.name if args.thread else "unknown",
            exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
        )

    sys.excepthook = _sys_excepthook
    threading.excepthook = _thread_excepthook
    return logger


def install_asyncio_exception_handler(loop: asyncio.AbstractEventLoop) -> None:
    """Attach a clean exception handler to an asyncio event loop."""
    logger = logging.getLogger("spacewalk.asyncio")

    def _handler(_loop: asyncio.AbstractEventLoop, context: dict) -> None:
        exc = context.get("exception")
        msg = context.get("message", "Unhandled asyncio error")
        if exc is not None:
            logger.error("%s: %s", msg, exc, exc_info=(type(exc), exc, exc.__traceback__))
        else:
            logger.error("%s", msg)

    loop.set_exception_handler(_handler)


def read_recent_runtime_logs(
    log_path: Path = Path("audit/spacewalk_runtime.log"),
    *,
    max_lines: int = 30,
) -> list[str]:
    """Return the last N redacted lines from the Spacewalk runtime log."""
    if not log_path.exists():
        return []
    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()
    return lines[-max(1, min(200, max_lines)) :]
