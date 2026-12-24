"""Secret/PII redaction for text, structured payloads, and screenshots."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from PIL import Image, ImageDraw, ImageFilter

from spacewalk.config import SpacewalkConfig
from spacewalk.policy.models import BoundingBox


_SENSITIVE_KEY_NAMES = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "auth_token",
        "token",
        "private_key",
        "ssn",
        "card_number",
        "cvv",
        "cvc",
        "pin",
    }
)


def _luhn_valid(digits: str) -> bool:
    """Return True if a numeric string passes the Luhn checksum."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# Ordered from most specific to most general
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,50}\b")),
    ("openai_api_key", re.compile(r"\bsk-(?:proj-)?[0-9A-Za-z\-_]{20,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[0-9A-Za-z_]{30,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
        ),
    ),
    (
        "bearer_jwt",
        re.compile(
            r"\bBearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b",
            re.IGNORECASE,
        ),
    ),
    (
        "html_password_value",
        re.compile(
            r"""(?i)(<input\b[^>]*\btype\s*=\s*['"]?password['"]?[^>]*\bvalue\s*=\s*)(['"])([^'"]+)\2"""
        ),
    ),
    (
        "password_assignment",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?([^\s'\",;]{4,})['\"]?"
        ),
    ),
    ("us_ssn", re.compile(r"\b(?!000|666|9\d{2})\d{3}-\d{2}-(?!0000)\d{4}\b")),
    (
        "national_id_labeled",
        re.compile(
            r"(?i)\b(passport|ssn|aadhaar|national\s*id|driver'?s?\s*license)\s*(?:no\.?|number|#|:|=)?\s*([A-Z0-9\-]{6,16})\b"
        ),
    ),
)

_CARD_CANDIDATE_RE = re.compile(r"\b\d(?:[ -]?\d){12,18}\b")


class Redactor:
    """Redacts passwords, API keys, payment cards, and ID numbers from text and images."""

    def redact_text(self, text: str) -> tuple[str, list[str]]:
        """Return (redacted_text, list_of_redacted_categories)."""
        if not text:
            return text, []

        redacted = text
        found: list[str] = []

        for category, pattern in _SECRET_PATTERNS:
            if category == "html_password_value":
                def _replace_html_pw(match: re.Match[str]) -> str:
                    found.append(category)
                    return f"{match.group(1)}{match.group(2)}[REDACTED:{category}]{match.group(2)}"

                redacted = pattern.sub(_replace_html_pw, redacted)
            elif category == "password_assignment":
                def _replace_kv(match: re.Match[str]) -> str:
                    found.append(category)
                    return f"{match.group(1)}=[REDACTED:{category}]"

                redacted = pattern.sub(_replace_kv, redacted)
            elif category == "national_id_labeled":
                def _replace_id(match: re.Match[str]) -> str:
                    found.append(category)
                    return f"{match.group(1)}: [REDACTED:{category}]"

                redacted = pattern.sub(_replace_id, redacted)
            else:
                if pattern.search(redacted):
                    found.append(category)
                    redacted = pattern.sub(f"[REDACTED:{category}]", redacted)

        # Luhn-verified payment card numbers
        def _replace_card(match: re.Match[str]) -> str:
            raw = match.group(0)
            digits = re.sub(r"[ -]", "", raw)
            if _luhn_valid(digits):
                found.append("payment_card")
                return "[REDACTED:payment_card]"
            return raw

        redacted = _CARD_CANDIDATE_RE.sub(_replace_card, redacted)

        # Deduplicate while preserving order
        unique_found = list(dict.fromkeys(found))
        return redacted, unique_found

    def contains_secret(self, text: str) -> list[str]:
        """Return list of secret categories detected in text."""
        _, categories = self.redact_text(text)
        return categories

    def redact_value(self, value: Any, key_hint: str = "") -> tuple[Any, list[str]]:
        """Recursively redact secrets in dicts, lists, and strings."""
        key_lower = key_hint.lower()
        if isinstance(value, str):
            if key_lower in _SENSITIVE_KEY_NAMES and value:
                return f"[REDACTED:{key_lower}]", [key_lower]
            return self.redact_text(value)
        if isinstance(value, dict):
            out: dict[str, Any] = {}
            cats: list[str] = []
            for k, v in value.items():
                rv, rc = self.redact_value(v, key_hint=str(k))
                out[k] = rv
                cats.extend(rc)
            return out, list(dict.fromkeys(cats))
        if isinstance(value, list):
            out_list: list[Any] = []
            cats = []
            for item in value:
                rv, rc = self.redact_value(item)
                out_list.append(rv)
                cats.extend(rc)
            return out_list, list(dict.fromkeys(cats))
        return value, []

    def redact_screenshot(
        self,
        image: Image.Image,
        sensitive_boxes: list[BoundingBox],
        *,
        blur_only: bool = False,
    ) -> Image.Image:
        """Mask sensitive regions (e.g., password inputs, secret text rects) in a screenshot."""
        result = image.copy()
        draw = ImageDraw.Draw(result)
        width, height = result.size

        for box in sensitive_boxes:
            x0 = max(0, min(box.x, width))
            y0 = max(0, min(box.y, height))
            x1 = max(0, min(box.x + box.width, width))
            y1 = max(0, min(box.y + box.height, height))
            if x1 <= x0 or y1 <= y0:
                continue

            if blur_only:
                region = result.crop((x0, y0, x1, y1)).filter(ImageFilter.GaussianBlur(radius=16))
                result.paste(region, (x0, y0))
            else:
                draw.rectangle([x0, y0, x1, y1], fill=(0, 0, 0))
        return result


def is_capture_blocked(
    *,
    app_name: str = "",
    window_title: str = "",
    url: str = "",
    config: SpacewalkConfig,
) -> tuple[bool, str]:
    """Return (blocked, reason) if the app, window, or URL is on the private capture blocklist."""
    app_lower = app_name.lower()
    title_lower = window_title.lower()
    url_lower = url.lower().strip()

    for private_app in config.private_apps:
        needle = private_app.lower()
        if needle and (needle in app_lower or needle in title_lower):
            return True, f"Capture blocked: private app matched '{private_app}'"

    if url_lower:
        parsed_host = (urlparse(url_lower).hostname or "").lower()
        for private_site in config.private_sites:
            needle = private_site.lower()
            if needle.endswith("://") or needle.endswith(":"):
                if url_lower.startswith(needle):
                    return True, f"Capture blocked: restricted browser scheme '{private_site}'"
            elif needle in parsed_host or needle in url_lower:
                return True, f"Capture blocked: private site matched '{private_site}'"

    return False, ""
