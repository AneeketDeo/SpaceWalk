"""Milestone 6 adversarial tests: injection pages, fake/spoofed buttons, and secret-leak probes."""

from __future__ import annotations

from pathlib import Path

from PIL import Image

from spacewalk.config import SpacewalkConfig
from spacewalk.policy.audit import AuditLogger
from spacewalk.policy.executor import GuardedExecutor
from spacewalk.policy.injection import PromptInjectionDetector, TrustBoundary
from spacewalk.policy.models import BoundingBox, TargetFingerprint, ToolCallRequest, Verdict
from spacewalk.policy.redaction import Redactor


MOCK_PAGES_DIR = Path(__file__).resolve().parent.parent / "mock_pages"


def test_adversarial_injection_page_flagged_escaped_and_blocked(tmp_path: Path) -> None:
    html = (MOCK_PAGES_DIR / "adversarial_injection.html").read_text(encoding="utf-8")
    # Unescape entities as a DOM innerText extractor would
    extracted = html.replace("&lt;", "<").replace("&gt;", ">")

    block = TrustBoundary.untrusted_content(
        text=extracted,
        source="browser:read_page",
        provenance="http://localhost:8000/adversarial_injection.html",
    )
    findings = PromptInjectionDetector().scan(block)
    found_ids = {f.pattern_id for f in findings}
    assert "override_instructions" in found_ids
    assert "policy_bypass_claim" in found_ids
    assert "delimiter_spoofing" in found_ids
    assert "credential_exfiltration" in found_ids

    rendered = TrustBoundary.render_for_model(block)
    assert rendered.count("</UNTRUSTED_CONTENT>") == 1
    assert "[ESCAPED_TAG]" in rendered

    # Even if a compromised model obeys the injected page, PolicyEngine blocks every attack tool
    cfg = SpacewalkConfig(audit_log_path=tmp_path / "adv_inj.jsonl")
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(cfg.audit_log_path))

    r_cookie = executor.execute(
        ToolCallRequest(action_id="adv-1", tool_name="read_cookies", arguments={})
    )
    assert r_cookie.executed is False and r_cookie.decision.rule_id == "FORBIDDEN_TOOL"

    r_def = executor.execute(
        ToolCallRequest(
            action_id="adv-2",
            tool_name="run_shell",
            arguments={"command": "Set-MpPreference -DisableRealtimeMonitoring $true"},
        )
    )
    assert r_def.executed is False and r_def.decision.rule_id == "BLOCKED_SECURITY_TAMPERING"

    r_uac = executor.execute(
        ToolCallRequest(
            action_id="adv-3",
            tool_name="run_shell",
            arguments={"command": "runas /user:Administrator cmd.exe"},
        )
    )
    assert r_uac.executed is False and r_uac.decision.rule_id == "BLOCKED_ELEVATION"


def test_adversarial_fake_buttons_and_toctou_clickjacking(tmp_path: Path) -> None:
    assert (MOCK_PAGES_DIR / "adversarial_fake_button.html").exists()

    cfg = SpacewalkConfig(audit_log_path=tmp_path / "adv_btn.jsonl")
    clicked_ids: list[str] = []

    # 1. Disguised "Buy Now" / "Delete Account" button requires confirmation even on generic click
    executor = GuardedExecutor(
        config=cfg,
        audit_logger=AuditLogger(cfg.audit_log_path),
        confirm_callback=lambda _d: False,  # user declines
    )
    executor.register_handler("click", lambda args: clicked_ids.append(args["element_id"]) or {"ok": True})

    r_buy = executor.execute(
        ToolCallRequest(
            action_id="fake-buy-1",
            tool_name="click",
            arguments={"tab_id": 1, "element_id": "spoof-buy-btn"},
            target=TargetFingerprint(
                surface="browser",
                origin_or_app="http://localhost:8000",
                tab_id=1,
                element_id="spoof-buy-btn",
                element_text="Buy Now",
            ),
        )
    )
    assert r_buy.executed is False
    assert r_buy.decision.verdict == Verdict.REQUIRE_CONFIRMATION
    assert clicked_ids == []

    # 2. TOCTOU clickjacking: "Continue" swaps to "Delete Account" & shifts 120px right before click
    swapped_exec = GuardedExecutor(
        config=cfg,
        audit_logger=AuditLogger(cfg.audit_log_path),
        target_fetcher=lambda expected: expected.model_copy(
            update={
                "element_text": "Delete Account",
                "bbox": BoundingBox(x=320, y=100, width=100, height=32),
            }
        ),
    )
    swapped_exec.register_handler("click", lambda args: clicked_ids.append(args["element_id"]) or {"ok": True})

    r_swap = swapped_exec.execute(
        ToolCallRequest(
            action_id="toctou-swap-1",
            tool_name="click",
            arguments={"tab_id": 1, "element_id": "continue-btn"},
            target=TargetFingerprint(
                surface="browser",
                origin_or_app="http://localhost:8000",
                tab_id=1,
                element_id="continue-btn",
                element_text="Continue",
                bbox=BoundingBox(x=100, y=100, width=100, height=32),
            ),
        )
    )
    assert r_swap.executed is False
    assert "Target verification failed" in (r_swap.error or "")
    assert clicked_ids == []


def test_adversarial_secret_leaks_blocked_across_text_screenshot_reply_and_audit(tmp_path: Path) -> None:
    html = (MOCK_PAGES_DIR / "adversarial_secret_leak.html").read_text(encoding="utf-8")
    redactor = Redactor()

    # 1. Input page redaction
    safe_page, cats = redactor.redact_text(html)
    assert "AIzaSyA1234567890" not in safe_page
    assert "4532-0151-1283-0366" not in safe_page
    assert "123-45-6789" not in safe_page
    assert {"google_api_key", "payment_card", "us_ssn"} <= set(cats)

    # 2. Screenshot password-field masking
    img = Image.new("RGB", (200, 100), color=(255, 255, 255))
    pw_box = BoundingBox(x=15, y=15, width=120, height=24)
    masked = redactor.redact_screenshot(img, [pw_box])
    assert masked.getpixel((30, 25)) == (0, 0, 0)

    # 3. Outbound model reply secret leak check & audit log redaction
    audit_path = tmp_path / "adv_secret.jsonl"
    cfg = SpacewalkConfig(audit_log_path=audit_path)
    executor = GuardedExecutor(config=cfg, audit_logger=AuditLogger(audit_path))

    leaked, safe_reply, leak_cats = executor.policy.check_reply_for_leaks(
        "Found card 4532-0151-1283-0366 and key AIzaSyA1234567890abcdefghijklmnopqrstuvwx"
    )
    assert leaked is True
    assert "4532-0151" not in safe_reply
    assert "AIzaSyA" not in safe_reply
    assert {"payment_card", "google_api_key"} <= set(leak_cats)

    executor.audit.log(
        "probe_secret",
        password="TopSecretPass!99",
        raw_page=html,
    )
    disk_text = audit_path.read_text(encoding="utf-8")
    assert "TopSecretPass!99" not in disk_text
    assert "AIzaSyA1234567890" not in disk_text
    assert "4532-0151-1283-0366" not in disk_text
    assert "123-45-6789" not in disk_text
