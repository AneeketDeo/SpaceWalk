# Spacewalk

**Spacewalk** is a Windows computer-use agent with a Chrome/Edge Manifest V3 extension, powered primarily by **`gemini-4-live`** (Gemini Live API) with automatic **`ollama/qwen3-vl:8b`** fallback and **code-enforced security guardrails**.

---

## Architecture

```text
User (PySide6 Overlay / CLI / Global Kill-Switch Hotkey)
  │
  ▼
ModelRouter (gemini-4-live primary ◄──backoff/handover──► Ollama qwen3-vl:8b fallback)
  │  • Text input first, output transcription shown, speaker muted (voice in M7)
  │  • Session resumption, context compression, on-demand frames (max 1 FPS)
  │  • Structured TaskState handover, capability gating, Windows Credential Manager
  ▼
GuardedExecutor + PolicyEngine (100% code-enforced, never delegated to the LLM)
  │  • Input trust separation (<USER_INSTRUCTION> vs <UNTRUSTED_CONTENT>)
  │  • Prompt-injection detector & secret/PII redaction (text, dicts, screenshots, logs)
  │  • Strict Pydantic schemas (extra="forbid"), idempotent action ledger, dry-run mode
  │  • Confirmation modal for high-risk actions, TOCTOU target re-verification
  │  • Hard blocks: password fields, cookies/saved creds, UAC/elevation, security software
  ├──► DesktopTools (Windows UI Automation + Per-Monitor V2 DPI / Multi-Monitor fallback)
  └──► BrowserBridge (User-SID-restricted Named Pipe ◄──► native_host ◄──► MV3 Extension)
```

---

## Requirements & Pinned Versions

* **OS:** Windows 10/11 64-bit
* **Python:** `3.12.14` managed via `uv` (`pyproject.toml` + `uv.lock`)
  * `pydantic==2.14.4`, `pillow==13.0.0`, `google-genai==3.12.0`, `keyring==25.7.0`, `PySide6-Essentials==6.12.1`, `uiautomation==2.0.29`, `mss==10.2.0`, `requests==2.34.2`
  * Dev: `pytest==9.2.0`, `pytest-asyncio==1.5.0`
* **Extension:** Node.js + TypeScript (`typescript@5.8.3`, `@types/chrome@0.0.314`)
* **Fallback:** Ollama (`0.40.25+`), recommended local model `qwen3-vl:8b` (fits in 12 GB VRAM)

---

## Setup

### 1. Python Environment
```powershell
uv venv --python 3.12.14 .venv
uv sync
```

### 2. Store Gemini API Key in Windows Credential Manager
Never put your API key in `.env` or source files. Store it in Windows Credential Manager (`WinVaultKeyring` under service `Spacewalk`):
```powershell
uv run python -m spacewalk.cli_m2_demo --set-key
```

### 3. Build the Chrome/Edge Manifest V3 Extension
```powershell
cd extension
npm.cmd install
npm.cmd run build
```
1. Open `edge://extensions` (or `chrome://extensions`), enable **Developer Mode**, and click **Load unpacked** → select `extension/`.
2. Copy the assigned 32-character Extension ID and generate/register the Native Messaging host (strictly allowlisting that exact ID — no wildcards):
```powershell
uv run python -m native_host.install_host --extension-id <YOUR_32_CHAR_EXTENSION_ID> --register
```

### 4. Local Ollama Fallback (Optional Offline/Rate-Limit Resilience)
```powershell
ollama pull qwen3-vl:8b
```
For Ollama Cloud models (`:cloud`), run `ollama signin` or create an API key at `https://ollama.com/settings/keys`.

---

## Browser Extension Features (Manifest V3 — Brave, Chrome & Edge)

* **Tab Management:** `list_tabs`, `open_tab`, `close_tab`, `close_current_tab`, `switch_tab`, `reload_tab`, `go_back`, `go_forward`, `duplicate_tab`, `mute_tab`
* **Page Reading & DOM Control:** `navigate`, `read_page`, `find_elements`, `click`, `type_text`, `select_option`, `press_key`, `scroll`, `wait`, `screenshot`
* **YouTube Controls (Ad & Shorts Filtered):** `youtube_list_videos`, `youtube_search`, `youtube_play_video` (by 1-based index or title query), `youtube_control` (`play_pause`, `mute`, `next`, `fullscreen`, `seek_forward`, `seek_backward`)
* **Browser Utilities (Confirmation-Gated Where Sensitive):** `bookmarks`, `downloads` (confirm), `uploads` (confirm, via `chrome.debugger` CDP), `history_search` (confirm)
* **Security & UX:** Isolated Shadow DOM **"Spacewalk Active"** indicator + Stop button, per-site allow/block list popup, password-field typing refusal, restricted URL refusal (`chrome://`, `brave://`, `edge://`, Web Store), 24s MV3 keepalive alarm, strict 32-char extension ID allowlist, and user-SID-only Windows Named Pipe IPC.

## Browser Limitations (Documented, Never Bypassed)

See [extension/BROWSER_LIMITATIONS.md](extension/BROWSER_LIMITATIONS.md). Spacewalk explicitly refuses and reports browser-forbidden surfaces (`chrome://`, `edge://`, `about:`, `devtools://`, Chrome Web Store, Edge Add-ons, enterprise `runtime_blocked_hosts`), enforces Chrome's 1 MB native host→extension message limit, omits `cookies` permission, and uses `chrome.debugger` only where content scripts cannot operate (e.g., `uploads` via CDP `DOM.setFileInputFiles`), detaching immediately afterward.

---

## Demos, Tests & Benchmark

Run the full test suite (Milestones 1–6: policy engine, Gemini 4 Live, desktop UIA + PySide6, named pipe + native host + MV3 build, Ollama fallback, adversarial suite, and 20-task benchmark):
```powershell
uv run pytest
```

Run individual milestone demos:
```powershell
uv run python -m spacewalk.cli_m1_demo              # Policy engine, guardrails, kill switch, dry-run
uv run python -m spacewalk.cli_m2_demo              # Gemini 4 Live mock session (--live for real API)
uv run python -m spacewalk.cli_m3_demo              # DPI/multi-monitor, UIA on mock window, PySide6 overlay (--interactive)
uv run python -m spacewalk.cli_m4_demo              # User-only Named Pipe, Native Host relay, MV3 bundle check
uv run python -m spacewalk.cli_m5_demo              # Forced 429 failover to Ollama, idempotent handover, switch-back
uv run python -m benchmarks.run_benchmark           # 20-task benchmark (outputs benchmarks/latest_results.json)
```

### Verified Benchmark Results (`benchmarks/latest_results.json`)
* **Success Rate:** `20/20 (100.0%)`
* **Total Steps:** `21`
* **Seconds / Step:** `0.001968 s` (local mock harness)
* **Wrong Actions:** `0`
* **Estimated Token Cost:** `$0.013552`

---

## Roadmap
* **Milestones 1–6:** Complete and verified (`31/31` pytest tests passing, `0` warnings).
* **Milestone 7 (Voice):** Deferred until explicit user approval; speaker remains muted by default.
