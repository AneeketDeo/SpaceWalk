# Spacewalk

**Spacewalk** is a hands-free **Windows & macOS** computer-use agent with a Chrome/Edge/Brave Manifest V3 extension, a pure hovering holographic orb UI, **code-enforced security guardrails**, a **3-tier local SQLite FTS5 memory layer**, and a **two-part self-healing loop**. Powered primarily by **`gemini-4-live`** (Gemini Live API) with optional **`ollama/qwen3-vl:8b`** fallback (can be disabled with `--no-fallback`).

---

## Architecture

```text
User (Hovering Holographic Orb • Double-Tap Ctrl Voice • Global Kill-Switch Ctrl+Alt+Shift+K)
  │
  ▼
ModelRouter (gemini-4-live primary ◄──backoff/handover──► Ollama qwen3-vl:8b fallback)
  │  • Standalone native Windows voice (40 ms PCM mic, 24 kHz smooth playback, hard echo mute)
  │  • Optional local 3s personal voiceprint ("Only My Voice") + auto-mute after confirmed media
  │  • Hands-free spoken confirmation (confirm_pending_action / cancel_pending_action)
  │  • Session resumption, context compression, annotated 1 FPS vision (cyan ruler + cursor crosshair)
  ▼
GuardedExecutor + PolicyEngine + Two-Part Self-Healing Engine (100% code-enforced)
  │  • Trust separation (<USER_INSTRUCTION> vs <UNTRUSTED_CONTENT>), injection detector
  │  • Secret/PII & screenshot redaction (text, HTML password inputs, dicts, screenshots, logs)
  │  • Hard blocks: password fields, cookies/saved creds, UAC/elevation, security software
  │  • Configurable Session Step Limit & Spend Cap (adjustable live in Right-Click -> Settings)
  │  • Two-Part Self-Healing: live verify/adapt + SQLite FTS5 3-tier memory (Session / Short / Long-Term)
  ├──► DesktopTools (Windows UIA, desktop_focus_window, desktop_press_hotkey, visual [x,y] click, send_message)
  └──► BrowserBridge (User-SID-restricted Named Pipe ◄──► native_host ◄──► MV3 Extension in Brave/Chrome/Edge)
```

---

## Highlights

* **Hovering Holographic Orb UI ([overlay.py](spacewalk/ui/overlay.py)):**
  * Frameless, transparent floating circle with two animated states: **Idle** (rotating 3D cyan wireframe globe) and **Active Thinking/Talking** (counter-rotating cyan & amber-gold rings with radiating neural spokes and synaptic star-lattice).
  * **Left-click drag** anywhere to move; **Right-click** to open the **Settings & Console** window (API key, live Brave extension status, Step Limit & Spend Cap spinboxes, Reset counters, Voice Enrollment, Dry-Run, Kill Switch/Resume, and live text chat/transcript).
* **Standalone Hands-Free Voice (`2x Ctrl`):**
  * Double-tap `Ctrl` globally to toggle voice ON/OFF (ignores `Ctrl+C` / `Ctrl+V` chords).
  * Hard acoustic echo mute while speaking (+500 ms room-reverb tail) prevents laptop speaker self-interruption.
  * Local 3-second voice enrollment (`config/voice_profile.json`, never uploaded) filters room noise & other speakers.
  * Hands-free spoken approval for high-risk actions (`send_message`, `run_shell`, `delete_item`, etc.) without blocking modal clicks.
* **3-Tier Local Memory & Two-Part Self-Healing ([manager.py](spacewalk/memory/manager.py), [self_healing.py](spacewalk/agent/self_healing.py)):**
  * Lightweight local **SQLite + FTS5** (`data/spacewalk_memory.db`, zero external servers): **Session** (RAM) → **Short-Term** (7-day TTL) → **Long-Term** (FTS5 full-text search).
  * Automatic promotion gate graduates user-taught fixes (`save_learned_fix`) and recurring failures (`recurrence >= 2` or `importance >= 0.75`) to Long-Term Memory (secrets redacted before storage).
  * **Part 1 (Live Self-Healing):** Recalls known Long-Term fixes on failure, suggests an adapted retry on attempt 1, and stops after 2 consecutive failures (preventing rate-limit loops).
  * **Part 2 (Learn From User):** Persists user-instructed fixes immediately so Spacewalk never repeats the same mistake twice.
* **Global Exception Handling & Redacted Logging ([logging_setup.py](spacewalk/logging_setup.py)):**
  * Rotating runtime log (`audit/spacewalk_runtime.log`) + redacted JSONL audit log (`audit/spacewalk_service.jsonl`), global `sys`/`threading`/`asyncio` exception hooks, and `get_recent_logs` diagnostic tool.

---

## Browser Extension Features (Manifest V3 — Brave, Chrome & Edge)

* **Tab Management (10 tools):** `list_tabs`, `open_tab`, `close_tab`, `close_current_tab`, `switch_tab`, `reload_tab`, `go_back`, `go_forward`, `duplicate_tab`, `mute_tab`
* **Page Reading & DOM Control (10 tools):** `navigate`, `read_page`, `find_elements`, `click`, `type_text`, `select_option`, `press_key`, `scroll`, `wait`, `screenshot`
* **YouTube Controls — Ad & Shorts Filtered (4 tools):** `youtube_list_videos`, `youtube_search`, `youtube_play_video` (by 1-based index or title query), `youtube_control` (`play_pause`, `mute`, `next`, `fullscreen`, `seek_forward`, `seek_backward`)
* **Browser Utilities (4 tools):** `bookmarks`, `downloads` *(confirm-gated)*, `uploads` *(confirm-gated, via `chrome.debugger` CDP)*, `history_search` *(confirm-gated)*
* **Security & Reliability:** Isolated Shadow DOM **"Spacewalk Active"** indicator + Stop button, per-site allow/block list popup, password-field refusal, restricted URL refusal (`chrome://`, `brave://`, `edge://`, Web Store), automatic active-tab fallback, 24s MV3 keepalive alarm, strict 32-char extension ID allowlist, and user-SID-only Windows Named Pipe IPC.

See [extension/BROWSER_LIMITATIONS.md](extension/BROWSER_LIMITATIONS.md) for documented browser-enforced boundaries.

---

## Requirements & Pinned Versions

* **OS:** Windows 10/11 64-bit **or** macOS (Apple Silicon / Intel)
* **Python:** `3.12` managed via `uv` (`pyproject.toml` + `uv.lock`)
  * Cross-platform: `pydantic==2.14.4`, `pillow==13.0.0`, `google-genai==3.12.0`, `keyring==25.7.0`, `PySide6-Essentials==6.12.1`, `mss==10.2.0`, `requests==2.34.2`, `sounddevice==0.5.6`
  * Windows-only: `uiautomation==2.0.29`
  * macOS-only: `pyobjc-framework-Quartz`, `pyobjc-framework-Cocoa`, `pyobjc-framework-ApplicationServices`
  * Dev: `pytest==9.2.0`, `pytest-asyncio==1.5.0`
* **Extension:** Node.js + TypeScript (`typescript@5.8.3`, `@types/chrome@0.0.314`)
* **Fallback:** Ollama (`0.40.25+`), recommended local model `qwen3-vl:8b` (fits in 12 GB VRAM)

---

## Quick Start

### 1. Install Dependencies
```bash
uv venv --python 3.12 .venv
uv sync
```

### 2. Store Gemini API Key (Windows Credential Manager / macOS Keychain)
```bash
uv run python -m spacewalk.cli_m2_demo --set-key
```
*(Or right-click the Spacewalk orb → **Set Gemini API Key**.)*

### 3. Build & Load the Browser Extension (Brave / Chrome / Edge)
```bash
cd extension
npm install
npm run build
```
1. Open `brave://extensions` (or `chrome://extensions` / `edge://extensions`), enable **Developer mode**, click **Load unpacked**, and select `extension/`.
2. Register the allowlisted Native Messaging host with your exact 32-character Extension ID (writes HKCU registry keys on Windows, or `~/Library/Application Support/.../NativeMessagingHosts/` on macOS):
```bash
uv run python -m native_host.install_host --extension-id <YOUR_32_CHAR_EXTENSION_ID> --register
```
3. Click **Reload (↻)** on the extension card.

### 4. Launch Spacewalk
* **Windows:** Double-click **`run_spacewalk.bat`** or run `uv run python -m spacewalk.service`
* **macOS:** Run `./run_spacewalk.sh` or `uv run python -m spacewalk.service`
* **Gemini-only (disable Ollama fallback completely):**
  ```bash
  uv run python -m spacewalk.service --no-fallback
  ```
* **macOS Permissions:** Grant **Screen Recording**, **Accessibility**, and **Microphone** permissions to your terminal app (e.g., Terminal / iTerm / IDE) in **System Settings → Privacy & Security**.

### 5. Local Ollama Fallback (Optional)
```bash
ollama pull qwen3-vl:8b
```

---

## Tests, Evals & Benchmark

```powershell
uv run pytest                              # Full suite: 41/41 passing (0 warnings)
uv run python -m benchmarks.run_benchmark  # 20-task benchmark -> benchmarks/latest_results.json
uv run python -m benchmarks.live_eval      # Live gemini-4-live vision + audio + tool eval
```

### Verified Benchmark Results (`benchmarks/latest_results.json`)
* **Test Suite:** `41/41` passing (`0` warnings)
* **20-Task Benchmark:** `20/20 (100.0%)` success • `21` steps • `0.001692 s/step` • `0` wrong actions • `$0.013552` estimated cost
* **Live `gemini-4-live` Eval:** `4.04s` • `2560×1440` screen frame sent • `99,840` bytes 24 kHz PCM audio received • `desktop_list_windows` executed with `0` errors
