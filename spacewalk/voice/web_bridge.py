"""Localhost WebSocket Web Audio bridge giving Spacewalk browser-grade WebRTC AEC/NS/AGC & smooth 24 kHz playback."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from http import HTTPStatus
from pathlib import Path
from typing import Any

from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed
from websockets.http11 import Request, Response

from spacewalk.browser.bridge import open_url_in_preferred_browser


_WEB_DIR = Path(__file__).resolve().parent / "web"
_FILES = {
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/mic-worklet.js": ("mic-worklet.js", "text/javascript"),
}
_REPLACED_CODE = 4000


class _ConnectedPage:
    def __init__(self, connection: ServerConnection) -> None:
        self.connection = connection
        self.outbox: asyncio.Queue[str | bytes] = asyncio.Queue()
        self.closed = asyncio.Event()


class WebAudioBridge:
    """Serves a strict localhost-only Web Audio duplex page (WebRTC AEC + sample-accurate playback)."""

    def __init__(
        self,
        *,
        port: int = 8765,
        on_toggle: Callable[[], None] | None = None,
        on_mic_status: Callable[[bool, str], None] | None = None,
    ) -> None:
        self.port = port
        self._on_toggle = on_toggle
        self._on_mic_status = on_mic_status
        self._server: Server | None = None
        self._page: _ConnectedPage | None = None
        self._page_joined = asyncio.Event()
        self._listening: bool = False
        self.mic_queue: asyncio.Queue[bytes] = asyncio.Queue(maxsize=120)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    @property
    def is_page_connected(self) -> bool:
        return self._page is not None

    async def start(self) -> None:
        if self._server is not None:
            return
        self._server = await serve(
            self._handle_ws,
            "127.0.0.1",
            self.port,
            origins=[self.url, f"http://localhost:{self.port}"],
            process_request=self._handle_http,
            compression=None,
            max_size=2**16,
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def ensure_page(self, timeout_sec: float = 12.0) -> bool:
        """Open the local audio engine tab in Brave if not already connected."""
        if self._page_joined.is_set():
            return True
        await asyncio.to_thread(open_url_in_preferred_browser, self.url)
        try:
            await asyncio.wait_for(self._page_joined.wait(), timeout=timeout_sec)
            return True
        except asyncio.TimeoutError:
            return False

    async def set_listening(self, enabled: bool) -> bool:
        self._listening = enabled
        if enabled:
            ok = await self.ensure_page()
            if not ok:
                return False
            while not self.mic_queue.empty():
                try:
                    self.mic_queue.get_nowait()
                except asyncio.QueueEmpty:
                    break
            self._send_json({"type": "listen"})
            return True
        self._send_json({"type": "status", "status": "idle", "error": None})
        return True

    def play(self, pcm_bytes: bytes) -> None:
        """Send 24 kHz int16 PCM directly to browser's Web Audio scheduler."""
        if self._page is not None and pcm_bytes:
            self._page.outbox.put_nowait(pcm_bytes)

    def clear_playback(self) -> None:
        """Instantly stop all scheduled Web Audio buffers on barge-in interruption."""
        self._send_json({"type": "interrupted"})

    def _send_json(self, event: dict[str, Any]) -> None:
        if self._page is not None:
            self._page.outbox.put_nowait(json.dumps(event))

    def _handle_http(self, connection: ServerConnection, request: Request) -> Response | None:
        if request.headers.get("Host") not in {
            f"127.0.0.1:{self.port}",
            f"localhost:{self.port}",
        }:
            return connection.respond(HTTPStatus.FORBIDDEN, "Forbidden\n")
        path = request.path.partition("?")[0]
        if path == "/ws":
            return None
        if path not in _FILES:
            return connection.respond(HTTPStatus.NOT_FOUND, "Not found\n")
        filename, content_type = _FILES[path]
        resp = connection.respond(
            HTTPStatus.OK, (_WEB_DIR / filename).read_text(encoding="utf-8")
        )
        del resp.headers["Content-Type"]
        resp.headers["Content-Type"] = f"{content_type}; charset=utf-8"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; "
            f"connect-src 'self' ws://127.0.0.1:{self.port} ws://localhost:{self.port}; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )
        return resp

    async def _handle_ws(self, connection: ServerConnection) -> None:
        if connection.request is None or connection.request.path != "/ws":
            return
        page = _ConnectedPage(connection)
        prev, self._page = self._page, page
        self._page_joined.set()
        if self._listening:
            self._send_json({"type": "listen"})
        else:
            self._send_json({"type": "status", "status": "idle", "error": None})

        sender = asyncio.create_task(self._send_outbox(page))
        try:
            if prev is not None:
                prev.closed.set()
                await prev.connection.close(_REPLACED_CODE, "Opened in another tab")
            async for message in connection:
                self._handle_message(message)
        except ConnectionClosed:
            pass
        finally:
            sender.cancel()
            page.closed.set()
            if self._page is page:
                self._page = None
                self._page_joined.clear()

    @staticmethod
    async def _send_outbox(page: _ConnectedPage) -> None:
        try:
            while True:
                await page.connection.send(await page.outbox.get())
        except ConnectionClosed:
            pass

    def _handle_message(self, message: str | bytes) -> None:
        if isinstance(message, bytes):
            if self.mic_queue.full():
                try:
                    self.mic_queue.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            self.mic_queue.put_nowait(message)
            return
        event = json.loads(message)
        kind = event.get("type")
        if kind == "toggle" and self._on_toggle is not None:
            self._on_toggle()
        elif kind == "mic" and self._on_mic_status is not None:
            err = str(event.get("error") or "")
            self._on_mic_status(not bool(err), err)
