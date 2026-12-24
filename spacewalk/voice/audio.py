"""Standalone native Windows VoiceController (zero browser dependency) with smooth playback & echo guard."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from typing import Any

from spacewalk.voice.speaker_gate import SpeakerVoiceGate, VoiceProfile


MIC_SAMPLE_RATE = 16_000  # Gemini Live API input: 16-bit PCM 16 kHz mono
SPEAKER_SAMPLE_RATE = 24_000  # Gemini Live API output: 16-bit PCM 24 kHz mono
_BYTES_PER_SAMPLE = 2  # int16 mono
_PREBUFFER_BYTES = int(SPEAKER_SAMPLE_RATE * _BYTES_PER_SAMPLE * 0.22)  # 220 ms smooth jitter buffer
_EMPTY_CALLBACKS_BEFORE_UNPRIME = 12  # ~480 ms grace so natural pauses never stutter


class VoiceController:
    """100% standalone native Windows duplex voice controller (no browser required)."""

    def __init__(
        self,
        *,
        on_mic_chunk: Callable[[bytes], None] | None = None,
        on_state_change: Callable[[bool], None] | None = None,
        voice_gate: SpeakerVoiceGate | None = None,
    ) -> None:
        self._on_mic_chunk = on_mic_chunk
        self._on_state_change = on_state_change
        self.voice_gate = voice_gate or SpeakerVoiceGate()

        self._lock = threading.Lock()
        self._buf_lock = threading.Lock()
        self._play_buf = bytearray()
        self._primed: bool = False
        self._empty_callbacks: int = 0
        self._last_audio_out_ts: float = 0.0
        self._enabled: bool = False
        self._in_stream: Any = None
        self._out_stream: Any = None
        self.audio_available: bool = True
        self.last_error: str = ""

    @property
    def enabled(self) -> bool:
        return self._enabled

    @property
    def is_speaking(self) -> bool:
        """True while assistant audio is playing OR within 500 ms room-reverb echo tail."""
        with self._buf_lock:
            if len(self._play_buf) > 0:
                return True
        return (time.monotonic() - self._last_audio_out_ts) < 0.50

    def toggle(self) -> bool:
        return self.set_enabled(not self._enabled)

    def set_enabled(self, enabled: bool) -> bool:
        with self._lock:
            if enabled == self._enabled:
                return self._enabled
            if enabled:
                self.clear_playback_buffer()
                self._start_streams()
                self._enabled = True
            else:
                self._stop_streams()
                self.clear_playback_buffer()
                self._enabled = False
            state = self._enabled

        if self._on_state_change is not None:
            self._on_state_change(state)
        return state

    def play_pcm(self, pcm_bytes: bytes) -> None:
        """Non-blocking enqueue of 24 kHz 16-bit mono PCM into the smooth playback buffer."""
        if not self._enabled or not pcm_bytes:
            return
        with self._buf_lock:
            self._play_buf.extend(pcm_bytes)
            self._last_audio_out_ts = time.monotonic()

    def clear_playback_buffer(self) -> None:
        """Immediately flush queued audio (on barge-in interruption or mute)."""
        with self._buf_lock:
            self._play_buf.clear()
            self._primed = False
            self._empty_callbacks = 0

    def enroll_user_voice(self, duration_sec: float = 3.0) -> VoiceProfile:
        """Record `duration_sec` of the user's voice and save a local VoiceProfile."""
        import sounddevice as sd  # type: ignore[import-untyped]

        chunks: list[bytes] = []
        done = threading.Event()
        target_chunks = max(5, int(duration_sec / 0.1))

        def _rec_cb(indata, _frames, _time_info, _status) -> None:
            chunks.append(bytes(indata))
            if len(chunks) >= target_chunks:
                done.set()

        stream = sd.RawInputStream(
            samplerate=MIC_SAMPLE_RATE,
            channels=1,
            dtype="int16",
            blocksize=1600,
            callback=_rec_cb,
        )
        stream.start()
        try:
            done.wait(timeout=duration_sec + 1.5)
        finally:
            stream.stop()
            stream.close()

        return self.voice_gate.enroll_from_chunks(chunks)

    def _start_streams(self) -> None:
        try:
            import sounddevice as sd  # type: ignore[import-untyped]

            def _mic_cb(indata, _frames, _time_info, _status) -> None:
                if not self._enabled or self._on_mic_chunk is None:
                    return
                raw = bytes(indata)
                # Hard acoustic echo mute while Spacewalk is speaking out of laptop speakers:
                # sends clean digital silence so Spacewalk can NEVER hear or interrupt itself.
                if self.is_speaking:
                    self._on_mic_chunk(b"\x00" * len(raw))
                    return
                if self.voice_gate.should_forward_chunk(raw, assistant_speaking=False):
                    self._on_mic_chunk(raw)
                else:
                    self._on_mic_chunk(b"\x00" * len(raw))

            def _speaker_cb(outdata, frames, _time_info, _status) -> None:
                needed = frames * _BYTES_PER_SAMPLE
                with self._buf_lock:
                    if not self._primed:
                        if len(self._play_buf) < _PREBUFFER_BYTES:
                            outdata[:] = b"\x00" * needed
                            return
                        self._primed = True
                        self._empty_callbacks = 0

                    avail = len(self._play_buf)
                    if avail >= needed:
                        outdata[:] = bytes(self._play_buf[:needed])
                        del self._play_buf[:needed]
                        self._empty_callbacks = 0
                        self._last_audio_out_ts = time.monotonic()
                    elif avail > 0:
                        outdata[:avail] = bytes(self._play_buf)
                        outdata[avail:] = b"\x00" * (needed - avail)
                        self._play_buf.clear()
                        self._empty_callbacks = 0
                        self._last_audio_out_ts = time.monotonic()
                    else:
                        outdata[:] = b"\x00" * needed
                        self._empty_callbacks += 1
                        if self._empty_callbacks >= _EMPTY_CALLBACKS_BEFORE_UNPRIME:
                            self._primed = False

            self._in_stream = sd.RawInputStream(
                samplerate=MIC_SAMPLE_RATE,
                channels=1,
                dtype="int16",
                blocksize=640,  # 40 ms chunks matching Gemini Live best practice
                latency="low",
                callback=_mic_cb,
            )
            self._out_stream = sd.RawOutputStream(
                samplerate=SPEAKER_SAMPLE_RATE,
                channels=1,
                dtype="int16",
                blocksize=960,  # 40 ms smooth callback cadence
                latency="high",  # larger OS audio buffer prevents Windows MME/WASAPI underruns
                callback=_speaker_cb,
            )
            self._in_stream.start()
            self._out_stream.start()
            self.audio_available = True
            self.last_error = ""
        except Exception as exc:
            self.audio_available = False
            self.last_error = str(exc)
            self._stop_streams()

    def _stop_streams(self) -> None:
        for stream_attr in ("_in_stream", "_out_stream"):
            stream = getattr(self, stream_attr)
            if stream is not None:
                try:
                    stream.stop()
                    stream.close()
                except Exception:
                    pass
                setattr(self, stream_attr, None)

    def close(self) -> None:
        self.set_enabled(False)
