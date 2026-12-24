"""Adaptive noise gate, echo-barge-in guard, and local personal voiceprint matcher."""

from __future__ import annotations

import json
import math
import struct
from pathlib import Path
from typing import Iterable

from pydantic import BaseModel, ConfigDict, Field


class VoiceProfile(BaseModel):
    """Compact local spectral + pitch fingerprint of the user's voice (never sent to cloud)."""

    model_config = ConfigDict(extra="forbid")

    feature_vector: list[float] = Field(min_length=8, max_length=16)
    rms_reference: float = Field(gt=0.0)
    similarity_threshold: float = Field(default=0.55, ge=0.3, le=0.98)


def _pcm16_to_floats(pcm_bytes: bytes) -> list[float]:
    count = len(pcm_bytes) // 2
    if count == 0:
        return []
    samples = struct.unpack(f"<{count}h", pcm_bytes[: count * 2])
    return [s / 32768.0 for s in samples]


def compute_rms(pcm_bytes: bytes) -> float:
    samples = _pcm16_to_floats(pcm_bytes)
    if not samples:
        return 0.0
    return math.sqrt(sum(s * s for s in samples) / len(samples))


def extract_voice_features(pcm_bytes: bytes, sample_rate: int = 16_000) -> list[float]:
    """Extract an 8-dim normalized vocal feature vector (ZCR + 7 Goertzel vocal-band energies)."""
    samples = _pcm16_to_floats(pcm_bytes)
    n = len(samples)
    if n < 64:
        return [0.0] * 8

    # 1. Zero-crossing rate
    zc = sum(1 for i in range(1, n) if (samples[i - 1] >= 0) != (samples[i] >= 0))
    zcr = zc / n

    # 2. Vocal formant/fundamental band energies via Goertzel (120 Hz .. 3200 Hz)
    # Downsample slice to <= 512 samples for sub-millisecond pure-Python execution
    step = max(1, n // 512)
    sub = samples[::step]
    eff_sr = sample_rate / step
    sub_n = len(sub)

    freqs = (120.0, 220.0, 360.0, 600.0, 1000.0, 1600.0, 2600.0)
    bands: list[float] = []
    for freq in freqs:
        omega = 2.0 * math.pi * freq / eff_sr
        coeff = 2.0 * math.cos(omega)
        s0 = s1 = s2 = 0.0
        for x in sub:
            s0 = x + coeff * s1 - s2
            s2 = s1
            s1 = s0
        power = max(0.0, s1 * s1 + s2 * s2 - coeff * s1 * s2)
        bands.append(math.log1p(power / max(1, sub_n) * 1000.0))

    vec = [zcr * 4.0, *bands]
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


class SpeakerVoiceGate:
    """Filters room background noise, speaker echo, and non-owner voices before streaming mic audio."""

    def __init__(
        self,
        *,
        profile_path: Path | None = None,
        only_my_voice: bool = False,
        base_noise_floor: float = 0.012,
        speech_multiplier: float = 2.0,
        speaking_echo_multiplier: float = 4.2,
        hangover_chunks: int = 10,
    ) -> None:
        self.profile_path = profile_path or Path("config/voice_profile.json")
        self.only_my_voice = only_my_voice
        self.noise_floor = base_noise_floor
        self.speech_multiplier = speech_multiplier
        self.speaking_echo_multiplier = speaking_echo_multiplier
        self.hangover_chunks = hangover_chunks
        self.last_rms: float = 0.0

        self._hangover_left = 0
        self.profile: VoiceProfile | None = self._load_profile()
        if self.profile is not None:
            # Cap overly strict legacy thresholds so user's consonants aren't dropped
            if self.profile.similarity_threshold > 0.60:
                self.profile.similarity_threshold = 0.55
            self.only_my_voice = True

    @property
    def ambient_db(self) -> int:
        """Approximate ambient room noise level in dB for HUD telemetry."""
        val = max(1e-5, self.noise_floor)
        return max(8, min(85, int(round(20.0 * math.log10(val / 0.0005)))))

    def _load_profile(self) -> VoiceProfile | None:
        if not self.profile_path.exists():
            return None
        try:
            data = json.loads(self.profile_path.read_text(encoding="utf-8"))
            return VoiceProfile.model_validate(data)
        except Exception:
            return None

    def save_profile(self, profile: VoiceProfile) -> None:
        self.profile = profile
        self.only_my_voice = True
        self.profile_path.parent.mkdir(parents=True, exist_ok=True)
        self.profile_path.write_text(profile.model_dump_json(indent=2), encoding="utf-8")

    def enroll_from_chunks(self, pcm_chunks: Iterable[bytes]) -> VoiceProfile:
        """Build and save a personal VoiceProfile from enrolled speech PCM chunks."""
        vecs: list[list[float]] = []
        rms_vals: list[float] = []
        for chunk in pcm_chunks:
            rms = compute_rms(chunk)
            if rms > 0.01:
                vecs.append(extract_voice_features(chunk))
                rms_vals.append(rms)

        if not vecs:
            raise ValueError("No clear speech detected during enrollment. Please speak closer to the mic.")

        dim = len(vecs[0])
        avg = [sum(v[i] for v in vecs) / len(vecs) for i in range(dim)]
        norm = math.sqrt(sum(x * x for x in avg)) or 1.0
        normalized = [round(x / norm, 6) for x in avg]
        profile = VoiceProfile(
            feature_vector=normalized,
            rms_reference=round(sum(rms_vals) / len(rms_vals), 6),
        )
        self.save_profile(profile)
        return profile

    def should_forward_chunk(self, pcm_bytes: bytes, *, assistant_speaking: bool = False) -> bool:
        """Return True only if chunk is real speech (and matches enrolled user voice when enabled)."""
        rms = compute_rms(pcm_bytes)
        self.last_rms = rms

        # Slowly adapt ambient noise floor when below speech threshold
        mult = self.speaking_echo_multiplier if assistant_speaking else self.speech_multiplier
        threshold = max(0.012, self.noise_floor * mult)

        if rms < threshold:
            # Update ambient noise floor gently when assistant is quiet
            if not assistant_speaking:
                self.noise_floor = max(0.005, min(0.08, self.noise_floor * 0.96 + rms * 0.04))
            if self._hangover_left > 0 and not assistant_speaking:
                self._hangover_left -= 1
                return True
            return False

        # Above energy threshold -> check personal voiceprint if enabled & enrolled
        if self.only_my_voice and self.profile is not None:
            feats = extract_voice_features(pcm_bytes)
            sim = cosine_similarity(feats, self.profile.feature_vector)
            if sim < self.profile.similarity_threshold:
                return False

        self._hangover_left = self.hangover_chunks
        return True
