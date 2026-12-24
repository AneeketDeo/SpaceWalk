"""Token accounting and configurable spending-cap enforcement."""

from __future__ import annotations

from datetime import date
from pydantic import BaseModel, ConfigDict, Field


class SpendCapExceededError(RuntimeError):
    """Raised when a session or daily spending cap is reached."""


class PricingRateCard(BaseModel):
    """Token pricing rates (USD per 1M tokens) for Gemini 4 Live."""

    model_config = ConfigDict(extra="forbid")

    text_input_per_1m: float = 0.75
    text_output_per_1m: float = 4.50
    audio_input_per_1m: float = 3.00
    audio_output_per_1m: float = 12.00
    tokens_per_image: int = 258


class UsageTotals(BaseModel):
    """Cumulative token and cost counters."""

    model_config = ConfigDict(extra="forbid")

    text_input_tokens: int = 0
    text_output_tokens: int = 0
    audio_input_tokens: int = 0
    audio_output_tokens: int = 0
    images_sent: int = 0
    session_spend_usd: float = Field(default=0.0, ge=0.0)
    daily_spend_usd: float = Field(default=0.0, ge=0.0)


class SpendTracker:
    """Tracks estimated token spend against configurable session and daily caps."""

    def __init__(
        self,
        *,
        session_cap_usd: float = 2.00,
        daily_cap_usd: float = 10.00,
        rates: PricingRateCard | None = None,
    ) -> None:
        self.session_cap_usd = session_cap_usd
        self.daily_cap_usd = daily_cap_usd
        self.rates = rates or PricingRateCard()
        self.totals = UsageTotals()
        self._current_day = date.today()

    def _rollover_if_new_day(self) -> None:
        today = date.today()
        if today != self._current_day:
            self._current_day = today
            self.totals.daily_spend_usd = 0.0

    def estimate_cost(
        self,
        *,
        text_input_tokens: int = 0,
        text_output_tokens: int = 0,
        audio_input_tokens: int = 0,
        audio_output_tokens: int = 0,
        images: int = 0,
    ) -> float:
        image_tokens = images * self.rates.tokens_per_image
        return (
            ((text_input_tokens + image_tokens) / 1_000_000.0) * self.rates.text_input_per_1m
            + (text_output_tokens / 1_000_000.0) * self.rates.text_output_per_1m
            + (audio_input_tokens / 1_000_000.0) * self.rates.audio_input_per_1m
            + (audio_output_tokens / 1_000_000.0) * self.rates.audio_output_per_1m
        )

    def check_can_spend(self, additional_usd: float = 0.0) -> None:
        self._rollover_if_new_day()
        if self.totals.session_spend_usd + additional_usd > self.session_cap_usd:
            raise SpendCapExceededError(
                f"Session spend cap reached: ${self.totals.session_spend_usd:.4f} / ${self.session_cap_usd:.2f}"
            )
        if self.totals.daily_spend_usd + additional_usd > self.daily_cap_usd:
            raise SpendCapExceededError(
                f"Daily spend cap reached: ${self.totals.daily_spend_usd:.4f} / ${self.daily_cap_usd:.2f}"
            )

    def record_usage(
        self,
        *,
        text_input_tokens: int = 0,
        text_output_tokens: int = 0,
        audio_input_tokens: int = 0,
        audio_output_tokens: int = 0,
        images: int = 0,
    ) -> float:
        """Record token usage, return incremental USD cost, and enforce caps."""
        self._rollover_if_new_day()
        cost = self.estimate_cost(
            text_input_tokens=text_input_tokens,
            text_output_tokens=text_output_tokens,
            audio_input_tokens=audio_input_tokens,
            audio_output_tokens=audio_output_tokens,
            images=images,
        )
        self.totals.text_input_tokens += text_input_tokens
        self.totals.text_output_tokens += text_output_tokens
        self.totals.audio_input_tokens += audio_input_tokens
        self.totals.audio_output_tokens += audio_output_tokens
        self.totals.images_sent += images
        self.totals.session_spend_usd += cost
        self.totals.daily_spend_usd += cost
        self.check_can_spend(0.0)
        return cost
