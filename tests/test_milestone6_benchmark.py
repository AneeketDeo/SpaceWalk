"""Milestone 6 benchmark test verifying all 20 benchmark tasks pass with 0 wrong actions."""

from __future__ import annotations

from pathlib import Path

import pytest

from benchmarks.run_benchmark import run_benchmark


@pytest.mark.asyncio
async def test_twenty_task_benchmark_passes_with_zero_wrong_actions(tmp_path: Path) -> None:
    out_file = tmp_path / "bench.json"
    summary = await run_benchmark(output_path=out_file)

    assert summary.total_tasks == 20
    assert summary.passed_tasks == 20
    assert summary.success_rate == 1.0
    assert summary.total_wrong_actions == 0
    assert summary.avg_seconds_per_step >= 0.0
    assert summary.total_estimated_cost_usd > 0.0
    assert out_file.exists()
