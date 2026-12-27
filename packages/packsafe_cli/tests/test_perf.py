"""`--perf`: the performance section is presentation over a finished outcome.

Two contracts pinned here:
1. Rendering shows wall time, bottleneck, stages, network aggregates, cache
   stats and scoring cost — from the outcome snapshot only.
2. The flag itself is inert plumbing: `analyze --perf` renders the section
   after the report, and without the flag it renders nothing. It must never
   change the verdict path (same separation as --explain).
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from packsafe_cli.display.perf import render_perf
from packsafe_core.models.package import EcosystemType, PackageRequest
from packsafe_core.models.result import AnalysisOutcome
from packsafe_core.models.scoring import (
    Decision,
    RiskLevel,
    ScoreAttribution,
    ScoreResult,
)
from packsafe_core.pipeline.context import AnalysisContext
from packsafe_core.tracing import COMPUTE_KIND, HTTP_KIND, STAGE_KIND, SpanRecord
from rich.console import Console


def _outcome(**perf_kwargs) -> AnalysisOutcome:
    score = ScoreResult(
        package_name="requests",
        ecosystem="pypi",
        version="2.34.2",
        final_score=94.0,
        base_score=94.0,
        risk_level=RiskLevel.SAFE,
        decision=Decision.ALLOW,
        confidence=87.0,
        categories={},
        findings=(),
        gates=(),
        attribution=ScoreAttribution(
            category_contributions={},
            metric_attributions=(),
            top_positive_signals=(),
            top_negative_signals=(),
            primary_recommendation="",
        ),
        analyzed_at=datetime(2026, 12, 27, tzinfo=UTC),
        engine_version="1.0.0",
        config_version="2026-09-v1.2",
        config_sha256="abc123",
    )
    spans = (
        SpanRecord(name="existence", kind=STAGE_KIND, seconds=0.4),
        SpanRecord(name="repository", kind=STAGE_KIND, seconds=0.6, outcome="degraded", detail="slow"),
        SpanRecord(name="http:github", seconds=0.5, kind=HTTP_KIND),
        SpanRecord(name="http:github", seconds=0.3, kind=HTTP_KIND, outcome="failed"),
        SpanRecord(name="http:osv", seconds=0.2, kind=HTTP_KIND),
        SpanRecord(name="metric_extraction", seconds=0.01, kind=COMPUTE_KIND),
    )
    return AnalysisOutcome(
        score=score,
        context=AnalysisContext(
            request=PackageRequest(name="requests", ecosystem=EcosystemType.pypi)
        ),
        perf_spans=spans,
        duration_seconds=1.0,
        cache_hits=3,
        cache_misses=4,
        live_requests_by_host={"api.github.com": 1},
        **perf_kwargs,
    )


@pytest.fixture
def console() -> Console:
    return Console(width=100, force_terminal=True, no_color=True, record=True)


class TestRenderPerf:
    def test_shows_wall_bottleneck_stages_network_cache_scoring(self, console):
        render_perf(console, _outcome())
        out = console.export_text()

        assert "Performance" in out
        assert "repository" in out
        assert "60% of wall" in out  # bottleneck share: 0.6s of 1.0s
        assert "http:github" in out
        assert "2 calls" in out
        assert "failed" in out  # non-ok HTTP outcome surfaced
        assert "3 hits" in out and "4 misses" in out
        assert "api.github.com=1" in out
        assert "Scoring compute" in out
        assert "Full trace:" in out

    def test_no_spans_renders_placeholder_not_crash(self, console):
        outcome = AnalysisOutcome(
            score=_outcome().score,
            context=AnalysisContext(
                request=PackageRequest(name="requests", ecosystem=EcosystemType.pypi)
            ),
        )
        render_perf(console, outcome)
        assert "No perf data recorded" in console.export_text()


class TestAnalyzeFlagWiring:
    def test_perf_flag_renders_after_report(self, monkeypatch):
        import packsafe_cli.commands.analyze as analyze_cmd

        calls: list[str] = []
        monkeypatch.setattr(
            analyze_cmd, "run_analysis", lambda *a, **k: _outcome()
        )
        monkeypatch.setattr(
            analyze_cmd, "render_report", lambda *a, **k: calls.append("report")
        )
        monkeypatch.setattr(
            analyze_cmd, "render_perf", lambda *a, **k: calls.append("perf")
        )
        monkeypatch.setattr(analyze_cmd, "log_verdict", lambda outcome: None)

        analyze_cmd.analyze("requests", perf=True)
        analyze_cmd.analyze("requests")  # default: no perf section

        assert calls == ["report", "perf", "report"]
