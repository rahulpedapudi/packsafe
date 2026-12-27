"""`--perf` plumbing contract: structured summary + outcome snapshot.

The CLI section and the log-file summary must consume the SAME structured
summary (core `summarize_perf`), and the outcome must carry an immutable
snapshot — the live recorder/session are gone by render time.
"""

import logging
from datetime import UTC, datetime

import pytest
from packsafe_core.models.package import EcosystemType, PackageRequest
from packsafe_core.models.result import AnalysisOutcome
from packsafe_core.models.scoring import (
    Decision,
    RiskLevel,
    ScoreAttribution,
    ScoreResult,
)
from packsafe_core.pipeline.context import AnalysisContext
from packsafe_core.tracing import (
    COMPUTE_KIND,
    HTTP_KIND,
    PerfRecorder,
    SpanRecord,
    summarize_perf,
)


def _recorder() -> PerfRecorder:
    rec = PerfRecorder()
    rec.record("existence", 0.4)
    rec.record("repository", 0.6, outcome="degraded", detail="rate limited")
    rec.record("http:github", 0.5, kind=HTTP_KIND)
    rec.record("http:github", 0.3, kind=HTTP_KIND, outcome="failed")
    rec.record("http:osv", 0.2, kind=HTTP_KIND)
    rec.record("metric_extraction", 0.01, kind=COMPUTE_KIND)
    rec.record("category_scoring", 0.005, kind=COMPUTE_KIND)
    return rec


class TestSummarizePerf:
    def test_groups_sorts_and_aggregates(self):
        summary = summarize_perf(_recorder().spans(), wall_seconds=1.0)

        assert summary.wall_seconds == 1.0
        assert [s.name for s in summary.stages] == ["repository", "existence"]
        assert summary.bottleneck is not None
        assert summary.bottleneck.name == "repository"
        assert summary.stage_total_seconds == pytest.approx(1.0)

        github = next(r for r in summary.http if r.source == "http:github")
        assert github.calls == 2
        assert github.total_seconds == pytest.approx(0.8)
        assert github.avg_seconds == pytest.approx(0.4)
        assert github.outcomes == ("failed",)
        # HTTP rows sorted by total desc: github (0.8) before osv (0.2).
        assert [r.source for r in summary.http] == ["http:github", "http:osv"]

        assert summary.compute_total_seconds == pytest.approx(0.015)

    def test_wall_falls_back_to_stage_total(self):
        summary = summarize_perf(_recorder().spans())
        assert summary.wall_seconds == pytest.approx(1.0)

    def test_recorder_summary_matches_function(self):
        rec = _recorder()
        assert rec.summary(2.0).wall_seconds == 2.0
        assert rec.summary(2.0).stages == summarize_perf(rec.spans(), 2.0).stages

    def test_empty_spans(self):
        summary = summarize_perf([], wall_seconds=5.0)
        assert summary.bottleneck is None
        assert summary.stages == ()
        assert summary.http == ()

    def test_log_summary_format_preserved(self, caplog):
        # The log format is relied on by humans tailing the file; the refactor
        # onto summarize_perf must not change its shape.
        with caplog.at_level(logging.INFO):
            _recorder().log_summary(logging.getLogger("test-perf"), wall_seconds=1.0)
        text = caplog.text
        assert "PERFORMANCE SUMMARY | wall=1.000s" in text
        assert "PERFORMANCE BOTTLENECK | stage=repository" in text
        assert "perf stages | 2 span(s)" in text
        assert "perf network (nested within stages) | 3 span(s)" in text
        assert "calls=2" in text
        assert "perf scoring (nested within pipeline) | 2 span(s)" in text


def _score() -> ScoreResult:
    return ScoreResult(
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


class TestOutcomeSnapshot:
    def test_defaults_are_empty_not_missing(self):
        outcome = AnalysisOutcome(
            score=_score(),
            context=AnalysisContext(
                request=PackageRequest(name="requests", ecosystem=EcosystemType.pypi)
            ),
        )
        assert outcome.perf_spans == ()
        assert outcome.duration_seconds == 0.0
        assert outcome.cache_hits == 0
        assert dict(outcome.live_requests_by_host) == {}

    def test_live_hosts_copied_and_readonly(self):
        live = {"api.github.com": 3}
        outcome = AnalysisOutcome(
            score=_score(),
            context=AnalysisContext(
                request=PackageRequest(name="requests", ecosystem=EcosystemType.pypi)
            ),
            live_requests_by_host=live,
        )
        live["api.github.com"] = 999  # caller mutates its dict afterwards...
        assert outcome.live_requests_by_host["api.github.com"] == 3  # ...no effect
        with pytest.raises(TypeError):
            outcome.live_requests_by_host["x"] = 1  # type: ignore[index]

    def test_spans_snapshot_is_tuple(self):
        spans = (SpanRecord(name="repository", kind="stage", seconds=0.6),)
        outcome = AnalysisOutcome(
            score=_score(),
            context=AnalysisContext(
                request=PackageRequest(name="requests", ecosystem=EcosystemType.pypi)
            ),
            perf_spans=spans,
            duration_seconds=1.0,
        )
        assert outcome.perf_spans == spans
        assert isinstance(outcome.perf_spans, tuple)
