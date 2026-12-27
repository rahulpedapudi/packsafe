"""Phase 5 contract: `analyze_many` dedupe, isolation, bounds, ownership.

`_run_one` is stubbed (the per-package pipeline is covered elsewhere); these
tests pin the *batch* semantics the audit CLI will rely on: canonical dedupe,
input-order results, failures as data, a hard concurrency bound, optional
per-package deadlines, progress callbacks, and one shared session.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock

import pytest
from packsafe_core.exceptions import PackageNotFoundError
from packsafe_core.models.package import EcosystemType, PackageRequest
from packsafe_core.models.result import AnalysisOutcome
from packsafe_core.models.scoring import (
    Decision,
    RiskLevel,
    ScoreAttribution,
    ScoreResult,
)
from packsafe_core.pipeline.analysis import AnalysisPipeline
from packsafe_core.pipeline.context import AnalysisContext


def _outcome(name: str) -> AnalysisOutcome:
    return AnalysisOutcome(
        score=ScoreResult(
            package_name=name,
            ecosystem="pypi",
            version="1.0.0",
            final_score=90.0,
            base_score=90.0,
            risk_level=RiskLevel.SAFE,
            decision=Decision.ALLOW,
            confidence=90.0,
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
        ),
        context=AnalysisContext(
            request=PackageRequest(name=name, ecosystem=EcosystemType.pypi)
        ),
    )


def _req(name: str, version: str | None = None) -> PackageRequest:
    return PackageRequest(
        name=name, version=version, ecosystem=EcosystemType.pypi
    )


@pytest.fixture
def pipeline() -> AnalysisPipeline:
    return AnalysisPipeline()


def _stub_run_one(pipeline, side_effect=None):
    """Replace the per-package runner; returns the AsyncMock for assertions."""
    mock = AsyncMock(side_effect=side_effect or (lambda req, *, http_session: _outcome(req.name)))
    pipeline._run_one = mock  # type: ignore[method-assign]
    return mock


class TestAnalyzeMany:
    @pytest.mark.asyncio
    async def test_dedupes_canonical_names_preserving_order(self, pipeline):
        mock = _stub_run_one(pipeline)
        results = await pipeline.analyze_many(
            [_req("Requests"), _req("requests"), _req("flask"), _req("Requests")]
        )
        assert [r.request.name for r in results] == ["Requests", "flask"]
        assert all(r.ok for r in results)
        assert mock.await_count == 2

    @pytest.mark.asyncio
    async def test_same_name_different_version_not_deduped(self, pipeline):
        mock = _stub_run_one(pipeline)
        results = await pipeline.analyze_many(
            [_req("requests", "2.32.0"), _req("requests", "2.19.1")]
        )
        assert len(results) == 2
        assert mock.await_count == 2

    @pytest.mark.asyncio
    async def test_empty_input_returns_empty(self, pipeline):
        assert await pipeline.analyze_many([]) == []

    @pytest.mark.asyncio
    async def test_failure_is_captured_not_raised(self, pipeline):
        def side_effect(req, *, http_session):
            if req.name == "nope":
                raise PackageNotFoundError(req.name, "pypi")
            return _outcome(req.name)

        _stub_run_one(pipeline, side_effect)
        results = await pipeline.analyze_many([_req("requests"), _req("nope"), _req("flask")])

        assert [r.ok for r in results] == [True, False, True]
        assert isinstance(results[1].error, PackageNotFoundError)
        assert results[1].outcome is None

    @pytest.mark.asyncio
    async def test_concurrency_bound_respected(self, pipeline):
        active = 0
        peak = 0

        async def tracked(req, *, http_session):
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            try:
                await asyncio.sleep(0.02)
                return _outcome(req.name)
            finally:
                active -= 1

        _stub_run_one(pipeline, tracked)
        results = await pipeline.analyze_many(
            [_req(f"pkg{i}") for i in range(8)], concurrency=2
        )
        assert all(r.ok for r in results)
        assert peak <= 2

    @pytest.mark.asyncio
    async def test_per_package_timeout_captured(self, pipeline):
        async def slow(req, *, http_session):
            if req.name == "slow":
                await asyncio.sleep(10)
            return _outcome(req.name)

        _stub_run_one(pipeline, slow)
        results = await pipeline.analyze_many(
            [_req("slow"), _req("fast")], per_package_timeout=0.05
        )
        assert results[0].ok is False
        assert isinstance(results[0].error, TimeoutError)
        assert results[1].ok is True

    @pytest.mark.asyncio
    async def test_progress_callback_counts_to_total(self, pipeline):
        _stub_run_one(pipeline)
        seen: list[tuple[int, int]] = []
        await pipeline.analyze_many(
            [_req("a"), _req("b"), _req("A")],  # dedupe -> total 2
            on_progress=lambda done, total: seen.append((done, total)),
        )
        assert seen == [(1, 2), (2, 2)]

    @pytest.mark.asyncio
    async def test_broken_progress_callback_does_not_kill_batch(self, pipeline):
        _stub_run_one(pipeline)

        def boom(done, total):
            raise RuntimeError("ui exploded")

        results = await pipeline.analyze_many([_req("a")], on_progress=boom)
        assert results[0].ok

    @pytest.mark.asyncio
    async def test_shared_injected_session_not_closed(self, pipeline):
        seen_sessions = []

        async def capture(req, *, http_session):
            seen_sessions.append(http_session)
            return _outcome(req.name)

        _stub_run_one(pipeline, capture)
        fake_session = MagicMock()
        fake_session.aclose = AsyncMock()
        await pipeline.analyze_many(
            [_req("a"), _req("b")], http_session=fake_session
        )
        assert seen_sessions == [fake_session, fake_session]  # ONE shared session
        fake_session.aclose.assert_not_called()  # caller owns it

    @pytest.mark.asyncio
    async def test_default_session_created_and_closed(self, pipeline, monkeypatch):
        _stub_run_one(pipeline)
        created = []

        class FakeSession:
            def __init__(self, **kw):
                created.append(self)
                self.aclose = AsyncMock()

        monkeypatch.setattr(
            "packsafe_core.pipeline.analysis.HttpSession", FakeSession
        )
        await pipeline.analyze_many([_req("a")])
        assert len(created) == 1
        created[0].aclose.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_invalid_arguments_rejected(self, pipeline):
        with pytest.raises(ValueError, match="concurrency"):
            await pipeline.analyze_many([_req("a")], concurrency=0)
        with pytest.raises(ValueError, match="per_package_timeout"):
            await pipeline.analyze_many([_req("a")], per_package_timeout=0)

    @pytest.mark.asyncio
    async def test_cancellation_propagates(self, pipeline):
        async def hang(req, *, http_session):
            await asyncio.sleep(60)
            return _outcome(req.name)  # pragma: no cover - never reached

        _stub_run_one(pipeline, hang)
        task = asyncio.create_task(pipeline.analyze_many([_req("a"), _req("b")]))
        await asyncio.sleep(0.05)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
