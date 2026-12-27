"""Phase 1 tests: perf recorders are run-scoped, not process-global.

The old module-global ``perf`` (reset per run) meant two concurrent analyses
would reset and interleave each other's spans. These tests pin the new
contract: inside ``perf_scope`` everything records into that scope's recorder,
concurrent scopes stay separate, and exiting a scope restores the previous one.
"""

import asyncio
import logging

import pytest
from packsafe_core.tracing import (
    PerfRecorder,
    current_perf,
    perf,
    perf_scope,
    reset_current_perf,
    set_current_perf,
    stage_trace,
)

logger = logging.getLogger(__name__)


class TestPerfScope:
    def test_records_into_scope_recorder(self):
        with perf_scope() as recorder:
            current_perf().record("stage-x", 0.25)
            assert [s.name for s in recorder.spans()] == ["stage-x"]

    def test_scope_restores_previous_recorder(self):
        outer = PerfRecorder()
        token = set_current_perf(outer)
        try:
            with perf_scope() as inner:
                assert current_perf() is inner
            # Exiting the inner scope must restore the outer recorder, not None.
            assert current_perf() is outer
        finally:
            reset_current_perf(token)

    def test_fallback_outside_scope_is_legacy_global(self):
        # Code outside a pipeline run (standalone collectors/tests) still records
        # somewhere instead of crashing: the legacy module-global fallback.
        assert current_perf() is perf
        perf.reset()

    @pytest.mark.asyncio
    async def test_concurrent_scopes_do_not_mix_spans(self):
        """The Phase 1 acceptance test: two overlapping runs, two summaries."""

        async def run(label: str, delay: float) -> PerfRecorder:
            with perf_scope() as recorder:
                current_perf().record(f"{label}-before", 0.1)
                await asyncio.sleep(delay)  # force overlap with the other run
                current_perf().record(f"{label}-after", 0.2)
                return recorder

        rec_a, rec_b = await asyncio.gather(run("a", 0.05), run("b", 0.01))

        assert [s.name for s in rec_a.spans()] == ["a-before", "a-after"]
        assert [s.name for s in rec_b.spans()] == ["b-before", "b-after"]

    @pytest.mark.asyncio
    async def test_stage_trace_records_into_current_scope(self):
        with perf_scope() as recorder, stage_trace("example-stage", logger):
            pass
        assert [s.name for s in recorder.spans()] == ["example-stage"]

    def test_scope_restores_even_on_exception(self):
        with pytest.raises(RuntimeError, match="boom"), perf_scope():
            raise RuntimeError("boom")
        assert current_perf() is perf
