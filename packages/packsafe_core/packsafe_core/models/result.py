"""Composite results returned by the analysis pipeline."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from ..pipeline.context import AnalysisContext
from ..tracing import SpanRecord
from .scoring import ScoreResult


@dataclass(frozen=True)
class AnalysisOutcome:
    """A finished analysis: the immutable score together with the evidence behind it.

    ``ScoreResult`` is enough to rank a package, but anything that has to *explain* the
    verdict - a CLI report, an API response - needs the underlying evidence too: which
    popular package the name imitates, how active the repository is, where in the
    archive the suspicious code lives. The score deliberately carries only derived
    numbers, so explainers read those details from here instead of re-fetching them.

    The perf fields are the same idea for timing: snapshotted tuples taken
    while the run's recorder/session were still alive (the pipeline's
    finally-block discards both right after). Presentation code (the CLI's
    ``--perf`` section) reads these; it must never reach back into live
    run state. All default empty/zero so outcomes constructed by hand
    (tests, older callers) simply have no perf section to show.
    """

    score: ScoreResult
    context: AnalysisContext = field(repr=False)
    perf_spans: tuple[SpanRecord, ...] = ()
    duration_seconds: float = 0.0
    cache_hits: int = 0
    cache_misses: int = 0
    # Live (uncached) fetches per host — distinguishes "fast because cached"
    # from "fast because the network was fast" in a perf report.
    live_requests_by_host: Mapping[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        # Frozen-by-convention like MetricDefinition: copy into a read-only
        # view so a caller mutating its dict afterwards can't rewrite history.
        if isinstance(self.live_requests_by_host, dict):
            object.__setattr__(
                self,
                "live_requests_by_host",
                MappingProxyType(dict(self.live_requests_by_host)),
            )
