import asyncio
import logging
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from packaging.utils import canonicalize_name

from ..db.cache import ResponseCacheStore
from ..exceptions import PackageNotFoundError
from ..models.package import PackageRequest
from ..models.result import AnalysisOutcome
from ..models.scoring import ScoreResult
from ..scoring.engine import ScoreEngine
from ..sources.http_session import HttpSession
from ..sources.pypi import PyPIRegistry
from ..tracing import (
    PerfRecorder,
    current_perf,
    fmt_duration,
    fmt_fields,
    reset_current_perf,
    set_current_perf,
)
from .context import AnalysisContext
from .coverage import compute_coverage_tier
from .stages.archive import ArchiveStage
from .stages.dependency import DependencyStage
from .stages.existence import ExistenceStage
from .stages.identity import IdentityStage
from .stages.license import LicenseStage
from .stages.repository import RepositoryStage
from .stages.vulnerability import VulnerabilityStage

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class BatchItemResult:
    """One package's result inside an ``analyze_many`` batch.

    Exactly one of `outcome`/`error` is set: analysis failures (not found,
    registry down, per-package timeout, unexpected crash) are captured as
    data here instead of aborting the batch — a batch of 50 dependencies
    must not die because package #37 404s. Batch-level cancellation
    (KeyboardInterrupt / outer deadline) still propagates as usual.
    """

    request: PackageRequest
    outcome: AnalysisOutcome | None = None
    error: Exception | None = None

    @property
    def ok(self) -> bool:
        return self.outcome is not None


def _batch_key(request: PackageRequest) -> tuple[str, str, str]:
    """Dedupe identity for batch inputs: (ecosystem, canonical name, version).

    Canonicalization (PEP 503) makes `Requests`, `requests` and `requests_`
    collapse — they resolve to the same registry package, and analyzing the
    spelling variants separately would triple the quota/cache cost.
    """
    return (
        str(request.ecosystem).lower(),
        canonicalize_name(request.name),
        request.version or "",
    )


class AnalysisPipeline:
    async def run(self, request: PackageRequest) -> ScoreResult:
        """Runs the analysis and returns only the score."""
        return (await self.run_detailed(request)).score

    async def run_detailed(self, request: PackageRequest) -> AnalysisOutcome:
        """Runs the analysis and returns the score with the evidence it was derived from.

        Phase 1 + Phase 2 wiring: each run gets a FRESH perf recorder and ONE
        shared HttpSession (pooled client + per-host caps, injected into every
        collector), both torn down in the finally block. Phase 3: the session
        is the cached one — every collector's live fetch now also populates/
        serves the ~/.packsafe response cache. Standalone collector sessions
        remain uncached (session_scope default).
        """
        http_session = HttpSession(cache=ResponseCacheStore())
        try:
            return await self._run_one(request, http_session=http_session)
        finally:
            await http_session.aclose()

    async def _run_one(
        self, request: PackageRequest, *, http_session: HttpSession
    ) -> AnalysisOutcome:
        """One package with its own perf recorder on a caller-owned session.

        Split out of run_detailed (Phase 5): single runs own their session,
        batches share one session across packages — but EVERY package still
        gets a fresh recorder. The contextvar makes this safe under
        concurrency: each worker task sets its own token in its own context
        copy, stages in that task record into that recorder only.
        """
        recorder = PerfRecorder()
        token = set_current_perf(recorder)
        try:
            return await self._run_detailed(request, http_session=http_session)
        finally:
            # Must run even when a stage raises, or the next run in this
            # context would inherit this run's stale spans.
            reset_current_perf(token)

    async def analyze_many(
        self,
        requests: Sequence[PackageRequest],
        *,
        concurrency: int = 3,
        per_package_timeout: float | None = None,
        on_progress: Callable[[int, int], None] | None = None,
        http_session: HttpSession | None = None,
    ) -> list[BatchItemResult]:
        """Analyzes many packages with bounded concurrency. Phase 5 batch API.

        Contract:
        * Deduplicated by (ecosystem, canonical name, version); results are
          returned in first-occurrence input order, one per unique request.
        * Per-package failures (not found, network, timeout, crash) are
          captured in `BatchItemResult.error` — never raised. Cancelling
          the batch itself still propagates.
        * `concurrency` bounds packages in flight (in addition to the
          session's per-host caps, which bound API pressure per host).
        * Per-outcome cache/live-host stats are SHARED-SESSION cumulative
          snapshots at each package's completion — not per-package deltas.
          Exact per-package attribution under concurrency isn't well-defined
          (requests interleave); batch totals are the final snapshot's
          numbers, and summing per-item stats double-counts.
        * All packages share ONE HttpSession (one connection pool, one
          response-cache store, one single-flight registry): identical
          evidence requests across packages — and across duplicate inputs —
          are fetched once. An injected session is caller-owned and is NOT
          closed here; a default session is created (cached) and closed.
        * `on_progress(completed, total_unique)` fires after each package
          settles; callback exceptions are swallowed (progress must never
          kill a batch). Callbacks run inline — keep them cheap/non-blocking.
        """
        if concurrency < 1:
            raise ValueError(f"concurrency must be >= 1, got {concurrency}")
        if per_package_timeout is not None and per_package_timeout <= 0:
            raise ValueError(
                f"per_package_timeout must be > 0 or None, got {per_package_timeout}"
            )

        unique: dict[tuple[str, str, str], PackageRequest] = {}
        for req in requests:
            unique.setdefault(_batch_key(req), req)
        todo = list(unique.values())
        if not todo:
            return []

        owns_session = http_session is None
        session = http_session or HttpSession(cache=ResponseCacheStore())
        semaphore = asyncio.Semaphore(concurrency)
        completed = 0
        total = len(todo)

        async def worker(req: PackageRequest) -> BatchItemResult:
            nonlocal completed
            async with semaphore:
                try:
                    if per_package_timeout is not None:
                        outcome = await asyncio.wait_for(
                            self._run_one(req, http_session=session),
                            timeout=per_package_timeout,
                        )
                    else:
                        outcome = await self._run_one(
                            req, http_session=session
                        )
                    result = BatchItemResult(request=req, outcome=outcome)
                except asyncio.CancelledError:
                    raise  # batch cancellation is not a per-package failure
                except Exception as e:  # noqa: BLE001 - isolation is the contract
                    logger.warning(
                        "batch item failed | package=%s error=%s: %s",
                        req.name,
                        type(e).__name__,
                        e,
                    )
                    result = BatchItemResult(request=req, error=e)
                finally:
                    completed += 1
                    if on_progress is not None:
                        try:
                            on_progress(completed, total)
                        except Exception:  # noqa: BLE001 - progress must not kill the batch
                            logger.debug(
                                "batch on_progress callback raised; ignoring",
                                exc_info=True,
                            )
                return result

        try:
            return await asyncio.gather(*(worker(req) for req in todo))
        finally:
            if owns_session:
                await session.aclose()

    async def _run_detailed(
        self, request: PackageRequest, *, http_session: HttpSession
    ) -> AnalysisOutcome:
        analysis_start = time.perf_counter()
        # No perf.reset() anymore: run_detailed installed a fresh recorder for
        # exactly this run (Phase 1), so spans from earlier runs cannot leak in.

        logger.info("=" * 100)
        logger.info(
            "PIPELINE START | %s",
            fmt_fields(
                {
                    "package": request.name,
                    "version": request.version,
                    "ecosystem": request.ecosystem,
                    "scan_type": request.scan_type,
                    "profile": request.profile,
                }
            ),
        )

        # this context is passed to every stage; each stage add analytics/info to the same context object
        context = AnalysisContext(request=request)

        # creates respective registry based on the ecosystem
        # currently only supports PyPI
        registry = (
            PyPIRegistry(http_session=http_session)
            if request.ecosystem == "pypi"
            else None
        )
        logger.info(
            "orchestration | registry=%s | batch1=[existence] -> batch2=[vulnerability, "
            "repository, dependency, archive] (concurrent) -> batch3=[license, identity] "
            "(concurrent) -> coverage -> score",
            type(registry).__name__ if registry else "unsupported",
        )

        await ExistenceStage(registry).execute(context)

        # A package that does not exist has no identity, version, or distribution
        # URL, so every downstream stage would operate on None. Raise instead: an
        # absent package must never be reported as a perfect score.
        if context.package.name is None:
            elapsed = time.perf_counter() - analysis_start
            logger.error(
                "PIPELINE ABORT | package not found | %s | elapsed=%s",
                fmt_fields({"package": request.name, "ecosystem": request.ecosystem}),
                fmt_duration(elapsed),
            )
            current_perf().log_summary(logger, wall_seconds=elapsed)
            raise PackageNotFoundError(request.name, request.ecosystem)

        # Archive runs alongside the other existence-dependent stages: it only needs
        # context.package, which ExistenceStage has already populated.
        await asyncio.gather(
            VulnerabilityStage(http_session=http_session).execute(context),
            RepositoryStage(http_session=http_session).execute(context),
            DependencyStage(http_session=http_session).execute(context),
            ArchiveStage(http_session=http_session).execute(context),
        )

        # License needs license_file_found from the archive; Identity needs the
        # resolved repository. Both therefore wait for the batch above.
        await asyncio.gather(
            LicenseStage().execute(context),
            IdentityStage().execute(context),
        )

        coverage_start = time.perf_counter()
        context.analysis_coverage_tier = compute_coverage_tier(context)
        logger.info(
            "stage=coverage event=end | tier=%s | basis=static_analysis=%s repository=%s "
            "dependencies=%s | duration=%s",
            context.analysis_coverage_tier,
            context.static_analysis.status,
            context.repository.status,
            context.dependencies.status,
            fmt_duration(time.perf_counter() - coverage_start),
        )
        current_perf().record("coverage", time.perf_counter() - coverage_start)

        # Score Engine

        score_start = time.perf_counter()
        score = ScoreEngine().calculate(context)
        current_perf().record("score_engine", time.perf_counter() - score_start)

        elapsed = time.perf_counter() - analysis_start

        logger.info(
            "SCORE RESULT | %s",
            fmt_fields(
                {
                    "final_score": round(score.final_score, 2),
                    "base_score": round(score.base_score, 2),
                    "risk_level": score.risk_level.value,
                    "decision": score.decision.value,
                    "confidence": score.confidence,
                    "coverage_tier": context.analysis_coverage_tier,
                    "categories": ", ".join(
                        f"{name}={cat.score:.1f}"
                        for name, cat in score.categories.items()
                    ),
                    "findings": len(score.findings),
                    "gates_triggered": sum(1 for g in score.gates if g.triggered),
                }
            ),
        )
        logger.info(
            "PIPELINE COMPLETE | package=%s version=%s | total=%s | evidence_sources=%d | "
            "provenance_records=%d",
            score.package_name,
            score.version,
            fmt_duration(elapsed),
            len({p.source for p in context.provenance}),
            len(context.provenance),
        )
        current_perf().log_summary(logger, wall_seconds=elapsed)
        # Snapshot perf + cache stats NOW (on a batch session these are
        # cumulative-to-completion shared-session totals — see analyze_many):
        # run_detailed's finally block tears
        # down the recorder (contextvar reset) and closes the session right
        # after this returns, so this is the last moment the data exists.
        # The CLI's --perf section reads only these frozen copies.
        cache_stats = http_session.cache_stats()
        return AnalysisOutcome(
            score=score,
            context=context,
            perf_spans=tuple(current_perf().spans()),
            duration_seconds=elapsed,
            cache_hits=cache_stats["hits"],
            cache_misses=cache_stats["misses"],
            live_requests_by_host=http_session.host_counts(),
        )


async def main():
    pipeline = AnalysisPipeline()
    request = PackageRequest(name="urllib3", ecosystem="pypi", version="2.7.2")
    score = await pipeline.run(request)
    print(score)


if __name__ == "__main__":
    asyncio.run(main())
