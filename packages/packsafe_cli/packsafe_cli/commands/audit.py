"""`packsafe audit [PATH]` — score every declared dependency of a project.

Discovery (manifests.py) says *what* is declared; the core batch API
(Phase 5) analyzes it; `install_gate.evaluate` decides policy per package.
This command deliberately does NOT use `_analysis.run_analysis`: that helper
exits on the first failure (right for one package, wrong for fifty).

Exit codes: 0 = all analyzed packages allowed (skips/failures reported);
1 = at least one package failed to analyze (and none blocked — a failure is
never silently green); 3 = nothing analyzable found (no manifest, parse
error, or every declaration skipped); 4 = at least one BLOCK (gate policy
or below --min-score) — takes precedence over 1 when both occur.
130 = cancelled. WARN/REVIEW are reported, not fatal.
"""

from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path
from typing import Annotated

import typer
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packsafe_core.models.package import PackageRequest
from packsafe_core.pipeline.analysis import AnalysisPipeline
from rich.console import Console
from rich.panel import Panel

from ..display.audit import AuditRow, render_audit, render_audit_perf
from ..display.report import render_report
from ..exit_codes import EXIT_BLOCKED
from ..install_gate import evaluate
from ..manifests import discover
from ._analysis import (
    EXIT_BAD_DATA,
    EXIT_INTERNAL,
    EXIT_INTERRUPTED,
    log_verdict,
    perf_option,
)

app = typer.Typer()
console = Console()
logger = logging.getLogger(__name__)

# Audit-level exit codes beyond the shared contract in exit_codes.py.
EXIT_FAILED_ANALYSES = 1  # some packages could not be analyzed at all

# Bound a single package so one pathological archive/API stall cannot hold
# the whole audit hostage; the failure is captured per-item by analyze_many.
DEFAULT_PER_PACKAGE_TIMEOUT = 180.0

_VERDICT_RANK = {"BLOCK": 0, "WARN": 1, "REVIEW": 2, "ALLOW": 3}


def _outside_specified_range(dep, analyzed_version: str | None) -> bool:
    """True when a ranged declaration was analyzed at a version outside it.

    Range declarations have no resolver yet (latest is analyzed), so the
    report must flag — never hide — when `latest` isn't even in range.
    Pinned declarations can't be outside (that exact version was analyzed).
    """
    if not dep.specifier or dep.pinned_version is not None or not analyzed_version:
        return False
    try:
        return not SpecifierSet(dep.specifier).contains(
            analyzed_version, prereleases=True
        )
    except Exception:  # invalid version string from a weird registry response
        return False


@app.command()
def audit(
    path: Annotated[
        Path,
        typer.Argument(
            help="Project directory or manifest file (default: current directory)."
        ),
    ] = Path("."),
    concurrency: Annotated[
        int,
        typer.Option(
            "--concurrency",
            "-j",
            help="Packages analyzed in flight at once (per-host caps still apply).",
        ),
    ] = 3,
    min_score: Annotated[
        float | None,
        typer.Option(
            "--min-score",
            help="Refuse (exit 4) any package below this safety score. Tightens policy.",
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            help="Per-package analysis deadline in seconds.",
        ),
    ] = DEFAULT_PER_PACKAGE_TIMEOUT,
    show_all: Annotated[
        bool,
        typer.Option(
            "--all",
            "-a",
            help="After the summary table, print the full report for every flagged package.",
        ),
    ] = False,
    perf: perf_option = False,
):
    """Audit a project's declared dependencies against PackSafe policy."""
    logger.info("audit | path=%s", path)

    discovery = discover(path)

    if not discovery.dependencies:
        # Nothing analyzable: say exactly what was searched and what was
        # skipped, instead of a misleading "0 issues" green result.
        lines = []
        for error in discovery.errors:
            lines.append(f"[red]{error}[/red]")
        for skip in discovery.skipped:
            lines.append(f"[dim]skipped: {skip.raw} — {skip.reason}[/dim]")
        if not lines:
            lines.append(f"No dependencies declared in {path}.")
        console.print(
            Panel(
                "\n".join(lines),
                title="[bold red]Nothing to audit[/bold red]",
                border_style="red",
            )
        )
        raise typer.Exit(code=EXIT_BAD_DATA)

    requests = [
        PackageRequest(
            name=dep.name,
            version=dep.pinned_version,  # None = latest (labeled in the report)
            ecosystem="pypi",
        )
        for dep in discovery.dependencies
    ]
    total = len(requests)
    logger.info("audit | analyzing %d declared dependencies", total)

    started = time.perf_counter()
    try:
        with console.status(
            f"[bold cyan]Auditing[/bold cyan] [bold green]{total}[/bold green] dependencies...",
            spinner="dots",
        ) as status:

            def _progress(done: int, tot: int) -> None:
                status.update(
                    f"[bold cyan]Audited[/bold cyan] {done}/{tot} dependencies..."
                )

            results = asyncio.run(
                AnalysisPipeline().analyze_many(
                    requests,
                    concurrency=concurrency,
                    per_package_timeout=timeout,
                    on_progress=_progress,
                )
            )
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Cancelled by user.[/bold yellow]")
        logger.warning("audit aborted by user (KeyboardInterrupt)")
        raise typer.Exit(code=EXIT_INTERRUPTED) from None
    except Exception as e:
        # Batch-level failure (not per-package — those are captured): the
        # pipeline itself could not run. Same contract as _analysis.
        logger.exception("audit failed with an unhandled error: %s", type(e).__name__)
        console.print(
            Panel(
                f"[bold red]Unexpected Error:[/bold red] the audit batch crashed.\n"
                f"[dim]{type(e).__name__}: {e}[/dim]",
                title="[bold red]Internal Error[/bold red]",
                border_style="bright_red",
            )
        )
        raise typer.Exit(code=EXIT_INTERNAL) from e
    elapsed = time.perf_counter() - started

    # Join results back to declarations (analyze_many preserves deduped input
    # order; discovery output is already deduped, so indices align — asserted
    # by canonical name rather than trusted blindly).
    by_canonical = {dep.canonical_name: dep for dep in discovery.dependencies}
    rows: list[AuditRow] = []
    for item in results:
        dep = by_canonical.get(canonicalize_name(item.request.name))
        if dep is None:
            logger.warning("audit | result for unknown package %s; skipping", item.request.name)
            continue
        if item.outcome is not None:
            log_verdict(item.outcome)
            gate = evaluate(item.outcome.score, min_score=min_score)
            analyzed_version = (
                item.outcome.score.version or item.outcome.context.package.version
            )
            rows.append(
                AuditRow(
                    dep=dep,
                    result=item,
                    gate=gate,
                    outside_spec=_outside_specified_range(dep, analyzed_version),
                )
            )
        else:
            rows.append(AuditRow(dep=dep, result=item))

    ok_rows = [r for r in rows if r.result.ok]
    ok_rows.sort(
        key=lambda r: (
            _VERDICT_RANK.get(r.gate.verdict.value, 99) if r.gate else 99,
            r.result.outcome.score.final_score if r.result.outcome else 0.0,
        )
    )
    failed_rows = [r for r in rows if not r.result.ok]
    ordered = ok_rows + failed_rows

    render_audit(
        console,
        rows=ordered,
        skipped=discovery.skipped,
        elapsed_seconds=elapsed,
    )

    for error in discovery.errors:
        console.print(f"[yellow]warning:[/yellow] {error}")

    if perf:
        render_audit_perf(
            console,
            rows=ordered,
            elapsed_seconds=elapsed,
            concurrency=concurrency,
        )

    if show_all:
        for row in ok_rows:
            if row.gate is not None and (
                row.gate.verdict.value in ("BLOCK", "WARN", "REVIEW")
            ):
                assert row.result.outcome is not None
                render_report(console, row.result.outcome, expand=True)

    # Exit policy (module docstring): BLOCK beats failure; skips never fail.
    if any(r.gate is not None and r.gate.blocked for r in ok_rows):
        raise typer.Exit(code=EXIT_BLOCKED)
    if failed_rows:
        raise typer.Exit(code=EXIT_FAILED_ANALYSES)
