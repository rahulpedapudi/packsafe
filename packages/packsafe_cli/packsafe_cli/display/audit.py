"""Renders the `audit` report: every declared dependency, worst first.

Rows arrive pre-sorted and pre-gated from the command (policy lives in
`install_gate.evaluate`, not here); this module only lays them out in the
shared visual language (section rules, RISK/DECISION styles, tabular grids)
so audit reads like the analyze report it is built from.
"""

from __future__ import annotations

from dataclasses import dataclass

from packsafe_core.models.scoring import Decision
from packsafe_core.pipeline.analysis import BatchItemResult
from rich.console import Console
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from ..install_gate import InstallGate
from ..manifests import DeclaredDependency, SkippedDependency
from .checks import sort_findings
from .layout import section
from .perf import _fmt_time, _share_style
from .theme import DECISION_STYLE, RISK_STYLE

# Worst-finding cell budget: enough to name the problem, never a paragraph.
WORST_LIMIT = 48


@dataclass(frozen=True)
class AuditRow:
    """One declared dependency's audit outcome, ready to render."""

    dep: DeclaredDependency
    result: BatchItemResult
    gate: InstallGate | None = None  # None iff analysis failed (result.error)
    outside_spec: bool = False  # analyzed version doesn't satisfy the declaration


def _trunc(text: str, limit: int = WORST_LIMIT) -> str:
    one_line = " ".join(text.split())
    return one_line if len(one_line) <= limit else one_line[: limit - 1].rstrip() + "…"


def _worst_finding_text(row: AuditRow) -> str:
    """The single most decision-relevant line for this row."""
    assert row.result.outcome is not None and row.gate is not None
    if row.gate.blockers:
        return _trunc(row.gate.blockers[0])
    findings = sort_findings(row.result.outcome.score.findings)
    if findings:
        worst = findings[0]
        return _trunc(f"{worst.severity} {worst.title}")
    return "—"


def render_audit(
    console: Console,
    *,
    rows: list[AuditRow],
    skipped: list[SkippedDependency],
    elapsed_seconds: float,
) -> None:
    """Prints the worst-first table, failures, skips, and the totals line.

    `rows` includes failed analyses (gate is None); they render in their
    own section underneath, never mixed into the ranked table — a package
    that could not be analyzed must not look like a middling score.
    """
    section(console, "Dependency Audit")
    ok_rows = [r for r in rows if r.result.ok]
    failed_rows = [r for r in rows if not r.result.ok]

    if ok_rows:
        table = Table(
            show_header=True,
            header_style="bold bright_black",
            box=None,
            padding=(0, 1),
        )
        # Fixed widths for the factual columns, overflow only on the last:
        # with every column no_wrap, Rich truncates *names* to make the
        # table fit (observed: "blocked-p…") — the one unforgivable squeeze.
        # Declared+Analyzed are merged into one Version column (pinned shows
        # just the version; ranged shows "2.34.2 (>=2.28)"): at a realistic
        # 80-col terminal that frees the width the Worst Finding column
        # needs to wrap readably instead of word-per-line. Risk is encoded
        # by the Score color + Decision, so it gets no column either.
        for title, justify, width in [
            ("Package", "left", 16),
            ("Version", "left", 24),
            ("Score", "right", 7),
            ("Decision", "left", 10),
        ]:
            table.add_column(title.upper(), justify=justify, width=width, no_wrap=True)
        table.add_column("Worst finding".upper(), overflow="fold")

        for row in ok_rows:
            assert row.result.outcome is not None and row.gate is not None
            score = row.result.outcome.score
            analyzed = Text(score.version or "unknown")
            if row.dep.specifier and not row.dep.pinned_version:
                analyzed.append(f" ({row.dep.specifier})", style="dim")
            if row.outside_spec:
                analyzed.append(" ⚠", style="yellow")
            name = Text(row.dep.name)
            if row.gate.verdict is Decision.BLOCK:
                name.stylize("bold red")
            table.add_row(
                name,
                analyzed,
                Text(
                    f"{score.final_score:.0f}",
                    style=RISK_STYLE.get(score.risk_level, "white"),
                ),
                Text(
                    row.gate.verdict.value,
                    style=DECISION_STYLE.get(row.gate.verdict, "white"),
                ),
                _worst_finding_text(row),
            )
        console.print(table)

        if any(r.outside_spec for r in ok_rows):
            console.print(
                Padding(
                    Text(
                        "⚠ analyzed version does not satisfy the declared specifier "
                        "(range declarations are analyzed at latest until a resolver lands)",
                        style="yellow",
                    ),
                    (0, 0, 0, 1),
                )
            )
    else:
        console.print("  [dim]No dependencies could be analyzed.[/dim]")

    if failed_rows:
        console.print()
        console.print(
            Text(f"Failed to analyze ({len(failed_rows)})", style="bold white")
        )
        for row in failed_rows:
            error = row.result.error
            detail = (
                f"{type(error).__name__}: {error}" if error is not None else "unknown error"
            )
            line = Text()
            line.append(f"  {row.dep.name}  ", style="bold red")
            line.append(_trunc(detail, 80), style="dim")
            console.print(line)

    if skipped:
        console.print()
        console.print(Text(f"Skipped ({len(skipped)})", style="bold white"))
        for skip in skipped:
            line = Text()
            line.append(f"  {_trunc(skip.raw, 48)}  ", style="bright_black")
            line.append(f"{skip.reason} ", style="dim")
            line.append(f"({skip.source})", style="bright_black")
            console.print(line)

    # Totals: counts are the audit's headline; BLOCK is red when present so
    # a failing audit can be spotted without reading the table.
    block = sum(1 for r in ok_rows if r.gate and r.gate.verdict is Decision.BLOCK)
    warn = sum(
        1
        for r in ok_rows
        if r.gate and r.gate.verdict in (Decision.WARN, Decision.REVIEW)
    )
    allow = sum(1 for r in ok_rows if r.gate and r.gate.verdict is Decision.ALLOW)
    totals = Text()
    totals.append(f"{len(ok_rows)} audited", style="bold")
    totals.append(
        f" · {block} block", style="bold red" if block else "bright_black"
    )
    totals.append(f" · {warn} warn/review · {allow} allow")
    totals.append(f" · {len(failed_rows)} failed", style="bright_black")
    totals.append(f" · {len(skipped)} skipped", style="bright_black")
    totals.append(f" · {_fmt_time(elapsed_seconds)}", style="bright_black")
    console.print()
    console.print(totals)


def render_audit_perf(
    console: Console,
    *,
    rows: list[AuditRow],
    elapsed_seconds: float,
    concurrency: int,
) -> None:
    """Batch performance aggregate over the per-package outcome snapshots.

    Cache figures are batch-cumulative (shared session — see Phase 5): the
    largest snapshot is the closest to the session total, and summing the
    per-item numbers would double-count. Labeled as cumulative on purpose.
    """
    section(console, "Performance")
    ok_rows = [r for r in rows if r.result.ok and r.result.outcome is not None]
    if not ok_rows:
        console.print("  [dim]No perf data recorded for this run.[/dim]")
        return

    header = Text()
    header.append("Batch wall  ", style="bright_black")
    header.append(_fmt_time(elapsed_seconds), style="bold cyan")
    summed = sum(r.result.outcome.duration_seconds for r in ok_rows)
    header.append(
        f"   ·   {len(ok_rows)} package(s) at concurrency {concurrency}"
        f" (summed durations {_fmt_time(summed)})",
        style="bright_black",
    )
    console.print(header)

    by_duration = sorted(
        ok_rows, key=lambda r: r.result.outcome.duration_seconds, reverse=True  # type: ignore[union-attr]
    )
    table = Table(
        show_header=True,
        header_style="bold bright_black",
        box=None,
        padding=(0, 1),
    )
    for title, justify in [("Package", "left"), ("Time", "right"), ("Share", "right")]:
        table.add_column(title.upper(), justify=justify, no_wrap=True)
    for row in by_duration:
        assert row.result.outcome is not None
        dur = row.result.outcome.duration_seconds
        share = dur / elapsed_seconds if elapsed_seconds else 0.0
        table.add_row(
            row.dep.name,
            _fmt_time(dur),
            Text(f"{share * 100:.0f}%", style=_share_style(share)),
        )
    console.print(table)

    # Batch cache totals from the largest cumulative snapshot (see docstring).
    def _total(r: AuditRow) -> int:
        o = r.result.outcome
        return (o.cache_hits + o.cache_misses) if o else 0

    richest = max(ok_rows, key=_total).result.outcome
    assert richest is not None
    if richest.cache_hits or richest.cache_misses:
        line = Text()
        line.append("Cache (batch cumulative)  ", style="bright_black")
        line.append(
            f"{richest.cache_hits} hits",
            style="bold green" if richest.cache_hits else "bright_black",
        )
        line.append(" · ", style="bright_black")
        line.append(
            f"{richest.cache_misses} misses",
            style="yellow" if richest.cache_misses else "bright_black",
        )
        console.print(Padding(line, (0, 1, 0, 2)))
