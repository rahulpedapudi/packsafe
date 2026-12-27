"""Renders the `--perf` section: where the analysis time actually went.

Presentation rules (redesigned after screenshot review — the first version
printed a wall of unstyled text with duplicated `1.057s (1057.5ms)` formats
and a free-text detail column wrapping URLs across lines):

* Tabular: real Rich tables with headers, not loose padded text.
* Color-coded by meaning: share/duration heat (dim → yellow → red as a stage
  eats more of the wall clock), outcome state (ok/fail/degraded/skipped),
  cache hits green vs misses yellow. Color is redundant with the numbers —
  the section stays readable in plain/monochrome terminals.
* Less content: one adaptive time format (`1.05s` / `394ms` / `0.6ms`, never
  both units), no detail column (failure reasons live in the main report
  and the log), stages under 1% of wall collapsed to one summary line,
  `avg` column only when some source was called more than once.

Reads only the frozen snapshot on `AnalysisOutcome`; aggregation comes from
core's `summarize_perf` (same structure the log summary renders from).
Presentation-only, rendered after the main report: cannot affect verdict
or exit code.
"""

from __future__ import annotations

from packsafe_core.logging_config import default_log_file
from packsafe_core.models.result import AnalysisOutcome
from packsafe_core.tracing import SpanRecord, summarize_perf
from rich.console import Console
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from .layout import section
from .theme import plural

_BAR_WIDTH = 12

# Outcome -> style. `ok` is deliberately quiet (the common case); failures
# shout, degradations warn, skipped stages recede.
_OUTCOME_STYLE = {
    "ok": "green",
    "failed": "bold red",
    "degraded": "yellow",
    "skipped": "bright_black",
}


def _fmt_time(seconds: float) -> str:
    """One adaptive unit: `1.05s`, `394ms`, `0.6ms`, `42µs` — never two units."""
    if seconds >= 1.0:
        return f"{seconds:.2f}s"
    if seconds >= 0.01:
        return f"{seconds * 1000:.0f}ms"
    if seconds >= 0.001:
        return f"{seconds * 1000:.1f}ms"
    return f"{seconds * 1_000_000:.0f}µs"


def _share_style(share: float) -> str:
    """Heat color for a share-of-wall fraction."""
    if share >= 0.5:
        return "bold red"
    if share >= 0.2:
        return "yellow"
    if share >= 0.05:
        return "white"
    return "bright_black"


def _bar(share: float, style: str) -> Text:
    """Mini bar mirroring the report's score bar: filled = share of wall."""
    filled = max(0, min(_BAR_WIDTH, round(share * _BAR_WIDTH)))
    bar = Text("█" * filled, style=style)
    bar.append("░" * (_BAR_WIDTH - filled), style="grey30")
    return bar


def _outcome_cell(span: SpanRecord) -> Text:
    style = _OUTCOME_STYLE.get(span.outcome, "white")
    return Text(span.outcome, style=style)


def _table(columns: list[tuple[str, str]]) -> Table:
    """Borderless table with a quiet uppercase header — tabular, not boxy.

    `columns` is (header, justify) pairs: numbers right-align, words left.
    """
    table = Table(
        show_header=True,
        header_style="bold bright_black",
        box=None,
        padding=(0, 1),
    )
    for title, justify in columns:
        table.add_column(title.upper(), justify=justify, no_wrap=True)
    return table


def render_perf(console: Console, outcome: AnalysisOutcome) -> None:
    """Prints wall time, stage/network tables, cache effect, scoring cost."""
    section(console, "Performance")

    if not outcome.perf_spans:
        # Hand-built outcomes (tests, older callers) carry no snapshot.
        console.print("  [dim]No perf data recorded for this run.[/dim]")
        return

    summary = summarize_perf(outcome.perf_spans, outcome.duration_seconds or None)
    wall = summary.wall_seconds

    header = Text()
    header.append("Wall time  ", style="bright_black")
    header.append(_fmt_time(wall), style="bold cyan")
    if summary.bottleneck:
        share = summary.bottleneck.seconds / wall if wall else 0.0
        header.append("   ·   bottleneck ", style="bright_black")
        header.append(summary.bottleneck.name, style=_share_style(share))
        header.append(
            f" ({share * 100:.0f}% of wall)", style="bright_black"
        )
    console.print(header)

    # --- Stages ------------------------------------------------------------
    # Sub-1% stages are measurement dust (identity/license/coverage run in
    # microseconds); listing them was most of the old section's bulk.
    visible = [
        s
        for s in summary.stages
        if (wall and s.seconds / wall >= 0.01) or s.seconds >= 0.01
    ]
    hidden = [s for s in summary.stages if s not in visible]
    if summary.bottleneck and summary.bottleneck not in visible:
        visible.insert(0, summary.bottleneck)
        hidden = [s for s in hidden if s is not summary.bottleneck]

    if visible:
        table = _table(
            [("Stage", "left"), ("Share", "right"), ("Time", "right"), ("Status", "left")]
        )
        for span in visible:
            share = span.seconds / wall if wall else 0.0
            style = _share_style(share)
            name = Text(span.name, style="bold" if span is summary.bottleneck else "")
            share_cell = Text(f"{share * 100:.0f}% ", style=style)
            share_cell.append_text(_bar(share, style))
            table.add_row(
                name,
                share_cell,
                _fmt_time(span.seconds),
                _outcome_cell(span),
            )
        console.print(table)
        notes = []
        if hidden:
            hidden_total = sum(s.seconds for s in hidden)
            notes.append(
                f"+{len(hidden)} stage(s) under 1% ({_fmt_time(hidden_total)} total)"
            )
        if len(summary.stages) > 1:
            notes.append("stages run concurrently — shares may sum to >100%")
        if notes:
            console.print(
                Padding(Text(" · ".join(notes), style="bright_black"), (0, 0, 0, 1))
            )

    # --- Network -------------------------------------------------------------
    if summary.http:
        console.print()
        console.print(Text("Network (nested in stages)", style="bold white"))
        # No `avg` column: identical to `total` for the common single-call
        # source, and derivable (total/calls) for the rare multi-call one.
        show_status = any(r.outcomes for r in summary.http)
        columns = [("Source", "left"), ("Calls", "right"), ("Total", "right")]
        if show_status:
            columns.append(("Status", "left"))
        table = _table(columns)
        for row in summary.http:
            share = row.total_seconds / wall if wall else 0.0
            cells: list[Text | str] = [
                row.source,
                plural(row.calls, "call"),
                Text(_fmt_time(row.total_seconds), style=_share_style(share)),
            ]
            if show_status:
                text = Text(", ".join(row.outcomes) or "ok")
                text.stylize("yellow" if row.outcomes else "green")
                cells.append(text)
            table.add_row(*cells)
        console.print(table)

    # --- Cache -----------------------------------------------------------------
    # Only when the run actually had a cache to report — a hand-built
    # outcome (all zeros, no live map) shouldn't claim misses.
    if outcome.cache_hits or outcome.cache_misses or outcome.live_requests_by_host:
        console.print()
        line = Text()
        line.append("Cache  ", style="bright_black")
        line.append(
            f"{outcome.cache_hits} hits",
            style="bold green" if outcome.cache_hits else "bright_black",
        )
        line.append(" · ", style="bright_black")
        line.append(
            f"{outcome.cache_misses} misses",
            style="yellow" if outcome.cache_misses else "bright_black",
        )
        if outcome.live_requests_by_host:
            live = " · ".join(
                f"{host}={count}"
                for host, count in sorted(outcome.live_requests_by_host.items())
            )
            line.append(f"   ·   live: {live}", style="dim")
        console.print(Padding(line, (0, 1, 0, 2)))

    # --- Scoring + trace pointer (one dim line) --------------------------------
    if summary.compute:
        console.print(
            Padding(
                Text(
                    f"Scoring compute {_fmt_time(summary.compute_total_seconds)}"
                    f" ({len(summary.compute)} phases) · Full trace: {default_log_file()}",
                    style="bright_black",
                ),
                (0, 1, 0, 2),
            )
        )
    else:
        console.print(
            Padding(
                Text(f"Full trace: {default_log_file()}", style="bright_black"),
                (0, 1, 0, 2),
            )
        )
