"""`packsafe cache …` — inspect and maintain PackSafe's local caches.

Three stores live under ~/.packsafe and grow with use:
* `cache.db`        — Phase 3 SQLite HTTP-response cache (~/.packsafe/cache.db)
* `archives/`       — Phase 4 content-addressed archive+findings cache
* `kev_catalog.json`— CISA KEV catalog snapshot (24h TTL, self-refreshing)

`status` is read-only and offline. `prune` removes only what is already
expired (evidence) or explicitly aged (archives, opt-in by days).
`clear` is destructive and therefore gated like `install`: it prompts on a
terminal and refuses without `--yes` when nobody can answer. Nothing here
touches config.toml or logs.

Exit codes: 0 success (including a declined clear prompt — nothing was
asked to happen); 1 refused-to-clear without confirmation in
non-interactive mode; 2 invalid option value (e.g. negative age).
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer
from packsafe_core.config import settings
from packsafe_core.db.cache import ResponseCacheStore
from packsafe_core.sources.archive_cache import ArchiveCache
from packsafe_core.sources.kev import CACHE_FILENAME
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from ..display.layout import print_fields, section
from ..prompts import can_prompt, confirm

app = typer.Typer(name="cache", help="Inspect and maintain PackSafe's local caches.")
console = Console()
logger = logging.getLogger(__name__)

EXIT_REFUSED = 1


def _make_store() -> ResponseCacheStore:
    """Factory seam for tests (in-memory engine); production uses the real DB."""
    return ResponseCacheStore()


def _make_archive_cache() -> ArchiveCache:
    """Factory seam for tests (tmp root); production uses ~/.packsafe/archives."""
    return ArchiveCache()


def _fmt_bytes(n: int) -> str:
    """1024-based, one decimal — cache sizes are diagnostics, not accounting."""
    value = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if value < 1024 or unit == "GiB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GiB"  # unreachable; keeps type checkers quiet


def _db_size_bytes() -> int:
    """cache.db + its WAL/SHM siblings (WAL can hold most of the data)."""
    total = 0
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{settings.APP_CACHE}{suffix}")
        if p.is_file():
            total += p.stat().st_size
    return total


def _kev_info() -> tuple[int | None, datetime | None]:
    """(entry count, fetched_at) from the KEV snapshot file, or (None, None)."""
    path = settings.APP_ROOT / CACHE_FILENAME
    if not path.is_file():
        return None, None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        fetched = datetime.fromtimestamp(float(raw["fetched_at"]), UTC)
        return len(raw.get("entries", [])), fetched
    except Exception:
        return None, None


@app.command()
def status():
    """Show sizes and contents of the local caches (read-only, offline)."""
    store = _make_store()
    stats = asyncio.run(store.stats())
    arc = _make_archive_cache().stats()
    kev_count, kev_fetched = _kev_info()

    section(console, "Evidence cache (SQLite)")
    print_fields(
        console,
        [
            ("Database", str(settings.APP_CACHE)),
            ("Size (db+wal+shm)", _fmt_bytes(_db_size_bytes())),
            ("Cached responses", stats.total_rows),
            ("Expired (prunable)", stats.expired_rows),
            ("Oldest fetched", stats.earliest_fetched_at or "—"),
            ("Newest fetched", stats.latest_fetched_at or "—"),
        ],
    )
    if stats.by_source:
        table = Table(
            show_header=True,
            header_style="bold bright_black",
            box=None,
            padding=(0, 1),
        )
        table.add_column("SOURCE", no_wrap=True)
        table.add_column("RESPONSES", justify="right", no_wrap=True)
        for source, count in sorted(
            stats.by_source.items(), key=lambda kv: -kv[1]
        ):
            table.add_row(source, str(count))
        console.print(table)

    section(console, "Archive cache")
    print_fields(
        console,
        [
            ("Directory", str(settings.APP_ARCHIVES)),
            ("Entries", arc.entries),
            ("Size on disk", _fmt_bytes(arc.total_bytes)),
            ("With findings", arc.findings_count),
            (
                "Oldest entry",
                datetime.fromtimestamp(arc.oldest_at, UTC) if arc.oldest_at else "—",
            ),
            (
                "Newest entry",
                datetime.fromtimestamp(arc.newest_at, UTC) if arc.newest_at else "—",
            ),
        ],
    )

    section(console, "KEV catalog")
    if kev_count is None:
        console.print("  [dim]Not downloaded yet (fetched on first use).[/dim]")
    else:
        age_h = (time.time() - kev_fetched.timestamp()) / 3600 if kev_fetched else 0
        stale = " (stale — refreshes on next use)" if age_h > 24 else ""
        print_fields(
            console,
            [
                ("Entries", kev_count),
                ("Fetched", kev_fetched),
                ("Age", f"{age_h:.1f}h{stale}"),
            ],
        )


@app.command()
def prune(
    archives_older_than: Annotated[
        float | None,
        typer.Option(
            "--archives-older-than",
            metavar="DAYS",
            help=(
                "Also delete archive-cache entries older than N days. "
                "Without this, archives are never pruned (they are immutable-valid)."
            ),
        ),
    ] = None,
):
    """Delete expired evidence responses (and optionally aged archives)."""
    if archives_older_than is not None and archives_older_than < 0:
        raise typer.BadParameter("--archives-older-than must be >= 0 days")

    removed = asyncio.run(_make_store().prune_expired())
    console.print(f"Evidence cache: pruned [bold]{removed}[/bold] expired row(s).")

    if archives_older_than is not None:
        count, freed = _make_archive_cache().prune_older_than(archives_older_than)
        console.print(
            f"Archive cache: pruned [bold]{count}[/bold] "
            f"entrie(s) older than {archives_older_than:g} day(s), "
            f"freed {_fmt_bytes(freed)}."
        )
    else:
        console.print(
            "[dim]Archives untouched (pass --archives-older-than DAYS to prune by age).[/dim]"
        )


@app.command()
def clear(
    yes: Annotated[
        bool,
        typer.Option(
            "--yes",
            "-y",
            help="Skip the confirmation prompt (required when non-interactive).",
        ),
    ] = False,
    include_kev: Annotated[
        bool,
        typer.Option(
            "--include-kev",
            help="Also delete the KEV catalog snapshot (refetched on next use).",
        ),
    ] = False,
):
    """Delete ALL cached responses and archives. Config and logs are kept."""
    store = _make_store()
    archive_cache = _make_archive_cache()
    stats = asyncio.run(store.stats())
    arc_stats = archive_cache.stats()

    what = (
        f"{stats.total_rows} cached response(s) and {arc_stats.entries} "
        f"archive(s) ({_fmt_bytes(arc_stats.total_bytes)})"
    )
    if include_kev:
        what += " and the KEV catalog"

    if not yes:
        if not can_prompt(console):
            console.print(
                Panel(
                    f"Refusing to clear {what} without confirmation.\n"
                    "Re-run interactively or pass [bold]--yes[/bold].",
                    title="[bold red]Clear refused[/bold red]",
                    border_style="red",
                )
            )
            raise typer.Exit(code=EXIT_REFUSED)
        if not confirm(console, f"Clear {what}?", default=False):
            console.print("Aborted — nothing cleared.")
            logger.info("cache clear declined by user")
            return

    removed_rows = asyncio.run(store.clear())
    entries, freed = archive_cache.clear()

    kev_note = ""
    if include_kev:
        kev_path = settings.APP_ROOT / CACHE_FILENAME
        if kev_path.is_file():
            kev_path.unlink()
            kev_note = " KEV catalog deleted (refetches on next use)."
    logger.info(
        "cache cleared | rows=%d archive_entries=%d freed=%dB include_kev=%s",
        removed_rows,
        entries,
        freed,
        include_kev,
    )
    console.print(
        f"Cleared [bold]{removed_rows}[/bold] cached response(s) and "
        f"[bold]{entries}[/bold] archive(s), freed {_fmt_bytes(freed)}.{kev_note}"
    )
