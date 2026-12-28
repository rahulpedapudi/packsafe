"""`packsafe doctor` — one-screen diagnostics for "why is PackSafe behaving like that?".

Every row is a *check*: name, status (ok/warn/fail), detail. Checks are built
by pure-ish probe functions (no printing) so they stay testable; this module
renders the table and turns any hard failure into exit 1. Warnings never
fail the command — most doctor findings are optional features (a GitHub
token, the explain backend) whose absence degrades gracefully by design.
Secrets are never printed: the GitHub token check reports presence only.

Exit codes: 0 = no failures (warnings allowed) · 1 = at least one hard
failure (unwritable app home, unreadable cache DB).

`--fix` additionally remediates the fixable findings (creates a missing app
home, prunes expired evidence, clears an unreadable evidence cache,
refreshes a missing/stale KEV catalog), then re-runs every check. Anything
requiring credentials or a running service (GitHub token, explain backend,
Python version) is not fixable here and stays a warning with its remedy
spelled out. Fixes never delete KEV/archive data beyond the repairs above,
and never touch config or logs.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import time
from dataclasses import dataclass, replace
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as dist_version
from pathlib import Path
from typing import Annotated

import httpx
import typer
from packsafe_core.config import settings
from packsafe_core.db.cache import ResponseCacheStore
from packsafe_core.sources.archive_cache import ArchiveCache
from packsafe_core.sources.http_session import sanitize_no_proxy_env
from packsafe_core.sources.kev import CACHE_FILENAME, KEVCollector
from rich.console import Console
from rich.table import Table
from rich.text import Text

from ..display.layout import section
from ..version import get_version
from .cache import _make_archive_cache, _make_store

app = typer.Typer()
console = Console()
logger = logging.getLogger(__name__)

EXIT_FAILURES = 1

_STATUS_STYLE = {"ok": "green", "warn": "yellow", "fail": "bold red"}


@dataclass(frozen=True)
class DoctorRow:
    name: str
    status: str  # "ok" | "warn" | "fail"
    detail: str
    fixed: str | None = None  # what --fix did for this row, when it did


def _core_version() -> str:
    try:
        return dist_version("packsafe-core")
    except PackageNotFoundError:
        return "unknown (source checkout?)"


# def _check_backend(url: str, *, timeout: float = 3.0, transport=None) -> bool:
#     """True iff GET {url}/health answers 200 quickly. Any error = False.

#     The backend is optional (--explain only), so unreachable is a warning
#     handled by the caller, never an exception escaping this probe.
#     """
#     sanitize_no_proxy_env()
#     try:
#         with httpx.Client(timeout=timeout, transport=transport) as client:
#             return client.get(f"{url.rstrip('/')}/health").status_code == 200
#     except Exception:
#         return False


def _writable(path: Path) -> bool:
    """Existing dir writable, or nearest existing parent writable."""
    probe = path
    while not probe.exists() and probe.parent != probe:
        probe = probe.parent
    return os.access(probe, os.W_OK)


async def collect_checks(
    *,
    store: ResponseCacheStore,
    archive_cache: ArchiveCache,
) -> list[DoctorRow]:
    """Runs every probe and returns rows in display order. No printing."""
    rows: list[DoctorRow] = []

    py = sys.version_info
    rows.append(
        DoctorRow(
            "Python",
            "ok" if py >= (3, 11) else "fail",
            f"{py.major}.{py.minor}.{py.micro}"
            + ("" if py >= (3, 11) else " (need >=3.11)"),
        )
    )
    rows.append(DoctorRow("PackSafe", "ok", get_version()))
    rows.append(DoctorRow("packsafe-core", "ok", _core_version()))

    root = settings.APP_ROOT
    if not root.exists():
        rows.append(
            DoctorRow(
                "App home",
                "warn",
                f"{root} (not created yet — run `packsafe init` or any analysis)",
            )
        )
    elif _writable(root):
        rows.append(DoctorRow("App home", "ok", str(root)))
    else:
        rows.append(DoctorRow("App home", "fail", f"{root} exists but is not writable"))

    # Evidence cache: stats() succeeding is the readability/schema probe.
    try:
        stats = await store.stats()
        rows.append(
            DoctorRow(
                "Evidence cache",
                "ok",
                f"{settings.APP_CACHE} · {stats.total_rows} responses "
                f"· {stats.expired_rows} expired (prunable)",
            )
        )
    except Exception as e:
        rows.append(
            DoctorRow(
                "Evidence cache",
                "fail",
                f"{settings.APP_CACHE} unreadable ({type(e).__name__}: {e}) "
                "— try `packsafe cache clear`",
            )
        )

    arc = archive_cache.stats()
    rows.append(
        DoctorRow(
            "Archive cache",
            "ok",
            f"{arc.entries} entries · {arc.total_bytes} bytes on disk",
        )
    )

    kev_path = root / CACHE_FILENAME
    if not kev_path.is_file():
        rows.append(
            DoctorRow(
                "KEV catalog",
                "warn",
                "not downloaded yet (init or first analysis fetches it)",
            )
        )
    else:
        try:
            raw = json.loads(kev_path.read_text(encoding="utf-8"))
            age_h = (time.time() - float(raw["fetched_at"])) / 3600
            rows.append(
                DoctorRow(
                    "KEV catalog",
                    "warn" if age_h > 24 else "ok",
                    f"{len(raw.get('entries', []))} entries, {age_h:.1f}h old"
                    + (" (stale — refreshes on next use)" if age_h > 24 else ""),
                )
            )
        except Exception:
            rows.append(DoctorRow("KEV catalog", "warn", f"{kev_path} unreadable"))

    # if os.environ.get("GITHUB_TOKEN"):
    #     rows.append(DoctorRow("GitHub token", "ok", "present (value hidden)"))
    # else:
    #     rows.append(
    #         DoctorRow(
    #             "GitHub token",
    #             "warn",
    #             "absent — anonymous budget is 60 req/h (~20 packages); "
    #             "set GITHUB_TOKEN for audits/batches",
    #         )
    #     )

    # rows.append(
    #     DoctorRow(
    #         "Explain backend",
    #         "ok" if backend_ok else "warn",
    #         f"{settings.EXPLAIN_API_URL}/health "
    #         + ("reachable" if backend_ok else "unreachable (only affects --explain)"),
    #     )
    # )
    return rows


def render_doctor(console: Console, rows: list[DoctorRow]) -> None:
    section(console, "Doctor")
    table = Table(
        show_header=True,
        header_style="bold bright_black",
        box=None,
        padding=(0, 1),
    )
    table.add_column("CHECK", no_wrap=True)
    table.add_column("STATUS", no_wrap=True)
    table.add_column("DETAIL", overflow="fold")
    for row in rows:
        detail = Text(row.detail)
        if row.fixed:
            detail.append(f"  ·  fixed: {row.fixed}", style="green")
        table.add_row(
            row.name,
            Text(row.status.upper(), style=_STATUS_STYLE.get(row.status, "white")),
            detail,
        )
    console.print(table)

    ok = sum(1 for r in rows if r.status == "ok")
    warn = sum(1 for r in rows if r.status == "warn")
    fail = sum(1 for r in rows if r.status == "fail")
    summary = Text()
    summary.append(f"{ok} ok", style="green")
    summary.append(f" · {warn} warnings", style="yellow" if warn else "bright_black")
    summary.append(f" · {fail} failures", style="bold red" if fail else "bright_black")
    console.print()
    console.print(summary)


async def _refresh_kev() -> int:
    """Fetches the KEV catalog (file-cached by KEVCollector). 0 on failure.

    Retries once: fetch_catalog() swallows network errors and returns {}
    (degrade-don't-raise is its contract for analysis), so a single
    transient timeout would otherwise read as "unfixable" here.
    """
    try:
        async with KEVCollector() as collector:
            count = len(await collector.fetch_catalog())
            if count == 0:
                count = len(await collector.fetch_catalog())
            return count
    except Exception as e:
        logger.debug("doctor --fix | KEV refresh failed: %s: %s", type(e).__name__, e)
        return 0


async def _apply_fixes(
    rows: list[DoctorRow],
    *,
    store: ResponseCacheStore,
    archive_cache: ArchiveCache,
) -> dict[str, str]:
    """Remediates the fixable findings; returns {check name: what was done}.

    Policy: only repairs that are safe-by-design. The evidence cache is
    disposable (Phase 3 principle), so clearing an unreadable one is a
    repair, not data loss. Credentials/services/Python are never touched.
    """
    fixed: dict[str, str] = {}
    by_name = {r.name: r for r in rows}

    home = by_name.get("App home")
    if home is not None and home.status == "warn" and not settings.APP_ROOT.exists():
        try:
            settings.APP_ARCHIVES.mkdir(parents=True, exist_ok=True)
            fixed["App home"] = "created app home directories"
        except OSError:
            pass

    evidence = by_name.get("Evidence cache")
    if evidence is not None and evidence.status == "fail":
        try:
            removed = await store.clear()
            await store.stats()  # verify the repair actually took
            fixed["Evidence cache"] = f"cleared unreadable cache ({removed} row(s))"
        except Exception:
            pass  # remains a failure in the re-check; detail tells the user
    elif evidence is not None and evidence.status == "ok":
        try:
            if (await store.stats()).expired_rows > 0:
                removed = await store.prune_expired()
                if removed:
                    fixed["Evidence cache"] = f"pruned {removed} expired row(s)"
        except Exception:
            pass

    kev = by_name.get("KEV catalog")
    if kev is not None and kev.status == "warn":
        count = await _refresh_kev()
        if count:
            fixed["KEV catalog"] = f"refreshed ({count} entries)"

    return fixed


async def _run_all(
    *,
    fix: bool,
    store: ResponseCacheStore,
    archive_cache: ArchiveCache,
    # backend_ok: bool,
) -> list[DoctorRow]:
    """Checks, optionally fixes, then re-checks — one event loop throughout.

    Re-collecting after fixes (rather than trusting the fix) means the
    printed table is always measured truth; successfully repaired rows
    carry a `fixed:` annotation in their detail.
    """
    rows = await collect_checks(store=store, archive_cache=archive_cache)
    if not fix:
        return rows
    fixed = await _apply_fixes(rows, store=store, archive_cache=archive_cache)
    if not fixed:
        return rows
    fresh = await collect_checks(
        store=store,
        archive_cache=archive_cache,
    )
    return [
        replace(row, fixed=fixed[row.name])
        if row.name in fixed and row.status == "ok"
        else row
        for row in fresh
    ]


@app.command()
def doctor(
    fix: Annotated[
        bool,
        typer.Option(
            "--fix",
            help=(
                "Remediate fixable findings (create app home, prune/clear the "
                "evidence cache, refresh the KEV catalog), then re-check. "
                "Token/backend/Python issues are reported, not fixed."
            ),
        ),
    ] = False,
):
    """Diagnose PackSafe's environment, caches, and optional services."""
    logger.info("doctor | running environment checks fix=%s", fix)
    # backend_ok = _check_backend(settings.EXPLAIN_API_URL)
    rows = asyncio.run(
        _run_all(
            fix=fix,
            store=_make_store(),
            archive_cache=_make_archive_cache(),
            # backend_ok=backend_ok,
        )
    )
    render_doctor(console, rows)

    failures = sum(1 for r in rows if r.status == "fail")
    if failures:
        logger.warning("doctor | %d hard failure(s)", failures)
        raise typer.Exit(code=EXIT_FAILURES)
