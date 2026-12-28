"""`packsafe cache status|prune|clear` over isolated tmp caches.

The store/archive factories are monkeypatched to tmp-backed instances and
settings paths point at tmp dirs, so the real ~/.packsafe is never touched.
Contracts: status is read-only reporting; prune removes only expired/aged;
clear refuses without confirmation in non-interactive mode and empties
everything (except config/logs) with --yes.
"""

from __future__ import annotations

import asyncio
import os
import time
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
import typer
from packsafe_cli.commands import cache as cache_cmd
from packsafe_core.config import settings
from packsafe_core.db.cache import ResponseCacheStore
from packsafe_core.sources.archive_cache import ArchiveCache
from rich.console import Console
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool

SHA = "a" * 64
NOW = datetime(2026, 12, 27, 12, 0, tzinfo=UTC)


@pytest_asyncio.fixture
async def env(tmp_path, monkeypatch):
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    clock = [NOW]
    store = ResponseCacheStore(engine=engine, now_fn=lambda: clock[0])
    archives = ArchiveCache(tmp_path / "archives")

    # one expired + one fresh evidence row
    for key, ttl in (("v1:old", 1.0), ("v1:fresh", 24.0)):
        await store.put(
            key,
            source="registry",
            url="https://pypi.org/pypi/requests/json",
            status_code=200,
            content_type="application/json",
            headers={},
            payload=b"{}",
            ttl_hours=ttl,
        )
    clock[0] = NOW + timedelta(hours=2)  # v1:old now expired

    # one archive entry, aged 40 days
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    (src / "pkg" / "mod.py").write_text("x=1\n")
    archives.publish(SHA, src, size_bytes=4, file_count=1, source_url="u")
    old = time.time() - 40 * 86400
    os.utime(tmp_path / "archives" / SHA, (old, old))

    monkeypatch.setattr(cache_cmd, "_make_store", lambda: store)
    monkeypatch.setattr(cache_cmd, "_make_archive_cache", lambda: archives)
    monkeypatch.setattr(settings, "APP_ROOT", tmp_path)
    monkeypatch.setattr(settings, "APP_CACHE", tmp_path / "cache.db")
    monkeypatch.setattr(settings, "APP_ARCHIVES", tmp_path / "archives")
    console = Console(width=100, force_terminal=True, no_color=True, record=True)
    monkeypatch.setattr(cache_cmd, "console", console)

    yield store, archives, console
    await engine.dispose()


class TestStatus:
    def test_status_reports_counts(self, env):
        cache_cmd.status()
        out = env[2].export_text()
        assert "Evidence cache" in out
        assert "Cached responses" in out
        assert "Expired (prunable)" in out
        assert "Archive cache" in out
        assert "Not downloaded yet" in out  # no KEV file in tmp root


class TestPrune:
    def test_prune_removes_only_expired_by_default(self, env):
        store, archives, console = env
        cache_cmd.prune()
        out = console.export_text()
        assert "pruned 1 expired" in out

        stats = asyncio.run(store.stats())
        assert stats.total_rows == 1  # the fresh row survives
        assert archives.load_extracted(SHA) is not None  # archives untouched

    def test_prune_archives_by_age(self, env):
        _, archives, console = env
        cache_cmd.prune(archives_older_than=30.0)
        assert archives.load_extracted(SHA) is None
        assert "pruned 1 entrie(s) older than 30 day(s)" in console.export_text()

    def test_prune_negative_age_rejected(self, env):
        with pytest.raises(typer.BadParameter):
            cache_cmd.prune(archives_older_than=-1.0)


class TestClear:
    def test_clear_refused_noninteractive_without_yes(self, env):
        store, archives, _ = env
        with pytest.raises(typer.Exit) as exc:
            cache_cmd.clear(yes=False, include_kev=False)
        assert exc.value.exit_code == 1
        # nothing was deleted
        assert asyncio.run(store.stats()).total_rows == 2
        assert archives.load_extracted(SHA) is not None

    def test_clear_yes_empties_everything(self, env):
        store, archives, console = env
        cache_cmd.clear(yes=True, include_kev=False)
        assert asyncio.run(store.stats()).total_rows == 0
        assert archives.stats().entries == 0
        assert "Cleared 2 cached response(s)" in console.export_text()
