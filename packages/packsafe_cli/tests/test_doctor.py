"""`doctor`: diagnostics rows, warning vs failure semantics, exit codes.

Contracts: optional things (GitHub token, explain backend, KEV freshness)
warn but never fail; only hard failures (unwritable home, unreadable cache
DB) exit 1. Secrets are never printed (token check is presence-only).
"""

from __future__ import annotations

import json
import time

import httpx
import pytest
import pytest_asyncio
import typer
from packsafe_cli.commands import doctor as doctor_cmd
from packsafe_core.config import settings
from packsafe_core.db.cache import EvidenceCacheStats, ResponseCacheStore
from packsafe_core.sources.archive_cache import ArchiveCache
from rich.console import Console
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool


@pytest.fixture
def _env(tmp_path, monkeypatch):
    """Points settings at a tmp app home; returns a healthy-state builder."""
    monkeypatch.setattr(settings, "APP_ROOT", tmp_path)
    monkeypatch.setattr(settings, "APP_CACHE", tmp_path / "cache.db")
    monkeypatch.setattr(settings, "APP_ARCHIVES", tmp_path / "archives")
    (tmp_path / "kev_catalog.json").write_text(
        json.dumps({"fetched_at": time.time(), "entries": [{"cve_id": "CVE-1"}]})
    )
    return tmp_path


@pytest_asyncio.fixture
async def store():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    yield ResponseCacheStore(engine=engine)
    await engine.dispose()


class _BrokenStore:
    async def stats(self):
        raise RuntimeError("database disk image is malformed")


class TestCollectChecks:
    @pytest.mark.asyncio
    async def test_healthy_environment_all_ok(self, _env, store, tmp_path, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "secret-value")
        await store.put(
            "v1:x",
            source="registry",
            url="https://pypi.org/pypi/requests/json",
            status_code=200,
            content_type="application/json",
            headers={},
            payload=b"{}",
            ttl_hours=24,
        )
        rows = await doctor_cmd.collect_checks(
            store=store, archive_cache=ArchiveCache(tmp_path / "archives"), backend_ok=True
        )
        by_name = {r.name: r for r in rows}
        assert all(r.status == "ok" for r in rows), by_name
        assert "secret-value" not in " ".join(r.detail for r in rows)

    @pytest.mark.asyncio
    async def test_warnings_for_optional_missing(self, _env, store, tmp_path, monkeypatch):
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        # stale KEV: fetched 30h ago
        kev = tmp_path / "kev_catalog.json"
        kev.write_text(json.dumps({"fetched_at": time.time() - 30 * 3600, "entries": []}))
        rows = await doctor_cmd.collect_checks(
            store=store, archive_cache=ArchiveCache(tmp_path / "archives"), backend_ok=False
        )
        by_name = {r.name: r for r in rows}
        assert by_name["GitHub token"].status == "warn"
        assert by_name["Explain backend"].status == "warn"
        assert by_name["KEV catalog"].status == "warn"
        assert all(r.status != "fail" for r in rows)

    @pytest.mark.asyncio
    async def test_broken_cache_is_fail(self, _env, tmp_path):
        rows = await doctor_cmd.collect_checks(
            store=_BrokenStore(),  # type: ignore[arg-type]
            archive_cache=ArchiveCache(tmp_path / "archives"),
            backend_ok=True,
        )
        by_name = {r.name: r for r in rows}
        assert by_name["Evidence cache"].status == "fail"
        assert "cache clear" in by_name["Evidence cache"].detail


class TestBackendProbe:
    def test_probe_true_on_200(self):
        transport = httpx.MockTransport(lambda r: httpx.Response(200, json={}))
        assert doctor_cmd._check_backend("http://x.test", transport=transport) is True

    def test_probe_false_on_500_and_on_error(self):
        bad = httpx.MockTransport(lambda r: httpx.Response(500))
        assert doctor_cmd._check_backend("http://x.test", transport=bad) is False

        def boom(request):
            raise httpx.ConnectError("refused", request=request)

        assert doctor_cmd._check_backend("http://x.test", transport=httpx.MockTransport(boom)) is False


class TestDoctorCommand:
    def test_exit1_on_hard_failure(self, _env, tmp_path, monkeypatch):
        console = Console(width=100, force_terminal=True, no_color=True, record=True)
        monkeypatch.setattr(doctor_cmd, "console", console)
        monkeypatch.setattr(doctor_cmd, "_make_store", lambda: _BrokenStore())
        monkeypatch.setattr(
            doctor_cmd, "_make_archive_cache", lambda: ArchiveCache(tmp_path / "a")
        )
        monkeypatch.setattr(doctor_cmd, "_check_backend", lambda url: True)

        with pytest.raises(typer.Exit) as exc:
            doctor_cmd.doctor()
        assert exc.value.exit_code == 1
        assert "1 failures" in console.export_text()

    def test_exit0_with_warnings_only(self, _env, tmp_path, monkeypatch):
        class _OkStore:
            async def stats(self):
                return EvidenceCacheStats(0, {}, 0, None, None)

        console = Console(width=100, force_terminal=True, no_color=True, record=True)
        monkeypatch.setattr(doctor_cmd, "console", console)
        monkeypatch.setattr(doctor_cmd, "_check_backend", lambda url: False)
        monkeypatch.setattr(doctor_cmd, "_make_store", lambda: _OkStore())
        monkeypatch.setattr(
            doctor_cmd, "_make_archive_cache", lambda: ArchiveCache(tmp_path / "a")
        )
        monkeypatch.delenv("GITHUB_TOKEN", raising=False)
        doctor_cmd.doctor()  # no raise: warnings only
        out = console.export_text()
        assert "0 failures" in out and "warnings" in out


class _FakeStore:
    """Stateful fake: stats() reflects `expired` until prune/clear flips it."""

    def __init__(self, *, expired=0, broken=False):
        self.expired = expired
        self.broken = broken
        self.pruned = False
        self.cleared = False

    async def stats(self):
        if self.broken and not self.cleared:
            raise RuntimeError("database disk image is malformed")
        return EvidenceCacheStats(3, {"registry": 3}, 0 if self.pruned else self.expired, None, None)

    async def prune_expired(self):
        n = self.expired
        self.pruned = True
        return n

    async def clear(self):
        self.cleared = True
        return 3


class TestDoctorFix:
    def _setup(self, tmp_path, monkeypatch, store):
        console = Console(width=100, force_terminal=True, no_color=True, record=True)
        monkeypatch.setattr(doctor_cmd, "console", console)
        monkeypatch.setattr(doctor_cmd, "_make_store", lambda: store)
        monkeypatch.setattr(
            doctor_cmd, "_make_archive_cache", lambda: ArchiveCache(tmp_path / "a")
        )
        monkeypatch.setattr(doctor_cmd, "_check_backend", lambda url: True)
        monkeypatch.setenv("GITHUB_TOKEN", "x")
        return console

    def test_fix_prunes_expired_evidence(self, _env, tmp_path, monkeypatch):
        store = _FakeStore(expired=2)
        console = self._setup(tmp_path, monkeypatch, store)
        doctor_cmd.doctor(fix=True)  # no raise
        assert store.pruned is True
        assert "fixed: pruned 2 expired row(s)" in console.export_text()

    def test_fix_creates_missing_app_home(self, _env, tmp_path, monkeypatch):
        missing = tmp_path / "does-not-exist-yet"
        monkeypatch.setattr(settings, "APP_ROOT", missing)
        monkeypatch.setattr(settings, "APP_ARCHIVES", missing / "archives")

        async def fake_refresh():
            path = missing / "kev_catalog.json"
            path.write_text(json.dumps({"fetched_at": __import__("time").time(), "entries": [{}]}))
            return 1

        monkeypatch.setattr(doctor_cmd, "_refresh_kev", fake_refresh)
        console = self._setup(tmp_path, monkeypatch, _FakeStore())

        doctor_cmd.doctor(fix=True)
        assert missing.is_dir()
        out = console.export_text()
        assert "fixed: created app home" in out
        assert "fixed: refreshed" in out

    def test_fix_repairs_broken_cache_via_clear(self, _env, tmp_path, monkeypatch):
        store = _FakeStore(broken=True)
        console = self._setup(tmp_path, monkeypatch, store)
        doctor_cmd.doctor(fix=True)  # repaired -> no Exit(1)
        assert store.cleared is True
        assert "fixed: cleared unreadable cache" in console.export_text()

    def test_unfixable_still_exits_1(self, _env, tmp_path, monkeypatch):
        class _HopelessStore(_FakeStore):
            async def clear(self):
                raise RuntimeError("still broken")

        console = self._setup(tmp_path, monkeypatch, _HopelessStore(broken=True))
        with pytest.raises(typer.Exit) as exc:
            doctor_cmd.doctor(fix=True)
        assert exc.value.exit_code == 1
        assert "1 failures" in console.export_text()


class TestRefreshKevRetry:
    @pytest.mark.asyncio
    async def test_transient_empty_then_success(self, monkeypatch):
        calls = 0

        class FakeCollector:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return None

            async def fetch_catalog(self):
                nonlocal calls
                calls += 1
                return {} if calls == 1 else {"CVE-1": object()}

        monkeypatch.setattr(doctor_cmd, "KEVCollector", FakeCollector)
        assert await doctor_cmd._refresh_kev() == 1
        assert calls == 2
