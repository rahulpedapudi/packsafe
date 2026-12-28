"""Phase 3 store tests: roundtrip, TTL expiry, key canonicalization, schema reset.

In-memory SQLite (StaticPool so every connection sees the same database).
A mutable fake clock makes TTL tests instant instead of hour-long.
"""

from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from packsafe_core.db.cache import ResponseCacheStore, cache_key_for, policy_for_host
from packsafe_core.db.models import CacheMeta
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import StaticPool


@pytest_asyncio.fixture
async def engine():
    eng = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    yield eng
    await eng.dispose()


@pytest.fixture
def clock():
    return [datetime(2026, 12, 27, 12, 0, tzinfo=UTC)]


@pytest_asyncio.fixture
async def store(engine, clock):
    return ResponseCacheStore(engine=engine, now_fn=lambda: clock[0])


async def _put(store, key="v1:abc", ttl=24.0):
    await store.put(
        key,
        source="registry",
        url="https://pypi.org/pypi/requests/json",
        status_code=200,
        content_type="application/json",
        headers={
            "content-type": "application/json",
            "link": '<https://x>; rel="last"',
            "authorization": "Bearer secret-token",
            "set-cookie": "session=abc",
        },
        payload=b'{"info": {"name": "requests"}}',
        ttl_hours=ttl,
    )


class TestStore:
    @pytest.mark.asyncio
    async def test_put_get_roundtrip_filters_headers(self, store):
        await _put(store)
        hit = await store.get("v1:abc")
        assert hit is not None
        assert hit.payload == b'{"info": {"name": "requests"}}'
        assert hit.status_code == 200
        # Whitelist: link survives (GitHub pagination needs it), secrets don't.
        assert hit.headers["link"] == '<https://x>; rel="last"'
        assert "authorization" not in hit.headers
        assert "set-cookie" not in hit.headers

    @pytest.mark.asyncio
    async def test_miss_returns_none(self, store):
        assert await store.get("v1:missing") is None

    @pytest.mark.asyncio
    async def test_expired_entry_is_miss_and_evicted(self, store, clock):
        await _put(store, ttl=1.0)
        clock[0] += timedelta(hours=2)
        assert await store.get("v1:abc") is None

    @pytest.mark.asyncio
    async def test_upsert_replaces_payload_and_refreshes_expiry(self, store, clock):
        await _put(store, ttl=1.0)
        clock[0] += timedelta(minutes=30)
        await store.put(
            "v1:abc",
            source="registry",
            url="https://pypi.org/pypi/requests/json",
            status_code=200,
            content_type="application/json",
            headers={},
            payload=b'{"v": 2}',
            ttl_hours=1.0,
        )
        clock[0] += timedelta(minutes=45)  # 75m after first put, 45m after second
        hit = await store.get("v1:abc")
        assert hit is not None
        assert hit.payload == b'{"v": 2}'

    @pytest.mark.asyncio
    async def test_oversize_payload_skipped(self, engine, clock):
        small = ResponseCacheStore(
            engine=engine, now_fn=lambda: clock[0], max_payload_bytes=4
        )
        stored = await small.put(
            "v1:big",
            source="registry",
            url="https://pypi.org/pypi/big/json",
            status_code=200,
            content_type="application/json",
            headers={},
            payload=b"12345",
            ttl_hours=24.0,
        )
        assert stored is False
        assert await small.get("v1:big") is None

    @pytest.mark.asyncio
    async def test_schema_version_mismatch_recreates_table(self, engine, store):
        await _put(store)
        assert await store.get("v1:abc") is not None

        # Simulate an older-schema database.
        factory = async_sessionmaker(
            bind=engine, class_=AsyncSession, expire_on_commit=False
        )
        async with factory() as session:
            row = await session.get(CacheMeta, "schema_version")
            row.value = "0"
            await session.commit()

        fresh = ResponseCacheStore(engine=engine)
        await fresh.ensure_schema()
        assert await fresh.get("v1:abc") is None  # table recreated, data gone


class TestCacheKey:
    def test_query_param_order_does_not_change_key(self):
        a = cache_key_for("GET", "https://api.first.org/data/v1/epss?cve=CVE-1", {})
        b = cache_key_for(
            "GET", "https://api.first.org/data/v1/epss", {"params": {"cve": "CVE-1"}}
        )
        assert a == b

    def test_post_json_key_order_does_not_change_key(self):
        a = cache_key_for(
            "POST",
            "https://api.osv.dev/v1/query",
            {"json": {"package": {"name": "django"}, "version": "5.0"}},
        )
        b = cache_key_for(
            "POST",
            "https://api.osv.dev/v1/query",
            {"json": {"version": "5.0", "package": {"name": "django"}}},
        )
        assert a == b

    def test_different_version_different_key(self):
        a = cache_key_for("GET", "https://pypi.org/pypi/requests/json", {})
        b = cache_key_for(
            "POST", "https://api.osv.dev/v1/query", {"json": {"version": "2.0"}}
        )
        assert a != b

    def test_auth_headers_do_not_fragment_key(self):
        # Headers are excluded from the fingerprint by design (see cache.py).
        a = cache_key_for("GET", "https://api.github.com/repos/a/b", {})
        b = cache_key_for(
            "GET",
            "https://api.github.com/repos/a/b",
            {"headers": {"Authorization": "Bearer x"}},
        )
        assert a == b


class TestHostPolicy:
    def test_known_hosts_have_ttls_from_freshness(self):
        assert policy_for_host("api.osv.dev") == ("osv", 6.0)
        assert policy_for_host("pypi.org") == ("registry", 24.0)
        assert policy_for_host("api.deps.dev") == ("deps_dev", 12.0)

    def test_unknown_host_not_cached(self):
        assert policy_for_host("example.com") == (None, None)


class TestStatsAndClear:
    @pytest.mark.asyncio
    async def test_stats_counts_by_source_and_expired(self, store, clock):
        await _put(store, key="v1:a", ttl=1.0)
        await _put(store, key="v1:b", ttl=1.0)
        clock[0] += timedelta(hours=2)  # both expire (put() itself sweeps expired rows)
        stats = await store.stats()
        assert stats.total_rows == 2
        assert stats.by_source == {"registry": 2}
        assert stats.expired_rows == 2
        assert stats.earliest_fetched_at is not None
        assert stats.latest_fetched_at is not None

    @pytest.mark.asyncio
    async def test_clear_empties_and_counts(self, store):
        await _put(store, key="v1:a")
        await _put(store, key="v1:b")
        assert await store.clear() == 2
        assert (await store.stats()).total_rows == 0
        assert await store.get("v1:a") is None
