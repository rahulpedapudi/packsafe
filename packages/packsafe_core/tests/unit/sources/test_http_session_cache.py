"""Phase 3 session tests: cache hits, single-flight, store policy, fallback.

Counting MockTransport handlers prove network-call counts; an in-memory
SQLite store (StaticPool) backs the cache so nothing touches ~/.packsafe.
"""

import asyncio

import httpx
import pytest
import pytest_asyncio
from packsafe_core.db.cache import ResponseCacheStore
from packsafe_core.sources.http_session import HttpSession
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import StaticPool


@pytest_asyncio.fixture
async def store():
    engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    yield ResponseCacheStore(engine=engine)
    await engine.dispose()


class TestCachedRequests:
    @pytest.mark.asyncio
    async def test_second_identical_get_served_from_cache(self, store):
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(
                200,
                json={"info": {"name": "requests"}},
                headers={"link": '<https://next>; rel="next"'},
            )

        async with HttpSession(
            transport=httpx.MockTransport(handler), cache=store
        ) as session:
            first = await session.get("https://pypi.org/pypi/requests/json")
            second = await session.get("https://pypi.org/pypi/requests/json")

            assert first.json()["info"]["name"] == "requests"
            assert second.json()["info"]["name"] == "requests"
            assert calls == 1
            assert second.headers["x-packsafe-cache-hit"] == "1"
            # Whitelisted header survives the round-trip (GitHub pagination).
            assert second.headers["link"] == '<https://next>; rel="next"'
            assert session.cache_stats() == {"hits": 1, "misses": 1}
            assert session.request_count("pypi.org") == 1  # live fetches only

    @pytest.mark.asyncio
    async def test_post_cached_by_body_identity(self, store):
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, json={"vulns": []})

        body = {"package": {"name": "django", "ecosystem": "PyPI"}, "version": "5.0"}
        async with HttpSession(
            transport=httpx.MockTransport(handler), cache=store
        ) as session:
            await session.post("https://api.osv.dev/v1/query", json=body)
            await session.post("https://api.osv.dev/v1/query", json=dict(body))
            await session.post(
                "https://api.osv.dev/v1/query",
                json={**body, "version": "4.2"},
            )
            assert calls == 2  # same body hits; different version misses

    @pytest.mark.asyncio
    async def test_concurrent_identical_requests_fetch_once(self, store):
        calls = 0

        class SlowTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request):
                nonlocal calls
                calls += 1
                await asyncio.sleep(0.05)  # wide race window for stampedes
                return httpx.Response(200, json={"ok": True}, request=request)

        async with HttpSession(
            transport=SlowTransport(), cache=store
        ) as session:
            results = await asyncio.gather(
                *(session.get("https://api.github.com/repos/a/b") for _ in range(5))
            )
            assert all(r.status_code == 200 for r in results)
            assert calls == 1  # single-flight collapsed the stampede

    @pytest.mark.asyncio
    async def test_only_200s_are_cached(self, store):
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(404, json={})

        async with HttpSession(
            transport=httpx.MockTransport(handler), cache=store
        ) as session:
            await session.get("https://pypi.org/pypi/nope/json")
            await session.get("https://pypi.org/pypi/nope/json")
            assert calls == 2  # 404 must never become a permanent answer

    @pytest.mark.asyncio
    async def test_unknown_host_not_cached(self, store):
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, json={})

        async with HttpSession(
            transport=httpx.MockTransport(handler), cache=store
        ) as session:
            await session.get("https://example.com/data")
            await session.get("https://example.com/data")
            assert calls == 2

    @pytest.mark.asyncio
    async def test_no_cache_store_means_no_caching(self):
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, json={})

        async with HttpSession(
            transport=httpx.MockTransport(handler)
        ) as session:
            await session.get("https://pypi.org/pypi/requests/json")
            await session.get("https://pypi.org/pypi/requests/json")
            assert calls == 2  # standalone sessions stay uncached (Phase 2 compat)

    @pytest.mark.asyncio
    async def test_broken_store_falls_back_to_live(self):
        class BoomStore:
            async def get(self, key):
                raise RuntimeError("db on fire")

            async def put(self, *a, **kw):
                raise RuntimeError("db on fire")

        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, json={"ok": True})

        async with HttpSession(
            transport=httpx.MockTransport(handler), cache=BoomStore()  # type: ignore[arg-type]
        ) as session:
            resp = await session.get("https://pypi.org/pypi/requests/json")
            assert resp.status_code == 200
            await session.get("https://pypi.org/pypi/requests/json")
            assert calls == 2  # cache disabled after first error, live fetches continue
