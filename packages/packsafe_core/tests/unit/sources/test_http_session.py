"""Phase 2 tests: shared HttpSession pooling, per-host caps, ownership rules.

No sockets: a tracking transport records concurrency, MockTransport answers
canned responses. The contracts pinned here are the ones Phase 3 (response
cache) and Phase 5 (batch API) will build on.
"""

import asyncio

import httpx
import pytest
from packsafe_core.sources.http_session import HttpSession, session_scope


class _TrackingTransport(httpx.AsyncBaseTransport):
    """Transport that measures how many requests are actually in flight at once."""

    def __init__(self) -> None:
        self.calls = 0
        self.current = 0
        self.maximum = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.calls += 1
        self.current += 1
        self.maximum = max(self.maximum, self.current)
        try:
            await asyncio.sleep(0.02)
            return httpx.Response(200, json={"ok": True}, request=request)
        finally:
            self.current -= 1


class TestHttpSession:
    @pytest.mark.asyncio
    async def test_get_uses_transport_and_counts_per_host(self):
        seen: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(str(request.url))
            return httpx.Response(200, json={"hello": "world"})

        async with HttpSession(transport=httpx.MockTransport(handler)) as session:
            resp = await session.get("https://pypi.org/pypi/requests/json")
            assert resp.status_code == 200
            assert resp.json() == {"hello": "world"}
            await session.get("https://api.osv.dev/v1/query")

            assert session.request_count() == 2
            assert session.request_count("pypi.org") == 1
            assert session.host_counts() == {"pypi.org": 1, "api.osv.dev": 1}
        assert len(seen) == 2

    @pytest.mark.asyncio
    async def test_per_host_limit_caps_concurrency(self):
        transport = _TrackingTransport()
        async with HttpSession(
            transport=transport, per_host_limit=2
        ) as session:
            await asyncio.gather(
                *(session.get("https://api.github.com/repos/a/b") for _ in range(6))
            )
        assert transport.calls == 6
        assert transport.maximum <= 2

    @pytest.mark.asyncio
    async def test_stream_yields_body_and_counts(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"archive-bytes")

        async with HttpSession(
            transport=httpx.MockTransport(handler)
        ) as session:
            async with session.stream(
                "GET", "https://files.pythonhosted.org/pkg.whl"
            ) as resp:
                body = b"".join([chunk async for chunk in resp.aiter_bytes()])
            assert body == b"archive-bytes"
            assert session.request_count("files.pythonhosted.org") == 1

    @pytest.mark.asyncio
    async def test_injected_session_is_not_closed_by_scope(self):
        """Ownership rule: whoever creates the session closes it, nobody else."""
        session = HttpSession(
            transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))
        )
        try:
            async with session_scope(session) as borrowed:
                assert borrowed is session
            assert not session.client.is_closed
        finally:
            await session.aclose()
        assert session.client.is_closed

    @pytest.mark.asyncio
    async def test_standalone_scope_closes_owned_session(self):
        async with session_scope(
            None,
            transport=httpx.MockTransport(lambda r: httpx.Response(200, json={})),
        ) as session:
            client = session.client
            assert not client.is_closed
        assert client.is_closed

    @pytest.mark.asyncio
    async def test_injected_client_is_borrowed_not_owned(self):
        client = httpx.AsyncClient(
            transport=httpx.MockTransport(lambda r: httpx.Response(200, json={}))
        )
        session = HttpSession(client=client)
        await session.aclose()
        # We did not create this client, so aclose() must leave it open.
        assert not client.is_closed
        await client.aclose()
