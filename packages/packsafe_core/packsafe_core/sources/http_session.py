"""Shared HTTP session: one pooled client + per-host concurrency caps for a whole run.

WHY THIS EXISTS (Phase 2 of docs/scale-foundation-and-audit-plan.md):
Before this module, every collector built its own ``httpx.AsyncClient`` — several
per *request*. Each new client means a fresh TCP+TLS handshake, no connection
reuse across collectors, and no bound on how many requests hit one host at once.
That is fine for a single-package CLI call and unworkable for the batch analysis
an ``audit`` command needs: unbounded parallel calls earn 429s, and GitHub's
anonymous budget (60 req/h) is spent ~15 packages in.

WHAT IT DOES:
* Owns ONE ``httpx.AsyncClient`` with connection pooling, shared by every
  collector in a pipeline run (later: a whole batch).
* Caps in-flight requests per host with a lazily-created ``asyncio.Semaphore``
  per hostname, so fanning out stages/packages can never hammer one API with
  unlimited parallelism. The cap is per host, not global: PyPI, OSV and GitHub
  can still proceed in parallel with each other.
* Counts requests per host (:meth:`HttpSession.request_count`) so benchmarks
  and tests can prove call counts instead of guessing.

WHAT IT DELIBERATELY DOES NOT DO:
* No retries: retry/backoff policy differs per source (GitHub parses
  secondary-rate-limit responses, OSV treats 404 as MISSING evidence, ...),
  so collectors keep their existing retry loops and just call ``get``/``post``
  per attempt. The semaphore is acquired per attempt, never held across a sleep.
* No caching: that is Phase 3 (SQLite response cache). This session is the
  seam Phase 3 will hook into, which is why all traffic funnels through
  :meth:`request`/:meth:`stream` here.

OWNERSHIP RULE (important):
Whoever creates an ``HttpSession`` closes it (the pipeline does, in a finally
block). When a collector is *injected* with a session it must never close it.
Standalone collector use (no injection, e.g. unit tests, __main__ snippets)
goes through :func:`session_scope`, which yields a short-lived owned session
and closes it — identical lifecycle to the old per-request clients.
"""

from __future__ import annotations

import asyncio
import logging
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)

# Default max in-flight requests per host. Deliberately modest: the pipeline's
# stage fan-out is 4-wide today, and Phase 5's batch API will sit *above* this
# (package-count semaphore) — this cap is the polite-backstop per API host.
DEFAULT_PER_HOST_LIMIT = 5

# One timeout for the shared client. Collectors that need a tighter bound pass
# ``timeout=`` per request (PyPI passes 5s); when a session is injected, this
# session's timeout wins over the collector's standalone timeout.
DEFAULT_TIMEOUT = httpx.Timeout(connect=5.0, read=30.0, write=10.0, pool=10.0)

DEFAULT_LIMITS = httpx.Limits(max_connections=20, max_keepalive_connections=10)


def _host_of(url: str | httpx.URL) -> str:
    """Hostname for semaphore/count purposes; '' for unparseable URLs (still capped)."""
    return urlparse(str(url)).hostname or ""


class HttpSession:
    """A pooled HTTP client plus per-host in-flight caps. See module docstring."""

    def __init__(
        self,
        *,
        client: httpx.AsyncClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: httpx.Timeout | float | None = None,
        limits: httpx.Limits | None = None,
        per_host_limit: int = DEFAULT_PER_HOST_LIMIT,
        host_limits: dict[str, int] | None = None,
    ) -> None:
        # An injected client is borrowed (caller owns/closes it); a client we
        # build from transport/timeout/limits is ours to close in aclose().
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(
            timeout=timeout if timeout is not None else DEFAULT_TIMEOUT,
            follow_redirects=True,
            transport=transport,
            limits=limits or DEFAULT_LIMITS,
        )
        self._per_host_limit = per_host_limit
        self._host_limits = host_limits or {}
        # Semaphores are created lazily inside async methods: asyncio primitives
        # must not be created outside a running event loop on older Pythons, and
        # most hosts in a run are only ever touched by a handful of collectors.
        self._semaphores: dict[str, asyncio.Semaphore] = {}
        self._counts: Counter[str] = Counter()
        self._closed = False

    # -- introspection (benchmarks/tests) -------------------------------------

    @property
    def client(self) -> httpx.AsyncClient:
        """The underlying pooled client. Escape hatch for callers that need raw
        httpx features; prefer get/post/stream so the per-host cap applies."""
        return self._client

    def request_count(self, host: str | None = None) -> int:
        """Requests started so far: total, or for one host if given."""
        if host is None:
            return sum(self._counts.values())
        return self._counts[host]

    def host_counts(self) -> dict[str, int]:
        """Snapshot of per-host request counts."""
        return dict(self._counts)

    # -- internals -------------------------------------------------------------

    def _semaphore_for(self, host: str) -> asyncio.Semaphore:
        sem = self._semaphores.get(host)
        if sem is None:
            limit = self._host_limits.get(host, self._per_host_limit)
            sem = asyncio.Semaphore(max(1, limit))
            self._semaphores[host] = sem
        return sem

    # -- requests ----------------------------------------------------------------

    async def request(self, method: str, url: str | httpx.URL, **kwargs) -> httpx.Response:
        """One request under the host's in-flight cap. Retries stay with callers."""
        host = _host_of(url)
        self._counts[host] += 1
        async with self._semaphore_for(host):
            return await self._client.request(method, url, **kwargs)

    async def get(self, url: str | httpx.URL, **kwargs) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str | httpx.URL, **kwargs) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    @asynccontextmanager
    async def stream(
        self, method: str, url: str | httpx.URL, **kwargs
    ) -> AsyncIterator[httpx.Response]:
        """Streaming request (archive downloads) with the cap held for the stream.

        The semaphore is held until the body is consumed/closed — a download is
        one in-flight slot for its whole lifetime, which is exactly the point:
        ten concurrent 50MB downloads against files.pythonhosted.org must not
        happen just because a batch asked for ten packages at once.
        """
        host = _host_of(url)
        self._counts[host] += 1
        # One combined `async with`: semaphore acquired first, stream second,
        # both released together when the caller leaves the block.
        async with self._semaphore_for(host), self._client.stream(
            method, url, **kwargs
        ) as response:
            yield response

    # -- lifecycle -----------------------------------------------------------------

    async def aclose(self) -> None:
        """Closes the underlying client only if this session created it."""
        if self._owns_client and not self._closed:
            await self._client.aclose()
            self._closed = True

    async def __aenter__(self) -> HttpSession:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()


@asynccontextmanager
async def session_scope(
    injected: HttpSession | None, **session_kwargs
) -> AsyncIterator[HttpSession]:
    """Yield the injected session untouched, or a short-lived owned session.

    This is the ownership rule from the module docstring in one place:
    * injected (pipeline/batch run) -> shared, never closed here;
    * standalone collector use -> a temporary session with the collector's own
      timeout, closed on exit, matching the pre-Phase-2 per-request lifecycle.
    """
    if injected is not None:
        yield injected
        return
    async with HttpSession(**session_kwargs) as owned:
        yield owned
