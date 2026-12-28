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
* Sanitizes bracketed-IPv6 `NO_PROXY` entries before client construction
  (``sanitize_no_proxy_env``) — httpx otherwise crashes on `[::1]` — and
  falls back to ``trust_env=False`` if proxy env is otherwise unparseable.
  System proxies remain honored in the normal case.

WHAT IT DELIBERATELY DOES NOT DO:
* No retries: retry/backoff policy differs per source (GitHub parses
  secondary-rate-limit responses, OSV treats 404 as MISSING evidence, ...),
  so collectors keep their existing retry loops and just call ``get``/``post``
  per attempt. The semaphore is acquired per attempt, never held across a sleep.
* Response caching (Phase 3): when constructed with a ``ResponseCacheStore``
  (the pipeline does this; standalone collector use does not), ``request()``
  serves fresh cached responses from SQLite and stores 200s on a live fetch,
  with per-key single-flight locking so concurrent identical requests fetch
  once. ``stream()`` (archive downloads) is never cached here — Phase 4 owns
  archives, content-addressed by SHA-256. Cache failures never fail a
  request: the session disables caching for the rest of the run and fetches
  live. See ``db/cache.py`` for the disposable-cache principles.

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
import os
import re
from collections import Counter
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import urlparse

import httpx

# Runtime import is safe: db.cache depends on config/models only, never on
# sources — the dependency arrow is one-way (session -> cache store).
from ..db.cache import (
    CachedResponse,
    ResponseCacheStore,
    cache_key_for,
    policy_for_host,
)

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


# A bracketed IPv6 literal as it appears in NO_PROXY on some systems:
# "[::1]", "[2001:db8::1]:8080", optionally with a leading dot (".[::1]").
_BRACKETED_IPV6_RE = re.compile(r"^(\.?)\[(.+)\](?::\d+)?$")


def sanitize_no_proxy_env() -> None:
    """Rewrites bracketed IPv6 entries in NO_PROXY/no_proxy to bare form.

    WHY: httpx (trust_env=True, the default) parses the lowercase `no_proxy`
    at AsyncClient construction and misreads "[::1]" as host "" with port
    ":1]", raising `InvalidURL: Invalid port` — the client, and therefore
    any analysis, dies before a single request is made. The bracketed form
    is what several tools write and what curl accepts; httpx wants "::1".

    WHAT: for each of NO_PROXY/no_proxy present in the environment, strip
    brackets (and any :port suffix — NO_PROXY matching is by host) from
    entries matching ^\\.?\\[addr\\](:\\d+)?$, preserving a leading dot.
    Idempotent; a no-op (no env write at all) when nothing is bracketed,
    so normal environments are never mutated. Call before constructing
    any httpx client that relies on trust_env.
    """
    for var in ("NO_PROXY", "no_proxy"):
        raw = os.environ.get(var)
        if not raw or "[" not in raw:
            continue
        entries: list[str] = []
        changed = False
        for entry in raw.split(","):
            entry = entry.strip()
            if not entry:
                continue
            match = _BRACKETED_IPV6_RE.match(entry)
            if match:
                entries.append(f"{match.group(1)}{match.group(2)}")
                changed = True
            else:
                entries.append(entry)
        if changed:
            cleaned = ",".join(entries)
            os.environ[var] = cleaned
            logger.debug("sanitized %s for httpx: %r -> %r", var, raw, cleaned)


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
        cache: ResponseCacheStore | None = None,
    ) -> None:
        # Phase 3: caching is opt-in. The pipeline injects a ResponseCacheStore;
        # standalone collector sessions (session_scope without `cache=`) stay
        # uncached, preserving their pre-Phase-3 behavior exactly.
        self._cache = cache
        self._cache_hits = 0
        self._cache_misses = 0
        # Per-key single-flight locks (created lazily in _lock_for). Entries
        # live as long as the session — fine for a run/batch-scoped session.
        self._key_locks: dict[str, asyncio.Lock] = {}
        # An injected client is borrowed (caller owns/closes it); a client we
        # build from transport/timeout/limits is ours to close in aclose().
        self._owns_client = client is None
        if client is not None:
            self._client = client
        else:
            # Sanitize first (see sanitize_no_proxy_env): a bracketed-IPv6
            # NO_PROXY crashes httpx's env parsing at construction time.
            sanitize_no_proxy_env()
            client_kwargs = dict(
                timeout=timeout if timeout is not None else DEFAULT_TIMEOUT,
                follow_redirects=True,
                transport=transport,
                limits=limits or DEFAULT_LIMITS,
            )
            try:
                self._client = httpx.AsyncClient(**client_kwargs)
            except (httpx.InvalidURL, ValueError) as e:
                # Belt and braces for other malformed proxy env values the
                # sanitizer doesn't know about: losing proxy support for
                # this run beats dying before analysis starts.
                logger.warning(
                    "httpx client creation failed (%s: %s); retrying with "
                    "trust_env=False (system proxies ignored for this run)",
                    type(e).__name__,
                    e,
                )
                self._client = httpx.AsyncClient(trust_env=False, **client_kwargs)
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
        """Snapshot of per-host *live network* request counts.

        Cache hits do not increment these — they measure actual traffic,
        which is what rate-limit budgets and benchmarks care about.
        """
        return dict(self._counts)

    def cache_stats(self) -> dict[str, int]:
        """Cache hits/misses for this session (miss = live fetch performed
        for a cacheable request; uncacheable hosts/methods count neither)."""
        return {"hits": self._cache_hits, "misses": self._cache_misses}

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
        """One request under the host's in-flight cap. Retries stay with callers.

        With a cache store injected, cacheable hosts (see db.cache.HOST_POLICIES)
        go through the cached path; everything else is a direct live fetch.
        """
        host = _host_of(url)
        if self._cache is not None:
            source, ttl_hours = policy_for_host(host)
            if ttl_hours is not None:
                return await self._request_cached(
                    method, url, host, source, ttl_hours, **kwargs
                )
        return await self._fetch_live(method, url, host, **kwargs)

    async def _fetch_live(
        self, method: str, url: str | httpx.URL, host: str, **kwargs
    ) -> httpx.Response:
        """Live request under the host cap; the *only* place counts increment."""
        self._counts[host] += 1
        async with self._semaphore_for(host):
            return await self._client.request(method, url, **kwargs)

    def _lock_for(self, cache_key: str) -> asyncio.Lock:
        # No await between check and set, so this is atomic under asyncio's
        # cooperative scheduling — no separate guard lock needed.
        lock = self._key_locks.get(cache_key)
        if lock is None:
            lock = asyncio.Lock()
            self._key_locks[cache_key] = lock
        return lock

    async def _cache_get(self, cache_key: str) -> CachedResponse | None:
        """Cache read that can never fail the request: on any store error,
        caching is disabled for the rest of this run (log once) and the
        caller proceeds live. A broken cache must cost speed, not correctness.
        """
        if self._cache is None:
            return None
        try:
            return await self._cache.get(cache_key)
        except Exception as e:  # noqa: BLE001 - deliberate: cache errors degrade to live fetch
            logger.warning(
                "response cache disabled for rest of run after error: %s: %s",
                type(e).__name__,
                e,
            )
            self._cache = None
            return None

    def _synthetic_response(
        self, method: str, url: str | httpx.URL, hit: CachedResponse
    ) -> httpx.Response:
        """Rebuilds an httpx.Response from stored bytes + whitelisted headers.

        Adds provenance headers so anything downstream can tell a replay from
        a fetch and how old the data is. Collectors only read status_code,
        headers (e.g. GitHub `link`) and json() — all preserved.
        """
        headers = dict(hit.headers)
        headers["x-packsafe-cache-hit"] = "1"
        headers["x-packsafe-fetched-at"] = hit.fetched_at.isoformat()
        return httpx.Response(
            hit.status_code,
            content=hit.payload,
            headers=headers,
            request=httpx.Request(method, str(url)),
        )

    async def _request_cached(
        self,
        method: str,
        url: str | httpx.URL,
        host: str,
        source: str,
        ttl_hours: float,
        **kwargs,
    ) -> httpx.Response:
        """Cache-aware request: hit -> replay; miss -> single-flight live fetch + store."""
        cache_key = cache_key_for(method, str(url), kwargs)

        hit = await self._cache_get(cache_key)
        if hit is not None:
            self._cache_hits += 1
            logger.debug(
                "http cache hit | source=%s host=%s key=%s fetched_at=%s",
                source,
                host,
                cache_key[:19],
                hit.fetched_at.isoformat(),
            )
            return self._synthetic_response(method, url, hit)

        # Single-flight: concurrent identical requests wait for the first
        # fetcher instead of stampeding the API (and the GitHub quota).
        async with self._lock_for(cache_key):
            # Re-check: the task ahead of us may have filled the cache.
            hit = await self._cache_get(cache_key)
            if hit is not None:
                self._cache_hits += 1
                return self._synthetic_response(method, url, hit)

            self._cache_misses += 1
            response = await self._fetch_live(method, url, host, **kwargs)

            # Store policy lives here + store: only 200s, size-capped in store.
            # Errors (incl. unreadable bodies) skip storage silently — a
            # transient failure must never become a permanent cached answer.
            if self._cache is not None and response.status_code == 200:
                try:
                    await self._cache.put(
                        cache_key,
                        source=source,
                        url=str(url),
                        status_code=response.status_code,
                        content_type=response.headers.get("content-type"),
                        headers=dict(response.headers),
                        payload=response.content,
                        ttl_hours=ttl_hours,
                    )
                except Exception as e:  # noqa: BLE001 - deliberate, see _cache_get
                    logger.warning(
                        "response cache disabled for rest of run after error: %s: %s",
                        type(e).__name__,
                        e,
                    )
                    self._cache = None
            return response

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
