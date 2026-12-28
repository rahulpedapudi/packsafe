"""SQLite response cache store (Phase 3) — the persistence behind HttpSession.

WHY A CACHE TABLE AT ALL (see docs/scale-foundation-and-audit-plan.md, Phase 3):
Every analysis re-fetched ~7 API responses live. Repeat runs — and the future
``audit`` batch command — paid full price (and full GitHub quota) every time.
This store persists raw HTTP responses so a warm run serves them from disk.

DESIGN PRINCIPLES (keep these in mind when editing):
1. DISPOSABLE. This DB is a cache, never a source of truth. Corrupt/locked/
   missing => caller falls back to a live fetch (HttpSession enforces this).
   Deleting ``~/.packsafe/cache.db`` is always safe. Hence: no migrations —
   a schema_version mismatch just drops and recreates the table.
2. RAW BYTES IN, RAW BYTES OUT. We store the exact response body and replay
   it through the same collector parsing code. No parsed/typed copies to
   drift from what the API sent, and scoring stays untouched.
3. SCORES ARE NOT CACHED HERE. Re-scoring is ~27ms; caching ScoreResult
   would need invalidation on every scoring-config change for no gain.
4. TTLs MIRROR freshness.yaml (the honesty contract the confidence engine
   already assumes): OSV 6h is the shortest because vulnerabilities must
   stay near-live; everything else 12-24h. Static analysis is immutable
   per archive SHA-256 and gets its own Phase 4 disk cache, not this table.
5. ONLY 200s, ONLY KNOWN HOSTS. Errors are never memoized (a transient 500
   must not become a permanent answer), and unknown hosts are not cached —
   caching is an explicit opt-in per evidence API, by hostname below.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from ..config import settings
from .models import CacheMeta, EvidenceCache

logger = logging.getLogger(__name__)

# Bump when the table shape or key derivation changes incompatibly. ensure_schema()
# drops+recreates on mismatch (safe: disposable cache, principle 1 above).
SCHEMA_VERSION = "1"

# Key prefix mirrors SCHEMA_VERSION semantics for the fingerprint itself.
KEY_VERSION = "v1"

# Response headers worth persisting: GitHub pagination reads `link`; etag/
# last-modified are kept for a possible future conditional-revalidation.
# Anything else (authorization-adjacent, cookies, set-cookie) is dropped —
# we never persist credentials or per-request headers.
HEADER_WHITELIST = frozenset({"link", "etag", "last-modified", "content-type"})

# Skip storing absurd payloads (protects the DB file; the KEV feed is the
# realistic case — it also has its own file cache, so skipping is harmless).
MAX_PAYLOAD_BYTES = 10 * 1024 * 1024

# Hostname -> (source label, TTL hours). Keep TTLs in sync with
# scoring/config/freshness.yaml. Unknown host => (None, None) => not cached.
HOST_POLICIES: dict[str, tuple[str, float]] = {
    "pypi.org": ("registry", 24.0),
    "api.osv.dev": ("osv", 6.0),
    "api.github.com": ("github", 24.0),
    "api.deps.dev": ("deps_dev", 12.0),
    "libraries.io": ("libraries_io", 24.0),
    "api.first.org": ("epss", 24.0),
    "www.cisa.gov": ("kev", 24.0),
}


def host_of(url: str) -> str:
    """Hostname part of a URL ('' if unparseable) — the cache policy lookup key."""
    return urlparse(str(url)).hostname or ""


def policy_for_host(host: str) -> tuple[str | None, float | None]:
    """(source, ttl_hours) for a host; (None, None) means 'do not cache'."""
    return HOST_POLICIES.get(host, (None, None))


def _aware(dt: datetime) -> datetime:
    """SQLite DATETIME round-trips may drop tzinfo; treat naive as UTC."""
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _canonical_body_hash(kwargs: dict[str, Any]) -> bytes:
    """Hash of the request body (POSTs like OSV are identified by their body).

    JSON bodies are canonicalized (sorted keys, compact separators) so
    {"a":1,"b":2} and {"b":2,"a":1} — the same query — share one key.
    Raw bytes/str bodies hash as-is. No body => empty hash input.
    """
    if "json" in kwargs and kwargs["json"] is not None:
        canonical = json.dumps(
            kwargs["json"], sort_keys=True, separators=(",", ":"), default=str
        ).encode()
    elif isinstance(kwargs.get("content"), (bytes, bytearray)):
        canonical = bytes(kwargs["content"])
    elif isinstance(kwargs.get("data"), (bytes, bytearray)):
        canonical = bytes(kwargs["data"])
    elif isinstance(kwargs.get("data"), str):
        canonical = kwargs["data"].encode()
    else:
        canonical = b""
    return hashlib.sha256(canonical).digest()


def cache_key_for(method: str, url: str, kwargs: dict[str, Any]) -> str:
    """Stable fingerprint of a request: 'v1:' + sha256(method + url + body).

    Normalization that matters:
    * query params (including httpx `params=`) sorted by (key, value), so
      parameter order never splits one logical request into two entries;
    * scheme/host lowercased (paths stay case-sensitive — registries differ);
    * headers/timeout/etc. excluded: auth must not fragment the cache, and
      a response's identity does not depend on them.
    """
    parsed = urlparse(str(url))
    query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
    params = kwargs.get("params")
    if params:
        if isinstance(params, dict):
            query_pairs += [(str(k), str(v)) for k, v in params.items()]
        else:  # list of tuples
            query_pairs += [(str(k), str(v)) for k, v in params]
    query_pairs.sort(key=lambda kv: (kv[0], kv[1]))
    normalized_url = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path}"
    if query_pairs:
        normalized_url += "?" + urlencode(query_pairs)

    hasher = hashlib.sha256()
    hasher.update(KEY_VERSION.encode())
    hasher.update(method.upper().encode())
    hasher.update(b"\n")
    hasher.update(normalized_url.encode())
    hasher.update(b"\n")
    hasher.update(_canonical_body_hash(kwargs))
    return f"{KEY_VERSION}:{hasher.hexdigest()}"


def _package_hint(url: str) -> tuple[str | None, str | None]:
    """Best-effort (name, version) extracted from evidence-API URLs.

    Debugging/pruning convenience ONLY — never part of the key. Patterns:
    pypi.org/pypi/<name>/json, api.deps.dev/.../packages/<name>/versions/<v>:...
    """
    parts = [p for p in urlparse(str(url)).path.split("/") if p]
    for marker in ("packages", "pypi"):
        if marker in parts:
            i = parts.index(marker)
            name = parts[i + 1] if i + 1 < len(parts) else None
            version = None
            if "versions" in parts and i + 3 < len(parts):
                version = parts[i + 3].removesuffix(":dependencies")
            return name, version
    return None, None


@dataclass(frozen=True)
class EvidenceCacheStats:
    """Snapshot for `packsafe cache status` (counts only — never payloads)."""

    total_rows: int
    by_source: dict[str, int]
    expired_rows: int  # prunable right now via prune_expired()
    earliest_fetched_at: datetime | None
    latest_fetched_at: datetime | None


@dataclass(frozen=True)
class CachedResponse:
    """A stored response ready to be replayed as an httpx.Response."""

    status_code: int
    content_type: str | None
    headers: dict[str, str]
    payload: bytes
    fetched_at: datetime


class ResponseCacheStore:
    """Async SQLite store for evidence_cache. Created once per pipeline run
    (via HttpSession); safe to share across concurrent requests in that run.

    `engine`/`session_factory` are injectable for tests (in-memory SQLite);
    default is the app engine from db.database (created lazily to avoid an
    import cycle at module load: db.database imports db.models only, but
    keeping engine construction lazy also matches how init_db is used).
    """

    def __init__(
        self,
        *,
        engine=None,
        session_factory=None,
        max_payload_bytes: int = MAX_PAYLOAD_BYTES,
        now_fn=None,
    ) -> None:
        self._engine = engine
        self._session_factory = session_factory
        self._max_payload_bytes = max_payload_bytes
        # Injectable clock so TTL tests don't sleep for hours.
        self._now = now_fn or (lambda: datetime.now(UTC))
        self._schema_lock = asyncio.Lock()
        self._schema_ready = False

    # -- schema ------------------------------------------------------------------

    def _resolve_engine_and_factory(self):
        # Local import: db.database creates its engine from settings at import
        # time; deferring it keeps `import db.cache` side-effect-light.
        from .database import AsyncSessionLocal
        from .database import engine as default_engine

        engine = self._engine or default_engine
        factory = self._session_factory or AsyncSessionLocal
        # If a custom engine was injected without a factory, derive one from it.
        if self._engine is not None and self._session_factory is None:
            from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

            factory = async_sessionmaker(
                bind=engine, class_=AsyncSession, expire_on_commit=False
            )
        return engine, factory

    async def ensure_schema(self) -> None:
        """Creates tables if needed; drops+recreates evidence_cache on version bump.

        Idempotent and concurrency-safe (guarded by _schema_lock + flag).
        create_all() only creates *missing* tables, so a pre-Phase-3 empty
        cache.db file upgrades in place.
        """
        if self._schema_ready:
            return
        async with self._schema_lock:
            if self._schema_ready:
                return
            engine, factory = self._resolve_engine_and_factory()
            # The engine is file-backed by default (~/.packsafe/cache.db);
            # make sure its directory exists before sqlite tries to open it.
            settings.APP_ROOT.mkdir(parents=True, exist_ok=True)

            from .models import Base

            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
                # WAL: readers don't block the single writer (and vice versa).
                # Harmless on :memory: (returns 'memory').
                from sqlalchemy import text

                await conn.execute(text("PRAGMA journal_mode=WAL"))
                await conn.execute(text("PRAGMA busy_timeout=5000"))

            async with factory() as session:
                row = await session.get(CacheMeta, "schema_version")
                if row is None:
                    session.add(CacheMeta(key="schema_version", value=SCHEMA_VERSION))
                    await session.commit()
                elif row.value != SCHEMA_VERSION:
                    # Disposable cache: incompatible schema => start clean.
                    logger.info(
                        "response cache schema v%s -> v%s; recreating table",
                        row.value,
                        SCHEMA_VERSION,
                    )
                    async with engine.begin() as conn:
                        await conn.execute(text("DROP TABLE IF EXISTS evidence_cache"))
                        await conn.run_sync(Base.metadata.create_all)
                    row.value = SCHEMA_VERSION
                    await session.commit()
            self._schema_ready = True

    # -- operations ----------------------------------------------------------------

    async def get(self, cache_key: str) -> CachedResponse | None:
        """Fresh cached response for key, or None (miss / expired / unreadable).

        Expired rows are deleted opportunistically here (lazy eviction) so
        the table cannot grow unboundedly with dead entries.
        """
        await self.ensure_schema()
        _, factory = self._resolve_engine_and_factory()
        now = _aware(self._now())
        async with factory() as session:
            row = await session.get(EvidenceCache, cache_key)
            if row is None:
                return None
            if _aware(row.expires_at) <= now:
                await session.delete(row)
                await session.commit()
                return None
            headers = json.loads(row.headers_json or "{}")
            return CachedResponse(
                status_code=row.status_code,
                content_type=row.content_type,
                headers=headers,
                payload=bytes(row.payload),
                fetched_at=_aware(row.fetched_at),
            )

    async def put(
        self,
        cache_key: str,
        *,
        source: str,
        url: str,
        status_code: int,
        content_type: str | None,
        headers: dict[str, str],
        payload: bytes,
        ttl_hours: float,
    ) -> bool:
        """Stores a response (upsert). Returns False if skipped (oversize).

        Callers (HttpSession) decide *whether* to call put (200-only,
        known-host-only); this method enforces the size guard and performs
        an opportunistic prune of expired rows on insert.
        """
        if len(payload) > self._max_payload_bytes:
            logger.debug(
                "response cache | skip oversize payload (%d bytes) for %s",
                len(payload),
                url,
            )
            return False
        await self.ensure_schema()
        _, factory = self._resolve_engine_and_factory()
        now = _aware(self._now())
        name, version = _package_hint(url)
        filtered = {
            k.lower(): v for k, v in headers.items() if k.lower() in HEADER_WHITELIST
        }
        async with factory() as session:
            stmt = sqlite_insert(EvidenceCache).values(
                cache_key=cache_key,
                source=source,
                url=url if url else None,
                package_name=name,
                package_version=version,
                status_code=status_code,
                content_type=content_type,
                headers_json=json.dumps(filtered),
                payload=payload,
                fetched_at=now,
                expires_at=now + timedelta(hours=ttl_hours),
            )
            stmt = stmt.on_conflict_do_update(
                index_elements=["cache_key"],
                set_={
                    "status_code": stmt.excluded.status_code,
                    "content_type": stmt.excluded.content_type,
                    "headers_json": stmt.excluded.headers_json,
                    "payload": stmt.excluded.payload,
                    "fetched_at": stmt.excluded.fetched_at,
                    "expires_at": stmt.excluded.expires_at,
                },
            )
            await session.execute(stmt)
            # Opportunistic sweep: bounds growth without a background thread.
            await session.execute(
                delete(EvidenceCache).where(EvidenceCache.expires_at < now)
            )
            await session.commit()
        return True

    async def stats(self) -> EvidenceCacheStats:
        """Counts for status reporting. Ensures schema exists (idempotent),
        so a fresh machine reports zeros instead of a missing-table error."""
        await self.ensure_schema()
        _, factory = self._resolve_engine_and_factory()
        now = _aware(self._now())
        async with factory() as session:
            total = (await session.execute(
                select(func.count()).select_from(EvidenceCache)
            )).scalar_one()
            by_source = {
                str(src): int(cnt)
                for src, cnt in (await session.execute(
                    select(EvidenceCache.source, func.count())
                    .group_by(EvidenceCache.source)
                )).all()
            }
            expired = (await session.execute(
                select(func.count()).select_from(EvidenceCache)
                .where(EvidenceCache.expires_at < now)
            )).scalar_one()
            lo, hi = (await session.execute(
                select(func.min(EvidenceCache.fetched_at),
                       func.max(EvidenceCache.fetched_at))
            )).one()
        return EvidenceCacheStats(
            total_rows=int(total),
            by_source=by_source,
            expired_rows=int(expired),
            earliest_fetched_at=_aware(lo) if lo else None,
            latest_fetched_at=_aware(hi) if hi else None,
        )

    async def clear(self) -> int:
        """Deletes every cached response; returns rows removed. Schema stays."""
        await self.ensure_schema()
        _, factory = self._resolve_engine_and_factory()
        async with factory() as session:
            result = await session.execute(delete(EvidenceCache))
            await session.commit()
            return result.rowcount or 0

    async def prune_expired(self) -> int:
        """Deletes all expired rows; returns rows deleted. (Init/batch hook.)"""
        await self.ensure_schema()
        _, factory = self._resolve_engine_and_factory()
        now = _aware(self._now())
        async with factory() as session:
            result = await session.execute(
                delete(EvidenceCache).where(EvidenceCache.expires_at < now)
            )
            await session.commit()
            return result.rowcount or 0
