"""Database models.

Phase 3 added the first real table: ``evidence_cache``, the local HTTP
response cache. It is deliberately the *only* application table for now —
see ``db/cache.py`` for why scores and archives are not stored here.
"""

from datetime import datetime

from sqlalchemy import DateTime, Index, Integer, LargeBinary, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class EvidenceCache(Base):
    """One cached HTTP response, keyed by canonical request fingerprint.

    Columns are explained one-by-one in ``db/cache.py`` (module docstring);
    the short version: payload is the raw response bytes, fetched_at/
    expires_at implement the per-source TTL, headers_json is a whitelist
    (link/etag/last-modified) because e.g. GitHub pagination reads ``Link``.
    """

    __tablename__ = "evidence_cache"
    __table_args__ = (Index("ix_evidence_expires", "expires_at"),)

    cache_key: Mapped[str] = mapped_column(String, primary_key=True)
    source: Mapped[str] = mapped_column(String, nullable=False)
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    package_name: Mapped[str | None] = mapped_column(String, nullable=True)
    package_version: Mapped[str | None] = mapped_column(String, nullable=True)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    content_type: Mapped[str | None] = mapped_column(String, nullable=True)
    headers_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    payload: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class CacheMeta(Base):
    """Tiny key/value table, used for the cache schema version (see db/cache.py)."""

    __tablename__ = "cache_meta"

    key: Mapped[str] = mapped_column(String, primary_key=True)
    value: Mapped[str] = mapped_column(String, nullable=False)
