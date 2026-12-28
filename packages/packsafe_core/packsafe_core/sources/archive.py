"""Async archive downloader with streaming SHA-256 verification and safe extraction."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import shutil
import tarfile
import tempfile
import time
import zipfile
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path

import httpx

from ..tracing import fmt_duration, log_http
from .archive_cache import ArchiveCache
from .http_session import HttpSession, sanitize_no_proxy_env
from .safe_archive import ArchiveSecurityError, SafeArchiveExtractor

logger = logging.getLogger(__name__)

CHUNK_SIZE = 65536


@dataclass
class ExtractedArchive:
    """A downloaded, verified and extracted distribution archive.

    The temporary directory is owned by this handle: call :meth:`cleanup` when the
    extracted files are no longer needed, ideally from a ``finally`` block.
    """

    files: tuple[Path, ...] = ()
    sha256: str = ""
    size_bytes: int = 0
    extract_dir: Path | None = None
    _temp_dir: Path | None = field(default=None, repr=False)
    # Phase 4: True when extract_dir is the shared cache entry — cleanup()
    # must release the handle WITHOUT deleting the cached tree (other runs
    # and concurrent analyses read the same files).
    _from_cache: bool = field(default=False, repr=False)

    @property
    def file_count(self) -> int:
        return len(self.files)

    def cleanup(self) -> None:
        """Releases this handle. Deletes only archives this handle owns (live
        downloads in a temp dir); a cache-backed handle frees its reference
        and leaves the shared cached tree intact. Safe to call more than once.
        """
        if self._from_cache:
            self.extract_dir = None
            self.files = ()
            return
        if self._temp_dir is None:
            return
        shutil.rmtree(self._temp_dir, ignore_errors=True)
        self._temp_dir = None
        self.extract_dir = None


class ArchiveCollector:
    """Downloads package distribution archives, verifies their bytes, extracts them safely."""

    MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024  # 50 MB

    def __init__(
        self,
        extractor: SafeArchiveExtractor | None = None,
        timeout: tuple[float, float] = (5.0, 15.0),
        max_retries: int = 2,
        client: httpx.AsyncClient | None = None,
        http_session: HttpSession | None = None,
        archive_cache: ArchiveCache | None = None,
    ) -> None:
        # Phase 4: shared content-addressed cache (one instance per stage run,
        # injected by ArchiveStage; standalone collectors get a default-root
        # instance). Pass ArchiveCache(enabled=False) to opt out entirely.
        self.archive_cache = archive_cache or ArchiveCache()
        # Phase 2: an injected HttpSession streams through the shared client
        # under the per-host cap (so a future batch cannot open ten 50MB
        # downloads against files.pythonhosted.org at once). We never close an
        # injected session — aclose() only closes clients we created.
        self._http_session = http_session
        self.extractor = extractor or SafeArchiveExtractor()
        self.timeout = httpx.Timeout(
            connect=timeout[0], read=timeout[1], write=10.0, pool=10.0
        )
        self.max_retries = max_retries
        self._client = client
        self._owns_client = client is None

    def _get_client(self) -> httpx.AsyncClient:
        """Lazily create one shared client so connections are pooled and reused."""
        if self._client is None or self._client.is_closed:
            sanitize_no_proxy_env()  # standalone path: bracketed NO_PROXY crashes httpx
            self._client = httpx.AsyncClient(
                timeout=self.timeout, follow_redirects=True
            )
            self._owns_client = True
        return self._client

    async def aclose(self) -> None:
        """Close the underlying client only if this collector created it."""
        if self._client is not None and self._owns_client and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    async def __aenter__(self) -> ArchiveCollector:
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.aclose()

    # --------------------------------------------------------------- internals

    @asynccontextmanager
    async def _open_stream(self, download_url: str) -> AsyncIterator[httpx.Response]:
        """Opens the download stream via the shared session when injected,
        otherwise via our own lazily-pooled client (standalone behavior)."""
        if self._http_session is not None:
            async with self._http_session.stream("GET", download_url) as resp:
                yield resp
        else:
            async with self._get_client().stream("GET", download_url) as resp:
                yield resp

    def _archive_kind(self, url: str, archive_path: Path) -> str:
        """Pick the extraction strategy from the URL, falling back to magic bytes.

        PyPI distribution URLs carry the extension, but a query string would defeat a
        naive endswith() check, and the temp file is written without an extension.
        """
        base = url.split("?", 1)[0].split("#", 1)[0].lower()
        if base.endswith((".zip", ".whl")):
            return "zip"
        if base.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar")):
            return "tar"

        if zipfile.is_zipfile(archive_path):
            return "zip"
        try:
            if tarfile.is_tarfile(archive_path):
                return "tar"
        except OSError:
            pass
        return "tar"

    def _extract(self, archive_path: Path, extract_dir: Path, kind: str) -> list[Path]:
        if kind == "zip":
            return self.extractor.extract_zip(archive_path, extract_dir)
        return self.extractor.extract_tar(archive_path, extract_dir)

    def _total_extracted_size(self, files: list[Path]) -> int:
        total = 0
        for f in files:
            try:
                total += f.stat().st_size
            except OSError:
                continue  # raced with cleanup or an unreadable entry
        return total

    async def _download_to_disk(
        self, download_url: str, archive_path: Path
    ) -> str:
        """Stream the archive to disk, hashing the exact bytes received.

        Returns the hex SHA-256 of the downloaded bytes.
        """
        hasher = hashlib.sha256()
        total_bytes = 0
        request_start = time.perf_counter()

        async with self._open_stream(download_url) as resp:
            if resp.status_code != 200:
                log_http(
                    logger,
                    "archive",
                    method="GET",
                    url=download_url,
                    status=resp.status_code,
                    elapsed=time.perf_counter() - request_start,
                    outcome="failed",
                )
                raise ArchiveSecurityError(
                    f"Failed to download archive from {download_url}: "
                    f"HTTP {resp.status_code}"
                )

            content_length = resp.headers.get("Content-Length")
            if content_length and int(content_length) > self.MAX_DOWNLOAD_BYTES:
                raise ArchiveSecurityError(
                    "Content-Length exceeds maximum archive limit "
                    f"({content_length} > {self.MAX_DOWNLOAD_BYTES} bytes)."
                )

            with open(archive_path, "wb") as f:
                async for chunk in resp.aiter_bytes(CHUNK_SIZE):
                    total_bytes += len(chunk)
                    if total_bytes > self.MAX_DOWNLOAD_BYTES:
                        raise ArchiveSecurityError(
                            "Download exceeded maximum archive limit "
                            f"({self.MAX_DOWNLOAD_BYTES} bytes)."
                        )
                    hasher.update(chunk)
                    f.write(chunk)

        request_elapsed = time.perf_counter() - request_start
        log_http(
            logger,
            "archive",
            method="GET",
            url=download_url,
            status=resp.status_code,
            elapsed=request_elapsed,
            detail=f"downloaded={total_bytes}B",
        )
        logger.debug(
            "archive download | %s in %s (%.1f MB/s)",
            total_bytes,
            fmt_duration(request_elapsed),
            total_bytes / request_elapsed / 1024 / 1024 if request_elapsed else 0.0,
        )

        return hasher.hexdigest()

    # ------------------------------------------------------------------- public

    async def collect(
        self,
        download_url: str,
        expected_sha256: str | None = None,
    ) -> ExtractedArchive:
        """Download, verify and safely extract a distribution archive.

        The returned handle owns a temporary directory; call ``cleanup()`` on it.
        Raises :class:`ArchiveSecurityError` if the archive is oversized, unsafe, or
        does not match ``expected_sha256``.

        Phase 4: when the registry-supplied hash already has a cache entry
        (bytes identical by definition of SHA-256, and entries are only
        published after hash verification), the cached extraction is
        returned instead — no download, no re-extraction. The returned
        handle is marked ``_from_cache``; cleanup() on it must not delete
        the shared tree.
        """
        if expected_sha256:
            cached = await asyncio.to_thread(
                self.archive_cache.load_extracted, expected_sha256
            )
            if cached is not None:
                sha, extract_dir, files, size_bytes = cached
                logger.info(
                    "archive cache hit | sha256=%s files=%d (no download/extraction)",
                    sha,
                    len(files),
                )
                return ExtractedArchive(
                    files=files,
                    sha256=sha,
                    size_bytes=size_bytes,
                    extract_dir=extract_dir,
                    _from_cache=True,
                )

        temp_dir = Path(tempfile.mkdtemp(prefix="packsafe_pkg_"))
        archive_path = temp_dir / "distribution_archive"
        extract_dir = temp_dir / "extracted"

        logger.info(
            "archive collect | url=%s expected_sha256=%s",
            download_url,
            expected_sha256 or "none (integrity not verifiable)",
        )

        try:
            calculated_sha = await self._download_with_retry(
                download_url, archive_path
            )

            if expected_sha256 and expected_sha256.lower() != calculated_sha.lower():
                logger.error(
                    "archive integrity FAILURE | expected sha256=%s calculated=%s | "
                    "the downloaded bytes do not match what the registry advertised",
                    expected_sha256,
                    calculated_sha,
                )
                raise ArchiveSecurityError(
                    f"Archive SHA-256 mismatch! Expected {expected_sha256}, "
                    f"got {calculated_sha}."
                )

            logger.info("archive integrity verified | sha256=%s", calculated_sha)

            extract_dir.mkdir(parents=True, exist_ok=True)
            kind = self._archive_kind(download_url, archive_path)
            # Extraction is CPU/IO bound: keep it off the event loop.
            extract_start = time.perf_counter()
            extracted = await asyncio.to_thread(
                self._extract, archive_path, extract_dir, kind
            )
            size_bytes = await asyncio.to_thread(self._total_extracted_size, extracted)
            extract_elapsed = time.perf_counter() - extract_start

            logger.info(
                "archive extracted | kind=%s files=%d extracted_size=%dB in %s",
                kind,
                len(extracted),
                size_bytes,
                fmt_duration(extract_elapsed),
            )

            # Phase 4: publish under the *verified* hash (calculated_sha was
            # checked against expected_sha256 above). Best-effort inside the
            # cache (copy+rename); failures leave the live temp handle valid.
            await asyncio.to_thread(
                self.archive_cache.publish,
                calculated_sha,
                extract_dir,
                size_bytes=size_bytes,
                file_count=len(extracted),
                source_url=download_url,
            )

            return ExtractedArchive(
                files=tuple(extracted),
                sha256=calculated_sha,
                size_bytes=size_bytes,
                extract_dir=extract_dir,
                _temp_dir=temp_dir,
            )

        except BaseException:
            # Never leak a temp dir, including on cancellation.
            shutil.rmtree(temp_dir, ignore_errors=True)
            raise

    async def _download_with_retry(
        self, download_url: str, archive_path: Path
    ) -> str:
        last_error: Exception | None = None

        for attempt in range(self.max_retries + 1):
            try:
                return await self._download_to_disk(download_url, archive_path)
            except httpx.HTTPStatusError as e:
                if e.response.status_code == 429 and attempt < self.max_retries:
                    retry_after = float(
                        e.response.headers.get("Retry-After", 1.0 + attempt * 2)
                    )
                    await asyncio.sleep(min(retry_after, 5.0))
                    continue
                raise
            except (httpx.TimeoutException, httpx.NetworkError) as e:
                last_error = e
                logger.debug(
                    "Archive download error on attempt %s for %s: %s",
                    attempt,
                    download_url,
                    e,
                )
                if attempt < self.max_retries:
                    await asyncio.sleep(0.5 * (2**attempt))
                    continue
                raise

        raise ArchiveSecurityError(
            f"Failed to download archive after {self.max_retries} retries: "
            f"{download_url}"
        ) from last_error