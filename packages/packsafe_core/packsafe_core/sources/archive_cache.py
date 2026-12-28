"""Filesystem cache for distribution archives + static-analysis findings (Phase 4).

WHY: the archive stage was the last always-live cost in a warm run — every
analysis re-downloaded the distribution, re-verified it, re-extracted it, and
re-scanned it, even though a given SHA-256 identifies immutable bytes.
Content-addressing by hash makes the cache entry forever-valid (the
`static_analysis: null` TTL in freshness.yaml): same hash, same bytes, same
extraction, same findings. No expiry, no invalidation logic.

LAYOUT (under settings.APP_ARCHIVES, default ~/.packsafe/archives):
    <sha256>/extracted/    files exactly as SafeArchiveExtractor produced them
    <sha256>/meta.json     {sha256, size_bytes, file_count, source_url}
    <sha256>/findings.json {version, evidence} — the stage's merged findings

PROPERTIES THAT MATTER:
* Publish is atomic from a reader's perspective: extraction is copied to a
  staging dir inside the cache root, meta.json written there, then a single
  os.rename() onto <sha256>/. A concurrent reader either sees the complete
  entry or nothing — never a half-extracted tree. (Rename within one
  filesystem is atomic; staging lives in the same root for that reason.)
* An entry is only ever published AFTER the collector verified the bytes
  hash to the directory name. The cache therefore cannot contain poisoned
  bytes under an honest package's hash.
* The entry name is validated as exactly 64 lowercase hex chars before any
  path use. The hash arrives from registry JSON (third-party data): an
  unvalidated "../.." value must never become a filesystem path.
* Corruption is self-healing: unreadable meta / file-count mismatch on load
  evicts the whole entry (findings included — same generation) and the
  caller falls back to the live download+extract path.
* Failures are never cached: publish only happens on the success path, so
  oversized/unsafe archives (e.g. >2000-file distributions) retry live
  every run, exactly as before Phase 4.

This module is deliberately dependency-light (stdlib + models) so both the
collector (extraction) and the stage (findings) can share one instance.
"""

from __future__ import annotations

import json
import logging
import re
import shutil
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from ..config import settings
from ..models.static_analysis import StaticAnalysisEvidence, StaticAnalysisFindingItem

logger = logging.getLogger(__name__)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Findings payload format version: bumped if the JSON shape changes. A
# mismatch is a cache miss (regenerate), never a crash — disposable cache.
FINDINGS_VERSION = 1


def normalize_sha256(value: str | None) -> str | None:
    """Lowercase + validate a registry-supplied hash, or None if not a SHA-256.

    This is a security boundary, not tidiness: the value becomes a path
    component, so anything but exactly 64 hex chars is refused outright.
    """
    if not value or not isinstance(value, str):
        return None
    normalized = value.strip().lower()
    return normalized if _SHA256_RE.match(normalized) else None


@dataclass(frozen=True)
class ArchiveCacheStats:
    """Snapshot for `packsafe cache status` (counts/sizes only)."""

    entries: int
    total_bytes: int  # extracted trees + findings/meta, all files under entries
    findings_count: int
    oldest_at: float | None  # entry dir mtime (epoch seconds)
    newest_at: float | None


class ArchiveCache:
    """Content-addressed store for extracted archives and their findings."""

    def __init__(
        self, root: Path | None = None, *, enabled: bool = True
    ) -> None:
        # No I/O here: constructing the cache (e.g. per pipeline run) must
        # stay free; directories appear on first publish.
        self.root = Path(root) if root is not None else settings.APP_ARCHIVES
        self.enabled = enabled

    # -- paths -------------------------------------------------------------------

    def entry_dir(self, sha256: str) -> Path | None:
        """`<root>/<sha>/` for a validated hash, else None (never a raw join)."""
        normalized = normalize_sha256(sha256)
        return (self.root / normalized) if normalized else None

    # -- extracted archives ---------------------------------------------------------

    def load_extracted(
        self, sha256: str | None
    ) -> tuple[str, Path, tuple[Path, ...], int] | None:
        """(sha, extract_dir, files, size_bytes) for a complete entry, else None.

        Corrupt entries (unreadable meta, sha mismatch, file-count mismatch)
        are evicted whole and reported as a miss.
        """
        if not self.enabled:
            return None
        normalized = normalize_sha256(sha256)
        if normalized is None:
            return None
        entry = self.root / normalized
        meta_path = entry / "meta.json"
        extract_dir = entry / "extracted"
        if not meta_path.is_file() or not extract_dir.is_dir():
            return None  # absent or incomplete (findings-only dirs don't exist by design)
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if normalize_sha256(str(meta.get("sha256", ""))) != normalized:
                raise ValueError("meta sha256 does not match directory")
            files = tuple(
                sorted(p for p in extract_dir.rglob("*") if p.is_file())
            )
            if meta.get("file_count") is not None and int(meta["file_count"]) != len(files):
                raise ValueError("meta file_count mismatch")
            size = int(meta.get("size_bytes") or 0) or sum(
                p.stat().st_size for p in files
            )
        except Exception as e:
            logger.warning(
                "archive cache | evicting corrupt entry %s (%s: %s); will refetch",
                normalized,
                type(e).__name__,
                e,
            )
            shutil.rmtree(entry, ignore_errors=True)
            return None
        return normalized, extract_dir, files, size

    def publish(
        self,
        sha256: str | None,
        extracted_dir: Path,
        *,
        size_bytes: int,
        file_count: int,
        source_url: str,
    ) -> bool:
        """Publishes an extracted tree under its verified hash. Best-effort:
        returns False (already present, disabled, or any I/O error) and never
        raises — a failed publish must not fail the analysis that produced it.
        """
        if not self.enabled:
            return False
        normalized = normalize_sha256(sha256)
        if normalized is None:
            return False
        final_dir = self.root / normalized
        if final_dir.is_dir():
            return False  # another run/task published first; theirs wins
        staging: Path | None = None
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            staging = Path(
                tempfile.mkdtemp(prefix=f".tmp-{normalized[:12]}-", dir=self.root)
            )
            shutil.copytree(extracted_dir, staging / "extracted")
            meta = {
                "sha256": normalized,
                "size_bytes": size_bytes,
                "file_count": file_count,
                "source_url": source_url,
            }
            (staging / "meta.json").write_text(
                json.dumps(meta), encoding="utf-8"
            )
            # Atomic on one filesystem: readers see complete-or-nothing.
            # If a racer published meanwhile, rename onto a non-empty dir
            # fails — treat as already-cached, discard our staging copy.
            staging.rename(final_dir)
            staging = None
            logger.info(
                "archive cache | published %s (%d files, %d bytes)",
                normalized,
                file_count,
                size_bytes,
            )
            return True
        except Exception as e:
            logger.debug(
                "archive cache | publish failed for %s (%s: %s); not fatal",
                normalized,
                type(e).__name__,
                e,
            )
            return False
        finally:
            if staging is not None:
                shutil.rmtree(staging, ignore_errors=True)

    # -- findings -------------------------------------------------------------------

    def get_findings(self, sha256: str | None) -> StaticAnalysisEvidence | None:
        """Stored merged findings for a hash, or None (miss/corrupt/version skew)."""
        if not self.enabled:
            return None
        entry = self.entry_dir(sha256)
        if entry is None:
            return None
        path = entry / "findings.json"
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if data.get("version") != FINDINGS_VERSION:
                return None
            raw = data["evidence"]
            findings = tuple(
                StaticAnalysisFindingItem(**item) for item in raw["findings"]
            )
            evidence = StaticAnalysisEvidence(
                findings=findings,
                scanned_files_count=int(raw["scanned_files_count"]),
                archive_sha256=raw.get("archive_sha256"),
                archive_size_bytes=int(raw["archive_size_bytes"]),
                status=raw["status"],
            )
            # Defensive: only serve findings for the hash they claim to be for.
            if normalize_sha256(evidence.archive_sha256) != normalize_sha256(sha256):
                return None
            return evidence
        except Exception as e:
            logger.debug(
                "archive cache | unreadable findings for %s (%s: %s); ignoring",
                sha256,
                type(e).__name__,
                e,
            )
            return None

    def put_findings(
        self, sha256: str | None, evidence: StaticAnalysisEvidence
    ) -> bool:
        """Stores findings alongside a published extraction. Best-effort.

        Requires the extracted entry to exist: findings without the tree
        would create a half-entry that load_extracted must special-case.
        """
        if not self.enabled:
            return False
        entry = self.entry_dir(sha256)
        if entry is None or not (entry / "meta.json").is_file():
            return False
        try:
            payload = {"version": FINDINGS_VERSION, "evidence": asdict(evidence)}
            tmp = entry / ".findings.json.tmp"
            tmp.write_text(json.dumps(payload), encoding="utf-8")
            tmp.replace(entry / "findings.json")  # atomic within the entry dir
            return True
        except Exception as e:
            logger.debug(
                "archive cache | findings store failed for %s (%s: %s); not fatal",
                sha256,
                type(e).__name__,
                e,
            )
            return False

    # -- maintenance (packsafe cache status/prune/clear) -------------------------

    def _entry_dirs(self) -> list[Path]:
        """Complete entry dirs (validated names only; staging dirs excluded)."""
        if not self.root.is_dir():
            return []
        return [
            d
            for d in self.root.iterdir()
            if d.is_dir() and _SHA256_RE.match(d.name)
        ]

    def stats(self) -> ArchiveCacheStats:
        """Counts/sizes for status reporting. Read-only; missing root = zeros."""
        entries = self._entry_dirs()
        total = 0
        findings = 0
        mtimes: list[float] = []
        for entry in entries:
            if (entry / "findings.json").is_file():
                findings += 1
            try:
                mtimes.append(entry.stat().st_mtime)
            except OSError:
                pass
            for f in entry.rglob("*"):
                if f.is_file():
                    try:
                        total += f.stat().st_size
                    except OSError:
                        pass
        return ArchiveCacheStats(
            entries=len(entries),
            total_bytes=total,
            findings_count=findings,
            oldest_at=min(mtimes) if mtimes else None,
            newest_at=max(mtimes) if mtimes else None,
        )

    def prune_older_than(self, days: float, *, now: float | None = None) -> tuple[int, int]:
        """Deletes entries (and stale staging dirs) older than `days` by dir mtime.

        Returns (entries_removed, bytes_freed_estimated_from_stats_walk).
        Age-based only: entries are immutable-valid, so recency is a size
        policy, never a correctness one. Staging dirs (.tmp-*) older than
        the cutoff are crash leftovers and go too; fresh staging (a live
        publish in another process) is untouched.
        """
        if not self.enabled or days < 0:
            return 0, 0
        cutoff = (time.time() if now is None else now) - days * 86400
        removed = 0
        freed = 0
        candidates: list[Path] = []
        if self.root.is_dir():
            candidates = [
                d
                for d in self.root.iterdir()
                if d.is_dir()
                and (_SHA256_RE.match(d.name) or d.name.startswith(".tmp-"))
            ]
        for entry in candidates:
            try:
                if entry.stat().st_mtime >= cutoff:
                    continue
                freed += sum(
                    f.stat().st_size for f in entry.rglob("*") if f.is_file()
                )
                shutil.rmtree(entry, ignore_errors=True)
                removed += 1
            except OSError:
                continue
        return removed, freed

    def clear(self) -> tuple[int, int]:
        """Deletes every entry + staging dir. Returns (entries, bytes_freed).

        The root itself is left in place (publish recreates as needed);
        config/logs/KEV are outside this cache and untouched.
        """
        if not self.enabled or not self.root.is_dir():
            return 0, 0
        before = self.stats()
        for d in list(self.root.iterdir()):
            if d.is_dir():
                shutil.rmtree(d, ignore_errors=True)
            elif d.is_file():
                d.unlink(missing_ok=True)
        return before.entries, before.total_bytes
