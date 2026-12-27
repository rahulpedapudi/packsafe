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
from dataclasses import asdict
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
