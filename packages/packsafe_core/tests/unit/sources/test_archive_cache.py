"""Phase 4 tests: content-addressed archive + findings cache.

Contracts pinned:
* publish/load roundtrip; corrupt entries evict and miss
* non-SHA-256 identifiers (incl. path traversal) never reach the filesystem
* collector: second collect() of the same hash performs NO download, and
  cleanup() of a cache-backed handle never deletes the shared tree
* stage: second execute() replays findings (identical evidence), one download total
"""

import hashlib
import io
import json
import zipfile
from pathlib import Path

import httpx
import pytest
from packsafe_core.models.package import EcosystemType, PackageIdentity, PackageRequest
from packsafe_core.models.static_analysis import (
    StaticAnalysisEvidence,
    StaticAnalysisFindingItem,
)
from packsafe_core.pipeline.context import AnalysisContext
from packsafe_core.pipeline.stages.archive import ArchiveStage
from packsafe_core.sources.archive import ArchiveCollector
from packsafe_core.sources.archive_cache import ArchiveCache
from packsafe_core.sources.http_session import HttpSession

SHA = "a" * 64


def _tree(root: Path) -> Path:
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "mod.py").write_text("x = 1\n")
    (root / "LICENSE").write_text("MIT\n")
    return root


class TestArchiveCacheStore:
    def test_publish_load_roundtrip(self, tmp_path):
        cache = ArchiveCache(tmp_path)
        src = _tree(tmp_path / "src")
        assert cache.publish(SHA, src, size_bytes=10, file_count=2, source_url="u")

        loaded = cache.load_extracted(SHA)
        assert loaded is not None
        sha, extract_dir, files, size = loaded
        assert sha == SHA
        assert size == 10
        assert {p.name for p in files} == {"mod.py", "LICENSE"}
        assert extract_dir == tmp_path / SHA / "extracted"

    def test_second_publish_is_noop(self, tmp_path):
        cache = ArchiveCache(tmp_path)
        src = _tree(tmp_path / "src")
        assert cache.publish(SHA, src, size_bytes=10, file_count=2, source_url="u")
        assert not cache.publish(SHA, src, size_bytes=10, file_count=2, source_url="u")

    def test_traversal_and_garbage_hashes_refused(self, tmp_path):
        cache = ArchiveCache(tmp_path)
        src = _tree(tmp_path / "src")
        for bad in ["../escape", "..%2fetc", "not-a-hash", "", None, "A" * 63]:
            assert cache.load_extracted(bad) is None
            assert cache.publish(bad, src, size_bytes=1, file_count=1, source_url="u") is False
        # Nothing was created outside (or inside) the cache root.
        assert [p.name for p in tmp_path.iterdir()] == ["src"]

    def test_uppercase_hash_normalized(self, tmp_path):
        cache = ArchiveCache(tmp_path)
        src = _tree(tmp_path / "src")
        assert cache.publish(SHA.upper(), src, size_bytes=1, file_count=2, source_url="u")
        assert cache.load_extracted(SHA) is not None

    def test_corrupt_meta_evicts_and_misses(self, tmp_path):
        cache = ArchiveCache(tmp_path)
        src = _tree(tmp_path / "src")
        cache.publish(SHA, src, size_bytes=10, file_count=2, source_url="u")
        (tmp_path / SHA / "meta.json").write_text("{not json")
        assert cache.load_extracted(SHA) is None
        assert not (tmp_path / SHA).exists()  # evicted whole

    def test_file_count_mismatch_evicts(self, tmp_path):
        cache = ArchiveCache(tmp_path)
        src = _tree(tmp_path / "src")
        cache.publish(SHA, src, size_bytes=10, file_count=2, source_url="u")
        (tmp_path / SHA / "extracted" / "LICENSE").unlink()
        assert cache.load_extracted(SHA) is None
        assert not (tmp_path / SHA).exists()

    def test_disabled_is_noop(self, tmp_path):
        cache = ArchiveCache(tmp_path, enabled=False)
        src = _tree(tmp_path / "src")
        assert cache.publish(SHA, src, size_bytes=1, file_count=1, source_url="u") is False
        assert cache.load_extracted(SHA) is None

    def test_findings_roundtrip_and_version_skew(self, tmp_path):
        cache = ArchiveCache(tmp_path)
        src = _tree(tmp_path / "src")
        cache.publish(SHA, src, size_bytes=10, file_count=2, source_url="u")

        evidence = StaticAnalysisEvidence(
            findings=(
                StaticAnalysisFindingItem(
                    finding_type="DYNAMIC_CODE_EXECUTION",
                    severity="HIGH",
                    confidence=0.9,
                    title="eval",
                    description="d",
                    evidence_snippet="eval(x)",
                    file_path="pkg/mod.py",
                    line_number=3,
                ),
            ),
            scanned_files_count=1,
            archive_sha256=SHA,
            archive_size_bytes=10,
            status="AVAILABLE",
        )
        assert cache.put_findings(SHA, evidence)
        assert cache.get_findings(SHA) == evidence

        # A future format version must read as a miss, not crash.
        path = tmp_path / SHA / "findings.json"
        data = json.loads(path.read_text())
        data["version"] = 999
        path.write_text(json.dumps(data))
        assert cache.get_findings(SHA) is None

    def test_findings_require_published_entry(self, tmp_path):
        cache = ArchiveCache(tmp_path)
        evidence = StaticAnalysisEvidence(archive_sha256=SHA)
        assert cache.put_findings(SHA, evidence) is False


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("mypkg/__init__.py", "")
        zf.writestr("mypkg/mod.py", "import os\nos.system('echo hi')\n")
        zf.writestr("mypkg-1.0.dist-info/METADATA", "Name: mypkg\n")
        zf.writestr("LICENSE", "MIT\n")
    return buf.getvalue()


class TestCollectorCacheIntegration:
    @pytest.mark.asyncio
    async def test_second_collect_hits_cache_and_cleanup_preserves_it(self, tmp_path):
        payload = _zip_bytes()
        sha = hashlib.sha256(payload).hexdigest()
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, content=payload)

        cache = ArchiveCache(tmp_path / "cache")
        async with HttpSession(
            transport=httpx.MockTransport(handler)
        ) as session:
            collector = ArchiveCollector(http_session=session, archive_cache=cache)
            url = "https://files.pythonhosted.org/packages/mypkg-1.0-py3-none-any.whl"

            first = await collector.collect(url, expected_sha256=sha)
            assert not first._from_cache
            assert calls == 1
            first.cleanup()

            second = await collector.collect(url, expected_sha256=sha)
            assert second._from_cache is True
            assert calls == 1  # NO second download
            assert second.sha256 == sha
            assert any(p.name == "mod.py" for p in second.files)

            second.cleanup()  # must NOT delete the shared cache entry
            assert cache.load_extracted(sha) is not None

    @pytest.mark.asyncio
    async def test_wrong_expected_hash_still_rejected_and_not_cached(self, tmp_path):
        payload = _zip_bytes()

        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=payload)

        cache = ArchiveCache(tmp_path / "cache")
        async with HttpSession(
            transport=httpx.MockTransport(handler)
        ) as session:
            collector = ArchiveCollector(http_session=session, archive_cache=cache)
            url = "https://files.pythonhosted.org/packages/mypkg-1.0-py3-none-any.whl"
            with pytest.raises(Exception, match="SHA-256 mismatch"):
                await collector.collect(url, expected_sha256="f" * 64)
            assert cache.load_extracted("f" * 64) is None


class TestStageFindingsCache:
    @pytest.mark.asyncio
    async def test_second_run_replays_findings_without_redownload(self, tmp_path):
        payload = _zip_bytes()
        sha = hashlib.sha256(payload).hexdigest()
        calls = 0

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, content=payload)

        cache = ArchiveCache(tmp_path / "cache")
        url = "https://files.pythonhosted.org/packages/mypkg-1.0-py3-none-any.whl"

        async with HttpSession(
            transport=httpx.MockTransport(handler)
        ) as session:
            stage = ArchiveStage(http_session=session, archive_cache=cache)
            results = []
            for _ in range(2):
                ctx = AnalysisContext(
                    request=PackageRequest(
                        name="mypkg", version="1.0.0", ecosystem=EcosystemType.pypi
                    )
                )
                ctx.package = PackageIdentity(
                    name="mypkg",
                    version="1.0.0",
                    ecosystem=EcosystemType.pypi,
                    distribution_url=url,
                    archive_hash=sha,
                )
                await stage.execute(ctx)
                results.append(ctx)

        assert calls == 1  # one download across both runs
        first, second = results
        assert first.static_analysis.status == "AVAILABLE"
        assert second.static_analysis == first.static_analysis  # identical replay
        assert second.license_file_found is True
        assert cache.get_findings(sha) is not None


class TestArchiveMaintenance:
    def test_stats_counts_entries_findings_bytes(self, tmp_path):
        cache = ArchiveCache(tmp_path)
        src = _tree(tmp_path / "src")
        cache.publish(SHA, src, size_bytes=10, file_count=2, source_url="u")
        evidence = StaticAnalysisEvidence(archive_sha256=SHA, archive_size_bytes=10)
        assert cache.put_findings(SHA, evidence)

        stats = cache.stats()
        assert stats.entries == 1
        assert stats.findings_count == 1
        assert stats.total_bytes > 0
        assert stats.oldest_at is not None and stats.newest_at is not None

    def test_prune_older_than_removes_aged_entry_only(self, tmp_path):
        import os
        import time

        cache = ArchiveCache(tmp_path)
        src = _tree(tmp_path / "src")
        cache.publish(SHA, src, size_bytes=10, file_count=2, source_url="u")
        other = "b" * 64
        cache.publish(other, src, size_bytes=10, file_count=2, source_url="u")

        old = time.time() - 40 * 86400
        os.utime(tmp_path / SHA, (old, old))

        removed, freed = cache.prune_older_than(days=30)
        assert removed == 1
        assert freed > 0
        assert cache.load_extracted(SHA) is None
        assert cache.load_extracted(other) is not None

    def test_clear_removes_everything(self, tmp_path):
        cache = ArchiveCache(tmp_path)
        src = _tree(tmp_path / "src")
        cache.publish(SHA, src, size_bytes=10, file_count=2, source_url="u")
        entries, freed = cache.clear()
        assert entries == 1 and freed > 0
        assert cache.stats().entries == 0
        assert cache.load_extracted(SHA) is None
