from datetime import UTC, datetime, timedelta

import httpx
import pytest
from packsafe_core.config import settings
from packsafe_core.exceptions import RegistryAPIError
from packsafe_core.models.package import EcosystemType, PackageRequest
from packsafe_core.sources.http_session import HttpSession
from packsafe_core.sources.pypi import PyPIRegistry


@pytest.fixture
def pypi_registry():
    return PyPIRegistry()


def _registry_with_handler(handler) -> PyPIRegistry:
    """PyPIRegistry on an in-memory transport: no socket, handler sees every request.

    Phase 2 changed PyPI lookups to go through the shared HttpSession; injecting a
    MockTransport session is the supported seam for tests (patching httpx.AsyncClient
    no longer reaches the code, since the pipeline owns client construction).
    """
    return PyPIRegistry(
        http_session=HttpSession(transport=httpx.MockTransport(handler))
    )


@pytest.fixture
def mock_downloads_api():
    """No-op since Phase 0: extract_metadata no longer calls the stats backend
    (the route is disabled upstream), so there is no network to isolate. The
    fixture is kept so existing test signatures stay unchanged.
    """
    yield None


@pytest.fixture
def mock_pypi_response_full():
    now = datetime.now(UTC)
    return {
        "info": {
            "name": "testpkg",
            "version": "1.2.3",
            "package_url": "https://pypi.org/project/testpkg/",
            "project_urls": {
                "Source": "https://github.com/test/testpkg",
                "Documentation": "https://testpkg.readthedocs.io",
            },
            "author": "Jane Doe, John Smith",
            "maintainer_email": "jane@example.com",
            "license": "MIT",
        },
        "releases": {
            "1.0.0": [
                {
                    "url": "https://files.pythonhosted.org/packages/1.0.0/testpkg-1.0.0.tar.gz",
                    "upload_time_iso_8601": (now - timedelta(days=400)).isoformat(),
                    "digests": {"sha256": "hash100"},
                }
            ],
            "1.2.0": [
                {
                    "url": "https://files.pythonhosted.org/packages/1.2.0/testpkg-1.2.0.tar.gz",
                    "upload_time": (now - timedelta(days=100)).isoformat(),
                    "digests": {"sha256": "hash120"},
                }
            ],
            "1.2.3": [
                {
                    "url": "https://files.pythonhosted.org/packages/1.2.3/testpkg-1.2.3.whl",
                    "upload_time_iso_8601": (now - timedelta(days=10)).isoformat(),
                    "digests": {"sha256": "hash123"},
                }
            ],
        },
    }


class TestPyPIRegistry:
    @pytest.mark.asyncio
    async def test_exists_success_full(self, mock_pypi_response_full):
        seen_urls: list[str] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_urls.append(str(request.url))
            return httpx.Response(200, json=mock_pypi_response_full)

        req = PackageRequest(name="testpkg", version="1.2.3")
        exists, metadata = await _registry_with_handler(handler).exists(req)

        assert exists is True
        assert metadata is not None

        identity, reg_ev, prov, dist_url = metadata
        assert identity.name == "testpkg"
        assert identity.ecosystem == EcosystemType.pypi
        assert identity.version == "1.2.3"
        assert identity.repository_url == "https://github.com/test/testpkg"
        assert identity.archive_hash == "hash123"

        assert reg_ev.status == "AVAILABLE"
        assert reg_ev.declared_license == "MIT"
        assert (
            reg_ev.maintainer_count == 3
        )  # "Jane Doe", "John Smith", "jane@example.com"
        assert reg_ev.latest_version == "1.2.3"

        # 1 year ago was 365 days. 1.0.0 is 400 days (not in 1y). 1.2.0 is 100 days (in 1y). 1.2.3 is 10 days (in 1y)
        assert reg_ev.release_count_1y == 2
        # 3 months ago is 90 days. 1.2.3 is 10 days (in 3m)
        assert reg_ev.release_count_3m == 1

        assert (
            dist_url
            == "https://files.pythonhosted.org/packages/1.2.3/testpkg-1.2.3.whl"
        )
        assert prov.source == "registry"

        # Verify the metadata request happened (download stats are stubbed since
        # Phase 0, so this is now the only outbound call).
        assert f"{settings.PYPI_BASE_URL}/testpkg/json" in seen_urls

    @pytest.mark.asyncio
    async def test_exists_not_found(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404, json={})

        req = PackageRequest(name="unknownpkg")
        exists, metadata = await _registry_with_handler(handler).exists(req)

        assert exists is False
        assert metadata is None

    @pytest.mark.asyncio
    async def test_exists_http_error(self):
        def handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("Network failure", request=request)

        req = PackageRequest(name="errorpkg")
        pypi_registry = _registry_with_handler(handler)
        # exists() translates httpx's own error hierarchy into a PackSafe exception,
        # so the transport error is re-raised as RegistryAPIError.
        with pytest.raises(
            RegistryAPIError, match="Could not fetch the data from pypi"
        ):
            await pypi_registry.exists(req)

    def test_extract_repository_url(self, pypi_registry):
        assert pypi_registry._extract_repository_url({"Source": "url1"}) == "url1"
        assert pypi_registry._extract_repository_url({"Repository": "url2"}) == "url2"
        assert pypi_registry._extract_repository_url({"Code": "url3"}) == "url3"
        assert pypi_registry._extract_repository_url({"Source Code": "url4"}) == "url4"
        assert pypi_registry._extract_repository_url({"Homepage": "url5"}) == "url5"
        assert pypi_registry._extract_repository_url({"Other": "url6"}) is None
        assert pypi_registry._extract_repository_url({}) is None

    @pytest.mark.asyncio
    async def test_extract_metadata_minimal_missing(
        self, pypi_registry, mock_downloads_api
    ):
        # Empty dictionary response
        identity, reg_ev, prov, dist_url = await pypi_registry.extract_metadata(
            "minpkg", None, {}
        )

        assert identity.name == "minpkg"
        assert identity.version == "1.0.0"  # Default fallback
        assert identity.repository_url is None
        assert identity.archive_hash is None

        assert reg_ev.declared_license == "UNKNOWN"
        assert reg_ev.release_count_1y is None
        assert reg_ev.release_count_3m is None
        assert reg_ev.days_since_last_release is None
        assert reg_ev.project_maturity_days is None
        assert reg_ev.maintainer_count is None
        assert reg_ev.published_at is None

        assert dist_url is None

    @pytest.mark.asyncio
    async def test_extract_metadata_bad_date(self, pypi_registry, mock_downloads_api):
        data = {"releases": {"1.0": [{"upload_time_iso_8601": "invalid-date-string"}]}}
        # Should not crash
        identity, reg_ev, prov, dist_url = await pypi_registry.extract_metadata(
            "bad-date-pkg", "1.0", data
        )
        assert reg_ev.release_count_1y is None
        assert reg_ev.published_at is None

    @pytest.mark.asyncio
    async def test_extract_metadata_no_dist_url(
        self, pypi_registry, mock_downloads_api
    ):
        data = {
            "releases": {
                "1.0": [
                    {
                        "url": "https://example.com/file.zip",
                        "digests": {"sha256": "abc"},
                    }
                ]
            }
        }
        identity, reg_ev, prov, dist_url = await pypi_registry.extract_metadata(
            "nodistpkg", "1.0", data
        )
        assert dist_url is None
        assert identity.archive_hash is None

    @pytest.mark.parametrize(
        "maintainer_str, expected_count",
        [
            ("jane@example.com", 1),
            ("Jane, John", 2),
            ("Jane; John / Jim \n Jack", 4),
            ("", None),
        ],
    )
    @pytest.mark.asyncio
    async def test_extract_metadata_maintainers(
        self, pypi_registry, mock_downloads_api, maintainer_str, expected_count
    ):
        data = {"info": {"maintainer": maintainer_str}}
        _, reg_ev, _, _ = await pypi_registry.extract_metadata("pkg", "1.0", data)
        assert reg_ev.maintainer_count == expected_count

    @pytest.mark.parametrize(
        "pkg_name", ["fastapi", "django", "numpy", "pandas", "requests"]
    )
    @pytest.mark.asyncio
    async def test_various_packages_mock(self, pkg_name):
        # Just ensure the flow works for varied names, using a simple valid response
        def handler(request: httpx.Request) -> httpx.Response:
            name = request.url.path.rstrip("/").split("/")[-2]
            return httpx.Response(200, json={"info": {"name": name, "version": "1.0"}})

        req = PackageRequest(name=pkg_name)
        exists, metadata = await _registry_with_handler(handler).exists(req)
        assert exists is True
        assert metadata[0].name == pkg_name
