"""Bracketed-IPv6 NO_PROXY must not crash httpx client construction.

Regression tests for the reported live crash: with `no_proxy=[::1]`, httpx
misparses the bracketed literal as an empty host with port ":1]" and raises
InvalidURL from AsyncClient() — PackSafe died before analyzing anything.
The fix sanitizes the env (keeping proxy support) and falls back to
trust_env=False only if construction still fails.
"""

import os

import httpx
import pytest
from packsafe_core.sources import http_session as hs_module
from packsafe_core.sources.github import GitHubCollector
from packsafe_core.sources.http_session import HttpSession, sanitize_no_proxy_env


class TestSanitize:
    def test_bracketed_ipv6_unwrapped(self, monkeypatch):
        monkeypatch.setenv("no_proxy", "[::1],localhost,127.0.0.1")
        sanitize_no_proxy_env()
        assert os.environ["no_proxy"] == "::1,localhost,127.0.0.1"

    def test_uppercase_var_and_port_suffix(self, monkeypatch):
        monkeypatch.setenv("NO_PROXY", "[2001:db8::1]:8080, .example.com")
        sanitize_no_proxy_env()
        assert os.environ["NO_PROXY"] == "2001:db8::1,.example.com"

    def test_leading_dot_preserved(self, monkeypatch):
        monkeypatch.setenv("no_proxy", ".[fe80::1]")
        sanitize_no_proxy_env()
        assert os.environ["no_proxy"] == ".fe80::1"

    def test_clean_env_untouched(self, monkeypatch):
        monkeypatch.setenv("no_proxy", "localhost,127.0.0.1,::1")
        sanitize_no_proxy_env()
        assert os.environ["no_proxy"] == "localhost,127.0.0.1,::1"

    def test_absent_env_is_noop(self, monkeypatch):
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        sanitize_no_proxy_env()  # must not raise
        assert "no_proxy" not in os.environ


class TestClientConstruction:
    def test_session_constructs_under_bracketed_no_proxy(self, monkeypatch):
        monkeypatch.setenv("no_proxy", "[::1]")
        monkeypatch.delenv("NO_PROXY", raising=False)
        session = HttpSession()  # used to crash here with InvalidURL
        assert os.environ["no_proxy"] == "::1"  # sanitized in place
        assert not session.client.is_closed

    @pytest.mark.asyncio
    async def test_standalone_github_client_constructs(self, monkeypatch):
        monkeypatch.setenv("no_proxy", "[::1]")
        monkeypatch.delenv("NO_PROXY", raising=False)
        collector = GitHubCollector()
        client = collector._get_client()  # standalone lazy-client path
        assert not client.is_closed
        await collector.aclose()

    @pytest.mark.asyncio
    async def test_fallback_to_trust_env_false(self, monkeypatch):
        """If construction still fails (other malformed proxy env), retry
        without env proxies instead of dying — degraded, not dead."""
        calls: list[dict] = []

        class FlakyClient:
            def __init__(self, **kwargs):
                calls.append(kwargs)
                if len(calls) == 1:
                    raise httpx.InvalidURL("Invalid port: ':1]'")

            async def aclose(self):
                pass

            @property
            def is_closed(self):
                return False

        monkeypatch.setattr(hs_module.httpx, "AsyncClient", FlakyClient)
        session = HttpSession()
        assert len(calls) == 2
        assert "trust_env" not in calls[0]
        assert calls[1]["trust_env"] is False
        await session.aclose()
