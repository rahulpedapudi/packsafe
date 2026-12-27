"""`audit` command: worst-first report + exit-code policy over a fake batch.

The pipeline is faked at the `analyze_many` seam (core batch semantics are
covered in packsafe_core tests); these tests pin the CLI contract: gate
evaluation per package, sorting, failure/skip sections, outside-spec flag,
and exit codes 4 (blocked) > 1 (failed) > 0, 3 (nothing to audit).
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
import typer
from packsafe_cli.commands import audit as audit_cmd
from packsafe_core.exceptions import PackageNotFoundError
from packsafe_core.models.package import EcosystemType, PackageRequest
from packsafe_core.models.result import AnalysisOutcome
from packsafe_core.models.scoring import (
    Decision,
    GateResult,
    GateSeverity,
    RiskLevel,
    ScoreAttribution,
    ScoreResult,
)
from packsafe_core.pipeline.analysis import BatchItemResult
from packsafe_core.pipeline.context import AnalysisContext
from rich.console import Console


def _outcome(name: str, *, score_value: float, decision: Decision, version="2.0") -> AnalysisOutcome:
    risk = (
        RiskLevel.CRITICAL
        if decision is Decision.BLOCK
        else RiskLevel.MODERATE
        if decision is Decision.WARN
        else RiskLevel.SAFE
    )
    gates = ()
    if decision is Decision.BLOCK:
        gates = (
            GateResult(
                gate_id="GATE-MALWARE",
                triggered=True,
                severity=GateSeverity.CRITICAL,
                reason="Confirmed malicious package",
                decision_override=Decision.BLOCK,
                score_floor=5.0,
            ),
        )
    return AnalysisOutcome(
        score=ScoreResult(
            package_name=name,
            ecosystem="pypi",
            version=version,
            final_score=score_value,
            base_score=score_value,
            risk_level=risk,
            decision=decision,
            confidence=90.0,
            categories={},
            findings=(),
            gates=gates,
            attribution=ScoreAttribution(
                category_contributions={},
                metric_attributions=(),
                top_positive_signals=(),
                top_negative_signals=(),
                primary_recommendation="",
            ),
            analyzed_at=datetime(2026, 12, 27, tzinfo=UTC),
            engine_version="1.0.0",
            config_version="2026-09-v1.2",
            config_sha256="abc123",
        ),
        context=AnalysisContext(
            request=PackageRequest(name=name, ecosystem=EcosystemType.pypi)
        ),
        duration_seconds=0.25,
        cache_hits=2,
        cache_misses=1,
    )


class _FakePipeline:
    """analyze_many stub: verdict by package name."""

    SCRIPT = {
        "blocked-pkg": _outcome("blocked-pkg", score_value=5.0, decision=Decision.BLOCK),
        "warn-pkg": _outcome("warn-pkg", score_value=70.0, decision=Decision.WARN),
        "good-pkg": _outcome("good-pkg", score_value=95.0, decision=Decision.ALLOW),
        "ranged-pkg": _outcome("ranged-pkg", score_value=90.0, decision=Decision.ALLOW, version="3.0"),
    }

    async def analyze_many(self, requests, **kwargs):
        items = []
        for req in requests:
            if req.name == "fail-pkg":
                items.append(
                    BatchItemResult(
                        request=req, error=PackageNotFoundError(req.name, "pypi")
                    )
                )
            else:
                items.append(
                    BatchItemResult(request=req, outcome=self.SCRIPT[req.name])
                )
        return items


@pytest.fixture
def audit_console(monkeypatch):
    console = Console(width=110, force_terminal=True, no_color=True, record=True)
    monkeypatch.setattr(audit_cmd, "console", console)
    monkeypatch.setattr(audit_cmd, "AnalysisPipeline", _FakePipeline)
    return console


def _project(tmp_path, *deps: str):
    body = ",\n".join(f'"{d}"' for d in deps)
    (tmp_path / "pyproject.toml").write_text(
        f'[project]\nname="demo"\nversion="0.1.0"\ndependencies=[{body}]\n'
    )
    return tmp_path


def _run(path, **overrides):
    kwargs = dict(
        concurrency=3, min_score=None, timeout=180.0, show_all=False, perf=False
    )
    kwargs.update(overrides)
    audit_cmd.audit(path, **kwargs)


class TestAuditCommand:
    def test_blocked_exit4_worst_first_and_sections(self, tmp_path, audit_console):
        project = _project(
            tmp_path,
            "good-pkg==1.0",
            "blocked-pkg==1.0",
            "warn-pkg>=1",
            "fail-pkg==1.0",
            "local-pkg @ file:///tmp/local",
        )
        with pytest.raises(typer.Exit) as exc:
            _run(project)
        assert exc.value.exit_code == 4

        out = audit_console.export_text()
        # Worst-first ordering in the ranked table.
        assert out.index("blocked-pkg") < out.index("warn-pkg") < out.index("good-pkg")
        assert "Failed to analyze" in out and "fail-pkg" in out
        assert "Skipped" in out and "direct URL" in out
        assert "1 block" in out and "1 warn/review" in out and "1 allow" in out
        assert "1 failed" in out and "1 skipped" in out

    def test_failure_only_exit1(self, tmp_path, audit_console):
        project = _project(tmp_path, "good-pkg==1.0", "fail-pkg==1.0")
        with pytest.raises(typer.Exit) as exc:
            _run(project)
        assert exc.value.exit_code == 1

    def test_clean_exit0(self, tmp_path, audit_console):
        project = _project(tmp_path, "good-pkg==1.0")
        _run(project)  # no raise
        assert "1 audited" in audit_console.export_text()

    def test_min_score_tightens_to_block(self, tmp_path, audit_console):
        project = _project(tmp_path, "good-pkg==1.0")  # scorer 95 in fake
        with pytest.raises(typer.Exit) as exc:
            _run(project, min_score=99.0)
        assert exc.value.exit_code == 4
        assert "below the --min-score floor" in " ".join(audit_console.export_text().split())

    def test_outside_spec_flagged(self, tmp_path, audit_console):
        project = _project(tmp_path, "ranged-pkg<2")  # fake analyzes it at 3.0
        _run(project)
        out = audit_console.export_text()
        assert "⚠" in out
        assert "does not satisfy the declared specifier" in out

    def test_nothing_to_audit_exit3(self, tmp_path, audit_console):
        with pytest.raises(typer.Exit) as exc:
            _run(tmp_path)
        assert exc.value.exit_code == 3
        assert "Nothing to audit" in audit_console.export_text()

    def test_all_renders_full_reports_for_flagged_only(self, tmp_path, audit_console, monkeypatch):
        seen: list[str] = []
        monkeypatch.setattr(
            audit_cmd, "render_report", lambda console, outcome, expand: seen.append(outcome.score.package_name)
        )
        project = _project(tmp_path, "blocked-pkg==1.0", "good-pkg==1.0")
        with pytest.raises(typer.Exit):
            _run(project, show_all=True)
        assert seen == ["blocked-pkg"]
