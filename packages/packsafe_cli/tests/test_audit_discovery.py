"""Manifest discovery: declared deps in, honest skips out.

Pin the Phase 6 discovery contract: exact pins are detected, extras are
stripped, URLs/editables/unparseable lines are *reported* (never silently
dropped), `-r` includes recurse, and a pinned duplicate beats a ranged one.
"""

from packsafe_cli.manifests import discover


class TestPyproject:
    def test_parses_pins_ranges_extras_and_skips(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            """
            [project]
            name = "demo"
            version = "0.1.0"
            dependencies = [
                "requests==2.32.3",
                "Django>=4.2,<6",
                "uvicorn[standard]>=0.30",
                "mypkg @ https://example.com/mypkg-1.0.whl",
                "not a valid requirement !!!",
                42,
            ]
            """
        )
        result = discover(tmp_path)

        by_name = {d.canonical_name: d for d in result.dependencies}
        assert by_name["requests"].pinned_version == "2.32.3"
        assert set(by_name["django"].specifier.split(",")) == {">=4.2", "<6"}  # packaging sorts specifiers
        assert by_name["django"].pinned_version is None
        assert by_name["uvicorn"].name == "uvicorn"  # extras stripped

        skipped_reasons = " ".join(s.reason for s in result.skipped)
        assert "direct URL" in skipped_reasons
        assert "unparseable" in skipped_reasons
        assert "non-string" in skipped_reasons
        assert result.errors == []

    def test_missing_dir_reports_error(self, tmp_path):
        result = discover(tmp_path)
        assert result.dependencies == []
        assert result.errors and "no lockfile" in result.errors[0]


class TestRequirements:
    def test_lines_comments_hashes_markers_and_includes(self, tmp_path):
        (tmp_path / "sub.txt").write_text("flask==3.0.0\n")
        (tmp_path / "requirements.txt").write_text(
            """# a comment
            requests>=2.28  # trailing comment
            -r sub.txt
            -e git+https://github.com/x/y#egg=y
            https://example.com/bare-1.0-py3-none-any.whl
            django>=4.2; python_version >= "3.11" \\
                --hash=sha256:abcdef
            --index-url https://pypi.org/simple
            """
        )
        result = discover(tmp_path / "requirements.txt")

        names = {d.canonical_name: d for d in result.dependencies}
        assert names["requests"].specifier == ">=2.28"
        assert names["flask"].pinned_version == "3.0.0"  # via -r include
        assert names["django"].specifier == ">=4.2"  # marker + hash stripped

        reasons = " ".join(s.reason for s in result.skipped)
        assert "editable" in reasons
        assert "unparseable" in reasons  # bare URL line
        # pip option lines are not dependencies and not skips-with-alarm
        assert all("--index-url" not in s.raw for s in result.skipped)

    def test_include_cycle_reported_not_hung(self, tmp_path):
        (tmp_path / "requirements.txt").write_text("-r requirements.txt\nrequests\n")
        result = discover(tmp_path)
        assert [d.name for d in result.dependencies] == ["requests"]
        assert any("cycle" in s.reason for s in result.skipped)


class TestDedupe:
    def test_pin_beats_range_across_files(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname="x"\nversion="1"\ndependencies=["requests>=2.28"]\n'
        )
        (tmp_path / "requirements.txt").write_text("requests==2.32.3\n")
        result = discover(tmp_path)
        assert len(result.dependencies) == 1
        assert result.dependencies[0].pinned_version == "2.32.3"

    def test_file_mode_unsupported_name_errors(self, tmp_path):
        (tmp_path / "setup.cfg").write_text("[metadata]\n")
        result = discover(tmp_path / "setup.cfg")
        assert result.dependencies == []
        assert result.errors


class TestLockfiles:
    UV_LOCK = """
    version = 1
    [[package]]
    name = "demo"
    version = "0.1.0"
    source = { editable = "." }
    [[package]]
    name = "requests"
    version = "2.32.3"
    source = { registry = "https://pypi.org/simple" }
    [[package]]
    name = "numpy"
    version = "2.4.6"
    source = { registry = "https://pypi.org/simple" }
    [[package]]
    name = "numpy"
    version = "2.5.3"
    source = { registry = "https://pypi.org/simple" }
    [[package]]
    name = "git-dep"
    version = "1.0.0"
    source = { git = "https://github.com/x/y#abc" }
    """

    def test_uv_lock_exact_pins_multiversion_and_skips(self, tmp_path):
        (tmp_path / "uv.lock").write_text(self.UV_LOCK)
        result = discover(tmp_path)

        pins = {(d.canonical_name, d.pinned_version) for d in result.dependencies}
        assert pins == {
            ("requests", "2.32.3"),
            ("numpy", "2.4.6"),  # multi-version lock entries both survive dedupe
            ("numpy", "2.5.3"),
        }
        reasons = " ".join(s.reason for s in result.skipped)
        assert "workspace member" in reasons  # editable root skipped, reported
        assert "non-registry source (git)" in reasons

    def test_lock_wins_over_declarations_in_dir(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname="x"\nversion="1"\ndependencies=["flask>=3"]\n'
        )
        (tmp_path / "uv.lock").write_text(self.UV_LOCK)
        result = discover(tmp_path)
        names = {d.canonical_name for d in result.dependencies}
        assert "requests" in names and "flask" not in names

    def test_corrupt_lock_falls_back_to_declarations(self, tmp_path):
        (tmp_path / "uv.lock").write_text("this is = not toml [[[")
        (tmp_path / "pyproject.toml").write_text(
            '[project]\nname="x"\nversion="1"\ndependencies=["flask>=3"]\n'
        )
        result = discover(tmp_path)
        assert [d.name for d in result.dependencies] == ["flask"]
        assert result.errors  # corrupt lock reported, not hidden

    def test_explicit_lockfile_path(self, tmp_path):
        lock = tmp_path / "uv.lock"
        lock.write_text(self.UV_LOCK)
        result = discover(lock)
        assert len(result.dependencies) == 3

    def test_poetry_lock(self, tmp_path):
        (tmp_path / "poetry.lock").write_text(
            """
            [[package]]
            name = "requests"
            version = "2.32.3"
            [[package]]
            name = "local"
            version = "0.1.0"
            source = { type = "directory", url = "vendor/local" }
            """
        )
        result = discover(tmp_path)
        assert [(d.name, d.pinned_version) for d in result.dependencies] == [
            ("requests", "2.32.3")
        ]
        assert any("non-PyPI" in s.reason for s in result.skipped)

    def test_pipfile_lock(self, tmp_path):
        (tmp_path / "Pipfile.lock").write_text(
            '{"_meta": {}, "default": {"requests": {"version": "==2.32.3"}},'
            ' "develop": {"pytest": {"version": "==8.3.0"}}}'
        )
        result = discover(tmp_path)
        pins = {(d.canonical_name, d.pinned_version) for d in result.dependencies}
        assert pins == {("requests", "2.32.3"), ("pytest", "8.3.0")}
