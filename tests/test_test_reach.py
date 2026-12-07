#!/usr/bin/env python3
"""
Module: test_test_reach

Purpose:
    The test gate's reach check: every Python module must have code run by the
    suite, measured by coverage at a pinned version.

Responsibilities:
    Pin how a module counts as reached, that the gate script fails closed when
    coverage is missing or a different version, and that every place a push is
    checked runs the same script.

Dependencies:
    pytest, scripts/check_test_reach.py and scripts/run_tests.sh.

Implementation notes:
    The rule is pinned against crafted modules and coverage data, so a change
    that lets a module pass on import alone, or that drops modules missing from
    the report, fails here.
"""

import importlib.util
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]


def load_checker():
    """
    Purpose:
        Import scripts/check_test_reach.py.

    Returns:
        The module.

    Implementation notes:
        Imported by path because the scripts directory is not an installed
        package.
    """
    spec = importlib.util.spec_from_file_location(
        "check_test_reach", REPO / "scripts" / "check_test_reach.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


REACH = load_checker()
FUNCTIONS = '"""Doc."""\n\nX = 1\n\n\ndef f():\n    """Doc."""\n    return X\n'
CONSTANTS = '"""Doc."""\n\nX = 1\n'


class TestTheRule:
    """
    Purpose:
        When a module counts as exercised.
    """

    def unreached(self, tmp_path, source, executed):
        """
        Purpose:
            Check one crafted module against crafted coverage.

        Parameters:
            tmp_path: Holds the module.
            source: The module's source.
            executed: The lines coverage saw run, or None for a module absent
                from the report.

        Returns:
            The checker's verdicts.
        """
        (tmp_path / "m.py").write_text(source)
        report = {} if executed is None else {"m.py": set(executed)}
        return REACH.unreached(["m.py"], report, tmp_path)

    def test_a_called_function_counts(self, tmp_path):
        """
        Purpose:
            Pin that running a line inside a function body reaches the module.

        Parameters:
            tmp_path: Holds the module.
        """
        assert self.unreached(tmp_path, FUNCTIONS, [3, 6, 8]) == []

    def test_import_alone_does_not_count(self, tmp_path):
        """
        Purpose:
            Pin that executing only the module level, which any import does, is
            not enough when the module has functions.

        Parameters:
            tmp_path: Holds the module.
        """
        assert self.unreached(tmp_path, FUNCTIONS, [3, 6]) == [
            "m.py: no test calls any of its functions"
        ]

    def test_a_module_missing_from_the_report_is_caught(self, tmp_path):
        """
        Purpose:
            Pin that a module no test imported, and coverage therefore never
            listed, still fails.

        Parameters:
            tmp_path: Holds the module.
        """
        assert self.unreached(tmp_path, CONSTANTS, None) == [
            "m.py: no test imports it"
        ]

    def test_a_constants_module_needs_only_importing(self, tmp_path):
        """
        Purpose:
            Pin that a module with no functions is reached once it runs at all.

        Parameters:
            tmp_path: Holds the module.
        """
        assert self.unreached(tmp_path, CONSTANTS, [3]) == []

    def test_a_docstring_only_module_is_skipped(self, tmp_path):
        """
        Purpose:
            Pin that a package marker holding only a docstring has nothing to
            reach.

        Parameters:
            tmp_path: Holds the module.
        """
        assert self.unreached(tmp_path, '"""Package."""\n', None) == []

    def test_the_report_names_every_unreached_module(
        self, tmp_path, monkeypatch, capsys
    ):
        """
        Purpose:
            Pin main's exit status and report over a whole repository.

        Parameters:
            tmp_path: Holds the modules and the coverage report.
            monkeypatch: Points the checker at the crafted repository.
            capsys: Captures the report.
        """
        (tmp_path / "a.py").write_text(FUNCTIONS)
        (tmp_path / "b.py").write_text(FUNCTIONS)
        report = tmp_path / "coverage.json"
        report.write_text(
            json.dumps({"files": {"a.py": {"executed_lines": [8]}}})
        )
        monkeypatch.setattr(REACH, "REPO", tmp_path)
        monkeypatch.setattr(
            REACH, "tracked_modules", lambda unused_repo: ["a.py", "b.py"]
        )
        assert REACH.main([str(report)]) == 1
        out = capsys.readouterr().out
        assert "1 of 2 modules" in out and "b.py" in out and "a.py:" not in out

    def test_tests_are_not_held_to_the_rule(self):
        """
        Purpose:
            Pin that the modules listed come from git and exclude the tests
            themselves.
        """
        modules = REACH.tracked_modules(REPO)
        assert "lu77U_MobileSec/cli/main.py" in modules
        assert not any(m.startswith("tests/") for m in modules)


class TestGateScript:
    """
    Purpose:
        scripts/run_tests.sh refusing to pass when coverage cannot be trusted.
    """

    def run_with(self, tmp_path, coverage_version):
        """
        Purpose:
            Run the gate script with an interpreter that reports a given
            coverage version.

        Parameters:
            tmp_path: Holds the stand-in virtualenv.
            coverage_version: The version the stand-in reports, or "" for
                coverage not installed.

        Returns:
            The completed run.
        """
        python = tmp_path / "venv" / "bin" / "python"
        python.parent.mkdir(parents=True)
        report = f'echo "{coverage_version}"' if coverage_version else "exit 1"
        python.write_text(
            "#!/usr/bin/env bash\n"
            "case \"$*\" in\n"
            f"  *'import coverage'*) {report} ;;\n"
            f"  *) exec \"{sys.executable}\" \"$@\" ;;\n"
            "esac\n"
        )
        python.chmod(0o755)
        env = dict(os.environ, VIRTUAL_ENV=str(tmp_path / "venv"))
        return subprocess.run(
            [str(REPO / "scripts" / "run_tests.sh")],
            cwd=REPO,
            env=env,
            capture_output=True,
            text=True,
        )

    def test_a_missing_coverage_fails(self, tmp_path):
        """
        Purpose:
            Pin that the gate fails, and says how to install coverage, when it
            is absent.

        Parameters:
            tmp_path: Holds the stand-in virtualenv.
        """
        result = self.run_with(tmp_path, "")
        assert result.returncode != 0 and "not installed" in result.stdout

    def test_a_different_coverage_fails(self, tmp_path):
        """
        Purpose:
            Pin that the gate fails when coverage is not the pinned version.

        Parameters:
            tmp_path: Holds the stand-in virtualenv.
        """
        result = self.run_with(tmp_path, "0.0.1")
        assert (
            result.returncode != 0
            and "0.0.1 is installed but the project pins" in result.stdout
        )

    def test_coverage_is_pinned_exactly(self):
        """
        Purpose:
            Pin coverage to one version in the dev extra.
        """
        extras = tomllib.loads((REPO / "pyproject.toml").read_text())[
            "project"
        ]["optional-dependencies"]
        assert any(
            re.fullmatch(r"coverage==\d+\.\d+\.\d+", d) for d in extras["dev"]
        )

    def test_the_suite_runs_before_reach_is_checked(self):
        """
        Purpose:
            Pin that a failing suite stops the gate before the reach check, and
            that the reach check reads coverage measured over the package and
            the scripts.
        """
        script = (REPO / "scripts" / "run_tests.sh").read_text()
        run = script.index("-m coverage run")
        assert (
            "--source=lu77U_MobileSec,scripts -m pytest -q || exit 1" in script
        )
        assert run < script.index("scripts/check_test_reach.py")


class TestEveryGateRunsIt:
    """
    Purpose:
        The same test gate in every place a push is checked.
    """

    @pytest.mark.parametrize(
        "path",
        [
            ".githooks/pre-push",
            "scripts/preflight.sh",
            ".github/workflows/ci.yml",
        ],
    )
    def test_the_gate_runs_the_shared_script(self, path):
        """
        Purpose:
            Pin that the pre-push hook, the preflight script and CI run
            scripts/run_tests.sh rather than bare pytest.

        Parameters:
            path: The file that runs the gates.
        """
        text = (REPO / path).read_text()
        assert "./scripts/run_tests.sh" in text
        assert "-m pytest" not in text
