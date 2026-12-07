#!/usr/bin/env python3
"""
Module: test_flake8_gate

Purpose:
    flake8 as the lint gate's Python linter: its configuration, that the
    checks it relies on really fire, and that the lint gate runs it.

Responsibilities:
    Pin the .flake8 settings against crafted files, the exact flake8 pin, and
    that scripts/lint_check.sh runs flake8 and fails when it reports anything.

Dependencies:
    pytest, flake8 at the pinned version, and the repository's lint gate.

Implementation notes:
    The lint gate verifies flake8's pin along with every other linter's, so
    its refusal of a missing or different flake8 is pinned in
    tests/test_lint_gate.py. The passing case is the gate itself, which
    preflight runs over the whole repository.
"""

import configparser
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]


def flake8(path):
    """
    Purpose:
        Run flake8 with the repository's configuration over one file.

    Parameters:
        path: The file to check.

    Returns:
        The finding codes reported.
    """
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "flake8",
            "--config",
            str(REPO / ".flake8"),
            str(path),
        ],
        capture_output=True,
        text=True,
    )
    return re.findall(r":\d+:\d+: ([A-Z]\d+) ", result.stdout)


class TestConfiguration:
    """
    Purpose:
        The settings in .flake8 and the version pin.
    """

    def test_lines_are_limited_to_79_and_third_party_code_is_excluded(self):
        """
        Purpose:
            Pin the 79-character limit and that nothing else is ignored.

        Implementation notes:
            79 is the standard CLAUDE.md section 5 sets for every file; etc
            holds other people's repositories.
        """
        config = configparser.ConfigParser()
        config.read(REPO / ".flake8")
        settings = config["flake8"]
        assert settings["max-line-length"] == "79"
        assert not {"ignore", "extend-ignore"} & set(settings)
        excluded = re.split(r"[,\s]+", settings["extend-exclude"].strip())
        assert "etc" in excluded

    def test_flake8_is_pinned_exactly(self):
        """
        Purpose:
            Pin flake8 to one version in the dev extra, so every run reports
            the same findings.
        """
        extras = tomllib.loads((REPO / "pyproject.toml").read_text())[
            "project"
        ]["optional-dependencies"]
        assert any(
            re.fullmatch(r"flake8==\d+\.\d+\.\d+", d) for d in extras["dev"]
        )


class TestChecksFire:
    """
    Purpose:
        The checks the gate relies on, against crafted files.
    """

    @pytest.mark.parametrize(
        "source, code",
        [
            ("import os\n", "F401"),
            ("def f():\n    x = 1\n    return 2\n", "F841"),
            ("print(undefined_name)\n", "F821"),
            ("x = f'no placeholders'\n", "F541"),
            ("def f():\n    return 1\n    \n", "W293"),
            ("def f():\n    return 1\ndef g():\n    return 2\n", "E302"),
            ("for l in range(3):\n    print(l)\n", "E741"),
        ],
    )
    def test_a_finding_is_reported(self, source, code, tmp_path):
        """
        Purpose:
            Pin that each kind of finding fixed when the gate was introduced is
            still reported.

        Parameters:
            source: A crafted file.
            code: The finding it must produce.
            tmp_path: Holds the file.
        """
        path = tmp_path / "crafted.py"
        path.write_text(source)
        assert code in flake8(path)

    def test_a_line_over_79_is_reported(self, tmp_path):
        """
        Purpose:
            Pin that an 80-character line fails and a 79-character one
            passes.

        Parameters:
            tmp_path: Holds the files.
        """
        long, fits = tmp_path / "long.py", tmp_path / "fits.py"
        long.write_text("TEXT = \"" + "w" * 71 + "\"\n")
        fits.write_text("TEXT = \"" + "w" * 70 + "\"\n")
        assert "E501" in flake8(long)
        assert flake8(fits) == []


class TestTheLintGateRunsIt:
    """
    Purpose:
        flake8 run by scripts/lint_check.sh, the gate every push goes
        through.
    """

    def test_the_lint_gate_runs_flake8_and_fails_on_a_finding(self):
        """
        Purpose:
            Pin that the lint gate runs flake8 with the repository's
            configuration and marks the run failed when flake8 reports
            anything.
        """
        text = (REPO / "scripts" / "lint_check.sh").read_text()
        assert '\n"$PY" -m flake8 || failed=1\n' in text

    def test_the_lint_gate_verifies_the_flake8_pin(self):
        """
        Purpose:
            Pin that flake8 is among the linters whose installed version the
            gate checks against the pin before running any of them.
        """
        text = (REPO / "scripts" / "lint_check.sh").read_text()
        linters = re.findall(r'^LINTERS="(?:\$LINTERS )?([^"]*)"$', text,
                             re.M)
        assert "flake8" in " ".join(linters).split()


def test_flake8_reads_every_python_file_in_the_repository():
    """
    Purpose:
        Pin that flake8 checks every tracked and unignored Python file, so no
        exclude pattern can quietly take a file out of the gate.

    Implementation notes:
        The count comes from flake8's own benchmark report of the files it
        processed, compared with git's list, the same set CodeQL stages.
    """
    listed = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "*.py"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    tracked = [p for p in listed if (REPO / p).is_file()]
    report = subprocess.run(
        [sys.executable, "-m", "flake8", "--benchmark", "--exit-zero", "."],
        cwd=REPO,
        capture_output=True,
        text=True,
    ).stdout
    processed = int(
        re.search(r"^(\d+)\s+total files processed$", report, re.M).group(1)
    )
    assert processed == len(tracked)
