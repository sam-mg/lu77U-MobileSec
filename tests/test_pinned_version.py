#!/usr/bin/env python3
"""
Module: test_pinned_version

Purpose:
    Pin how scripts/pinned_version.py reads exact pins from pyproject.toml,
    and how it refuses a missing, unpinned or different install, which is
    what lets every gate fail closed on its tools.
"""

import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]


def load_module():
    """
    Purpose:
        Import scripts/pinned_version.py.

    Returns:
        The module.

    Implementation notes:
        Imported by path because the scripts directory is not an installed
        package.
    """
    spec = importlib.util.spec_from_file_location(
        "pinned_version", REPO / "scripts" / "pinned_version.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PINNED = load_module()


@pytest.fixture
def pyproject(tmp_path):
    """
    Purpose:
        Write a pyproject.toml whose dev extra mixes exact and ranged pins.

    Parameters:
        tmp_path: Where to write it.

    Returns:
        Its path.
    """
    path = tmp_path / "pyproject.toml"
    path.write_text(
        "[project.optional-dependencies]\n"
        'dev = ["pytest>=8.0", "flake8==7.5.0", "shellcheck-py==0.11.0.1"]\n'
    )
    return path


class TestPins:
    """
    Purpose:
        Reading pins.
    """

    def test_an_exact_pin_is_read(self, pyproject):
        """
        Purpose:
            Pin that "name==X.Y.Z" yields X.Y.Z, including a hyphenated name.

        Parameters:
            pyproject: The crafted pyproject.toml.
        """
        assert PINNED.pinned("flake8", pyproject) == "7.5.0"
        assert PINNED.pinned("shellcheck-py", pyproject) == "0.11.0.1"

    def test_a_range_is_not_a_pin(self, pyproject):
        """
        Purpose:
            Pin that a range or an absent package reads as no pin.

        Parameters:
            pyproject: The crafted pyproject.toml.
        """
        assert PINNED.pinned("pytest", pyproject) is None
        assert PINNED.pinned("shellcheck", pyproject) is None

    def test_a_python_install_is_read_from_its_metadata(self):
        """
        Purpose:
            Pin that the installed version is the distribution's metadata, and
            a missing distribution reads as not installed.
        """
        assert PINNED.installed("pytest") == pytest.__version__
        assert PINNED.installed("no-such-distribution-lu77u") is None


class TestVerify:
    """
    Purpose:
        Comparing installs with pins.
    """

    def test_every_mismatch_is_named(self):
        """
        Purpose:
            Pin one message per unpinned, missing or different package, and
            none for a match.
        """
        pins = {"same": "1.0", "other": "1.0", "gone": "1.0"}
        have = {"same": "1.0", "other": "2.0"}
        problems = PINNED.mismatches(
            ["same", "other", "gone", "loose"],
            pins.get,
            have.get,
        )
        assert [p.split(":")[0] for p in problems] == [
            "other",
            "gone",
            "loose",
        ]
        assert "2.0 is installed but the project pins 1.0" in problems[0]
        assert "not installed" in problems[1]
        assert "no exact pin" in problems[2]

    def test_the_real_gate_tools_match_their_pins(self):
        """
        Purpose:
            Pin that the environment the suite runs in has every Python gate
            tool at its pinned version.
        """
        tools = ["flake8", "coverage", "yamllint", "oxlint", "doc8"]
        assert PINNED.main(["--verify", *tools]) == 0

    def test_verify_fails_on_a_missing_tool(self, capsys):
        """
        Purpose:
            Pin that --verify fails, and says so, for a tool with no pin.

        Parameters:
            capsys: Captures the report.
        """
        assert PINNED.main(["--verify", "no-such-distribution-lu77u"]) == 1
        assert "no exact pin" in capsys.readouterr().out


class TestCommandLine:
    """
    Purpose:
        The script's printing mode and its usage errors.
    """

    def test_a_pin_is_printed(self, capsys):
        """
        Purpose:
            Pin that one package name prints its pin from the real
            pyproject.toml.

        Parameters:
            capsys: Captures the output.
        """
        assert PINNED.main(["flake8"]) == 0
        assert capsys.readouterr().out.strip() == PINNED.pinned("flake8")

    def test_an_unpinned_package_prints_nothing_and_fails(self, capsys):
        """
        Purpose:
            Pin exit 1 and no output for a package without an exact pin.

        Parameters:
            capsys: Captures the output.
        """
        assert PINNED.main(["pytest"]) == 1
        assert capsys.readouterr().out == ""

    @pytest.mark.parametrize(
        "argv", [[], ["a", "b"], ["--verify"], ["--other", "x"]]
    )
    def test_bad_arguments_are_refused(self, argv, capsys):
        """
        Purpose:
            Pin exit 2 and a usage line for malformed arguments.

        Parameters:
            argv: The malformed arguments.
            capsys: Captures the usage line.
        """
        assert PINNED.main(argv) == 2
        assert "usage:" in capsys.readouterr().err
