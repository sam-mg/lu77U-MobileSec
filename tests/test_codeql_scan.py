#!/usr/bin/env python3
"""
Module: test_codeql_scan

Purpose:
    Pin the two things that keep a local CodeQL run and CI in agreement: the
    CLI follows the latest release rather than whatever was installed first,
    and Python is extracted with the project's own interpreter. Also pin that
    every file of each scanned language really is in its database.

Implementation notes:
    Both failures were real: CI reported an unused import a local run could not
    see, because the local run extracted Python with Homebrew's newer python3
    instead of the project's 3.12 virtualenv, on a CLI it had never updated.
"""

import importlib.util
import os
import re
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCAN = (REPO_ROOT / "scripts" / "codeql_scan.sh").read_text(encoding="utf-8")
SUITE = (REPO_ROOT / "scripts" / "codeql" / "javascript-suite.qls").read_text(
    encoding="utf-8"
)


def test_the_cli_follows_the_latest_release():
    """
    Purpose:
        Pin that the scan asks for the latest CodeQL release, installs it by
        that release's tag, and hardcodes no version of its own.
    """
    assert "releases/latest" in SCAN
    assert "releases/download/v$CODEQL_VERSION/" in SCAN
    assert not re.search(r'CODEQL_VERSION="\d', SCAN)


def test_query_packs_follow_the_cli():
    """
    Purpose:
        Pin that no query pack is held at a fixed version, in the scan or in
        the JavaScript suite, so the packs move with the CLI.
    """
    assert not re.search(r"codeql/[a-z-]+-queries@\d", SCAN)
    assert not re.search(r"^\s*version:", SUITE, re.M)


def test_python_is_extracted_with_the_project_interpreter():
    """
    Purpose:
        Pin that the project's virtualenv is put first on PATH before any
        database is built.
    """
    venv = SCAN.index('PATH="$PWD/.venv/bin:$PATH"')
    active = SCAN.index('PATH="${VIRTUAL_ENV}/bin:$PATH"')
    assert max(venv, active) < SCAN.index("database create")


def load_coverage_checker():
    """
    Purpose:
        Import scripts/check_codeql_coverage.py.

    Returns:
        The module.

    Implementation notes:
        Imported by path because the scripts directory is not an installed
        package.
    """
    spec = importlib.util.spec_from_file_location(
        "check_codeql_coverage",
        REPO_ROOT / "scripts" / "check_codeql_coverage.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


COVERAGE = load_coverage_checker()
STAGED = [
    "app/main.py",
    "app/util.py",
    "web/index.ts",
    "web/page.html",
    "web/data.json",
    "web/site.css",
    "ghidra/Export.java",
    "scripts/check.sh",
    ".github/workflows/ci.yml",
    ".github/FUNDING.yml",
    "README.md",
]


def stage(root, archived):
    """
    Purpose:
        Build a staged source tree and a database archive holding some of it.

    Parameters:
        root: Where to stage the tree.
        archived: The staged paths the archive holds.

    Returns:
        The archive's path.
    """
    for rel in STAGED:
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text("x")
    archive = root.parent / "src.zip"
    prefix = os.path.realpath(root).lstrip("/")
    with zipfile.ZipFile(archive, "w") as zf:
        for rel in archived:
            zf.writestr(f"{prefix}/{rel}", "x")
    return archive


@pytest.mark.parametrize(
    "language, expected",
    [
        ("python", {"app/main.py", "app/util.py"}),
        ("javascript", {"web/index.ts", "web/page.html"}),
        ("java", {"ghidra/Export.java"}),
        ("actions", {".github/workflows/ci.yml"}),
    ],
)
def test_each_language_expects_its_own_files(language, expected, tmp_path):
    """
    Purpose:
        Pin which staged files each database must hold: data, Markdown, CSS,
        shell and non-workflow YAML belong to none, since CodeQL has no
        extractor for them.

    Parameters:
        language: The CodeQL language.
        expected: The files it must hold.
        tmp_path: Holds the staged tree.
    """
    stage(tmp_path / "src", [])
    assert COVERAGE.expected_files(language, tmp_path / "src") == expected


def test_a_complete_database_passes(tmp_path):
    """
    Purpose:
        Pin that a database holding every Python file reports nothing missing.

    Parameters:
        tmp_path: Holds the staged tree and archive.
    """
    archive = stage(
        tmp_path / "src", ["app/main.py", "app/util.py", "README.md"]
    )
    assert COVERAGE.main(["python", str(archive), str(tmp_path / "src")]) == 0


def test_a_skipped_file_fails_the_scan(tmp_path, capsys):
    """
    Purpose:
        Pin that a file the extractor left out fails the check and is named.

    Parameters:
        tmp_path: Holds the staged tree and archive.
        capsys: Captures the report.
    """
    archive = stage(tmp_path / "src", ["app/main.py"])
    assert COVERAGE.main(["python", str(archive), str(tmp_path / "src")]) == 1
    assert "app/util.py" in capsys.readouterr().out


def test_an_unknown_language_is_refused(tmp_path):
    """
    Purpose:
        Pin that a language added to the scan without a file rule stops the
        check rather than passing with nothing expected.

    Parameters:
        tmp_path: Holds the staged tree.
    """
    stage(tmp_path / "src", [])
    with pytest.raises(ValueError):
        COVERAGE.expected_files("ruby", tmp_path / "src")


def test_every_scanned_language_has_a_file_rule():
    """
    Purpose:
        Pin that each language the scan builds a database for is one the
        checker knows.
    """
    languages = re.search(r'^LANGUAGES="([^"]+)"', SCAN, re.M).group(1).split()
    assert set(languages) <= set(COVERAGE.LANGUAGE_SUFFIXES) | {"actions"}


def test_the_scan_checks_each_database_before_analysing_it():
    """
    Purpose:
        Pin that the completeness check runs on every database, after it is
        built and before it is analysed, and that a failure stops the scan.
    """
    create = SCAN.index("database create")
    call = re.search(
        r'scripts/check_codeql_coverage\.py(?:\s|\\\n)+'
        r'"\$lang" "\$db/src\.zip" "\$SRC_DIR"; then\n\s+exit 1',
        SCAN,
    )
    assert call
    assert create < call.start() < SCAN.index("database analyze")


def test_every_language_codeql_can_analyse_here_is_scanned():
    """
    Purpose:
        Pin the scanned languages to every one CodeQL supports that this repo
        has files in, so a language cannot quietly drop out of the scan.
    """
    languages = re.search(r'^LANGUAGES="([^"]+)"', SCAN, re.M).group(1).split()
    assert set(languages) == {"python", "javascript", "java", "actions"}


def test_every_database_is_built_from_source_without_a_build():
    """
    Purpose:
        Pin --build-mode=none, without which the Java database would need the
        Ghidra script compiled against classes that exist only inside Ghidra.
    """
    create = SCAN[SCAN.index("database create"):]
    assert "--build-mode=none" in create[: create.index("; then")]


def test_java_runs_the_same_three_suites_as_python():
    """
    Purpose:
        Pin that Java gets security-and-quality, security-experimental and
        code-quality-extended, as Python does.
    """
    java = SCAN[SCAN.index("        java)"):]
    java = java[: java.index(";;")]
    for suite in (
        "security-and-quality",
        "security-experimental",
        "code-quality-extended",
    ):
        assert f'"$java-{suite}.qls"' in java


def test_the_repos_own_ql_must_match_the_codeql_formatter():
    """
    Purpose:
        Pin that the scan checks the repo's QL against CodeQL's formatter and
        stops when it would change anything, before any database is built.
    """
    check = SCAN.index('query format --check-only "${ql_files[@]}"')
    assert check < SCAN.index("database create")
    assert "'scripts/codeql/*.ql' 'scripts/codeql/*.qll'" in SCAN
